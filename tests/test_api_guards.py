"""The local API refuses requests that are not local, not JSON, too large or malformed."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import api.app as api_app
from api.app import MAX_REPORTED_VALIDATION_ERRORS, create_app
from api.guards import (
    LOCAL_HOSTS,
    MAX_REQUEST_BYTES,
    RequestGuardMiddleware,
    host_name,
    is_local_origin,
    media_type,
)
from pipeline.audit import AuditMode, PipelineError, run_source_audit
from scanner.limits import MAX_SOURCE_CHARS
from tests.reason_answers import is_reason_prompt, reason_json

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_URL = "http://127.0.0.1:8000"
SOURCE = "contract A { function f() public { ecrecover(h, v, r, s); } }"
JSON_HEADERS = {"Content-Type": "application/json"}


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(), base_url=LOCAL_URL, raise_server_exceptions=False)


@pytest.fixture
def audits(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every audit the API starts, so a refused request can be shown to start none."""
    started: list[str] = []
    run_source = api_app.run_source_audit
    run_path = api_app.run_path_audit

    def recording_source(*args: object, **kwargs: object) -> object:
        started.append("source")
        return run_source(*args, **kwargs)  # type: ignore[arg-type]

    def recording_path(*args: object, **kwargs: object) -> object:
        started.append("path")
        return run_path(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(api_app, "run_source_audit", recording_source)
    monkeypatch.setattr(api_app, "run_path_audit", recording_path)
    return started


def _post(client: TestClient, body: object, **headers: str) -> object:
    return client.post("/audit", content=json.dumps(body), headers={**JSON_HEADERS, **headers})


# --- Host ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.0.0.1:8000",
        "127.0.0.1:1",
        "localhost",
        "localhost:8000",
        "LOCALHOST:8000",
        "LocalHost",
        "[::1]",
        "[::1]:8000",
    ],
)
def test_local_host_is_answered(client: TestClient, host: str, audits: list[str]) -> None:
    assert client.get("/health", headers={"Host": host}).status_code == 200
    response = client.post("/audit", json={"source": SOURCE}, headers={"Host": host})
    assert response.status_code == 200
    assert audits == ["source"]


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8000",
        "127.0.0.1.evil.example",
        "localhost.evil.example",
        "evil.example.localhost",
        "xlocalhost",
        "127.0.0.2",
        "0.0.0.0",
        "192.168.1.10:8000",
        "testserver",
        "[::2]",
        "[::1",
        "::1",
        "localhost@evil.example",
        "evil.example#localhost",
        " ",
        "",
    ],
)
def test_other_host_is_refused(client: TestClient, host: str, audits: list[str]) -> None:
    health = client.get("/health", headers={"Host": host})
    assert health.status_code == 400
    assert health.json() == {"detail": "host is not allowed"}
    response = client.post("/audit", json={"source": SOURCE}, headers={"Host": host})
    assert response.status_code == 400
    assert audits == []


def test_default_test_client_host_is_refused() -> None:
    """A client that does not say it is local is refused."""
    assert TestClient(create_app()).get("/health").status_code == 400


def test_allowed_hosts_can_be_set() -> None:
    app = create_app(allowed_hosts=["audit.internal", "Other.Internal"])
    client = TestClient(app, base_url="http://audit.internal")
    assert client.get("/health").status_code == 200
    assert client.get("/health", headers={"Host": "other.internal:9000"}).status_code == 200
    assert client.get("/health", headers={"Host": "127.0.0.1"}).status_code == 400


def test_no_allowed_hosts_refuses_everything() -> None:
    client = TestClient(create_app(allowed_hosts=[]), base_url=LOCAL_URL)
    assert client.get("/health").status_code == 400


def test_default_hosts_are_local_names_only() -> None:
    assert set(LOCAL_HOSTS) == {"127.0.0.1", "localhost", "[::1]"}


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("localhost", "localhost"),
        ("LOCALHOST:8000", "localhost"),
        ("  127.0.0.1:8000  ", "127.0.0.1"),
        ("[::1]:8000", "[::1]"),
        ("[::1]", "[::1]"),
        ("[::1", "[::1"),
        ("a:b:c", "a"),
        ("", ""),
    ],
)
def test_host_name(header: str, expected: str) -> None:
    assert host_name(header) == expected


# --- Origin --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin",
    [
        "http://127.0.0.1:8765",
        "http://127.0.0.1",
        "http://localhost:3000",
        "https://localhost",
        "http://[::1]:8000",
    ],
)
def test_local_origin_is_answered(client: TestClient, origin: str, audits: list[str]) -> None:
    response = _post(client, {"source": SOURCE}, Origin=origin)
    assert response.status_code == 200  # type: ignore[attr-defined]
    assert response.headers["access-control-allow-origin"] == origin  # type: ignore[attr-defined]
    assert audits == ["source"]


@pytest.mark.parametrize(
    "origin",
    [
        "https://example.com",
        "https://skwaters.github.io",
        "http://127.0.0.1.evil.example",
        "http://localhost.evil.example:8000",
        "http://localhost@evil.example",
        "http://evil.example/http://localhost",
        "http://localhost:8000/",
        "http://localhost:port",
        "ftp://localhost",
        "localhost",
        "null",
        "",
        " http://localhost",
    ],
)
def test_other_origin_is_refused(client: TestClient, origin: str, audits: list[str]) -> None:
    response = _post(client, {"source": SOURCE}, Origin=origin)
    assert response.status_code == 403  # type: ignore[attr-defined]
    assert response.json() == {"detail": "origin is not allowed"}  # type: ignore[attr-defined]
    assert "access-control-allow-origin" not in response.headers  # type: ignore[attr-defined]
    assert audits == []


def test_other_origin_cannot_start_a_path_audit(client: TestClient, audits: list[str]) -> None:
    """A page on another site must not make the API walk a local directory."""
    response = _post(client, {"path": str(REPO_ROOT), "mode": "full"}, Origin="https://example.com")
    assert response.status_code == 403  # type: ignore[attr-defined]
    assert audits == []


def test_other_origin_is_refused_on_get(client: TestClient) -> None:
    assert client.get("/health", headers={"Origin": "https://example.com"}).status_code == 403


def test_preflight_from_another_origin_is_refused(client: TestClient) -> None:
    response = client.options(
        "/audit",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers


def test_request_without_origin_is_answered(client: TestClient) -> None:
    """Command-line clients send no Origin."""
    assert _post(client, {"source": SOURCE}).status_code == 200  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        ("http://localhost", True),
        ("https://127.0.0.1:65535", True),
        ("http://[::1]", True),
        ("HTTP://LOCALHOST", False),
        ("http://localhost:", False),
        ("http://localhost\n", False),
        ("http://localhost.", False),
    ],
)
def test_is_local_origin(origin: str, expected: bool) -> None:
    assert is_local_origin(origin) is expected


# --- Content type --------------------------------------------------------------------


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json",
        "application/json; charset=utf-8",
        "APPLICATION/JSON",
        " application/json ;charset=UTF-8",
    ],
)
def test_json_content_type_is_answered(client: TestClient, content_type: str) -> None:
    response = client.post(
        "/audit", content=json.dumps({"source": SOURCE}), headers={"Content-Type": content_type}
    )
    assert response.status_code == 200


@pytest.mark.parametrize(
    "content_type",
    [
        "text/plain",
        "text/plain;charset=UTF-8",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "application/jsonx",
        "application/vnd.api+json",
        "text/json",
        "json",
        "",
        None,
    ],
)
def test_other_content_type_is_refused(
    client: TestClient, content_type: str | None, audits: list[str]
) -> None:
    """Without the JSON content type a browser sends a body across sites unasked."""
    headers = {} if content_type is None else {"Content-Type": content_type}
    response = client.post("/audit", content=json.dumps({"source": SOURCE}), headers=headers)
    assert response.status_code == 415
    assert response.json() == {"detail": "content type must be application/json"}
    assert audits == []


def test_get_needs_no_content_type(client: TestClient) -> None:
    assert client.get("/health").status_code == 200


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("application/json", "application/json"),
        ("Application/JSON; charset=utf-8", "application/json"),
        ("  text/plain ", "text/plain"),
        ("", ""),
        (";charset=utf-8", ""),
    ],
)
def test_media_type(header: str, expected: str) -> None:
    assert media_type(header) == expected


# --- Body size -----------------------------------------------------------------------

SMALL_LIMIT = 256


@pytest.fixture
def small_client() -> TestClient:
    app = create_app(max_request_bytes=SMALL_LIMIT)
    return TestClient(app, base_url=LOCAL_URL, raise_server_exceptions=False)


def _body_of(size: int) -> bytes:
    """A valid request body of exactly ``size`` bytes."""
    empty = json.dumps({"source": SOURCE, "file_name": ""}).encode()
    body = json.dumps({"source": SOURCE, "file_name": "a" * (size - len(empty))}).encode()
    assert len(body) == size
    return body


def _in_chunks(body: bytes, size: int = 50) -> Iterator[bytes]:
    for start in range(0, len(body), size):
        yield body[start : start + size]


@pytest.mark.parametrize("size", [SMALL_LIMIT - 1, SMALL_LIMIT])
def test_body_up_to_the_size_limit_is_answered(small_client: TestClient, size: int) -> None:
    declared = small_client.post("/audit", content=_body_of(size), headers=JSON_HEADERS)
    assert declared.status_code == 200
    streamed = small_client.post("/audit", content=_in_chunks(_body_of(size)), headers=JSON_HEADERS)
    assert streamed.status_code == 200
    assert streamed.json() == declared.json()


@pytest.mark.parametrize("size", [SMALL_LIMIT + 1, SMALL_LIMIT * 10])
def test_declared_body_past_the_size_limit_is_refused(
    small_client: TestClient, size: int, audits: list[str]
) -> None:
    response = small_client.post("/audit", content=_body_of(size), headers=JSON_HEADERS)
    assert response.status_code == 413
    assert response.json() == {"detail": "request body is too large"}
    assert audits == []


@pytest.mark.parametrize("size", [SMALL_LIMIT + 1, SMALL_LIMIT * 10])
def test_streamed_body_past_the_size_limit_is_refused(
    small_client: TestClient, size: int, audits: list[str]
) -> None:
    """A body sent without a declared size is counted as it arrives."""
    response = small_client.post("/audit", content=_in_chunks(_body_of(size)), headers=JSON_HEADERS)
    assert "content-length" not in response.request.headers
    assert response.status_code == 413
    assert audits == []


def test_understated_content_length_does_not_pass_the_limit(
    small_client: TestClient, audits: list[str]
) -> None:
    headers = {**JSON_HEADERS, "Content-Length": "10"}
    response = small_client.post("/audit", content=_body_of(SMALL_LIMIT * 4), headers=headers)
    assert response.status_code == 413
    assert audits == []


@pytest.mark.parametrize("declared", ["abc", "-1", "1e3", "0x10", "", "1 2"])
def test_content_length_that_is_not_a_number_is_refused(
    client: TestClient, declared: str, audits: list[str]
) -> None:
    headers = {**JSON_HEADERS, "Content-Length": declared}
    response = client.post("/audit", content=json.dumps({"source": SOURCE}), headers=headers)
    assert response.status_code == 400
    assert response.json() == {"detail": "content length is not a number"}
    assert audits == []


def test_default_size_limit_holds_the_largest_source(client: TestClient) -> None:
    """The largest accepted source fits, even written with six bytes per character."""
    assert MAX_REQUEST_BYTES >= 6 * MAX_SOURCE_CHARS + 4_096
    source = "ecrecover(h, v, r, s);\n" + "é" * (MAX_SOURCE_CHARS - 23)
    body = json.dumps({"source": source, "window_size": 0}, ensure_ascii=True).encode()
    assert len(body) > 5 * MAX_SOURCE_CHARS
    response = client.post("/audit", content=body, headers=JSON_HEADERS)
    assert response.status_code == 200
    assert len(response.json()["findings"]) == 1


def test_body_past_the_default_size_limit_is_refused(client: TestClient) -> None:
    response = client.post("/audit", content=b" " * (MAX_REQUEST_BYTES + 1), headers=JSON_HEADERS)
    assert response.status_code == 413


def test_zero_size_limit_refuses_any_body() -> None:
    app = create_app(max_request_bytes=0)
    client = TestClient(app, base_url=LOCAL_URL)
    assert client.get("/health").status_code == 200
    assert client.post("/audit", content=b"{}", headers=JSON_HEADERS).status_code == 413


def test_negative_size_limit_is_refused() -> None:
    async def app(scope: object, receive: object, send: object) -> None:
        return None

    with pytest.raises(ValueError, match="must not be negative"):
        RequestGuardMiddleware(app, max_request_bytes=-1)  # type: ignore[arg-type]


# --- Malformed requests are answered, not crashed on -----------------------------------

_MALFORMED_BODIES = {
    "unpaired-surrogate-in-source": '{"source": "contract A {} \\ud800"}',
    "unpaired-surrogate-in-file-name": '{"source": "contract A {}", "file_name": "a\\udfff.sol"}',
    "nul-in-file-name": '{"source": "contract A {}", "file_name": "a\\u0000b.sol"}',
    "newline-in-file-name": '{"source": "contract A {}", "file_name": "a\\nb.sol"}',
    "escape-in-file-name": '{"source": "contract A {}", "file_name": "a\\u001b[2Jb.sol"}',
    "right-to-left-override-in-file-name": (
        '{"source": "contract A {}", "file_name": "a\\u202elos.exe"}'
    ),
    "window-size-not-a-number": '{"source": "contract A {}", "window_size": NaN}',
    "window-size-infinite": '{"source": "contract A {}", "window_size": 1e400}',
    "window-size-negative-infinity": '{"source": "contract A {}", "window_size": -Infinity}',
    "window-size-of-5000-digits": '{"source": "contract A {}", "window_size": 1'
    + "0" * 5_000
    + "}",
    "deeply-nested-source": '{"source": ' + "[" * 100_000 + "]" * 100_000 + "}",
    "deeply-nested-objects": '{"source": ' + '{"a":' * 50_000 + "1" + "}" * 50_000 + "}",
    "not-json": '{"source": ',
    "empty-body": "",
    "array-body": "[1, 2, 3]",
    "string-body": '"contract A {}"',
    "null-body": "null",
    "number-body": "7",
    "source-is-a-number": '{"source": 7}',
    "source-is-a-list": '{"source": ["contract A {}"]}',
    "source-is-null": '{"source": null}',
    "path-is-a-number": '{"path": 7}',
    "path-with-nul": '{"path": "a\\u0000.sol"}',
    "mode-unknown": '{"source": "contract A {}", "mode": "everything"}',
    "unknown-key": '{"source": "contract A {}", "follow_imports": true}',
    "five-thousand-unknown-keys": "{" + ",".join(f'"k{i}": 1' for i in range(5_000)) + "}",
    "duplicate-keys": '{"source": "contract A {}", "source": 7}',
}


@pytest.mark.parametrize("name", sorted(_MALFORMED_BODIES))
def test_malformed_request_gets_a_client_error(client: TestClient, name: str) -> None:
    body = _MALFORMED_BODIES[name].encode("utf-8", "surrogatepass")
    response = client.post("/audit", content=body, headers=JSON_HEADERS)
    assert response.status_code in {400, 422}, response.text[:200]
    assert "detail" in response.json()
    assert len(response.content) < 4_096


@pytest.mark.parametrize("raw", [b'{"source": "\xff\xfe"}', b"\xff", b'{"source": "\xc3"}'])
def test_body_that_is_not_utf8_gets_a_client_error(client: TestClient, raw: bytes) -> None:
    response = client.post("/audit", content=raw, headers=JSON_HEADERS)
    assert response.status_code in {400, 422}


def test_nul_character_in_source_is_scanned(client: TestClient) -> None:
    response = _post(client, {"source": SOURCE + "\x00"})
    assert response.status_code == 200  # type: ignore[attr-defined]
    assert len(response.json()["findings"]) == 1  # type: ignore[attr-defined]


def test_validation_error_does_not_echo_the_input(client: TestClient) -> None:
    marker = "ZQJX"
    source = marker * (MAX_SOURCE_CHARS // len(marker)) + "!"
    response = _post(client, {"source": source})
    assert response.status_code == 422  # type: ignore[attr-defined]
    assert marker not in response.text  # type: ignore[attr-defined]
    assert len(response.content) < 1_024  # type: ignore[attr-defined]
    (error,) = response.json()["detail"]  # type: ignore[attr-defined]
    assert set(error) == {"loc", "msg", "type"}
    assert error["loc"] == ["body", "source"]
    assert error["type"] == "string_too_long"


def test_validation_error_keeps_the_message_the_website_reads(client: TestClient) -> None:
    response = _post(client, {"source": "   "})
    assert response.status_code == 422  # type: ignore[attr-defined]
    (error,) = response.json()["detail"]  # type: ignore[attr-defined]
    assert "source is empty" in error["msg"]


def test_validation_errors_are_reported_up_to_a_limit(client: TestClient) -> None:
    def detail(unknown_keys: int) -> list[object]:
        body = {f"k{index}": 1 for index in range(unknown_keys)}
        response = _post(client, {"path": "A.sol", **body})
        assert response.status_code == 422  # type: ignore[attr-defined]
        return response.json()["detail"]  # type: ignore[attr-defined,no-any-return]

    assert len(detail(MAX_REPORTED_VALIDATION_ERRORS - 1)) == MAX_REPORTED_VALIDATION_ERRORS - 1
    assert len(detail(MAX_REPORTED_VALIDATION_ERRORS)) == MAX_REPORTED_VALIDATION_ERRORS
    assert len(detail(MAX_REPORTED_VALIDATION_ERRORS + 1)) == MAX_REPORTED_VALIDATION_ERRORS
    assert len(detail(5_000)) == MAX_REPORTED_VALIDATION_ERRORS


# --- What a report for pasted source says about the file -------------------------------


@pytest.mark.parametrize(
    ("file_name", "reported"),
    [
        ("Auth.sol", "Auth.sol"),
        ("Auth", "Auth.sol"),
        ("AUTH.SOL", "AUTH.SOL"),
        ("../../etc/Auth.sol", "Auth.sol"),
        ("/etc/passwd", "passwd.sol"),
        ("dir/", "dir.sol"),
        ("..", "...sol"),
        ("  spaced.sol  ", "spaced.sol"),
        ("été.sol", "été.sol"),
        ("a" * 255, "a" * 255 + ".sol"),
        ("é" * 255, "é" * 255 + ".sol"),
        ("/", "uploaded.sol"),
        ("   ", "uploaded.sol"),
    ],
)
def test_report_names_the_file_by_its_display_name(
    client: TestClient, file_name: str, reported: str
) -> None:
    response = _post(client, {"source": SOURCE, "file_name": file_name})
    assert response.status_code == 200  # type: ignore[attr-defined]
    assert [f["file_path"] for f in response.json()["findings"]] == [reported]  # type: ignore[attr-defined]


def test_report_does_not_name_a_path_on_the_server(client: TestClient) -> None:
    response = _post(client, {"source": SOURCE, "file_name": "Auth.sol"})
    assert tempfile.gettempdir() not in response.text  # type: ignore[attr-defined]
    assert "pqc-audit-" not in response.text  # type: ignore[attr-defined]


def test_file_name_is_not_used_on_disk(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Whatever the caller names the source, one fixed file name is written."""
    written: list[str] = []
    write_bytes = Path.write_bytes

    def recording(self: Path, data: bytes) -> int:
        written.append(self.name)
        return write_bytes(self, data)

    monkeypatch.setattr(Path, "write_bytes", recording)
    run_source_audit(SOURCE, file_name="../../Chosen By Caller.sol")
    assert written == ["source.sol"]


@pytest.mark.parametrize(
    "file_name",
    [
        "a\x00b.sol",
        "a\nb.sol",
        "a\rb.sol",
        "a\tb.sol",
        "a\x1b[2Jb.sol",
        "a\x7fb.sol",
        "a\u0085b.sol",
        "a​b.sol",
        "a‮b.sol",
        "a﻿b.sol",
        "a\ud800b.sol",
        "ab.sol",
        "\x00",
    ],
)
def test_run_source_audit_refuses_control_characters_in_file_name(file_name: str) -> None:
    with pytest.raises(PipelineError, match="file_name has characters"):
        run_source_audit(SOURCE, file_name=file_name)


@pytest.mark.parametrize("source", ["contract A {} \ud800", "\udfff" + SOURCE])
def test_run_source_audit_refuses_source_that_is_not_unicode_text(source: str) -> None:
    with pytest.raises(PipelineError, match="not valid Unicode text"):
        run_source_audit(source)


def test_run_source_audit_reports_the_display_name_in_full_mode() -> None:
    class Scripted:
        def complete(self, prompt: str, *, model: str) -> str:
            if prompt.startswith("You are writing migration guidance"):
                text = "Signers move to an account contract that verifies a scheme it chooses."
                return json.dumps({"migration_guidance": text})
            if is_reason_prompt(prompt):
                return reason_json(prompt)
            return json.dumps(
                {
                    "usage_category": "AUTH_SIGNER_CHECK",
                    "migration_difficulty": "MEDIUM",
                    "rationale": "Recovers an EOA signer.",
                    "migration_guidance": "Migrate to a PQ-safe verifier.",
                }
            )

    source = (REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol").read_text(encoding="utf-8")
    report = run_source_audit(source, file_name="ECDSA.sol", mode=AuditMode.FULL, client=Scripted())
    assert report.finding_count >= 1
    assert {finding.file_path for finding in report.findings} == {"ECDSA.sol"}


# --- Module layout ---------------------------------------------------------------------


def test_guards_module_does_not_import_the_pipeline_or_an_llm_sdk() -> None:
    source = (REPO_ROOT / "src" / "api" / "guards.py").read_text(encoding="utf-8")
    imported = {
        line.split()[1] for line in source.splitlines() if line.startswith(("import ", "from "))
    }
    assert imported <= {
        "__future__",
        "json",
        "re",
        "collections.abc",
        "starlette.datastructures",
        "starlette.types",
    }
