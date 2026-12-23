"""Unit tests for the thin FastAPI audit wrapper."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from api.app import create_app
from api.schemas import AuditRequest
from llm.guidance import GUIDANCE_PROMPT_OPENING
from pipeline.audit import AuditMode
from scanner.limits import (
    MAX_FILE_NAME_CHARS,
    MAX_SOURCE_CHARS,
    MAX_UNTRUSTED_FINDINGS,
    MAX_WINDOW_SIZE,
)
from schemas.audit_schema import AuditReport, UsageCategory
from tests.reason_answers import is_reason_prompt, reason_json

REPO_ROOT = Path(__file__).resolve().parents[1]
ECDSA_PATH = REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol"
ERC20_PATH = REPO_ROOT / "evals" / "golden_dataset" / "ERC20.sol"


GUIDANCE_JSON = json.dumps(
    {
        "migration_guidance": (
            "Signers move to an account contract that is asked through ERC-1271, on another scheme."
        )
    }
)


class ScriptedClient:
    """Deterministic mock LLM client for API full-mode tests."""

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []
        self.guidance_calls: list[tuple[str, str]] = []
        self.reason_calls: list[tuple[str, str]] = []

    def complete(self, prompt: str, *, model: str) -> str:
        # The guidance step and the reason step each ask once for each classified finding.
        # Their prompts are kept apart, so the scripted responses stay the classification
        # calls.
        if prompt.startswith(GUIDANCE_PROMPT_OPENING):
            self.guidance_calls.append((model, prompt))
            return GUIDANCE_JSON
        if is_reason_prompt(prompt):
            self.reason_calls.append((model, prompt))
            return reason_json(prompt)
        self.calls.append((model, prompt))
        if not self.responses:
            raise AssertionError("ScriptedClient has no responses left")
        return self.responses.pop(0)


def _valid_llm_json(**overrides: object) -> str:
    payload: dict[str, object] = {
        "usage_category": "AUTH_SIGNER_CHECK",
        "migration_difficulty": "MEDIUM",
        "rationale": "Recovers an EOA signer.",
        "migration_guidance": "Migrate to a PQ-safe verifier.",
    }
    payload.update(overrides)
    return json.dumps(payload)


# The API only answers requests addressed to a local host name.
LOCAL_URL = "http://127.0.0.1:8000"


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(), base_url=LOCAL_URL)


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_audit_path_scan_only(client: TestClient) -> None:
    response = client.post(
        "/audit",
        json={"path": str(ECDSA_PATH), "mode": "scan-only"},
    )
    assert response.status_code == 200
    report = AuditReport.model_validate(response.json())
    assert report.finding_count >= 1
    assert all(f.usage_category is UsageCategory.OTHER for f in report.findings)


def test_audit_path_control_zero_findings(client: TestClient) -> None:
    response = client.post(
        "/audit",
        json={"path": str(ERC20_PATH), "mode": "scan-only"},
    )
    assert response.status_code == 200
    report = AuditReport.model_validate(response.json())
    assert report.findings == []


def test_audit_inline_source_scan_only(client: TestClient) -> None:
    source = (
        "contract Auth {\n"
        "  function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure "
        "returns (address) {\n"
        "    return ecrecover(h, v, r, s);\n"
        "  }\n"
        "}\n"
    )
    response = client.post(
        "/audit",
        json={
            "source": source,
            "file_name": "Auth.sol",
            "mode": "scan-only",
        },
    )
    assert response.status_code == 200
    report = AuditReport.model_validate(response.json())
    assert report.finding_count == 1
    assert report.findings[0].matched_pattern == "ecrecover"
    assert report.findings[0].file_path.endswith("Auth.sol")


def test_audit_missing_path_returns_400(client: TestClient) -> None:
    response = client.post(
        "/audit",
        json={"path": str(REPO_ROOT / "nope" / "Missing.sol"), "mode": "scan-only"},
    )
    assert response.status_code == 400
    assert "does not exist" in response.json()["detail"]


def test_audit_inline_source_does_not_read_imported_local_files(
    client: TestClient, tmp_path: Path
) -> None:
    """An import in posted text must not make the server read a file it names."""
    constants = tmp_path / "Constants.sol"
    constants.write_text("address constant MODEXP = address(0x05);\n", encoding="utf-8")
    climb = "../" * 40
    source = (
        f'import "./{climb}{constants.as_posix().lstrip("/")}";\n'
        "contract A {\n"
        "    function f(bytes memory input) external view returns (bool ok) {\n"
        "        (ok, ) = MODEXP.staticcall(input);\n"
        "    }\n"
        "}\n"
    )
    by_source = client.post("/audit", json={"source": source, "mode": "scan-only"})
    assert by_source.status_code == 200
    assert by_source.json()["findings"] == []

    # The same text as a file in a project on disk does resolve the import.
    contract = tmp_path / "A.sol"
    contract.write_text(source, encoding="utf-8")
    by_path = client.post("/audit", json={"path": str(contract), "mode": "scan-only"})
    assert by_path.status_code == 200
    assert [finding["primitive_type"] for finding in by_path.json()["findings"]] == [
        "MODEXP_PRECOMPILE"
    ]


def test_audit_rejects_both_path_and_source(client: TestClient) -> None:
    response = client.post(
        "/audit",
        json={"path": str(ECDSA_PATH), "source": "contract X {}", "mode": "scan-only"},
    )
    assert response.status_code == 422


def test_audit_rejects_neither_path_nor_source(client: TestClient) -> None:
    response = client.post("/audit", json={"mode": "scan-only"})
    assert response.status_code == 422


def test_audit_rejects_empty_source(client: TestClient) -> None:
    response = client.post("/audit", json={"source": "   ", "mode": "scan-only"})
    assert response.status_code == 422


def test_audit_request_schema_round_trip() -> None:
    req = AuditRequest(mode=AuditMode.SCAN_ONLY, path="contracts/A.sol")
    restored = AuditRequest.model_validate_json(req.model_dump_json())
    assert restored == req


def test_audit_request_forbids_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        AuditRequest.model_validate({"path": "A.sol", "extra": 1})


@pytest.mark.parametrize("bad_window", [-1])
def test_audit_request_rejects_negative_window(bad_window: int) -> None:
    with pytest.raises(ValidationError):
        AuditRequest.model_validate({"path": "A.sol", "window_size": bad_window})


def test_local_preview_origin_is_allowed(client: TestClient) -> None:
    response = client.options(
        "/audit",
        headers={
            "Origin": "http://127.0.0.1:8765",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://127.0.0.1:8765"


def test_foreign_origin_is_not_allowed(client: TestClient) -> None:
    response = client.options(
        "/audit",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.headers.get("access-control-allow-origin") != "https://example.com"


def test_audit_inline_p256_source_scan_only(client: TestClient) -> None:
    source = (REPO_ROOT / "website" / "samples" / "P256.sol").read_text(encoding="utf-8")
    response = client.post(
        "/audit",
        json={"source": source, "file_name": "P256.sol", "mode": "scan-only"},
    )
    assert response.status_code == 200
    report = AuditReport.model_validate(response.json())
    assert report.finding_count == 6
    assert all(finding.primitive_type.value == "P256" for finding in report.findings)


def test_audit_full_with_injected_client() -> None:
    source = ECDSA_PATH.read_text(encoding="utf-8")
    # One scripted response per expected sink; ECDSA.sol has one ecrecover sink.
    scripted = ScriptedClient([_valid_llm_json()])
    api = TestClient(create_app(llm_client=scripted), base_url=LOCAL_URL)
    response = api.post(
        "/audit",
        json={"source": source, "file_name": "ECDSA.sol", "mode": "full"},
    )
    assert response.status_code == 200
    report = AuditReport.model_validate(response.json())
    assert report.finding_count >= 1
    assert all(f.usage_category is UsageCategory.AUTH_SIGNER_CHECK for f in report.findings)
    assert scripted.calls
    # The guidance is the guidance step's, one call for each finding.
    assert len(scripted.guidance_calls) == report.finding_count
    wrote = json.loads(GUIDANCE_JSON)["migration_guidance"]
    assert all(f.migration_guidance == wrote for f in report.findings)


def test_audit_full_returns_502_when_no_guidance_is_accepted() -> None:
    class NoGuidance(ScriptedClient):
        def complete(self, prompt: str, *, model: str) -> str:
            if prompt.startswith(GUIDANCE_PROMPT_OPENING):
                return "not json"
            return super().complete(prompt, model=model)

    source = ECDSA_PATH.read_text(encoding="utf-8")
    api = TestClient(create_app(llm_client=NoGuidance([_valid_llm_json()])), base_url=LOCAL_URL)
    response = api.post("/audit", json={"source": source, "file_name": "ECDSA.sol", "mode": "full"})
    assert response.status_code == 502
    assert "findings" not in response.json()


def test_audit_full_without_key_returns_502(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    response = client.post(
        "/audit",
        json={"path": str(ECDSA_PATH), "mode": "full"},
    )
    assert response.status_code == 502
    assert "classification failed" in response.json()["detail"]


# --- Limits on posted source ---------------------------------------------------------

_SINK_LINE = "ecrecover(h, v, r, s);\n"


def _source_of(length: int) -> str:
    """Source with one sink, padded with spaces to exactly ``length`` characters."""
    return _SINK_LINE + " " * (length - len(_SINK_LINE))


def test_audit_request_accepts_source_at_the_size_limit() -> None:
    request = AuditRequest.model_validate({"source": _source_of(MAX_SOURCE_CHARS)})
    assert request.source is not None
    assert len(request.source) == MAX_SOURCE_CHARS


@pytest.mark.parametrize("extra", [1, 1_000])
def test_audit_request_rejects_source_past_the_size_limit(extra: int) -> None:
    with pytest.raises(ValidationError, match="at most"):
        AuditRequest.model_validate({"source": _source_of(MAX_SOURCE_CHARS + extra)})


@pytest.mark.parametrize("window_size", [0, 15, MAX_WINDOW_SIZE])
def test_audit_request_accepts_window_size_within_the_limit(window_size: int) -> None:
    request = AuditRequest.model_validate({"path": "A.sol", "window_size": window_size})
    assert request.window_size == window_size


@pytest.mark.parametrize("window_size", [-1, MAX_WINDOW_SIZE + 1, 10**30, "many", None, 1.5])
def test_audit_request_rejects_window_size_outside_the_limit(window_size: object) -> None:
    with pytest.raises(ValidationError):
        AuditRequest.model_validate({"path": "A.sol", "window_size": window_size})


def test_audit_request_window_size_defaults_when_omitted() -> None:
    assert AuditRequest.model_validate({"path": "A.sol"}).window_size == 15


def test_audit_request_accepts_file_name_at_the_length_limit() -> None:
    file_name = "A" * MAX_FILE_NAME_CHARS
    request = AuditRequest.model_validate({"source": _SINK_LINE, "file_name": file_name})
    assert request.file_name == file_name


@pytest.mark.parametrize("file_name", ["", "A" * (MAX_FILE_NAME_CHARS + 1), None, 7])
def test_audit_request_rejects_bad_file_name(file_name: object) -> None:
    with pytest.raises(ValidationError):
        AuditRequest.model_validate({"source": _SINK_LINE, "file_name": file_name})


def test_audit_request_file_name_defaults_when_omitted() -> None:
    assert AuditRequest.model_validate({"source": _SINK_LINE}).file_name == "uploaded.sol"


def test_audit_request_with_limits_round_trips() -> None:
    request = AuditRequest(
        source=_source_of(MAX_SOURCE_CHARS),
        file_name="A" * MAX_FILE_NAME_CHARS,
        window_size=MAX_WINDOW_SIZE,
    )
    assert AuditRequest.model_validate_json(request.model_dump_json()) == request


def test_audit_accepts_source_at_the_size_limit(client: TestClient) -> None:
    response = client.post(
        "/audit", json={"source": _source_of(MAX_SOURCE_CHARS), "window_size": 0}
    )
    assert response.status_code == 200
    assert len(response.json()["findings"]) == 1


def test_audit_rejects_source_past_the_size_limit(client: TestClient) -> None:
    response = client.post("/audit", json={"source": _source_of(MAX_SOURCE_CHARS + 1)})
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("window_size", "status"),
    [(MAX_WINDOW_SIZE, 200), (MAX_WINDOW_SIZE + 1, 422), (-1, 422)],
)
def test_audit_window_size_limit(client: TestClient, window_size: int, status: int) -> None:
    response = client.post("/audit", json={"source": _SINK_LINE, "window_size": window_size})
    assert response.status_code == status


def test_audit_rejects_file_name_past_the_length_limit(client: TestClient) -> None:
    response = client.post(
        "/audit",
        json={"source": _SINK_LINE, "file_name": "A" * (MAX_FILE_NAME_CHARS + 1)},
    )
    assert response.status_code == 422


def test_audit_accepts_findings_at_the_limit(client: TestClient) -> None:
    response = client.post(
        "/audit", json={"source": _SINK_LINE * MAX_UNTRUSTED_FINDINGS, "window_size": 0}
    )
    assert response.status_code == 200
    assert len(response.json()["findings"]) == MAX_UNTRUSTED_FINDINGS


def test_audit_rejects_findings_past_the_limit(client: TestClient) -> None:
    response = client.post(
        "/audit",
        json={"source": _SINK_LINE * (MAX_UNTRUSTED_FINDINGS + 1), "window_size": 0},
    )
    assert response.status_code == 400
    assert "too large to report" in response.json()["detail"]


def test_audit_rejects_a_report_that_quotes_too_much_source(client: TestClient) -> None:
    line = "ecrecover(h, v, r, s); // " + "x" * 600 + "\n"
    response = client.post("/audit", json={"source": line * 100, "window_size": MAX_WINDOW_SIZE})
    assert response.status_code == 400
    assert "too large to report" in response.json()["detail"]
