"""Unit tests for the thin FastAPI audit wrapper."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from api.app import create_app
from api.schemas import AuditRequest
from pipeline.audit import AuditMode
from schemas.audit_schema import AuditReport, UsageCategory

REPO_ROOT = Path(__file__).resolve().parents[1]
ECDSA_PATH = REPO_ROOT / "evals" / "golden_dataset" / "ECDSA.sol"
ERC20_PATH = REPO_ROOT / "evals" / "golden_dataset" / "ERC20.sol"


class ScriptedClient:
    """Deterministic mock LLM client for API full-mode tests."""

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def complete(self, prompt: str, *, model: str) -> str:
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


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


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
    api = TestClient(create_app(llm_client=scripted))
    response = api.post(
        "/audit",
        json={"source": source, "file_name": "ECDSA.sol", "mode": "full"},
    )
    assert response.status_code == 200
    report = AuditReport.model_validate(response.json())
    assert report.finding_count >= 1
    assert all(f.usage_category is UsageCategory.AUTH_SIGNER_CHECK for f in report.findings)
    assert scripted.calls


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
