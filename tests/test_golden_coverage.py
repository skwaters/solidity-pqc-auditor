"""Golden fixtures cover SignatureChecker, RSA, pairing, BLS, and modexp."""

from __future__ import annotations

from pathlib import Path

from evals.run_eval import run_golden_eval

from scanner.sink_scanner import scan_solidity_file

GOLDEN = Path(__file__).resolve().parents[1] / "evals" / "golden_dataset"


def _lines_for(file_name: str, pattern: str) -> list[int]:
    sinks = scan_solidity_file(str(GOLDEN / file_name))
    return [int(sink["line_number"]) for sink in sinks if sink["matched_pattern"] == pattern]


def test_signature_checker_ignores_strings_and_comments() -> None:
    source = (GOLDEN / "SignatureChecker.sol").read_text(encoding="utf-8").splitlines()
    sinks = scan_solidity_file(str(GOLDEN / "SignatureChecker.sol"))
    assert [sink["matched_pattern"] for sink in sinks] == ["SignatureChecker."]
    line = source[int(sinks[0]["line_number"]) - 1]
    assert "SignatureChecker.isValidSignatureNow" in line
    assert not line.strip().startswith('return "')
    ignored = [
        index + 1
        for index, text in enumerate(source)
        if "SignatureChecker.isValidSignatureNow" in text and "return SignatureChecker" not in text
    ]
    assert ignored
    assert set(ignored).isdisjoint({int(sink["line_number"]) for sink in sinks})


def test_rsa_ignores_string_literal() -> None:
    source = (GOLDEN / "RSA.sol").read_text(encoding="utf-8").splitlines()
    sinks = scan_solidity_file(str(GOLDEN / "RSA.sol"))
    assert any(sink["matched_pattern"] == "RSA." for sink in sinks)
    string_lines = {index + 1 for index, text in enumerate(source) if '"RSA.pkcs1Sha256"' in text}
    assert string_lines
    assert string_lines.isdisjoint({int(sink["line_number"]) for sink in sinks})


def test_pairing_bls_and_modexp_patterns_are_detected() -> None:
    assert set(_lines_for("Groth16Verifier.sol", "0x06"))
    assert set(_lines_for("Groth16Verifier.sol", "0x07"))
    assert set(_lines_for("Groth16Verifier.sol", "0x08"))
    assert set(_lines_for("BLS12Verifier.sol", "0x0b"))
    assert set(_lines_for("BLS12Verifier.sol", "0x10"))
    assert set(_lines_for("Modexp.sol", "0x05"))


def test_precompile_strings_are_not_findings() -> None:
    for file_name, needle in (
        ("Groth16Verifier.sol", '"staticcall 0x08"'),
        ("BLS12Verifier.sol", '"staticcall 0x0b"'),
        ("Modexp.sol", '"staticcall 0x05"'),
    ):
        source = (GOLDEN / file_name).read_text(encoding="utf-8").splitlines()
        string_lines = {index + 1 for index, text in enumerate(source) if needle in text}
        found = {int(sink["line_number"]) for sink in scan_solidity_file(str(GOLDEN / file_name))}
        assert string_lines
        assert string_lines.isdisjoint(found)


def test_golden_eval_includes_new_fixtures() -> None:
    metrics = run_golden_eval()
    names = {item.file_name for item in metrics.files}
    assert names >= {
        "SignatureChecker.sol",
        "RSA.sol",
        "Groth16Verifier.sol",
        "BLS12Verifier.sol",
        "Modexp.sol",
    }
    assert metrics.deterministic_sink_recall == 1.0
    assert metrics.control_false_positive_rate == 0.0
    assert metrics.citation_line_number_accuracy == 1.0


def test_erc20_permit_ignores_strings_and_comments() -> None:
    source = (GOLDEN / "ERC20Permit.sol").read_text(encoding="utf-8").splitlines()
    sinks = scan_solidity_file(str(GOLDEN / "ERC20Permit.sol"))
    assert [sink["matched_pattern"] for sink in sinks] == ["ECDSA."]
    line = source[int(sinks[0]["line_number"]) - 1]
    assert "ECDSA.recover" in line
    assert "return ECDSA.recover" in line
    ignored = [
        index + 1
        for index, text in enumerate(source)
        if "ECDSA.recover" in text and "return ECDSA.recover" not in text
    ]
    assert ignored
    assert set(ignored).isdisjoint({int(sink["line_number"]) for sink in sinks})


def test_compatibility_fallback_handler_ignores_strings_and_comments() -> None:
    source = (GOLDEN / "CompatibilityFallbackHandler.sol").read_text(encoding="utf-8").splitlines()
    sinks = scan_solidity_file(str(GOLDEN / "CompatibilityFallbackHandler.sol"))
    assert [sink["matched_pattern"] for sink in sinks] == ["ecrecover"]
    line = source[int(sinks[0]["line_number"]) - 1]
    assert "ecrecover(" in line
    call_line = int(sinks[0]["line_number"])
    ignored = [
        index + 1
        for index, text in enumerate(source)
        if "ecrecover" in text and index + 1 != call_line
    ]
    assert ignored
    assert set(ignored).isdisjoint({int(sink["line_number"]) for sink in sinks})


def test_golden_eval_includes_permit_and_fallback_handler() -> None:
    metrics = run_golden_eval()
    names = {item.file_name for item in metrics.files}
    assert names >= {"ERC20Permit.sol", "CompatibilityFallbackHandler.sol"}
    assert metrics.deterministic_sink_recall == 1.0
    assert metrics.control_false_positive_rate == 0.0
    assert metrics.citation_line_number_accuracy == 1.0
