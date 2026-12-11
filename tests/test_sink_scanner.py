"""Unit tests for the deterministic Solidity sink scanner."""

from __future__ import annotations

from pathlib import Path

from scanner.sink_scanner import scan_solidity_file, strip_solidity_comments


def _write_sol(tmp_path: Path, name: str, source: str) -> Path:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


def test_detects_ecrecover(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(hash, v, r, s);
    }
}
"""
    path = _write_sol(tmp_path, "Auth.sol", source)
    findings = scan_solidity_file(str(path), window_size=2)

    assert len(findings) == 1
    match = findings[0]
    assert match["matched_pattern"] == "ecrecover"
    assert match["line_number"] == 5
    assert "ecrecover(hash, v, r, s)" in match["sink_line"]
    assert match["file_path"] == str(path)
    assert "function verify" in match["context_window"]


def test_detects_ecdsa_recover(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract Permit {
    using ECDSA for bytes32;

    function recoverSigner(bytes32 digest, bytes calldata signature) external pure returns (address) {
        return ECDSA.recover(digest, signature);
    }
}
"""
    path = _write_sol(tmp_path, "Permit.sol", source)
    findings = scan_solidity_file(str(path))

    assert len(findings) == 1
    assert findings[0]["matched_pattern"] == "ECDSA."
    assert "ECDSA.recover" in findings[0]["sink_line"]


def test_detects_assembly_staticcall_precompile(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract Pairing {
    function check() external view returns (bool success) {
        assembly {
            success := staticcall(gas(), 0x08, 0x00, 0xc0, 0x00, 0x20)
        }
    }
}
"""
    path = _write_sol(tmp_path, "Pairing.sol", source)
    findings = scan_solidity_file(str(path))

    assert len(findings) == 1
    assert findings[0]["matched_pattern"] == "0x08"
    assert "staticcall(gas(), 0x08," in findings[0]["sink_line"]


def test_detects_padded_precompile_address(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract Padded {
    function run(bytes memory input) external view returns (bool ok) {
        (ok, ) = address(0x0000000000000000000000000000000000000008).staticcall(input);
    }
}
"""
    path = _write_sol(tmp_path, "Padded.sol", source)
    findings = scan_solidity_file(str(path))

    assert len(findings) == 1
    # Reported in canonical form, so one precompile has one identity in any notation.
    assert findings[0]["matched_pattern"] == "0x08"
    assert "0x0000000000000000000000000000000000000008" in str(findings[0]["sink_line"])


def test_ignores_matches_inside_comments(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract Commented {
    // This mentions ecrecover but should be ignored
    /* ECDSA.recover is also only in a block comment */
    function noop() external pure returns (uint256) {
        return 1;
    }
}
"""
    path = _write_sol(tmp_path, "Commented.sol", source)
    findings = scan_solidity_file(str(path))

    assert findings == []


def test_ignores_sink_in_block_comment_spanning_lines(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract MultiLineComment {
    /*
     * staticcall(gas(), 0x08, 0x00, 0xc0, 0x00, 0x20)
     */
    function ok() external pure returns (bool) {
        return true;
    }
}
"""
    path = _write_sol(tmp_path, "MultiLineComment.sol", source)
    assert scan_solidity_file(str(path)) == []


def test_returns_empty_for_erc20_without_crypto(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract ERC20 {
    string public name = "TestToken";
    string public symbol = "TT";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
"""
    path = _write_sol(tmp_path, "ERC20.sol", source)
    assert scan_solidity_file(str(path)) == []


def test_strip_comments_preserves_line_numbers() -> None:
    source = "uint256 x = 1; // ecrecover\nreturn x;\n"
    stripped = strip_solidity_comments(source)
    assert stripped.count("\n") == source.count("\n")
    assert "ecrecover" not in stripped
    assert stripped.splitlines()[1] == "return x;"


def test_detects_p256_library_verification_and_rip7212(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.20;

library P256 {
    function verify(bytes32 h, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) internal view returns (bool) {
        return verifySolidity(h, r, s, qx, qy);
    }

    function verifyNative(bytes32 h, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) internal view returns (bool) {
        return true;
    }

    function verifySolidity(bytes32 h, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) internal view returns (bool) {
        (bool success, bytes memory returndata) = address(0x100).staticcall(abi.encode(h, r, s, qx, qy));
        return success && returndata.length == 0x20;
    }

    function recovery(bytes32 h, uint8 v, bytes32 r, bytes32 s) internal view returns (bytes32 x, bytes32 y) {
        return (0, 0);
    }
}
"""
    path = _write_sol(tmp_path, "P256.sol", source)
    findings = scan_solidity_file(str(path))
    patterns = [str(item["matched_pattern"]) for item in findings]
    lines = {str(item["matched_pattern"]): int(item["line_number"]) for item in findings}

    assert "P256.verify" in patterns
    assert "verifyNative" in patterns
    assert "verifySolidity" in patterns
    assert "0x100" in patterns
    assert "P256.recovery" in patterns
    assert lines["P256.verify"] == 4
    assert lines["0x100"] == 13
    for item in findings:
        assert item["sink_line"]
        assert int(item["line_number"]) >= 1


def test_golden_p256_fixture_reports_verification_sinks() -> None:
    path = Path(__file__).resolve().parents[1] / "evals" / "golden_dataset" / "P256.sol"
    findings = scan_solidity_file(str(path))
    patterns = {str(item["matched_pattern"]) for item in findings}
    lines = {int(item["line_number"]) for item in findings}

    assert findings
    assert patterns & {"verifyNative", "verifySolidity", "P256.verify", "0x100", "P256.recovery"}
    assert 61 in lines or 72 in lines or 95 in lines or 102 in lines
    source_lines = path.read_text(encoding="utf-8").splitlines()
    for item in findings:
        line_number = int(item["line_number"])
        assert item["sink_line"] == source_lines[line_number - 1]


def test_p256_mentions_in_comments_and_strings_are_ignored(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.20;

library P256 {
    // function verify(bytes32 h) internal view returns (bool) {}
    /* verifyNative and address(0x100).staticcall(abi.encode(h)); */
    string constant NOTE = "verifySolidity address(0x100).staticcall";
    function helper() internal pure returns (uint256) {
        return 1;
    }
}
"""
    path = _write_sol(tmp_path, "P256Comments.sol", source)
    assert scan_solidity_file(str(path)) == []


def test_plain_verify_function_is_not_a_p256_sink(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash) external pure returns (bool) {
        return hash != bytes32(0);
    }
}
"""
    path = _write_sol(tmp_path, "AuthVerify.sol", source)
    assert scan_solidity_file(str(path)) == []


def test_detects_caller_p256_dot_usage(tmp_path: Path) -> None:
    source = """\
pragma solidity ^0.8.20;

contract Passkey {
    function check() external view returns (bool) {
        return P256.verify(bytes32(0), bytes32(0), bytes32(0), bytes32(0), bytes32(0));
    }
}
"""
    path = _write_sol(tmp_path, "Passkey.sol", source)
    findings = scan_solidity_file(str(path))
    assert len(findings) == 1
    assert findings[0]["matched_pattern"] == "P256."
    assert findings[0]["line_number"] == 5


def test_context_window_bounds(tmp_path: Path) -> None:
    lines = (
        ["pragma solidity ^0.8.0;\n", "\n"]
        + [f"// line {i}\n" for i in range(3)]
        + ["address a = ecrecover(0, 0, 0, 0);\n"]
    )
    path = _write_sol(tmp_path, "Bounds.sol", "".join(lines))
    findings = scan_solidity_file(str(path), window_size=2)

    assert len(findings) == 1
    window_lines = findings[0]["context_window"].splitlines()
    assert len(window_lines) <= 5
    assert any("ecrecover" in line for line in window_lines)
