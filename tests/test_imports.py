"""Constants that a relative import brings into the scanned file."""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner import imports as imports_module
from scanner import lexer, sink_scanner
from scanner.assembly_selector_calls import find_assembly_selector_calls
from scanner.imports import (
    MAX_IMPORT_DEPTH,
    MAX_IMPORTED_FILE_BYTES,
    MAX_IMPORTED_FILES,
    ConstantDeclaration,
    ImportDirective,
    constant_declarations,
    imported_constant_source,
    imported_constants,
    parse_imports,
    render_declarations,
    resolve_relative_import,
)
from scanner.precompile_calls import find_precompile_calls
from scanner.sink_scanner import (
    prepare_source_for_scan,
    scan_solidity_file,
    strip_solidity_comments,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

MODEXP_CALL = (
    "contract A {\n"
    "    function f(bytes memory input) external view returns (bool ok) {\n"
    "        assembly {\n"
    "            ok := staticcall(gas(), MODEXP, add(input, 32), mload(input), 0, 32)\n"
    "        }\n"
    "    }\n"
    "}\n"
)


FULL_ADDRESS = "0x0000000000000000000000000000000000000005"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _parse(source: str) -> list[ImportDirective]:
    return parse_imports(prepare_source_for_scan(source), strip_solidity_comments(source))


def _visible(path: Path) -> dict[str, str]:
    source = path.read_text(encoding="utf-8")
    found = imported_constants(
        path, prepare_source_for_scan(source), strip_solidity_comments(source)
    )
    return {item.name: item.value for item in found}


def _scan(path: Path) -> list[tuple[int, str]]:
    return [
        (int(sink["line_number"]), str(sink["matched_pattern"]))
        for sink in scan_solidity_file(str(path))
    ]


# --- Parsing import statements -----------------------------------------------------


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        ('import "./A.sol";', ImportDirective(path="./A.sol")),
        ("import './A.sol';", ImportDirective(path="./A.sol")),
        ('import   "../lib/A.sol"  ;', ImportDirective(path="../lib/A.sol")),
        ('import "./A.sol" as N;', ImportDirective(path="./A.sol", namespace=True)),
        ('import * as N from "./A.sol";', ImportDirective(path="./A.sol", namespace=True)),
        ('import {X} from "./A.sol";', ImportDirective(path="./A.sol", symbols=(("X", "X"),))),
        ('import{ X} from "./A.sol";', ImportDirective(path="./A.sol", symbols=(("X", "X"),))),
        (
            'import {X, Y as Z} from "./A.sol";',
            ImportDirective(path="./A.sol", symbols=(("X", "X"), ("Y", "Z"))),
        ),
        (
            'import {\n    X,\n    Y as Z,\n} from "./A.sol";',
            ImportDirective(path="./A.sol", symbols=(("X", "X"), ("Y", "Z"))),
        ),
        ('import {} from "./A.sol";', ImportDirective(path="./A.sol", symbols=())),
        ('import "@openzeppelin/A.sol";', ImportDirective(path="@openzeppelin/A.sol")),
        (
            'import {$a, _b} from "./A.sol";',
            ImportDirective("./A.sol", (("$a", "$a"), ("_b", "_b"))),
        ),
    ],
)
def test_import_forms_are_parsed(statement: str, expected: ImportDirective) -> None:
    assert _parse(f"pragma solidity ^0.8.0;\n{statement}\ncontract A {{}}\n") == [expected]


@pytest.mark.parametrize(
    "source",
    [
        '// import "./A.sol";\ncontract A {}\n',
        '/* import "./A.sol"; */\ncontract A {}\n',
        'contract A { string s = "import \\"./A.sol\\";"; }\n',
        "contract A { function importData() external {} }\n",
        "contract A { uint256 reimport; }\n",
        "import ;\ncontract A {}\n",
        'import "";\n',
        'import "   ";\n',
        'import {X Y} from "./A.sol";\n',
        'import {X as} from "./A.sol";\n',
        'import X from "./A.sol";\n',
        'import {X} "./A.sol";\n',
        'import "./A.sol" N;\n',
        'import {X} from "./A.sol" as N;\n',
        'import "./A.sol',
        'import {X} from "./A.sol',
        "",
    ],
)
def test_text_that_is_not_an_import_is_ignored(source: str) -> None:
    assert _parse(source) == []


def test_imports_are_returned_in_source_order() -> None:
    source = 'import "./B.sol";\nimport {X} from "./A.sol";\nimport "./C.sol" as C;\n'
    assert [directive.path for directive in _parse(source)] == ["./B.sol", "./A.sol", "./C.sol"]


def test_parse_needs_sources_of_equal_length() -> None:
    source = 'import "./A.sol";\n'
    assert parse_imports(prepare_source_for_scan(source), source + " ") == []


# --- Reading constant declarations -------------------------------------------------


@pytest.mark.parametrize(
    ("declaration", "expected"),
    [
        ("uint256 constant X = 5;", ("uint256", "X", "5")),
        ("uint256 constant X=0x05;", ("uint256", "X", "0x05")),
        ("uint constant X = 5;", ("uint", "X", "5")),
        ("uint8 constant X = 0x0b;", ("uint8", "X", "0x0b")),
        ("address constant X = address(0x05);", ("address", "X", "address(0x05)")),
        (
            "address payable constant X = payable(address(5));",
            ("address payable", "X", "payable(address(5))"),
        ),
        ("address internal constant X = address(5);", ("address", "X", "address(5)")),
        ("address constant internal X = address(5);", ("address", "X", "address(5)")),
        ("uint256 public constant X = 5;", ("uint256", "X", "5")),
        ("uint256 private constant X = 5;", ("uint256", "X", "5")),
        ("address immutable X = address(5);", ("address", "X", "address(5)")),
        ("bytes4 constant X = 0x1626ba7e;", ("bytes4", "X", "0x1626ba7e")),
        ("bytes32 constant X = (\n    0x16\n);", ("bytes32", "X", "( 0x16 )")),
        ("uint256   constant   X   =   5 ;", ("uint256", "X", "5")),
    ],
)
def test_constant_declarations_are_read(declaration: str, expected: tuple[str, str, str]) -> None:
    found = constant_declarations(prepare_source_for_scan(declaration + "\n"))
    assert [(item.type_name, item.name, item.value, item.scope) for item in found] == [
        (*expected, None)
    ]


@pytest.mark.parametrize(
    "declaration",
    [
        "uint256 X = 5;",
        "uint256 public X = 5;",
        "address X;",
        "uint256 constant X;",
        'string constant X = "5";',
        "bytes constant X = hex'05';",
        "bool constant X = true;",
        "int256 constant X = 5;",
        "// uint256 constant X = 5;",
        "/* uint256 constant X = 5; */",
        "function f() pure returns (uint256) { uint256 X = 5; return X; }",
        "myuint256 constant X = 5;",
        "s.uint256 constant X = 5;",
    ],
)
def test_other_declarations_are_not_constants(declaration: str) -> None:
    assert constant_declarations(prepare_source_for_scan(declaration + "\n")) == []


def test_constant_scope_is_the_enclosing_contract_or_library() -> None:
    source = (
        "uint256 constant TOP = 1;\n"
        "contract Base { uint256 internal constant IN_BASE = 2; }\n"
        "abstract contract Mid is Base { address constant IN_MID = address(3); }\n"
        "library Lib { uint256 constant IN_LIB = 4; }\n"
        "interface Api { }\n"
        "uint256 constant BOTTOM = 5;\n"
    )
    found = constant_declarations(prepare_source_for_scan(source))
    assert [(item.name, item.scope) for item in found] == [
        ("TOP", None),
        ("IN_BASE", "Base"),
        ("IN_MID", "Mid"),
        ("IN_LIB", "Lib"),
        ("BOTTOM", None),
    ]


def test_render_declarations_writes_statements_the_finders_can_read() -> None:
    declarations = [
        ConstantDeclaration("uint256", "A", "5"),
        ConstantDeclaration("address payable", "B", "payable(address(6))", scope="Base"),
        ConstantDeclaration("bytes4", "C", "0x1626ba7e"),
    ]
    text = render_declarations(declarations)
    assert text == (
        "uint256 constant A = 5;\n"
        "address payable constant B = payable(address(6));\n"
        "bytes4 constant C = 0x1626ba7e;\n"
    )
    assert [(item.type_name, item.name, item.value) for item in constant_declarations(text)] == [
        ("uint256", "A", "5"),
        ("address payable", "B", "payable(address(6))"),
        ("bytes4", "C", "0x1626ba7e"),
    ]
    assert render_declarations([]) == ""


# --- Resolving an import path ------------------------------------------------------


def test_relative_paths_resolve_to_existing_files(tmp_path: Path) -> None:
    _write(tmp_path, {"src/lib/A.sol": "", "src/B.sol": "", "src/lib/deep/C.sol": ""})
    importing = tmp_path / "src" / "lib" / "A.sol"
    assert resolve_relative_import(importing, "../B.sol") == tmp_path / "src" / "B.sol"
    assert resolve_relative_import(importing, "./deep/C.sol") == tmp_path / "src/lib/deep/C.sol"
    assert resolve_relative_import(importing, "./deep/../A.sol") == importing


@pytest.mark.parametrize(
    "import_path",
    [
        "A.sol",
        "lib/A.sol",
        "@openzeppelin/contracts/A.sol",
        "seaport-types/src/lib/A.sol",
        "/etc/A.sol",
        "./Missing.sol",
        "../Missing.sol",
        "./deep",
        ".",
        "",
    ],
)
def test_other_paths_do_not_resolve(tmp_path: Path, import_path: str) -> None:
    _write(tmp_path, {"A.sol": "", "lib/A.sol": "", "deep/C.sol": "", "Scanned.sol": ""})
    assert resolve_relative_import(tmp_path / "Scanned.sol", import_path) is None


# --- Which constants an import makes visible ---------------------------------------


def test_plain_import_makes_every_constant_visible(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "uint256 constant MODEXP = 5;\nuint256 constant G1ADD = 0x0b;\n",
            "A.sol": 'import "./Constants.sol";\ncontract A {}\n',
        },
    )
    assert _visible(tmp_path / "A.sol") == {"MODEXP": "5", "G1ADD": "0x0b"}


def test_named_import_makes_only_the_listed_names_visible(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "uint256 constant MODEXP = 5;\nuint256 constant G1ADD = 0x0b;\n",
            "A.sol": 'import {G1ADD} from "./Constants.sol";\ncontract A {}\n',
        },
    )
    assert _visible(tmp_path / "A.sol") == {"G1ADD": "0x0b"}


def test_alias_gives_the_constant_its_local_name(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "uint256 constant MODEXP = 5;\n",
            "A.sol": 'import {MODEXP as BIG_MOD_EXP} from "./Constants.sol";\ncontract A {}\n',
        },
    )
    assert _visible(tmp_path / "A.sol") == {"BIG_MOD_EXP": "5"}


@pytest.mark.parametrize(
    "middle",
    [
        'import {MODEXP} from "./Constants.sol";\n',
        'import "./Constants.sol";\n',
        'import {MODEXP as M} from "./Constants.sol";\nuint256 constant OTHER = 1;\n',
    ],
)
def test_a_name_is_followed_through_a_second_file(tmp_path: Path, middle: str) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "address constant MODEXP = address(5);\n",
            "utils/Middle.sol": middle.replace("./Constants.sol", "../Constants.sol"),
            "A.sol": 'import "./utils/Middle.sol";\ncontract A {}\n',
        },
    )
    visible = _visible(tmp_path / "A.sol")
    assert "address(5)" in visible.values()


def test_a_named_import_is_followed_through_a_named_re_export(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "utils/secp256r1.sol": f"address constant MODEXP = {FULL_ADDRESS};\n",
            "utils/ECDSA.sol": 'import {MODEXP} from "./secp256r1.sol";\nlibrary ECDSA {}\n',
            "A.sol": 'import {ECDSA, MODEXP} from "./utils/ECDSA.sol";\ncontract A {}\n',
        },
    )
    assert _visible(tmp_path / "A.sol") == {"MODEXP": "0x0000000000000000000000000000000000000005"}


def test_a_name_the_middle_file_did_not_import_is_not_visible(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "uint256 constant MODEXP = 5;\nuint256 constant G1ADD = 0x0b;\n",
            "Middle.sol": 'import {G1ADD} from "./Constants.sol";\n',
            "A.sol": 'import {MODEXP} from "./Middle.sol";\ncontract A {}\n',
        },
    )
    assert _visible(tmp_path / "A.sol") == {}


def test_constants_of_an_imported_contract_are_visible(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Base.sol": (
                "contract Base { address internal constant MODEXP = address(5); }\n"
                "contract Other { address internal constant PAIRING = address(8); }\n"
            ),
            "A.sol": 'import {Base} from "./Base.sol";\ncontract A is Base {}\n',
            "B.sol": 'import "./Base.sol";\ncontract B is Base, Other {}\n',
            "C.sol": 'import {Base as Parent} from "./Base.sol";\ncontract C is Parent {}\n',
            "D.sol": 'import {Parent} from "./C.sol";\ncontract D is Parent {}\n',
        },
    )
    assert _visible(tmp_path / "A.sol") == {"MODEXP": "address(5)"}
    assert _visible(tmp_path / "B.sol") == {"MODEXP": "address(5)", "PAIRING": "address(8)"}
    assert _visible(tmp_path / "C.sol") == {"MODEXP": "address(5)"}
    assert _visible(tmp_path / "D.sol") == {"MODEXP": "address(5)"}


@pytest.mark.parametrize(
    "statement",
    [
        'import * as Constants from "./Constants.sol";',
        'import "./Constants.sol" as Constants;',
        'import "Constants.sol";',
        'import "lib/Constants.sol";',
        'import {MODEXP} from "project/Constants.sol";',
        'import "./Missing.sol";',
        'import {MODEXP} from "./Missing.sol";',
        'import {OTHER} from "./Constants.sol";',
        'import {} from "./Constants.sol";',
        '// import "./Constants.sol";',
    ],
)
def test_imports_that_make_nothing_visible(tmp_path: Path, statement: str) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "uint256 constant MODEXP = 5;\n",
            "lib/Constants.sol": "uint256 constant MODEXP = 5;\n",
            "A.sol": f"{statement}\ncontract A {{}}\n",
        },
    )
    assert _visible(tmp_path / "A.sol") == {}


def test_an_import_cycle_ends(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "A.sol": 'import "./B.sol";\nuint256 constant IN_A = 1;\ncontract A {}\n',
            "B.sol": 'import "./C.sol";\nuint256 constant IN_B = 5;\n',
            "C.sol": (
                'import "./A.sol";\nimport "./B.sol";\nimport "./C.sol";\n'
                "uint256 constant IN_C = 6;\n"
            ),
        },
    )
    assert _visible(tmp_path / "A.sol") == {"IN_B": "5", "IN_C": "6"}
    assert _visible(tmp_path / "B.sol") == {"IN_C": "6", "IN_A": "1"}


def test_a_file_that_imports_itself_gains_nothing(tmp_path: Path) -> None:
    _write(tmp_path, {"A.sol": 'import "./A.sol";\nuint256 constant MODEXP = 5;\n'})
    assert _visible(tmp_path / "A.sol") == {}


def test_a_file_reached_twice_is_listed_once(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "uint256 constant MODEXP = 5;\n",
            "Left.sol": 'import "./Constants.sol";\n',
            "Right.sol": 'import "./Constants.sol";\n',
            "A.sol": 'import "./Left.sol";\nimport "./Right.sol";\nimport "./Constants.sol";\n',
        },
    )
    source = (tmp_path / "A.sol").read_text(encoding="utf-8")
    found = imported_constants(tmp_path / "A.sol", prepare_source_for_scan(source), source)
    assert found == [ConstantDeclaration("uint256", "MODEXP", "5")]


def _chain(root: Path, length: int) -> None:
    """``A.sol`` imports ``F1.sol``, which imports ``F2.sol``, up to ``F<length>.sol``."""
    files = {"A.sol": 'import "./F1.sol";\ncontract A {}\n'}
    for index in range(1, length + 1):
        following = f'import "./F{index + 1}.sol";\n' if index < length else ""
        files[f"F{index}.sol"] = f"{following}uint256 constant AT_{index} = {index};\n"
    _write(root, files)


def test_the_search_stops_at_the_depth_limit(tmp_path: Path) -> None:
    _chain(tmp_path, MAX_IMPORT_DEPTH + 3)
    visible = _visible(tmp_path / "A.sol")
    assert set(visible) == {f"AT_{index}" for index in range(1, MAX_IMPORT_DEPTH + 1)}


def test_the_search_stops_at_the_file_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"A.sol": "".join(f'import "./C{index}.sol";\n' for index in range(6))}
    for index in range(6):
        files[f"C{index}.sol"] = f"uint256 constant AT_{index} = {index};\n"
    _write(tmp_path, files)
    assert len(_visible(tmp_path / "A.sol")) == 6
    monkeypatch.setattr(imports_module, "MAX_IMPORTED_FILES", 4)
    assert set(_visible(tmp_path / "A.sol")) == {"AT_0", "AT_1", "AT_2", "AT_3"}


def test_limits_are_positive_and_bounded() -> None:
    assert 1 <= MAX_IMPORT_DEPTH <= 32
    assert 1 <= MAX_IMPORTED_FILES <= 1024
    assert 100_000 <= MAX_IMPORTED_FILE_BYTES <= 10_000_000


def test_an_import_at_the_size_limit_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    constants = "uint256 constant MODEXP = 5;\n"
    monkeypatch.setattr(imports_module, "MAX_IMPORTED_FILE_BYTES", len(constants))
    _write(tmp_path, {"C.sol": constants, "A.sol": 'import "./C.sol";\n' + MODEXP_CALL})
    assert _visible(tmp_path / "A.sol") == {"MODEXP": "5"}
    assert _scan(tmp_path / "A.sol") == [(5, "0x05")]


def test_an_import_over_the_size_limit_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    constants = "uint256 constant MODEXP = 5;\n"
    monkeypatch.setattr(imports_module, "MAX_IMPORTED_FILE_BYTES", len(constants) - 1)
    _write(
        tmp_path,
        {
            "C.sol": constants,
            "Small.sol": "uint256 constant X = 6;\n",
            "A.sol": 'import "./C.sol";\nimport "./Small.sol";\n' + MODEXP_CALL,
        },
    )
    assert _visible(tmp_path / "A.sol") == {"X": "6"}
    assert _scan(tmp_path / "A.sol") == []


@pytest.mark.parametrize("name", ["C.txt", "C", "C.sol.bak", "C.json", ".env"])
def test_an_import_that_is_not_a_sol_file_is_not_read(tmp_path: Path, name: str) -> None:
    _write(
        tmp_path,
        {name: "uint256 constant MODEXP = 5;\n", "A.sol": f'import "./{name}";\n' + MODEXP_CALL},
    )
    assert resolve_relative_import(tmp_path / "A.sol", f"./{name}") is None
    assert _visible(tmp_path / "A.sol") == {}
    assert _scan(tmp_path / "A.sol") == []


# --- Turning the rule off ----------------------------------------------------------


def test_scan_can_be_told_not_to_follow_imports(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {"C.sol": "uint256 constant MODEXP = 5;\n", "A.sol": 'import "./C.sol";\n' + MODEXP_CALL},
    )
    path = str(tmp_path / "A.sol")
    assert [sink["matched_pattern"] for sink in scan_solidity_file(path)] == ["0x05"]
    assert scan_solidity_file(path, follow_imports=True) == scan_solidity_file(path)
    assert scan_solidity_file(path, follow_imports=False) == []


def test_scan_without_imports_does_not_open_other_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(
        tmp_path,
        {"C.sol": "uint256 constant MODEXP = 5;\n", "A.sol": 'import "./C.sol";\n' + MODEXP_CALL},
    )

    def fail(*args: object, **kwargs: object) -> str:
        raise AssertionError("imports must not be read")

    monkeypatch.setattr(sink_scanner, "imported_constant_source", fail)
    assert scan_solidity_file(str(tmp_path / "A.sol"), follow_imports=False) == []


def test_follow_imports_is_keyword_only(tmp_path: Path) -> None:
    _write(tmp_path, {"A.sol": MODEXP_CALL})
    with pytest.raises(TypeError):
        scan_solidity_file(str(tmp_path / "A.sol"), 15, False)  # type: ignore[misc]


def test_an_unreadable_import_is_skipped(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Good.sol": "uint256 constant MODEXP = 5;\n",
            "A.sol": 'import "./Bad.sol";\nimport "./Good.sol";\ncontract A {}\n',
        },
    )
    (tmp_path / "Bad.sol").write_bytes(b"\xff\xfe\x00uint256 constant X = 6;")
    assert _visible(tmp_path / "A.sol") == {"MODEXP": "5"}


def test_imported_constant_source_is_empty_without_imports(tmp_path: Path) -> None:
    _write(tmp_path, {"A.sol": "uint256 constant MODEXP = 5;\ncontract A {}\n"})
    source = (tmp_path / "A.sol").read_text(encoding="utf-8")
    assert imported_constant_source(tmp_path / "A.sol", source, source) == ""


def test_a_relative_scanned_path_works(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(
        tmp_path,
        {"lib/C.sol": "uint256 constant MODEXP = 5;\n", "src/A.sol": 'import "../lib/C.sol";\n'},
    )
    monkeypatch.chdir(tmp_path)
    assert _visible(Path("src/A.sol")) == {"MODEXP": "5"}


# --- Scanning a file whose constants are imported ----------------------------------


@pytest.mark.parametrize(
    ("constants", "statement", "pattern"),
    [
        ("uint256 constant MODEXP = 5;", 'import "./Constants.sol";', "0x05"),
        ("uint256 constant MODEXP=0x05;", 'import{ MODEXP} from "./Constants.sol";', "0x05"),
        (
            "address constant MODEXP = address(0x05);",
            'import {MODEXP} from "./Constants.sol";',
            "0x05",
        ),
        (
            "address constant MODEXP = 0x0000000000000000000000000000000000000005;",
            'import "./Constants.sol";',
            "0x05",
        ),
        (
            "uint256 constant PAIRING = 8;",
            'import {PAIRING as MODEXP} from "./Constants.sol";',
            "0x08",
        ),
        ("uint256 constant MODEXP = 0x0f;", 'import "./Constants.sol";', "0x0f"),
        ("uint256 constant MODEXP = 0x100;", 'import "./Constants.sol";', "0x100"),
        ("uint256 constant MODEXP = 0x1;", 'import "./Constants.sol";', "0x01"),
        (
            "contract Base { address internal constant MODEXP = address(5); }",
            'import {Base} from "./Constants.sol";',
            "0x05",
        ),
    ],
)
def test_call_through_an_imported_constant_is_reported(
    tmp_path: Path, constants: str, statement: str, pattern: str
) -> None:
    _write(tmp_path, {"Constants.sol": constants + "\n", "A.sol": statement + "\n" + MODEXP_CALL})
    assert _scan(tmp_path / "A.sol") == [(5, pattern)]
    (tmp_path / "Constants.sol").unlink()
    assert _scan(tmp_path / "A.sol") == []


def test_solidity_call_through_an_imported_constant_is_reported(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": "address constant P256_VERIFY = address(0x100);\n",
            "A.sol": (
                'import {P256_VERIFY} from "./Constants.sol";\n'
                "contract A {\n"
                "    function f(bytes memory input) external view returns (bool ok) {\n"
                "        (ok, ) = P256_VERIFY.staticcall(input);\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    assert _scan(tmp_path / "A.sol") == [(4, "0x100")]


@pytest.mark.parametrize(
    "constants",
    [
        "uint256 constant MODEXP = 4;",
        "uint256 constant MODEXP = 0x02;",
        "uint256 constant MODEXP = 0x12;",
        "uint256 constant OTHER = 5;",
        "uint256 MODEXP = 5;",
        "uint256 constant MODEXP = OTHER;\nuint256 constant OTHER = 5;",
        "uint256 constant MODEXP = 5;\nuint256 constant MODEXP = 6;",
        "function MODEXP() pure returns (uint256) { return 5; }",
    ],
)
def test_imported_value_that_is_not_a_tracked_precompile_is_not_reported(
    tmp_path: Path, constants: str
) -> None:
    _write(
        tmp_path,
        {"Constants.sol": constants + "\n", "A.sol": 'import "./Constants.sol";\n' + MODEXP_CALL},
    )
    assert _scan(tmp_path / "A.sol") == []


def test_a_local_constant_takes_precedence_over_an_imported_one(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Tracked.sol": "uint256 constant MODEXP = 5;\n",
            "Untracked.sol": "uint256 constant MODEXP = 4;\n",
            "LocalWins.sol": (
                'import "./Tracked.sol";\nuint256 constant MODEXP = 4;\n' + MODEXP_CALL
            ),
            "LocalTracked.sol": (
                'import "./Untracked.sol";\nuint256 constant MODEXP = 5;\n' + MODEXP_CALL
            ),
            "LocalUnresolved.sol": (
                'import "./Tracked.sol";\nuint256 constant MODEXP = SOMETHING_ELSE;\n' + MODEXP_CALL
            ),
        },
    )
    assert _scan(tmp_path / "LocalWins.sol") == []
    assert _scan(tmp_path / "LocalTracked.sol") == [(6, "0x05")]
    assert _scan(tmp_path / "LocalUnresolved.sol") == []


def test_two_imports_that_disagree_leave_the_name_unresolved(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "One.sol": "uint256 constant MODEXP = 5;\n",
            "Two.sol": "uint256 constant MODEXP = 6;\n",
            "Same.sol": "uint256 constant MODEXP = 0x05;\n",
            "Disagree.sol": 'import "./One.sol";\nimport "./Two.sol";\n' + MODEXP_CALL,
            "Agree.sol": 'import "./One.sol";\nimport "./Same.sol";\n' + MODEXP_CALL,
        },
    )
    assert _scan(tmp_path / "Disagree.sol") == []
    assert _scan(tmp_path / "Agree.sol") == [(6, "0x05")]


def test_findings_cite_the_scanned_file_only(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "Constants.sol": (
                "uint256 constant MODEXP = 5;\n"
                "contract Helper {\n"
                "    function g(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure {\n"
                "        ecrecover(h, v, r, s);\n"
                "    }\n"
                "}\n"
            ),
            "A.sol": 'import "./Constants.sol";\n' + MODEXP_CALL,
        },
    )
    sinks = scan_solidity_file(str(tmp_path / "A.sol"))
    assert [(sink["line_number"], sink["matched_pattern"]) for sink in sinks] == [(5, "0x05")]
    assert {sink["file_path"] for sink in sinks} == {str(tmp_path / "A.sol")}
    assert "MODEXP" in str(sinks[0]["sink_line"])
    assert "ecrecover" not in str(sinks[0]["context_window"])


SELECTOR_CALL = (
    "contract A {\n"
    "    function f(address signer, uint256 length) external view returns (bool ok) {\n"
    "        assembly {\n"
    "            let ptr := mload(0x40)\n"
    "            mstore(ptr, SELECTOR)\n"
    "            ok := staticcall(gas(), signer, INPUT, length, 0, 32)\n"
    "        }\n"
    "    }\n"
    "}\n"
)


@pytest.mark.parametrize(
    ("constants", "input_pointer", "pattern"),
    [
        ("bytes4 constant SELECTOR = 0x1626ba7e;", "ptr", "isValidSignature"),
        (
            "bytes32 constant SELECTOR = (\n"
            "    0x1626ba7e00000000000000000000000000000000000000000000000000000000\n);",
            "ptr",
            "isValidSignature",
        ),
        ("uint256 constant SELECTOR = 0x1626ba7e;", "add(ptr, 0x1c)", "isValidSignature"),
        ("uint32 constant SELECTOR = 0xd505accf;", "add(ptr, 28)", "permit"),
        ("bytes4 constant SELECTOR = 0x2b67b570;", "ptr", "Permit2."),
        ("bytes4 constant SELECTOR = bytes4(0x7ac2ff7b);", "ptr", "ERC721.permit"),
    ],
)
def test_selector_from_an_imported_constant_is_reported(
    tmp_path: Path, constants: str, input_pointer: str, pattern: str
) -> None:
    body = SELECTOR_CALL.replace("INPUT", input_pointer)
    _write(
        tmp_path,
        {
            "Constants.sol": constants + "\n",
            "A.sol": 'import {SELECTOR} from "./Constants.sol";\n' + body,
        },
    )
    assert _scan(tmp_path / "A.sol") == [(7, pattern)]
    (tmp_path / "Constants.sol").unlink()
    assert _scan(tmp_path / "A.sol") == []


@pytest.mark.parametrize(
    ("constants", "input_pointer"),
    [
        # Right-aligned value with the input at the pointer, and the reverse.
        ("uint256 constant SELECTOR = 0x1626ba7e;", "ptr"),
        ("bytes4 constant SELECTOR = 0x1626ba7e;", "add(ptr, 0x1c)"),
        # A selector the scanner does not track.
        ("bytes4 constant SELECTOR = 0xa9059cbb;", "ptr"),
        # Not a constant.
        ("bytes4 SELECTOR = 0x1626ba7e;", "ptr"),
        # Two declarations that disagree.
        ("bytes4 constant SELECTOR = 0x1626ba7e;\nuint256 constant SELECTOR = 0x1626ba7e;", "ptr"),
    ],
)
def test_imported_selector_that_does_not_line_up_is_not_reported(
    tmp_path: Path, constants: str, input_pointer: str
) -> None:
    body = SELECTOR_CALL.replace("INPUT", input_pointer)
    _write(
        tmp_path,
        {"Constants.sol": constants + "\n", "A.sol": 'import "./Constants.sol";\n' + body},
    )
    assert _scan(tmp_path / "A.sol") == []


def test_a_local_selector_takes_precedence_over_an_imported_one(tmp_path: Path) -> None:
    body = SELECTOR_CALL.replace("INPUT", "ptr")
    _write(
        tmp_path,
        {
            "Constants.sol": "bytes4 constant SELECTOR = 0x1626ba7e;\n",
            "A.sol": ('import "./Constants.sol";\nbytes4 constant SELECTOR = 0xa9059cbb;\n' + body),
        },
    )
    assert _scan(tmp_path / "A.sol") == []


def test_finders_ignore_imported_text_when_none_is_given() -> None:
    prepared = prepare_source_for_scan(MODEXP_CALL)
    assert find_precompile_calls(prepared) == []
    assert find_precompile_calls(prepared, "") == []
    assert find_precompile_calls(prepared, "uint256 constant MODEXP = 5;\n") == [(3, "0x05")]
    assert find_precompile_calls(prepared, "uint256 constant OTHER = 5;\n") == []
    selector = prepare_source_for_scan(SELECTOR_CALL.replace("INPUT", "ptr"))
    assert find_assembly_selector_calls(selector) == []
    assert find_assembly_selector_calls(selector, "bytes4 constant SELECTOR = 0x1626ba7e;\n") == [
        (5, "isValidSignature")
    ]


def test_a_file_without_imports_scans_as_before(tmp_path: Path) -> None:
    source = "uint256 constant MODEXP = 5;\n" + MODEXP_CALL
    _write(tmp_path, {"A.sol": source})
    assert _scan(tmp_path / "A.sol") == [(5, "0x05")]


# --- Module layout -----------------------------------------------------------------


def test_source_preparation_is_still_importable_from_the_scanner_module() -> None:
    assert sink_scanner.prepare_source_for_scan is lexer.prepare_source_for_scan
    assert sink_scanner.strip_solidity_comments is lexer.strip_solidity_comments
    assert sink_scanner.mask_string_literals is lexer.mask_string_literals


def test_imports_module_uses_the_standard_library_and_scanner_only() -> None:
    source = (REPO_ROOT / "src" / "scanner" / "imports.py").read_text(encoding="utf-8")
    imported = [
        line.split()[1] for line in source.splitlines() if line.startswith(("import ", "from "))
    ]
    assert set(imported) <= {
        "__future__",
        "bisect",
        "collections.abc",
        "os",
        "typing",
        "re",
        "dataclasses",
        "pathlib",
        "scanner.brackets",
        "scanner.lexer",
        "scanner.statements",
    }
