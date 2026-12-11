"""``statements`` must find what the equivalent regular expression finds."""

from __future__ import annotations

import random
import re

import pytest

from scanner import assembly_selector_calls, imports, precompile_calls
from scanner.statements import Statement, statements

_TOKENS = (
    "import ",
    "import",
    '"./A.sol"',
    "{A, B} from ",
    "contract A ",
    "contract B is A ",
    "library L",
    "interface I ",
    "address constant P = ",
    "address payable public immutable Q =",
    "uint256 constant X = ",
    "uint internal constant Y=",
    "bytes4 constant S = ",
    "bytes32 private constant T = ",
    "address(0x05)",
    "0x1626ba7e",
    "5",
    ";",
    ";",
    "{",
    "}",
    " ",
    "\n",
    "x",
    ".",
    "=",
)

# (head, stop characters, terminator, allow an empty body), as each caller uses them.
_SHAPES = {
    "import": (imports._IMPORT_HEAD, ";", ";", True),
    "imported-constant": (imports._CONSTANT_HEAD, ";{}", ";", False),
    "scope": (imports._SCOPE_HEAD, "{};", "{", True),
    "address-constant": (precompile_calls._CONSTANT_HEAD, ";{}", ";", False),
    "selector-declaration": (
        assembly_selector_calls._SOLIDITY_DECLARATION_HEAD,
        ";{}",
        ";",
        False,
    ),
}


def _random_sources(seed: int, count: int = 50) -> list[str]:
    generator = random.Random(seed)
    return [
        "".join(generator.choice(_TOKENS) for _ in range(generator.randint(0, 30)))
        for _ in range(count)
    ]


def _regex_matches(
    source: str,
    head: re.Pattern[str],
    stop_characters: str,
    terminator: str,
    allow_empty_body: bool,
) -> list[tuple[int, int, int]]:
    """``(head start, body start, terminator offset)`` by the one-expression form."""
    repeat = "*" if allow_empty_body else "+"
    pattern = re.compile(
        f"(?:{head.pattern})(?P<statement_body>[^{re.escape(stop_characters)}]{repeat})"
        f"{re.escape(terminator)}"
    )
    return [
        (match.start(), match.start("statement_body"), match.end("statement_body"))
        for match in pattern.finditer(source)
    ]


def _found(
    source: str,
    head: re.Pattern[str],
    stop_characters: str,
    terminator: str,
    allow_empty_body: bool,
) -> list[tuple[int, int, int]]:
    found = statements(
        source,
        head,
        stop_characters=stop_characters,
        terminator=terminator,
        allow_empty_body=allow_empty_body,
    )
    return [
        (statement.head.start(), statement.body_start, statement.body_end) for statement in found
    ]


@pytest.mark.parametrize("shape", sorted(_SHAPES))
@pytest.mark.parametrize("seed", range(200, 210))
def test_statements_agree_with_the_regular_expression(shape: str, seed: int) -> None:
    head, stop_characters, terminator, allow_empty_body = _SHAPES[shape]
    for source in _random_sources(seed):
        expected = _regex_matches(source, head, stop_characters, terminator, allow_empty_body)
        found = _found(source, head, stop_characters, terminator, allow_empty_body)
        assert found == expected, source


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_random_sources_do_contain_statements(shape: str) -> None:
    """The comparison above is only worth something if statements are found."""
    head, stop_characters, terminator, allow_empty_body = _SHAPES[shape]
    total = sum(
        len(_found(source, head, stop_characters, terminator, allow_empty_body))
        for seed in range(200, 210)
        for source in _random_sources(seed)
    )
    assert total >= 20


# --- Stated behaviour ---------------------------------------------------------------

_WORD = re.compile(r"\bkey\b")


def _bodies(source: str, **options: object) -> list[str]:
    settings: dict[str, object] = {
        "stop_characters": ";{}",
        "terminator": ";",
        "allow_empty_body": True,
    }
    settings.update(options)
    found = statements(source, _WORD, **settings)  # type: ignore[arg-type]
    return [source[statement.body_start : statement.body_end] for statement in found]


def test_body_runs_from_the_head_to_the_terminator() -> None:
    assert _bodies("key one; key two;") == [" one", " two"]


def test_statement_gives_the_head_match_and_offsets() -> None:
    source = "  key value;"
    (statement,) = statements(
        source, _WORD, stop_characters=";", terminator=";", allow_empty_body=True
    )
    assert isinstance(statement, Statement)
    assert statement.head.group() == "key"
    assert statement.head.start() == 2
    assert source[statement.body_start : statement.body_end] == " value"
    assert source[statement.body_end] == ";"


def test_another_stop_character_before_the_terminator_ends_the_statement() -> None:
    assert _bodies("key one { two; key three;") == [" three"]


def test_empty_body_is_kept_only_when_allowed() -> None:
    assert _bodies("key; key x;", allow_empty_body=True) == ["", " x"]
    assert _bodies("key; key x;", allow_empty_body=False) == [" x"]


def test_head_inside_an_earlier_statement_is_skipped() -> None:
    assert _bodies("key key key; key last;") == [" key key", " last"]


def test_no_terminator_gives_no_statement() -> None:
    assert _bodies("key one key two key three") == []
    assert _bodies("") == []


def test_head_after_the_last_stop_character_gives_no_statement() -> None:
    assert _bodies("key one; key two") == [" one"]


@pytest.mark.parametrize(
    ("stop_characters", "terminator"),
    [
        (";{}", ""),
        (";{}", ";;"),
        (";{}", "x"),
        ("", ";"),
        ("{}", ";"),
    ],
)
def test_terminator_must_be_one_of_the_stop_characters(
    stop_characters: str, terminator: str
) -> None:
    with pytest.raises(ValueError, match="terminator"):
        list(
            statements(
                "key;",
                _WORD,
                stop_characters=stop_characters,
                terminator=terminator,
                allow_empty_body=True,
            )
        )


@pytest.mark.parametrize("stop_characters", ["]", "^;", "-;", "\\;", "[;"])
def test_stop_characters_are_taken_literally(stop_characters: str) -> None:
    terminator = stop_characters[-1]
    source = f"key body{terminator}"
    found = list(
        statements(
            source,
            _WORD,
            stop_characters=stop_characters,
            terminator=terminator,
            allow_empty_body=True,
        )
    )
    assert len(found) == 1
    assert source[found[0].body_end] == terminator
