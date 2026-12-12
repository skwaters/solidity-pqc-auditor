"""Bracket matching: the one-pass map must agree with the direct scan."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from scanner import brackets
from scanner.brackets import (
    BracketMap,
    argument_count,
    argument_spans,
    bracket_map,
    matching_close,
    matching_open,
    receiver_before,
    scan_matching_close,
    scan_matching_open,
    scan_split_arguments,
    split_arguments,
)
from scanner.limits import MAX_CALL_SPAN, MAX_RECEIVER_CHARS

REPO_ROOT = Path(__file__).resolve().parents[1]
_ALPHABET = "()[]{},, ab\n"


def _random_text(generator: random.Random, length: int) -> str:
    return "".join(generator.choice(_ALPHABET) for _ in range(length))


def _random_texts(seed: int, count: int, low: int, high: int) -> list[str]:
    generator = random.Random(seed)
    return [_random_text(generator, generator.randint(low, high)) for _ in range(count)]


# --- The map agrees with the direct scan ------------------------------------------


@pytest.mark.parametrize("seed", range(100, 110))
def test_map_agrees_with_direct_scan_at_every_index(seed: int) -> None:
    for text in _random_texts(seed, count=40, low=0, high=40):
        mapped = BracketMap(text)
        for index in range(-1, len(text) + 1):
            assert mapped.close_of(index) == scan_matching_close(text, index), (text, index)
            assert mapped.open_of(index) == scan_matching_open(text, index), (text, index)


@pytest.mark.parametrize("seed", range(110, 120))
def test_argument_spans_agree_with_direct_split(seed: int) -> None:
    for text in _random_texts(seed, count=40, low=0, high=40):
        mapped = BracketMap(text)
        for index in range(len(text)):
            if text[index] not in "([{":
                continue
            spans = mapped.argument_spans(index)
            expected = scan_split_arguments(text, index)
            actual = None if spans is None else [text[start:end] for start, end in spans]
            assert actual == expected, (text, index)


def _assert_functions_agree_with_direct_scan(text: str) -> None:
    for index in range(len(text)):
        assert matching_close(text, index) == scan_matching_close(text, index), (text, index)
        assert matching_open(text, index) == scan_matching_open(text, index), (text, index)
        if text[index] in "([{":
            expected = scan_split_arguments(text, index)
            count = None if expected is None else len(expected)
            assert split_arguments(text, index) == expected, (text, index)
            assert argument_count(text, index) == count, (text, index)


@pytest.mark.parametrize("seed", range(120, 130))
def test_long_text_functions_agree_with_direct_scan(seed: int) -> None:
    """A text over the direct-scan length goes through the map."""
    for text in _random_texts(seed, count=4, low=600, high=3000):
        assert len(text) > brackets._DIRECT_SCAN_CHARS
        _assert_functions_agree_with_direct_scan(text)


@pytest.mark.parametrize("seed", range(130, 140))
def test_short_text_functions_agree_with_direct_scan(seed: int) -> None:
    for text in _random_texts(seed, count=30, low=0, high=60):
        _assert_functions_agree_with_direct_scan(text)


def test_random_texts_do_contain_matched_and_unmatched_brackets() -> None:
    """The comparisons above are only worth something if both cases come up."""
    matched = unmatched = 0
    for text in _random_texts(100, count=40, low=0, high=40):
        for index in range(len(text)):
            if text[index] in "([{":
                if scan_matching_close(text, index) is None:
                    unmatched += 1
                else:
                    matched += 1
    assert matched >= 20
    assert unmatched >= 20


# --- Stated behaviour ---------------------------------------------------------------


def test_any_closer_closes_the_innermost_open_bracket() -> None:
    assert BracketMap("(]").close_of(0) == 1
    assert scan_matching_close("(]", 0) == 1


@pytest.mark.parametrize("index", [-1, -100, 3, 4, 1_000])
def test_index_outside_the_text_has_no_match(index: int) -> None:
    text = "(a)"
    mapped = BracketMap(text)
    assert mapped.close_of(index) is None
    assert mapped.open_of(index) is None
    assert mapped.argument_spans(index) is None
    assert scan_matching_close(text, index) is None
    assert scan_matching_open(text, index) is None
    assert scan_split_arguments(text, index) is None
    assert matching_close(text, index) is None
    assert matching_open(text, index) is None
    assert split_arguments(text, index) is None
    assert argument_count(text, index) is None


@pytest.mark.parametrize("index", [0, 2, 4])
def test_index_that_is_not_a_bracket_has_no_match(index: int) -> None:
    text = "a(b)c"
    mapped = BracketMap(text)
    assert mapped.close_of(index) is None
    assert mapped.open_of(index) is None
    assert scan_matching_close(text, index) is None
    assert scan_matching_open(text, index) is None
    assert scan_split_arguments(text, index) is None


def test_closer_is_not_an_opener_and_opener_is_not_a_closer() -> None:
    mapped = BracketMap("(a)")
    assert mapped.close_of(2) is None
    assert mapped.open_of(0) is None
    assert mapped.close_of(0) == 2
    assert mapped.open_of(2) == 0


def test_unclosed_bracket_has_no_match() -> None:
    text = "f(a, (b)"
    assert BracketMap(text).close_of(1) is None
    assert BracketMap(text).argument_spans(1) is None
    assert argument_count(text, 1) is None
    assert split_arguments(text, 1) is None
    assert BracketMap(text).close_of(5) == 7


def test_unopened_closer_has_no_match() -> None:
    assert BracketMap("a) (b)").open_of(1) is None
    assert BracketMap("a) (b)").open_of(5) == 3


def test_empty_text() -> None:
    assert BracketMap("").close_of(0) is None
    assert matching_close("", 0) is None
    assert split_arguments("", 0) is None


def test_empty_call_counts_as_one_empty_argument() -> None:
    assert split_arguments("f()", 1) == [""]
    assert argument_count("f()", 1) == 1
    assert argument_spans("f()", 1) == [(2, 2)]


def test_nested_commas_do_not_split() -> None:
    text = "f(a, g(b, c), [d, e], {x: 1, y: 2})"
    assert split_arguments(text, 1) == ["a", " g(b, c)", " [d, e]", " {x: 1, y: 2}"]
    assert argument_count(text, 1) == 4


def test_argument_spans_give_offsets_into_the_text() -> None:
    text = "call(first, second(1, 2), third)"
    spans = argument_spans(text, 4)
    assert spans is not None
    assert [text[start:end] for start, end in spans] == ["first", " second(1, 2)", " third"]


def test_map_is_built_once_per_text() -> None:
    text = "(" + "a" * 2_000 + ")"
    assert bracket_map(text) is bracket_map(text)


def _long_text(mark: int) -> str:
    """A long text built at run time, so that two calls give two string objects."""
    return "".join(["(", "a" * 2_000, str(mark), ")"])


def test_equal_text_in_another_string_object_gets_a_correct_map() -> None:
    first, second = _long_text(1), _long_text(1)
    assert first == second and first is not second
    assert bracket_map(first).close_of(0) == len(first) - 1
    assert bracket_map(second).close_of(0) == len(second) - 1
    assert bracket_map(second).open_of(len(second) - 1) == 0


def test_text_is_compared_once_and_then_found_by_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: every lookup of an equal text used to compare the whole text."""
    compared: list[str] = []
    real = brackets._map_of_equal_text

    def counting(text: str) -> BracketMap:
        compared.append(text)
        return real(text)

    monkeypatch.setattr(brackets, "_map_of_equal_text", counting)
    first, second = _long_text(2), _long_text(2)
    for _ in range(50):
        bracket_map(first)
    assert len(compared) == 1
    for _ in range(50):
        bracket_map(second)
    assert len(compared) == 2
    assert bracket_map(first) is bracket_map(second)
    assert len(compared) == 2


def test_helpers_find_a_kept_map_by_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    compared: list[str] = []
    real = brackets._map_of_equal_text

    def counting(text: str) -> BracketMap:
        compared.append(text)
        return real(text)

    monkeypatch.setattr(brackets, "_map_of_equal_text", counting)
    text = "f(" + ", ".join(f"g({index})" for index in range(400)) + ")"
    for _ in range(20):
        assert matching_close(text, 1) == len(text) - 1
        assert matching_open(text, len(text) - 1) == 1
        assert argument_count(text, 1) == 400
        arguments = split_arguments(text, 1)
        assert arguments is not None and len(arguments) == 400
    assert len(compared) == 1


def test_only_a_few_maps_are_kept() -> None:
    texts = [_long_text(100 + index) for index in range(brackets.KEPT_MAPS + 3)]
    maps = [bracket_map(text) for text in texts]
    assert len(brackets._recent) == brackets.KEPT_MAPS
    assert brackets._map_of_equal_text.cache_info().maxsize == brackets.KEPT_MAPS
    kept = [kept_text for kept_text, _kept_map in brackets._recent]
    assert all(
        any(kept_text is text for kept_text in kept) for text in texts[-brackets.KEPT_MAPS :]
    )
    assert not any(kept_text is texts[0] for kept_text in kept)
    # A text that is no longer kept gets a new and equally correct map.
    again = bracket_map(texts[0])
    assert again is not maps[0]
    assert again.close_of(0) == len(texts[0]) - 1


def test_newest_text_is_looked_for_first() -> None:
    older, newer = _long_text(200), _long_text(201)
    bracket_map(older)
    bracket_map(newer)
    assert brackets._recent[0][0] is newer
    assert brackets._recent[1][0] is older


def test_a_kept_map_keeps_its_text_alive() -> None:
    """A text found by identity must not be freed while kept, or its id could be reused."""
    bracket_map(_long_text(300))
    kept_text, kept_map = brackets._recent[0]
    assert kept_map.close_of(0) == len(kept_text) - 1


def test_deep_nesting_does_not_exhaust_the_stack() -> None:
    depth = 200_000
    text = "(" * depth + ")" * depth
    assert matching_close(text, 0) == 2 * depth - 1
    assert matching_open(text, 2 * depth - 1) == 0
    assert matching_close(text, depth - 1) == depth
    assert argument_count(text, 0) == 1


# --- Limits ---------------------------------------------------------------------------


def _call_spanning(span: int) -> str:
    """``f(aaa...)`` whose brackets are ``span`` characters apart."""
    return "f(" + "a" * (span - 1) + ")"


def test_call_at_the_span_limit_is_split() -> None:
    text = _call_spanning(MAX_CALL_SPAN)
    assert matching_close(text, 1) == 1 + MAX_CALL_SPAN
    assert split_arguments(text, 1) == ["a" * (MAX_CALL_SPAN - 1)]


def test_call_one_past_the_span_limit_is_not_split() -> None:
    text = _call_spanning(MAX_CALL_SPAN + 1)
    assert matching_close(text, 1) == 2 + MAX_CALL_SPAN
    assert split_arguments(text, 1) is None


def test_counting_arguments_has_no_span_limit() -> None:
    text = "f(" + "a, " * MAX_CALL_SPAN + "b)"
    assert split_arguments(text, 1) is None
    assert argument_count(text, 1) == MAX_CALL_SPAN + 1


def _cast_receiver(span: int) -> str:
    """``address(xxx...)`` whose brackets are ``span`` characters apart, then a dot."""
    return "address(" + "x" * (span - 1) + ")."


def test_bracketed_receiver_at_the_limit_is_read() -> None:
    text = _cast_receiver(MAX_RECEIVER_CHARS)
    assert receiver_before(text, len(text) - 1) == text[:-1]


def test_bracketed_receiver_one_past_the_limit_is_not_read() -> None:
    text = _cast_receiver(MAX_RECEIVER_CHARS + 1)
    assert receiver_before(text, len(text) - 1) == ""


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("VERIFIER.", "VERIFIER"),
        ("address(8).", "address(8)"),
        ("(a).", "(a)"),
        ("config.VERIFIER.", ""),
        (".", ""),
        ("   .", ""),
        ("x) .", ""),
        ("IVerifier(target) .", "IVerifier(target)"),
    ],
)
def test_receiver_before(text: str, expected: str) -> None:
    assert receiver_before(text, len(text) - 1) == expected


# --- Module layout --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("module", "allowed"),
    [
        ("brackets.py", {"__future__", "re", "array", "functools", "scanner.limits"}),
        ("limits.py", {"__future__"}),
        ("statements.py", {"__future__", "re", "bisect", "collections.abc", "dataclasses"}),
    ],
)
def test_helper_modules_use_the_standard_library_and_scanner_only(
    module: str, allowed: set[str]
) -> None:
    source = (REPO_ROOT / "src" / "scanner" / module).read_text(encoding="utf-8")
    imported = {
        line.split()[1] for line in source.splitlines() if line.startswith(("import ", "from "))
    }
    assert imported <= allowed
