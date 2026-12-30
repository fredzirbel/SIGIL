"""Tests for the local reading of Sigma detection blocks."""

from itertools import product

import pytest

from sigil.detection import matches, parse_detection


def _match(field: str, expected: object, event: dict) -> bool:
    return matches(parse_detection({"sel": {field: expected}, "condition": "sel"}), event)


@pytest.mark.parametrize(
    ("condition", "truth"),
    [
        ("a or b and c", lambda a, b, c: a or (b and c)),
        ("(a or b) and c", lambda a, b, c: (a or b) and c),
        ("a and not b and c", lambda a, b, c: a and not b and c),
        ("a and (b or c)", lambda a, b, c: a and (b or c)),
        ("not (a or b)", lambda a, b, c: not (a or b)),
        ("1 of them", lambda a, b, c: a or b or c),
        ("all of them", lambda a, b, c: a and b and c),
        ("1 of a* and not c", lambda a, b, c: a and not c),
    ],
)
def test_conditions_follow_the_truth_table(condition: str, truth) -> None:
    tree = parse_detection({**{k: {k: 1} for k in "abc"}, "condition": condition})
    for values in product((0, 1), repeat=3):
        assert matches(tree, dict(zip("abc", values))) == bool(truth(*values)), values


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("typo", "typo"),
        ("a and not typo", "typo"),
        ("all of typo*", "typo*"),
        ("a or 1 of typo*", "typo*"),
        ("a and not 1 of typo*", "typo*"),
        ("a and (", "Expected"),
        (["a", "a"], "Join several conditions"),
    ],
)
def test_mistakes_in_a_condition_are_errors(condition: object, message: str) -> None:
    with pytest.raises(ValueError) as error:
        parse_detection({"a": {"x": 1}, "condition": condition})
    assert message in str(error.value)


@pytest.mark.parametrize(("field", "value"), [("x|bogus", "cat"), ("x|re", "(("), (1, "cat")])
def test_mistakes_in_a_field_are_errors(field: object, value: str) -> None:
    with pytest.raises(ValueError):
        parse_detection({"a": {field: value}, "condition": "a"})


@pytest.mark.parametrize(
    ("field", "expected", "value", "result"),
    [
        ("x", "CAT", "cat", True),
        ("x|cased", "CAT", "cat", False),
        ("x", r"*\cmd.exe", r"C:\Windows\cmd.exe", True),
        ("x", "c?t", "cart", False),
        ("x|contains|all", ["a", "b"], "ab", True),
        ("x|contains|all", ["a", "b"], "a", False),
        ("x|re", r"^\D+$", "7", False),
        ("x|re", "cat", "CAT", False),
        ("x|re|i", "cat", "CAT", True),
        ("x|cidr", "172.16.0.0/12", "172.31.1.1", True),
        ("x|cidr", "172.16.0.0/12", "172.32.1.1", False),
        ("x|cidr", "172.16.0.0/12", "no address", False),
        ("x|gt", 5, "6", True),
        ("x|gt", 5, 5, False),
        ("x|exists", True, "y", True),
        ("x|exists", False, "y", False),
        ("x", None, "y", False),
        ("x", True, "true", True),
        ("x", 443, "443", True),
        ("x", "b", ["a", "b"], True),
    ],
)
def test_values(field: str, expected: object, value: object, result: bool) -> None:
    assert _match(field, expected, {"x": value}) is result


def test_missing_and_nested_fields() -> None:
    assert _match("x", None, {})
    assert not _match("x", "y", {})
    assert _match("user.type", "Root", {"user": {"type": "Root"}})


def test_keywords_look_in_every_value() -> None:
    tree = parse_detection({"keywords": ["evil"], "condition": "keywords"})
    assert matches(tree, {"a": {"b": ["very EVIL text"]}})
    assert not matches(tree, {"evil": "fine"})


def test_what_the_tester_cannot_check_is_an_error() -> None:
    tree = parse_detection({"a": {"y": 1}, "b": {"x|fieldref": "y"}, "condition": "a or b"})
    with pytest.raises(ValueError, match="can't check"):
        matches(tree, {"x": 1, "y": 1})
