"""Read a Sigma detection block with pySigma and match it against events.

pySigma, the library that also writes the queries, parses the conditions and
modifiers. So a local test and a converted query read a rule in the same way.
"""

from __future__ import annotations

import ipaddress
import operator
import re
from collections.abc import Iterator

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionSelector,
    ConditionValueExpression,
)
from sigma.exceptions import SigmaError
from sigma.rule import SigmaDetections
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

_COMPARE = {
    CompareOperators.LT: operator.lt,
    CompareOperators.LTE: operator.le,
    CompareOperators.GT: operator.gt,
    CompareOperators.GTE: operator.ge,
}


def parse_detection(detection: dict) -> object:
    """Turn a detection block into pySigma's tree of AND, OR, NOT and field checks.

    Raises:
        ValueError: If the block has a mistake, such as an unknown selection.
    """
    if not isinstance(detection.get("condition"), str):
        raise ValueError(
            "'condition' must be one line of text. Join several conditions with 'or'"
        )
    try:
        parsed = SigmaDetections.from_dict(dict(detection))
        condition = parsed.parsed_condition[0]
        # pySigma drops a pattern that matches nothing. "all of typo*" would then
        # become a query that finds every event.
        for selector in _selectors(condition.parse(postprocess=False)):
            if not selector.resolve_referenced_detections(parsed):
                raise ValueError(f"No selection matches '{selector.pattern}' in the condition")
        tree = condition.parsed
    except (SigmaError, AttributeError, TypeError) as exc:  # the last two: odd YAML types
        raise ValueError(str(exc)) from exc
    if tree is None:
        raise ValueError("The detection checks nothing")
    return tree


def _selectors(node: object) -> Iterator[ConditionSelector]:
    """Find every "1 of x*" and "all of x*" in a condition."""
    if isinstance(node, ConditionSelector):
        yield node
    elif isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
        for arg in node.args:
            yield from _selectors(arg)


def matches(node: object, event: dict) -> bool:
    """Check one event against the tree from ``parse_detection``.

    Raises:
        ValueError: If the rule uses something that the local tester can't check.
    """
    # Lists, not generators: an unsupported part must not hide behind an earlier match.
    if isinstance(node, ConditionAND):
        return all([matches(arg, event) for arg in node.args])
    if isinstance(node, ConditionOR):
        return any([matches(arg, event) for arg in node.args])
    if isinstance(node, ConditionNOT):
        return not matches(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        value = _get_field(event, node.field)
        if isinstance(value, list) and not isinstance(node.value, (SigmaExists, SigmaNull)):
            return any([_value_matches(node.value, item) for item in value])
        return _value_matches(node.value, value)
    if isinstance(node, ConditionValueExpression) and isinstance(node.value, SigmaString):
        # A keyword has no field: look for it inside every value.
        pattern = _to_regex(node.value)
        return any([pattern.search(str(value)) is not None for value in _all_values(event)])
    raise _unsupported(getattr(node, "value", node))


def _value_matches(expected: object, actual: object) -> bool:
    if isinstance(expected, SigmaExists):
        return (actual is not None) == bool(expected)
    if isinstance(expected, SigmaNull):
        return actual is None
    if not isinstance(expected, (
        SigmaString, SigmaBool, SigmaNumber, SigmaRegularExpression,
        SigmaCIDRExpression, SigmaCompareExpression,
    )) or (isinstance(expected, SigmaCompareExpression) and expected.op not in _COMPARE):
        raise _unsupported(expected)
    if actual is None:
        return False

    text = str(actual)
    if isinstance(expected, SigmaString):
        return _to_regex(expected).fullmatch(text) is not None
    if isinstance(expected, SigmaBool):
        return text.lower() == str(expected.boolean).lower()
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for flag in expected.flags:
            flags |= expected.sigma_to_python_flags[flag]
        return re.search(str(expected.regexp), text, flags) is not None
    try:
        if isinstance(expected, SigmaCIDRExpression):
            return ipaddress.ip_address(text) in ipaddress.ip_network(expected.cidr, strict=False)
        if isinstance(expected, SigmaNumber):
            return float(text) == expected.number
        return _COMPARE[expected.op](float(text), expected.number.number)
    except ValueError:  # the event holds something that is no address or number
        return False


def _to_regex(value: SigmaString) -> re.Pattern[str]:
    """Write a Sigma string with its wildcards as a regular expression."""
    wildcards = {SpecialChars.WILDCARD_MULTI: ".*", SpecialChars.WILDCARD_SINGLE: "."}
    parts = []
    for part in value.s:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part in wildcards:
            parts.append(wildcards[part])
        else:
            raise _unsupported(part)
    flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile("".join(parts), flags)


def _get_field(event: dict, name: str) -> object | None:
    """Read a field. 'userIdentity.type' means event['userIdentity']['type']."""
    current: object = event
    for part in name.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _all_values(value: object) -> Iterator[object]:
    if isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _all_values(item)
    elif value is not None:
        yield value


def _unsupported(part: object) -> ValueError:
    return ValueError(f"The local tester can't check this yet: {type(part).__name__}")
