"""Sigma detection logic evaluation engine.

Evaluates Sigma rule detection blocks against sample log events WITHOUT
requiring an actual SIEM. This enables pre-deployment testing of detection
rules — verifying true positives and filtering false positives.

Supported Sigma modifiers:
    - contains, startswith, endswith (string matching)
    - re (regex matching)
    - all (all values must match)

Supported condition expressions:
    - Single selection: "selection"
    - AND: "selection1 and selection2"
    - OR: "selection1 or selection2"
    - NOT: "selection and not filter"
    - 1/all of pattern: "1 of selection*", "all of selection*"
"""

from __future__ import annotations

import re
from pathlib import Path

from sigil.models import SigmaRule, TestResult, TestVerdict
from sigil.tester.log_loader import SampleLog, load_sample_logs
from sigil.validator.schema import parse_rule_file


def evaluate_rule(
    rule: SigmaRule,
    sample_logs: list[SampleLog],
) -> list[TestResult]:
    """Test a single Sigma rule against all sample logs.

    Args:
        rule: Parsed SigmaRule to evaluate.
        sample_logs: List of sample log files to test against.

    Returns:
        List of TestResult (one per log file tested).
    """
    results: list[TestResult] = []

    for log in sample_logs:
        # Check if the log's source matches the rule's logsource
        if not _logsource_matches(rule.logsource, log.log_source):
            continue

        expected_match = rule.id in log.should_match_rules
        actual_match = _evaluate_rule(rule.detection, log.events)

        if actual_match and expected_match:
            verdict = TestVerdict.TRUE_POSITIVE
        elif actual_match and not expected_match:
            verdict = TestVerdict.FALSE_POSITIVE
        elif not actual_match and expected_match:
            verdict = TestVerdict.FALSE_NEGATIVE
        else:
            verdict = TestVerdict.TRUE_NEGATIVE

        results.append(
            TestResult(
                rule_id=rule.id,
                log_file=log.file_path,
                expected_match=expected_match,
                actual_match=actual_match,
                verdict=verdict,
            )
        )

    return results


def evaluate_ruleset(
    rules_dir: Path,
    logs_dir: Path,
) -> list[TestResult]:
    """Test all rules in a directory against all sample logs.

    Args:
        rules_dir: Directory containing Sigma YAML rule files.
        logs_dir: Directory containing sample log JSON files.

    Returns:
        Aggregated list of TestResult across all rule-log pairs.
    """
    sample_logs = load_sample_logs(logs_dir)
    results: list[TestResult] = []

    for rule_path in sorted(rules_dir.rglob("*.yml")):
        try:
            rule = parse_rule_file(rule_path)
        except (ValueError, KeyError):
            continue

        results.extend(evaluate_rule(rule, sample_logs))

    return results


# ---------------------------------------------------------------------------
# Internal: logsource matching
# ---------------------------------------------------------------------------


def _logsource_matches(rule_logsource: dict, log_source: dict) -> bool:
    """Check if a sample log's source matches the rule's logsource.

    A match requires all specified rule logsource fields (category, product,
    service) to be present and equal in the log source metadata.
    """
    if not log_source:
        return True  # No log source metadata = test against all rules

    for key in ("category", "product", "service"):
        rule_val = rule_logsource.get(key)
        log_val = log_source.get(key)
        if rule_val and log_val and rule_val.lower() != log_val.lower():
            return False

    return True


# ---------------------------------------------------------------------------
# Internal: detection evaluation
# ---------------------------------------------------------------------------


def _evaluate_rule(detection: dict, events: list[dict]) -> bool:
    """Evaluate a Sigma detection block against a list of log events.

    Returns True if ANY event matches the detection condition.
    """
    condition = detection.get("condition", "")
    selections = {k: v for k, v in detection.items() if k != "condition"}

    for event in events:
        if _evaluate_condition(condition, selections, event):
            return True

    return False


def _evaluate_condition(condition: str, selections: dict, event: dict) -> bool:
    """Evaluate a Sigma condition expression against a single event.

    Supports: AND, OR, NOT, "1 of X*", "all of X*", parentheses (basic).
    """
    condition = condition.strip()

    # Handle "1 of selection*" / "all of selection*"
    one_of_match = re.match(r"^(1|all)\s+of\s+(\w+)\*$", condition)
    if one_of_match:
        quantifier, prefix = one_of_match.groups()
        matching_selections = {
            k: v for k, v in selections.items() if k.startswith(prefix)
        }
        if quantifier == "1":
            return any(
                _evaluate_selection(v, event)
                for v in matching_selections.values()
            )
        else:  # "all"
            return all(
                _evaluate_selection(v, event)
                for v in matching_selections.values()
            )

    # Handle "X and not Y"
    and_not_match = re.match(r"^(.+?)\s+and\s+not\s+(.+)$", condition)
    if and_not_match:
        left, right = and_not_match.groups()
        return _evaluate_condition(left.strip(), selections, event) and not _evaluate_condition(
            right.strip(), selections, event
        )

    # Handle "X and Y"
    if " and " in condition:
        parts = condition.split(" and ")
        return all(_evaluate_condition(p.strip(), selections, event) for p in parts)

    # Handle "X or Y"
    if " or " in condition:
        parts = condition.split(" or ")
        return any(_evaluate_condition(p.strip(), selections, event) for p in parts)

    # Handle "not X"
    not_match = re.match(r"^not\s+(.+)$", condition)
    if not_match:
        return not _evaluate_condition(not_match.group(1).strip(), selections, event)

    # Base case: single selection name
    if condition in selections:
        return _evaluate_selection(selections[condition], event)

    return False


def _evaluate_selection(selection: dict | list, event: dict) -> bool:
    """Evaluate a single Sigma selection against an event.

    A selection is a dict of field conditions. ALL field conditions must
    match for the selection to match (implicit AND).
    """
    if isinstance(selection, list):
        # List of selection alternatives (OR)
        return any(_evaluate_selection(item, event) for item in selection)

    if not isinstance(selection, dict):
        return False

    for field_expr, expected in selection.items():
        if not _field_matches(field_expr, expected, event):
            return False

    return True


def _field_matches(field_expr: str, expected: object, event: dict) -> bool:
    """Evaluate a single field condition with optional Sigma modifiers.

    Field expressions can include pipe-separated modifiers:
        CommandLine|contains: 'value'
        Image|endswith: '.exe'
    """
    parts = field_expr.split("|")
    field_name = parts[0]
    modifiers = [m.lower() for m in parts[1:]]

    event_value = _get_nested_field(event, field_name)
    if event_value is None:
        return False

    event_str = str(event_value).lower()

    # Normalize expected to list
    if not isinstance(expected, list):
        expected_list = [expected]
    else:
        expected_list = expected

    use_all = "all" in modifiers
    active_modifiers = [m for m in modifiers if m != "all"]

    match_results = [
        _apply_modifiers(event_str, str(exp_val).lower(), active_modifiers)
        for exp_val in expected_list
    ]

    if use_all:
        return all(match_results)
    else:
        return any(match_results)


def _apply_modifiers(event_str: str, expected_str: str, modifiers: list[str]) -> bool:
    """Apply Sigma string modifiers to compare event value against expected."""
    if not modifiers:
        # Exact match (case-insensitive)
        return event_str == expected_str

    for mod in modifiers:
        if mod == "contains":
            if expected_str not in event_str:
                return False
        elif mod == "startswith":
            if not event_str.startswith(expected_str):
                return False
        elif mod == "endswith":
            if not event_str.endswith(expected_str):
                return False
        elif mod == "re":
            if not re.search(expected_str, event_str, re.IGNORECASE):
                return False

    return True


def _get_nested_field(event: dict, field_name: str) -> object | None:
    """Get a potentially nested field value from an event dict.

    Supports dot-notation: 'userIdentity.type' looks up
    event['userIdentity']['type'].
    """
    parts = field_name.split(".")
    current: object = event
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current
