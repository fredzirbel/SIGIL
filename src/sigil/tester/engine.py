"""Test Sigma rules against sample log events, without a SIEM.

pySigma parses the rule and :mod:`sigil.detection` checks the events, so this
covers the logic of a rule. It can't show what a query finds in a real workspace.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from sigil.detection import matches, parse_detection
from sigil.models import SigmaRule, TestResult, TestVerdict
from sigil.tester.log_loader import SampleLog, load_sample_logs
from sigil.validator.schema import validate_directory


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

    Raises:
        ValueError: If the local tester can't check the rule.
    """
    detection = parse_detection(rule.detection)
    results: list[TestResult] = []

    for log in sample_logs:
        # Check if the log's source matches the rule's logsource
        if not _logsource_matches(rule.logsource, log.log_source):
            continue

        expected_match = rule.id in log.should_match_rules
        actual_match = any([matches(detection, event) for event in log.events])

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
                rule_title=rule.title,
                log_file=log.file_path,
                expected_match=expected_match,
                actual_match=actual_match,
                verdict=verdict,
            )
        )

    return results


def missing_rules(rules: Iterable[SigmaRule], logs: list[SampleLog]) -> list[str]:
    """Find the rules that a sample log expects but that don't exist.

    Args:
        rules: The valid rules.
        logs: The sample logs that name rules in should_match_rules.

    Returns:
        One message for each missing id, with the names of its sample files.
    """
    known = {rule.id for rule in rules}
    samples: dict[str, list[str]] = {}
    for log in logs:
        for rule_id in dict.fromkeys(map(str, log.should_match_rules)):
            if rule_id not in known:
                samples.setdefault(rule_id, []).append(Path(log.file_path).name)
    return [
        f"No valid rule has the id {rule_id}, but these samples expect it: {', '.join(names)}. "
        "Was the rule deleted, or is the id mistyped?"
        for rule_id, names in samples.items()
    ]


def evaluate_ruleset(
    rules_dir: Path,
    logs_dir: Path,
    part: bool = False,
) -> tuple[list[TestResult], list[str]]:
    """Test all rules in a directory against all sample logs.

    Args:
        rules_dir: Directory containing Sigma YAML rule files.
        logs_dir: Directory containing sample log JSON files.
        part: The directory holds only a part of the rules, so don't report missing ones.

    Returns:
        The results, and a list of problems: everything that could not be read or
        tested. The run proves nothing about those, so it must not count as passed.
    """
    sample_logs, problems = load_sample_logs(logs_dir)
    results: list[TestResult] = []

    checked = validate_directory(rules_dir)
    if not checked:
        problems.append(f"No .yml rule files in {rules_dir}")
    elif not part:
        problems.extend(missing_rules([c.rule for c in checked if c.rule], sample_logs))

    for check in checked:
        name = Path(check.rule_path).name
        if not check.rule:
            problems.append(f"{name}: not tested, the rule is invalid: {'; '.join(check.errors)}")
            continue

        try:
            found = evaluate_rule(check.rule, sample_logs)
        except ValueError as exc:
            problems.append(f"{name}: not tested. {exc}")
            continue

        results.extend(found)
        if not any(result.expected_match for result in found):
            problems.append(
                f"{name}: no sample log shows what it should find. Add one with the same "
                f"log_source and with {check.rule.id} in should_match_rules"
            )

    return results, problems


# ---------------------------------------------------------------------------
# Internal: logsource matching
# ---------------------------------------------------------------------------


def _logsource_matches(rule_logsource: dict, log_source: dict) -> bool:
    """Check if a sample log's source matches the rule's logsource.

    A match requires all specified rule logsource fields (category, product,
    service) to be present and equal in the log source metadata.
    """
    for key in ("category", "product", "service"):
        rule_val = rule_logsource.get(key)
        log_val = log_source.get(key)
        if rule_val and str(rule_val).lower() != str(log_val).lower():
            return False

    return True
