"""Tests for the detection rule testing engine."""

from pathlib import Path

from sigil.models import TestVerdict
from sigil.tester.engine import evaluate_rule, evaluate_ruleset, missing_rules
from sigil.tester.log_loader import SampleLog, load_sample_log
from sigil.validator.schema import parse_rule_file

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"
SAMPLE_LOGS_DIR = Path(__file__).resolve().parent.parent.parent / "sample_logs"


class TestEngineBasic:
    """Basic detection engine tests."""

    def test_powershell_download_true_positive(self) -> None:
        """PowerShell download cradle rule should match malicious PS download log."""
        ps_rule = "proc_creation_win_powershell_download_cradle.yml"
        rule = parse_rule_file(
            RULES_DIR / "windows" / "process_creation" / ps_rule
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "windows_powershell_download_malicious.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_POSITIVE
        assert results[0].actual_match is True

    def test_powershell_benign_true_negative(self) -> None:
        """PowerShell download cradle rule should NOT match benign PS usage."""
        ps_rule = "proc_creation_win_powershell_download_cradle.yml"
        rule = parse_rule_file(
            RULES_DIR / "windows" / "process_creation" / ps_rule
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "windows_powershell_benign.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_NEGATIVE
        assert results[0].actual_match is False

    def test_mimikatz_true_positive(self) -> None:
        """Mimikatz rule should match mimikatz execution log."""
        rule = parse_rule_file(
            RULES_DIR / "windows" / "process_creation" / "proc_creation_win_mimikatz_execution.yml"
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "windows_mimikatz_malicious.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_POSITIVE

    def test_scheduled_task_true_positive(self) -> None:
        """Scheduled task rule should match schtasks /create log."""
        rule = parse_rule_file(
            RULES_DIR / "windows" / "process_creation" / "proc_creation_win_scheduled_task.yml"
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "windows_schtasks_malicious.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_POSITIVE

    def test_registry_persistence_true_positive(self) -> None:
        """Registry Run key rule should match registry modification log."""
        rule = parse_rule_file(
            RULES_DIR / "windows" / "registry" / "registry_set_persistence_run_key.yml"
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "windows_registry_persistence_malicious.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_POSITIVE

    def test_linux_reverse_shell_true_positive(self) -> None:
        """Linux reverse shell rule should match bash reverse shell log."""
        rule = parse_rule_file(
            RULES_DIR / "linux" / "process_creation" / "proc_creation_lnx_reverse_shell.yml"
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "linux_reverse_shell_malicious.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_POSITIVE

    def test_aws_root_login_true_positive(self) -> None:
        """AWS root login rule should match CloudTrail console login event."""
        rule = parse_rule_file(
            RULES_DIR / "cloud" / "aws" / "aws_iam_root_console_login.yml"
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "aws_root_login_malicious.json")

        results = evaluate_rule(rule, [log])

        assert len(results) == 1
        assert results[0].verdict == TestVerdict.TRUE_POSITIVE

    def test_logsource_filtering(self) -> None:
        """A Windows rule should NOT be tested against Linux logs."""
        rule = parse_rule_file(
            RULES_DIR / "windows" / "process_creation" / "proc_creation_win_mimikatz_execution.yml"
        )
        log = load_sample_log(SAMPLE_LOGS_DIR / "linux_reverse_shell_malicious.json")

        results = evaluate_rule(rule, [log])

        # Should produce no results because logsource doesn't match
        assert len(results) == 0


class TestBulkTesting:
    """Tests for the bulk test runner."""

    def test_evaluate_ruleset_produces_results(self) -> None:
        """Running all rules against all logs should produce test results."""
        results, problems = evaluate_ruleset(RULES_DIR, SAMPLE_LOGS_DIR)

        assert problems == []
        assert len(results) > 0

        # Should have at least some true positives from our matching logs
        tp_count = sum(1 for r in results if r.verdict == TestVerdict.TRUE_POSITIVE)
        assert tp_count > 0

    def test_no_false_negatives_for_matched_rules(self) -> None:
        """Rules should not produce false negatives for their matched logs."""
        results, _ = evaluate_ruleset(RULES_DIR, SAMPLE_LOGS_DIR)

        fn_count = sum(1 for r in results if r.verdict == TestVerdict.FALSE_NEGATIVE)
        assert fn_count == 0, (
            f"Found {fn_count} false negatives — rules failed to detect expected threats"
        )


class TestMissingRules:
    """A sample log may expect a rule that is gone."""

    def test_one_message_for_each_missing_id(self) -> None:
        rule = parse_rule_file(FIXTURES / "valid_rule.yml")
        logs = [
            SampleLog("logs/a.json", "", ["gone", rule.id]),
            SampleLog("logs/b.json", "", ["gone", "typo"]),
            SampleLog("logs/c.json", "", []),
        ]

        assert missing_rules([rule], logs) == [
            "No valid rule has the id gone, but these samples expect it: a.json, b.json. "
            "Was the rule deleted, or is the id mistyped?",
            "No valid rule has the id typo, but these samples expect it: b.json. "
            "Was the rule deleted, or is the id mistyped?",
        ]

    def test_nothing_is_missing(self) -> None:
        rule = parse_rule_file(FIXTURES / "valid_rule.yml")

        assert missing_rules([rule], [SampleLog("a.json", "", [rule.id])]) == []
