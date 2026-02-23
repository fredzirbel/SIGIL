"""Tests for SIEM query converters."""

from pathlib import Path

from sigil.converter.sentinel import SentinelConverter
from sigil.converter.splunk import SplunkConverter

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"


def _read_rule(name: str) -> tuple[str, str, str]:
    """Read a fixture rule and return (raw_yaml, rule_id, rule_title)."""
    path = FIXTURES / name
    raw = path.read_text()
    # Extract id and title from YAML without full parsing
    rule_id = ""
    rule_title = ""
    for line in raw.splitlines():
        if line.startswith("id:"):
            rule_id = line.split(":", 1)[1].strip()
        elif line.startswith("title:"):
            rule_title = line.split(":", 1)[1].strip()
    return raw, rule_id, rule_title


class TestSplunkConverter:
    """Tests for the Splunk SPL converter."""

    def test_converts_valid_rule(self) -> None:
        """A valid process_creation rule should produce non-empty SPL."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        converter = SplunkConverter()
        result = converter.convert(raw, rule_id, title)

        assert result.target == "splunk"
        assert result.query != ""
        assert result.errors == []
        assert result.pipeline_applied == "sysmon"

    def test_splunk_output_contains_search_terms(self) -> None:
        """The SPL output should contain the detection search terms."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        converter = SplunkConverter()
        result = converter.convert(raw, rule_id, title)

        # The rule detects CommandLine containing 'test-command'
        assert "test-command" in result.query.lower() or "test?command" in result.query.lower()

    def test_invalid_yaml_returns_error(self) -> None:
        """Malformed YAML should return an error, not crash."""
        converter = SplunkConverter()
        result = converter.convert("not: valid: sigma: rule:", "bad-id", "Bad Rule")

        assert result.errors != []
        assert result.query == ""

    def test_result_metadata(self) -> None:
        """ConversionResult should carry rule ID and title through."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        converter = SplunkConverter()
        result = converter.convert(raw, rule_id, title)

        assert result.rule_id == rule_id
        assert result.rule_title == title


class TestSentinelConverter:
    """Tests for the Sentinel KQL converter."""

    def test_converts_or_reports_missing_backend(self) -> None:
        """Should produce a query or a clear error if backend is missing."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        converter = SentinelConverter()
        result = converter.convert(raw, rule_id, title)

        assert result.target == "sentinel"
        # Either the backend is installed and produces a query,
        # or it's not installed and produces a helpful error
        if result.errors:
            assert any("backend" in e.lower() or "install" in e.lower() for e in result.errors)
        else:
            assert result.query != ""

    def test_result_metadata(self) -> None:
        """ConversionResult should carry rule ID and title through."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        converter = SentinelConverter()
        result = converter.convert(raw, rule_id, title)

        assert result.rule_id == rule_id
        assert result.rule_title == title
