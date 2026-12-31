"""Tests for SIEM query converters."""

from pathlib import Path

import pytest

from sigil.converter.sentinel import SentinelConverter
from sigil.converter.splunk import SplunkConverter

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"
RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"
RULE_FILES = sorted(RULES_DIR.rglob("*.yml"))

# Not the shipped rules: those may change without a change in the converter.
NETWORK_RULE = r"""
title: Outbound PowerShell
logsource: {category: network_connection, product: windows}
detection:
    selection:
        Initiated: "true"
        Image|endswith: '\powershell.exe'
    condition: selection
"""
CLOUDTRAIL_RULE = """
title: Root login
logsource: {product: aws, service: cloudtrail}
detection:
    selection:
        eventName: ConsoleLogin
        userIdentity.type: Root
        responseElements.ConsoleLogin: Success
    condition: selection
"""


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

    def test_converts_valid_rule(self) -> None:
        """A valid rule should produce KQL. The backend is a normal dependency."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        result = SentinelConverter().convert(raw, rule_id, title)

        assert result.target == "sentinel"
        assert result.errors == []
        assert result.query.startswith(
            '_Im_ProcessEvent\n| where EventType == "ProcessCreated"\n| where '
        )

    @pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
    def test_every_shipped_rule_gives_a_query_or_a_reason(self, path: Path) -> None:
        """No query may keep a wildcard that KQL reads as plain text.

        Some valid rules can't be converted, for example for a log source that Sentinel
        doesn't have. "sigil pipeline" reports those, here they only need a clear reason.
        """
        raw = path.read_text(encoding="utf-8")
        result = SentinelConverter().convert(raw, "id", path.stem)

        assert bool(result.query) != bool(result.errors)
        if "*" not in raw:
            assert "*" not in result.query

    @pytest.mark.parametrize("modifier", ["contains", "startswith", "endswith"])
    def test_no_wildcard_is_left_in_a_query(self, modifier: str) -> None:
        raw, _, _ = _read_rule("valid_rule.yml")
        result = SentinelConverter().convert(raw.replace("contains", modifier), "id", "title")

        assert result.errors == []
        assert f'{modifier} "test-command"' in result.query
        assert "*" not in result.query

    def test_outbound_connections_use_the_asim_value(self) -> None:
        """Sysmon says Initiated: true, ASIM says NetworkDirection: Outbound."""
        result = SentinelConverter().convert(NETWORK_RULE, "id", "title")

        assert 'NetworkDirection =~ "Outbound"' in result.query

    def test_network_rules_find_programs_with_and_without_a_path(self) -> None:
        """Defender reports "powershell.exe", other sources report the whole path."""
        query = SentinelConverter().convert(NETWORK_RULE, "id", "t").query

        assert query.startswith("_Im_NetworkSession\n")
        assert 'extend SrcProgram = strcat("\\\\", SrcAppName)' in query
        assert "ProcessName" not in query

    @pytest.mark.parametrize(
        ("category", "field", "function"),
        [
            ("process_creation", "CommandLine", "_Im_ProcessEvent"),
            ("registry_set", "TargetObject", "_Im_RegistryEvent"),
            ("network_connection", "DestinationIp", "_Im_NetworkSession"),
        ],
    )
    def test_only_functions_that_a_new_workspace_has(
        self, category: str, field: str, function: str,
    ) -> None:
        """imProcessCreate and the like exist only after somebody deploys them."""
        raw, _, _ = _read_rule("valid_rule.yml")
        raw = raw.replace("process_creation", category).replace("CommandLine", field)
        result = SentinelConverter().convert(raw, "id", "title")

        assert result.errors == []
        assert result.query.startswith(f"{function}\n")

    def test_registry_set_rules_only_find_values_that_are_set(self) -> None:
        """Splunk's version asks for Sysmon event 13, so Sentinel's needs the same limit."""
        path = RULES_DIR / "windows/registry/registry_set_persistence_run_key.yml"
        query = SentinelConverter().convert(path.read_text(encoding="utf-8"), "id", "t").query

        assert query.startswith('_Im_RegistryEvent\n| where EventType == "RegistryValueSet"\n')

    def test_cloudtrail_reads_values_inside_json_columns(self) -> None:
        """Sentinel keeps responseElements as JSON text, so it has to be parsed."""
        result = SentinelConverter().convert(CLOUDTRAIL_RULE, "id", "title")

        assert result.query.splitlines() == [
            "AWSCloudTrail",
            "| extend ResponseElements_ConsoleLogin ="
            " tostring(parse_json(ResponseElements).ConsoleLogin)",
            '| where EventName =~ "ConsoleLogin" and UserIdentityType =~ "Root"'
            ' and ResponseElements_ConsoleLogin =~ "Success"',
        ]

    def test_unknown_cloudtrail_field_is_an_error(self) -> None:
        """A field without a known column must not end up in a query that never matches."""
        raw = CLOUDTRAIL_RULE.replace("eventName:", "eventNmae:")
        result = SentinelConverter().convert(raw, "id", "title")

        assert result.query == ""
        assert "eventNmae" in result.errors[0]

    def test_result_metadata(self) -> None:
        """ConversionResult should carry rule ID and title through."""
        raw, rule_id, title = _read_rule("valid_rule.yml")
        converter = SentinelConverter()
        result = converter.convert(raw, rule_id, title)

        assert result.rule_id == rule_id
        assert result.rule_title == title
