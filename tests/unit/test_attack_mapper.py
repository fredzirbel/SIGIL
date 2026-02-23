"""Tests for MITRE ATT&CK coverage mapper."""

from pathlib import Path

from sigil.attack.mapper import build_coverage, extract_attack_tags, get_technique_info
from sigil.attack.matrix import ENTERPRISE_MATRIX, TACTICS
from sigil.models import SigmaRule
from sigil.validator.schema import parse_rule_file

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"
PROJECT_RULES = Path(__file__).resolve().parent.parent.parent / "rules"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_rule(tags: list[str]) -> SigmaRule:
    """Create a minimal SigmaRule with the given tags for testing."""
    return SigmaRule(
        title="Test Rule",
        id="00000000-0000-0000-0000-000000000000",
        status="test",
        level="medium",
        logsource={"category": "process_creation", "product": "windows"},
        detection={"selection": {"CommandLine|contains": "test"}, "condition": "selection"},
        tags=tags,
    )


# ---------------------------------------------------------------------------
# extract_attack_tags
# ---------------------------------------------------------------------------


class TestExtractAttackTags:
    """Tests for extract_attack_tags."""

    def test_extracts_single_technique(self) -> None:
        """A rule with one technique tag should return that technique."""
        rule = _make_rule(["attack.execution", "attack.t1059.001"])
        result = extract_attack_tags(rule)
        assert result == ["T1059.001"]

    def test_extracts_multiple_techniques(self) -> None:
        """A rule with multiple technique tags should return all of them."""
        rule = _make_rule([
            "attack.execution",
            "attack.t1059.001",
            "attack.persistence",
            "attack.t1547.001",
        ])
        result = extract_attack_tags(rule)
        assert result == ["T1059.001", "T1547.001"]

    def test_ignores_tactic_tags(self) -> None:
        """Tactic-only tags (e.g. attack.execution) should be excluded."""
        rule = _make_rule(["attack.execution", "attack.persistence"])
        result = extract_attack_tags(rule)
        assert result == []

    def test_ignores_non_attack_tags(self) -> None:
        """Tags not starting with 'attack.' should be ignored."""
        rule = _make_rule(["cve.2024.12345", "custom.tag"])
        result = extract_attack_tags(rule)
        assert result == []

    def test_normalises_case(self) -> None:
        """Technique IDs should be normalised to uppercase."""
        rule = _make_rule(["attack.T1059.001", "attack.t1105"])
        result = extract_attack_tags(rule)
        assert result == ["T1059.001", "T1105"]

    def test_deduplicates(self) -> None:
        """Duplicate technique tags should be collapsed."""
        rule = _make_rule(["attack.t1059.001", "attack.T1059.001"])
        result = extract_attack_tags(rule)
        assert result == ["T1059.001"]

    def test_empty_tags(self) -> None:
        """A rule with no tags should return an empty list."""
        rule = _make_rule([])
        result = extract_attack_tags(rule)
        assert result == []

    def test_parent_technique_without_sub(self) -> None:
        """A parent technique ID (no sub-technique) should be extracted."""
        rule = _make_rule(["attack.t1059"])
        result = extract_attack_tags(rule)
        assert result == ["T1059"]

    def test_fixture_rule_with_attack_tags(self) -> None:
        """The fixture rule_with_attack_tags.yml should yield T1059.001 and T1547.001."""
        rule = parse_rule_file(FIXTURES / "rule_with_attack_tags.yml")
        result = extract_attack_tags(rule)
        assert "T1059.001" in result
        assert "T1547.001" in result

    def test_fixture_valid_rule(self) -> None:
        """The fixture valid_rule.yml should yield T1059.001."""
        rule = parse_rule_file(FIXTURES / "valid_rule.yml")
        result = extract_attack_tags(rule)
        assert result == ["T1059.001"]


# ---------------------------------------------------------------------------
# build_coverage
# ---------------------------------------------------------------------------


class TestBuildCoverage:
    """Tests for build_coverage."""

    def test_coverage_from_fixtures(self) -> None:
        """Coverage built from the fixture sample_rules directory should be valid."""
        report = build_coverage(FIXTURES)
        # Fixtures contain valid_rule (T1059.001) and rule_with_attack_tags
        # (T1059.001, T1547.001).  Invalid rules lack parseable tags.
        assert report.total_techniques_covered >= 2
        assert report.total_techniques_in_matrix == len(ENTERPRISE_MATRIX)
        assert 0.0 < report.coverage_percentage < 100.0

    def test_coverage_from_project_rules(self) -> None:
        """Coverage from the full rules/ directory should pick up all 8 sample techniques."""
        report = build_coverage(PROJECT_RULES)

        expected_techniques = {
            "T1059.001", "T1003.001", "T1547.001", "T1071.001",
            "T1053.005", "T1059.004", "T1078.004", "T1105",
        }
        covered_ids: set[str] = set()
        for entries in report.tactics.values():
            for entry in entries:
                if entry.rule_count > 0:
                    covered_ids.add(entry.technique_id)

        assert expected_techniques.issubset(covered_ids)
        assert report.total_techniques_covered >= len(expected_techniques)

    def test_coverage_percentage_calculation(self) -> None:
        """The percentage should equal (covered / total) * 100."""
        report = build_coverage(FIXTURES)
        expected_pct = round(
            (report.total_techniques_covered / report.total_techniques_in_matrix) * 100,
            2,
        )
        assert report.coverage_percentage == expected_pct

    def test_all_tactics_present_in_report(self) -> None:
        """The report should have an entry for every tactic, even empty ones."""
        report = build_coverage(FIXTURES)
        for tactic in TACTICS:
            assert tactic in report.tactics

    def test_empty_directory_yields_zero_coverage(self, tmp_path: Path) -> None:
        """An empty directory should result in 0% coverage."""
        report = build_coverage(tmp_path)
        assert report.total_techniques_covered == 0
        assert report.coverage_percentage == 0.0
        assert len(report.gaps) > 0


# ---------------------------------------------------------------------------
# Gap identification
# ---------------------------------------------------------------------------


class TestGapIdentification:
    """Tests for gap (uncovered technique) detection."""

    def test_gaps_are_uncovered_techniques(self) -> None:
        """Every entry in gaps should have rule_count == 0."""
        report = build_coverage(FIXTURES)
        for gap in report.gaps:
            assert gap.rule_count == 0, (
                f"{gap.technique_id} listed as gap but has {gap.rule_count} rules"
            )

    def test_gaps_outnumber_covered(self) -> None:
        """With only a handful of fixture rules, gaps should far outnumber covered."""
        report = build_coverage(FIXTURES)
        # We have ~105 techniques and only 2 covered from fixtures
        assert len(report.gaps) > report.total_techniques_covered

    def test_covered_technique_not_in_gaps(self) -> None:
        """Techniques that are covered should not appear in the gaps list."""
        report = build_coverage(FIXTURES)
        gap_ids = {g.technique_id for g in report.gaps}
        covered_ids: set[str] = set()
        for entries in report.tactics.values():
            for entry in entries:
                if entry.rule_count > 0:
                    covered_ids.add(entry.technique_id)

        overlap = gap_ids & covered_ids
        assert overlap == set(), f"Techniques appear in both gaps and covered: {overlap}"

    def test_empty_directory_all_techniques_are_gaps(self, tmp_path: Path) -> None:
        """With no rules, every technique should appear in the gaps list."""
        report = build_coverage(tmp_path)
        gap_technique_ids = {g.technique_id for g in report.gaps}
        for tech_id in ENTERPRISE_MATRIX:
            assert tech_id in gap_technique_ids


# ---------------------------------------------------------------------------
# get_technique_info
# ---------------------------------------------------------------------------


class TestGetTechniqueInfo:
    """Tests for get_technique_info."""

    def test_known_technique(self) -> None:
        """Looking up a known technique should return its name and tactics."""
        info = get_technique_info("T1059.001")
        assert info is not None
        assert info["name"] == "PowerShell"
        assert "execution" in info["tactics"]

    def test_case_insensitive_lookup(self) -> None:
        """Technique lookup should be case-insensitive."""
        info = get_technique_info("t1059.001")
        assert info is not None
        assert info["name"] == "PowerShell"

    def test_unknown_technique(self) -> None:
        """Looking up a non-existent technique should return None."""
        info = get_technique_info("T9999.999")
        assert info is None

    def test_parent_technique(self) -> None:
        """Looking up a parent technique (no sub-technique) should work."""
        info = get_technique_info("T1059")
        assert info is not None
        assert info["name"] == "Command and Scripting Interpreter"
