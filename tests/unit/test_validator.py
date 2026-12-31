"""Tests for Sigma rule validation."""

from pathlib import Path

import pytest

from sigil.validator.schema import parse_rule_file, validate_directory, validate_rule_file

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"


class TestValidateRuleFile:
    """Tests for validate_rule_file."""

    def test_valid_rule_passes(self) -> None:
        """A well-formed Sigma rule should validate without errors."""
        result = validate_rule_file(FIXTURES / "valid_rule.yml")
        assert result.valid is True
        assert result.errors == []

    def test_missing_title_fails(self) -> None:
        """A rule without a title should fail validation."""
        result = validate_rule_file(FIXTURES / "invalid_rule_missing_title.yml")
        assert result.valid is False
        assert any("title" in e.lower() for e in result.errors)

    def test_bad_uuid_fails(self) -> None:
        """A rule with an invalid UUID should fail validation."""
        result = validate_rule_file(FIXTURES / "invalid_rule_bad_uuid.yml")
        assert result.valid is False
        assert any("uuid" in e.lower() for e in result.errors)

    def test_missing_condition_fails(self) -> None:
        """A rule with no condition in the detection block should fail."""
        result = validate_rule_file(FIXTURES / "invalid_rule_no_condition.yml")
        assert result.valid is False
        assert any("condition" in e.lower() for e in result.errors)

    def test_attack_tags_no_warnings(self) -> None:
        """A rule with proper ATT&CK tags should produce no tag warnings."""
        result = validate_rule_file(FIXTURES / "rule_with_attack_tags.yml")
        assert result.valid is True
        assert not any("attack" in w.lower() and "malformed" in w.lower() for w in result.warnings)

    def test_nonexistent_file_fails(self, tmp_path: Path) -> None:
        """Validation of a non-existent file should fail gracefully."""
        result = validate_rule_file(tmp_path / "nonexistent.yml")
        assert result.valid is False
        assert len(result.errors) > 0

    def test_empty_yaml_fails(self, tmp_path: Path) -> None:
        """An empty YAML file should fail validation."""
        empty = tmp_path / "empty.yml"
        empty.write_text("")
        result = validate_rule_file(empty)
        assert result.valid is False


class TestParseRuleFile:
    """Tests for parse_rule_file."""

    def test_parse_valid_rule(self) -> None:
        """A valid rule should parse into a SigmaRule model."""
        rule = parse_rule_file(FIXTURES / "valid_rule.yml")
        assert rule.title == "Test Rule - Valid"
        assert rule.id == "12345678-1234-1234-1234-123456789abc"
        assert rule.level.value == "medium"
        assert "attack.t1059.001" in rule.tags

    def test_parse_preserves_detection(self) -> None:
        """Detection block should be preserved as-is."""
        rule = parse_rule_file(FIXTURES / "valid_rule.yml")
        assert "selection" in rule.detection
        assert "condition" in rule.detection


def _write(path: Path, old: str = "", new: str = "") -> Path:
    path.write_text(
        (FIXTURES / "valid_rule.yml").read_text(encoding="utf-8").replace(old, new),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("condition: selection", "condition: all of typo*", "typo*"),
        ("condition: selection", "condition: [selection, selection]", "Join several"),
        ("|contains", "|bogus", "bogus"),
        ("level: medium", "level: MEDIUM", "MEDIUM"),
        ("title: Test Rule - Valid", "title: 5", "title"),
        ("title: Test Rule", "title: [", "YAML"),
    ],
)
def test_mistakes_are_reported(tmp_path: Path, old: str, new: str, message: str) -> None:
    result = validate_rule_file(_write(tmp_path / "rule.yml", old, new))
    assert result.valid is False
    assert message in result.errors[0]


def test_text_is_read_as_utf8(tmp_path: Path) -> None:
    path = _write(tmp_path / "rule.yml", "Test Rule - Valid", "Zażółć 検知")
    assert parse_rule_file(path).title == "Zażółć 検知"


def test_two_rules_with_one_id_fail(tmp_path: Path) -> None:
    _write(tmp_path / "a.yml")
    _write(tmp_path / "b.yml")
    first, second = validate_directory(tmp_path)
    assert first.valid
    assert second.errors == ["Same 'id' as a.yml"]


@pytest.mark.parametrize("tag,warning", [
    ("attack.initial-access", None),
    ("attack.command-and-control", None),
    ("attack.ds0009", None),
    ("attack.initial_access", "as 'attack.initial-access'"),
    ("attack.t10", "Malformed"),
])
def test_attack_tags_follow_sigma(tmp_path: Path, tag: str, warning: str | None) -> None:
    rule = _write(tmp_path / "rule.yml", "attack.execution", tag)
    warnings = validate_rule_file(rule).warnings

    assert [warning in w for w in warnings] == ([True] if warning else [])


def test_a_complete_rule_has_no_warnings() -> None:
    assert validate_rule_file(FIXTURES / "valid_rule.yml").warnings == []


def test_shipped_rules_are_valid() -> None:
    results = validate_directory(Path(__file__).resolve().parents[2] / "rules")

    assert results
    assert [e for result in results for e in result.errors] == []


@pytest.mark.parametrize(("old", "new", "warning"), [
    ("status: test", "status: deprecated", None),
    ("status: test", "status: unsupported", None),
    ("category: process_creation", "service: sysmon", None),
    ("status: test\n", "", "Missing 'status'"),
    ("level: medium\n", "", "Missing 'level'"),
    ("2025-01-01", "2025/01/01", "YYYY-MM-DD"),
])
def test_what_sigma_allows_is_valid(
    tmp_path: Path, old: str, new: str, warning: str | None,
) -> None:
    result = validate_rule_file(_write(tmp_path / "rule.yml", old, new))

    assert result.valid
    assert [warning in w for w in result.warnings] == ([True] if warning else [])
