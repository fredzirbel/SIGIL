"""Tests for Sigma rule validation."""

from pathlib import Path

from sigil.validator.schema import parse_rule_file, validate_rule_file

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
