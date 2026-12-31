"""Sigma rule YAML validation against the Sigma specification.

Validates required fields, UUID format and ATT&CK tag syntax. pySigma checks the
detection block, so a mistake in a condition or modifier shows up here.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import yaml
from pydantic import ValidationError

from sigil.detection import parse_detection
from sigil.models import RuleSeverity, RuleStatus, SigmaRule, ValidationResult

# The tags that Sigma lists for ATT&CK: a tactic such as attack.initial-access, a technique such as
# attack.t1059.001, or the ID of a group, software, data source, mitigation or asset.
# https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-tags.md
ATTACK_TAG_RE = re.compile(
    r"^attack\.([a-z]+(-[a-z]+)*|t\d{4}(\.\d{3})?|(g|s|ds|m|a)\d{4})$", re.IGNORECASE,
)

# Sigma makes the id optional, but SIGIL needs it: a rule's sample logs and page go by its id.
REQUIRED_FIELDS = ("title", "id", "logsource", "detection")
CHOICES = {
    "status": [status.value for status in RuleStatus],
    "level": [level.value for level in RuleSeverity],
}


def validate_rule_file(path: Path) -> ValidationResult:
    """Validate a single Sigma YAML rule file.

    Args:
        path: Path to the .yml Sigma rule file.

    Returns:
        ValidationResult with errors and warnings.
    """
    errors: list[str] = []
    warnings: list[str] = []

    # --- Parse YAML ---
    try:
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f)
    except FileNotFoundError:
        return ValidationResult(
            rule_path=str(path), valid=False, errors=[f"File not found: {path}"]
        )
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        return ValidationResult(
            rule_path=str(path), valid=False, errors=[f"YAML parse error: {exc}"]
        )

    if not isinstance(raw, dict):
        return ValidationResult(
            rule_path=str(path), valid=False, errors=["File does not contain a YAML mapping"]
        )

    # --- Required fields ---
    for field in REQUIRED_FIELDS:
        if field not in raw:
            errors.append(f"Missing required field: '{field}'")

    if errors:
        return ValidationResult(rule_path=str(path), valid=False, errors=errors)

    # --- Field-level validation ---
    errors, warnings = _validate_fields(raw, errors, warnings)

    # --- Detection structure ---
    errors = _validate_detection(raw.get("detection", {}), errors)

    # --- ATT&CK tags ---
    warnings = _validate_tags(raw.get("tags", []), warnings)

    rule = None
    if not errors:
        try:
            rule = _to_rule(raw, path)
        except ValidationError as exc:
            errors = [f"'{e['loc'][0]}': {e['msg']}" for e in exc.errors()]

    return ValidationResult(
        rule_path=str(path), valid=rule is not None, errors=errors, warnings=warnings, rule=rule,
    )


def parse_rule_file(path: Path) -> SigmaRule:
    """Parse a Sigma YAML file into a SigmaRule model.

    Args:
        path: Path to the .yml Sigma rule file.

    Returns:
        Parsed SigmaRule model.

    Raises:
        ValueError: If the file cannot be parsed or is missing required fields.
    """
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)

    if not isinstance(raw, dict):
        raise ValueError(f"File does not contain a YAML mapping: {path}")

    return _to_rule(raw, path)


def _to_rule(raw: dict, path: Path) -> SigmaRule:
    """Build the model from the parsed YAML."""
    return SigmaRule(
        title=raw["title"],
        id=raw["id"],
        status=raw.get("status"),
        level=raw.get("level"),
        description=raw.get("description", ""),
        author=raw.get("author", ""),
        date=str(raw.get("date", "")),
        logsource=raw["logsource"],
        detection=raw["detection"],
        tags=raw.get("tags", []),
        falsepositives=raw.get("falsepositives", []),
        references=raw.get("references") or [],
        file_path=str(path),
    )


def validate_directory(rules_dir: Path) -> list[ValidationResult]:
    """Read and validate all Sigma YAML files in a directory tree.

    Every command and web page gets its rules here, so they agree about each file.

    Args:
        rules_dir: Root directory containing .yml rule files.

    Returns:
        List of ValidationResult for each rule file found.
    """
    results: list[ValidationResult] = []
    first_with_id: dict[str, str] = {}
    for path in sorted(rules_dir.rglob("*.yml")):
        result = validate_rule_file(path)
        if result.rule:
            rule_id = result.rule.id.lower()
            if rule_id in first_with_id:
                result.valid = False
                result.rule = None
                result.errors.append(f"Same 'id' as {first_with_id[rule_id]}")
            first_with_id.setdefault(rule_id, path.name)
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _validate_fields(
    raw: dict, errors: list[str], warnings: list[str],
) -> tuple[list[str], list[str]]:
    """Validate individual field values."""
    # UUID format
    rule_id = raw.get("id", "")
    try:
        uuid.UUID(str(rule_id))
    except ValueError:
        errors.append(f"Invalid UUID format for 'id': '{rule_id}'")

    for field, choices in CHOICES.items():
        if field not in raw:
            warnings.append(f"Missing '{field}'. Sigma allows that, but readers will look for it")
        elif raw[field] not in choices:
            errors.append(f"Invalid {field} '{raw[field]}'. Must be one of: {', '.join(choices)}")

    if "date" in raw and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(raw["date"])):
        warnings.append(f"Sigma writes a date as YYYY-MM-DD, not '{raw['date']}'")

    # A log source is named by at least one of these
    logsource = raw.get("logsource", {})
    if isinstance(logsource, dict):
        if not any(logsource.get(key) for key in ("category", "product", "service")):
            warnings.append("Logsource should specify 'category', 'product' or 'service'")
    else:
        errors.append("'logsource' must be a mapping")

    # Description recommended
    if not raw.get("description"):
        warnings.append("Missing 'description' — recommended for documentation")

    # Author recommended
    if not raw.get("author"):
        warnings.append("Missing 'author' — recommended for attribution")

    return errors, warnings


def _validate_detection(detection: dict, errors: list[str]) -> list[str]:
    """Validate the detection block structure."""
    if not isinstance(detection, dict):
        errors.append("'detection' must be a mapping")
        return errors

    if "condition" not in detection:
        errors.append("Detection block missing 'condition' key")

    # Must have at least one selection besides condition
    selections = [k for k in detection if k != "condition"]
    if not selections:
        errors.append("Detection block must define at least one selection")

    if not errors:
        try:
            parse_detection(detection)
        except ValueError as exc:
            errors.append(f"Detection: {exc}")

    return errors


def _validate_tags(tags: list, warnings: list[str]) -> list[str]:
    """Validate ATT&CK tag format."""
    if not isinstance(tags, list):
        warnings.append("'tags' should be a list")
        return warnings

    for tag in tags:
        tag_str = str(tag)
        if tag_str.startswith("attack.") and not ATTACK_TAG_RE.match(tag_str):
            with_hyphens = tag_str.replace("_", "-")
            if ATTACK_TAG_RE.match(with_hyphens):
                warnings.append(f"Sigma writes the tag '{tag_str}' as '{with_hyphens}'")
            else:
                warnings.append(f"Malformed ATT&CK tag: '{tag_str}'")

    if not any(str(t).startswith("attack.t") for t in tags):
        warnings.append("No ATT&CK technique tags found — coverage mapping will be incomplete")

    return warnings
