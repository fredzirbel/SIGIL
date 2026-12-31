"""API router for the SIGIL web dashboard.

Exposes JSON endpoints for ATT&CK coverage data and rule validation
results, consumed by the dashboard template or external tooling.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException

from sigil.attack.mapper import build_coverage, extract_attack_tags
from sigil.attack.matrix import ATTACK_VERSION
from sigil.config import get_rules_dir
from sigil.models import ValidationResult
from sigil.validator.schema import validate_directory

router = APIRouter(prefix="/api", tags=["api"])


def load_rules() -> list[ValidationResult]:
    """Read the rules for one request.

    Raises:
        HTTPException: If the folder is missing. That is not the same as no rules.
    """
    rules_dir = get_rules_dir()
    if not rules_dir.is_dir():
        raise HTTPException(
            status_code=500,
            detail="The rules folder is missing. Check rules_dir in the config folder.",
        )
    return validate_directory(rules_dir)


def rule_data(check: ValidationResult) -> dict:
    """Describe a rule for the page and the API. An invalid rule keeps its file name."""
    rule = check.rule
    return {
        "title": rule.title if rule else Path(check.rule_path).name,
        "id": rule.id if rule else "",
        "status": rule.status.value if rule and rule.status else "",
        "level": rule.level.value if rule and rule.level else "",
        "description": rule.description if rule else "",
        "author": rule.author if rule else "",
        "valid": check.valid,
        "errors": check.errors,
        "warnings": check.warnings,
        "attack_tags": extract_attack_tags(rule) if rule else [],
        "tags": rule.tags if rule else [],
    }


@router.get("/coverage")
def get_coverage() -> dict:
    """Return ATT&CK coverage data as JSON.

    Returns:
        Dict containing coverage percentage, per-tactic breakdowns,
        covered technique counts, and gap list.
    """
    report = build_coverage(check.rule for check in load_rules() if check.rule)

    tactics_data: dict[str, list[dict]] = {}
    for tactic, coverages in report.tactics.items():
        tactics_data[tactic] = [
            {
                "technique_id": c.technique_id,
                "technique_name": c.technique_name,
                "rule_count": c.rule_count,
                "rule_ids": c.rule_ids,
            }
            for c in coverages
        ]

    gaps_data = [
        {
            "technique_id": g.technique_id,
            "technique_name": g.technique_name,
            "tactic": g.tactic,
        }
        for g in report.gaps
    ]

    return {
        "attack_version": ATTACK_VERSION,
        "coverage_percentage": report.coverage_percentage,
        "total_techniques_covered": report.total_techniques_covered,
        "total_techniques_in_matrix": report.total_techniques_in_matrix,
        "tactics": tactics_data,
        "gaps": gaps_data,
        "generated_at": report.generated_at.isoformat(),
    }


@router.get("/rules")
def get_rules() -> dict:
    """Return all rules with validation status as JSON.

    Returns:
        Dict with a ``rules`` list containing each rule's metadata,
        validation result, and ATT&CK technique tags.
    """
    rules_dir = get_rules_dir()
    rules = [
        {**rule_data(check), "file_path": str(Path(check.rule_path).relative_to(rules_dir))}
        for check in load_rules()
    ]
    return {"rules": rules, "total": len(rules)}
