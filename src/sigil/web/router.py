"""API router for the SIGIL web dashboard.

Exposes JSON endpoints for ATT&CK coverage data and rule validation
results, consumed by the dashboard template or external tooling.
"""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import APIRouter, HTTPException

from sigil.attack.mapper import build_coverage, extract_attack_tags
from sigil.config import load_config
from sigil.validator.schema import parse_rule_file, validate_directory

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["api"])


def _rules_dir() -> Path:
    """Resolve the rules directory from configuration or default."""
    config = load_config()
    raw = config.get("rules_dir", "rules")
    path = Path(raw)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent.parent.parent / raw
    return path.resolve()


@router.get("/coverage")
def get_coverage() -> dict:
    """Return ATT&CK coverage data as JSON.

    Returns:
        Dict containing coverage percentage, per-tactic breakdowns,
        covered technique counts, and gap list.
    """
    rules_dir = _rules_dir()
    if not rules_dir.is_dir():
        raise HTTPException(
            status_code=500,
            detail=f"Rules directory not found: {rules_dir}",
        )

    report = build_coverage(rules_dir)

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
    rules_dir = _rules_dir()
    if not rules_dir.is_dir():
        raise HTTPException(
            status_code=500,
            detail=f"Rules directory not found: {rules_dir}",
        )

    validation_results = validate_directory(rules_dir)
    validation_map = {r.rule_path: r for r in validation_results}

    rules_data: list[dict] = []
    for yml_path in sorted(rules_dir.rglob("*.yml")):
        try:
            rule = parse_rule_file(yml_path)
        except Exception:
            logger.warning("Skipping unparseable rule: %s", yml_path)
            continue

        vr = validation_map.get(str(yml_path))
        attack_tags = extract_attack_tags(rule)

        rules_data.append({
            "title": rule.title,
            "id": rule.id,
            "status": rule.status.value,
            "level": rule.level.value,
            "description": rule.description,
            "author": rule.author,
            "file_path": str(yml_path.relative_to(rules_dir)),
            "valid": vr.valid if vr else False,
            "errors": vr.errors if vr else [],
            "warnings": vr.warnings if vr else [],
            "attack_tags": attack_tags,
            "tags": rule.tags,
        })

    return {"rules": rules_data, "total": len(rules_data)}
