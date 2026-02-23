"""MITRE ATT&CK coverage analysis from Sigma rule tags.

Scans a directory of Sigma rules, extracts ATT&CK technique IDs from their
tags, and produces a :class:`~sigil.models.CoverageReport` showing which
techniques are covered, how many rules map to each, and where the gaps are.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from sigil.attack.matrix import ENTERPRISE_MATRIX, TACTICS
from sigil.models import AttackCoverage, CoverageReport, SigmaRule
from sigil.validator.schema import parse_rule_file

logger = logging.getLogger(__name__)

# Matches tags like "attack.t1059" or "attack.t1059.001" (case-insensitive).
_TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def extract_attack_tags(rule: SigmaRule) -> list[str]:
    """Extract ATT&CK technique IDs from a parsed Sigma rule's tags.

    Tags follow the Sigma convention ``attack.tXXXX`` or
    ``attack.tXXXX.XXX``.  The returned IDs are normalised to uppercase
    (e.g. ``T1059.001``).

    Args:
        rule: A parsed :class:`~sigil.models.SigmaRule` instance.

    Returns:
        De-duplicated list of technique IDs found in the rule's tags,
        sorted alphabetically.
    """
    seen: set[str] = set()
    for tag in rule.tags:
        match = _TECHNIQUE_TAG_RE.match(tag)
        if match:
            seen.add(match.group(1).upper())
    return sorted(seen)


def build_coverage(rules_dir: Path) -> CoverageReport:
    """Build a full ATT&CK coverage report from a directory of Sigma rules.

    The function recursively walks *rules_dir* for ``*.yml`` files, parses
    each one, extracts technique tags, and cross-references them against
    :data:`~sigil.attack.matrix.ENTERPRISE_MATRIX`.

    Args:
        rules_dir: Root directory containing ``.yml`` Sigma rule files.

    Returns:
        A :class:`~sigil.models.CoverageReport` with per-tactic coverage,
        overall statistics, and a list of uncovered techniques (gaps).
    """
    # -- Collect technique -> rule mappings --------------------------------
    technique_rules: dict[str, list[str]] = {}

    for yml_path in sorted(rules_dir.rglob("*.yml")):
        try:
            rule = parse_rule_file(yml_path)
        except Exception:
            logger.warning("Skipping unparseable rule: %s", yml_path)
            continue

        technique_ids = extract_attack_tags(rule)
        for tid in technique_ids:
            technique_rules.setdefault(tid, []).append(rule.id)

    # -- Build per-technique coverage entries --------------------------------
    tactics_map: dict[str, list[AttackCoverage]] = {t: [] for t in TACTICS}
    gaps: list[AttackCoverage] = []
    covered_count = 0

    for tech_id, info in ENTERPRISE_MATRIX.items():
        rule_ids = technique_rules.get(tech_id, [])
        rule_count = len(rule_ids)

        if rule_count > 0:
            covered_count += 1

        # A technique may belong to multiple tactics; record it under each.
        for tactic in info["tactics"]:
            entry = AttackCoverage(
                technique_id=tech_id,
                technique_name=info["name"],
                tactic=tactic,
                rule_count=rule_count,
                rule_ids=rule_ids,
            )
            tactics_map[tactic].append(entry)

            if rule_count == 0:
                gaps.append(entry)

    total = len(ENTERPRISE_MATRIX)
    pct = round((covered_count / total) * 100, 2) if total else 0.0

    return CoverageReport(
        total_techniques_covered=covered_count,
        total_techniques_in_matrix=total,
        coverage_percentage=pct,
        tactics=tactics_map,
        gaps=gaps,
    )


def get_technique_info(technique_id: str) -> dict | None:
    """Look up a technique's name and tactics from the static matrix.

    Args:
        technique_id: ATT&CK technique ID, e.g. ``"T1059.001"``.

    Returns:
        A dict with ``"name"`` and ``"tactics"`` keys, or ``None`` if the
        ID is not present in the local matrix subset.
    """
    return ENTERPRISE_MATRIX.get(technique_id.upper())
