"""FastAPI application for the SIGIL web dashboard.

Serves an ATT&CK coverage heatmap at ``/`` and JSON API endpoints via
:mod:`sigil.web.router`.  The app object is importable as
``sigil.web.app:app`` for the CLI ``sigil dashboard`` command.
"""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import sigil
from sigil.attack.mapper import build_coverage, extract_attack_tags
from sigil.attack.matrix import TACTICS
from sigil.config import load_config
from sigil.validator.schema import parse_rule_file, validate_directory
from sigil.web.router import router as api_router

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SIGIL Dashboard",
    description="Detection-as-Code coverage dashboard for Sigma rules",
    version=sigil.__version__,
)

# Paths relative to this file
_WEB_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _WEB_DIR / "static"
_TEMPLATES_DIR = _WEB_DIR / "templates"

app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

# Include API router
app.include_router(api_router)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _rules_dir() -> Path:
    """Resolve the rules directory from configuration or default."""
    config = load_config()
    raw = config.get("rules_dir", "rules")
    path = Path(raw)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent.parent.parent / raw
    return path.resolve()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request) -> HTMLResponse:
    """Render the ATT&CK coverage heatmap dashboard.

    Args:
        request: The incoming HTTP request.

    Returns:
        Rendered HTML dashboard page.
    """
    rules_dir = _rules_dir()

    # Build coverage report
    report = build_coverage(rules_dir)

    # Build per-tactic technique lists (sorted by technique ID)
    tactic_techniques: dict[str, list[dict]] = {}
    tactic_covered: dict[str, int] = {}

    for tactic in TACTICS:
        coverages = report.tactics.get(tactic, [])
        sorted_coverages = sorted(coverages, key=lambda c: c.technique_id)
        tactic_techniques[tactic] = [
            {
                "technique_id": c.technique_id,
                "technique_name": c.technique_name,
                "rule_count": c.rule_count,
            }
            for c in sorted_coverages
        ]
        tactic_covered[tactic] = sum(1 for c in sorted_coverages if c.rule_count > 0)

    # Maximum number of rows for the heatmap grid
    max_rows = max(
        (len(techs) for techs in tactic_techniques.values()),
        default=0,
    )

    # Build rules list with validation data
    validation_results = validate_directory(rules_dir)
    validation_map = {r.rule_path: r for r in validation_results}

    rules_data: list[dict] = []
    for yml_path in sorted(rules_dir.rglob("*.yml")):
        try:
            rule = parse_rule_file(yml_path)
        except Exception:
            continue

        vr = validation_map.get(str(yml_path))
        attack_tags = extract_attack_tags(rule)

        rules_data.append({
            "title": rule.title,
            "level": rule.level.value,
            "status": rule.status.value,
            "valid": vr.valid if vr else False,
            "attack_tags": attack_tags,
        })

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "active_page": "dashboard",
            "version": sigil.__version__,
            "tactics": TACTICS,
            "tactic_techniques": tactic_techniques,
            "tactic_covered": tactic_covered,
            "max_rows": max_rows,
            "coverage_pct": report.coverage_percentage,
            "covered_count": report.total_techniques_covered,
            "total_count": report.total_techniques_in_matrix,
            "rule_count": len(rules_data),
            "rules": rules_data,
        },
    )


@app.get("/rules", response_class=HTMLResponse)
async def rules_page(request: Request) -> HTMLResponse:
    """Render a dedicated rules listing page.

    Args:
        request: The incoming HTTP request.

    Returns:
        Rendered HTML rules page (reuses dashboard template's rules section).
    """
    rules_dir = _rules_dir()
    report = build_coverage(rules_dir)

    validation_results = validate_directory(rules_dir)
    validation_map = {r.rule_path: r for r in validation_results}

    rules_data: list[dict] = []
    for yml_path in sorted(rules_dir.rglob("*.yml")):
        try:
            rule = parse_rule_file(yml_path)
        except Exception:
            continue

        vr = validation_map.get(str(yml_path))
        attack_tags = extract_attack_tags(rule)

        rules_data.append({
            "title": rule.title,
            "level": rule.level.value,
            "status": rule.status.value,
            "valid": vr.valid if vr else False,
            "attack_tags": attack_tags,
        })

    tactic_techniques: dict[str, list[dict]] = {}
    tactic_covered: dict[str, int] = {}
    for tactic in TACTICS:
        coverages = report.tactics.get(tactic, [])
        sorted_coverages = sorted(coverages, key=lambda c: c.technique_id)
        tactic_techniques[tactic] = [
            {
                "technique_id": c.technique_id,
                "technique_name": c.technique_name,
                "rule_count": c.rule_count,
            }
            for c in sorted_coverages
        ]
        tactic_covered[tactic] = sum(1 for c in sorted_coverages if c.rule_count > 0)

    max_rows = max(
        (len(techs) for techs in tactic_techniques.values()),
        default=0,
    )

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "active_page": "rules",
            "version": sigil.__version__,
            "tactics": TACTICS,
            "tactic_techniques": tactic_techniques,
            "tactic_covered": tactic_covered,
            "max_rows": max_rows,
            "coverage_pct": report.coverage_percentage,
            "covered_count": report.total_techniques_covered,
            "total_count": report.total_techniques_in_matrix,
            "rule_count": len(rules_data),
            "rules": rules_data,
        },
    )
