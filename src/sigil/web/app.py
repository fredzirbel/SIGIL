"""FastAPI application for the SIGIL web dashboard.

Serves an ATT&CK coverage heatmap at ``/`` and JSON API endpoints via
:mod:`sigil.web.router`.  The app object is importable as
``sigil.web.app:app`` for the CLI ``sigil dashboard`` command.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import sigil
from sigil.attack.mapper import build_coverage
from sigil.attack.matrix import TACTICS
from sigil.web.router import load_rules, rule_data
from sigil.web.router import router as api_router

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


def _page_context(active_page: str) -> dict:
    """Collect the coverage and rule data that both pages show.

    Args:
        active_page: The page to highlight in the navigation.

    Returns:
        Template variables for ``dashboard.html`` and ``rules.html``.
    """
    checked = load_rules()
    report = build_coverage(check.rule for check in checked if check.rule)

    tactic_techniques = {
        tactic: sorted(report.tactics.get(tactic, []), key=lambda c: c.technique_id)
        for tactic in TACTICS
    }
    tactic_covered = {
        tactic: sum(1 for c in techniques if c.rule_count > 0)
        for tactic, techniques in tactic_techniques.items()
    }
    max_rows = max((len(techs) for techs in tactic_techniques.values()), default=0)

    return {
        "active_page": active_page,
        "version": sigil.__version__,
        "tactics": TACTICS,
        "tactic_techniques": tactic_techniques,
        "tactic_covered": tactic_covered,
        "max_rows": max_rows,
        "coverage_pct": report.coverage_percentage,
        "covered_count": report.total_techniques_covered,
        "total_count": report.total_techniques_in_matrix,
        "rules": [rule_data(check) for check in checked],
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    """Render the ATT&CK coverage heatmap."""
    return templates.TemplateResponse(request, "dashboard.html", _page_context("dashboard"))


@app.get("/rules", response_class=HTMLResponse)
def rules_page(request: Request) -> HTMLResponse:
    """Render the list of detection rules."""
    return templates.TemplateResponse(request, "rules.html", _page_context("rules"))
