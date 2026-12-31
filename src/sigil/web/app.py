"""FastAPI application for the SIGIL web dashboard.

The pages are the list of rules, one page for each rule, and the ATT&CK coverage.
:mod:`sigil.web.router` has the JSON endpoints. The app object is importable as
``sigil.web.app:app`` for the ``sigil dashboard`` command.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import Scope

import sigil
from sigil.attack.mapper import build_coverage
from sigil.attack.matrix import ATTACK_VERSION
from sigil.config import get_logs_dir
from sigil.models import ValidationResult
from sigil.tester.engine import evaluate_rule, missing_rules
from sigil.tester.log_loader import SampleLog, load_sample_logs
from sigil.web.lesson import build_lesson
from sigil.web.router import load_rules, rule_data
from sigil.web.router import router as api_router


class FreshStaticFiles(StaticFiles):
    """Static files that the browser checks for changes before it reuses its copy.

    Without this header a browser may pair new pages with the stylesheet of an older SIGIL.
    """

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache"
        return response


app = FastAPI(
    title="SIGIL Dashboard",
    description="Detection-as-Code dashboard for Sigma rules",
    version=sigil.__version__,
)

_WEB_DIR = Path(__file__).resolve().parent
app.mount("/static", FreshStaticFiles(directory=str(_WEB_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(_WEB_DIR / "templates"))
app.include_router(api_router)


@app.exception_handler(StarletteHTTPException)
async def show_error(request: Request, exc: StarletteHTTPException) -> Response:
    """Answer with a page, except where a program asks."""
    if request.url.path.startswith(("/api/", "/static/")):
        return await http_exception_handler(request, exc)
    return templates.TemplateResponse(
        request, "error.html", {"message": exc.detail}, status_code=exc.status_code)


def _test_status(check: ValidationResult, logs: list[SampleLog]) -> tuple[str, str]:
    """Return a CSS class and what the sample logs say about a rule."""
    if not check.rule:
        return "bad", "Invalid"
    try:
        results = evaluate_rule(check.rule, logs)
    except ValueError:
        return "unsure", "Can't be tested here"
    attacks = [r.actual_match for r in results if r.expected_match]
    others = [r.actual_match for r in results if not r.expected_match]
    missed, false_alarms = attacks.count(False), others.count(True)
    failures = []
    if missed:
        failures.append(f"misses {missed} of {_count(len(attacks), 'attack')}")
    if false_alarms:
        failures.append(f"raises {_count(false_alarms, 'false alarm')}")
    if failures:
        return "bad", " and ".join(failures).capitalize()
    if not attacks:
        return "unsure", "Not tested"
    ignored = f", ignores {_count(len(others), 'other event')}" if others else ""
    return "fine", f"Finds {_count(len(attacks), 'attack')}{ignored}"


def _count(number: int, thing: str) -> str:
    return f"{number} {thing}" if number == 1 else f"{number} {thing}s"


@app.get("/", response_class=HTMLResponse)
def rules_page(request: Request) -> HTMLResponse:
    """List the rules and how they do on the sample logs."""
    checked = load_rules()
    logs, problems = load_sample_logs(get_logs_dir())
    problems += missing_rules([check.rule for check in checked if check.rule], logs)
    return templates.TemplateResponse(request, "rules.html", {
        "rules": [(rule_data(check), *_test_status(check, logs)) for check in checked],
        "problems": problems,
    })


@app.get("/rules")
def old_rules_address() -> RedirectResponse:
    """The list was here before it became the first page."""
    return RedirectResponse("/")


@app.get("/rules/{rule_id}", response_class=HTMLResponse)
def rule_page(request: Request, rule_id: str) -> HTMLResponse:
    """Explain one rule from a sample event to its queries."""
    for check in load_rules():
        if check.rule and check.rule.id.lower() == rule_id.lower():
            logs, _ = load_sample_logs(get_logs_dir())
            return templates.TemplateResponse(request, "rule.html", build_lesson(check.rule, logs))
    raise HTTPException(status_code=404, detail="There is no valid rule with this id.")


@app.get("/coverage", response_class=HTMLResponse)
def coverage_page(request: Request) -> HTMLResponse:
    """Show which ATT&CK techniques have a rule."""
    rules = [check.rule for check in load_rules() if check.rule]
    return templates.TemplateResponse(request, "coverage.html", {
        "report": build_coverage(rules),
        "attack_version": ATTACK_VERSION,
        "titles": {rule.id: rule.title for rule in rules},
    })
