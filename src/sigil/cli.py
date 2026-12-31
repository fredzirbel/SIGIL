"""SIGIL command-line interface.

Provides ``argparse`` subcommands for each stage of the Detection-as-Code
pipeline: validate, convert, test, coverage, and a combined ``pipeline``
command that chains them all.  A ``dashboard`` subcommand launches the
FastAPI web UI.

Entry point:
    ``sigil = sigil.cli:main`` (registered in ``pyproject.toml``).

Usage examples::

    sigil validate rules/
    sigil convert rules/ -t splunk
    sigil test rules/ -l sample_logs/
    sigil coverage rules/
    sigil pipeline rules/ -t splunk -l sample_logs/
    sigil dashboard

Each command prints a short summary. ``--details`` shows everything behind it.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sigil.models import ConversionResult, TestResult, TestVerdict

# ---------------------------------------------------------------------------
# Lazy helpers — keep top-level import lightweight so ``--help`` is instant.
# ---------------------------------------------------------------------------

console = Console()
err_console = Console(stderr=True)


def _resolve_dir(raw: str, label: str) -> Path:
    """Resolve a CLI directory argument to an absolute ``Path``.

    Args:
        raw: The raw string from argparse.
        label: Human-readable name used in error messages.

    Returns:
        Resolved ``Path`` object.

    Raises:
        SystemExit: If the path does not exist or is not a directory.
    """
    path = Path(raw).resolve()
    if not path.exists():
        err_console.print(f"[red]Error:[/red] {label} not found: {path}")
        raise SystemExit(1)
    if not path.is_dir():
        err_console.print(f"[red]Error:[/red] {label} is not a directory: {path}")
        raise SystemExit(1)
    return path


# =========================================================================
# Output
# =========================================================================


def _say(ok: bool, text: str) -> None:
    """Print one result line. Words, not symbols: some Windows terminals lack those."""
    style, word = ("green", "OK  ") if ok else ("bold red", "FAIL")
    console.print(Text.assemble((word, style), "  ", text))


def _say_problems(problems: list[str]) -> None:
    for problem in problems:
        console.print(Padding(Text(problem), (0, 0, 0, 6)))


def _describe(result: TestResult) -> str:
    """Say in words what a test showed."""
    return {
        TestVerdict.TRUE_POSITIVE: "found, as it should",
        TestVerdict.TRUE_NEGATIVE: "ignored, as it should",
        TestVerdict.FALSE_POSITIVE: "FOUND BY MISTAKE (false positive)",
        TestVerdict.FALSE_NEGATIVE: "MISSED (false negative)",
    }[result.verdict]


# =========================================================================
# Subcommand: validate
# =========================================================================


def cmd_validate(args: argparse.Namespace) -> int:
    """Check all Sigma rules in a directory. Return 0 if every rule is valid."""
    from sigil.validator.schema import validate_directory

    results = validate_directory(_resolve_dir(args.rules_dir, "Rules directory"))
    valid = sum(r.valid for r in results)
    ok = bool(results) and valid == len(results)

    _say(ok, f"{valid} of {len(results)} rules are valid")
    if not results:
        _say_problems([f"No .yml rule files in {args.rules_dir}"])
    for r in results:
        _say_problems([f"{Path(r.rule_path).name}: {error}" for error in r.errors])
        if args.details:
            _say_problems([f"{Path(r.rule_path).name}: note: {w}" for w in r.warnings])
    return 0 if ok else 1


# =========================================================================
# Subcommand: convert
# =========================================================================

_QUERY_SUFFIX = {"splunk": ".spl", "sentinel": ".kql"}


def _save_queries(results: list[ConversionResult], out_dir: Path, target: str) -> int:
    """Write each converted query to its own file, named after the rule title.

    Returns:
        Number of files written.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    names: set[str] = set()
    for result in results:
        if result.errors:
            continue
        name = re.sub(r"[^a-z0-9]+", "_", result.rule_title.lower()).strip("_")
        if not name or name in names:  # "Test - Case" and "Test Case" give the same name
            name = f"{name}_{result.rule_id}".strip("_")
        names.add(name)
        path = out_dir / f"{name}{_QUERY_SUFFIX[target]}"
        path.write_text(result.query + "\n", encoding="utf-8")
    return len(names)


def cmd_convert(args: argparse.Namespace) -> int:
    """Convert all Sigma rules in a directory. Return 0 if every conversion worked."""
    from sigil.converter.sentinel import SentinelConverter
    from sigil.converter.splunk import SplunkConverter
    from sigil.validator.schema import validate_directory

    converter = SplunkConverter() if args.target == "splunk" else SentinelConverter()
    checked = validate_directory(_resolve_dir(args.rules_dir, "Rules directory"))

    results = []
    for check in checked:
        path = Path(check.rule_path)
        if check.rule:
            raw_yaml = path.read_text(encoding="utf-8")
            results.append(converter.convert(raw_yaml, check.rule.id, check.rule.title))
        else:
            results.append(ConversionResult(
                rule_id="", rule_title=path.name, target=args.target, query="",
                errors=check.errors,
            ))

    if args.details:
        for r in results:
            if r.query:
                console.print(Text(r.rule_title, style="bold"))
                console.print(Text(r.query + "\n"), soft_wrap=True)  # so it can be copied

    converted = sum(not r.errors for r in results)
    ok = bool(results) and converted == len(results)
    _say(ok, f"{converted} of {len(results)} rules converted to {converter.name}")
    for r in results:
        _say_problems([f"{r.rule_title}: {error}" for error in r.errors])

    if args.output:
        saved = _save_queries(results, Path(args.output), args.target)
        console.print(f"      Saved {saved} queries to {args.output}", soft_wrap=True)
    return 0 if ok else 1


# =========================================================================
# Subcommand: test
# =========================================================================


def cmd_test(args: argparse.Namespace) -> int:
    """Test all Sigma rules against sample log files.

    Returns:
        Exit code: 0 if every rule was tested and gave the expected result, 1 otherwise.
    """
    from sigil.tester.engine import evaluate_ruleset

    results, problems = evaluate_ruleset(
        _resolve_dir(args.rules_dir, "Rules directory"),
        _resolve_dir(args.logs_dir, "Logs directory"),
        part=args.part,
    )
    wrong = [r for r in results if r.expected_match != r.actual_match]

    _say(
        not wrong and not problems,
        f"{len(results) - len(wrong)} of {len(results)} sample tests are correct",
    )
    _say_problems([f"{r.rule_title}: {Path(r.log_file).name} {_describe(r)}" for r in wrong])
    _say_problems(problems)

    if args.details and results:
        table = Table()
        table.add_column("Rule", style="cyan")
        table.add_column("Sample log", overflow="fold")
        table.add_column("Result")
        last = ""
        for r in results:
            title = r.rule_title if r.rule_title != last else ""
            table.add_row(title, Path(r.log_file).name, _describe(r))
            last = r.rule_title
        console.print(table)
    return 1 if wrong or problems else 0


# =========================================================================
# Subcommand: coverage
# =========================================================================


def cmd_coverage(args: argparse.Namespace) -> int:
    """Show which ATT&CK techniques have a rule. Always returns 0: a gap is no failure."""
    from sigil.attack.mapper import build_coverage
    from sigil.validator.schema import validate_directory

    checked = validate_directory(_resolve_dir(args.rules_dir, "Rules directory"))
    rules = [check.rule for check in checked if check.rule]
    report = build_coverage(rules)

    console.print(
        f"      {report.total_techniques_covered} of the {report.total_techniques_in_matrix} "
        "ATT&CK techniques that SIGIL lists have a rule", highlight=False,
    )
    if invalid := len(checked) - len(rules):
        _say_problems([f"Not counted: {invalid} invalid rules. See 'sigil validate'"])

    if args.details:
        table = Table()
        table.add_column("Tactic", style="cyan")
        table.add_column("With a rule", justify="right")
        table.add_column("Without a rule yet")
        for tactic, entries in report.tactics.items():
            gaps = [e.technique_id for e in entries if not e.rule_count]
            table.add_row(
                tactic.replace("_", " ").capitalize(),
                f"{len(entries) - len(gaps)} of {len(entries)}",
                ", ".join(gaps),
            )
        console.print(table)
    return 0


# =========================================================================
# Subcommand: pipeline
# =========================================================================


def cmd_pipeline(args: argparse.Namespace) -> int:
    """Validate, convert, test and show coverage. Return 0 if everything passed."""
    if cmd_validate(args):
        console.print("\nFix the rules first. Nothing was converted or tested.")
        return 1

    failed = cmd_convert(args) + cmd_test(args)
    cmd_coverage(args)

    if failed:
        console.print("\n[bold red]The pipeline failed.[/bold red] See the lines after FAIL.")
        return 1
    console.print(
        f"\n[green]Everything passed.[/green] This checked the rules on this computer. "
        f"The queries have not been run in {args.target.capitalize()}."
    )
    if not args.details:
        console.print("Add --details to see each query, test and technique.")
    return 0


# =========================================================================
# Subcommand: dashboard
# =========================================================================


def cmd_dashboard(args: argparse.Namespace) -> int:
    """Launch the FastAPI web dashboard.

    Args:
        args: Parsed CLI arguments (expects ``host``, ``port``).

    Returns:
        Exit code — 0 on clean shutdown.
    """
    import uvicorn

    from sigil.config import load_config

    config = load_config()
    host = args.host or config.get("dashboard", {}).get("host", "127.0.0.1")
    port = args.port or config.get("dashboard", {}).get("port", 8000)

    console.print(
        Panel(
            f"Starting SIGIL dashboard at [cyan]http://{host}:{port}[/cyan]\n"
            f"Press [bold]Ctrl+C[/bold] to stop.",
            title="Dashboard",
            border_style="green",
        )
    )

    uvicorn.run(
        "sigil.web:app",
        host=host,
        port=port,
        reload=False,
    )

    return 0


# =========================================================================
# Argument parser
# =========================================================================


def _add_details(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--details", action="store_true", help="Show everything, not a summary")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser with all subcommands.

    Returns:
        Configured ``ArgumentParser`` instance.
    """
    parser = argparse.ArgumentParser(
        prog="sigil",
        description=(
            "SIGIL -- Sigma Intelligence Governance & Integration Layer. "
            "Detection-as-Code pipeline for Sigma rules."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # -- validate --------------------------------------------------------
    p_validate = subparsers.add_parser(
        "validate",
        help="Validate Sigma rules against the specification",
    )
    p_validate.add_argument(
        "rules_dir",
        help="Directory containing Sigma YAML rule files",
    )
    _add_details(p_validate)
    p_validate.set_defaults(func=cmd_validate)

    # -- convert ---------------------------------------------------------
    p_convert = subparsers.add_parser(
        "convert",
        help="Convert Sigma rules to a target SIEM query language",
    )
    p_convert.add_argument(
        "rules_dir",
        help="Directory containing Sigma YAML rule files",
    )
    p_convert.add_argument(
        "-t",
        "--target",
        required=True,
        choices=["splunk", "sentinel"],
        help="Target SIEM platform",
    )
    p_convert.add_argument(
        "-o",
        "--output",
        default=None,
        help="Also save each full query to a file in this directory",
    )
    p_convert.set_defaults(func=cmd_convert, details=True)

    # -- test ------------------------------------------------------------
    p_test = subparsers.add_parser(
        "test",
        help="Test Sigma rules against sample log files",
    )
    p_test.add_argument(
        "rules_dir",
        help="Directory containing Sigma YAML rule files",
    )
    p_test.add_argument(
        "-l",
        "--logs-dir",
        dest="logs_dir",
        required=True,
        help="Directory containing sample log JSON files",
    )
    p_test.add_argument(
        "--part",
        action="store_true",
        help="The folder holds only a part of the rules, so don't report missing ones",
    )
    _add_details(p_test)
    p_test.set_defaults(func=cmd_test)

    # -- coverage --------------------------------------------------------
    p_coverage = subparsers.add_parser(
        "coverage",
        help="Show MITRE ATT&CK coverage summary",
    )
    p_coverage.add_argument(
        "rules_dir",
        help="Directory containing Sigma YAML rule files",
    )
    _add_details(p_coverage)
    p_coverage.set_defaults(func=cmd_coverage)

    # -- pipeline --------------------------------------------------------
    p_pipeline = subparsers.add_parser(
        "pipeline",
        help="Run the full pipeline: validate + convert + test + coverage",
    )
    p_pipeline.add_argument(
        "rules_dir",
        help="Directory containing Sigma YAML rule files",
    )
    p_pipeline.add_argument(
        "-t",
        "--target",
        required=True,
        choices=["splunk", "sentinel"],
        help="Target SIEM platform",
    )
    p_pipeline.add_argument(
        "-l",
        "--logs-dir",
        dest="logs_dir",
        required=True,
        help="Directory containing sample log JSON files",
    )
    _add_details(p_pipeline)
    p_pipeline.set_defaults(func=cmd_pipeline, output=None, part=False)

    # -- dashboard -------------------------------------------------------
    p_dashboard = subparsers.add_parser(
        "dashboard",
        help="Launch the FastAPI web dashboard",
    )
    p_dashboard.add_argument(
        "--host",
        default=None,
        help="Bind address (default: 127.0.0.1)",
    )
    p_dashboard.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default: 8000)",
    )
    p_dashboard.set_defaults(func=cmd_dashboard)

    return parser


# =========================================================================
# Entry point
# =========================================================================


def main() -> None:
    """Parse arguments and dispatch to the appropriate subcommand.

    This function is the console-script entry point referenced in
    ``pyproject.toml`` as ``sigil.cli:main``.
    """
    parser = build_parser()
    args = parser.parse_args()
    exit_code = args.func(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
