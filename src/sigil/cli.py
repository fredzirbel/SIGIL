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
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sigil.models import ConversionResult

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
# Subcommand: validate
# =========================================================================


def cmd_validate(args: argparse.Namespace) -> int:
    """Run schema validation on all Sigma rules in a directory.

    Args:
        args: Parsed CLI arguments (expects ``rules_dir``).

    Returns:
        Exit code — 0 if all rules are valid, 1 otherwise.
    """
    from sigil.validator.schema import validate_directory

    rules_dir = _resolve_dir(args.rules_dir, "Rules directory")
    results = validate_directory(rules_dir)

    if not results:
        console.print("[yellow]No .yml rule files found.[/yellow]")
        return 1

    # Build Rich table
    table = Table(title="Validation Results", show_lines=True)
    table.add_column("Rule", style="cyan", no_wrap=True, max_width=60)
    table.add_column("Valid", justify="center")
    table.add_column("Errors", style="red")
    table.add_column("Warnings", style="yellow")

    failures = 0
    for r in results:
        status = "[green]PASS[/green]" if r.valid else "[red]FAIL[/red]"
        if not r.valid:
            failures += 1
        table.add_row(
            Path(r.rule_path).name,
            status,
            Text("\n".join(r.errors) or "-"),
            Text("\n".join(r.warnings) or "-"),
        )

    console.print(table)

    total = len(results)
    passed = total - failures
    summary = (
        f"[green]{passed}[/green] passed, "
        f"[red]{failures}[/red] failed out of {total} rules"
    )
    console.print(Panel(summary, title="Summary", border_style="blue"))

    return 1 if failures else 0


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
    """Convert all Sigma rules in a directory to a target SIEM query language.

    Args:
        args: Parsed CLI arguments (expects ``rules_dir``, ``target``).

    Returns:
        Exit code — 0 if all conversions succeed, 1 otherwise.
    """
    from sigil.converter.sentinel import SentinelConverter
    from sigil.converter.splunk import SplunkConverter
    from sigil.validator.schema import validate_directory

    rules_dir = _resolve_dir(args.rules_dir, "Rules directory")
    target = args.target.lower()

    converter: SplunkConverter | SentinelConverter
    if target == "splunk":
        converter = SplunkConverter()
    elif target == "sentinel":
        converter = SentinelConverter()
    else:
        err_console.print(f"[red]Error:[/red] Unsupported target: {target}")
        return 1

    checked = validate_directory(rules_dir)
    if not checked:
        console.print("[yellow]No .yml rule files found.[/yellow]")
        return 1

    results = []
    for check in checked:
        path = Path(check.rule_path)
        if not check.rule:
            results.append(ConversionResult(
                rule_id="", rule_title=path.name, target=target, query="", errors=check.errors,
            ))
            continue

        raw_yaml = path.read_text(encoding="utf-8")
        result = converter.convert(raw_yaml, check.rule.id, check.rule.title)
        results.append(result)

    # Build Rich table
    table = Table(title=f"Conversion Results ({converter.name})", show_lines=True)
    table.add_column("Rule", style="cyan", max_width=50)
    table.add_column("Status", justify="center")
    table.add_column("Query / Error", overflow="fold")

    errors = 0
    for r in results:
        if r.errors:
            errors += 1
            table.add_row(
                r.rule_title,
                "[red]FAIL[/red]",
                Text("\n".join(r.errors)),
            )
        else:
            table.add_row(
                r.rule_title,
                "[green]OK[/green]",
                Text(r.query),
            )

    console.print(table)

    if args.output:
        saved = _save_queries(results, Path(args.output), target)
        console.print(f"Saved {saved} queries to {args.output}")

    succeeded = len(results) - errors
    summary = (
        f"[green]{succeeded}[/green] converted, "
        f"[red]{errors}[/red] failed out of {len(results)} rules "
        f"(target: {target})"
    )
    console.print(Panel(summary, title="Summary", border_style="blue"))

    return 1 if errors else 0


# =========================================================================
# Subcommand: test
# =========================================================================


def cmd_test(args: argparse.Namespace) -> int:
    """Test all Sigma rules against sample log files.

    Args:
        args: Parsed CLI arguments (expects ``rules_dir``, ``logs_dir``).

    Returns:
        Exit code — 0 if every rule was tested and gave the expected result, 1 otherwise.
    """
    from sigil.tester.engine import evaluate_ruleset

    rules_dir = _resolve_dir(args.rules_dir, "Rules directory")
    logs_dir = _resolve_dir(args.logs_dir, "Logs directory")

    results, problems = evaluate_ruleset(rules_dir, logs_dir)

    table = Table(title="Test Results", show_lines=True)
    table.add_column("Rule ID", style="cyan", max_width=38)
    table.add_column("Log File", max_width=40)
    table.add_column("Expected", justify="center")
    table.add_column("Actual", justify="center")
    table.add_column("Verdict", justify="center")

    verdict_styles = {
        "true_positive": "[green]TP[/green]",
        "true_negative": "[green]TN[/green]",
        "false_positive": "[red]FP[/red]",
        "false_negative": "[red]FN[/red]",
    }

    bad_verdicts = 0
    for r in results:
        verdict_display = verdict_styles.get(r.verdict.value, r.verdict.value)
        if r.verdict.value in ("false_positive", "false_negative"):
            bad_verdicts += 1
        table.add_row(
            r.rule_id[:36],
            Path(r.log_file).name,
            "match" if r.expected_match else "no match",
            "match" if r.actual_match else "no match",
            verdict_display,
        )

    if results:
        console.print(table)

    for problem in problems:
        console.print(Text.assemble(("Problem: ", "bold red"), problem))

    good = len(results) - bad_verdicts
    summary = (
        f"[green]{good}[/green] correct, "
        f"[red]{bad_verdicts}[/red] mismatches out of {len(results)} tests, "
        f"[red]{len(problems)}[/red] problems"
    )
    console.print(Panel(summary, title="Summary", border_style="blue"))

    return 1 if bad_verdicts or problems else 0


# =========================================================================
# Subcommand: coverage
# =========================================================================


def cmd_coverage(args: argparse.Namespace) -> int:
    """Display MITRE ATT&CK coverage summary for a set of rules.

    Args:
        args: Parsed CLI arguments (expects ``rules_dir``).

    Returns:
        Exit code — always 0 (coverage is informational).
    """
    from sigil.attack.mapper import build_coverage
    from sigil.validator.schema import validate_directory

    rules_dir = _resolve_dir(args.rules_dir, "Rules directory")
    checked = validate_directory(rules_dir)
    rules = [check.rule for check in checked if check.rule]
    report = build_coverage(rules)

    if invalid := len(checked) - len(rules):
        console.print(
            f"[yellow]Not counted: {invalid} invalid rules.[/yellow] "
            "Run 'sigil validate' for details."
        )

    # Header panel
    pct = report.coverage_percentage
    colour = "green" if pct >= 50 else ("yellow" if pct >= 25 else "red")
    header = (
        f"Techniques covered: [{colour}]{report.total_techniques_covered}"
        f"[/{colour}] / {report.total_techniques_in_matrix}  "
        f"([{colour}]{pct:.1f}%[/{colour}])"
    )
    console.print(Panel(header, title="ATT&CK Coverage", border_style="blue"))

    # Per-tactic breakdown
    if report.tactics:
        table = Table(title="Coverage by Tactic", show_lines=True)
        table.add_column("Tactic", style="cyan")
        table.add_column("Techniques", justify="right")
        table.add_column("Rules", justify="right")

        for tactic, coverages in sorted(report.tactics.items()):
            technique_count = len(coverages)
            rule_count = sum(c.rule_count for c in coverages)
            table.add_row(tactic, str(technique_count), str(rule_count))

        console.print(table)

    # Gaps
    if report.gaps:
        gap_table = Table(title="Coverage Gaps", show_lines=True)
        gap_table.add_column("Technique", style="red")
        gap_table.add_column("Name", max_width=50)
        gap_table.add_column("Tactic", style="yellow")

        for gap in report.gaps[:20]:
            gap_table.add_row(gap.technique_id, gap.technique_name, gap.tactic)

        console.print(gap_table)
        if len(report.gaps) > 20:
            console.print(
                f"[dim]... and {len(report.gaps) - 20} more gaps[/dim]"
            )

    return 0


# =========================================================================
# Subcommand: pipeline
# =========================================================================


def cmd_pipeline(args: argparse.Namespace) -> int:
    """Run the full Detection-as-Code pipeline.

    Executes validate -> convert -> test -> coverage in sequence.  Exits
    non-zero if any stage reports failures.

    Args:
        args: Parsed CLI arguments
            (expects ``rules_dir``, ``target``, ``logs_dir``).

    Returns:
        Exit code — 0 if every stage passes, 1 otherwise.
    """
    exit_code = 0

    console.rule("[bold blue]Stage 1: Validate[/bold blue]")
    rc = cmd_validate(args)
    if rc != 0:
        exit_code = 1

    console.rule("[bold blue]Stage 2: Convert[/bold blue]")
    rc = cmd_convert(args)
    if rc != 0:
        exit_code = 1

    console.rule("[bold blue]Stage 3: Test[/bold blue]")
    rc = cmd_test(args)
    if rc != 0:
        exit_code = 1

    console.rule("[bold blue]Stage 4: Coverage[/bold blue]")
    rc = cmd_coverage(args)
    if rc != 0:
        exit_code = 1

    # Final summary
    if exit_code == 0:
        console.print(
            Panel(
                "[green]All pipeline stages completed successfully.[/green]",
                title="Pipeline Result",
                border_style="green",
            )
        )
    else:
        console.print(
            Panel(
                "[red]One or more pipeline stages reported failures.[/red]",
                title="Pipeline Result",
                border_style="red",
            )
        )

    return exit_code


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
    p_convert.set_defaults(func=cmd_convert)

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
    p_pipeline.set_defaults(func=cmd_pipeline, output=None)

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
