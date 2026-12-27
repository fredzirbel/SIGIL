"""Tests for the command line commands that the README shows."""

from pathlib import Path

import pytest

from sigil.cli import build_parser

ROOT = Path(__file__).resolve().parent.parent.parent
RULES, LOGS = str(ROOT / "rules"), str(ROOT / "sample_logs")


def _run(*argv: str) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


@pytest.mark.parametrize(
    "argv",
    [
        ("validate", RULES),
        ("convert", RULES, "-t", "splunk"),
        ("convert", RULES, "-t", "sentinel"),
        ("test", RULES, "-l", LOGS),
        ("coverage", RULES),
        ("pipeline", RULES, "-t", "splunk", "-l", LOGS),
        ("pipeline", RULES, "-t", "sentinel", "-l", LOGS),
    ],
    ids=" ".join,
)
def test_readme_command_succeeds(argv: tuple[str, ...]) -> None:
    assert _run(*argv) == 0


@pytest.mark.parametrize(("target", "suffix"), [("splunk", "spl"), ("sentinel", "kql")])
def test_convert_saves_full_queries(tmp_path: Path, target: str, suffix: str) -> None:
    assert _run("convert", RULES, "-t", target, "-o", str(tmp_path)) == 0

    files = list(tmp_path.glob(f"*.{suffix}"))
    assert len(files) == len(list(Path(RULES).rglob("*.yml")))
    shell = tmp_path / f"linux_reverse_shell_via_common_interpreters.{suffix}"
    assert "use Socket" in shell.read_text(encoding="utf-8")  # the very end of a long query
