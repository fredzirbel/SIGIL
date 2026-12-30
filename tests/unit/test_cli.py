"""Tests for the command line commands that the README shows."""

import shutil
from pathlib import Path

import pytest

from sigil.cli import build_parser
from sigil.tester.engine import evaluate_rule
from sigil.tester.log_loader import load_sample_log
from sigil.validator.schema import parse_rule_file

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


def _copy_logs(tmp_path: Path) -> Path:
    return Path(shutil.copytree(LOGS, tmp_path / "logs"))


@pytest.mark.parametrize("command", ["test", "pipeline"])
def test_a_run_without_samples_fails(tmp_path: Path, command: str, capsys) -> None:
    target = ("-t", "splunk") if command == "pipeline" else ()
    assert _run(command, RULES, *target, "-l", str(tmp_path)) == 1
    assert "No .json sample logs" in capsys.readouterr().out


@pytest.mark.parametrize("content", ["{bad", "[]", '{"metadata": {}, "events": []}'])
def test_a_broken_sample_fails_and_is_named(tmp_path: Path, content: str, capsys) -> None:
    logs = _copy_logs(tmp_path)
    (logs / "broken.json").write_text(content)
    assert _run("test", RULES, "-l", str(logs)) == 1
    assert "broken.json" in capsys.readouterr().out


def test_a_rule_without_its_sample_fails_and_is_named(tmp_path: Path, capsys) -> None:
    logs = _copy_logs(tmp_path)
    (logs / "aws_root_login_malicious.json").unlink()
    assert _run("test", RULES, "-l", str(logs)) == 1
    assert "aws_iam_root_console_login.yml" in capsys.readouterr().out


def test_a_part_of_the_rules_can_be_tested_alone() -> None:
    assert _run("test", str(ROOT / "rules" / "cloud"), "-l", LOGS) == 0


@pytest.mark.parametrize("broken", ["a: [1", "level: high"])
def test_one_broken_rule_fails_every_command(tmp_path: Path, broken: str, capsys) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(RULES, rules)
    (rules / "broken.yml").write_text(broken)
    for argv in (("convert", "-t", "splunk"), ("test", "-l", LOGS)):
        assert _run(argv[0], str(rules), *argv[1:]) == 1
        assert "broken.yml" in capsys.readouterr().out


def test_similar_titles_are_saved_to_separate_files(tmp_path: Path) -> None:
    text = (ROOT / "tests/fixtures/sample_rules/valid_rule.yml").read_text(encoding="utf-8")
    for number, title in enumerate(("Test - Case", "Test Case")):
        changed = text.replace("Test Rule - Valid", title).replace("12345678-", f"1234567{number}-")
        (tmp_path / f"{number}.yml").write_text(changed)
    assert _run("convert", str(tmp_path), "-t", "sentinel", "-o", str(tmp_path / "out")) == 0
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "test_case.kql", "test_case_12345671-1234-1234-1234-123456789abc.kql",
    ]


@pytest.mark.parametrize(
    ("address", "found"),
    [("172.15.0.1", 1), ("172.16.0.1", 0), ("172.31.255.1", 0), ("172.32.0.1", 1)],
)
def test_private_addresses_are_not_outbound(address: str, found: int) -> None:
    rule = parse_rule_file(
        ROOT / "rules/windows/network/net_connection_win_suspicious_outbound.yml")
    log = load_sample_log(Path(LOGS) / "windows_powershell_outbound_malicious.json")
    log.events[0]["DestinationIp"] = address
    assert evaluate_rule(rule, [log])[0].actual_match is bool(found)


def test_the_summary_is_short_and_details_are_on_request(capsys, monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "79")
    pipeline = ("pipeline", RULES, "-t", "sentinel", "-l", LOGS)

    assert _run(*pipeline) == 0
    short = capsys.readouterr().out
    assert len(short.splitlines()) < 12
    assert "have not been run in Sentinel" in " ".join(short.split())

    assert _run(*pipeline, "--details") == 0
    details = capsys.readouterr().out
    assert "_Im_ProcessEvent" in details
    assert "ignored, as it should" in details


def test_a_wrong_result_names_the_rule_and_the_sample(tmp_path: Path, capsys) -> None:
    logs = _copy_logs(tmp_path)
    sample = logs / "windows_schtasks_malicious.json"
    sample.write_text(sample.read_text(encoding="utf-8").replace("/create", "/query"))

    assert _run("test", RULES, "-l", str(logs)) == 1
    out = " ".join(capsys.readouterr().out.split())
    assert "Scheduled Task Creation via Command Line: windows_schtasks_malicious.json MISSED" in out
