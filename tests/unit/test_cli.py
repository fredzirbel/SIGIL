"""Tests for the command line commands that the README shows."""

import json
import shutil
from pathlib import Path

import pytest

from sigil.cli import build_parser
from sigil.tester.engine import evaluate_rule
from sigil.tester.log_loader import load_sample_log
from sigil.validator.schema import parse_rule_file

ROOT = Path(__file__).resolve().parent.parent.parent
RULES, LOGS = str(ROOT / "rules"), str(ROOT / "sample_logs")
VALID_RULE = ROOT / "tests/fixtures/sample_rules/valid_rule.yml"
RULE_ID = "12345678-1234-1234-1234-123456789abc"


def _run(*argv: str) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


def _write_log(path: Path, command: str, should_match: list[str]) -> None:
    path.write_text(json.dumps({
        "metadata": {
            "should_match_rules": should_match,
            "log_source": {"category": "process_creation", "product": "windows"},
        },
        "events": [{"CommandLine": command}],
    }))


@pytest.fixture
def project(tmp_path: Path, monkeypatch) -> Path:
    """A small project, for tests that must not depend on the shipped rules."""
    (tmp_path / "rules").mkdir()
    (tmp_path / "sample_logs").mkdir()
    shutil.copy(VALID_RULE, tmp_path / "rules")
    _write_log(tmp_path / "sample_logs/attack.json", "test-command", [RULE_ID])
    _write_log(tmp_path / "sample_logs/benign.json", "notepad", [])
    monkeypatch.chdir(tmp_path)
    return tmp_path


README_COMMANDS = [
    "validate rules/",
    "convert rules/ -t splunk",
    "convert rules/ -t sentinel",
    "test rules/ -l sample_logs/",
    "coverage rules/",
    "pipeline rules/ -t splunk -l sample_logs/",
    "pipeline rules/ -t sentinel -l sample_logs/",
]


@pytest.mark.parametrize("command", README_COMMANDS)
def test_readme_command_succeeds(project: Path, command: str) -> None:
    assert _run(*command.split()) == 0


# Without Sentinel: it has no table for some valid rules. CI runs that pipeline on its own.
@pytest.mark.parametrize("command", [c for c in README_COMMANDS if "sentinel" not in c])
def test_shipped_rules_pass(command: str, monkeypatch) -> None:
    monkeypatch.chdir(ROOT)
    assert _run(*command.split()) == 0


@pytest.mark.parametrize(("target", "suffix"), [("splunk", "spl"), ("sentinel", "kql")])
def test_convert_saves_full_queries(project: Path, target: str, suffix: str) -> None:
    rule = project / "rules/valid_rule.yml"
    rule.write_text(rule.read_text().replace("test-command", "long " * 200 + "the-end"))
    assert _run("convert", "rules", "-t", target, "-o", "out") == 0

    [file] = (project / "out").iterdir()
    assert file.name == f"test_rule_valid.{suffix}"
    assert "the-end" in file.read_text(encoding="utf-8")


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


def test_a_rule_without_its_sample_fails_and_is_named(project: Path, capsys) -> None:
    (project / "sample_logs/attack.json").unlink()
    assert _run("test", "rules", "-l", "sample_logs") == 1
    assert "valid_rule.yml: no sample log" in capsys.readouterr().out


@pytest.mark.parametrize("command", ["test", "pipeline"])
def test_a_deleted_rule_fails_and_its_samples_are_named(
    project: Path, command: str, capsys,
) -> None:
    gone = "99999999-1234-1234-1234-123456789abc"
    _write_log(project / "sample_logs/first.json", "one", [gone])
    _write_log(project / "sample_logs/second.json", "two", [gone])
    target = ("-t", "splunk") if command == "pipeline" else ()

    assert _run(command, "rules", *target, "-l", "sample_logs") == 1
    out = " ".join(capsys.readouterr().out.split())
    assert out.count("No valid rule has the id") == 1
    assert f"{gone}, but these samples expect it: first.json, second.json." in out
    assert "Everything passed" not in out


def test_a_part_of_the_rules_can_be_tested_alone(capsys) -> None:
    command = ("test", str(ROOT / "rules" / "cloud"), "-l", LOGS)
    assert _run(*command) == 1
    assert "No valid rule has the id" in capsys.readouterr().out
    assert _run(*command, "--part") == 0


def test_a_part_without_rules_still_fails(tmp_path: Path) -> None:
    assert _run("test", str(tmp_path), "-l", LOGS, "--part") == 1


@pytest.mark.parametrize("broken", ["a: [1", "level: high"])
def test_one_broken_rule_fails_every_command(tmp_path: Path, broken: str, capsys) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(RULES, rules)
    (rules / "broken.yml").write_text(broken)
    for argv in (("convert", "-t", "splunk"), ("test", "-l", LOGS)):
        assert _run(argv[0], str(rules), *argv[1:]) == 1
        assert "broken.yml" in capsys.readouterr().out


def test_similar_titles_are_saved_to_separate_files(tmp_path: Path) -> None:
    text = VALID_RULE.read_text(encoding="utf-8")
    for number, title in enumerate(("Test - Case", "Test Case")):
        changed = text.replace("Test Rule - Valid", title).replace("12345678-", f"1234567{number}-")
        (tmp_path / f"{number}.yml").write_text(changed)
    assert _run("convert", str(tmp_path), "-t", "sentinel", "-o", str(tmp_path / "out")) == 0
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "test_case.kql", "test_case_12345671-1234-1234-1234-123456789abc.kql",
    ]


@pytest.mark.parametrize(
    ("address", "found"),
    [
        ("172.15.0.1", 1), ("172.16.0.1", 0), ("172.31.255.1", 0), ("172.32.0.1", 1),
        ("::1", 0), ("0:0:0:0:0:0:0:1", 0), ("fe80::5", 0), ("fd12:3456::7", 0),
        ("2001:db8::1", 1), ("::1234", 1),
    ],
)
def test_private_addresses_are_not_outbound(address: str, found: int) -> None:
    rule = parse_rule_file(
        ROOT / "rules/windows/network/net_connection_win_suspicious_outbound.yml")
    log = load_sample_log(Path(LOGS) / "windows_powershell_outbound_malicious.json")
    log.events = [{**log.events[0], "DestinationIp": address}]
    assert evaluate_rule(rule, [log])[0].actual_match is bool(found)


def test_the_summary_is_short_and_details_are_on_request(
    project: Path, capsys, monkeypatch,
) -> None:
    monkeypatch.setenv("COLUMNS", "79")
    pipeline = ("pipeline", "rules", "-t", "sentinel", "-l", "sample_logs")

    assert _run(*pipeline) == 0
    short = capsys.readouterr().out
    assert len(short.splitlines()) < 12
    assert "have not been run in Sentinel" in " ".join(short.split())

    assert _run(*pipeline, "--details") == 0
    details = capsys.readouterr().out
    assert "_Im_ProcessEvent" in details
    assert "ignored, as it should" in details


def test_a_wrong_result_names_the_rule_and_the_sample(project: Path, capsys) -> None:
    _write_log(project / "sample_logs/attack.json", "something else", [RULE_ID])

    assert _run("test", "rules", "-l", "sample_logs") == 1
    out = " ".join(capsys.readouterr().out.split())
    assert "Test Rule - Valid: attack.json MISSED" in out
