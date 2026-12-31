"""Tests for sentinel-lab/check.py, with a fake Azure: nothing goes over the network."""

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

from sigil.tester.log_loader import SampleLog

ROOT = Path(__file__).resolve().parent.parent.parent
VALID_RULE = ROOT / "tests/fixtures/sample_rules/valid_rule.yml"
RULE_ID = "12345678-1234-1234-1234-123456789abc"

spec = importlib.util.spec_from_file_location("check", ROOT / "sentinel-lab" / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class FakeAzure:
    """Stores the rows it gets. A rule's query finds the rows that hold "test-command"."""

    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.queries: list[str] = []
        self.calls = 0

    def az(self, *args: str) -> str:
        self.calls += 1
        if args[0] == "account":
            return "token"
        return json.dumps({
            name: {"value": f"https://{name}.invalid"}
            for name in ("endpoint", "ruleId", "workspaceId")
        })

    def post(self, url: str, bearer: str, body: object) -> dict:
        self.calls += 1
        if "/streams/" in url:
            self.rows += body
            return {}
        self.queries.append(body["query"])
        everything = body["query"].startswith("union")
        found = {
            row.get("DvcHostname") or row["Computer"]
            for row in self.rows if everything or "test-command" in str(row)
        }
        return {"tables": [{"rows": [[marker] for marker in found]}]}


@pytest.fixture
def azure(tmp_path: Path, monkeypatch) -> FakeAzure:
    """A project with one rule, one attack and one benign sample."""
    (tmp_path / "rules").mkdir()
    (tmp_path / "sample_logs").mkdir()
    shutil.copy(VALID_RULE, tmp_path / "rules")
    _write_log("attack", {"CommandLine": "test-command"}, [RULE_ID], folder=tmp_path)
    _write_log("benign", {"CommandLine": "notepad"}, [], folder=tmp_path)

    fake = FakeAzure()
    monkeypatch.setattr(check, "az", fake.az)
    monkeypatch.setattr(check, "post", fake.post)
    monkeypatch.setattr(sys, "argv", ["check.py", "--resource-group", "x", "--wait", "0"])
    monkeypatch.chdir(tmp_path)
    return fake


def _write_log(
    name: str, event: dict, should_match: list[str],
    category: str = "process_creation", folder: Path = Path(),
) -> None:
    (folder / f"sample_logs/{name}.json").write_text(json.dumps({
        "metadata": {
            "should_match_rules": should_match,
            "log_source": {"category": category, "product": "windows"},
        },
        "events": [{"Image": "C:\\a.exe", **event}],
    }))


def _add_rule(category: str, field: str) -> str:
    """Add a second rule and its sample. Return the rule's id."""
    rule_id = RULE_ID.replace("12345678", "22222222")
    text = VALID_RULE.read_text(encoding="utf-8").replace(RULE_ID, rule_id)
    text = text.replace("process_creation", category).replace("CommandLine", field)
    Path("rules/second.yml").write_text(text.replace("Test Rule - Valid", "Second"))
    _write_log("second", {field: "test-command"}, [rule_id], category)
    return rule_id


def _run() -> object:
    with pytest.raises(SystemExit) as stop:
        check.main()
    return stop.value.code


def test_a_rule_that_finds_its_attack_works(azure: FakeAzure, capsys) -> None:
    assert _run() == 0
    assert len(azure.rows) == 2
    assert "All rules work" in capsys.readouterr().out


def test_a_missed_attack_and_a_false_alarm_are_named(azure: FakeAzure, capsys) -> None:
    _write_log("attack", {"CommandLine": "other"}, [RULE_ID])
    _write_log("benign", {"CommandLine": "test-command"}, [])

    assert _run() == 1
    out = capsys.readouterr().out
    assert "MISSED ['attack'] ALSO FOUND ['benign']" in out
    assert "All rules work" not in out


def _no_rules() -> None:
    Path("rules/valid_rule.yml").unlink()


def _invalid_rule() -> None:
    Path("rules/broken.yml").write_text("level: high")


def _no_attack_sample() -> None:
    Path("sample_logs/attack.json").unlink()


def _missing_rule() -> None:
    _write_log("orphan", {}, ["gone"])


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        (_no_rules, "No .yml rule files"),
        (_invalid_rule, "broken.yml: not tested, the rule is invalid"),
        (_no_attack_sample, "valid_rule.yml: no sample log"),
        (_missing_rule, "No valid rule has the id gone"),
    ],
)
def test_it_stops_before_azure_if_the_result_would_prove_nothing(
    azure: FakeAzure, damage, message: str,
) -> None:
    damage()
    assert message in str(_run())
    assert azure.calls == 0


def test_a_rule_without_a_table_does_not_count_as_working(azure: FakeAzure, capsys) -> None:
    _add_rule("file_event", "TargetFilename")

    assert _run() == 1
    out = capsys.readouterr().out
    assert "NOT CHECKED the lab has no table for ['second']" in out
    assert check.WORKS in out  # the other rule is still checked
    assert "1 of the rules did not work or could not be checked" in out


def test_a_conversion_error_is_reported_and_no_query_is_sent(azure: FakeAzure, capsys) -> None:
    _add_rule("process_creation", "NoSuchField")

    assert _run() == 1
    assert "NOT CONVERTED Conversion error:" in capsys.readouterr().out
    assert len(azure.queries) == 2  # one to see what is stored, one for the good rule


def _row(category: str, event: dict) -> tuple[str, dict]:
    log = SampleLog("x.json", "", [], {"category": category, "product": "windows"}, [event])
    return check.to_row(log, event, "marker", "now")


@pytest.mark.parametrize(
    ("target", "key", "value"),
    [
        (r"HKLM\SOFTWARE\Run\Updater", r"HKEY_LOCAL_MACHINE\SOFTWARE\Run", "Updater"),
        (r"HKU\S-1-5-21-1\Run\HKLM", r"HKEY_USERS\S-1-5-21-1\Run", "HKLM"),
        (r"HKU\S-1\HKLM\Updater", r"HKEY_USERS\S-1\HKLM", "Updater"),
    ],
)
def test_registry_roots_are_written_out(target: str, key: str, value: str) -> None:
    table, row = _row("registry_set", {
        "EventType": "SetValue", "UtcTime": "2025-01-15 08:30:00.000", "ProcessId": "42",
        "Image": "C:\\a.exe", "TargetObject": target, "Details": "x",
    })
    assert table == "ASimRegistryEventLogs"
    assert (row["RegistryKey"], row["RegistryValue"]) == (key, value)
    assert row["EventType"] == "RegistryValueSet"  # Sentinel's word, not Sysmon's


@pytest.mark.parametrize(("initiated", "direction"), [("true", "Outbound"), ("false", "Inbound")])
def test_the_direction_of_a_connection_is_kept(initiated: str, direction: str) -> None:
    _, row = _row("network_connection", {
        "Image": "C:\\a.exe", "Protocol": "tcp", "Initiated": initiated, "SourceIp": "10.0.0.1",
        "SourcePort": "50000", "DestinationIp": "203.0.113.5", "DestinationPort": "443",
    })
    assert row["NetworkDirection"] == direction
    assert row["DstPortNumber"] == 443
