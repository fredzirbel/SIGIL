"""Send SIGIL's sample logs to a Sentinel workspace and see if the queries find them.

Run it from the repository's main folder after deploying main.bicep and signing in
with ``az login``:

    python sentinel-lab/check.py --resource-group sigil-lab

It writes only to the workspace of that deployment. The sign-in stays with the
Azure CLI: this script asks it for short-lived tokens and saves nothing.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sigil.converter.sentinel import SentinelConverter
from sigil.models import SigmaRule
from sigil.tester.engine import evaluate_ruleset
from sigil.tester.log_loader import SampleLog, load_sample_logs
from sigil.validator.schema import validate_directory

# The column that holds the marker of a sample, for the tables without DvcHostname
MARKER_COLUMN = {"AWSCloudTrail": "AwsRequestId_", "SecurityEvent": "Computer"}

WORKS = "found its attack, nothing else"

# Sysmon shortens these names, Sentinel writes them out
REGISTRY_ROOTS = {"HKLM": "HKEY_LOCAL_MACHINE", "HKU": "HKEY_USERS"}


def az(*args: str) -> str:
    """Run the Azure CLI and return what it prints."""
    program = shutil.which("az")
    if not program:
        sys.exit("The Azure CLI is missing: https://learn.microsoft.com/cli/azure/install-azure-cli")
    done = subprocess.run([program, *args], capture_output=True, text=True, check=False)
    if done.returncode:
        sys.exit(done.stderr.strip())
    return done.stdout.strip()


def token(resource: str) -> str:
    return az("account", "get-access-token", "--resource", resource,
              "--query", "accessToken", "-o", "tsv")


def post(url: str, bearer: str, body: object) -> dict:
    """Send JSON and return the JSON answer. An error becomes {"error": text}."""
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return {"error": f"HTTP {exc.code}: {exc.read().decode(errors='replace')[:600]}"}


def to_row(log: SampleLog, event: dict, marker: str, now: str) -> tuple[str, dict] | None:
    """Write a sample event the way Sentinel stores it.

    Returns:
        (table, row), or None if the lab has no table for this kind of event.
    """
    category = log.log_source.get("category", "")
    if "eventName" in event:
        identity = event.get("userIdentity", {})
        return "AWSCloudTrail", {
            "TimeGenerated": now, "AwsRequestId_": marker,
            "EventName": event["eventName"],
            "EventSource": event.get("eventSource", "signin.amazonaws.com"),
            "UserIdentityType": identity.get("type", ""),
            "UserIdentityArn": identity.get("arn", ""),
            "ResponseElements": json.dumps(event.get("responseElements", {})),
            "SourceIpAddress": event.get("sourceIPAddress", ""),
        }
    if category == "process_creation" and log.log_source.get("product") == "windows":
        # The raw Windows event. Sentinel's own function has to translate it.
        domain, _, user = event.get("User", "").rpartition("\\")
        return "SecurityEvent", {
            "TimeGenerated": now, "EventID": 4688, "Computer": marker,
            "Activity": "4688 - A new process has been created.", "Channel": "Security",
            "EventSourceName": "Microsoft-Windows-Security-Auditing",
            "NewProcessName": event["Image"], "NewProcessId": "0x1a2c",
            "CommandLine": event.get("CommandLine", ""),
            "ParentProcessName": event.get("ParentImage", ""), "ProcessId": "0x0c44",
            "SubjectUserName": user, "SubjectDomainName": domain,
            "SubjectUserSid": "S-1-5-21-1-2-3-1001", "SubjectLogonId": "0x3e7",
        }
    # Already in the form that ASIM uses, so this tests the query, not the translation.
    common = {
        "TimeGenerated": now, "EventStartTime": now, "EventEndTime": now, "EventCount": 1,
        "EventResult": "Success", "EventProduct": "SIGIL sample", "EventVendor": "SIGIL",
        "EventSchemaVersion": "0.1.4", "DvcHostname": marker,
    }
    if category == "process_creation":
        return "ASimProcessEventLogs", {
            **common, "EventType": "ProcessCreated",
            "ActorUsername": event.get("User", ""), "TargetUsername": event.get("User", ""),
            "ActingProcessName": event.get("ParentImage", ""),
            "TargetProcessName": event["Image"],
            "TargetProcessCommandLine": event.get("CommandLine", ""),
        }
    if category == "registry_set":
        key, _, value = event["TargetObject"].rpartition("\\")
        root, _, path = key.partition("\\")
        return "ASimRegistryEventLogs", {
            **common, "EventType": "RegistryValueSet",
            "ActorUsername": event.get("User", ""), "ActingProcessName": event["Image"],
            "RegistryKey": f"{REGISTRY_ROOTS.get(root.upper(), root)}\\{path}",
            "RegistryValue": value, "RegistryValueData": event.get("Details", ""),
        }
    if category == "network_connection":
        outbound = str(event.get("Initiated", "true")).lower() == "true"
        return "ASimNetworkSessionLogs", {
            **common, "EventType": "NetworkSession",
            "NetworkDirection": "Outbound" if outbound else "Inbound",
            "SrcIpAddr": event["SourceIp"], "DstIpAddr": event["DestinationIp"],
            "DstPortNumber": int(event["DestinationPort"]),
            "SrcAppName": event["Image"], "SrcAppType": "Process",
            "SrcUsername": event.get("User", ""),
        }
    return None


class Workspace:
    """Runs queries. Tokens last about an hour, a run takes far less."""

    def __init__(self, workspace_id: str) -> None:
        self.url = f"https://api.loganalytics.io/v1/workspaces/{workspace_id}/query"
        self.bearer = token("https://api.loganalytics.io")

    def rows(self, query: str) -> list[str]:
        """Return the first column. Raise RuntimeError with Sentinel's message."""
        answer = post(self.url, self.bearer, {"query": query, "timespan": "PT2H"})
        # Microsoft's functions name many tables that a small workspace doesn't have.
        # Sentinel then answers with rows and a "PartialError".
        if "tables" not in answer:
            raise RuntimeError(answer["error"])
        return [str(row[0]) for row in answer["tables"][0]["rows"]]


def found_by(workspace: Workspace, query: str, run: str) -> set[str]:
    """Return the markers of the samples that a rule's query finds."""
    return set(workspace.rows(
        query + "\n| extend Marker = tostring(coalesce("
        "column_ifexists('AwsRequestId_', ''), column_ifexists('DvcHostname', ''),"
        " column_ifexists('Dvc', '')))"
        f"\n| where Marker startswith '{run}'\n| distinct Marker"
    ))


def check_rule(
    workspace: Workspace, rule: SigmaRule, text: str, run: str,
    samples: dict[str, SampleLog], without_table: list[SampleLog],
) -> str:
    """Run a rule's query and say in words what it found."""
    result = SentinelConverter().convert(text, rule.id, rule.title)
    if result.errors:
        return f"NOT CONVERTED {result.errors[0].splitlines()[0]}"
    unsent = [Path(s.file_path).stem for s in without_table if rule.id in s.should_match_rules]
    if unsent:
        return f"NOT CHECKED the lab has no table for {unsent}"
    try:
        found = found_by(workspace, result.query, run)
    except RuntimeError as exc:
        return f"ERROR {exc}"
    expected = {m for m, log in samples.items() if rule.id in log.should_match_rules}
    names = {m: Path(log.file_path).stem for m, log in samples.items()}
    missed = [names[m] for m in sorted(expected - found)]
    extra = [names[m] for m in sorted(found - expected)]
    if not (missed or extra):
        return WORKS
    return f"MISSED {missed} " * bool(missed) + f"ALSO FOUND {extra}" * bool(extra)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--resource-group", required=True)
    parser.add_argument("--deployment", default="main", help="Name of the deployment")
    parser.add_argument("--wait", type=int, default=20, help="Minutes to wait for the logs")
    args = parser.parse_args()

    # The same checks as "sigil test": without them, a rule could seem to work by accident.
    rules_dir, logs_dir = Path("rules"), Path("sample_logs")
    _, problems = evaluate_ruleset(rules_dir, logs_dir)
    if problems:
        sys.exit("Nothing was sent. Fix this first:\n" + "\n".join(problems))

    out = json.loads(az("deployment", "group", "show", "-g", args.resource_group,
                        "-n", args.deployment, "--query", "properties.outputs", "-o", "json"))
    endpoint, rule_id = out["endpoint"]["value"], out["ruleId"]["value"]
    workspace = Workspace(out["workspaceId"]["value"])

    run = f"sigil-{uuid.uuid4().hex[:6]}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    samples: dict[str, SampleLog] = {}
    without_table: list[SampleLog] = []
    rows: dict[str, list[dict]] = {}
    for number, log in enumerate(load_sample_logs(logs_dir)[0]):
        marker = f"{run}-{number:02}"
        converted = [to_row(log, event, marker, now) for event in log.events]
        if None in converted:
            without_table.append(log)
            continue
        samples[marker] = log
        for table, row in converted:
            rows.setdefault(table, []).append(row)
    if not rows:
        sys.exit("Nothing was sent. The lab has no table for any of the sample logs.")

    sender = token("https://monitor.azure.com")
    for table, batch in rows.items():
        answer = post(f"{endpoint}/dataCollectionRules/{rule_id}/streams/Custom-{table}"
                      "?api-version=2023-01-01", sender, batch)
        print(f"Sent {len(batch)} to {table}: {answer.get('error', 'accepted')}")
        if "error" in answer:
            sys.exit(1)

    print("Waiting until Sentinel has stored them ...")
    count = ", ".join(
        f"({t} | project M = {MARKER_COLUMN.get(t, 'DvcHostname')})" for t in rows
    )
    deadline = time.monotonic() + args.wait * 60
    while True:
        try:
            stored = set(workspace.rows(
                f"union {count} | where M startswith '{run}' | distinct M"))
        except RuntimeError as exc:  # a new workspace has to set up its tables first
            stored, problem = set(), str(exc)
        else:
            problem = ""
        if stored == set(samples):
            break
        if time.monotonic() > deadline:
            missing = [Path(samples[m].file_path).name for m in sorted(set(samples) - stored)]
            sys.exit(f"Not stored after {args.wait} minutes: {', '.join(missing)}. {problem}")
        time.sleep(30)

    wrong = 0
    print(f"\n{'Rule':<55} Result")
    for check in validate_directory(rules_dir):
        rule = check.rule
        text = Path(check.rule_path).read_text(encoding="utf-8")
        verdict = check_rule(workspace, rule, text, run, samples, without_table)
        wrong += verdict != WORKS
        print(f"{rule.title:<55} {verdict}")
    print(f"\n{wrong} of the rules did not work or could not be checked." if wrong
          else "\nAll rules work in this workspace.")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
