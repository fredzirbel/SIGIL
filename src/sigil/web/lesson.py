"""Collect what the page of one rule shows: what it reads, finds and becomes."""

from __future__ import annotations

import re
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

from sigil.attack.mapper import extract_attack_tags
from sigil.attack.matrix import ENTERPRISE_MATRIX
from sigil.converter.sentinel import SentinelConverter
from sigil.converter.splunk import SplunkConverter
from sigil.detection import matches, parse_detection
from sigil.models import SigmaRule, TestVerdict
from sigil.tester.engine import evaluate_rule
from sigil.tester.log_loader import SampleLog

_PRODUCTS = {"aws": "AWS", "linux": "Linux", "windows": "Windows"}
_SOURCES = {
    "cloudtrail": "CloudTrail, the log of actions in an AWS account",
    "network_connection": "network connections that programs open",
    "process_creation": "programs that start",
    "registry_set": "changes to the registry, where Windows keeps its settings",
}
# The log that each query needs: (Splunk, Sentinel). Splunk's queries use the field names of Sysmon.
# Sentinel's functions such as _Im_ProcessEvent read several logs. Their code says which ones:
# https://github.com/Azure/Azure-Sentinel/tree/master/Parsers
_NEEDS = {
    # https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688
    ("windows", "process_creation"): (
        "Sysmon event 1. Windows' own event 4688 has other field names, so this query skips it.",
        "Windows event 4688, Sysmon event 1 or Microsoft Defender for Endpoint. Event 4688 is off "
        "by default, and its command line stays empty until you turn on a second setting.",
    ),
    # https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4657
    ("windows", "registry_set"): (
        "Sysmon event 13, and a Sysmon configuration that records the registry keys in the rule.",
        "Sysmon event 13, Microsoft Defender for Endpoint or Windows event 4657. Windows writes "
        "event 4657 only for registry keys that have auditing turned on.",
    ),
    # https://learn.microsoft.com/sysinternals/downloads/sysmon
    ("windows", "network_connection"): (
        "Sysmon event 3. It is off by default, so the Sysmon configuration has to turn it on.",
        "Microsoft Defender for Endpoint or Windows event 5156. Sysmon event 3 is not enough: for "
        "outgoing connections, Sentinel puts its program in a column that this query doesn't read.",
    ),
    # https://research.splunk.com/sources/93643652-30fe-4941-a1f7-6454f2948660/
    ("linux", "process_creation"): (
        "a log with the whole command in the field CommandLine, such as event 1 of Sysmon for "
        "Linux. The query names no log, so add your index and source type.",
        "event 1 of Sysmon for Linux, or Microsoft Defender for Endpoint on the Linux computer.",
    ),
    # https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html
    ("aws", "cloudtrail"): (
        "CloudTrail events from all AWS regions, for example with the Splunk Add-on for AWS. The "
        "query names no log, so add your index and the source type aws:cloudtrail.",
        "CloudTrail events from all AWS regions in the table AWSCloudTrail. The Amazon Web "
        "Services connector fills it.",
    ),
}
_UNKNOWN_NEEDS = (
    "a log that has all fields in this query. SIGIL has no notes about this kind of log, so look "
    "for one of its events in your own data first."
)
_QUIZ_LENGTH = 4
_MEANING = {
    TestVerdict.TRUE_POSITIVE: "A true positive: the rule finds what it should.",
    TestVerdict.TRUE_NEGATIVE: "A true negative: the rule stays quiet, as it should.",
    TestVerdict.FALSE_POSITIVE: "A false positive: the rule raises an alert by mistake.",
    TestVerdict.FALSE_NEGATIVE: "A false negative: the rule misses what it should find.",
}


def build_lesson(rule: SigmaRule, logs: list[SampleLog]) -> dict:
    """Return the template variables for a valid rule."""
    raw = Path(rule.file_path).read_text(encoding="utf-8")
    block = re.search(r"^detection:.*?(?=^\S|\Z)", raw, re.MULTILINE | re.DOTALL)
    examples, problem = _examples(rule, logs)
    quiz, more = _quiz(rule, examples)
    product = str(rule.logsource.get("product", ""))
    source = str(rule.logsource.get("category") or rule.logsource.get("service") or "")
    needs = _NEEDS.get((product.lower(), source.lower()), (_UNKNOWN_NEEDS, _UNKNOWN_NEEDS))
    return {
        "rule": rule,
        "source": f"{_PRODUCTS.get(product, product)}: {_SOURCES.get(source, source)}".strip(": "),
        "detection": block.group().rstrip() if block else "",
        "quiz": quiz,
        "more": more,
        "problem": problem,
        "queries": [
            (name, language, converter.convert(raw, rule.id, rule.title), need)
            for name, language, converter, need in (
                ("Splunk", "SPL, the Splunk search language", SplunkConverter(), needs[0]),
                ("Microsoft Sentinel", "KQL, the Kusto Query Language", SentinelConverter(),
                 needs[1]),
            )
        ],
        "references": [url for url in rule.references if url.startswith("https://")],
        "techniques": [
            (tag, ENTERPRISE_MATRIX.get(tag, {}).get("name", ""), tag.replace(".", "/"))
            for tag in extract_attack_tags(rule)
        ],
    }


def _examples(rule: SigmaRule, logs: list[SampleLog]) -> tuple[list[dict], str]:
    """Test the rule on every fitting sample."""
    by_path = {log.file_path: log for log in logs}
    names = [name for name in rule.detection if name != "condition"]
    parts = {
        name: parse_detection({**rule.detection, "condition": str(name)}) for name in names
    }
    fields = _field_names({name: rule.detection[name] for name in names})
    checks = [
        parse_detection({"check": check, "condition": "check"})
        for name in names for check in _single_checks(rule.detection[name])
    ]
    examples = []
    try:
        for result in evaluate_rule(rule, logs):
            log = by_path[result.log_file]
            events = [
                {
                    # What the rule reads comes first, because a recorded event can be long.
                    "fields": sorted(
                        ((k, v, k in fields) for k, v in _flatten(event)), key=lambda f: not f[2]),
                    "parts": [(name, matches(tree, event)) for name, tree in parts.items()],
                }
                for event in log.events
            ]
            examples.append({
                "file": Path(log.file_path).name,
                "description": log.description,
                "events": events,
                "found": result.actual_match,
                "correct": result.actual_match == result.expected_match,
                "expected": result.expected_match,
                "meaning": _MEANING[result.verdict],
                "source": log.source,
                "origin": _origin(log.source),
                "harmless": not log.should_match_rules,
                "close": max(sum(matches(c, event) for c in checks) for event in log.events),
            })
    except ValueError as exc:
        return [], str(exc)

    return examples, ""


def _quiz(rule: SigmaRule, examples: list[dict]) -> tuple[list[dict], list[dict]]:
    """Choose the events to ask about, and return them and the rest.

    They are attacks that the rule should find, and the events that come closest to one.
    """
    ranked = sorted(examples, key=lambda e: (e["close"], e["harmless"]), reverse=True)
    should_find = [e for e in ranked if e["expected"]]
    should_ignore = [e for e in ranked if not e["expected"]]
    # An event that fits no part of the rule is too easy, so one of those is enough.
    should_ignore = [e for e in should_ignore if e["close"]] or should_ignore[:1]
    attacks = max(2, _QUIZ_LENGTH - len(should_ignore))
    quiz = [*should_find[:attacks], *should_ignore][:_QUIZ_LENGTH]
    # The hash mixes the answers in a different way for each rule, but always the same way.
    quiz.sort(key=lambda e: sha256(f"{rule.id} {e['file']}".encode()).digest())
    return quiz, [e for e in ranked if e not in quiz]


def _origin(source: str) -> str:
    """Name the site that a recorded event comes from."""
    return "SigmaHQ" if "/SigmaHQ/" in source else urlsplit(source).hostname or source


def _single_checks(detection: object) -> list[object]:
    """Split a selection into its fields, to count how many of them fit an event."""
    if isinstance(detection, dict):
        return [{key: value} for key, value in detection.items()]
    return [detection]


def _field_names(detection: object) -> set[str]:
    """Collect the fields that a detection reads, without their modifiers."""
    if isinstance(detection, list):
        return set().union(*(_field_names(item) for item in detection))
    if isinstance(detection, dict):
        names = {str(key).partition("|")[0] for key in detection}
        return names.union(*(_field_names(value) for value in detection.values()))
    return set()


def _flatten(event: dict, prefix: str = "") -> list[tuple[str, object]]:
    """Write {"user": {"type": "Root"}} as user.type, the way a rule names it."""
    pairs: list[tuple[str, object]] = []
    for key, value in event.items():
        if isinstance(value, dict):
            pairs += _flatten(value, f"{prefix}{key}.")
        else:
            pairs.append((f"{prefix}{key}", value))
    return pairs
