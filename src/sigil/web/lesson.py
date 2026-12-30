"""Collect what the page of one rule shows: what it reads, finds and becomes."""

from __future__ import annotations

import re
from pathlib import Path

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
    product = str(rule.logsource.get("product", ""))
    source = str(rule.logsource.get("category") or rule.logsource.get("service") or "")
    return {
        "rule": rule,
        "source": f"{_PRODUCTS.get(product, product)}: {_SOURCES.get(source, source)}".strip(": "),
        "detection": block.group().rstrip() if block else "",
        "examples": examples,
        "problem": problem,
        "queries": [
            (name, language, converter.convert(raw, rule.id, rule.title))
            for name, language, converter in (
                ("Splunk", "SPL, the Splunk search language", SplunkConverter()),
                ("Microsoft Sentinel", "KQL, the Kusto Query Language", SentinelConverter()),
            )
        ],
        "techniques": [
            (tag, ENTERPRISE_MATRIX.get(tag, {}).get("name", ""), tag.replace(".", "/"))
            for tag in extract_attack_tags(rule)
        ],
    }


def _examples(rule: SigmaRule, logs: list[SampleLog]) -> tuple[list[dict], str]:
    """Test the rule on every fitting sample. The first two make the best lesson.

    They are an attack that the rule should find, and the harmless event that
    comes closest to it.
    """
    by_path = {log.file_path: log for log in logs}
    names = [name for name in rule.detection if name != "condition"]
    parts = {
        name: parse_detection({**rule.detection, "condition": str(name)}) for name in names
    }
    fields = _field_names({name: rule.detection[name] for name in names})
    examples = []
    try:
        for result in evaluate_rule(rule, logs):
            log = by_path[result.log_file]
            events = [
                {
                    "fields": [(k, v, k in fields) for k, v in _flatten(event)],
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
                "close": max(sum(hit for _, hit in event["parts"]) for event in events),
            })
    except ValueError as exc:
        return [], str(exc)

    examples.sort(key=lambda e: e["close"], reverse=True)
    should_find = [e for e in examples if e["expected"]]
    should_ignore = [e for e in examples if not e["expected"]]
    return [*should_find[:1], *should_ignore, *should_find[1:]], ""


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
