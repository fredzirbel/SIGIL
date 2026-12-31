"""Tests for the web dashboard."""

import json
import re
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from sigil.config import get_rules_dir
from sigil.models import SigmaRule, TestResult, TestVerdict, ValidationResult
from sigil.web.app import _test_status, app

client = TestClient(app)
RULES = client.get("/api/rules").json()["rules"]
YES, NO = "Yes, the rule finds it", "No, the rule ignores it"
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"


def _use_rules(monkeypatch, folder: Path) -> None:
    monkeypatch.setattr("sigil.web.router.get_rules_dir", lambda: folder)


def _rule_with_sample(monkeypatch, tmp_path: Path, changes: dict, metadata: dict,
                      event: dict) -> str:
    """Put one rule and one sample that it should find in new folders. Return the rule's page."""
    rule = yaml.safe_load((FIXTURES / "valid_rule.yml").read_text(encoding="utf-8")) | changes
    (tmp_path / "rule.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    sample = {"metadata": {"description": "A test", "should_match_rules": [rule["id"]],
                           "log_source": rule["logsource"], **metadata}, "events": [event]}
    (tmp_path / "sample.json").write_text(json.dumps(sample), encoding="utf-8")
    _use_rules(monkeypatch, tmp_path)
    monkeypatch.setattr(sys.modules["sigil.web.app"], "get_logs_dir", lambda: tmp_path)
    return client.get(f"/rules/{rule['id']}").text


def test_first_page_lists_rules_with_their_tests() -> None:
    page = client.get("/").text

    assert "AWS Root Account Console Login" in page
    assert "Finds 1 attack, ignores " in page
    assert client.get("/rules", follow_redirects=False).headers["location"] == "/"


@pytest.mark.parametrize(("attacks", "others", "status", "text"), [
    ([True], [], "fine", "Finds 1 attack"),
    ([True], [False], "fine", "Finds 1 attack, ignores 1 other event"),
    ([True, True], [False] * 5, "fine", "Finds 2 attacks, ignores 5 other events"),
    ([True, False], [False], "bad", "Misses 1 of 2 attacks"),
    ([False], [True, True], "bad", "Misses 1 of 1 attack and raises 2 false alarms"),
    ([], [True], "bad", "Raises 1 false alarm"),
    ([], [False], "unsure", "Not tested"),
])
def test_first_page_says_what_was_tested(
    monkeypatch, attacks: list, others: list, status: str, text: str,
) -> None:
    results = [
        TestResult(rule_id="", rule_title="", log_file="", expected_match=expected,
                   actual_match=found, verdict=TestVerdict.TRUE_POSITIVE)
        for expected, group in ((True, attacks), (False, others)) for found in group
    ]
    monkeypatch.setattr(sys.modules["sigil.web.app"], "evaluate_rule", lambda *_: results)
    rule = SigmaRule(title="", id="", logsource={}, detection={})
    check = ValidationResult(rule_path="", valid=True, rule=rule)

    assert _test_status(check, []) == (status, text)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["title"])
def test_every_rule_has_a_lesson(rule: dict) -> None:
    response = client.get(f"/rules/{rule['id']}")

    assert response.status_code == 200
    page = response.text
    assert "Would the rule find this event?" in page
    assert page.count(YES) + page.count(NO) == page.count("Show the answer") <= 4
    assert page.count("<b>Needs:</b>") == page.count('<pre class="wrap"')
    assert '<a href="/" aria-current="true">Rules</a>' in page
    assert client.get(f"/rules/{rule['id']}").text == page


def test_a_lesson_has_both_answers_and_both_queries() -> None:
    page = client.get("/rules/3b6ab547-1503-4a73-a9af-32c7aa2b473a").text

    assert YES in page and NO in page
    assert "A true positive" in page and "A true negative" in page
    assert page.count("<b>Needs:</b>") == 2


def test_the_first_answer_is_not_always_the_same() -> None:
    pages = [client.get(f"/rules/{rule['id']}").text for rule in RULES]

    first = {answer.group() for page in pages if (answer := re.search(f"{YES}|{NO}", page))}
    assert first == {YES, NO}


@pytest.mark.parametrize(("source", "text"), [
    ("", "Made-up event"),
    ("https://github.com/SigmaHQ/sigma/blob/master/x.json",
     '<a href="https://github.com/SigmaHQ/sigma/blob/master/x.json">SigmaHQ</a>'),
    ("https://example.com/x", 'Recorded event from <a href="https://example.com/x">example.com</a>'),
    ("javascript:alert(1)", "Recorded event from javascript:alert(1)"),
])
def test_an_event_says_where_it_comes_from(
    monkeypatch, tmp_path: Path, source: str, text: str,
) -> None:
    page = _rule_with_sample(
        monkeypatch, tmp_path, {}, {"source": source}, {"CommandLine": "nothing"})

    assert text in page
    assert 'href="javascript:' not in page


def test_a_long_event_scrolls_and_starts_with_what_the_rule_reads(
    monkeypatch, tmp_path: Path,
) -> None:
    event = {**{f"Field{i}": i for i in range(20)}, "CommandLine": "x"}
    detection = {"selection": {"CommandLine": "x"}, "condition": "selection"}
    page = _rule_with_sample(monkeypatch, tmp_path, {"detection": detection}, {}, event)

    assert 'class="long" tabindex="0"' in page
    assert page.index(">CommandLine</dt>") < page.index(">Field0</dt>")


def test_a_rule_links_its_references(monkeypatch, tmp_path: Path) -> None:
    links = {"references": ["https://example.com/a", "http://example.com/b", "javascript:x"]}
    page = _rule_with_sample(monkeypatch, tmp_path, links, {}, {"CommandLine": "x"})

    assert "Read more" in page
    assert '<a href="https://example.com/a">example.com/a</a>' in page
    assert "example.com/b" not in page and "javascript:x" not in page
    page = _rule_with_sample(monkeypatch, tmp_path, {"references": None}, {}, {"CommandLine": "x"})
    assert "Read more" not in page


def test_an_unknown_log_source_says_so(monkeypatch, tmp_path: Path) -> None:
    source = {"logsource": {"product": "windows", "category": "file_event"}}
    page = _rule_with_sample(monkeypatch, tmp_path, source, {}, {"CommandLine": "x"})

    assert "SIGIL has no notes about this kind of log" in page


def test_a_lesson_shows_why_an_event_is_ignored() -> None:
    page = client.get("/rules/3b6ab547-1503-4a73-a9af-32c7aa2b473a").text

    assert '<dt class="checked">CommandLine</dt>' in page
    assert "<dt>User</dt>" in page
    assert "<code>selection_commands</code> <span>does not match</span>" in page


def test_a_rule_without_samples_says_so(monkeypatch, tmp_path: Path) -> None:
    # "sigil.web.app" is also the name of the app object, so take the module itself.
    monkeypatch.setattr(sys.modules["sigil.web.app"], "get_logs_dir", lambda: tmp_path)

    assert "Not tested" in client.get("/").text
    page = client.get("/rules/3b6ab547-1503-4a73-a9af-32c7aa2b473a").text
    assert "it has not been tested" in page


def test_text_from_files_cannot_add_html(monkeypatch, tmp_path: Path) -> None:
    text = (FIXTURES / "valid_rule.yml").read_text(encoding="utf-8")
    (tmp_path / "rule.yml").write_text(text.replace("A valid test rule", "<script>x</script>"))
    _use_rules(monkeypatch, tmp_path)
    for url in ("/", "/rules/12345678-1234-1234-1234-123456789abc"):
        assert "<script>x" not in client.get(url).text


def test_coverage_links_techniques_to_rules() -> None:
    page = client.get("/coverage").text

    report = client.get("/api/coverage").json()
    covered, total = report["total_techniques_covered"], report["total_techniques_in_matrix"]
    assert f"{covered} of the {total} techniques" in page
    assert '<a href="/rules/a642964e-bead-4bed-8910-1bb4f31903f4">' in page


def test_unknown_pages_explain_themselves() -> None:
    response = client.get("/rules/nothing")

    assert response.status_code == 404
    assert "no valid rule with this id" in response.text
    assert client.get("/api/nothing").json() == {"detail": "Not Found"}


def test_api_endpoints_answer() -> None:
    assert client.get("/api/coverage").json()["total_techniques_covered"] > 0
    assert client.get("/api/rules").json()["total"] == len(RULES) > 0


def test_coverage_names_its_attack_version() -> None:
    assert "version 20.2" in client.get("/coverage").text
    assert client.get("/api/coverage").json()["attack_version"] == "20.2"


def test_invalid_rules_are_shown_but_cover_nothing(monkeypatch) -> None:
    _use_rules(monkeypatch, FIXTURES)

    rules = client.get("/api/rules").json()["rules"]
    assert len(rules) == len(list(FIXTURES.glob("*.yml")))
    assert "Missing required field: &#39;title&#39;" in client.get("/").text

    covered = {i for tactic in client.get("/api/coverage").json()["tactics"].values()
               for technique in tactic for i in technique["rule_ids"]}
    assert covered == {rule["id"] for rule in rules if rule["valid"]}


@pytest.mark.parametrize("url", ["/", "/coverage", "/api/rules", "/api/coverage"])
def test_a_missing_folder_is_an_error_everywhere(monkeypatch, tmp_path: Path, url: str) -> None:
    _use_rules(monkeypatch, tmp_path / "missing")
    response = client.get(url)

    assert response.status_code == 500
    assert "rules folder is missing" in response.text
    assert str(tmp_path) not in response.text


@pytest.mark.parametrize("url", ["/", "/coverage", "/api/rules", "/api/coverage"])
def test_each_request_reads_a_rule_once(monkeypatch, url: str) -> None:
    read = []
    load = yaml.safe_load
    monkeypatch.setattr(
        "sigil.validator.schema.yaml.safe_load", lambda f: read.append(f.name) or load(f))
    client.get(url)

    rules = [name for name in read if "rules" in Path(name).parts]
    assert len(rules) == len(set(rules)) == len(list(get_rules_dir().rglob("*.yml")))


def test_browser_checks_for_a_newer_stylesheet() -> None:
    first = client.get("/static/style.css")
    again = client.get("/static/style.css", headers={"If-None-Match": first.headers["etag"]})

    assert first.headers["cache-control"] == "no-cache"
    assert again.status_code == 304
    assert again.headers["cache-control"] == "no-cache"


def test_a_rule_without_level_and_status_has_a_page(monkeypatch, tmp_path: Path) -> None:
    rule = yaml.safe_load((FIXTURES / "valid_rule.yml").read_text(encoding="utf-8"))
    del rule["level"], rule["status"]
    (tmp_path / "rule.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    _use_rules(monkeypatch, tmp_path)

    assert "everity" not in client.get("/").text
    page = client.get(f"/rules/{rule['id']}")
    assert page.status_code == 200
    assert "Severity" not in page.text
