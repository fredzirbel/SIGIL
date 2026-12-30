"""Tests for the web dashboard."""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from sigil.web.app import app

client = TestClient(app)
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sample_rules"


def _use_rules(monkeypatch, folder: Path) -> None:
    monkeypatch.setattr("sigil.web.router.get_rules_dir", lambda: folder)


def test_dashboard_shows_the_heatmap() -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "heatmap-table" in response.text
    assert "Mimikatz Credential Dumping Execution" in response.text


def test_rules_page_lists_rules_without_the_heatmap() -> None:
    response = client.get("/rules")

    assert response.status_code == 200
    assert "AWS Root Account Console Login" in response.text
    assert "heatmap-table" not in response.text


def test_api_endpoints_answer() -> None:
    assert client.get("/api/coverage").json()["total_techniques_covered"] > 0
    assert client.get("/api/rules").json()["total"] == 8


def test_invalid_rules_are_shown_but_cover_nothing(monkeypatch) -> None:
    _use_rules(monkeypatch, FIXTURES)

    rules = client.get("/api/rules").json()["rules"]
    assert len(rules) == len(list(FIXTURES.glob("*.yml")))
    assert "Missing required field: &#39;title&#39;" in client.get("/rules").text

    covered = {i for tactic in client.get("/api/coverage").json()["tactics"].values()
               for technique in tactic for i in technique["rule_ids"]}
    assert covered == {rule["id"] for rule in rules if rule["valid"]}


@pytest.mark.parametrize("url", ["/", "/rules", "/api/rules", "/api/coverage"])
def test_a_missing_folder_is_an_error_everywhere(monkeypatch, tmp_path: Path, url: str) -> None:
    _use_rules(monkeypatch, tmp_path / "missing")
    response = client.get(url)

    assert response.status_code == 500
    assert "rules folder is missing" in response.text
    assert str(tmp_path) not in response.text


@pytest.mark.parametrize("url", ["/", "/rules", "/api/rules", "/api/coverage"])
def test_each_request_reads_a_rule_once(monkeypatch, url: str) -> None:
    read = []
    load = yaml.safe_load
    monkeypatch.setattr(
        "sigil.validator.schema.yaml.safe_load", lambda f: read.append(f.name) or load(f))
    client.get(url)

    rules = [name for name in read if "rules" in Path(name).parts]
    assert len(rules) == len(set(rules)) == 8
