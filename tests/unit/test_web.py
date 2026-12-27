"""Tests for the web dashboard."""

from fastapi.testclient import TestClient

from sigil.web.app import app

client = TestClient(app)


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
