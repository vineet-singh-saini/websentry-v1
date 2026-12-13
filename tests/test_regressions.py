"""Regression checks for authorization acknowledgement, scope and discovery."""

import pytest
from requests import Response

from core.scope import origin, resolve
from core.crawler import crawl
from main import run_scan


@pytest.mark.parametrize("acknowledgement", [False, "false", "true", 1, None])
def test_authorization_requires_actual_boolean_true(acknowledgement, tmp_path):
    profile = {"scope": {"allowed_hosts": ["127.0.0.1"]},
               "authorization_acknowledged": acknowledgement}
    with pytest.raises(ValueError, match="authorization_acknowledged"):
        run_scan("http://127.0.0.1", profile, "json", str(tmp_path))


@pytest.mark.parametrize("path", [
    "/api/%2e%2e/admin", "/api/%252e%252e/admin", "/api/x%2f..%2fadmin",
    "/api/x%5c..%5cadmin", "/api/%00hidden",
])
def test_ambiguous_encoded_paths_are_blocked(path):
    with pytest.raises(ValueError):
        resolve("http://127.0.0.1", path, ["/api"])


def test_origin_does_not_confuse_zero_with_default_port():
    assert origin("http://127.0.0.1:0") != origin("http://127.0.0.1")


def test_crawler_resolves_links_and_forms_from_current_document(monkeypatch):
    seen = []

    def fake_fetch(target, path, profile, sessions, state):
        seen.append(path)
        response = Response()
        response.status_code = 200
        response.url = path
        response.headers["Content-Type"] = "text/html"
        response._content = (
            b'<a href="details">Details</a><form action="search"><input name="q"></form>'
            if path.endswith("/docs/index.html") else b"<p>Done</p>"
        )
        return response

    monkeypatch.setattr("core.crawler.fetch", fake_fetch)
    profile = {"discovery": {"start_paths": ["/docs/index.html"], "max_depth": 1}}
    result = crawl("http://127.0.0.1", profile, {}, {"requests": 0})
    assert seen == ["http://127.0.0.1/docs/index.html", "http://127.0.0.1/docs/details"]
    assert result["forms"][0]["action"] == "http://127.0.0.1/docs/search"
