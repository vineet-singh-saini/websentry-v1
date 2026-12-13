"""Check request safeguards and the conditions used to claim findings."""

import json
from requests import Response
import pytest

from core.client import fetch
from checks.cors import check_cors
from checks.authorization import check_authorization
from reporting.generator import save_reports


def response(data=None, status=200, headers=None):
    result = Response()
    result.url = "http://127.0.0.1/api/test?secret=hidden"
    result.status_code = status
    result.headers.update(headers or {})
    result._content = json.dumps(data or {}).encode()
    return result


def test_disallowed_method_and_request_cap_do_not_send():
    with pytest.raises(ValueError, match="Only GET"):
        fetch("http://127.0.0.1", "/", {}, {"anonymous": object()}, {"requests": 0}, method="POST")
    with pytest.raises(ValueError, match="Maximum request"):
        fetch("http://127.0.0.1", "/", {"scope": {"max_requests": 1}},
              {"anonymous": object()}, {"requests": 1})


def test_client_disables_redirects_and_sets_timeout():
    class Session:
        def request(self, method, url, **kwargs):
            assert kwargs["allow_redirects"] is False
            assert kwargs["timeout"] == (3, 7)
            return response()

    state = {"requests": 0}
    fetch("http://127.0.0.1", "/", {}, {"anonymous": Session()}, state)
    assert state["requests"] == 1


@pytest.mark.parametrize("allowed,count", [("*", 0), ("https://websentry-test.invalid", 1)])
def test_cors_distinguishes_wildcard_from_credentialed_reflection(monkeypatch, allowed, count):
    monkeypatch.setattr("checks.cors.fetch", lambda *args, **kwargs: response(headers={
        "Access-Control-Allow-Origin": allowed, "Access-Control-Allow-Credentials": "true",
    }))
    findings, errors = check_cors("http://127.0.0.1", {"cors": {"cases": [{"path": "/"}]}}, {}, {})
    assert len(findings) == count
    assert errors == []


def test_authorization_requires_working_positive_control(monkeypatch):
    monkeypatch.setattr("checks.authorization.fetch", lambda *args, **kwargs: response({"owner": "wrong"}))
    case = {"path": "/", "allowed_identity": "alice", "denied_identity": "bob",
            "protected_field": "owner", "expected_value": "alice"}
    findings, errors = check_authorization("http://127.0.0.1", {"authorization": [case]}, {}, {})
    assert findings == []
    assert len(errors) == 1


def test_html_report_escapes_untrusted_text(tmp_path):
    payload = "<script>alert('example')</script>"
    report = {"target": payload, "created_at": "test", "scope": {}, "methodology": "test",
              "statistics": {"requests_sent": 0, "endpoints_found": 0, "findings": 0,
                             "errors_or_inconclusive": 0},
              "findings": [], "inventory": {"endpoints": [], "forms": []},
              "errors": [], "limitations": []}
    save_reports(report, "html", tmp_path)
    content = (tmp_path / "websentry-report.html").read_text(encoding="utf-8")
    assert payload not in content
    assert "&lt;script&gt;" in content
