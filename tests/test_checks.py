from requests import Response
from checks.headers import check_headers
from checks.cookies import check_cookies
from checks.authorization import read_json_dict


class DummyRaw:
    class Headers:
        def __init__(self, lines):
            self.lines = lines
        def getlist(self, name):
            return self.lines if name.lower() == "set-cookie" else []
    def __init__(self, lines):
        self.headers = self.Headers(lines)


def make_response(headers=None, url="http://127.0.0.1:8765/"):
    response = Response()
    response.status_code = 200
    response.url = url
    response.headers = headers or {}
    response._content = b'{}'
    return response


def test_missing_header_finding():
    issues = check_headers(make_response({"Content-Type": "text/html"}))
    assert any(item["title"].startswith("X-Content-Type") for item in issues)


def test_good_security_headers_no_findings():
    response = make_response({
        "Content-Type": "text/html",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'",
        "Referrer-Policy": "no-referrer",
    })
    assert check_headers(response) == []


def test_hsts_relevant_only_for_https():
    assert not any("HSTS" in x["title"] for x in check_headers(make_response()))
    assert any("HSTS" in x["title"] for x in check_headers(make_response(url="https://example.invalid/")))


def test_missing_session_cookie_flags():
    response = make_response()
    response.raw = DummyRaw(["sessionid=fictional; Path=/"])
    findings = check_cookies(response)
    assert len(findings) == 2
    assert all("fictional" not in str(x) for x in findings)


def test_good_cookie_flags():
    response = make_response(url="https://example.invalid/")
    response.raw = DummyRaw(["sessionid=fictional; Secure; HttpOnly; SameSite=Lax"])
    assert check_cookies(response) == []


def test_invalid_json_is_not_access_evidence():
    response = make_response()
    response._content = b'not-json'
    assert read_json_dict(response) is None
