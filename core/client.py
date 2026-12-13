"""A small reusable HTTP client shared by every check."""

import os
import time
import requests
from core.scope import resolve

USER_AGENT = "WebSentry/1.0 (authorized security assessment)"


def create_sessions(profile):
    """Make independent cookie jars for anonymous and named test identities."""
    sessions = {"anonymous": requests.Session()}
    for name, settings in profile.get("identities", {}).items():
        if name == "anonymous":
            raise ValueError("'anonymous' is a reserved identity name")
        session = requests.Session()
        for cookie_name, cookie_value in settings.get("cookies", {}).items():
            session.cookies.set(cookie_name, str(cookie_value))
        if settings.get("cookie_env"):
            token = os.getenv(settings["cookie_env"])
            if not token:
                raise ValueError("Required environment variable is missing: " + settings["cookie_env"])
            session.cookies.set(settings["cookie_name"], token)
        for header, value in settings.get("headers", {}).items():
            session.headers[header] = str(value)
        sessions[name] = session
    return sessions


def fetch(target, path, profile, sessions, state, identity="anonymous", method="GET", headers=None):
    """Send one scoped, rate-limited, non-destructive request."""
    if method not in ("GET", "HEAD", "OPTIONS"):
        raise ValueError("Only GET, HEAD and OPTIONS are allowed in V1")
    if identity not in sessions:
        raise ValueError("Test identity not found in profile: " + identity)

    scope = profile.get("scope", {})
    url = resolve(target, path, scope.get("allowed_paths", ["/"]))
    maximum = int(scope.get("max_requests", 50))
    if state["requests"] >= maximum:
        raise ValueError("Maximum request limit reached")

    delay = max(0.0, float(scope.get("delay_seconds", 0.1)))
    if state["requests"]:
        time.sleep(delay)
    state["requests"] += 1

    request_headers = {"User-Agent": USER_AGENT}
    if headers:
        request_headers.update(headers)
    # Crucial: following redirects could send our request outside approved scope.
    return sessions[identity].request(
        method, url, headers=request_headers,
        timeout=(3, 7), allow_redirects=False
    )


def close_sessions(sessions):
    for session in sessions.values():
        session.close()
