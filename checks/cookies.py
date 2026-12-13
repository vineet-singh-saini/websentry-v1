"""Inspect session cookie attributes without printing cookie names or secrets."""

from http.cookies import SimpleCookie, CookieError
from core.models import finding


def cookie_header_lines(response):
    # Unlike a merged header dictionary, raw headers can preserve multiple Set-Cookie values.
    raw = getattr(getattr(response, "raw", None), "headers", None)
    if raw and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    header = response.headers.get("Set-Cookie")
    return [header] if header else []


def check_cookies(response):
    results = []
    for line in cookie_header_lines(response):
        jar = SimpleCookie()
        try:
            jar.load(line)
        except (CookieError, ValueError):
            continue
        for name, cookie in jar.items():
            if not any(term in name.lower() for term in ("session", "auth", "token", "sid")):
                continue  # V1 focuses on likely authentication/session cookies.

            if not cookie["httponly"]:
                results.append(finding(
                    "Cookies", "Session-like cookie lacks HttpOnly", "LOW", "potential", response.url,
                    "A cookie with a session-like name does not have the HttpOnly attribute.",
                    "Session cookies generally should be inaccessible to JavaScript.",
                    "Use the HttpOnly attribute for actual authentication/session cookies.",
                    "Set-Cookie has no HttpOnly attribute (cookie value hidden)"
                ))
            if not cookie["samesite"]:
                results.append(finding(
                    "Cookies", "Session-like cookie lacks explicit SameSite", "INFO", "informational", response.url,
                    "A cookie with a session-like name has no SameSite attribute.",
                    "Choose an explicit SameSite setting based on application needs.",
                    "Consider SameSite=Lax or Strict when compatible with the authentication flow.",
                    "Set-Cookie has no SameSite attribute (cookie value hidden)"
                ))
            if response.url.lower().startswith("https://") and not cookie["secure"]:
                results.append(finding(
                    "Cookies", "HTTPS session-like cookie lacks Secure", "LOW", "potential", response.url,
                    "A session-like cookie over HTTPS does not include Secure.",
                    "Session cookies served over HTTPS should normally be Secure.",
                    "Use the Secure attribute so the browser does not send the cookie over plain HTTP.",
                    "Set-Cookie has no Secure attribute (cookie value hidden)"
                ))
    return results
