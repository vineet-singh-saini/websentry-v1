"""Evaluate a few security headers without calling every absence a vulnerability."""

from core.models import finding


def check_headers(response):
    url = response.url
    headers = response.headers
    results = []
    content_type = headers.get("Content-Type", "").lower()

    mime = headers.get("X-Content-Type-Options", "").strip().lower()
    if mime != "nosniff":
        results.append(finding(
            "Headers", "X-Content-Type-Options missing or invalid", "LOW", "potential", url,
            "Observed: " + (mime or "header not set"), "Expected: nosniff",
            "Send X-Content-Type-Options: nosniff on applicable responses.",
            "Header value: " + (mime or "not set")
        ))

    if "text/html" in content_type and not headers.get("Content-Security-Policy"):
        results.append(finding(
            "Headers", "No enforced Content Security Policy on HTML", "INFO", "informational", url,
            "HTML response has no enforced CSP header.",
            "Consider a CSP tailored to the application's resource needs.",
            "Develop and deploy a carefully tested Content-Security-Policy; CSP is defense in depth.",
            "Content-Type indicates HTML; CSP header not set"
        ))

    if "text/html" in content_type and not headers.get("Referrer-Policy"):
        results.append(finding(
            "Headers", "Referrer-Policy not explicitly configured", "INFO", "informational", url,
            "No Referrer-Policy header found.",
            "Use a deliberate referrer policy suited to the application.",
            "Consider Referrer-Policy: strict-origin-when-cross-origin or stricter as needed.",
            "Referrer-Policy: not set"
        ))

    if url.lower().startswith("https://"):
        hsts = headers.get("Strict-Transport-Security", "")
        if "max-age=" not in hsts.lower():
            results.append(finding(
                "Headers", "HSTS not configured on HTTPS response", "LOW", "potential", url,
                "No HSTS max-age directive found.", "HTTPS sites should evaluate an HSTS policy.",
                "Consider a positive Strict-Transport-Security max-age, after validating HTTPS coverage.",
                "Strict-Transport-Security: " + (hsts or "not set")
            ))
    return results
