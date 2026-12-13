"""A simple shared shape for report findings (plain Python dictionaries)."""

from core.scope import safe_display_url


def finding(category, title, severity, status, endpoint, observed, expected, fix, evidence=""):
    return {
        "id": "",  # Filled in once all checks are complete.
        "category": category,
        "title": title,
        "severity": severity,
        "status": status,
        "endpoint": safe_display_url(endpoint),
        "observed": observed,
        "expected": expected,
        "remediation": fix,
        "evidence": evidence,
    }
