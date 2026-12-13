"""Compare designated protected endpoints with and without a test identity."""

import requests
from core.client import fetch
from core.models import finding


def json_value(response, key):
    try:
        data = response.json()
    except ValueError:
        return None
    if isinstance(data, dict):
        return data.get(key)
    return None


def check_authentication(target, profile, sessions, state):
    findings, errors = [], []
    for case in profile.get("authentication", []):
        try:
            guest = fetch(target, case["path"], profile, sessions, state)
            user = fetch(target, case["path"], profile, sessions, state,
                         identity=case["identity"])
            key = case["protected_field"]
            secret = json_value(user, key)
            guest_value = json_value(guest, key)
            if user.status_code == 200 and secret is not None and guest_value == secret:
                findings.append(finding(
                    "Authentication", "Protected data accessible without logging in", "HIGH", "confirmed", guest.url,
                    "Anonymous response exposed a protected field matching the test user's data.",
                    "Anonymous users must not receive the configured protected field.",
                    "Enforce authentication on the server for this endpoint.",
                    "Anonymous status: " + str(guest.status_code) +
                    "; authenticated status: " + str(user.status_code) +
                    "; protected field: " + key + " (value hidden)"
                ))
            elif user.status_code != 200 or secret is None:
                errors.append("Authentication check inconclusive: test identity did not expose expected field")
        except (requests.RequestException, ValueError, KeyError) as error:
            errors.append("Authentication check failed (" + type(error).__name__ + ")")
    return findings, errors
