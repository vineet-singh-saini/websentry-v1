"""Compare READ-ONLY resource access between two specifically approved test users."""

import requests
from core.client import fetch
from core.models import finding


def read_json_dict(response):
    try:
        data = response.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def check_authorization(target, profile, sessions, state):
    findings, errors = [], []
    for case in profile.get("authorization", []):
        try:
            allowed = fetch(target, case["path"], profile, sessions, state,
                            identity=case["allowed_identity"])
            denied = fetch(target, case["path"], profile, sessions, state,
                           identity=case["denied_identity"])
            allowed_data = read_json_dict(allowed)
            denied_data = read_json_dict(denied)
            key = case["protected_field"]
            expected = case["expected_value"]

            # Verify our positive control before interpreting the negative control.
            if allowed.status_code != 200 or not allowed_data or allowed_data.get(key) != expected:
                errors.append("Authorization case inconclusive: approved account could not verify the resource")
                continue
            if denied.status_code in (401, 403, 404):
                continue  # This is an expected denial, not a vulnerability.
            if denied.status_code == 200 and denied_data and denied_data.get(key) == expected:
                findings.append(finding(
                    "Authorization", case.get("name", "Unauthorized resource access"),
                    "HIGH", "confirmed", denied.url,
                    "The prohibited test account received the protected resource identifier/value.",
                    "Only the configured permitted account should access this resource.",
                    "Enforce server-side resource ownership and role checks for every request.",
                    "Allowed account status: 200; denied account status: 200; " +
                    "verified protected JSON field: " + key + " (value hidden)"
                ))
            else:
                errors.append("Authorization case inconclusive: unexpected response to prohibited account")
        except (requests.RequestException, ValueError, KeyError) as error:
            errors.append("Authorization check failed (" + type(error).__name__ + ")")
    return findings, errors
