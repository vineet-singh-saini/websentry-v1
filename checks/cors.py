"""Use an explicitly chosen origin to inspect possible CORS exposure."""

import requests
from core.client import fetch
from core.models import finding


def check_cors(target, profile, sessions, state):
    config = profile.get("cors", {})
    if not config.get("enabled", True):
        return [], []
    findings, errors = [], []
    origin = config.get("test_origin", "https://websentry-test.invalid")
    if not origin.startswith("https://") and not origin.startswith("http://"):
        return [], ["CORS test_origin must be http:// or https://"]

    for entry in config.get("cases", []):
        path = entry["path"]
        identity = entry.get("identity", "anonymous")
        try:
            response = fetch(target, path, profile, sessions, state, identity=identity,
                             headers={"Origin": origin})
            allowed = response.headers.get("Access-Control-Allow-Origin", "")
            credentials = response.headers.get("Access-Control-Allow-Credentials", "").lower()
            # This observation is potential: browser behavior and data sensitivity matter.
            if allowed == origin and credentials == "true" and response.status_code == 200:
                findings.append(finding(
                    "CORS", "Untrusted origin allowed with credentials", "MEDIUM", "potential", response.url,
                    "Server reflected the supplied test origin and enabled credentials on a successful response.",
                    "Untrusted origins should not receive credentialed cross-origin access to private content.",
                    "Use an explicit allowlist of trusted origins, and enable credentials only where necessary.",
                    "Access-Control-Allow-Origin: " + origin + "; Access-Control-Allow-Credentials: true"
                ))
            # `*` with credentials true is rejected by browsers and is NOT the same exposure.
        except (requests.RequestException, ValueError) as error:
            errors.append("CORS test failed (" + type(error).__name__ + ")")
    return findings, errors
