"""WebSentry V1 - controlled web application security assessment."""

import argparse
import json
from datetime import datetime, timezone

import requests
import yaml

from core.client import create_sessions, close_sessions, fetch
from core.scope import origin, safe_display_url
from urllib.parse import urlsplit
from core.crawler import crawl
from checks.headers import check_headers
from checks.cookies import check_cookies
from checks.cors import check_cors
from checks.authentication import check_authentication
from checks.authorization import check_authorization
from reporting.generator import save_reports


def load_profile(filename):
    with open(filename, "r", encoding="utf-8") as file:
        if filename.lower().endswith(".json"):
            profile = json.load(file)
        else:
            profile = yaml.safe_load(file)
    if not isinstance(profile, dict):
        raise ValueError("Profile must contain a YAML/JSON object")
    return profile


def run_scan(url, profile, report_format, output_folder):
    origin(url)  # Validate URL before creating network sessions.
    allowed_hosts = profile.get("scope", {}).get("allowed_hosts", [])
    host = urlsplit(url).hostname.lower().rstrip(".")
    if not allowed_hosts or host not in [str(item).lower().rstrip(".") for item in allowed_hosts]:
        raise ValueError("Target host is not explicitly approved in profile scope.allowed_hosts")
    if profile.get("authorization_acknowledged") is not True:
        raise ValueError("Profile must explicitly set authorization_acknowledged: true")

    sessions = create_sessions(profile)
    state = {"requests": 0}
    findings, errors = [], []
    inventory = {"endpoints": [], "forms": [], "errors": []}
    checks = 0

    print("\n========= WEBSENTRY V1 =========")
    print("Authorized target:", safe_display_url(url))
    print("[1/5] Checking HTTP headers and cookies...")
    try:
        try:
            response = fetch(url, "/", profile, sessions, state)
            print("      HTTP status:", response.status_code)
            findings.extend(check_headers(response))
            findings.extend(check_cookies(response))
            checks += 2
        except (requests.RequestException, ValueError) as error:
            errors.append("Initial HTTP check failed (" + type(error).__name__ + ")")

        print("[2/5] Checking configured CORS endpoints...")
        new, failures = check_cors(url, profile, sessions, state)
        findings.extend(new)
        errors.extend(failures)
        checks += len(profile.get("cors", {}).get("cases", [])) if profile.get("cors", {}).get("enabled", True) else 0

        print("[3/5] Discovering approved endpoints...")
        inventory = crawl(url, profile, sessions, state)
        errors.extend(inventory["errors"])
        checks += len(inventory["endpoints"])

        print("[4/5] Checking authentication...")
        new, failures = check_authentication(url, profile, sessions, state)
        findings.extend(new)
        errors.extend(failures)
        checks += len(profile.get("authentication", []))

        print("[5/5] Comparing authorization across test identities...")
        new, failures = check_authorization(url, profile, sessions, state)
        findings.extend(new)
        errors.extend(failures)
        checks += len(profile.get("authorization", []))
    finally:
        close_sessions(sessions)

    for number, item in enumerate(findings, start=1):
        item["id"] = "WS-" + str(number).zfill(3)

    report = {
        "tool": "WebSentry V1",
        "target": safe_display_url(url),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "scope": profile.get("scope", {}),
        "methodology": "Low-rate authorized GET/HEAD/OPTIONS checks, same-origin crawling, and configured read-only identity comparisons.",
        "findings": findings,
        "inventory": inventory,
        "errors": errors,
        "statistics": {
            "requests_sent": state["requests"],
            "checks_executed": checks,
            "endpoints_found": len(inventory["endpoints"]),
            "findings": len(findings),
            "errors_or_inconclusive": len(errors),
        },
        "limitations": [
            "This automated check is not a complete penetration test.",
            "Missing headers do not automatically mean an exploitable vulnerability.",
            "Authorization findings rely on explicitly configured ownership/role expectations.",
            "CORS findings are potential until browser and data-exposure conditions are verified.",
            "Only read-only HTTP methods are used. No brute force, exploits or form submissions.",
        ],
    }
    paths = save_reports(report, report_format, output_folder)
    print("\n-------- SCAN SUMMARY --------")
    print("Requests sent:       ", state["requests"])
    print("Endpoints found:     ", len(inventory["endpoints"]))
    print("Findings/observations:", len(findings))
    print("Errors/inconclusive: ", len(errors))
    for item in findings:
        print("[" + item["severity"] + "]", item["title"], "(" + item["status"] + ")")
    for path in paths:
        print("Report:", path)
    return report


def main():
    parser = argparse.ArgumentParser(description="WebSentry: authorized web security assessment tool")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="run an approved assessment")
    scan.add_argument("--url", required=True, help="approved target base URL")
    scan.add_argument("--profile", required=True, help="YAML/JSON scan profile")
    scan.add_argument("--report", choices=["html", "json", "both"], default="both")
    scan.add_argument("--output", default="reports", help="directory for reports")
    args = parser.parse_args()

    try:
        if args.command == "scan":
            profile = load_profile(args.profile)
            run_scan(args.url, profile, args.report, args.output)
        return 0
    except (OSError, ValueError, yaml.YAMLError) as error:
        print("[ERROR]", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
