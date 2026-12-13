"""Small same-origin crawler: reads links/forms; never submits forms."""

from collections import deque
from urllib.parse import urlsplit, parse_qs
import requests
from bs4 import BeautifulSoup
from core.client import fetch
from core.scope import resolve, safe_display_url


def crawl(target, profile, sessions, state):
    options = profile.get("discovery", {})
    if not options.get("enabled", True):
        return {"endpoints": [], "forms": [], "errors": []}

    depth_limit = max(0, int(options.get("max_depth", 2)))
    page_limit = max(1, int(options.get("max_pages", 10)))
    queue = deque((path, 0) for path in options.get("start_paths", ["/"]))
    visited = set()
    endpoints, forms, errors = [], [], []

    while queue and len(visited) < page_limit:
        path, depth = queue.popleft()
        try:
            absolute = resolve(target, path, profile.get("scope", {}).get("allowed_paths", ["/"]))
            if absolute in visited:
                continue
            visited.add(absolute)
            response = fetch(target, absolute, profile, sessions, state)
        except (requests.RequestException, ValueError) as error:
            errors.append("Crawler could not fetch an approved page (" + type(error).__name__ + ")")
            continue

        endpoint = {
            "url": safe_display_url(absolute),
            "status": response.status_code,
            "depth": depth,
            "parameters": list(parse_qs(urlsplit(absolute).query).keys()),
        }
        endpoints.append(endpoint)

        if depth >= depth_limit or "text/html" not in response.headers.get("Content-Type", "").lower():
            continue
        soup = BeautifulSoup(response.text, "html.parser")
        for form in soup.find_all("form"):
            action = form.get("action") or absolute
            try:
                allowed_action = resolve(absolute, action, profile.get("scope", {}).get("allowed_paths", ["/"]))
            except ValueError:
                continue
            forms.append({
                "action": safe_display_url(allowed_action),
                "method": form.get("method", "GET").upper(),
                "fields": [field.get("name") for field in form.find_all(["input", "select", "textarea"]) if field.get("name")],
            })

        for anchor in soup.find_all("a", href=True):
            try:
                absolute_link = resolve(absolute, anchor["href"], profile.get("scope", {}).get("allowed_paths", ["/"]))
            except ValueError:
                continue
            if absolute_link not in visited and all(x[0] != absolute_link for x in queue):
                queue.append((absolute_link, depth + 1))
    return {"endpoints": endpoints, "forms": forms, "errors": errors}
