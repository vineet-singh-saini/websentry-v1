# WebSentry V1 code walkthrough

## Follow one scan

Start the lab in one terminal and scan it from another:

```powershell
python lab/demo_app.py
python main.py scan --url http://127.0.0.1:8765 --profile profiles/demo.example.yml --report both
```

The commands belong in separate terminals because the server keeps running until stopped. The scanner's sequence is: load profile → validate target/acknowledgement → create sessions → inspect headers/cookies → inspect configured CORS endpoints → crawl approved links/forms → compare authentication → compare authorization → close sessions → assign finding IDs → save reports.

## `main.py`: configuration and orchestration

### `load_profile(filename)`

The file is opened as UTF-8. A `.json` extension selects `json.load`; other extensions select `yaml.safe_load`. “Safe” YAML loading avoids Python object construction, but is not full schema validation. The function checks that the top-level result is a dictionary. Nested types and required case fields still need broader validation.

### `run_scan(url, profile, report_format, output_folder)`

First, `origin(url)` validates an HTTP(S) URL with a hostname and no embedded username/password. The selected hostname must appear in `scope.allowed_hosts`, normalized for case and a trailing dot. `authorization_acknowledged` must be the actual boolean `True`; a nonempty string such as `"false"` is rejected after the review fix.

The function creates `sessions`, a shared request counter `state`, lists of findings/errors, an empty inventory and a `checks` counter. These ordinary Python containers are passed into the modules. `state['requests']` is shared, so one stage cannot silently reset the overall request budget.

The five printed stages call the check functions. Header/cookie checks inspect the same initial response. Other modules return either `(findings, errors)` or the crawler inventory. `extend` adds each new result to the accumulated list. A `finally` block closes sessions even when a scan stage raises an exception after session creation.

After the scan, findings receive IDs such as `WS-001`. The report includes the redacted target, UTC creation time, scope, methodology, inventory, findings, errors and statistics. It deliberately omits the identities dictionary and raw response bodies. `save_reports` writes the selected format and returns output paths.

`checks_executed` is a coarse activity counter. Some configured cases are counted even when inconclusive, and a header module can produce several observations. It is not a percentage of application coverage or a count of proven vulnerabilities.

### `main()`

`argparse` defines the `scan` subcommand and required URL/profile arguments. `--report` accepts `html`, `json` or `both`; `--output` defaults to `reports`. The function catches selected file, value and YAML errors and returns one. It does not yet provide a complete configuration-error layer for every malformed nested profile.

## `profiles/demo.example.yml`: the test contract

| Section | What it controls |
| --- | --- |
| `authorization_acknowledged` | Explicit operator acknowledgement; not legal permission by itself |
| `scope.allowed_hosts` | Explicit approved target hostname list |
| `scope.allowed_paths` | Approved path prefixes such as `/` or `/api` |
| `max_requests`, `delay_seconds` | Overall request budget and spacing between calls |
| `discovery` | Starting paths, maximum depth and maximum visited pages |
| `identities` | Fictional lab cookie values or environment-variable cookie loading |
| `cors` | Test Origin and selected endpoints/identities |
| `authentication` | Protected endpoint, working identity and protected JSON field |
| `authorization` | Allowed identity, prohibited identity, protected field and expected value |

For Alice's invoice, the expected field is `owner` with value `alice`. Alice is the positive control; Bob is the negative control. These values tell the scanner what the intended policy is. It does not infer that policy by crawling.

## `core/scope.py`: URL boundaries and display redaction

### `origin(url)`

`urlsplit` separates scheme, hostname, port, path, query and fragment. An origin is the tuple `(scheme, normalized hostname, effective port)`. HTTP defaults to port 80 and HTTPS to 443 when a port is absent. Explicit port zero is not silently treated as the default. Different schemes or ports are different origins even with the same hostname.

This comparison uses names, not a pinned destination IP. DNS rebinding, proxies and server-specific decoding are outside a complete sandbox guarantee.

### `resolve(target, path, allowed_paths=None)`

`urljoin` resolves a URL reference relative to the supplied base URL. It is not safe to assume a joined link stays on the same host: `//other-host/` and absolute links can replace the destination. The function compares origins after joining and rejects changes.

It decodes the path once for validation. The reviewed code rejects backslashes, remaining percent escapes, control characters and encoded dot segments that could be normalized differently later. This deliberately rejects some unusual but legitimate URLs; it favors a narrow, predictable profile over supporting every server's decoding rules.

Approved prefixes use a path boundary. `/api` permits `/api` and `/api/profile`, but not `/api-admin`. The returned URL drops its fragment and retains its query for the actual request. Standard joining normalizes literal `..`; the final path still has to pass the approved-prefix check.

There is no complete canonicalization guarantee across all proxies/backends. Run locally against explicitly approved targets and keep the supported path policy narrow.

### `safe_display_url(url)`

The displayed URL omits the fragment and replaces all query values with `[query hidden]`. It does not universally remove secrets from path segments, arbitrary profile text or custom finding labels. Redaction here is a targeted design choice rather than a general data-loss prevention engine.

## `core/client.py`: one HTTP path for all checks

### `create_sessions(profile)`

A Requests Session is created for `anonymous`, then one per named identity. Each has its own cookie jar and headers. The reserved name `anonymous` cannot be overwritten. Cookie values can come from the demo profile or a named environment variable; missing required environment values cause an error.

This function configures existing session credentials. It does not log in through a form or test passwords. If construction fails midway, already-created sessions are not yet covered by `run_scan`'s `finally`; this is a documented cleanup improvement.

### `fetch(...)`

1. Reject any method outside GET, HEAD and OPTIONS.
2. Require a configured identity.
3. Resolve the path and enforce origin/path restrictions.
4. Check the shared maximum request count.
5. Sleep for the configured delay after the first request.
6. Increment the attempted-request count and build request headers.
7. Call that identity's session with a connect/read timeout tuple `(3, 7)` and `allow_redirects=False`.

The count increases before sending, so a timeout still consumes budget. The timeout tuple is not a seven-second whole-scan deadline: it sets connection and socket-read waiting behavior. Delay plus request duration determines the actual rate. Responses are loaded normally, so large bodies can consume memory.

GET is intended to retrieve information, but poorly designed applications can change state on GET. An allowlist of HTTP method names does not prove a target endpoint has no side effects; profiles must select suitable endpoints.

### `close_sessions(sessions)`

Calls `close` on each session to release connections/resources. Session isolation protects the comparison from cookie mixing; it does not prove the configured cookies identify the intended users. Positive controls help validate that assumption for individual cases.

## `core/models.py`: the finding shape

`finding` builds one consistent dictionary with ID, category, title, severity, status, redacted endpoint, observed behavior, expected behavior, remediation and evidence. IDs start blank and are assigned centrally at the end.

```python
{
    "category": "Authorization",
    "severity": "HIGH",
    "status": "confirmed",
    "observed": "The prohibited test account received the protected resource identifier/value.",
    "evidence": "Allowed account status: 200; denied account status: 200; ... (value hidden)"
}
```

“Confirmed” here means the configured response comparison demonstrated a violation of the supplied policy expectation. It does not mean the tool independently verified the real organization's policy.

## `checks/headers.py`: response configuration observations

`check_headers(response)` examines `Content-Type` and selected header values. It expects `X-Content-Type-Options: nosniff`; for HTML it observes missing enforced CSP and missing explicit Referrer-Policy. For HTTPS it looks for an HSTS `max-age=` directive.

The code labels absence of CSP/referrer policy as informational. Missing headers do not by themselves demonstrate XSS, data theft or another exploit. It checks the initial page rather than every crawled response. HSTS inspection is limited: it looks for the directive text and does not validate that the age is positive. A `max-age=0` response is a documented false-negative case for effective HSTS protection.

## `checks/cookies.py`: session-like cookie attributes

`cookie_header_lines` prefers the raw header collection's `getlist('Set-Cookie')`, because multiple cookies can arrive as separate headers. A merged header dictionary may lose distinctions, particularly around comma-containing date attributes.

`check_cookies` parses each line with `SimpleCookie`, skips malformed lines, and focuses on names containing `session`, `auth`, `token` or `sid`. It reports missing HttpOnly, missing explicit SameSite, and missing Secure when the response URL is HTTPS. Values and cookie names are not included in findings.

The name check is a heuristic. It can miss an authentication cookie named `id`, or flag an unrelated cookie containing one of those strings. The function checks attribute presence, not every valid SameSite combination or a complete browser policy. The localhost lab uses HTTP; it does not test actual HTTPS cookie transport.

## `checks/cors.py`: configured cross-origin inspection

`check_cors` sends the configured test Origin to each configured path, optionally using a named identity. It creates a MEDIUM/potential observation when a 200 response echoes exactly that Origin and sets `Access-Control-Allow-Credentials: true`.

It intentionally does not treat `Access-Control-Allow-Origin: *` plus credentials as the same credentialed browser exposure. Browsers reject that wildcard combination for sharing credentialed responses. The scanner uses Requests, not a browser, so it does not model SameSite cookies, third-party-cookie policies, preflight flows or the sensitivity of the returned body. Reflection is a reason to investigate, not automatic exploit proof.

## `checks/authentication.py`: anonymous versus logged in

`json_value` parses the response as JSON and returns a named top-level field only if the result is a dictionary. A non-JSON response or missing field gives `None`.

`check_authentication` requests the same endpoint as anonymous and as the configured identity. If the authenticated result is 200, contains the protected field, and the anonymous response contains the same non-None value, it reports access without login. If the positive control fails, it records an inconclusive result. The current comparison does not require an anonymous 200 status if its body still exposes the matching data; a protected body can leak even with an error code.

Equality of one field is only meaningful if the field is actually private and distinctive. Selecting a public or constant field can create a false positive. The profile is part of the test's correctness.

## `checks/authorization.py`: allowed versus prohibited

`read_json_dict` returns a JSON dictionary or `None`. For each case, `check_authorization` requests the same configured resource as the allowed and prohibited identities.

The allowed response must be 200 with the expected protected field/value. If not, the result is inconclusive and the checker skips interpretation of the negative control. A prohibited response with 401, 403 or 404 is accepted as an expected denial. A prohibited 200 with the expected field/value produces a HIGH/confirmed finding. Other results are inconclusive.

For horizontal access, Bob sees Alice's invoice. For vertical access, Alice sees admin settings. Authentication asks “who are you?” Authorization asks “may this identity access this resource?” The lab requires a valid user before either vulnerable authorization route, showing these are different controls.

An unresolved edge case is a denied 401/403/404 response that still contains protected data: the function currently skips it based on status. A future version should inspect sensitive body evidence consistently across statuses without mistaking a shared error message for a resource.

## `core/crawler.py`: bounded discovery

`crawl` uses a deque of `(URL/path, depth)` pairs and a set of visited absolute URLs. This is breadth-first discovery: visit starting pages, then links one level away, then deeper links. A maximum depth and page count limit the walk; the shared request cap applies too.

Each fetched endpoint records a redacted URL, status, depth and query parameter names. HTML parsing occurs only for HTML content below the depth limit. Beautiful Soup finds forms and links. Form actions and named input/select/textarea fields are inventoried without reading/submitting their values.

After the review fix, relative links and form actions resolve against the current document URL. On `/docs/index.html`, `details` means `/docs/details`; it should not incorrectly become `/details`. External and disallowed paths are skipped. The crawler does not execute JavaScript, honor every HTML base-tag behavior, log in, submit forms or fuzz inputs. Queue membership is checked by scanning queued entries, which is fine at small limits but can be improved with a queued-URL set.

## Reporting: JSON and HTML

`save_reports` creates the destination folder, writes JSON when requested, and uses a Jinja2 environment with HTML/XML autoescaping for HTML output. `reporting/templates/report.html` defines the visual report: summary statistics, methodology, findings, inventory, errors and limitations. CSS is embedded, so it does not require a live frontend or external assets.

Default filenames are fixed and are overwritten by subsequent runs. Use separate output folders for comparisons. Autoescaping protects inserted text in the HTML document; it is not secret redaction. Private endpoint paths, custom labels or scope configuration can still be sensitive even when token values and raw bodies are omitted.

## `lab/demo_app.py`: the controlled target

`TOKENS` maps fictional cookie tokens to Alice, Bob and admin. `HOME` contains links and a form, including an external link that should stay out of crawler scope.

`DemoHandler.session_user` reads the demo cookie. `reply` sends status, body and headers; secure mode adds selected headers and cookie flags. Vulnerable mode reflects a supplied Origin with credentials on the configured profile response. `json_reply` serializes dictionaries.

`do_GET` routes requests to home, help, search, profile, invoice and admin endpoints. Profile requires login in both modes. Invoice and admin routes deliberately omit their permission checks in vulnerable mode and enforce them in secure mode. `do_HEAD` reuses GET handling while `reply` suppresses the body. `do_OPTIONS` advertises allowed methods.

The lab's `main` reads `--port` and `--secure`, binds `ThreadingHTTPServer` to `127.0.0.1` and serves until interrupted. It is a test fixture with fictional credentials, no TLS, no persistence and intentional weaknesses; it must remain local.

## Tests and configuration files

- `test_scope.py`: exact origins, external links, approved paths, display redaction and scheme checks.
- `test_checks.py`: header/cookie observations and JSON parsing behavior.
- `test_integration.py`: real temporary localhost servers in both modes; verifies authorization/CORS results, report creation and omission of selected fixture secrets.
- `test_regressions.py`: literal boolean acknowledgement, ambiguous paths, explicit port behavior and current-document discovery.
- `test_client_and_evidence.py`: method/request limits, redirect/timeouts, CORS wildcard behavior, positive controls and HTML escaping.

`requirements.txt` holds runtime libraries; `requirements-dev.txt` adds pytest. `.gitignore` permits the demo profile while excluding other profile files and local reports by default. It does not protect a secret placed in a source file or force-added with Git.

## Reference reading

- [Requests sessions and timeouts](https://requests.readthedocs.io/en/stable/user/advanced/) for the HTTP client.
- [MDN CORS guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS) for browser response-sharing rules.
- [MDN credentialed wildcard restriction](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS/Errors/CORSNotSupportingCredentials) for the wildcard distinction.
- [MDN HSTS reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security) for effective HSTS policy.

Library references explain the concepts. The feature and limitation descriptions above come from the repository's source and tests.
