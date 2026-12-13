# WebSentry V1 code review

Review date: 13 December 2026. Scope: CLI, profile, scope/client/crawler, five check modules, finding model, report generator/template, local training app and tests. The review combines source reading, focused regressions and actual localhost integration runs. It is not a complete security audit of arbitrary targets.

## Overall assessment

The code is intentionally small and readable. Its strongest design choice is to require explicit resource expectations and verify a working allowed identity before interpreting a prohibited identity. It also has a shared request boundary, no automatic redirects, separate sessions and restrained finding wording.

The reviewed version corrects configuration and URL-handling defects. Remaining limits are documented below so the project can be presented accurately. A zero-finding secured lab result should not be marketed as a production security guarantee.

## Corrected findings

| ID | Priority | Location | Before and impact | Correction and test |
| --- | --- | --- | --- | --- |
| WS-01 | Medium configuration | `main.py:run_scan` | Truthiness allowed quoted `"false"` or numeric 1 as authorization acknowledgement | Require literal boolean `True`; five invalid-value cases reject before networking |
| WS-02 | Medium correctness | `core/crawler.py:crawl` | Relative links/forms were resolved from the target root, producing wrong endpoints on nested pages | Resolve against the current document URL; regression covers both anchors and form actions |
| WS-03 | High scope correctness | `core/scope.py:resolve` | Encoded path segments could satisfy an approved prefix before later normalization | Reject ambiguous encodings, encoded traversal, backslashes and control characters; five regression paths |
| WS-04 | Low correctness | `core/scope.py:origin` | `parts.port or default` treated explicit zero as an absent port | Distinguish `None` from zero and test the origin difference |
| WS-05 | Medium publication hygiene | `.gitignore` and requirements | Additional private profiles were not ignored; pytest mixed with runtime libraries | Default-ignore non-demo profiles, keep the fictional example, separate development requirements |

WS-03 is a focused hardening change, not a declaration that every network or server interpretation is contained. The path policy intentionally rejects some percent-containing URLs that another application could consider legitimate.

## Additional verified behaviors

The added tests check that unsupported HTTP methods and exhausted budgets do not send requests; redirect following is disabled; timeouts are set; wildcard CORS is distinguished from reflected credentialed Origin; authorization needs a positive control; and HTML report text is escaped. Existing integration tests exercise real vulnerable and secured lab servers.

These are behavior checks, not a numeric coverage report or proof that every possible response is safe.

## Remaining findings and practical next steps

### WS-06: incomplete profile schema validation

Only the top-level profile dictionary and selected values are validated up front. Missing fields, wrong nested types, unexpected null values and invalid limits can produce errors deep in the scan; not every error type is caught by the CLI. Add a clear validator that checks every section before creating sessions, including identity names, field requirements and finite/nonnegative limits.

### WS-07: HSTS detection checks presence rather than effective policy

`check_headers` accepts any HSTS text containing `max-age=`, including zero or malformed ages. That can miss ineffective HSTS configurations. Parse directives, require an appropriate positive integer when evaluating enabled policy, and keep rollout decisions contextual. The local demo is HTTP, so this requires focused HTTPS response fixtures or a controlled HTTPS lab. [MDN documents HSTS semantics](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security).

### WS-08: cookie checks use heuristics and incomplete value validation

Name matching can miss real session cookies or classify unrelated ones. Any present SameSite value currently suppresses the missing-attribute observation, without validating recognized values or required combinations. Support explicitly configured session-cookie names and value-aware parsing, then test multiple raw headers and malformed cases.

### WS-09: access evidence is intentionally narrow

Authentication compares one field with the authenticated user's value. A public/constant field can create a false positive, while differently formatted or partial leaks can be missed. Authorization requires a prohibited 200 to confirm and accepts 401/403/404 without checking protected body leakage. Improve comparison policy and fixtures, preserving positive controls and cautious interpretation rather than treating status alone as decisive.

### WS-10: CORS is an HTTP observation rather than browser exploit validation

The check does not test preflights, SameSite/third-party cookie behavior, sensitive body contents, or whether the chosen Origin is truly untrusted. It also covers configured endpoints only. Keep the potential label; a separately scoped browser validation exercise can establish whether response sharing exposes private data. [MDN explains browser CORS conditions](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS).

### WS-11: scope is not a complete network isolation boundary

Host/origin/path checks do not pin resolved IPs, prevent every DNS rebinding scenario, model environment proxies or guarantee backend normalization behavior. Requests sessions inherit some environment settings. Keep this as a local tool for operator-approved targets. A public service would need controlled egress, DNS/address policy, stronger URL parsing and process isolation.

### WS-12: resource limits do not include response byte size

The shared request count and delays limit calls, but normal Requests processing loads full response bodies. The crawler can parse large HTML, and a peer can produce slow/large responses. Add response-size bounds and appropriate total scan/case budgets before supporting less controlled targets. Connect/read timeouts are not a complete scan deadline.

### WS-13: partial session-construction failure can skip cleanup

`create_sessions` creates sessions before the caller's `try/finally`. A missing environment variable or bad identity setting can raise while earlier sessions remain open. Build sessions inside an error-cleanup block or use a context-management pattern. Validate configuration first to reduce such partial states.

### WS-14: report omission is useful but not universal redaction

Query values, fixture tokens, private emails and raw bodies are omitted by normal report construction. Endpoint paths, scope data, exception context or user-supplied labels may still contain sensitive strings. Do not call the output universally sanitized. Keep private assessment files out of Git, use a small allowed report schema and test realistic sensitive-path cases if redaction is extended.

### WS-15: “read-only methods” depend on target behavior

GET/HEAD/OPTIONS are the only allowed methods, but a poorly designed GET endpoint may still change state. This scanner does not prove endpoint semantics. Approved profiles should select suitable endpoints, and the README explains the narrow behavior instead of promising that no target can change.

### WS-16: discovery and activity metrics are partial

The crawler does not run JavaScript or follow all authenticated application states. `checks_executed` mixes configured cases, visited endpoints and two initial modules; it is not coverage. Requests may be counted even when they fail. More precise metrics could distinguish attempted/completed/inconclusive checks without claiming full application assessment.

## Prioritized improvement sequence

1. Validate the full profile before any requests; clean up partially created sessions.
2. Add protected-body/error-status access cases and stronger field-selection guidance.
3. Parse effective HSTS and cookie values; make session-cookie names configurable.
4. Bound response sizes and scan duration; broaden malformed-response tests.
5. Improve inventory efficiency and authenticated discovery only when needed.
6. Consider separately scoped browser validation after the HTTP evidence model is solid.

## How to explain the review

“I checked whether each finding was supported by actual response evidence. I preserved positive controls and tested the vulnerable versus secured lab. I fixed a Python truthiness issue and URL-handling defects, then added regression cases. I also documented where the scanner can be inconclusive or misleading, such as weak protected-field choices, HSTS presence-only checks and CORS behavior without browser validation.”

The [validation record](VALIDATION.md) lists the actual environment and results. The project should be described as a supervised learning and portfolio tool with a reproducible demonstration.
