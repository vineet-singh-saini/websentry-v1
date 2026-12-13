# WebSentry V1 interview questions and answers

Practise a concise answer, then demonstrate the named behavior in the source or local lab. Be accurate about your own contribution and about what the tests establish.

## Project and HTTP basics

### 1. What does WebSentry do?

It performs selected, explicitly configured web security checks using a scoped Python HTTP client. It inspects headers/cookies, inventories links/forms, examines CORS responses and compares access across test identities. The outputs are JSON and HTML reports, with a localhost lab for demonstration.

### 2. Explain the architecture.

`main.py` loads the profile and coordinates the scan. `core` contains sessions, requests, scope rules, crawling and the finding shape. `checks` interprets response evidence, while `reporting` writes outputs. The lab is a separate target application, not part of the scanner's request engine.

### 3. What is an HTTP request and response?

A request names a method, URL and optional headers/body. A response contains a status, headers and usually a body. WebSentry uses Requests response objects and examines their status, headers and selected JSON fields; it does not render the page like a browser.

### 4. Why are only GET, HEAD and OPTIONS allowed?

They are intended for retrieval, response metadata and capability information. Restricting methods reduces unintended operations and keeps the checks focused. However, a poorly designed GET endpoint can still change state, so the chosen endpoint must be appropriate too.

### 5. What is the difference between 401, 403 and 404?

401 means the request lacks acceptable authentication; 403 means access is refused; 404 means the resource was not found or is intentionally concealed. The authorization checker accepts these as expected denials under its current logic. It does not claim all denied bodies have been inspected for leaks.

### 6. Why isn't HTTP 200 enough to claim an authorization vulnerability?

A login page, generic error or public content can return 200. WebSentry verifies a configured protected JSON field and expected value, using a working allowed account first. A status code describes the response broadly; it does not establish who owns the content.

## Identity and access control

### 7. Explain authentication versus authorization.

Authentication establishes the identity making the request. Authorization checks whether that identity may access a particular action or resource. In the vulnerable lab Bob must be logged in, but he can still read Alice's invoice, so authentication exists while authorization is missing.

### 8. What is horizontal authorization failure?

One user accesses another user's resource at the same privilege level. The demo uses Bob reading invoice 1042, whose configured owner is Alice. The expected policy is supplied in the profile and checked against response evidence.

### 9. What is vertical authorization failure?

A less privileged identity accesses functionality or data intended for a higher privilege level. The demo compares admin access with Alice's access to admin settings. Secure mode denies Alice while allowing the admin positive control.

### 10. What are IDOR and BOLA, and does this tool discover them automatically?

These terms concern access-control failures around referenced objects/resources; naming differences depend on context. This tool tests explicitly configured paths and policy expectations. It does not automatically enumerate IDs, infer ownership or discover every affected object.

### 11. Why use separate Requests sessions?

Sessions retain cookies and connection state. One session per identity prevents Alice's cookies from silently becoming Bob's or the anonymous user's cookies. The profile still has to supply valid identities; isolation alone does not prove who a token represents.

### 12. What is a positive control?

It is the account that should successfully access the expected resource. If Alice cannot verify her own invoice, Bob's response cannot be interpreted reliably against that test. The checker records an inconclusive case rather than a clean result when the positive control fails.

### 13. What exactly makes an authorization result “confirmed”?

The allowed identity returned the expected protected field/value, and the prohibited identity also received it in a 200 JSON response. This demonstrates a violation of the supplied policy expectation. If the profile's expectation is wrong, the real-world conclusion can be wrong too.

### 14. Does the scanner log in or guess passwords?

No. It configures already-authorized session cookies/headers from a profile or environment variable. It does not submit a login form, brute-force accounts or obtain credentials. Those limits simplify the comparison and reduce unnecessary behavior.

### 15. Why compare a protected value instead of complete bodies?

Bodies can differ because of timestamps, formatting or account-specific content. A deliberately chosen field can provide clearer evidence with less report exposure. But a public or constant field is a poor choice and can create a false positive, so selection must reflect the actual policy.

## CORS, cookies and browser controls

### 16. What is an origin?

It is the scheme, hostname and effective port together. `http://127.0.0.1:8765` differs from HTTPS or a different port. WebSentry uses that tuple to keep requests on the selected target origin.

### 17. What is CORS?

CORS is the browser mechanism through which a server can permit another origin's script to read a response. It is not the same as login or server-side authorization. Requests is not a browser and can read responses without enforcing browser sharing restrictions, so the scanner interprets headers cautiously.

### 18. What CORS behavior does WebSentry flag?

A configured endpoint returns 200, echoes the supplied test Origin in `Access-Control-Allow-Origin`, and allows credentials. That becomes a potential finding. The code does not independently prove sensitive browser-readable data exposure or validate every necessary exploit condition.

### 19. Why not label wildcard plus credentials as the same exposure?

Browsers reject `Access-Control-Allow-Origin: *` for sharing credentialed responses. Therefore `*` plus `Access-Control-Allow-Credentials: true` is not equivalent to reflecting a specific untrusted origin with credentials. A regression test preserves this distinction.

### 20. Why might a reflected-origin result not be exploitable?

The browser may not send the required cookie because of SameSite or third-party-cookie policy, the response may contain no private information, or a required preflight may fail. Requests does not model these browser conditions. The scanner reports a lead that needs browser and data-sensitivity validation.

### 21. What do HttpOnly, Secure and SameSite do?

HttpOnly prevents normal JavaScript access to a cookie, Secure restricts cookie transmission to secure transport, and SameSite controls sending in cross-site contexts. They address different risks. Their presence alone does not establish a complete secure session design.

### 22. Does HttpOnly prevent all XSS impact?

No. It limits reading the cookie through normal script APIs, but injected code may still act within the victim's page context. WebSentry reports a missing attribute as a configuration observation rather than claiming that setting it fixes every XSS risk.

### 23. Why preserve separate Set-Cookie headers?

Each header can describe a different cookie, and cookie date attributes can contain commas. Treating everything as one naïve comma-separated string can parse it incorrectly. The code prefers the raw header collection's `getlist` before falling back to a merged value.

### 24. What does a missing CSP header prove?

It proves the checked HTML response did not contain an enforced CSP header. It does not prove an XSS vulnerability exists. A useful CSP also requires appropriate directives; the current tool checks presence, not policy quality.

### 25. What is the HSTS limitation in the current checker?

It looks for the text `max-age=` on HTTPS responses, without validating a positive numeric age. `max-age=0` disables stored HSTS policy but currently passes the presence check. This remains a documented review item; the local HTTP demo does not exercise HSTS transport behavior.

## Scope, crawling and Python

### 26. Why validate after `urljoin`?

An absolute or protocol-relative link can change the destination during joining. Checking the joined origin catches links such as `//other-host/`. The approved target is a boundary, not a guarantee that every link in its HTML stays inside that boundary.

### 27. Why disable automatic redirects?

A response could redirect to another host, scheme, port or disallowed path. Disabling automatic following prevents the HTTP library from making that next request without the shared scope check. It also means the current scan does not fully assess flows behind redirects.

### 28. Is the scope checker a complete anti-SSRF sandbox?

No. It compares names/origins and selected path rules, but does not pin DNS answers or model every proxy/server decoding behavior. This project should run locally against explicitly approved targets. Turning it into a public scan API would require a much stronger architecture.

### 29. What path-validation defect was addressed?

Encoded dot segments or alternate separators could appear to fit an approved prefix before later normalization. The reviewed resolver rejects ambiguous encoded paths, controls and backslashes. Tests cover encoded traversal and double encoding; this is a deliberate restriction, not universal URL compatibility.

### 30. Why was a string `"false"` unsafe as an acknowledgement?

Nonempty strings are truthy in Python. A simple `if not value` check accepts `"false"` even though its wording suggests refusal. The reviewed code requires `value is True`, and tests also reject the number one and a string `"true"`.

### 31. How does the crawler avoid repeated visits?

It stores visited absolute URLs in a set and processes a deque of pending URLs with depth values. It also checks the queue before adding a duplicate. This is a small breadth-first crawler with limits, not a browser or exhaustive site mapper.

### 32. Why resolve a relative link against the current document?

At `/docs/index.html`, `details` should resolve to `/docs/details`, following normal URL rules. Resolving everything against the target root incorrectly produces `/details`. The fix covers form actions as well as anchor links, and a regression test uses a nested document.

### 33. Does the crawler submit forms or test SQL injection?

No. It inventories form actions, methods and named fields. It does not submit values, run JavaScript, inject payloads or prove that a discovered input is vulnerable. Discovery and vulnerability testing are different responsibilities.

### 34. What does `finally` do here?

It closes the session objects after scan stages, including when an exception occurs inside the protected block. Cleanup happens regardless of whether the normal path completes. A separate remaining issue is cleanup if `create_sessions` itself fails before that block begins.

### 35. Why use `yaml.safe_load`?

It reads ordinary YAML data without allowing arbitrary Python object construction. It is safer than an unrestricted loader for configuration. It does not replace schema validation, so malformed nested values can still cause errors later.

### 36. What does the `(3, 7)` timeout mean?

It configures connection and read waiting behavior for Requests. It is not a seven-second total scan timer or a fixed maximum response size. Requests can still load a large body, and the overall scan includes several requests and configured delays.

## Reports, tests and design

### 37. How does reporting reduce sensitive-data exposure?

Standard reports omit the identities dictionary, token values and raw bodies. Display URLs hide queries/fragments, and evidence describes protected fields without their values. Paths, custom labels and scope details may still be sensitive, so this is targeted omission rather than universal redaction.

### 38. What does Jinja2 autoescaping protect?

It escapes inserted text so something like `<script>` becomes text instead of active HTML in the report. A regression test checks this behavior. Escaping is different from redaction: escaped secret text would still be readable, so secret omission must happen earlier.

### 39. What do the integration tests prove?

They start real temporary localhost servers in both modes, run the scanner, check expected authorization/CORS findings, and verify reports are created without selected fixture secrets. They exercise the working pipeline. They do not establish broad security coverage, browser exploitation or correctness on every website.

### 40. What is the difference between inconclusive and no finding?

Inconclusive means the check lacked reliable evidence, for example because the permitted account failed or the endpoint returned unexpected data. No finding means the implemented condition did not match. Neither is proof the application has no vulnerabilities, and errors should stay visible in the report.

### 41. What is an important remaining authorization edge case?

The authorization code currently accepts 401/403/404 as denial before inspecting whether the body leaks the configured resource. A server might send protected data with an error status. A future fix should inspect sensitive evidence across statuses and distinguish resource data from generic errors.

### 42. What would you improve for V2?

Start with complete profile validation, cleanup on failed session construction, better HSTS/cookie value checks and more access-comparison edge cases. Then consider bounded response sizes and improved cookie/session controls. A browser-backed validation mode is a larger optional project and would need its own scope safeguards.

### 43. How would you explain your own contribution honestly?

Name the parts you actually wrote, integrated, reviewed, tested or learned with assistance. Demonstrate understanding by tracing an identity comparison, explaining a false positive and reproducing a regression. Do not claim the tool automatically finds every IDOR or that all code was written independently if that is not true.

## Source references for browser concepts

The [MDN CORS guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS), [credentialed wildcard explanation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS/Errors/CORSNotSupportingCredentials), [HSTS reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security), and [Requests documentation](https://requests.readthedocs.io/en/stable/user/advanced/) support the browser/client distinctions used in these answers. Implemented behavior is documented against this repository's source.
