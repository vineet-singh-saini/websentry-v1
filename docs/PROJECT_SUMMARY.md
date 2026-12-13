# WebSentry V1 project summary

## The problem and the result

Web applications can authenticate a user correctly and still allow that user to read someone else's resource. They can also expose permissive cross-origin behavior or weak browser-related configuration. WebSentry provides a small, readable Python CLI for inspecting selected HTTP responses and comparing explicitly approved test accounts.

The project includes its own localhost training app with vulnerable and secured modes, so a demonstration does not depend on scanning someone else's website.

## A 30-second explanation

“WebSentry is a Python CLI for scoped web security assessment. It checks selected headers and session-cookie attributes, inventories approved links and forms, inspects configured CORS behavior, and compares anonymous and authenticated access or two test accounts. It exports HTML and JSON reports with protected values omitted. Its local training app has vulnerable and secured modes, which let me demonstrate two authorization weaknesses and compare the corrected behavior.”

## A two-minute explanation

“A YAML or JSON profile describes approved hosts and paths, request limits, test identities and expected resource permissions. `main.py` validates the target and requires a literal authorization acknowledgement. `core/client.py` creates independent Requests sessions so Alice, Bob, an admin and the anonymous user have separate cookies.

“Every request goes through a shared client that allows only GET, HEAD or OPTIONS, checks the destination origin and path, uses timeouts, counts requests and disables automatic redirects. Checks read the response and create finding dictionaries. The crawler collects links, query parameter names and form fields without submitting forms.

“The strongest part is the explicit access-policy comparison. For Alice's invoice, the allowed account must first verify the expected ownership field. Only then does the checker interpret Bob's response. A matching resource from Bob indicates a policy violation under the configured expectation; a denial is expected; an uncertain response is recorded as inconclusive.

“The included lab demonstrates horizontal access to another user's invoice, vertical access to admin settings, and permissive credentialed CORS. The secured mode removes those configured findings. This is not a complete penetration test or a public scanning service: it has limited discovery, manually supplied policy expectations, heuristic checks and no browser-level exploit verification.”

## Implemented components

| Component | Code | Actual behavior |
| --- | --- | --- |
| CLI and profile loading | `main.py` | Loads configuration and runs the five scan stages |
| Request safeguards | `core/client.py`, `core/scope.py` | Exact-origin checks, path restrictions, timeouts, request cap and no automatic redirects |
| Header observations | `checks/headers.py` | Nosniff, HTML CSP, referrer policy and a limited HTTPS HSTS presence check |
| Cookie observations | `checks/cookies.py` | Checks likely session-cookie flags without exporting their values |
| CORS observations | `checks/cors.py` | Tests configured endpoints with a chosen Origin and reports qualifying reflection as potential |
| Endpoint inventory | `core/crawler.py` | Bounded link discovery and form metadata; no submissions or JavaScript execution |
| Authentication comparison | `checks/authentication.py` | Compares a protected JSON field with and without an identity |
| Authorization comparison | `checks/authorization.py` | Verifies a positive control before testing a prohibited identity |
| Reports | `reporting/generator.py`, HTML template | Writes JSON and escaped self-contained HTML |
| Training app | `lab/demo_app.py` | Fictional tokens, vulnerable/secured behavior and a loopback-only listener |

## Architecture

```mermaid
flowchart TD
    A[CLI URL and profile] --> B[main.py: validate and coordinate]
    B --> C[Independent sessions]
    B --> D[Header and cookie checks]
    B --> E[CORS and identity checks]
    B --> F[Link and form crawler]
    D --> G[Shared fetch and URL scope checks]
    E --> G
    F --> G
    G --> H[Approved target or localhost lab]
    D --> I[Finding dictionaries]
    E --> I
    F --> J[Endpoint inventory]
    I --> K[HTML and JSON reports]
    J --> K
```

The scanner and lab are separate programs. The lab serves test HTTP responses. The scanner sends requests and analyzes them. Neither uses a database. The HTML report is an output document, not a running web dashboard.

## Why the design choices matter

- **Separate sessions:** stop one test user's cookie jar from mixing with another's.
- **Explicit policy:** the tool does not guess ownership from status codes or object IDs.
- **Positive control:** a broken permitted account makes a case inconclusive rather than “safe.”
- **No redirect following:** avoids automatically moving a credentialed request to a new destination.
- **Potential versus confirmed versus informational:** distinguishes an observed policy violation from a configuration hint.
- **Local comparison lab:** makes the same scenario demonstrable in both vulnerable and secured modes.
- **Jinja2 autoescaping:** prevents untrusted strings from becoming active HTML in the report.

## What the local demo proves

With the supplied profile, the vulnerable lab yields eight findings/observations: three header observations, two cookie observations, one potential CORS issue and two authorization findings. The authentication comparison does not produce a finding because the profile endpoint requires login in both lab modes.

The secured lab yields zero findings for these configured checks. That means the configured examples no longer trigger; it does not establish that the app is generally secure, that HTTPS was tested, or that every authentication route was assessed. The demo uses HTTP on loopback, so HTTPS-only HSTS and Secure-cookie checks are not exercised by this end-to-end run.

## Resume wording

Adjust verbs to your actual contribution:

- Developed and reviewed a Python web assessment CLI with scoped HTTP requests, response-header/cookie analysis and HTML/JSON reporting.
- Implemented configurable authentication and authorization comparisons using isolated test sessions, explicit expected permissions and positive controls.
- Built or integrated a localhost vulnerable/secured lab and automated checks for horizontal/vertical access control, CORS interpretation, request safeguards and report escaping.

Avoid claims of complete penetration testing, production deployment, automatic IDOR discovery, exploit proof, security certification or measured scan accuracy. Describe the concrete implemented comparisons instead.
