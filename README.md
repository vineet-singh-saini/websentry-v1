# WebSentry V1

**Detailed viva preparation:** [94-page manual with 400 answered questions and the exact-source companion](docs/viva/README.md). Includes Word, PDF, offline HTML and Markdown editions.

**A readable Python CLI for scoped web security checks, with a localhost training lab.**

WebSentry inspects selected headers/cookies, inventories approved links/forms, observes configured CORS behavior and compares access across explicitly approved test identities. It generates self-contained HTML and JSON reports.

## Install and test

```powershell
git clone https://github.com/vineet-singh-saini/websentry-v1.git
cd websentry-v1
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

Python 3.10+ is the intended baseline. Local validation used Python 3.13.2; CI declares 3.11 and 3.13. On Linux/macOS use `.venv/bin/python`. Install `requirements.txt` for runtime use without pytest. Use the environment's Python executable for the commands below if you installed into `.venv`.

## Run the local demonstration

Terminal 1 starts the intentionally vulnerable app:

```powershell
python lab/demo_app.py
```

Terminal 2 scans it:

```powershell
python main.py scan --url http://127.0.0.1:8765 --profile profiles/demo.example.yml --report both --output reports/vulnerable
```

Open `reports/vulnerable/websentry-report.html`. Stop Terminal 1 with Ctrl+C and restart:

```powershell
python lab/demo_app.py --secure
```

Scan again into a different folder:

```powershell
python main.py scan --url http://127.0.0.1:8765 --profile profiles/demo.example.yml --report both --output reports/secure
```

The supplied profile produces eight findings/observations in vulnerable mode, including two authorization findings and one potential CORS issue. Secured mode produces zero findings for those configured checks. Both make 12 requests and inventory four endpoints. Neither run establishes complete application security. Fresh example reports are in [sample_reports](sample_reports/README.md).

The lab always binds to `127.0.0.1` and uses fictional accounts/tokens. Keep this deliberately vulnerable training server local.

## CLI and scope

```text
python main.py scan --url <approved-http-url> --profile <yaml-or-json-file> [--report html|json|both] [--output folder]
```

The profile must set the literal boolean `authorization_acknowledged: true` and list the authorized hostname in `scope.allowed_hosts`. The shared client enforces the selected scheme/host/port and approved path prefixes, accepts only GET/HEAD/OPTIONS, caps requests, uses timeouts and disables automatic redirects. No forms are submitted, passwords guessed or injection payloads generated.

Approved methods do not guarantee that a poorly designed endpoint has no side effects. Scope checks are not a complete anti-SSRF sandbox. Use this local learning tool only against explicitly approved targets; it is not a public scanning service.

## Private profiles and report handling

Only the fictional demo profile is included. Keep real profiles outside the repository. To load an authorized cookie without storing its value in YAML:

```yaml
identities:
  analyst:
    cookie_name: session
    cookie_env: WEBSENTRY_ANALYST_COOKIE
```

Set the variable in the same shell using your own approved test credential. Never commit that value. Reports omit raw bodies and configured credential values, but endpoint paths, scope and custom text can still be sensitive. Default output filenames are overwritten on each run in the same folder.

## Code map

```text
main.py                 CLI, profile loading and five-stage scan
core/client.py          Isolated identities and shared HTTP requests
core/scope.py           URL origin/path checks and display redaction
core/crawler.py         Bounded link/form inventory
core/models.py          Finding dictionaries
checks/                 Headers, cookies, CORS, authentication, authorization
reporting/              JSON and escaped Jinja2 HTML output
profiles/               Fictional demo configuration
lab/demo_app.py         Vulnerable/secured localhost target
tests/                  Unit, regression and real localhost integration tests
docs/                   Detailed explanations and interview preparation
```

## Detailed study and interview pack

Start with the [documentation index](docs/README.md). It includes the [project summary](docs/PROJECT_SUMMARY.md), [code walkthrough](docs/CODE_WALKTHROUGH.md), [43 interview questions with answers](docs/INTERVIEW_QUESTIONS.md), [code review](docs/CODE_REVIEW.md), [demo/study exercises](docs/DEMO_AND_STUDY_GUIDE.md), [clickable source index](docs/SOURCE_INDEX.md), [validation record](docs/VALIDATION.md) and [two-project comparison](docs/PORTFOLIO_COMPARISON.md).

## Limits and interpretation

The scanner covers selected endpoints and supplied policy expectations. It does not infer ownership, execute JavaScript, perform browser exploit validation or conduct a complete penetration test. CORS results remain potential. Missing headers are configuration observations. Current limitations include presence-only HSTS inspection, cookie-name heuristics, unbounded response bodies and incomplete nested-profile validation; see the code review.

See [security/data guidance](SECURITY.md) and [contribution guidance](CONTRIBUTING.md). No open-source license has been selected for this repository.
