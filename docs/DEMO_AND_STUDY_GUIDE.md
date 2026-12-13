# WebSentry V1 demo and study guide

## Install and test

From the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

Use `.venv/bin/python` on Linux/macOS. Directly using the environment's executable avoids activation-policy problems. If dependencies are already installed in the Python you use, the shorter commands below also work.

## A reproducible seven-minute demo

### Terminal 1: vulnerable training app

```powershell
python lab/demo_app.py
```

The listener binds to loopback `127.0.0.1`. Keep it local. This process stays running until Ctrl+C.

### Terminal 2: scan and inspect

```powershell
python main.py scan --url http://127.0.0.1:8765 --profile profiles/demo.example.yml --report both --output reports/vulnerable
```

Open `reports/vulnerable/websentry-report.html`. Explain that the profile defines approved hosts, test sessions and expected resource permissions. Point to the potential CORS finding and the two HIGH authorization findings; distinguish them from header/cookie observations.

### Terminal 1: restart with corrected behavior

Stop the server using Ctrl+C, then run:

```powershell
python lab/demo_app.py --secure
```

### Terminal 2: compare

```powershell
python main.py scan --url http://127.0.0.1:8765 --profile profiles/demo.example.yml --report both --output reports/secure
python -m pytest -q
```

Using separate output folders preserves both reports. Explain that zero findings in this secured fixture means the configured checks did not match; it does not establish general security.

## Expected supplied-profile results

| Measure | Vulnerable mode | Secured mode |
| --- | --- | --- |
| HTTP requests attempted | 12 | 12 |
| Discovered endpoints | 4 | 4 |
| Header observations | 3 | 0 |
| Cookie observations | 2 | 0 |
| Potential credentialed CORS findings | 1 | 0 |
| Authentication findings | 0 | 0 |
| Authorization findings | 2 | 0 |
| Total findings/observations | 8 | 0 |
| Errors/inconclusive | 0 | 0 |

The four inventoried endpoints are the home page, help, profile API and invoice API. The admin route is tested from the explicit authorization profile even though it is not linked from the home page. The form is inventoried but not submitted.

The authentication endpoint rejects anonymous requests in both modes, so this particular lab does not demonstrate a vulnerable authentication case. HSTS and HTTPS Secure-cookie behavior also need separate fixtures because the lab runs over HTTP.

## Trace Alice's invoice without memorizing code

1. Read the profile case for `/api/invoices/1042`.
2. Identify Alice as allowed and Bob as prohibited, with `owner == alice` as the expected evidence.
3. Follow `check_authorization` into the shared `fetch` function.
4. Show how the identity name selects a separate Session and cookie jar.
5. Confirm Alice's 200 JSON response is the positive control.
6. In vulnerable mode Bob also receives the expected field; in secure mode he receives 403.
7. Show the finding's redacted evidence and remediation, without printing cookie values.

## Troubleshooting

| Symptom | Meaning and next action |
| --- | --- |
| Connection refused | Start the lab first and check the selected port |
| Address already in use | Stop the old lab, or use `--port 8766` and the matching scanner URL |
| Target host not approved | The URL hostname must be explicitly listed in `scope.allowed_hosts` |
| Acknowledgement error | Use YAML `true`, not a quoted string, for the authorized test profile |
| Maximum request limit reached | Review what is being requested and adjust the approved profile's budget if appropriate |
| Positive-control error | Verify the allowed identity and expected field before interpreting the prohibited account |
| No new authentication finding | The supplied lab's profile endpoint requires login in both modes; zero is expected |
| Report overwritten | Use a different `--output` directory for each run |
| `No module named ...` | Install with the same environment's `python -m pip` used to run the scanner |
| Integration server cannot start in a restricted runner | Ensure the environment permits temporary loopback sockets and child processes; do not weaken the target's scope |

## Six study sessions

| Session | Read and practise | Explain aloud |
| --- | --- | --- |
| 1 | CLI, profile and `run_scan` | Inputs, five stages and outputs |
| 2 | `scope.py` and `client.py` | Origin, joining, session isolation, cap, delay and redirects |
| 3 | Header/cookie checks | Observation versus exploit, cookie flags, HTTP/HTTPS context |
| 4 | CORS and crawler | Browser restrictions, relative URLs, queue/set and form inventory |
| 5 | Authentication/authorization | Positive control, expected ownership, horizontal/vertical access |
| 6 | Reports, tests and review | Redaction versus escaping, lab comparison and remaining limits |

## Coding exercises with reasoning

### A. Boolean acknowledgement

Why is `if not profile['authorization_acknowledged']` insufficient? A quoted `"false"` is a nonempty string and therefore truthy. Require `is True`, and test false, strings, one and missing/null values. The important lesson is that a value's wording is not its Python type.

### B. Relative links

The page is `http://127.0.0.1/docs/index.html` and its anchor is `details`. Expected: `http://127.0.0.1/docs/details`. The resolver's base must be the current document URL, then the resulting origin and path must still pass scope validation.

### C. Interpret three authorization cases

Alice 200 with `owner=alice`, Bob 200 with `owner=alice`: configured policy violation. Alice 401, Bob 403: inconclusive because the positive control failed. Alice 200 with `owner=alice`, Bob 403: expected denial in current code; remember that protected error-body leakage remains a documented improvement.

### D. Test CORS without a network target

Use a fake Response with controlled headers and monkeypatch `fetch`. Reflected test Origin plus credentials and status 200 should create one potential finding. Wildcard plus credentials should not create that same finding. Also discuss why neither a fake response nor Requests proves a full browser exploit.

### E. Add a meaningful HSTS improvement

Parse `max-age` rather than checking whether its name occurs. Fixtures should include absent HSTS, positive age, zero, malformed text, whitespace and plain HTTP. Keep the policy decision contextual and do not report HTTP loopback as if it were an HTTPS production deployment. This exercise is proposed work; the current code still has the documented presence-only limitation.

### F. Protect report HTML

Insert `<script>alert('example')</script>` as an untrusted text value in a report fixture. The output should contain escaped text, not an active script element. This tests escaping, while a separate secret-omission test checks that fixture tokens are absent. They solve different problems.

## Final revision checklist

Be ready to explain the two identity comparisons, why 200 is insufficient, why wildcard credentialed CORS is different, how the origin guard works, why redirects are disabled, where relative URLs are resolved, what a positive control proves, and which important limitations remain.
