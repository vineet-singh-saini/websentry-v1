# Clickable source index

Generated from the reviewed Python syntax trees. Links identify definitions in this revision; line numbers may move after edits. Use the code walkthrough for explanations.

## `checks/__init__.py`

[Open file](../checks/__init__.py) — package marker or module-level content.


## `checks/authentication.py`

- [json_value](../checks/authentication.py#L8) — lines 8–15.
- [check_authentication](../checks/authentication.py#L18) — lines 18–42.

## `checks/authorization.py`

- [read_json_dict](../checks/authorization.py#L8) — lines 8–13.
- [check_authorization](../checks/authorization.py#L16) — lines 16–49.

## `checks/cookies.py`

- [cookie_header_lines](../checks/cookies.py#L7) — lines 7–13.
- [check_cookies](../checks/cookies.py#L16) — lines 16–52.

## `checks/cors.py`

- [check_cors](../checks/cors.py#L8) — lines 8–37.

## `checks/headers.py`

- [check_headers](../checks/headers.py#L6) — lines 6–48.

## `core/__init__.py`

[Open file](../core/__init__.py) — package marker or module-level content.


## `core/client.py`

- [create_sessions](../core/client.py#L11) — lines 11–28. Make independent cookie jars for anonymous and named test identities.
- [fetch](../core/client.py#L31) — lines 31–56. Send one scoped, rate-limited, non-destructive request.
- [close_sessions](../core/client.py#L59) — lines 59–61.

## `core/crawler.py`

- [crawl](../core/crawler.py#L11) — lines 11–64.

## `core/models.py`

- [finding](../core/models.py#L6) — lines 6–18.

## `core/scope.py`

- [origin](../core/scope.py#L6) — lines 6–16.
- [safe_display_url](../core/scope.py#L19) — lines 19–22. Avoid showing sensitive query parameters or fragments in reports.
- [resolve](../core/scope.py#L25) — lines 25–48. Resolve a URL, then verify scheme, hostname, port and allowed path.

## `lab/demo_app.py`

- [DemoHandler](../lab/demo_app.py#L24) — lines 24–97.
- [session_user](../lab/demo_app.py#L27) — lines 27–34.
- [reply](../lab/demo_app.py#L36) — lines 36–55.
- [json_reply](../lab/demo_app.py#L57) — lines 57–58.
- [do_GET](../lab/demo_app.py#L60) — lines 60–89.
- [do_HEAD](../lab/demo_app.py#L91) — lines 91–92.
- [do_OPTIONS](../lab/demo_app.py#L94) — lines 94–97.
- [main](../lab/demo_app.py#L100) — lines 100–115.

## `main.py`

- [load_profile](../main.py#L22) — lines 22–30.
- [run_scan](../main.py#L33) — lines 33–123.
- [main](../main.py#L126) — lines 126–143.

## `reporting/__init__.py`

[Open file](../reporting/__init__.py) — package marker or module-level content.


## `reporting/generator.py`

- [save_reports](../reporting/generator.py#L8) — lines 8–26.

## `tests/test_checks.py`

- [DummyRaw](../tests/test_checks.py#L7) — lines 7–14.
- [Headers](../tests/test_checks.py#L8) — lines 8–12.
- [__init__](../tests/test_checks.py#L9) — lines 9–10.
- [getlist](../tests/test_checks.py#L11) — lines 11–12.
- [__init__](../tests/test_checks.py#L13) — lines 13–14.
- [make_response](../tests/test_checks.py#L17) — lines 17–23.
- [test_missing_header_finding](../tests/test_checks.py#L26) — lines 26–28.
- [test_good_security_headers_no_findings](../tests/test_checks.py#L31) — lines 31–38.
- [test_hsts_relevant_only_for_https](../tests/test_checks.py#L41) — lines 41–43.
- [test_missing_session_cookie_flags](../tests/test_checks.py#L46) — lines 46–51.
- [test_good_cookie_flags](../tests/test_checks.py#L54) — lines 54–57.
- [test_invalid_json_is_not_access_evidence](../tests/test_checks.py#L60) — lines 60–63.

## `tests/test_client_and_evidence.py`

- [response](../tests/test_client_and_evidence.py#L13) — lines 13–19.
- [test_disallowed_method_and_request_cap_do_not_send](../tests/test_client_and_evidence.py#L22) — lines 22–27.
- [test_client_disables_redirects_and_sets_timeout](../tests/test_client_and_evidence.py#L30) — lines 30–39.
- [Session](../tests/test_client_and_evidence.py#L31) — lines 31–35.
- [request](../tests/test_client_and_evidence.py#L32) — lines 32–35.
- [test_cors_distinguishes_wildcard_from_credentialed_reflection](../tests/test_client_and_evidence.py#L43) — lines 43–49.
- [test_authorization_requires_working_positive_control](../tests/test_client_and_evidence.py#L52) — lines 52–58.
- [test_html_report_escapes_untrusted_text](../tests/test_client_and_evidence.py#L61) — lines 61–71.

## `tests/test_integration.py`

- [free_port](../tests/test_integration.py#L17) — lines 17–20.
- [wait_for_server](../tests/test_integration.py#L23) — lines 23–30.
- [test_live_lab_authorization](../tests/test_integration.py#L34) — lines 34–61.

## `tests/test_regressions.py`

- [test_authorization_requires_actual_boolean_true](../tests/test_regressions.py#L12) — lines 12–16.
- [test_ambiguous_encoded_paths_are_blocked](../tests/test_regressions.py#L23) — lines 23–25.
- [test_origin_does_not_confuse_zero_with_default_port](../tests/test_regressions.py#L28) — lines 28–29.
- [test_crawler_resolves_links_and_forms_from_current_document](../tests/test_regressions.py#L32) — lines 32–51.
- [fake_fetch](../tests/test_regressions.py#L35) — lines 35–45.

## `tests/test_scope.py`

- [test_exact_origin](../tests/test_scope.py#L5) — lines 5–6.
- [test_same_origin](../tests/test_scope.py#L9) — lines 9–10.
- [test_external_targets_blocked](../tests/test_scope.py#L14) — lines 14–16.
- [test_approved_path_prefix](../tests/test_scope.py#L19) — lines 19–22.
- [test_query_redacted](../tests/test_scope.py#L25) — lines 25–28.
- [test_invalid_scheme](../tests/test_scope.py#L31) — lines 31–33.
