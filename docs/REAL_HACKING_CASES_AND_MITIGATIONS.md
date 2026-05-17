# Real Hacking Cases and Per-Case Mitigation Plan

This document defines how `reqlens` should build a defensive corpus from real hacking cases, convert request/response observations into canonical pairs, and diagnose them with statistical and semantic methods.

Scope: defensive detection, incident investigation, and regression testing only. Keep exploit strings, credentials, personal data, and victim-specific raw traffic out of the repository. Use sanitized canonical shapes and synthetic fixtures.

## 1. Corpus construction approach

Each real case should be converted into a case record with these fields:

- `case_id`: stable identifier, for example `CASE-001`.
- `incident_name`: public incident or vulnerability family name.
- `source_refs`: public advisories, NVD records, vendor reports, regulator/settlement pages, or incident write-ups.
- `weakness`: CWE, vulnerability class, and affected component.
- `entrypoint`: where the suspicious request reaches the system.
- `canonical_request_shape`: normalized method, path family, query shape, header classes, body media type, body schema, auth context, and source context.
- `canonical_response_shape`: status class, response header classes, body schema, error family, data class, redirect class, and cache behavior.
- `pair_context`: request/response timing, retry pattern, session relation, upstream/downstream hop, and optional egress observation.
- `statistical_diagnosis`: rarity, drift, spike, baseline distance, entropy, status drift, and sequence anomalies.
- `semantic_diagnosis`: meaning of the pair, such as SSRF, SQL injection, path traversal, expression injection, auth bypass, or sensitive-data exposure.
- `mitigations`: immediate containment, code/config fix, detection rule, monitoring, and regression test.
- `false_positive_notes`: legitimate traffic that may look similar.

The corpus should prefer public, reproducible facts. When a public source confirms impact but not every technical detail, record the source limitation explicitly instead of guessing.

## 2. Canonical process for request/response pairs

`reqlens` should analyze pairs, not isolated requests. A single malicious request may look ordinary until its response, timing, redirect, backend egress, or later sequence is included.

Canonicalization pipeline:

1. Parse inbound request and outbound response.
2. Remove or mask secrets, cookies, tokens, credentials, personal data, session identifiers, and raw payload values.
3. Normalize request fields:
   - method
   - scheme
   - host class, not raw host when sensitive
   - path template or path family
   - query key set and value classes
   - header key set and value classes
   - content type
   - body schema and field types
   - authentication context class
4. Normalize response fields:
   - status code and status class
   - response header key set and value classes
   - body schema and data classes
   - error family
   - redirect target class
   - sensitive-data markers after masking
5. Attach pair context:
   - latency bucket
   - request size bucket
   - response size bucket
   - retry count
   - source identity class
   - upstream service class
   - egress destination class when available
6. Build deterministic fingerprints:
   - request fingerprint
   - response fingerprint
   - pair fingerprint
   - sequence fingerprint for multi-step flows
7. Compare against baseline and case corpus.
8. Emit a finding with evidence, score, case mapping, and recommended action.

Minimum safe canonical pair example:

```yaml
request:
  method: POST
  path_family: file_upload_or_action_route
  query_shape: none
  headers:
    content-type: abnormal_parser_expression_class
    authorization: present_masked
  body_schema: multipart_shape_without_values
response:
  status_class: 5xx
  body_schema: framework_error_shape
context:
  latency_bucket: medium
  response_size_bucket: small
  egress_class: none_observed
fingerprints:
  pair: deterministic_hash_of_normalized_shape
```

## 3. Statistical diagnosis

Statistical diagnosis answers: "Is this pair unusual for this service, endpoint, caller, deployment, or time window?"

Recommended signals:

- First-seen method/path/header/body-schema combination.
- Rare header value class or unusual header length bucket.
- Path normalization anomalies, encoded traversal classes, or path-depth outliers.
- Query key explosion, repeated parameters, type drift, and value entropy outliers.
- Body schema drift, unknown fields, nested-depth outliers, and media-type mismatch.
- Status-code drift, for example a normally 401 endpoint returning 200, or a stable 2xx endpoint producing 5xx bursts.
- Response-size outliers and sensitive-data-class appearance.
- Latency anomalies and timeout/retry bursts.
- Cross-endpoint spray: the same abnormal shape hitting many unrelated endpoints.
- New egress destination class after a request, especially metadata, DNS, LDAP, database, object storage, or unknown external services.

Implementation guidance:

- Use robust baselines per route, caller class, service, and deployment stage.
- Prefer median/MAD, EWMA, rolling percentiles, count-min sketches, HyperLogLog-style cardinality estimates, and cluster distance over simple averages.
- Keep scores explainable: `score`, `top_features`, `baseline_window`, `confidence`, and `case_candidates`.
- Avoid alerting only because a value is new; combine novelty with risk semantics.

## 4. Semantic diagnosis

Semantic diagnosis answers: "What does this pair mean from a security perspective?"

Recommended semantic labels:

- `header_expression_rce`
- `log_expression_injection`
- `ssrf_or_cloud_metadata_exposure`
- `auth_bypass_or_trust_boundary_confusion`
- `path_traversal_or_path_normalization_bypass`
- `sql_injection_or_database_abuse`
- `sensitive_data_exposure`
- `unexpected_admin_or_internal_route_access`
- `suspicious_replay_or_sequence_abuse`

Semantic evaluation should use:

- The canonical pair.
- The case corpus mappings.
- Known-safe route contracts.
- Deployment metadata such as framework, server version, and enabled features.
- Sanitized surrounding sequence, not raw secrets.

A semantic finding should include:

- `label`
- `why_this_matters`
- `evidence_from_pair`
- `mapped_cases`
- `recommended_next_check`
- `mitigation_hint`
- `false_positive_notes`

## 5. Real cases and solutions

### CASE-001: Equifax 2017 breach / Apache Struts CVE-2017-5638

Public facts:

- FTC states the 2017 Equifax breach exposed personal information of 147 million people.
- NVD describes CVE-2017-5638 as Apache Struts 2 remote code execution in the Jakarta Multipart parser caused by incorrect exception handling and error-message generation during file-upload attempts.
- NVD notes crafted HTTP headers such as `Content-Type`, `Content-Disposition`, and `Content-Length`; it also notes exploitation in the wild in March 2017.
- Affected Struts versions include 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1.

Canonical request/response shape:

```yaml
case_id: CASE-001
weakness: header_parser_rce
request:
  method_family: POST_or_file_upload_attempt
  path_family: struts_action_or_upload_route
  headers:
    content-type: malformed_or_expression_like_value_class
    content-disposition: optional_abnormal_value_class
    content-length: present_or_inconsistent_bucket
  body_schema: multipart_or_empty_upload_shape
response:
  status_class: 2xx_or_5xx
  body_schema: framework_error_or_normal_page_shape
context:
  notable_signal: abnormal_header_value_reaches_framework_parser
```

Statistical diagnosis:

- First-seen or rare `Content-Type` value class for the route.
- Header length and token entropy outlier.
- 5xx/error burst on upload/action routes.
- Same abnormal header class sprayed across many paths.

Semantic diagnosis:

- Classify as `header_expression_rce` when abnormal parser-relevant headers combine with Struts-like route/framework context.
- If response is normal but server-side process or egress telemetry changes, increase severity.

Mitigation and solution:

- Upgrade Apache Struts to fixed versions or remove the vulnerable component.
- Reject malformed multipart/content headers before they reach framework exception handling.
- Add WAF/proxy rules for abnormal multipart parser header classes.
- Run application workers with least privilege and tight egress allowlists.
- Add regression fixtures proving that malformed header classes are masked, canonicalized, detected, and never logged as raw exploit strings.

### CASE-002: Capital One 2019 cyber incident / cloud configuration and metadata-exposure family

Public facts:

- Capital One states unauthorized access occurred on March 22 and 23, 2019 and was discovered after a configuration vulnerability was reported through its Responsible Disclosure Program.
- Capital One says approximately 100 million individuals in the United States and 6 million in Canada were affected.
- Capital One says the largest category of accessed information was credit card application data, with additional customer-status data and some Social Security, linked bank account, and Canadian Social Insurance Numbers.
- The official Capital One page confirms a configuration vulnerability and unauthorized access; specific request-level technical details must be treated as source-limited unless independently verified.

Canonical request/response shape:

```yaml
case_id: CASE-002
weakness: cloud_configuration_exposure_or_ssrf_family
request:
  method_family: GET_or_proxyable_request
  path_family: public_endpoint_that_can_trigger_backend_access
  headers:
    host: public_service_host_class
    forwarded_or_route_control_headers: present_or_abnormal_class
  body_schema: none_or_small_shape
response:
  status_class: 2xx_or_4xx
  body_schema: normal_public_response_or_error_shape
context:
  egress_class: metadata_service_or_cloud_api_or_object_storage_if_observed
  follow_on_activity: credential_use_or_large_object_listing_if_observed
```

Statistical diagnosis:

- Public endpoint followed by new backend egress destination class.
- Metadata-service-like response schema or credentials-like JSON after masking.
- New object-storage list/read pattern from an application role.
- Large response volume or unusual data-class access by a role that normally has narrow access.

Semantic diagnosis:

- Classify as `ssrf_or_cloud_metadata_exposure` only when request/response context shows server-side fetch behavior, cloud metadata access, or credential-shaped response classes.
- Classify as `sensitive_data_exposure` when response body class changes from normal public data to application, customer, or credential metadata classes.

Mitigation and solution:

- Block metadata-service access from application request paths unless explicitly required.
- Prefer metadata services with session-token protections and hop-limit controls where the cloud platform supports them.
- Apply least-privilege IAM policies; avoid broad object-storage read/list permissions on web-facing roles.
- Validate WAF, reverse-proxy, and routing configuration with negative tests.
- Alert on credential-shaped responses, metadata destination classes, and unusual cloud API calls after public requests.
- Add regression fixtures for metadata egress blocking and masked credential-shaped response detection.

### CASE-003: Log4Shell / Apache Log4j CVE-2021-44228

Public facts:

- NVD describes CVE-2021-44228 as Apache Log4j2 remote code execution involving JNDI features in log messages, parameters, and configuration.
- The affected range includes Log4j 2.0-beta9 through 2.15.0, with specific fixed releases noted by Apache/NVD.
- CISA added it to the Known Exploited Vulnerabilities catalog on 2021-12-10.

Canonical request/response shape:

```yaml
case_id: CASE-003
weakness: log_expression_injection
request:
  method_family: any
  path_family: any_public_route
  query_shape: may_contain_lookup_expression_class
  headers:
    user-agent: may_contain_lookup_expression_class
    x-forwarded-for: may_contain_lookup_expression_class
    referer: may_contain_lookup_expression_class
    other_headers: possible_lookup_expression_class
  body_schema: may_contain_lookup_expression_class
response:
  status_class: often_normal_2xx_3xx_4xx_or_5xx
  body_schema: not_reliably_distinctive
context:
  egress_class: ldap_dns_rmi_or_unknown_callback_if_observed
```

Statistical diagnosis:

- Same rare token class appears across many unrelated headers and routes.
- High-cardinality spray across services.
- New DNS/LDAP/RMI-like egress after ordinary web requests.
- Increased 5xx rate after requests with lookup-expression value classes.

Semantic diagnosis:

- Classify as `log_expression_injection` when lookup-expression classes appear in any loggable location.
- Raise severity when paired with callback-like egress or vulnerable Log4j deployment metadata.

Mitigation and solution:

- Upgrade Log4j to fixed versions and remove vulnerable lookup functionality according to vendor guidance.
- Inventory transitive Java dependencies and container images.
- Block unexpected outbound LDAP/RMI/DNS callback patterns where possible.
- Canonicalize and mask lookup-expression strings before storage or review.
- Add regression fixtures covering headers, query parameters, and body fields because the injection point can be any logged value.

### CASE-004: Microsoft Exchange ProxyLogon family / CVE-2021-26855

Public facts:

- NVD describes CVE-2021-26855 as a Microsoft Exchange Server remote code execution vulnerability with weakness CWE-918, Server-Side Request Forgery.
- NVD rates it Critical and lists affected Exchange Server 2013, 2016, and 2019 cumulative update ranges.
- CISA added it to the Known Exploited Vulnerabilities catalog.

Canonical request/response shape:

```yaml
case_id: CASE-004
weakness: ssrf_and_auth_boundary_confusion
request:
  method_family: GET_or_POST
  path_family: exchange_frontend_or_autodiscover_or_admin_related_route
  headers:
    host: external_exchange_host_class
    routing_or_backend_selection_headers: abnormal_or_sensitive_class
    cookie: absent_or_unexpected_auth_context
  body_schema: small_xml_json_or_form_shape
response:
  status_class: unexpected_200_241_3xx_5xx_or_auth_transition
  body_schema: internal_service_error_admin_shape_or_mailbox_metadata_shape
context:
  sequence: unauthenticated_probe_then_internal_access_or_file_write_indicator
```

Statistical diagnosis:

- Unauthenticated caller receives a response shape normally limited to authenticated or internal flows.
- Abnormal routing/backend-selection header classes.
- Unexpected status transitions on Exchange frontend routes.
- Repeated probes across autodiscover, admin, and service endpoints.

Semantic diagnosis:

- Classify as `auth_bypass_or_trust_boundary_confusion` plus `ssrf_or_cloud_metadata_exposure` when frontend request metadata appears to influence backend routing.
- Increase severity when followed by web-shell-like upload, mailbox export, or abnormal file-write indicators.

Mitigation and solution:

- Apply Microsoft security updates for the affected Exchange versions.
- Restrict direct internet exposure of administrative Exchange surfaces.
- Add route contracts: unauthenticated frontend requests must not produce internal/admin response classes.
- Monitor for suspicious backend-routing headers and unexpected authenticated-state transitions.
- Run post-patch compromise assessment for web shells, mailbox access, and abnormal file writes.
- Add regression fixtures for frontend/backend trust-boundary checks.

### CASE-005: Apache HTTP Server path traversal / CVE-2021-41773

Public facts:

- NVD describes CVE-2021-41773 as a path traversal flaw in Apache HTTP Server 2.4.49 caused by a path-normalization change.
- NVD says exploitation can map URLs to files outside directories configured by Alias-like directives when access controls are insufficient.
- If CGI scripts are enabled for affected aliased paths, exploitation could allow remote code execution.
- The vulnerability was known to be exploited in the wild and was added to CISA KEV.

Canonical request/response shape:

```yaml
case_id: CASE-005
weakness: path_traversal_or_path_normalization_bypass
request:
  method_family: GET_or_POST
  path_family: alias_like_route_with_encoded_traversal_class
  query_shape: optional
  headers:
    host: public_web_host_class
  body_schema: none_or_small_form_shape
response:
  status_class: unexpected_200_or_403_or_5xx
  body_schema: local_file_like_or_cgi_output_or_error_shape
context:
  server_version_context: apache_httpd_2_4_49_or_incomplete_fix_context
```

Statistical diagnosis:

- Encoded traversal class appears in paths that normally have stable shallow depth.
- Alias route returns a file-like response schema that never appeared before.
- Sudden 403/404/5xx bursts with path-normalization anomalies.
- CGI route receives abnormal path traversal classes.

Semantic diagnosis:

- Classify as `path_traversal_or_path_normalization_bypass` when encoded traversal classes survive path normalization or alter the target resource class.
- Raise severity if response data class looks like local files, config files, scripts, or CGI output.

Mitigation and solution:

- Upgrade Apache HTTP Server to a fixed version; avoid relying on incomplete interim fixes.
- Keep default deny protections such as `require all denied` for filesystem paths outside published roots.
- Disable CGI unless required and isolate CGI execution.
- Normalize paths consistently at the edge and application layer.
- Add regression fixtures that prove encoded traversal classes cannot change route-to-file mapping.

### CASE-006: Progress MOVEit Transfer SQL injection / CVE-2023-34362

Public facts:

- NVD describes CVE-2023-34362 as a SQL injection in Progress MOVEit Transfer and MOVEit Cloud.
- NVD states an unauthenticated remote attacker can access the MOVEit Transfer database and may infer structure/content or execute SQL statements that alter/delete database elements depending on the database engine.
- NVD confirms exploitation in the wild in May and June 2023 over HTTP or HTTPS.
- CISA added the vulnerability to the Known Exploited Vulnerabilities catalog on 2023-06-02.

Canonical request/response shape:

```yaml
case_id: CASE-006
weakness: sql_injection_or_database_abuse
request:
  method_family: GET_or_POST
  path_family: file_transfer_public_or_auth_boundary_route
  query_shape: abnormal_predicate_or_type_confusion_class
  headers:
    host: moveit_public_host_class
    content-type: form_or_json_or_multipart_class
  body_schema: abnormal_field_type_or_predicate_class
response:
  status_class: 2xx_or_5xx_or_auth_transition
  body_schema: db_error_admin_artifact_or_unexpected_file_transfer_shape
context:
  follow_on_activity: webshell_indicator_or_large_data_download_if_observed
```

Statistical diagnosis:

- Unauthenticated route receives abnormal parameter type classes.
- SQL-error-like response family appears where stable business errors are expected.
- Response-size and file-download spikes after abnormal request shapes.
- New admin/artifact response shapes from public file-transfer routes.

Semantic diagnosis:

- Classify as `sql_injection_or_database_abuse` when request parameters show predicate/type-confusion classes and responses show database or authorization boundary changes.
- Classify as `sensitive_data_exposure` when database-backed sensitive data classes appear in responses or follow-on downloads.

Mitigation and solution:

- Apply Progress vendor updates before returning exposed systems to service.
- Temporarily restrict or disable public access during emergency patching and investigation.
- Rotate credentials and review database, application, and file-transfer audit logs.
- Use parameterized queries, strict server-side input validation, and least-privilege database accounts.
- Add detection for abnormal parameter classes, SQL-error response families, and follow-on bulk download behavior.
- Add regression fixtures for unauthenticated route parameter canonicalization and sensitive-response classification.

## 6. Implementation tasks for reqlens

1. Add a canonical pair model with deterministic request, response, pair, and sequence fingerprints.
2. Add a strict masking stage before persistence, replay, or AI/LLM analysis.
3. Add a case-corpus loader for sanitized case records.
4. Add statistical scoring:
   - route baseline rarity
   - header/query/body schema drift
   - response status and size drift
   - egress destination novelty
   - sequence anomaly score
5. Add semantic classification:
   - map canonical pairs to case labels
   - explain evidence
   - produce mitigation hints
6. Add per-case synthetic fixtures for the six cases above.
7. Add regression tests proving:
   - no raw secrets or exploit values are stored
   - canonical fingerprints are stable
   - the same case maps to the same semantic label after value masking
   - false-positive notes are preserved
8. Add an incident-review output format:

```yaml
finding:
  severity: high
  confidence: medium
  statistical_score: 87
  semantic_labels:
    - path_traversal_or_path_normalization_bypass
  mapped_cases:
    - CASE-005
  evidence:
    - encoded_traversal_path_class
    - unexpected_file_like_response_schema
  recommended_action:
    - block_or_quarantine_source
    - verify server_version_and_alias_config
    - apply_vendor_update
```

## 7. Source references

- NVD CVE-2017-5638: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-5638
- FTC Equifax Data Breach Settlement: https://www.ftc.gov/enforcement/refunds/equifax-data-breach-settlement
- Capital One 2019 Cyber Incident facts page: https://www.capitalone.com/digital/facts2019/
- NVD CVE-2021-44228: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228
- NVD CVE-2021-26855: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-26855
- NVD CVE-2021-41773: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-41773
- NVD CVE-2023-34362: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-34362
