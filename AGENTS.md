# AGENTS.md

## Project: reqlens

`reqlens` is an AI/LLM-dependent security proxy and AI-driven DPI-style traffic analysis system. It observes HTTP request and response traffic, builds stable fingerprints for observed traffic shapes, and uses AI-assisted analysis to decide whether services, callers, and responses are behaving as intended. Its goal is to make abnormal, unintended, or security-relevant traffic visible quickly while reducing repeated analysis cost.

## AI/LLM Role

`reqlens` is not only a passive log parser. The project assumes that AI/LLM analysis is a core part of its value: sanitized and canonicalized traffic structures are inspected by an AI/LLM layer to identify suspicious behavior, unexpected request/response pairs, security incidents, and deviations from previously learned patterns.

The proxy must therefore minimize token usage, strip sensitive values before analysis, and aggressively reuse prior AI/LLM results for traffic structures that have already been inspected.

## Purpose

- Detect abnormal traffic patterns through request and response fingerprinting plus AI/LLM-assisted inspection.
- Identify unintended or unexpected requests and responses with AI-driven traffic reasoning.
- Detect security incidents in real time as an AI-assisted security proxy.
- Reduce token consumption by canonicalizing repeated traffic patterns before AI/LLM analysis.
- Reuse AI/LLM analysis results for previously inspected request and response structures.
- Replay captured traffic for forensic analysis and incident investigation.
- Strip or mask sensitive values before analysis.
- Learn and compare against previously observed traffic patterns.
- Support both real-time and log-based traffic analysis workflows.

## Core Functions

### 1. Request and response fingerprinting

Generate deterministic fingerprints from normalized request and response structures, including method, path shape, headers, status code, body schema, field types, and selected metadata.

### 2. Traffic canonicalization

Canonicalize repeated or equivalent traffic patterns so that identical structures can be grouped, deduplicated, cached, and analyzed once instead of repeatedly.

### 3. Sensitive value stripping and masking

Remove or mask secrets, tokens, credentials, cookies, personal data, and other sensitive values before storage, comparison, replay, or external analysis.

### 4. Pattern learning and comparison

Maintain previously observed traffic patterns and compare new traffic against historical baselines to identify drift, anomalies, and newly introduced behavior.

### 5. Real-time incident detection

Support streaming or near-real-time analysis paths that can flag suspicious request/response patterns during live traffic inspection.

### 6. Log-based analysis

Support offline analysis over captured logs so historical incidents can be investigated, clustered, and compared against known fingerprints.

### 7. Replay support

Replay captured and sanitized traffic for forensic analysis, incident investigation, regression checks, and reproduction of suspicious behavior.

## Expected Workflows

- Live traffic ingestion -> sensitive value masking -> canonicalization -> fingerprinting -> AI/LLM analysis or cached result reuse -> baseline comparison -> alert.
- Log ingestion -> parsing -> sensitive value masking -> fingerprinting -> clustering -> AI/LLM-assisted anomaly review.
- Captured traffic selection -> sanitization -> replay -> investigation or regression validation.

## Safety Requirements

- Never store raw secrets unless explicitly required by a controlled forensic workflow.
- Prefer masked, canonicalized, and minimized payloads for analysis.
- Make fingerprinting deterministic and explainable.
- Keep replay data clearly separated from production traffic data.
- Preserve enough structure for incident analysis while removing unnecessary sensitive values.

## Host System Configuration

`reqlens` should be deployable as a local development proxy, sidecar-style service, or production traffic analysis worker. Keep host-specific values outside committed files and feed them through environment variables or a private runtime configuration store.

Recommended host settings:

- `REQLENS_ENV`: `development`, `staging`, or `production`.
- `REQLENS_LISTEN_ADDR`: proxy or ingestion listener address, for example `127.0.0.1:8080` locally.
- `REQLENS_CAPTURE_MODE`: `reverse-proxy`, `sidecar`, `log`, or `replay`.
- `REQLENS_TRUSTED_PROXIES`: comma-separated proxy CIDRs or hostnames whose forwarding headers may be trusted.
- `REQLENS_STORAGE_DIR`: local directory for sanitized fingerprints, caches, and replay-safe artifacts.
- `REQLENS_RAW_CAPTURE_ENABLED`: default `false`; raw capture must be deliberately enabled for controlled forensic workflows only.
- `REQLENS_RETENTION_DAYS`: retention period for sanitized observations and cached analysis results.
- `REQLENS_REPLAY_ENABLED`: default `false` in production unless replay is isolated from live traffic.
- `REQLENS_MASKING_PROFILE`: masking profile name, such as `strict`, `balanced`, or `forensic`.
- `REQLENS_LOG_LEVEL`: `debug`, `info`, `warn`, or `error`.

Host assumptions:

- Treat every deployment host as potentially multi-tenant and avoid world-readable capture directories.
- Keep raw packet, HAR, and body captures out of normal commits and normal CI artifacts.
- Prefer append-only audit logs for security-relevant findings and replay decisions.
- Make local development defaults safe: loopback listener, strict masking, raw capture disabled, and low retention.
- Production hosts should rotate logs and caches independently from source checkout directories.

## LLM Environment Setup

LLM configuration must be explicit, minimal, and replaceable. The code should support provider-neutral settings first, then provider-specific keys only when required.

Common LLM environment variables:

- `REQLENS_LLM_PROVIDER`: provider name, for example `openai`, `anthropic`, `gemini`, `openrouter`, or a compatible gateway.
- `REQLENS_LLM_BASE_URL`: optional API base URL for compatible gateways.
- `REQLENS_LLM_MODEL`: model name used for traffic structure review.
- `REQLENS_LLM_API_KEY`: primary API key environment variable used by the application.
- `REQLENS_LLM_TIMEOUT_SECONDS`: request timeout for an LLM analysis call.
- `REQLENS_LLM_MAX_INPUT_TOKENS`: maximum canonicalized traffic tokens sent in one analysis request.
- `REQLENS_LLM_MAX_OUTPUT_TOKENS`: maximum response tokens expected from the model.
- `REQLENS_LLM_CACHE_TTL_SECONDS`: cache lifetime for repeated fingerprint analysis.
- `REQLENS_LLM_REDACTION_REQUIRED`: default `true`; refuse analysis when masking did not complete.
- `REQLENS_LLM_SAMPLE_RATE`: percentage or ratio for sampling repeated low-risk structures.

Provider-specific secret names that may be mapped to `REQLENS_LLM_API_KEY` at runtime:

- `OPENAI_API_KEY`
- `ANTHROPIC_API_KEY`
- `GEMINI_API_KEY`
- `OPENROUTER_API_KEY`

## Repository Secrets Policy

Do not commit API keys, provider tokens, Forgejo tokens, webhook secrets, private certificates, captured credentials, cookies, session values, or production configuration files.

Use repository or organization secrets for CI/CD and automation values, including:

- `REQLENS_LLM_API_KEY`
- `OPENAI_API_KEY`
- `ANTHROPIC_API_KEY`
- `GEMINI_API_KEY`
- `OPENROUTER_API_KEY`
- `FORGEJO_TOKEN`
- `REQLENS_WEBHOOK_SECRET`

For local development:

- Commit only examples such as `.env.example`.
- Keep real values in untracked `.env`, `.env.local`, shell profile, or an external secret manager.
- If a token is ever posted in a chat or issue, rotate it after the one-time bootstrap task finishes.

## Repository Development Methodology

Development should be driven by real incident families, not by isolated ad-hoc signatures. Use the following method for features, detectors, fixtures, and documentation.

### 1. Build a real-case corpus

For each supported attack family, create a sanitized case record based on public advisories, vendor notes, regulator reports, or incident write-ups. The record should contain:

- Case identifier and source references.
- Vulnerability class, CWE where available, affected component, and incident impact.
- Canonical request shape, canonical response shape, and surrounding sequence context.
- Statistical diagnosis signals, such as rarity, drift, status changes, size changes, latency changes, and egress novelty.
- Semantic diagnosis labels, such as SSRF, SQL injection, path traversal, header-expression RCE, log-expression injection, auth-boundary confusion, or sensitive-data exposure.
- Per-case mitigation, detection rule, regression fixture, and false-positive notes.

Keep raw exploit payloads, secrets, credentials, customer data, and victim-specific traffic out of the repository. Prefer sanitized canonical shapes and synthetic fixtures.

### 2. Canonicalize request/response pairs

Analyze request and response pairs together. A request may look ordinary until its response, status transition, response schema, timing, backend egress, or follow-on sequence is included.

Canonical pair processing must follow this order:

1. Parse request and response.
2. Mask secrets, tokens, cookies, credentials, personal data, and raw payload values.
3. Normalize method, path family, query shape, header key/value classes, body media type, body schema, auth context, status class, response body schema, redirect class, and error family.
4. Attach context such as latency bucket, size buckets, retry count, caller class, upstream service class, and egress destination class.
5. Generate deterministic request, response, pair, and sequence fingerprints.
6. Compare with baselines and the real-case corpus.
7. Emit an explainable finding with evidence, confidence, mapped cases, and mitigation hints.

No storage, replay, or AI/LLM submission may happen before the masking stage succeeds.

### 3. Diagnose statistically and semantically

Statistical diagnosis answers whether the pair is unusual for its service, route, caller, and time window. Prefer robust, explainable baselines such as median/MAD, EWMA, rolling percentiles, cardinality sketches, and cluster distance.

Semantic diagnosis answers what the pair means from a security perspective. It should map canonical pairs to threat labels and known case families, then explain why the evidence matters and what should be checked next.

A useful finding should include:

- Severity and confidence.
- Statistical score and top contributing features.
- Semantic labels.
- Mapped real cases.
- Evidence from the canonical pair or sequence.
- Recommended mitigation and regression-test target.
- False-positive notes.

### 4. Maintain case-based regression fixtures

When adding support for a new incident family, add sanitized fixtures and tests proving:

- Secrets and exploit values are masked before persistence or review.
- Fingerprints are deterministic.
- Equivalent request/response structures map to the same case label after masking.
- Route contracts catch unsafe status, schema, auth, egress, or response-data transitions.
- False-positive notes and safe exceptions are preserved.

The initial real-case document is `docs/REAL_HACKING_CASES_AND_MITIGATIONS.md`.

## Bootstrap Checklist

1. Create the repository with an empty `main` branch or push this bootstrap commit as `main`.
2. Copy `.env.example` to a private local env file and fill only local non-secret defaults.
3. Add real API keys and automation tokens as repository secrets, not as committed files.
4. Confirm strict masking is enabled before any LLM request is allowed.
5. Add initial Go modules and packages only after the proxy, fingerprint, masking, cache, and replay boundaries are clear.
6. Add tests that prove secrets and sensitive body values are masked before storage, replay, or LLM submission.
