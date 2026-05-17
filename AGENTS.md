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
