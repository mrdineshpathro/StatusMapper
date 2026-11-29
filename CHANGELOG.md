# Changelog

Notable user-visible changes are recorded here.

## 1.2.0 — 2026-11-29

- Added gentle, balanced, and custom scan profiles plus validated TOML configuration, CLI > file > profile > default precedence, and redacted `--show-config` output.
- Added optional authorized-host allowlists, hostname/path exclusions enforced for redirects, expected-status policies, and configurable automation exit conditions. Scope controls are explicitly documented as guardrails, not proof of authorization.
- Added optional HEAD requests and explicit 405/501 fallback to GET, Accept/User-Agent controls, HTTP protocol metadata, response-header-size limits, selected response metadata, redirect diagnostics, and optional public TLS certificate-expiry warnings.
- Added hostname/fragment normalization, comparison against earlier JSON results, JSON/CSV change exports, and documentation for URL identity and duplicate behavior.
- Added incrementally written CSV and JSON Lines results, summary-only webhooks, report-retention pruning with explicit confirmation, run IDs, UTC timestamps, safe effective-settings metadata, and SHA-256 sidecars.
- Expanded summaries with nearest-rank p90/p95 and hostname/status-class groups; added an offline accessible paginated HTML report and plain-text/hidden-URL/compact-summary modes.
- Improved live dashboard accounting to count in-flight HTTP requests, clarified memory/disk tradeoffs, and tested graceful Ctrl+C plus checkpoint recovery.
- Added local-only coverage for TLS, DNS/connection diagnostics, response-header limits, policy failures, webhook redaction, comparisons, streaming exports, and sample-report validation; added a loopback benchmark and cron/systemd examples.

## 1.1.0 — 2026-11-29

- Added single-URL, text-file, CSV-file, and standard-input sources, plus input checking and dry-run previews.
- Added terminal-only result filters/sorting, response-time analytics, slowest URL reporting, and self-contained themed HTML reports.
- Added safe periodic checkpoints, strict resume fingerprints, maximum URL and duration limits, and graceful duration stops.
- Added custom User-Agent/headers, optional HTTP(S) proxy support, selected response headers, URL/error redaction, and cross-origin credential-header stripping.
- Preserved received 3xx statuses for rejected/over-limit redirects and tightened checkpoint-result validation.
- Added per-host pacing, adaptive rate reduction/stop policies for repeated 429/503 responses, structured JSON logging, interactive setup, and `--no-banner`.
- Added line-numbered input-quality warnings with strict IDNA2008 handling; invalid whitespace/IDN inputs are never silently rewritten.
- Added opt-in redirect-hop capture, measured DNS/connection/TTFB spans with unavailable TLS values, queue/active/failure progress, pause controls, retry/backoff caps, and repeated-connection-failure host protection.
- Added ordered output-column selection, compact/pretty JSON, schema-versioned validated report JSON, Markdown summaries, overwrite consent, incomplete-run markers, and locally validated historical trend reports.
- Added an explicitly enabled installed-exporter entry-point interface and example; plugin code is never discovered from input or report data. Added optional English/Hindi terminal messages.
- Added sample inputs, contribution instructions, lint/format tooling, and a Python-version CI matrix.

## 1.0.0 — 2026-11-29

- Initial asynchronous HTTP status mapper with bounded concurrency, retries, redirects, TLS verification, CSV/JSON output, and local mock-server tests.
