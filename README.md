<p align="center">
  <img src="logo.svg" alt="HTTP Status Mapper — a network globe beside an HTTP 200 badge" width="900">
</p>

# HTTP Status Mapper

A conservative, asynchronous Python 3.10+ command-line tool for mapping HTTP response statuses from URL lists. It uses `GET` by default (with optional `HEAD`), never reads response bodies, and can record status codes, timings, redirects, selected response metadata, and request diagnostics in CSV, JSON, JSON Lines, and optional self-contained HTML reports.

> **Scan only URLs you own or have explicit permission to test.**
>
> HTTP Status Mapper uses ordinary `GET` requests by default; `HEAD` is an explicit optional method. It does not bypass authentication, access controls, rate limits, or anti-bot protections. Defaults are deliberately paced and concurrency is bounded.

## Features

- UTF-8 text, CSV, standard-input, and one-URL sources; line-numbered input-quality warnings; strict HTTP(S) URL validation; duplicate counting and opt-in deduplication/normalization. Invalid whitespace or unsafe IDN labels are never silently rewritten into another target.
- `--check-input` preview and no-request `--dry-run`; optional beginner-friendly `--interactive` setup.
- Bounded asynchronous requests with named gentle/balanced/custom profiles, global and per-host concurrency and pacing, timeouts, retries, exponential backoff, and capped `Retry-After` handling; optional TOML settings use CLI > file > profile > defaults precedence.
- Optional authorized-host allowlists and host/path exclusions enforced before requests and at every redirect hop; optional redirect-chain capture records redacted destinations, cross-host changes, and loops. These guardrails do not establish authorization. TLS verification remains enabled by default, with cross-origin stripping of caller-supplied headers.
- `GET` by default or optional `HEAD` with opt-in 405/501 fallback to `GET`; configurable Accept/User-Agent, explicit HTTP(S) proxy, optional selected response metadata, protocol version, and TLS certificate-expiry warnings. Response bodies are never read or saved.
- Default redaction for URL userinfo and likely secret query/fragment values. Sensitive request-header and proxy values are not printed in logs, reports, or checkpoints.
- Display-only status/error/redirect/slow filters and sorting; p90/p95 response times, host/status-class groups, expected-status policies, and comparisons with prior JSON reports.
- Optional offline HTML report with keyboard-accessible search/pagination, text status cues, grouped analytics, metadata, and light/dark themes.
- Incremental atomic CSV/JSON Lines output, versioned metadata-bearing JSON/HTML/Markdown reports, selectable ordered result columns, local historical trends, optional explicitly enabled exporter plugins, SHA-256 sidecars, and checkpoint/resume after strict input/settings matching.
- Maximum URL/duration/header-size/retry/backoff caps, periodic checkpoints, per-hop pauses and adaptive host protection after connection failures or repeated 429/503 responses, structured JSON logging, queue/active/completed/failed progress, a live dashboard, optional English/Hindi terminal messages, and graceful Ctrl+C handling.

## Installation on Kali Linux

Kali may block global `pip` installs under PEP 668. Use a virtual environment instead. Root is not required to run scans after Python and the project are installed.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
git clone https://github.com/mrdineshpathro/StatusMapper.git
cd StatusMapper
python3 --version  # Python 3.10 or newer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -e .
```

Run the installed command or the package module:

```bash
http-status-mapper --help
python -m http_status_mapper --help
```

### Development setup, tests, lint, and formatting

Tests use a local mock HTTP server only; they do not send requests to external websites.

```bash
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

To apply Ruff's formatter locally, use `python -m ruff format .`. GitHub Actions runs tests, lint, and formatting checks on Python 3.10 through 3.14; it does not run external scans.

## Quick start

Create an input file with one URL per line, then scan it and save both export formats:

```bash
http-status-mapper --input urls.txt \
  --csv-output reports/status.csv \
  --json-output reports/status.json
```

A small documentation-only sample is in `examples/sample_urls.txt` and `examples/sample_urls.csv`. Replace those URLs with targets you are authorized to test before scanning them.

Read from standard input, scan a single URL, or check input without making requests:

```bash
cat urls.txt | http-status-mapper --stdin --quiet
http-status-mapper --url 'https://example.com/' --dry-run
http-status-mapper --input urls.txt --check-input --deduplicate
```

Use CSV input with a named URL column, make an HTML report, and customize its theme:

```bash
http-status-mapper --input inventory.csv --input-format csv --url-column endpoint \
  --html-report reports/scan.html --html-theme light
```

An interactive walkthrough can ask for a file or single-URL source, optional output files, and deduplication choice. For a standard-input stream, pass `--stdin` explicitly; interactive mode skips prompts in that case so it does not consume the URL stream as answers.

```bash
http-status-mapper --interactive
```

## Input handling and preview

### Text files and standard input

Input files are decoded as strict UTF-8 (an optional UTF-8 BOM is accepted). Text input has one URL per line. Blank lines and lines whose first non-whitespace character is `#` are ignored. Candidate URL text is otherwise preserved: leading/trailing whitespace makes that entry invalid and is reported with its source line rather than trimmed into a different request. Only absolute `http://` and `https://` URLs with a valid hostname are accepted. Embedded URL credentials such as `https://user:password@example.test/` are rejected and redacted in previews/reports.

### CSV input

Use `--input-format csv` with `--input` or `--stdin`. The first row is a header; `--url-column NAME` selects the URL field and defaults to `url`. Malformed CSV, missing headers, or a missing URL column is reported before any network request is made. Empty URL cells are skipped.

### Input quality and Unicode hostnames

Every non-empty candidate retains its source line number. Preview output reports invalid rows and warnings for leading/trailing whitespace, a missing HTTP(S) scheme/hostname, embedded credentials, URL fragments, and non-default ports. Credentials remain invalid and redacted; fragments are not sent in HTTP requests; unusual ports are warnings, not automatic changes. Correct the source yourself if it is wrong. The scanner never trims a malformed URL, adds a guessed scheme, strips a fragment, or changes a port to produce a different request.

Hostname validation uses strict IDNA2008 for Unicode/IDN names. With `--normalize-hostnames`, a valid IDN can be converted to its ASCII A-label form (for example, `bücher.example` to `xn--bcher-kva.example`) for the request; transitional mappings and invalid code points are rejected rather than silently mapped. Normalization is opt-in and does not alter path/query bytes. Check the preview before scanning when inputs contain non-ASCII text or unexpected whitespace.

### `--check-input`, `--dry-run`, and `--max-urls`

- `--check-input` prints the valid/invalid/duplicate preview, reports invalid entries, and exits without sending requests.
- `--dry-run` does the same and also displays request settings without sending requests. Sensitive header values and proxy credentials are never printed; the dry-run shows only whether a proxy is configured and how many custom headers were supplied.
- `--max-urls N` limits the scan to the first `N` entries after optional deduplication. Invalid entries also count toward this cap. The input is still read and validated, and the preview reports the number of entries truncated. Duplicate counts are calculated across the parsed input.

By default repeated URLs are scanned repeatedly. `--deduplicate` retains the first matching entry in input order. With default identity, valid URLs match exactly and case-sensitively; invalid whitespace-bearing input is not normalized or deduplicated as though it were a valid URL. `--normalize-hostnames` and/or `--strip-fragments` make the explicitly normalized valid request URL the identity, so hostname-case/IDN/trailing-dot or fragment variants may collapse. Skipped duplicates do not become result rows; the preview and summary show the number found and skipped.

## Safety, privacy, and responsible use

- **Authorization:** Only scan URLs you own or have explicit permission to test. Never use the tool to bypass authentication, access controls, rate limits, or anti-bot protections.
- **TLS:** Certificate verification is enabled by default. `--no-verify-tls` disables it and prints a warning; use this only in a controlled environment where you understand the risk.
- **Redaction:** Userinfo before `@` is replaced in displayed/exported URLs. Query and fragment values are redacted when their percent-decoded parameter name contains a sensitive component such as `auth`, `authorization`, `credential`, `key`, `jwt`, `pass`, `password`, `secret`, `session`, `sig`, `signature`, or `token` (case-insensitive; separators such as `_` and `-` are recognized). Parameter names and URL structure are retained. Common secret assignments in diagnostic text are redacted too.
- **Redaction limits:** URL paths and ordinary query values are not generally redacted. If an organization puts secrets in a path or uses an unusual parameter name, remove them before scanning. Redaction is a safeguard, not a substitute for careful input handling.
- **Credentials and headers:** The tool does not infer credentials or log in. If you explicitly supply request headers or proxy credentials, they are used only for the configured request and are not printed or exported. Caller-supplied request headers and a custom User-Agent are stripped when a redirect changes origin (scheme, hostname, or port); the tool's default User-Agent is used at the new origin. Structured logs use an allowlist of safe fields and never log tokens, cookies, passwords, or authorization-header values. Do not place secrets directly in a command if your shell history or local process list is visible to other users.
- **Proxy:** No environment proxy is used implicitly. A proxy is used only when `--proxy` is supplied. Proxy credentials, if present in the URL, are omitted from output and logs.
- **Data handling:** Response bodies and cookies are not read, stored, or reused. `--record-header` is opt-in and limited to `Content-Type`, `Content-Length`, `Location`, and `Server`; header values are still redacted where applicable.
- **Checkpoint privacy:** Checkpoints contain redacted completed results and fingerprints of input/settings rather than raw request URLs or cleartext header/proxy values. These fingerprints are not encryption. Keep checkpoints private because they still contain scan results and may reveal non-secret URL paths or server metadata.

## Request behavior and conservative defaults

- **GET by default; HEAD is optional:** Requests use ordinary HTTP semantics; HEAD may return different statuses, headers, redirects, or cache behavior than GET. `--head-fallback` retries only HEAD responses 405/501 with GET and is off by default. The tool does not log in, infer credentials, or bypass authentication. Any custom credential headers are supplied explicitly by the operator for authorized tests. Response bodies are not inspected or saved.
- **Concurrency:** Default maximum is 10 global workers and 2 in-flight requests per hostname. Host controls apply across ports and redirect hops.
- **Pacing:** Default request-start rates are 5/second globally and 2/second per hostname. Each request hop, redirect, and retry is paced. `--request-delay` adds a fixed delay before every hop. Set either rate to `0` to disable that limiter; the other limiter remains active.
- **Timeout and retries:** Each HTTP hop gets a 10-second timeout. Two total retries per URL are allowed after its initial attempt for timeouts and transient connection failures; the CLI/API cap is 100. Exponential backoff starts at 0.5 seconds and is capped at 30 seconds; configured delay caps cannot exceed 86,400 seconds. TLS verification errors are not retried.
- **HTTP status retries:** 429 and 5xx responses are recorded normally by default. `--retry-http-errors` opts into retrying them; numeric or HTTP-date `Retry-After` delays are honored up to `--max-backoff`.
- **Redirects:** Redirects are followed by default, with at most 10 hops per URL. Redirects to non-HTTP(S) URLs, URLs containing credentials, and targets outside configured scope are rejected before another request. Set `--no-redirects` to record the first response without following it. `--record-redirect-hops` optionally records each observed status and redacted source/destination, with cross-host and loop flags; every hop remains subject to scope and rate controls.
- **Repeated connection failures:** After three consecutive DNS/connection failures for a hostname, the default action pauses future work for 10 seconds; `--connection-failure-action stop` halts future requests instead. A success resets the consecutive-failure count. This host-level safeguard counts retries and may pause/stop other queued URLs for that host; requests already in flight may finish.
- **Repeated 429/503 responses:** After two consecutive 429/503 responses from a hostname, the default `reduce` action lowers that host's configured rate by a factor of 0.5. If the configured per-host rate is `0` or a reduction would fall below 0.01 requests/second, the host is stopped rather than continuing unpaced. `--rate-limit-action stop` stops future requests to that host immediately at the threshold; requests already in flight may finish. `ignore` takes no adaptive action.
- **Pauses and many hosts:** `--pause-every N --pause-seconds S` adds an opt-in global cooldown before the next HTTP hop/retry after every N request starts. Each redirect and retry consumes rate and pause budget. Inputs with at least 100 distinct valid hostnames emit a warning to review authorization and conservative rates.

## Options and defaults

Run `http-status-mapper --help` for the full help text. Important options are grouped below; numeric upper bounds are enforced by the CLI.

### Sources and input

| Option | Default | Purpose |
|---|---:|---|
| `-i, --input FILE` | Required unless another source is chosen | Read UTF-8 text or CSV from a file. |
| `--url URL` | — | Read one URL from the command line. |
| `--stdin` | Off | Read text or CSV from standard input. |
| `--input-format {text,csv}` | `text` | Select input format for a file or stdin. |
| `--url-column NAME` | `url` | CSV column containing URLs. |
| `--interactive` | Off | Prompt for missing source/output choices and deduplication. |
| `--check-input` | Off | Validate and preview without network requests. |
| `--dry-run` | Off | Preview input and request configuration without network requests. |
| `--deduplicate` | Off | Skip duplicates, preserving the first. Identity is exact by default; normalization flags change it. |
| `--normalize-hostnames` | Off | Normalize scheme/host case, strict IDNA2008 names, and trailing dots before requests and duplicate checks; invalid IDN code points are rejected, and explicit ports/path/query/fragment are retained. |
| `--strip-fragments` | Off | Remove fragments before requests and duplicate checks. |
| `--max-urls N` | No cap | Scan at most the first N parsed entries; range 1–1,000,000. |

### Requests and safety controls

| Option | Default | Purpose |
|---|---:|---|
| `-c, --concurrency N` | `10` | Global worker cap; range 1–1,000. |
| `--per-host-concurrency N` | `2` | Per-host in-flight cap; range 1–1,000. |
| `--requests-per-second N` | `5` | Global request-start rate; `0` disables it. Otherwise 1/86,400–1,000,000 requests/second. |
| `--per-host-requests-per-second N` | `2` | Per-host request-start rate; `0` disables it. Otherwise 1/86,400–1,000,000 requests/second. |
| `--request-delay SECONDS` | `0` | Additional delay before every HTTP hop; range 0–86,400 seconds. |
| `--pause-every N` | Disabled | Pause before the next HTTP hop/retry after every N request starts; range 1–1,000,000. |
| `--pause-seconds SECONDS` | `1` | Cooldown used with `--pause-every`; range >0–86,400 seconds. |
| `--timeout SECONDS` | `10` | Timeout for one HTTP hop; max 86,400 seconds. |
| `--retries N`, `--max-total-retries N` | `2` | Total retries per URL after its initial attempt for transient network failures/timeouts; range 0–100. |
| `--backoff SECONDS` | `0.5` | Exponential backoff base; 0–86,400 seconds. |
| `--max-backoff SECONDS` | `30` | Cap for backoff and `Retry-After`; max 86,400 seconds. |
| `--retry-http-errors` | Off | Also retry HTTP 429 and 5xx responses. |
| `--no-redirects` | Off | Record the first 3xx response without following it. |
| `--max-redirects N`, `--max-redirect-hops N` | `10` | Maximum followed redirects per URL; range 1–100. |
| `--no-verify-tls` | Off | Disable TLS verification (insecure; prints a warning). Keep verification enabled unless deliberately testing in a controlled environment. |
| `--method {GET,HEAD}` | `GET` | Select the request method. HEAD and GET can return different results. |
| `--head-fallback` | Off | Retry rejected HEAD responses (405/501) using GET. |
| `--accept VALUE` | `*/*` | Set the request Accept header. |
| `--allow-host HOST` | None | Optional hostname allowlist; repeatable; `*.example.test` matches subdomains only. |
| `--exclude-host HOST` | None | Exclude a hostname or wildcard subdomains; repeatable. |
| `--exclude-path GLOB` | None | Exclude matching URL paths using `fnmatch` syntax; repeatable. Scope rules also apply to redirects and do not prove authorization. |
| `--max-header-size BYTES` | aiohttp default | Cap one response header line/field at 1–1,048,576 bytes. |
| `--check-cert-expiry` | Off | Record the public TLS certificate expiry when available; no private certificate material is saved. |
| `--cert-warning-days DAYS` | `30` | Warn when expiry is within this many days; range 0–3,650. |
| `--max-duration SECONDS`, `--max-scan-duration SECONDS` | No cap | Stop the scan after this duration and keep completed results; max 86,400 seconds. |
| `--user-agent VALUE` | `HTTP-Status-Mapper/1.2.0` | Set a custom User-Agent. |
| `--header NAME:VALUE` | None | Add a request header; repeatable. Values are never logged or exported. |
| `--proxy URL` | None | Use an explicit HTTP(S) proxy. Credentials are not printed or exported. |
| `--record-header NAME` | None | Record one of `content-type`, `content-length`, `location`, or `server`; repeatable. |
| `--record-redirect-hops` | Off | Save each observed redirect status/source/destination plus cross-host and loop flags; URL values are redacted. |
| `--record-timings` | Off | Capture DNS, connection-setup, and TTFB spans where available; TLS is explicitly null when not separately measurable. |
| `--connection-failure-threshold N` | `3` | Consecutive DNS/connection failures before host-level action; range 1–1,000. |
| `--connection-failure-action {pause,stop}` | `pause` | Temporarily pause or stop future requests to a host after repeated connection failures. |
| `--connection-failure-pause SECONDS` | `10` | Host cooldown for `pause`; range >0–86,400 seconds. |
| `--rate-limit-action {reduce,stop,ignore}` | `reduce` | Adaptive action after repeated 429/503 responses from a host. |
| `--throttle-after N` | `2` | Consecutive 429/503 responses before action; range 1–100. |
| `--throttle-factor FACTOR` | `0.5` | Multiply the per-host rate by 0.01–0.99 when reducing. |

### Exports, display, logs, and checkpointing

| Option | Default | Purpose |
|---|---:|---|
| `--csv-output PATH`, `--csv PATH` | None | Atomically write CSV results. |
| `--json-output PATH`, `--json PATH` | None | Atomically write JSON result records. |
| `--json-format {pretty,compact}` | `pretty` | Format `--json-output` and `--report-json` with whitespace or compact separators. |
| `--column FIELD` | All fields | Select exported result fields in the supplied order; repeat for each field; unique fields only. |
| `--overwrite` | Off | Allow replacing existing output files and SHA-256 sidecars; otherwise the run fails before network requests. |
| `--html-report PATH` | None | Write a self-contained report with charts and searchable rows. |
| `--html-theme {dark,light}` | `dark` | HTML report color theme. |
| `--html-page-size N` | `100` | Rows rendered per page in the offline HTML report; range 1–1,000. |
| `--report-json PATH` | None | Write a schema-versioned envelope with selected results, summary, UTC metadata, completion state, and effective non-sensitive settings. |
| `--jsonl-output PATH` | None | Incrementally write JSON Lines result records and a final summary/metadata record. |
| `--compare JSON` | None | Compare with a previous result array or metadata-bearing report JSON. |
| `--comparison-json PATH`, `--comparison-csv PATH` | None | Export detected comparison changes. |
| `--history-json PATH` | None | Compare one or more validated local saved reports for trends; repeatable. |
| `--trend-json PATH` | None | Write local historical status/timing trends; requires `--history-json`. |
| `--markdown-output PATH` | None | Write a URL-free Markdown summary suitable for GitHub issues/PRs. |
| `--exporter NAME`, `--exporter-output PATH` | Disabled | Explicitly load one installed exporter entry point and pass it the output path. |
| `--status-code CODE[,CODE]`, `--status CODE[,CODE]` | None | Display only selected HTTP status codes; repeatable. |
| `--status-class {1xx,2xx,3xx,4xx,5xx,other}` | None | Display only selected HTTP status classes; repeatable. |
| `--only-redirects` | Off | Display redirected or 3xx results only. |
| `--only-errors` | Off | Display request/redirect errors and HTTP 4xx/5xx results only. |
| `--only-slow` | Off | Display rows at or above `--slow-threshold-ms`. |
| `--slow-threshold-ms MS` | `1000` | Threshold used by `--only-slow`. |
| `--sort-by {url,status,response-time}` | Input order | Sort terminal rows only. |
| `--checkpoint PATH` | None | Save completed results periodically and at the end. |
| `--checkpoint-every N` | `25` | Save after N newly completed valid URLs. |
| `--resume` | Off | Resume from `--checkpoint`, requiring matching input and request settings. |
| `--log-level {off,error,warning,info,debug}` | `warning` | Emit structured JSON events to stderr; values/URLs are not logged. |
| `--quiet` | Off | Suppress progress and per-result rows; summary and warnings remain. |
| `--no-color` | Off | Disable TTY color; `NO_COLOR` and `TERM=dumb` are also respected. |
| `--no-banner` | Off | Omit title and author links; authorization notice remains. |
| `--version` | — | Print version and exit. |

### Profiles, status policy, automation, and privacy options

| Option | Default | Purpose |
|---|---:|---|
| `--config PATH` | None | Read an optional TOML configuration file. |
| `--profile {gentle,balanced,custom}` | `balanced` | Select a scan profile; explicit CLI options win over config/profile values. |
| `--show-config` | Off | Print effective settings as JSON with secrets redacted and exit. |
| `--expect-status CODE[,RANGE]` | None | Mark matching HTTP responses expected; repeatable. |
| `--fail-on-status CODE[,CODE]` | None | Exit nonzero if any selected response code occurs. |
| `--fail-on-status-class CLASS` | None | Exit nonzero if a selected status class occurs. |
| `--fail-on-unexpected` | Off | Exit nonzero when a response violates the expected-status policy. |
| `--omit-field FIELD` | None | Suppress values for `final-url`, `normalized-url`, `response-headers`, `http-version`, `warnings`, `certificate`, `redirect-hops`, or `timings`; the output schema remains stable. |
| `--webhook URL` | None | Send the allowlisted summary-only JSON payload after the scan; no URLs or host groups. |
| `--webhook-timeout SECONDS` | `5` | Bound webhook delivery time. |
| `--project-label TEXT` | None | Attach a non-secret project/change-ticket label to audit metadata. |
| `--retention-days DAYS` | None | Age threshold used only with explicit report pruning. |
| `--prune-reports DIR --confirm-prune` | Off | Explicitly delete old supported report files and checksum sidecars in a directory. |
| `--plain-text` | Off | Disable banner/color and use simple log-friendly terminal output. |
| `--hide-url-results` | Off | Hide per-URL terminal rows while preserving configured exports. |
| `--compact-summary` | Off | Emit a one-line summary for logs/issue trackers; incomplete runs are marked. |
| `--locale {en,hi}` | `en` | Localize supported terminal messages; machine field names and exported schemas stay English. |

## Filters, analytics, and reports

Filters and sorting affect **terminal result rows only**. CSV/JSONL streaming files include every completed result; rows are emitted as requests finish (invalid and checkpoint-restored rows are emitted first), and `input_line` identifies the source record. `--json-output`, `--report-json`, and HTML contain all completed results in input order. The terminal prints a notice when any display filter or sort is active. `--quiet` suppresses progress and per-result rows but not the summary, authorization notice, errors, or warnings.

Summaries include counts by status and status class, hostname/status-class groups, expected/unexpected counts, error categories, minimum/maximum/average/median and nearest-rank p90/p95 response times, and the five slowest timed URLs. Progress reports queued URLs, active URLs/HTTP hops, completed work, and failed entries (invalid input or request errors); HTTP 4xx/5xx responses remain HTTP responses rather than transport failures. An ETA appears only after at least three newly completed requests and when work remains.

`response_time_ms` uses a monotonic clock and is the total time spent processing one URL, including per-hop pacing, redirects, and retry delays; it is not server-only latency. `--record-timings` separately opts into `dns_time_ms`, `connection_time_ms`, `tls_time_ms`, and `time_to_first_byte_ms`. These spans describe the final HTTP hop of the final attempt. DNS is the resolver span reported by aiohttp; it is null on cache/connection reuse when no resolver span is observed. Connection time is aiohttp's new-connection setup span and can overlap DNS (and TLS), so do not add these values together. TTFB is measured from the final HTTP-hop request start until response headers are available. The current aiohttp trace API does not expose an isolated TLS handshake span, so `tls_time_ms` is always null rather than estimated from connection time. All four fields are null when timing capture is disabled or a span is unavailable; timing values are measurements, never estimates.

The optional HTML report is self-contained and offline (no remote scripts or libraries), has dark/light themes, grouped summaries, status-count charts, p90/p95 metrics, up to five slowest URLs, keyboard-operable search and pagination, table captions/headers, and status/policy text so color is never the only cue. It includes run metadata and effective non-sensitive settings. Interrupted and duration-limited runs are labeled incomplete in HTML. Search filters the full report data locally, while only the current page is inserted into the DOM; `--html-page-size` limits rendered rows, not the complete report data embedded in the file, so HTML size still grows with the scan.

## Customized exports, schema, and Markdown summaries

`--column FIELD` (repeatable) selects and reorders result fields in CSV, standalone JSON, JSON Lines, and report JSON. Omit it to export all fields. Each field may be selected once; unknown/duplicate fields fail before scanning. For example:

```bash
http-status-mapper --input urls.txt \
  --column status_code --column original_url --column response_time_ms \
  --json-format compact --json-output reports/compact.json \
  --report-json reports/auditable-report.json
```

`--json-format pretty` (the default) or `compact` controls standalone JSON and report JSON whitespace only. Standalone `--json-output` remains a result-array format for compatibility. `--report-json` is the metadata-bearing envelope with top-level `schema_version: 1`, `metadata`, `summary`, and `results`; its metadata lists the selected fields in order. The manual validator accepts the versioned envelope and legacy result arrays, rejects unsupported versions, duplicate JSON keys, unknown result fields, invalid values, non-finite numbers, and rows that disagree with declared `result_fields`. Local comparisons/trends validate reports before any network request. A projected report used for history must include `original_url`.

Writers publish files atomically where practical, then write SHA-256 sidecars. Existing report/checksum paths are refused by default before network activity; pass `--overwrite` only when replacement is intended. Output/input collisions are rejected even with `--overwrite`. Use separate paths for history inputs and trend/current outputs.

`--markdown-output PATH` writes a URL-free GitHub-friendly summary: run identifiers/timestamps, complete/incomplete state, counts, response-time percentiles, and status/error tables. It intentionally omits individual URLs and host groups. For example, add `--markdown-output reports/issue-summary.md` to a report run and paste the generated Markdown into an issue or pull request. The versioned JSON/JSONL/HTML/Markdown report metadata marks interrupted or duration-limited runs incomplete; CSV and standalone result-array JSON are row-only formats, so pair those with `--report-json` or JSON Lines when a persisted completion marker is needed.

## Historical trends from local reports

Trend analysis is opt-in and reads only paths supplied with repeatable `--history-json`. No report is uploaded or stored remotely by trend analysis. Reports are validated locally before requests begin; unsupported/corrupt input fails clearly. The current scan is added as the newest point, and trend JSON is written only when `--trend-json` is supplied (which requires at least one history report):

```bash
http-status-mapper --input approved-urls.txt \
  --history-json reports/monday.json --history-json reports/tuesday.json \
  --report-json reports/wednesday.json --trend-json reports/wednesday-trends.json
```

The tool matches URL identities using the same conservative host canonicalization as comparisons (IDNA hostname, default port, empty path as `/`, fragment ignored; path and query otherwise preserved). It emits one point per URL per report. Duplicate URL rows within a report are grouped: the point records the observations/status codes, uses the mean of available response times, and flags within-run status variation rather than counting duplicate rows as separate runs. A repeated-failure flag means the URL failed in at least two reports (HTTP 4xx/5xx or a request error); frequent status changes means at least two changes between known HTTP statuses across the ordered reports. Status changes with no response are not guessed. Time deltas compare available per-run means. If every report has a timezone-aware `started_at`, points are chronologically sorted; otherwise the explicitly supplied history order is retained and the current run is appended. These thresholds are fixed and stated in the trend JSON summary.

For example, a history of `200 → 503 → 200` has two status changes and is marked as frequent status change; only the middle report is a failure, so it is not a repeated failure. `503 → 503 → 200` has two failed reports and is marked as a repeated failure, even though it recovers in the newest run. A negative `response_time_delta_ms` means the current per-run mean is faster than the previous available measurement; it is not a prediction.

## Optional exporter plugins

Plugins are disabled by default. When an exporter is explicitly requested, the tool loads exactly one installed Python entry point from group `http_status_mapper.exporters` whose name matches `--exporter`. Input URLs, report fields, report metadata, or module names in a report never trigger plugin discovery or execution. A plugin is executable code with the process user's privileges: install/review it deliberately, and treat it as trusted software. The exporter receives already-redacted `ScanResult` objects plus read-only-style summary/metadata mappings; it is responsible for its own output format, atomicity, and any additional redaction.

The callable interface is:

```python
from pathlib import Path
from typing import Mapping, Sequence
from http_status_mapper.models import ScanResult


def export_report(
    path: Path,
    results: Sequence[ScanResult],
    summary: Mapping[str, object],
    metadata: Mapping[str, object],
) -> None: ...
```

A plugin package registers that callable in its `pyproject.toml` (then is installed into the same Python environment):

```toml
[project.entry-points."http_status_mapper.exporters"]
status-tsv = "my_exporter:export_report"
```

Enable it only for an intentional run with `--exporter status-tsv --exporter-output reports/status.tsv`. If the entry point is missing, duplicated, or not callable, the command fails before scanning; a plugin runtime failure is reported after the scan and does not remove other completed outputs. See [`examples/exporters/status_tsv.py`](examples/exporters/status_tsv.py) for a minimal TSV implementation.

## Profiles, TOML configuration, scope, and URL identity

The built-in profiles are conservative presets for request workload. `custom` is a starting point intended to be adjusted with TOML or CLI settings; it currently starts from the balanced values.

| Profile | Global / per-host concurrency | Global / per-host rate | Timeout | Retries | Backoff / cap |
|---|---:|---:|---:|---:|---:|
| `gentle` | 2 / 1 | 1 / 0.5 requests/s | 15 s | 1 | 1 / 15 s |
| `balanced` | 10 / 2 | 5 / 2 requests/s | 10 s | 2 | 0.5 / 30 s |
| `custom` | starts at balanced values | starts at balanced values | 10 s | 2 | 0.5 / 30 s |

Precedence is **explicit CLI option > TOML file > selected profile > built-in defaults**. For example, `--profile gentle --timeout 8` keeps the gentle profile but sets the timeout to eight seconds. Use `--show-config` to inspect the resulting effective configuration. Header values, custom User-Agent values, proxy credentials/URLs, and webhook URLs are not printed; only safe header names or “configured” indicators are shown. Unknown sections/keys, duplicate settings, malformed arrays, invalid ranges, and bad status expressions are rejected with an actionable CLI error.

```bash
http-status-mapper --profile gentle --timeout 8 --show-config
http-status-mapper --config examples/mapper.toml --show-config
```

`examples/mapper.toml` demonstrates the supported `[scan]`, `[input]`, `[scope]`, `[outputs]`, `[automation]`, `[status_policy]`, `[reports]`, and `[notifications]` tables. It is a template: replace sample allowlist patterns and input/output paths with values for your own authorized environment.

Scope checks are optional and off by default. `--allow-host` can be repeated; a `*.example.test` wildcard matches subdomains of `example.test`, not the apex itself. Host exclusions and path globs are evaluated with the allowlist before each request and at every redirect. A blocked initial URL is not requested; a blocked redirect preserves the received redirect status and reports a redirect/scope error. These controls are request guardrails only and **do not establish authorization**.

URL normalization is also opt-in. `--normalize-hostnames` lowercases the scheme and normalizes hostname case, strict IDNA2008 names, and a trailing dot; it preserves an explicitly supplied port (including a default port), path, query, and fragment. It only transforms entries that already pass URL validation. `--strip-fragments` independently removes fragments from valid URLs. The original and normalized redacted forms appear in `--check-input`/`--dry-run` previews. With deduplication enabled, valid URLs are duplicates by exact string identity by default; when either normalization flag is enabled, the normalized request URL is used as the duplicate key, so variants can collapse into one entry. Invalid entries are never rewritten. The first occurrence is retained, and duplicate counts/skipped rows are reported.

## HTTP methods, response metadata, and TLS diagnostics

`GET` is the default; `--method HEAD` is opt-in and `--head-fallback` is separately opt-in. Fallback occurs only when HEAD returns 405 or 501. Servers, caches, proxies, and applications may answer HEAD differently from GET, including status, redirect, and header differences; select the method that matches your health-check contract. `--accept` and `--user-agent` customize request headers. The final response's HTTP protocol version (for example, HTTP/1.1) is recorded when available.

The scanner never reads response bodies. By default it stores no response headers. Repeat `--record-header` to opt into `content-type`, `content-length`, `location`, or `server`; `Location` is useful for recording redirect destinations; on a followed chain, the selected value is the last redirect hop and `final_url` is the ultimate URL. Redirect loops, missing `Location` headers, rejected targets, and HTTPS-to-HTTP downgrade attempts are flagged. The downgrade is reported as a warning; TLS verification remains on unless explicitly disabled. `--max-header-size` optionally limits the size of one response header line/field; aiohttp's defaults apply when unset. `--omit-field response-headers` avoids storing even the selected values.

Transport diagnostics distinguish `dns_error`, `connection_error`, `tls_error`, and `timeout`; HTTP error statuses remain HTTP responses. TLS certificate verification is enabled by default, and certificate failures are not retried. `--check-cert-expiry` is off by default; when enabled, only the peer certificate's public expiry timestamp and days remaining are captured, with a configurable `--cert-warning-days` threshold. If the peer expiry cannot be read, the result carries an explicit “metadata unavailable” warning. No private key or certificate-chain material is exported. Do not use `--no-verify-tls` to work around certificate failures in production.

## Expected status policies and scan comparisons

Use `--expect-status 200-299` (repeatable) to mark received HTTP results expected or unexpected. `--fail-on-unexpected` makes unexpected results fail automation; `--fail-on-status` and `--fail-on-status-class` provide direct status-based conditions. A network error has no HTTP status and is not classified as expected/unexpected; it still causes the ordinary request-error exit code.

TOML may define a global fallback and host/path-specific expectations:

```toml
[status_policy]
default = ["200-299"]

[[status_policy.rules]]
host = "api.example.test"
path = "/health*"
statuses = ["200", "204"]
```

For a URL matching multiple rules, precedence is host+path, then host-only, then path-only, then an unscoped rule; within a level the more literal/specific pattern wins, and a later rule wins an otherwise equal tie. The global default/CLI `--expect-status` is used when no rule matches. An explicitly supplied CLI fallback replaces the TOML global fallback; matching TOML host/path rules continue to apply.

Compare a new scan with a previous result array (`--json-output`) or report envelope (`--report-json`):

```bash
http-status-mapper --input approved-urls.txt \
  --compare reports/previous-report.json \
  --report-json reports/current-report.json \
  --comparison-json reports/changes.json \
  --comparison-csv reports/changes.csv
```

Comparison reports count added and removed URLs, status changes, new errors, and recoveries. Matching uses each record's `original_url`; host case/IDNs/trailing dots and default ports are canonicalized, an empty path is treated as `/`, and fragments are ignored. Path and query are otherwise preserved as-is. This comparison identity is independent of scan normalization flags. Duplicate URLs are paired in input order, so retain duplicates in both reports if that distinction matters. Comparisons require previous JSON records with `original_url` and valid `status_code` values.

## Automation, notifications, report metadata, and retention

`--jsonl-output PATH` writes one `{"type":"result", ...}` line for each row and a final `{"type":"summary", "summary": ..., "metadata": ...}` line. Rows are staged as requests finish and the completed file is atomically published; the JSONL file is a separate artifact from human-readable terminal output. For scheduled jobs, use `--quiet --plain-text --hide-url-results --compact-summary` so ordinary progress and per-URL rows do not clutter logs. The JSONL file still contains the redacted result records. Status policies can make the process exit nonzero for expected failures.

Ready-to-adapt examples are in `examples/run-scheduled.sh`, `examples/cron/README.md`, and `examples/systemd/`. Update the service account, working directory, input file, config path, and output permissions before scheduling. Always configure an authorized scope and rate for your environment. A typical cron entry is documented in the cron example; the systemd timer is persistent across downtime.

`--webhook` sends one POST after the scan with an allowlisted summary: counts, timing percentiles, run ID/version/timestamps, and optional project label. By default it includes no URL rows, host groups, request headers, response headers, or webhook destination. Redirects are not followed and `--webhook-timeout` defaults to five seconds. A delivery failure is reported and returns a nonzero exit status, but already-created scan outputs/checkpoints remain intact. Webhook delivery is opt-in.

Each scan run receives a unique ID, tool version, UTC start/finish timestamps, duration, optional project/change label, and a redacted effective-settings summary. `--report-json`, HTML, Markdown, and JSONL carry completion state (`complete`, `interrupted`, and `duration_exceeded`); CSV and standalone JSON remain result-row-only formats. Every completed CSV/JSON/JSONL/HTML/Markdown/comparison/trend/exporter report receives an adjacent SHA-256 sidecar named `<report>.sha256`. The standalone JSON result array remains a lightweight result-only format.

All output locations are explicit paths: relative paths are resolved from the current working directory, not a hidden global report store. `--omit-field` can suppress final/normalized URLs, selected response headers, HTTP version, warnings, certificate details, redirect hops, or timing breakdowns in saved result rows. It does not suppress status, total response time, original URL, or error fields needed to identify outcomes. `--column` can still omit any field from the chosen structured exports. Tokens, cookies, passwords, and authorization-header values are never written to structured logs; custom request-header values and proxy/webhook credentials are not printed. Keep result files private because URLs and server metadata can still be sensitive.

Retention is opt-in. `--retention-days N` only sets an age threshold; it does not delete anything by itself. Deletion requires an explicit `--prune-reports DIR --retention-days N --confirm-prune` invocation. It removes old CSV, JSON, JSONL, HTML files and their `.sha256` sidecars under that directory, but not checkpoint files. Review the directory and backup policy before confirming. No automatic deletion occurs after a scan unless pruning was explicitly configured and confirmed.

The HTML report is keyboard-usable: search is labeled, pagination uses buttons, page updates are announced, tables have captions and header scopes, and status codes/classes and expected/unexpected states are written as text rather than conveyed by color alone. In an interactive TTY, the dashboard updates in place with completed/total counts, in-flight HTTP requests, status/error counts, recent request rate, and elapsed time; it does not show individual URLs. Non-interactive terminals get simple progress lines instead. `--plain-text` removes color/banner; `--hide-url-results` suppresses individual URL rows in simple output, and `--compact-summary` prints a copyable one-line summary.

## Large scans, graceful shutdown, and local-only development

Text/CSV sources are parsed incrementally, but validated entries and duplicate keys are held in memory so scope preview, deduplication, ordering, comparisons, and resume can work. The default input cap is one million entries; `--max-urls` truncates the work list but does not avoid parsing/validating the source first. CLI CSV and JSONL result rows are written incrementally to same-directory temporary files and atomically published when finished. This reduces final-write buffering, but scan results are still retained for summary/policy/report work. Pretty JSON, report envelopes, comparisons, HTML, checkpoints, sorting, and deduplication require additional memory or disk; checkpoints rewrite the cumulative set, and HTML embeds all result data even though only one page is rendered in the DOM. Large reports need free space for the report, temporary atomic file, and checksum sidecar. A clear insufficient-space/quota error is reported and temporary output is discarded; completed in-memory/checkpoint results are kept where possible.

Ctrl+C cancels outstanding requests gracefully, finalizes completed output/checkpoints, and exits with code 130. Python 3.10 uses a compatibility signal handler for the task-cancellation behavior built into newer `asyncio` runners. On restart, `--resume` validates input and request settings, skips checkpointed results, and retries unfinished URLs. A periodic checkpoint can still require repeating up to `--checkpoint-every - 1` completed URLs after an abrupt termination between saves. `--max-duration` similarly preserves completed work and exits with code 124.

Development and benchmark tooling is local-only. The test suite uses in-process HTTP/TLS fixtures and tests malformed redirects, TLS verification, throttling, cancellation, checkpoint recovery, and redaction without third-party targets. `examples/sample_report.json` is a synthetic report for schema/documentation checks. A reproducible local HTTP benchmark is available with:

```bash
python examples/benchmark_local.py --urls 1000 --concurrency 20
```

The benchmark binds only to loopback, generates in-memory mock responses, and prints its parameters and throughput. It is a smoke benchmark, not a cross-machine performance guarantee.

## CSV and JSON output schema

CSV and JSON result records share a stable default set of fields; `--column` may project any unique ordered subset in CSV/JSON/JSONL/report JSON. JSON arrays, report JSON, and HTML preserve input order; the streaming CSV writer emits rows as requests finish (invalid and restored checkpoint rows first), so use `input_line` to sort/reconstruct the original order. Invalid input rows are included. An unfinished valid request has no result row; on a duration limit or interruption, completed requests and invalid rows are still exported. Use the metadata-bearing report JSON or JSONL format to persist the run's incomplete state. `response_headers` is an empty object/cell unless selected headers were requested. Fields disabled by `--omit-field` retain their schema column/key but have no captured value.

`--report-json` has schema version `1`: `{ "schema_version": 1, "metadata": { ... }, "summary": { ... }, "results": [ ... ] }`. The `metadata.result_fields` array records the selected result projection; each row must match it. `http_status_mapper.report_schema.load_report()` validates these local files and still accepts legacy JSON result arrays for backward compatibility. The standalone `--json-output` array has no envelope/schema version.

| Field | Meaning |
|---|---|
| `input_line` | One-based source line/record location. Use this to restore input ordering in streaming CSV/JSONL files. |
| `original_url` | Candidate URL with userinfo and likely sensitive query/fragment values redacted; invalid surrounding whitespace is preserved. |
| `status_code` | HTTP status integer, or null/empty if no response was received. HTTP 404/503 remains an HTTP result, not a transport error. |
| `response_time_ms` | Total URL-processing time in milliseconds; null when no request was made (for example, invalid input). |
| `final_url` | Final response URL, redacted, or null if none is available. |
| `redirect_count` | Redirect hops followed for the final attempt. |
| `error_type` | `invalid_url`, `scope_error`, `timeout`, `dns_error`, `connection_error`, `tls_error`, `network_error`, `redirect_error`, `internal_error`, or `host_stopped`; null for ordinary HTTP responses. A redirect error preserves the received 3xx status. |
| `error` | Redacted validation/request diagnostic; normally null for an HTTP response, but populated for a rejected/malformed redirect. |
| `response_headers` | Selected response headers as a JSON object (CSV stores this as JSON text); empty unless requested. |
| `normalized_url` | Redacted normalized request URL when normalization is enabled; otherwise null. |
| `request_method` | Method used for the final response (may be GET after an enabled HEAD fallback). |
| `http_version` | Negotiated response protocol version when available, for example `HTTP/1.1`. |
| `warnings` | Non-fatal redirect/certificate warnings as a JSON array (CSV stores JSON text). |
| `certificate_expires_at` | UTC public certificate expiry, only when `--check-cert-expiry` is enabled and available. |
| `certificate_days_remaining` | Whole days to public certificate expiry, when captured. |
| `expected` | `true`, `false`, or null if no expected-status policy applies or no HTTP response was received. |
| `redirect_hops` | Optional array of observed redirect hops: redacted `source_url`, `status_code`, redacted `destination_url`, `cross_host`, and `loop_detected`; empty unless `--record-redirect-hops` is enabled. |
| `dns_time_ms` | Resolver span for the final HTTP hop/attempt when observed; null when disabled or unavailable. |
| `connection_time_ms` | aiohttp connection-creation/setup span for the final HTTP hop/attempt; may overlap DNS and TLS. |
| `tls_time_ms` | Isolated TLS handshake duration; null because the current aiohttp trace API does not expose a supported separate measurement. |
| `time_to_first_byte_ms` | Final-hop request start until response headers are available; null when disabled or unavailable. |

CSV example:

```csv
input_line,original_url,status_code,response_time_ms,final_url,redirect_count,error_type,error,response_headers,normalized_url,request_method,http_version,warnings,certificate_expires_at,certificate_days_remaining,expected,redirect_hops,dns_time_ms,connection_time_ms,tls_time_ms,time_to_first_byte_ms
2,https://example.test/health,200,103.214,https://example.test/health,0,,,,,GET,HTTP/1.1,,,,True,,1.2,4.8,,21.5
```

## Checkpointing, resume, and duration limits

Example:

```bash
http-status-mapper --input urls.txt --checkpoint reports/scan.checkpoint.json \
  --checkpoint-every 10 --max-duration 600 --json-output reports/partial.json

# Resume the same input with the same request-affecting settings:
http-status-mapper --input urls.txt --checkpoint reports/scan.checkpoint.json \
  --checkpoint-every 10 --max-duration 900 --resume --json-output reports/final.json
```

A checkpoint is atomically rewritten every N newly completed valid URLs and once at the end. `--resume` skips recorded completed URLs and rescans unfinished ones. The input fingerprint and request settings must match; changing URL contents/order, deduplication, input format/column, concurrency, rates, headers, proxy, TLS, retry/redirect, selected response headers, or other scan settings requires starting a new checkpoint. The maximum duration, output paths, display filters, and log verbosity can change when resuming. Checkpoint results are cumulative; up to N−1 newly completed requests may need to be repeated after abrupt process termination between saves.

`--max-duration` stops outstanding workers at the limit, exports completed results, saves the checkpoint when configured, and exits with code `124`. `--max-urls` caps the scan list but does not act as a memory bound on reading a large file.

## Errors and exit codes

A received HTTP response has a status code, even for 4xx/5xx. If a redirect is rejected or the redirect-hop cap is reached, the last received 3xx status is preserved with `error_type=redirect_error`. A timeout, connection/TLS failure, invalid URL, or adaptive host stop has an `error_type` and no final HTTP status. TLS certificate errors are not automatically retried. The 429/503 adaptive policy controls future requests; already in-flight requests may finish.

- **0** — Scan/check/dry-run completed without invalid URL, request, or configured status-policy errors. HTTP 4xx/5xx alone does not change the exit code unless a failure policy matches.
- **1** — Input preview contains invalid URLs, a scan has request errors, or `--fail-on-status`, `--fail-on-status-class`, or `--fail-on-unexpected` matches.
- **2** — Invalid command-line/configuration usage, unreadable/malformed input, checkpoint mismatch, output/checkpoint failure, comparison failure, or webhook delivery failure.
- **124** — Maximum scan duration reached; partial results were kept where possible.
- **130** — Interrupted with Ctrl+C; completed results are kept where possible.

## Troubleshooting DNS, proxy, TLS, and timeouts

- **`dns_error`:** Confirm the hostname is spelled correctly and its IDN is valid, then check name resolution from the same machine/container and network namespace as the scan. Try a single authorized URL with `--check-input` first. A Unicode hostname that is rejected by strict IDNA2008 should be corrected in the source rather than transliterated by guesswork.
- **`connection_error` or repeated host pauses:** Verify the target host/port is reachable and that a firewall or egress policy permits it. A connection-failure pause/stop is protective; inspect the error and authorization/scope before lowering `--connection-failure-threshold` or disabling host protection.
- **Proxy behavior:** Environment variables such as `HTTP_PROXY` are not used implicitly. If an authorized network requires a proxy, configure `--proxy http://proxy.example:8080` (or a trusted config file). Validate proxy DNS/reachability separately. Avoid putting credentials in shell history; proxy URL credentials are not echoed but remain sensitive local configuration.
- **`tls_error`:** Keep verification enabled. Check the system clock, hostname/SAN match, certificate validity, installed trust roots, and whether the server sends a complete certificate chain. `--no-verify-tls` is only for a controlled diagnostic, never a production workaround.
- **`timeout`:** The timeout applies to each HTTP hop, not the entire scan. Confirm server responsiveness and network latency; only then consider a larger `--timeout`. Retries/backoff and redirects extend total processing time. Use `--max-duration` for a run-wide bound and review partial-run metadata/checkpoints after code `124` or `130`.
- **Unexpected status or redirect:** HTTP 4xx/5xx is a response, not a DNS/TLS failure. Inspect `status_code`, `final_url`, `redirect_hops`, and `warnings`; scope rejection and loops preserve the last observed 3xx status.

## Performance tradeoffs

Start with the conservative `gentle` profile on unfamiliar authorized targets. Increasing concurrency/rates can raise load on both the target and scanner; use per-host caps and optional pauses, and stop if the owner reports impact. Retries and redirects each consume request-rate budget. `--record-redirect-hops` and `--record-timings` add per-result fields; detailed HTML, pretty JSON, trend reports, checkpoints, deduplication, and result retention consume memory/disk. For large inputs prefer incremental CSV/JSONL, select only needed columns, use bounded `--max-urls`, and ensure room for atomic temporary files and checksums. DNS/connection/TTFB numbers describe instrumented spans, not a universal server-latency benchmark.

## Limitations

- The tool performs HTTP status mapping (GET by default, optional HEAD), not page-content inspection or application security testing. It does not read response bodies.
- DNS, network conditions, certificate configuration, remote server behavior, and rate limits affect outcomes. A successful status code is not proof that a URL is authorized or safe to test.
- A configured timeout applies to each individual HTTP hop. Retries and redirects can make total URL processing longer; use `--max-duration` to bound the overall scan.
- `--max-urls` limits scheduled work after parsing/validating the input; use an appropriately sized source file when memory is a concern. CSV/JSONL reduce write buffering but the scan still retains results for summaries and reports. HTML embeds all result data despite page-sized rendering, so prefer CSV/JSONL for very large lists.
- Checkpoints atomically rewrite the cumulative completed-result set; a smaller `--checkpoint-every` saves less repeat work but increases disk I/O.
- Use conservative settings and stop if a system owner requests it. Never bypass access controls, authentication, rate limits, or anti-bot protections.

## Project and contribution

- Version: `1.2.0` (`--version`); release notes: [`CHANGELOG.md`](CHANGELOG.md).
- License: [MIT](LICENSE).
- Contribution guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md).
- CI tests and linting run locally against fixtures only; the workflow never performs external scans.

## Author

- GitHub: [mrdineshpathro](https://github.com/mrdineshpathro)
- Instagram: [@mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
- Support: [Buy Me a Coffee](https://buymeacoffee.com/mrdineshpathro)
