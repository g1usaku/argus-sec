# ARGUS

**ARGUS** is a modular, multi-agent security scanner for source code, secrets and
configuration files, usable as a CLI and as a local HTTP API. A deterministic core
finds secrets and dangerous settings; an optional LLM loop (Logic Auditor → Verifier)
looks for logic vulnerabilities and filters its own false positives. Everything is
built to run safely on an ordinary laptop.

> Status: **Stage 5 — complete**: collector, deterministic scanners, reports, CLI,
> LLM agent loop and HTTP API, covered by an offline test suite (Python 3.11+).

## Architecture

```
              ┌──────────────┐     ┌──────────────┐
   argus scan │   cli.py     │     │   api.py     │ POST /scans
              └──────┬───────┘     └──────┬───────┘
                     └────────┬───────────┘
                        pipeline.run_scan
                              │
                    ┌─────────▼─────────┐
                    │   collector.py    │  limits, ignore lists, no symlinks,
                    │ File Collector &  │  binary sniffing, size/depth/count caps
                    │      Filter       │
                    └─────────┬─────────┘
             ┌────────────────┼──────────────────────────┐
   ┌─────────▼─────────┐ ┌────▼──────────────┐  ┌────────▼────────┐  (only with --llm /
   │ deterministic/    │ │ deterministic/    │  │   chunker.py    │   "llm": true)
   │ secrets.py        │ │ configs.py        │  │ masked, line-   │
   │ rules + entropy + │ │ key/value parser  │  │ numbered chunks │
   │ masking           │ │ for .env/YAML/... │  └────────┬────────┘
   └─────────┬─────────┘ └────┬──────────────┘  ┌────────▼────────┐
             │                │                 │ agents/auditor  │ candidates
             │                │                 └────────┬────────┘
             │                │                 ┌────────▼────────┐
             │                │                 │ agents/verifier │ confirm / reject
             │                │                 └────────┬────────┘
             └────────────────┼──────────────────────────┘
                    ┌─────────▼─────────┐
                    │   reporter.py     │  sanitise → render JSON/Markdown →
                    │ Report Generator  │  verify no secrets → atomic write
                    └───────────────────┘
```

| Module | Responsibility |
|---|---|
| `models.py` | Pydantic models: `ScanLimits`, `FileItem`, `SkippedFile`, `Finding`, `ScanReport` |
| `collector.py` | Safe directory walk; returns collected files and skipped files with reasons |
| `deterministic/rules.py` | Loads and validates `config/rules.yaml` (fail closed) |
| `deterministic/secrets.py` | Secret detection (provider patterns, generic assignments, PEM), entropy and placeholder filters, masking |
| `deterministic/configs.py` | Dangerous settings: debug, `0.0.0.0` binds, CORS `*`, disabled TLS verification, insecure cookies |
| `chunker.py` | Splits source code into secret-masked `CodeChunk`s with exact line numbers |
| `agents/client.py` | Provider-agnostic LLM client: concurrency cap, timeouts, retries, strict JSON |
| `agents/anthropic_provider.py` | Claude provider (optional `[llm]` extra) |
| `agents/auditor.py` | Logic Auditor: candidate logic vulnerabilities per chunk |
| `agents/verifier.py` | Verifier: confirms or rejects every candidate |
| `reporter.py` | `ScanReport` + stats, JSON/Markdown rendering, two-pass secret sanitisation, safe file writes |
| `pipeline.py` | `run_scan` / `run_scan_async`: the single end-to-end path for CLI and API |
| `cli.py` | `argus scan` |
| `api.py` | FastAPI app: `GET /health`, `POST /scans` |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # core + test tools (pytest, FastAPI test client)
pytest                           # offline: no API key, no network
```

Optional extras: `.[llm]` for the Claude-backed agents, `.[api]` for the HTTP server.

## CLI

```bash
# Deterministic scan; writes reports/<name>.argus.json and reports/<name>.argus.md
argus scan path/to/repo

# Markdown only, custom location, fail CI only on critical findings
argus scan . --format markdown --md-out out/report.md --fail-on critical

# Custom limits / rules
argus scan . --limits config/limits.yaml --rules config/rules.yaml

# Add the LLM agent loop (needs .[llm] and credentials: `ant auth login` or ANTHROPIC_API_KEY)
argus scan path/to/repo --llm
```

| Exit code | Meaning |
|---|---|
| 0 | scan finished, nothing at or above `--fail-on` (default `high`) |
| 1 | findings at or above `--fail-on` |
| 2 | usage or configuration error (flags, path, limits/rules YAML, LLM setup) |
| 3 | scan or report-writing failure |

## HTTP API

```bash
pip install -e ".[api]"
ARGUS_API_ALLOWED_ROOTS=$HOME/code argus-api      # http://127.0.0.1:8000, docs at /docs

curl -s localhost:8000/health
curl -s -X POST localhost:8000/scans -H 'content-type: application/json' \
     -d '{"path": "'$HOME'/code/my-repo", "format": "json"}'
```

`POST /scans` body: `path` (required), `format` (`json` | `markdown` | `both`, default
`json`), `llm` (default `false`), `limits` (optional `max_files`, `max_file_bytes`,
`max_depth`, `max_llm_chunks`, each at most the server's own limit). The response
holds a `summary` plus the sanitised `report` and/or `markdown`.

| Status | When |
|---|---|
| 200 | scan finished (findings are data, not errors) |
| 400 | path is not a directory, or a limit exceeds the server's limit |
| 403 | path outside `ARGUS_API_ALLOWED_ROOTS` (symlinks resolved first), or LLM mode disabled on the server |
| 404 | path does not exist |
| 422 | malformed request (submitted values are never echoed back) |
| 429 | another scan is running |
| 503 | LLM requested but the provider is not configured |
| 500 | unexpected error (generic message, no internals) |

The API binds to `127.0.0.1`, reports only the scanned directory's name (no
absolute server paths), and serves LLM scans only when `ARGUS_API_ENABLE_LLM=1`
**and** the request sets `"llm": true`.

## Keeping false positives down

1. **Deterministic first.** Precise provider patterns run before generic ones; overlapping matches collapse into one finding.
2. **Filters.** Placeholder markers (`example`, `changeme`, `your_`, …), references (`${VAR}`, `{{ var }}`, `os.environ`), a Shannon-entropy threshold for generic rules, and unquoted values accepted only in `.env`/YAML/INI.
3. **Masking everywhere.** Secrets are masked in findings, in the code sent to the LLM, and again in rendered reports. If anything secret-like survives, the report is not written.
4. **Logic Auditor.** Strict JSON only; line numbers must lie inside the chunk; the snippet comes from the real code, not from the model.
5. **Verifier.** An independent second pass per candidate: `confirmed` → `verified=True` (severity may be adjusted), `rejected` / `uncertain` → dropped. If the Verifier call fails, the finding stays with `verified=False` and a note, so an outage never hides a real issue.

## Safety limits (laptop-friendly)

All limits live in [`config/limits.yaml`](config/limits.yaml) (`ARGUS_LIMITS_PATH`).
Missing keys fall back to safe defaults; invalid or out-of-range values abort the run.

| Limit | Default | Purpose |
|---|---|---|
| `max_file_bytes` | 524288 (512 KB) | larger files are skipped |
| `max_depth` | 20 | deeper directories are not walked |
| `max_files` | 2000 | files collected per scan |
| `max_concurrent_llm_requests` | 2 | LLM calls in flight |
| `max_chunk_chars` | 4000 | characters per code chunk |
| `max_llm_chunks` | 200 | chunks sent to the LLM per scan (token budget) |

The collector never follows symlinks, opens only regular files, and reads at most
8 KB per file to detect binaries. Lines longer than 1000 characters are not
regex-matched (ReDoS guard). LLM mode is off by default everywhere.

## Configuration

See [`.env.example`](.env.example) for every environment variable (config paths,
LLM model/effort/timeout, API host/port/allowed roots/LLM switch/concurrency).
Rules for secrets and configs live in [`config/rules.yaml`](config/rules.yaml).

## Tests

```bash
pytest                    # whole suite, offline
pytest tests/test_api.py  # one area
```

The LLM is replaced by a scripted fake provider (`tests/fakes.py`),
and provider-shaped test tokens are generated at runtime, so no real-looking key is
committed. Fixtures: `tests/fixtures/clean_app` (must stay finding-free) and
`tests/fixtures/vulnerable_app` (known secrets, unsafe configs and a logic bug).

## License

MIT
