# ARGUS

**ARGUS** is a modular, multi-agent security scanner for source code, secrets and
configuration files, usable as a CLI and as a local HTTP API. A deterministic core
finds secrets and dangerous settings; an optional LLM loop (Logic Auditor → Verifier)
looks for logic vulnerabilities and filters its own false positives. Everything is
built to run safely on an ordinary laptop.

> Status: **Stage 6 — complete**: collector, deterministic scanners, reports, CLI,
> LLM agent loop, HTTP API and local web panel, covered by an offline test suite (Python 3.11+).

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
| `api/__init__.py` | FastAPI app: `GET /health`, `POST /scans` |
| `api/roots_manager.py` | Allowed roots: `ARGUS_API_ALLOWED_ROOTS` + the user's folders from `~/.argus/state.json` (atomic writes), system entry points (home, Desktop, Downloads, Documents, drives) |
| `api/paths.py` | Shared path validation (`..`/symlink escapes, roots containment) for scans, browsing and roots |
| `api/browse.py` | Live directory listing for the explorer (no cache) |
| `api/llm.py` | LLM switch for the panel (`GET`/`PATCH /api/v1/llm`): live on/off, API key save/clear, migration of old plaintext keys |
| `api/secret_store.py` | API key storage: `keyring` (Credential Manager / Keychain / Secret Service), Windows DPAPI fallback, clear error otherwise |
| `api/guards.py` | Shared guards for panel endpoints (UI enabled, loopback, `X-Argus-Client`, same origin) |
| `api/folders.py` | Panel endpoints `/api/v1/roots`, `/api/v1/roots/suggestions`, `/api/v1/browse`, `/api/v1/settings` |
| `scan_warnings.py` | `ScanWarning`s built from report stats when limits cut a run short (API `warnings`, CLI stderr, panel) |
| `profile.py` | Per-user profile directory (`ARGUS_STATE_DIR` or `~/.argus`) |
| `redblue/schemas.py` | Contracts: `AttackHypothesis`, `PatchProposal`, `AuditVerdict`, `AgentRunReport` |
| `redblue/red.py` | Red Agent: hypotheses from scanner findings, code heuristics (SQLi, shell, eval, yaml.load, pickle, TLS off, weak hash, role truthiness) and optional LLM auditor |
| `redblue/blue.py` | Blue Agent: minimal template patches (optional LLM edits, constrained to a few lines) as masked diffs |
| `redblue/analyst.py` | Analyst: verdict per hypothesis (memory, test/mock context, optional LLM check, confidence) and patch assessment |
| `redblue/memory.py` | `experience.db` (SQLite) in the user profile: user verdicts, analyst history, patch outcomes; no code, no secrets |
| `redblue/pipeline.py` | `run_agents`: collect -> scanners -> Red -> Blue -> Analyst, secret check on the result |
| `patches/` | Masked unified diffs, line edits with rebase, `PatchService` (preview / apply / revert with path re-validation, backups, atomic writes) |
| `integrations/shannon.py` | Optional SHANNON adapter: status, manual local-only runs, never installs or auto-starts |
| `api/agents.py`, `api/shannon.py` | Panel endpoints for agents, patches, experience and SHANNON |
| `web/` | Local web panel for `argus-api`: routes and static whitelist (`routes.py`), Host/loopback guards and CSP (`security.py`), plain HTML/CSS/ES modules (`static/`) |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # core + test tools (pytest, FastAPI test client)
pytest                           # offline: no API key, no network
```

Optional extras: `.[llm]` for the Claude-backed agents, `.[api]` for the HTTP server.
To run the web UI, follow [Running the web UI](#running-the-web-ui) below.

## Running the web UI

Step by step, from a fresh clone (or an unpacked ZIP) to a scan in the browser.
You need Python 3.11 or newer.

### 1. Create a virtual environment and install

**Windows (PowerShell)**, from the project folder:

```powershell
py -3 -m venv .venv                  # or: python -m venv .venv
.\.venv\Scripts\Activate.ps1
# If activation is blocked ("running scripts is disabled"), allow it for this window only:
#   Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
python -m pip install --upgrade pip
pip install -e ".[api]"              # web UI + HTTP API
# Optional, to use the LLM agents (Logic Auditor / Verifier) as well:
pip install -e ".[api,llm]"
```

**macOS / Linux**:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[api]"              # web UI + HTTP API
# Optional, to use the LLM agents (Logic Auditor / Verifier) as well:
pip install -e ".[api,llm]"
```

`.[api]` brings FastAPI, Uvicorn and `keyring`; `.[llm]` adds the Anthropic SDK. The
deterministic scan, the Red / Blue / Analyst agents and patch previews work without `.[llm]`.

### 2. Set the environment variables and start the server

**Windows (PowerShell)**:

```powershell
$env:ARGUS_API_ENABLE_UI = "1"
$env:ARGUS_API_ALLOWED_ROOTS = "C:\Users\$env:USERNAME"
argus-api
```

**macOS / Linux**:

```bash
export ARGUS_API_ENABLE_UI="1"
export ARGUS_API_ALLOWED_ROOTS="$HOME"
argus-api
```

`argus-api` prints `argus-api: web panel at http://127.0.0.1:8000/ui/ (local access only)`
and keeps running in that window; stop it with `Ctrl+C`. The variables apply to that
terminal session only, so set them again in a new window.

What the variables do (as implemented in `src/argus/api/__init__.py`):

| Variable | Default | Notes |
|---|---|---|
| `ARGUS_API_ENABLE_UI` | `1` | The panel is already on by default; setting `"1"` just makes it explicit. `0` serves the API only. |
| `ARGUS_API_ALLOWED_ROOTS` | the folder you started `argus-api` from | Folders the server may scan. Several are separated by `;` on Windows and `:` on macOS/Linux. Optional: you can also allow folders later in the panel itself, and both lists are merged. |
| `ARGUS_API_PORT` | `8000` | Change it if port 8000 is busy, then open that port instead. |
| `ARGUS_API_HOST` | `127.0.0.1` | Keep the loopback default; the panel answers local clients only. |
| `ARGUS_API_ENABLE_LLM` | `0` | Server-side default for LLM mode; the panel's LLM checkbox overrides it (see below). |

### 3. Use the panel

1. **Open** <http://127.0.0.1:8000/ui/> in your browser. The status bar shows whether the
   server is up and its version.
2. **Choose the language**: the `EN | RU` pill in the top-right corner switches the whole
   interface between English and Russian instantly, without a reload. English is the
   default; the choice is saved in the browser's `localStorage` under `argus_lang`, so the
   panel opens in the same language next time.
3. **Authorize a folder**: under *Folders to scan*, folders from `ARGUS_API_ALLOWED_ROOTS`
   are already listed (marked *server*). To add another one, press *+ Allow access to a
   folder* and pick the home folder, Desktop, Downloads, Documents or a drive, or type a
   path and press *Allow access*. ARGUS can open and scan only these folders and their
   subfolders; your list is saved in `~/.argus/state.json`, not in the repository.
4. **Pick the target**: browse in the explorer (breadcrumbs, *↑ Up*, name filter,
   *Hidden folders*, *⟳ Refresh list*) and press *Scan this folder*, or *Select and scan*
   on a row. You can also paste a path into *Folder path on this computer*; it must be
   inside an allowed folder, otherwise the scan is refused with `403`.
5. **Run a scan**: optionally adjust *Filters and exclusions* (*Also exclude* /
   *Scan anyway*), tick *Use LLM agents (Logic Auditor and Verifier)* if you installed
   `.[llm]` and have a key (`ANTHROPIC_API_KEY` in the environment, or saved in the panel),
   then press *Run scan*. Review the summary and the findings (filter by severity,
   category or text) and export the report as JSON or Markdown.
6. **Review diffs and patches**: in the *Red / Blue / Analyst* section press *Run agents*.
   Each hypothesis shows the Analyst's verdict and, where possible, Blue's patch as a
   unified diff. Nothing is written to disk at this stage. Mark findings as *This is a
   real issue* or *False positive* to teach the experience memory.
7. **Apply or roll back**: press *Apply patch* and confirm to change that one file;
   ARGUS re-checks the path, verifies the file has not changed underneath, and keeps a
   backup in `~/.argus/patch_backups/`. *Revert* restores the original from that backup.

Troubleshooting: *Server is unreachable* means `argus-api` is not running (or runs on
another port); `403` on a scan means the folder is outside the allowed roots, so allow it
under *Folders to scan*; `429` means another scan is still running.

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
| 403 | path outside the allowed roots (`ARGUS_API_ALLOWED_ROOTS` + folders allowed in the panel; symlinks resolved first), or LLM mode disabled on the server |
| 404 | path does not exist |
| 422 | malformed request (submitted values are never echoed back) |
| 429 | another scan is running |
| 503 | LLM requested but the provider is not configured |
| 500 | unexpected error (generic message, no internals) |

The API binds to `127.0.0.1`, reports only the scanned directory's name (no
absolute server paths), and serves LLM scans only when `ARGUS_API_ENABLE_LLM=1`
**and** the request sets `"llm": true`.

## Web panel

`argus-api` also serves a small single-page panel (plain HTML/CSS/JS, no Node.js
or bundler needed at runtime):

```bash
pip install -e ".[api]"
argus-api
# open http://127.0.0.1:8000/ui/
```

* **Language**: the `EN | RU` pill in the top-right corner switches every label,
  button, status and error between English and Russian instantly, without a
  reload (form input and results stay). English is the default; the choice is
  kept in the browser's `localStorage` (`argus_lang`). All strings live in the
  `I18N = { en, ru }` dictionary in `static/js/i18n.js`; markup uses
  `data-i18n` / `data-i18n-placeholder` attributes.
* **Folder access** («Папки для проверки»): on first start the panel asks
  «Разрешить доступ к папкам компьютера» and offers one-click access to the home
  folder, Desktop, Downloads, Documents and local drives (`C:\`, `D:\`, … on
  Windows), or any folder you type. No restart and no `ARGUS_API_ALLOWED_ROOTS`
  in PowerShell needed; the server variable still works and is merged in.
* **Explorer**: after access is granted, click through folders (breadcrumbs,
  «Наверх», name filter, hidden folders toggle) and press «Сканировать эту папку»
  or «Выбрать и сканировать» on a row. Every listing is read from disk at request
  time, so a project you just downloaded or unpacked appears after «Обновить
  список» or simply when you come back to the tab.
* **LLM switch**: the checkbox «Использовать LLM-агентов» turns Logic Auditor
  and Verifier on or off for the next scans right away, no restart and no
  `ARGUS_API_ENABLE_LLM=1` needed. If no key is found in the environment
  (`ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN`), a password field lets you save
  one to the OS secret store (and clear it again).
* **Status bar**: server availability, ARGUS version, whether LLM mode is allowed.
* **Scan**: the folder picked in the explorer (or a pasted path), optionally enable LLM (only possible when the server sets
  `ARGUS_API_ENABLE_LLM=1`; costs tokens), press «Запустить скан». API errors
  (`403`, `404`, `422`, `429`, `503`, lost connection) are shown as readable messages.
* **Summary**: counts by severity and category, verified vs. unverified findings,
  collected/skipped files.
* **Findings**: filter by severity and category, search by text or path; each card
  shows file:line, rule, verification status, masked snippet/secret and the fix.
* **Export**: download the received report as JSON or Markdown; the file is built
  in the browser, nothing is written on the server.

Security: the panel is just another client of `POST /scans`, so allowed roots,
limits and the LLM double opt-in apply unchanged. It shows only the already
sanitised API fields, builds the DOM with `textContent` (never `innerHTML`) and is
served with a strict Content-Security-Policy (`script-src 'self'`, no inline code,
no third-party origins). The `/ui/` routes answer loopback clients only, and the
whole API rejects requests whose `Host` header is not trusted, which blocks
DNS-rebinding attacks from other websites open in the browser.

**Where your folder list lives.** Folders you allow and panel preferences are
stored per OS user in `~/.argus/state.json` (`C:\Users\<name>\.argus\state.json`
on Windows), never in the repository: every person gets their own empty file on
first start, `.argus/` and `state.json` are git-ignored, writes are atomic and the
file is private (`0600`) on macOS/Linux. Saved folders that do not exist on this
machine are shown as unavailable and ignored. `ARGUS_STATE_DIR` moves the file
(tests use it so they never touch a real profile).

The folder endpoints answer only when the panel is enabled and only to loopback
clients; changing the list also requires the panel's `X-Argus-Client` header and a
same-origin request, so another website open in the browser cannot grant itself
access. They are hidden from `/docs`:

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/roots` | merged roots (`source`: `server` / `user`, `available`), `needs_setup`, `state_file` |
| `POST /api/v1/roots` `{"path": "..."}` | allow a folder (absolute, existing directory) |
| `DELETE /api/v1/roots?path=...` | revoke a folder you allowed (`409` for server roots) |
| `GET /api/v1/roots/suggestions` | home, Desktop, Downloads, Documents, drives, each with `granted` |
| `GET /api/v1/browse[?path=...]` | no path: the roots; with path: `current_path`, `parent_path`, `breadcrumbs`, sorted `entries` (`name`, `path`, `modified_at`); `403` outside the roots |
| `GET` / `PUT /api/v1/settings` | `last_browse_path`, `show_hidden` |
| `GET /api/v1/llm` | `enabled`, `source` (`env` / `user`), `env_enabled`, `configured_provider`, `provider_installed`, `has_api_key`, `key_source` (`env` / `keyring` / `dpapi`), `key_hint` (last 4 characters), `secure_storage`, `secure_storage_label`, `legacy_key_dropped` |
| `PATCH /api/v1/llm` `{"enabled": true\|false\|null, "api_key": "..."\|null}` | switch LLM mode (`null` = follow `ARGUS_API_ENABLE_LLM`), save or clear the key |

**LLM mode, effective rule** (checked on every scan): with the panel off
(`ARGUS_API_ENABLE_UI=0`) only `ARGUS_API_ENABLE_LLM` counts, as before;
otherwise the user's checkbox choice wins and, if they never touched it,
`ARGUS_API_ENABLE_LLM` decides. A scan still has to ask for `"llm": true`. A key
saved in the panel goes to the OS secret store via `keyring` (Windows Credential
Manager, macOS Keychain, Secret Service on Linux; on Windows without `keyring`,
DPAPI-encrypted `~/.argus/llm_key.dpapi`). `state.json` keeps only metadata
(`has_secret`, `secret_backend`, last four characters). A plaintext key left in
`state.json` by an earlier version is moved to the secret store on start and
deleted from the file (if no secure store exists, it is deleted and the panel
asks you to use `ANTHROPIC_API_KEY`). Where no secure store is available
(headless containers, CI) saving a key returns `503` with that hint. The saved
key takes precedence over the environment and is never sent back.

| Variable | Default | Purpose |
|---|---|---|
| `ARGUS_API_ENABLE_UI` | `1` | `0` turns the panel off (API only) and with it the folder endpoints |
| `ARGUS_STATE_DIR` | `~/.argus` | where the per-user `state.json` is kept |
| `ARGUS_API_TRUSTED_HOSTS` | *(empty)* | extra `Host` names to accept, comma-separated (`127.0.0.1`, `localhost`, `::1` and a specific `ARGUS_API_HOST` are always trusted; `*` disables the check) |

## Red / Blue / Analyst and patches

```bash
argus agents path/to/repo --diffs          # hypotheses, verdicts, patch previews; never writes files
argus scan path/to/repo --exclude "generated/**" --include "dist/config.js"
```

* **Red Agent** turns scanner findings, code heuristics and (with `--llm`) the Logic Auditor into
  `AttackHypothesis` objects with a vector, CWE, masked evidence and confidence.
* **Blue Agent** proposes a minimal `PatchProposal` (unified diff, what it protects, risks). Templates:
  parameterised SQL, secret -> environment variable, `yaml.safe_load`, TLS verification on, debug off,
  secure cookies, explicit admin role. LLM edits (optional) may only touch a few lines near the hypothesis
  and always go to review.
* **Analyst** gives an `AuditVerdict`: your earlier verdict from memory wins, test/fixture/mock/example files
  are discounted, LLM mode adds an independent check, otherwise confidence decides. Patches are accepted
  only if small, still parsing (Python), not LLM-written and the finding is confirmed.
* **Experience memory** is `experience.db` in `ARGUS_STATE_DIR` (`~/.argus`): fingerprints (hash of vector,
  rule, file type and the *masked* line), verdicts and patch outcomes. No code, paths or secrets.

Panel/API: `POST /api/v1/agents/runs` returns previews only. `POST /api/v1/patches/{id}/apply`
with `{"confirm": true}` writes one file after re-checking the folder against the live allowed roots,
refusing `..`, absolute paths and any symlink on the way, comparing the file's SHA-256 with the preview
(edits are re-applied if only other lines changed, otherwise 409), keeping a `0600` backup in
`<profile>/patch_backups/` and replacing the file atomically. `.../revert` restores the backup. All of
these need the panel (`ARGUS_API_ENABLE_UI=1`), a loopback client and the `X-Argus-Client` header.

### Optional: SHANNON

[SHANNON](https://github.com/KeygraphHQ/shannon) actively exploits a *running* web app. ARGUS never
installs, clones, downloads (`npx`) or starts it. To allow manual runs, install it yourself and set
`ARGUS_SHANNON_CMD=/absolute/path/to/shannon` and `ARGUS_SHANNON_ENABLE=1` (Docker must be on `PATH`).
`GET /api/v1/integrations/shannon` explains what is missing; `POST .../runs` needs `confirm: true`, the
acknowledgement phrase, a loopback URL (`localhost`, `127.0.0.1`, `[::1]`) and a repository inside the
allowed roots. Without SHANNON everything else works unchanged.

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
| `max_total_bytes` | 50 MB | total size of collected files per run |
| `max_llm_context_chars` | 400000 | characters of masked code sent to the LLM per run |
| `exclude_globs` / `include_globs` | `*.egg-info` / none | extra exclusions; exceptions that win over name/extension/pattern filters (never over size, binary, symlink or count limits) |

Ignored by default: `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, `dist`, `build`, tool caches
(`.cache`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, ...), binaries, archives, images and media.
Requests can add `"filters": {"exclude": [...], "include": [...]}` and tighten any limit. When limits cut
a run short, `POST /scans` adds a `warnings` list (only then), the CLI prints them to stderr and the panel
shows them above the summary.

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

`tests/test_web.py` covers the panel: static serving and headers, loopback/Host
guards, the panel's API requests, static XSS checks, the JS unit tests
(`node --test tests/js/panel.test.mjs`, skipped without Node.js) and an end-to-end
browser run with Playwright + Chromium (marker `browser`, skipped when
`require('playwright')` fails in Node). `pytest -m browser --panel-screenshot panel.png`
saves a screenshot.

The LLM is replaced by a scripted fake provider (`tests/fakes.py`),
and provider-shaped test tokens are generated at runtime, so no real-looking key is
committed. Fixtures: `tests/fixtures/clean_app` (must stay finding-free) and
`tests/fixtures/vulnerable_app` (known secrets, unsafe configs and a logic bug).

## License

MIT
