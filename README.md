# ARGUS

Modular multi-agent security scanner for code, secrets and configurations
(CLI + HTTP API), built around a deterministic core and an LLM verifier agent
that filters out false positives.

> Status: **Stage 4 — LLM agent loop**: deterministic core (collector, secrets,
> configs, JSON/Markdown reports, `argus` CLI) plus an opt-in Logic Auditor →
> Verifier agent loop. The HTTP API comes in a later stage.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Usage

```bash
# Scan a directory; writes reports/<name>.argus.json and reports/<name>.argus.md
argus scan path/to/repo

# Markdown only, custom location, fail CI only on critical findings
argus scan . --format markdown --md-out out/report.md --fail-on critical

# Custom limits / rules
argus scan . --limits config/limits.yaml --rules config/rules.yaml
```

| Exit code | Meaning |
|---|---|
| 0 | scan finished, nothing at or above `--fail-on` (default `high`) |
| 1 | findings at or above `--fail-on` |
| 2 | usage or configuration error (flags, path, limits/rules YAML, LLM setup) |
| 3 | scan or report-writing failure |

Secrets are masked in findings, re-sanitised in the report model and verified
again in the rendered JSON/Markdown; if anything secret-like survives, no
report is written. Reports are written atomically with mode `0600`.

## LLM agents (opt-in)

```bash
pip install -e ".[llm]"
ant auth login            # or: export ANTHROPIC_API_KEY=...
argus scan path/to/repo --llm
```

```
source files ─► chunker ─► Logic Auditor ─► Verifier ─► report
               (secret-masked,   (candidates,      (confirmed → verified=True,
                line-numbered,    strict JSON,      rejected/uncertain → dropped)
                ≤ max_chunk_chars) lines checked)
```

- **Off by default.** Without `--llm` the scan is deterministic and makes no network calls.
- **Secrets never leave the machine:** code is masked by the secret rules before it is chunked.
- **Laptop/budget safe:** at most `max_concurrent_llm_requests` calls in flight,
  `max_llm_chunks` chunks per scan, per-call timeout, bounded retries with backoff.
- **Fail closed on bad output:** answers must be strict JSON; line numbers outside the
  chunk are dropped; the snippet always comes from the real code, not from the model.
- Model and effort: `ARGUS_LLM_MODEL` (default `claude-opus-5-5`), `ARGUS_LLM_EFFORT`
  (default `medium`), `ARGUS_LLM_TIMEOUT` (seconds). Tests use a fake provider and run offline.

## Safety limits

All limits live in [`config/limits.yaml`](config/limits.yaml) (overridable via
`ARGUS_LIMITS_PATH`). Missing keys fall back to safe defaults; invalid or
out-of-range values abort the run instead of being silently accepted.

| Limit | Default |
|---|---|
| `max_file_bytes` | 524288 (512 KB) |
| `max_depth` | 20 |
| `max_files` | 2000 |
| `max_concurrent_llm_requests` | 2 |
| `max_chunk_chars` | 4000 |
| `max_llm_chunks` | 200 |

The collector never follows symlinks, opens only regular files, and reads at
most 8 KB per file to detect binaries.
