# ARGUS

Modular multi-agent security scanner for code, secrets and configurations
(CLI + HTTP API), built around a deterministic core and an LLM verifier agent
that filters out false positives.

> Status: **Stage 3 — end-to-end deterministic scan**: file collector, secret
> detection with masking, dangerous-config checks, JSON/Markdown reports and the
> `argus` CLI. LLM agents and the HTTP API come in later stages.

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
| 2 | usage or configuration error (flags, path, limits/rules YAML) |
| 3 | scan or report-writing failure |

Secrets are masked in findings, re-sanitised in the report model and verified
again in the rendered JSON/Markdown; if anything secret-like survives, no
report is written. Reports are written atomically with mode `0600`.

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

The collector never follows symlinks, opens only regular files, and reads at
most 8 KB per file to detect binaries.
