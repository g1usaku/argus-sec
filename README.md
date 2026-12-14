# ARGUS

Modular multi-agent security scanner for code, secrets and configurations
(CLI + HTTP API), built around a deterministic core and an LLM verifier agent
that filters out false positives.

> Status: **Stage 2 — deterministic scanners** (safe file collector, secret detection with masking, dangerous-config checks; rules in `config/rules.yaml`, overridable via `ARGUS_RULES_PATH`).

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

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
