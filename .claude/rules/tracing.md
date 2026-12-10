---
paths:
  - "src/osint/llm/**"
  - "tests/test_tracing.py"
---

**Tracing** (`llm/tracing.py`, optional, `uv sync --extra observability`):

- Off by default. `tracing.enabled` in settings, keys in `.env`
  (`OSINT_TRACING__PUBLIC_KEY`, `OSINT_TRACING__SECRET_KEY`).
- Traced: every local-model call (`LocalLLM._chat`, one generation per attempt, grouped
  per queue task by `usage_tag`) and every Claude job (`ClaudeRunner.run`, one generation
  per job with tokens, cache tokens and cost).
- Metadata only unless `tracing.capture_content`; images are never uploaded.
- A non-loopback host is refused unless `tracing.allow_remote`, since it would move
  investigation data off the machine outside the network profile.
- A tracing failure is logged at debug level and never fails the call. Tests replace the
  tracer with a no-op (`tests/conftest.py`).
