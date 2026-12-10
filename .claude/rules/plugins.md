---
paths:
  - "src/osint/plugins/**"
  - "plugins_local/**"
  - "src/osint/core/plugins.py"
---

## Plugins

- **Base classes** are in `core/plugins.py`:

  | Base class | Key method or attribute |
  |---|---|
  | `Collector` | `collect` + `params_schema` |
  | `Extractor` | `handles` + `extract` |
  | `Enricher` | `entity_types` + `enrich` |
  | `Analyzer` | |
  | `Exporter` | |
  | `StorageBackend` | |
  | `LLMProvider` | |
  | `CaptureHandler` | |
  | `Timestamper` | |

- **Registration:** built-ins are registered through the `osint.plugins` entry points in
  `pyproject.toml`. Drop-in plugins are any `*.py` in `plugins_local/`.
- **Rules:**
  - Plugins only touch the world through `PluginContext` (`ctx.http`, `ctx.browser`,
    `ctx.llm`, `ctx.session()`, `ctx.raw_store`), so network policy, proxies, the
    blocklist and provenance are enforced in one place.
  - Never open your own httpx client or DB connection in a plugin.
  - `params_schema` (Pydantic) is also what the GUI turns into a form, so give fields
    descriptions and defaults.
- **Built-ins:**

  | Kind | Plugins |
  |---|---|
  | collectors | searxng, web, rss, telegram_public (`t.me/s` preview), paste, wayback (CDX read-only), gdelt, youtube (yt-dlp), echo (tests) |
  | extractors | llm, gliner (optional) |
  | enrichers | rdap, geocode, btc, sanctions |
  | exporters | stix, ftm, gexf |
