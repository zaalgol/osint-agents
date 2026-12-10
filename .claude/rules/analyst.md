---
paths:
  - "src/osint/analyst/**"
  - "src/osint/mcp_server/**"
  - "src/osint/reports/**"
  - "src/osint/llm/claude_cli.py"
  - "prompts/**"
---

## Claude analyst layer

**How a job runs** (`llm/claude_cli.py: ClaudeRunner`):

```
claude -p --output-format json --model <per job> --mcp-config <osint server>
  --allowedTools "mcp__osint__*" --tools ""
  --append-system-prompt-file prompts/analyst_system.md
```

- Built-in tools are disabled, and `ANTHROPIC_API_KEY` is stripped (rule 5).
- Model and turn limits are set per job in `models.yaml`. Opus is used for analyze,
  assess, red-team and report; Sonnet for the rest.
- `QuotaExceeded` is raised when the usage limit is hit. Local collection keeps working.

**Jobs** (`analyst/jobs.py: Analyst`), one prompt each in `prompts/`:

| Job | Prompt |
|---|---|
| plan | `plan_investigation` |
| analyze | `analyze_investigation` |
| assess | `threat_assessment` |
| red-team | `red_team` |
| link | `link_investigations` |
| report | `report` |
| citation audit | `citation_audit` |
| ask | `ask` |

- Results are cached by a fingerprint of the knowledge state; `--fresh` bypasses it.
- Usage is logged in `claude_job`.

**MCP tools** (`mcp_server/server.py`, implemented in `analyst/tools.py`):

| Group | Tools |
|---|---|
| Read | `investigation_overview`, `search_entities`, `get_entity`, `neighborhood`, `search_documents`, `read_document`, `get_evidence`, `timeline`, `list_findings`, `shared_entities`, `cross_links`, `key_players`, `shortest_path`, `graph_query` (read-only Cypher), `contradictions` |
| Write | `add_finding`, `request_collection`, `propose_finding_revision`, `confirm_cross_link`, `reject_cross_link`, `write_report`, `verify_report` |

- `add_finding` and `confirm_cross_link` reject calls without `evidence_ids` or
  `premise_ids`.
- `get_evidence` returns the quote, translation, Admiralty code, `machine_read` and the
  capture time, never whole pages.
- `request_collection` is the feedback loop into the local queue. It is guarded by
  rule 1.

**Report citation gate** (`reports/verify.py`). Reports use `[E:id]` and `[F:id]`
markers. The gate checks that:

- every marker resolves to a record whose evidence hashes are intact
- every factual sentence is cited (exempt sections and sentences: `is_exempt`)
- the cited quote supports the sentence (a local LLM entailment judge, with Claude's
  `citation_audit` for disputed cases)
- retracted or purged citations fail

A failing report gets an automatic audit. It can be released only with
`report-override`, which records the reason. `reports/render.py` writes footnotes with
the URL, capture time, SHA-256 and the Admiralty code.
