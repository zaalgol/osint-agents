---
paths:
  - "evals/**"
  - "src/osint/evals/**"
  - "tests/test_phase5.py"
---

## Evaluation and tracing

**Extraction eval** (`evals/extraction.py`):

- `evals/extraction/gold.jsonl`: one document per line with `id`, `lang`, `tags`, `text`,
  `relevant` and the expected `entities`, `relations` (facts only: asserted or reported)
  and `events` (`time` only when the text states it). All names are fictional.
- Annotation rules:
  - entities are named people, organizations, places and identifiers only (not "police"
    or "gunmen"); a named ministry or agency is an organization
  - denied and speculative statements produce no relation
  - a meeting or contact is a `meeting` event, never `member_of`/`affiliated_with`
  - inflected forms go in `aliases` (`Мурманске` for `Мурманск`)
- `tests/test_phase5.py` enforces them where it can: names appear verbatim in the text,
  relation endpoints are gold entities and fit the ontology, off-topic documents have no
  annotations, and the gold scores 1.0 against itself.
- Tags drive the report: `denial` and `speculative` documents measure false facts,
  `irrelevant` ones measure relevance filtering.
- `osint eval extraction --role <role> [--model <tag>]` saves a run to `data/evals/` with
  the gold set's SHA-256. `osint eval report` writes `evals/extraction/RESULTS.md` from the
  newest run per model on the **current** gold set; runs on older gold sets are ignored.
- After changing the gold set, rerun the eval for each model before regenerating the
  report.
