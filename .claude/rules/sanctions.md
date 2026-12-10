---
paths:
  - "src/osint/plugins/enrichers/sanctions.py"
  - "src/osint/review/actions.py"
---

**List URLs** (all public, no token beyond the EU's fixed public one):

| List | URL |
|---|---|
| OFAC | `sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV` |
| EU | `webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw` |
| UK | the FCDO CSV |

**When a match becomes a fact.** It becomes a `designated_by` fact citing the verbatim
list entry only when all of these hold:

- the entity is an organization
- the name is specific (not a single word)
- the name matches the entry's primary name, or two of its names
- the match isn't ambiguous across parties

Otherwise it becomes a `sanctions_match` review item.

**How parties are clustered** (`_parties`):

- Entries are the same party if they share another key, or if the matched name is the
  primary name on both.
- The same party on several lists counts once.
- Apostrophes are stripped from keys.
- A match on a single alias goes to review.

Accepting a review item records the right authority (`review/actions.py:
LIST_AUTHORITIES`).
