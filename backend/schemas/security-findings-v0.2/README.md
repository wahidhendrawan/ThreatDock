# security-findings v0.2 schemas (vendored)

This directory vendors the three JSON Schema (Draft 2020-12) files that make up
the `security-findings` v0.2 contract:

- `finding.schema.json`
- `evidence.schema.json`
- `bundle.schema.json`

They are copied byte-for-byte from
[`wahidhendrawan/security-findings`](https://github.com/wahidhendrawan/security-findings)
(`schema/` at v0.2, commit `f11fe6b`, license GPL-3.0) so that ThreatDock can
validate Unified Security Graph ingest and tests offline.

The v0.2 schemas are backward-compatible: a v0.1 record remains valid and is
limited to v0.1 fields, while v0.2-only fields (triage, priority, SLA/retest,
CVSS, EPSS, KEV, ticket, before/after) require `schema_version: "0.2"`. The
legacy v0.1-only copies remain in `../security-findings/` for the existing
alert export / handoff tests.

`backend/services/securityGraph.js` compiles these schemas with Ajv and adds the
cross-record rules from the upstream validator (`scripts/validate.py`):
referential integrity between findings and evidence, unique ids, summary
counters, CVSS severity pairing, KEV/SLA/retest consistency.

Keep these files identical to upstream. If upstream publishes `0.3`, add a new
directory (for example `../security-findings-v0.3/`) and wire the loader in
`securityGraph.js` to it instead of editing these files in place.
