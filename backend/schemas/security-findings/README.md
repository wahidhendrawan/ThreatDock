# security-findings v0.1 schemas

This directory vendors the three JSON Schema files that make up the
`security-findings` v0.1 contract:

- `finding.schema.json`
- `evidence.schema.json`
- `bundle.schema.json`

They are copied from
[`wahidhendrawan/security-findings`](https://github.com/wahidhendrawan/security-findings)
(`schema/` at v0.1, license GPL-3.0) so that ThreatDock can validate its
`GET /api/alerts/export?format=security-findings` and case-handoff bundles
offline, in tests, without reaching the network.

Keep these files byte-identical to the upstream v0.1 schemas. If upstream
publishes a new schema version, add it under a new directory instead of
editing these files in place: the v0.2 schemas used by the Unified Security
Graph ingest live in `../security-findings-v0.2/` and accept both v0.1 and
v0.2 documents.
