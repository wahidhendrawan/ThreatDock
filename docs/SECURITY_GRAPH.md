# Unified Security Graph v0

ThreatDock's **Unified Security Graph / Correlation Engine v0** turns
`security-findings` bundles from different security tools into one tenant-scoped
graph of findings, assets, identifiers, IOCs, ATT&CK techniques and evidence,
then correlates the findings across tools, groups duplicate candidates and
scores risk with an explainable model.

It is implemented as:

- **Ingest + validation**: `POST /api/graph/ingest` accepts `security-findings`
  v0.1 and v0.2 bundles (single, array, `{ bundle }` or `{ bundles }`).
- **Normalized graph**: findings, assets, CVE/GHSA/advisory/CWE/package and
  tool-local identifiers, IOCs (from `attributes.iocs`), ATT&CK techniques (from
  TTP attributes/references) and evidence records become nodes and typed edges.
- **Correlation engine**: findings from different tools are linked when they
  share an asset, vulnerability identifier, IOC or ATT&CK technique; connected
  components become clusters with signals, member findings and duplicate
  candidates.
- **API**: summary, filtered subgraph, entity detail, cluster list/detail and
  cluster recomputation — all tenant-scoped, RBAC-protected and size-limited.
- **UI**: a **Security Graph** page in the sidebar with summary metrics, source
  and entity-type filters, an SVG graph, an entity detail panel, a correlation
  cluster workspace and an editor-only bundle ingest panel.

The end-to-end flow is exercised in CI with multi-source fixtures:

```
backend/fixtures/security-graph/{vendor/*.json,*.json}
  → POST /api/graph/ingest  (v0.1 + v0.2, 7 source tools)
  → normalized graph (entities + edges)
  → correlation clusters + duplicate candidates
  → GET /api/graph/summary · /api/graph · /api/graph/entities/:id · /api/graph/clusters
  → Security Graph UI (Playwright smoke flow)
```

See [Security Graph fixtures](../backend/fixtures/security-graph/README.md) for
the fixture scenario and expected clusters.

---

## 1. Architecture

```
                    ┌──────────────────────────── security-findings bundles ───────────────────────────┐
                    │  v0.1 / v0.2 · Forensis, KalaScan, VulnBoard, PagerWesi, ThreatDock, GolekThreat …  │
                    └───────────────────────────────────────────┬──────────────────────────────────────────┘
                                                                │ POST /api/graph/ingest (editor)
                                                                ▼
   routes/graph.js ──► services/securityGraphService.js ──► services/securityGraph.js
   (auth, RBAC,          (transactions, counters,              (pure engine: JSON Schema +
    limits, audit)        ingest/read orchestration)           contract validation, normalization,
                                                                risk scoring, correlation, read models)
                                                                │
                                                                ▼
                                                     services/securityGraphStore.js
                                                                │  tenant-scoped SQL
                                                                ▼
                              graph_entities · graph_edges · graph_clusters · graph_ingestions
                                                                │
                                                                ▼
   UI: components/graph/SecurityGraphPage.js ◄── GET /api/graph/* ── readers (viewer+)
       GraphCanvas (SVG) · GraphDetail · ClusterPanel
```

| File | Responsibility |
| :--- | :--- |
| `backend/services/securityGraph.js` | Pure engine: bundle validation, normalization, identity, risk model, correlation/clusters, read models. No DB access. |
| `backend/services/securityGraphStore.js` | Tenant-scoped SQL for loading, upserting and replacing graph rows; ingestion ledger; payload hash. |
| `backend/services/securityGraphService.js` | Validation/limit orchestration, transactional ingest, merge counts, correlation recompute, read API composition. |
| `backend/routes/graph.js` | Express routes: RBAC (`viewer`/`editor`), query/body parsing, entity-id validation, audit events, error mapping. |
| `backend/services/database.js` | `CREATE TABLE IF NOT EXISTS` for the four graph tables plus indexes (runs on startup). |
| `backend/schemas/security-findings-v0.2/` | Vendored Draft 2020-12 schemas used by the ingest validator and tests. |
| `frontend/src/components/graph/` | Security Graph page, SVG canvas, entity detail and cluster panels. |
| `frontend/src/lib/graphApi.js` | API wrappers, payload parsing, colours and the deterministic force layout. |
| `backend/fixtures/security-graph/` | Read-only vendor examples plus the multi-source scenario fixtures. |

### Storage

The graph is stored in four tables, all keyed by `tenant_id`:

| Table | Key columns | Purpose |
| :--- | :--- | :--- |
| `graph_entities` | `(tenant_id, id)` | Normalized nodes: `type` (`finding`, `asset`, `identifier`, `ioc`, `technique`, `evidence`), `kind`, `label`, `properties` JSON, `sources` JSON, `severity`, `risk_score`, `risk_breakdown` JSON, `first_seen`, `last_seen`, `content_hash`, `schema_version`. |
| `graph_edges` | `(tenant_id, id)` | Typed directed edges: `finding_asset`, `finding_identifier`, `finding_ioc`, `finding_technique`, `finding_evidence`, `evidence_asset`, `evidence_related`. |
| `graph_clusters` | `(tenant_id, id)` | Computed correlation clusters with `cluster_key`, `title`, `kind` (`cross_tool`/`same_tool`), `severity`, `risk_score`, `sources`, `finding_ids` and the full `payload` (signals, duplicate groups, member ids). |
| `graph_ingestions` | `id` (serial) | One row per ingest request: source tool(s), schema version(s), payload hash, bundle/finding/evidence counts, created/updated/unchanged entity and edge counters, cluster count, actor and timestamp. |

Entity/edge ids are deterministic hashes of natural keys, so re-ingesting the
same bundle is idempotent. The tables are created by `createSchema` on startup;
no manual migration is required for fresh or existing deployments.

### Validation and limits

Ingest validates every bundle **before** writing anything, using the vendored
v0.2 schemas (`Draft 2020-12`, via `ajv` + `ajv-formats`) plus the upstream
validator's cross-record rules:

- `v0.1` records stay valid and may not carry v0.2-only fields; `v0.2` bundles
  must carry `summary.by_priority` and `summary.by_retest_status`.
- unique finding ids and evidence ids; every referenced evidence exists and
  every evidence record is referenced; `evidence.finding_id` consistency.
- summary counters match the findings; CVSS `severity` matches the score band
  and vector prefix; KEV/SLA/retest consistency (`kev.ransomware` and
  `kev.due_at` require `kev.listed`, non-`none` `sla.state` requires `due_at`,
  `retested_at` requires `retest_status` `passed`/`failed`).

A request is rejected atomically (`400` with `details[{ bundle, source_tool,
schema_version, errors[] }]`) if any bundle is invalid; a partially valid
request never stores partial state.

| Limit | Value | Behaviour |
| :--- | :--- | :--- |
| Global JSON body | 10 MB (`JSON_BODY_LIMIT`) | Express returns `413`. |
| Bundles per request | 20 (`LIMITS.bundlesPerRequest`) | `413` |
| Findings per bundle | 2000 (`LIMITS.findingsPerBundle`) | `413` |
| Evidence records per bundle | 5000 (`LIMITS.evidencePerBundle`) | `413` |
| Findings per ingest request | 5000 (`LIMITS.findingsPerIngest`) | `413` |
| Findings per tenant | 10000 (`LIMITS.tenantFindings`) | `413`; existing findings may still be updated |
| Subgraph response | 260 nodes / 1600 edges by default, max 600 / 3000 | `meta.truncated` + warnings |
| Cluster responses | 60 by default, max 200 | `truncated` flag |

Every route is also mounted at `/api/v1/graph` through `mountApi`, behind the
shared API rate limiter and Bearer-JWT auth middleware.

---

## 2. Normalization

### Node identity

| Node type | Natural key | Entity id | Notes |
| :--- | :--- | :--- | :--- |
| `finding` | `source.tool + finding.id` | `finding_<sha256[:20]>` | Content hash covers the full normalized finding; re-ingest updates changed records. v0.2 wins over v0.1 when the same id arrives as both. |
| `evidence` | `source_tool + evidence.id` | `evidence_<sha256[:20]>` | Content hash includes the schema version; v0.2 wins over v0.1. |
| `asset` | `asset.type + asset.id` | `asset_<sha256[:20]>` | Locations accumulate (union); name prefers the first non-empty value. |
| `identifier` | `kind + normalized value` | `identifier_<kind>_<sha256[:16]>` | Kinds: `cve`, `cwe`, `ghsa`, `advisory`, `package`, `control_id`, `rule_id`, `signature_id`, `alert_id`. CVE/CWE uppercase; GHSA prefix uppercase/lowercase groups; advisory/package case-insensitive; tool-local ids exact. |
| `ioc` | `kind + identity` | `ioc_<kind>_<sha256[:16]>` | Identity: for `kind=ip` the **host** (explicit `host`, or parsed from a URL value); for all other kinds the lowercased trimmed value. |
| `technique` | ATT&CK id | `technique_T1567.004` | Only ids matching `^T\d{4}(\.\d{3})?$` are accepted. |

IOC and ATT&CK data are taken only from what the producer recorded; v0 never
derives IOCs from free text or guesses TTPs:

- IOCs: `attributes.iocs[]` (KalaScan) and `attributes.indicators[]`; each entry
  needs a non-empty `value` (≤ 2048 chars). `kind` is lowercased/slugified;
  `host`, `files`, `role` and `source` are preserved when present.
- ATT&CK: `attributes.ttp.techniques[]` (KalaScan TTP engine),
  `attributes.techniques[]`, `attributes.attack[]`,
  `attributes.rule_match.attack[]` and `references[]` links to
  `attack.mitre.org/techniques/<id>`.
- IOC identity aliases: KalaScan reports `{ kind: "ip", value: "http://203.0.113.10:8080/beacon", host: "203.0.113.10" }`;
  a Forensis alert reporting `{ kind: "ip", value: "203.0.113.10" }` resolves to
  the same IOC node, so cross-tool correlation works without rewriting the
  source data. `observed_values` preserves both forms.

### Edges

| Edge | From → To | Source data |
| :--- | :--- | :--- |
| `finding_asset` | finding → asset | `finding.asset` (location kept in edge properties) |
| `finding_identifier` | finding → identifier | every entry in `finding.identifiers` |
| `finding_ioc` | finding → ioc | extracted IOC entries |
| `finding_technique` | finding → technique | extracted ATT&CK techniques |
| `finding_evidence` | finding → evidence | `finding.evidence[]` |
| `evidence_asset` | evidence → asset | `evidence.asset` |
| `evidence_related` | evidence ↔ evidence | identical `evidence.hash` across records (same bundle or across tools) |

`evidence_related` is derived only from an explicit content hash; no similarity
matching is attempted in v0.

### Merge / dedupe semantics

- Entities and edges use deterministic ids and are upserted; re-ingesting the
  same bundle yields `created: 0, updated: 0, unchanged: N`.
- Non-finding nodes merge sources, first/last seen, properties (arrays union,
  objects recurse) so multiple tools sharing an asset/identifier/IOC/technique
  enrich one node.
- Findings are **not** merged across tools: each tool's finding stays a distinct
  finding node (its id includes the tool) and cross-tool duplicates are
  surfaced as `duplicate_groups` inside the cluster.
- Within a single tenant an ingest request is wrapped in one transaction; a
  validation/limit failure or DB error leaves the prior graph untouched.
- Findings are additive in v0: a finding that disappears from a new export is
  not deleted. Use a fresh tenant to rebuild from scratch.

---

## 3. Correlation

Findings are linked transitively with union-find when they share at least one
**correlation signal**:

| Signal | Key | Notes |
| :--- | :--- | :--- |
| Asset | asset node id | Any shared asset (repository, web app, host, file, cloud resource, URL, …). |
| Vulnerability identifier | identifier node id | Only `cve`, `ghsa` and `advisory`; CWE/package/control/rule/alert ids are normalization nodes, not cross-tool correlation keys. |
| IOC | ioc node id | Uses the canonical IOC identity described above. |
| ATT&CK technique | technique node id | A technique shared by **more than 25 findings** (`LIMITS.techniqueFanout`) is ignored for linking so common TTPs such as `T1059` cannot merge unrelated findings; it is also omitted from the cluster signals. |

Every connected component with **two or more findings** becomes a cluster.
Singletons are not clusters (they remain unclustered findings in the summary).
There is no arbitrary distance cut-off: two findings sharing any signal are in
the same cluster, including transitively (e.g. a host alert sharing a C2 IP with
a repository finding).

Cluster fields:

- `kind`: `cross_tool` when the component contains findings from ≥ 2 source
  tools, otherwise `same_tool`.
- `title`: the widest signal names the cluster — the signal covering the most
  member findings (ties prefer identifier > asset > IOC > technique). Examples:
  `CVE-2026-1111`, `acme/demo-extension`, `IOC 203.0.113.10`,
  `ATT&CK T1567.004 Exfiltration Over Webhook`.
- `cluster_key`: human-readable signal key (e.g. `cve:CVE-2026-1111`,
  `asset:<asset id>`, `ioc:ip:203.0.113.10`).
- `signals[]`: every shared signal with `count` and `sources`.
- `finding_ids`, `asset_ids`, `identifier_ids`, `ioc_ids`, `technique_ids`,
  `evidence_ids`: members and linked nodes (evidence assets and same-hash
  related evidence are included for the detail view).
- `sources`: distinct tool names.
- `duplicate_groups[]`: **dedupe candidates**, not auto-merged:
  - `shared_identifier`: same asset + same CVE/GHSA/advisory, across any tools.
  - `same_title`: same normalized title + same asset (e.g. PagerWesi’s three
    `Hardcoded secret detected` findings on one file).
- `id`: `cluster_<sha256(sorted finding ids)[:16]>`, deterministic for the same
  membership.
- Clusters are recomputed from stored entities/edges on every ingest and on
  `POST /api/graph/correlate`; the tenant’s cluster rows are replaced atomically.

### Entity risk propagation

- A `finding` keeps its own risk score (below).
- Every other node (`asset`, `identifier`, `ioc`, `technique`, `evidence`) gets
  the **maximum risk score of the findings attached to it**, with a breakdown
  `{ max_finding_risk, finding_count, sources }`.
- `POST /api/graph/correlate` recomputes finding and entity risk scores from
  stored finding properties, so weight changes or stale scores are repaired.

---

## 4. Risk model (v0)

Weights live in `RISK_WEIGHTS` in `backend/services/securityGraph.js`.

A finding score is additive and explainable, capped at 100:

| Component | Rule | Max |
| :--- | :--- | :--- |
| Severity | `info 5`, `low 15`, `medium 30`, `high 50`, `critical 70` | 70 |
| CVSS | `cvss.score × 2.5` (only when `cvss.score` is present) | 25 |
| EPSS | `epss.score × 15` (only when `epss.score` is present) | 15 |
| KEV | `kev.listed` +15; `+5` more when `kev.ransomware` is true | 20 |
| Exposure / asset context | asset type weight + internet-facing signal + asset criticality | 20 |
| Status factor | multiplier: `open`/`triaged`/`in_progress` 1.0, `accepted` 0.85, `resolved` 0.6, `false_positive` 0.15 | — |

Asset-type weights: `web_application`/`url` 6, `cloud_resource` 5,
`repository`/`host` 4, `account`/`container`/`kubernetes_resource` 3,
`package`/`file`/`network` 2, `directory`/`resource`/`other` 1.
Internet-facing (+6) is set when `attributes.exposure` (or a finding tag) is
`internet-facing`, `internet_facing`, `public`, `external` or `exposed`.
Asset criticality (+8/+5/+2 for `critical`/`high`/`medium`) comes from
`attributes.asset_criticality`, `attributes.assetCriticality` or
`attributes.criticality`. These are **optional**; when the producer does not
record them they contribute 0 rather than being guessed.

```
score = round1( min(100, (severity + cvss + epss + kev + exposure) × status_factor ) )
```

The response/entity `risk_breakdown` records every component, the exposure
detail and the inputs (`cvss_score`, `epss_score`, `kev_listed`, `status`).

**Cluster risk** = `min(100, round1(member_max_risk + corroboration_bonus))`
where `corroboration_bonus = min(15, 5 × (distinct_sources − 1))`. Breakdown:
`{ member_max_risk, corroboration_bonus, distinct_sources, score }`.

Risk bands: `critical ≥ 85`, `high ≥ 70`, `medium ≥ 40`, `low < 40`.

Worked example — VulnBoard `CVE-2026-1111` (critical, CVSS 9.8, EPSS 0.91, KEV
listed + ransomware, web application + `internet-facing` tag + `high`
criticality): `70 + 24.5 + 13.7 + 20 + 17 = 145.2 → capped 100`.

---

## 5. API

All routes require `Authorization: Bearer <JWT>` and are tenant-scoped from the
token (`req.tenant_id`). `/api/graph/*` and `/api/v1/graph/*` are equivalent.

| Method | Path | Role | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/graph/ingest` | editor | Validate + ingest one or more bundles. Body: bundle, array, `{ bundle }` or `{ bundles }`. |
| `POST` | `/api/graph/correlate` | editor | Recompute clusters and risk scores for the tenant (idempotent). |
| `GET` | `/api/graph/summary` | viewer | Counts, findings by severity/status/category/source/schema version, risk bands, sources, top findings/clusters, recent ingestions. |
| `GET` | `/api/graph` | viewer | Filtered subgraph (`nodes`, `edges`, `meta`). |
| `GET` | `/api/graph/entities/:id` | viewer | Entity detail + neighbours + finding/evidence + related findings + clusters. |
| `GET` | `/api/graph/clusters` | viewer | Correlation clusters with filters. |
| `GET` | `/api/graph/clusters/:id` | viewer | Cluster detail with signals, duplicate groups, member findings and linked entities. |

### Ingest response

```json
{
  "ok": true,
  "ingestion_id": 12,
  "ingested_at": "2026-12-24T09:00:00.000Z",
  "sources": ["ExampleTriage", "Forensis", "GolekThreat", "KalaScan", "PagerWesi", "ThreatDock", "VulnBoard"],
  "schema_versions": ["0.1", "0.2"],
  "summary": {
    "bundles": 9,
    "findings": 32,
    "evidence": 32,
    "entities": { "created": 104, "updated": 0, "unchanged": 0, "risk_updated": 0 },
    "findings_detail": { "created": 26, "updated": 0, "unchanged": 0 },
    "edges": { "created": 181, "updated": 0, "unchanged": 0 },
    "clusters": { "total": 3, "cross_tool": 2, "same_tool": 1 }
  },
  "results": [
    { "index": 0, "source_tool": "KalaScan", "schema_version": "0.2", "findings": 7, "evidence": 7 }
  ],
  "clusters": [
    { "id": "cluster_…", "title": "acme/demo-extension", "kind": "cross_tool", "risk_score": 100, "finding_count": 14 }
  ]
}
```

`summary.entities` counts **distinct normalized entities**; `findings`/`evidence`
are source records. The fixture scenario has 32 finding records across 9 bundles
but 26 distinct findings (PagerWesi's v0.1 and v0.2 exports share finding ids and
the v0.2 record wins). Replaying the same bundle reports `created: 0` and
`unchanged: N`; replaying a legacy v0.1 export after v0.2 never downgrades the
stored record.

Validation failures return `400`:

```json
{
  "error": "Bundle validation failed",
  "details": [
    {
      "bundle": 0,
      "source_tool": "VulnBoard",
      "schema_version": "0.2",
      "errors": [
        "$.summary.total: summary.total is 99 but the bundle has 2 findings",
        "$.findings[0].evidence: finding \"vulnboard:VULN-2026-1111:9f2c1a\": evidence \"ev:missing\" is not in the bundle"
      ]
    }
  ]
}
```

### `GET /api/graph` filters

| Param | Meaning |
| :--- | :--- |
| `source` | Source tool name (case-insensitive). |
| `type` | Comma-separated entity types (`finding,asset,identifier,ioc,technique,evidence`). |
| `kind` | Comma-separated node kinds (e.g. `cve,ghsa` or `ip,url`). |
| `severity` | Finding severity (`info`…`critical`). |
| `asset` | Substring of asset id/name/label. |
| `identifier` | Exact CVE/GHSA/advisory value (case-insensitive). |
| `ioc` | Substring of IOC value/host/identity. |
| `technique` | ATT&CK id prefix (`T1567` matches `T1567.004`). |
| `cluster` | Cluster id or `cluster_key`. |
| `search` | Case-insensitive text over finding title/description, asset labels, identifiers, IOCs and techniques. |
| `min_risk` | Minimum finding risk score (0–100); filters seed findings. |
| `include_evidence` | `false` excludes evidence nodes (default true). |
| `limit` / `edge_limit` | Response caps (1–600 nodes, 1–3000 edges). |

Filtering selects **seed findings**; the response then expands to the whole
correlated neighbourhood (sibling findings sharing an asset/CVE/GHSA/advisory/IOC/
technique plus their neighbours) so the graph shows *why* findings belong
together. `meta.matched_findings` is the seed count, `meta.included_findings` the
expanded count. `meta.truncated` (and `truncated_nodes`/`truncated_edges`) is set
when limits cut the result; findings are kept first, then highest-risk nodes.
Tool-local identifiers (`control_id`, `rule_id`, `alert_id`, …) never expand the
view across assets — only the correlation signal kinds do.

```bash
# Summary
curl -H "Authorization: Bearer $TOKEN" http://localhost:5002/api/graph/summary

# Findings for CVE-2026-1111 with their correlated neighbours
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:5002/api/graph?identifier=CVE-2026-1111&type=finding,asset,identifier,ioc,technique"

# A finding's detail (entity id comes from nodes[].id)
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:5002/api/graph/entities/finding_0123456789abcdef0123

# Clusters and one cluster's members/signals/dedupe candidates
curl -H "Authorization: Bearer $TOKEN" "http://localhost:5002/api/graph/clusters?kind=cross_tool"
curl -H "Authorization: Bearer $TOKEN" http://localhost:5002/api/graph/clusters/cluster_150f7232b45813b0
```

### Entity detail

`GET /api/graph/entities/:id` returns:

```json
{
  "entity": { "id": "finding_…", "type": "finding", "label": "…", "risk_score": 100, "risk_breakdown": {…}, "properties": {…} },
  "neighbors": [ { "id": "asset_…", "type": "asset", "label": "acme/demo-extension", "edge": { "type": "finding_asset", "direction": "out" }, "meta": {…} } ],
  "clusters": [ { "id": "cluster_…", "title": "acme/demo-extension", "cross_tool": true, "risk_score": 100 } ],
  "finding": { "id": "golekthreat:hunt:demo-extension-exfil", "…": "full normalized finding" },
  "findings": [ { "entity_id": "…", "original_id": "…", "title": "…", "severity": "critical", "source_tool": "…", "risk_score": 100 } ],
  "evidence": [ { "entity_id": "evidence_…", "id": "ev:golekthreat-0001", "kind": "artifact", "content": "…", "hash": "sha256:…" } ],
  "stats": { "neighbors": 11, "findings": 1, "evidence": 1, "clusters": 1 }
}
```

- For a finding entity `finding` holds the full normalized finding and `evidence`
  holds its evidence records (including `content`).
- For an evidence entity `evidence` includes the record itself and `findings`
  lists the adjacent findings; `evidence_related` neighbours expose same-hash
  related artifacts.
- For asset/identifier/IOC/technique entities `findings` lists related findings,
  `evidence` collects adjacent evidence and evidence of the related findings.
- Entity/cluster/cluster-key ids are validated (`128` chars max); unknown ids
  return `404`, invalid shapes `400`, and another tenant's ids are invisible.

### RBAC and audit

- `viewer`: all `GET` graph endpoints.
- `editor`: ingest and correlate (`viewer` receives `403`).
- `graph_ingest` and `graph_correlate` audit events are recorded with counts and
  sources only — evidence content and raw finding payloads are never written to
  the audit log.

---

## 6. Security Graph UI

Sidebar → **Security Graph** (`/graph`). The page reuses the existing
`TriageUi` primitives and theme variables.

- **Summary metrics**: findings (v0.1/v0.2 split), assets, identifiers, IOCs,
  ATT&CK techniques, evidence, correlation clusters (cross-tool/single-tool),
  high-risk findings (avg/max risk).
- **Risk & source overview**: risk-band counts, clustered/unclustered findings,
  source chips.
- **Filters**: source select, entity-type toggle group (`All types`, Findings,
  Assets, Identifiers, IOCs, ATT&CK, Evidence), search form, active-filter chips
  and a `Reset filters` action; a legend maps severity/type colours.
- **Graph**: dependency-free SVG (`GraphCanvas`) using a deterministic
  force-directed layout (`computeGraphLayout`). Findings are coloured by
  severity, other nodes by type; selecting a node highlights its neighbours;
  focusing a cluster outlines member findings and fades non-members.
- **Entity detail panel**: type/risk/source badges, finding fields (including
  CVSS/EPSS/KEV/SLA/tags/references/attributes), linked evidence with content,
  related findings, correlation clusters, neighbours (clickable) and raw
  properties for non-finding nodes.
- **Correlation Clusters workspace**: selectable cluster cards (title, risk,
  cross-tool badge, finding/source counts, signal chips and finding previews)
  with a detail pane showing the risk breakdown, correlation signals, duplicate
  candidates, member findings and linked entities. Selecting a cluster focuses
  the graph on it; clearing the filter restores the full view.
- **Ingest panel** (editors): paste bundle JSON or load a `.json` file; accepts
  a bundle, an array or `{ bundles }`; client-side JSON parsing plus server
  validation errors; success feedback shows ingest counters. A viewer session
  sees a read-only notice and no ingest/recompute controls.

No new frontend dependency was added: the graph is plain SVG + React state.

---

## 7. Fixtures and end-to-end flow

`backend/fixtures/security-graph/` contains:

- `vendor/` — read-only copies of the upstream `security-findings` examples
  (`bundle-v01.json`, `bundle-pagerwesi.json`, `bundle-kalascan.json`,
  `bundle-triage.json`), used for v0.1/v0.2 fidelity and as extra correlation
  input.
- Scenario bundles authored for ThreatDock:
  `vulnboard-shop-cve.v0.2.json`, `forensis-incident.v0.2.json`,
  `threatdock-alerts.v0.2.json`, `golekthreat-campaign.v0.2.json`,
  `pagerwesi-repo-audit.v0.1.json`.

The scenario deliberately overlaps assets, identifiers, IOCs, ATT&CK techniques
and evidence hashes across tools:

| Cluster | Findings | Sources | Signals |
| :--- | :--- | :--- | :--- |
| `acme/demo-extension` (cross-tool) | 14 | ExampleTriage, Forensis, GolekThreat, KalaScan, PagerWesi, ThreatDock | asset (11), IOC `203.0.113.10` (10), Discord webhook URL (8), T1567.004/T1105/T1552*, GHSA-2026-abcd-efgh (2), T1071 (2), host asset (3) |
| `acme/shop` (cross-tool) | 6 | ExampleTriage, Forensis, ThreatDock, VulnBoard | asset (6), CVE-2026-1111 (3), duplicate group of 3 |
| `/home/runner/work/demo/demo/src/config.py` (single-tool) | 3 | PagerWesi | asset (3), same-title duplicate group of 3 |

Totals after ingesting all 9 fixtures: **26 distinct findings**, 15 assets, 26
identifiers, 2 IOCs, 9 techniques, 26 evidence nodes, 181 edges (including 2
cross-tool `evidence_related` links from identical content hashes), 3 clusters
(2 cross-tool), 23 clustered and 3 unclustered findings. The fixture generator
(`backend/scripts/generate-graph-fixtures.js`) deterministically rebuilds the
scenario bundles and validates them with the same engine and the upstream
validator; regenerate with:

```bash
cd backend
node scripts/generate-graph-fixtures.js
```

The CI `E2E Smoke Test` workflow runs the real end-to-end flow against
PostgreSQL + the Docker Compose stack: it logs in as the seeded administrator,
ingests every fixture via `POST /api/graph/ingest`, asserts summary counts,
idempotent replay, cluster detail, entity detail (evidence content), filters and
`POST /api/graph/correlate`, then Playwright opens the Security Graph page, selects
the cross-tool cluster, opens a member finding and checks the evidence panel.
Local API replay (with a running stack):

```bash
TOKEN=$(curl -fsS -X POST http://localhost:5002/auth/local-login \
  -H 'Content-Type: application/json' \
  -d '{"username":"threatdock","password":"<AUTH_PASSWORD>"}' | jq -r '.access_token')

for f in backend/fixtures/security-graph/vendor/*.json backend/fixtures/security-graph/*.json; do
  curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data-binary @"$f" http://localhost:5002/api/graph/ingest >/dev/null
done

curl -fsS -H "Authorization: Bearer $TOKEN" http://localhost:5002/api/graph/summary | jq '.counts'
```

---

## 8. Tests

- `backend/__tests__/securityGraph.test.js` — validation (v0.1/v0.2, contract
  and cross-field rules), normalization (IOC host canonicalization, TTP
  extraction, stable ids, cross-bundle evidence linking), risk scoring,
  correlation (asset/identifier/IOC/technique, fanout guard, corroboration,
  duplicate groups, deterministic ids), read models and the full fixture
  scenario.
- `backend/__tests__/securityGraph.integration.test.js` — HTTP tests with an
  in-memory graph DB fake: v0.1 ingest then v0.2 upgrade/replay, multi-source
  ingest, idempotency, atomic rejection, payload limits, RBAC, summary, all
  graph filters, entity detail, cluster list/detail, correlate repairs stale
  risk, tenant isolation and audit redaction.
- `backend/__tests__/securityGraphStore.test.js` — every SQL statement is
  asserted to be tenant-scoped (`tenant_id = ?` / `tenant_id` in the insert).
- `backend/test-helpers/graphFakeDb.js` — in-memory implementation of the
  store’s query shapes; throws on unsupported SQL.
- `frontend/src/lib/graphApi.test.js` — API wrappers, payload parsing, risk
  bands, colours, deterministic layout.
- `frontend/src/components/graph/SecurityGraphPage.test.js` — page rendering,
  node detail, cluster focus/detail, filters, ingest validation/success,
  correlate, viewer read-only mode and API failure handling.
- `frontend/src/components/Layout.test.js` — sidebar includes Security Graph.
- `frontend/e2e/critical-flows.spec.js` — Playwright smoke flow (CI e2e-smoke).
- Fixtures are validated against the vendored v0.2 schemas in tests; the
  scenario and vendor bundles are also accepted by the upstream
  `security-findings` `scripts/validate.py`.

Run:

```bash
cd backend && npx jest __tests__/securityGraph --forceExit --no-cache
cd frontend && CI=true npm run test:ci
```

---

## 9. Operations notes

- **Migration**: `createSchema` runs on backend startup and creates the four
  graph tables/indexes with `IF NOT EXISTS`; existing alerts/triage/TAXII tables
  are untouched.
- **Dependencies**: `ajv` and `ajv-formats` moved from `devDependencies` to
  `dependencies` so runtime ingest validation works in the production image
  (`npm ci --omit=dev`).
- **Audit**: ingest/correlate events are recorded via the existing `audit_logs`
  table; no graph content is copied into audit metadata.
- **Rate/size safety**: shared API rate limiter, 10 MB body cap, ingest caps
  (`LIMITS`), response caps and entity-id validation.
- **Performance**: v0 loads a tenant's entities/edges/clusters into memory for
  correlation and response shaping; this is bounded by the tenant finding cap
  (10k) and response caps. See limitations below.

---

## 10. Limitations and next steps

- **In-memory correlation**: v0 reads the full tenant graph per request; large
  tenants will need SQL push-down for filters/aggregation and paginated
  correlation. The 10k-finding cap keeps worst-case work bounded.
- **Additive only**: findings/evidence removed from a later export are not
  deleted, and assets/identifiers are never garbage-collected. Rebuild with a
  fresh tenant or a future prune operation.
- **Exact IOC correlation**: IOCs correlate on normalized kind + identity/URL;
  wildcard, CIDR, defanged or fuzzy IOC matching is not implemented.
- **Technique linking is coarse**: any shared technique links findings unless
  the technique appears on more than 25 findings. The fan-out guard is a
  heuristic; per-tenant tuning or tactic/asset gating is future work.
- **Duplicate groups are candidates**, not automatic merges; findings from
  different tools always remain separate entities.
- **Risk model is heuristic v0**: weights are fixed constants (no per-tenant
  configuration), CVSS v2 uses the same weight as v4, and asset context relies
  on optional producer tags/attributes. There is no EPSS/KEV refresh in this
  feature — values come only from v0.2 bundle fields.
- **Evidence content is stored verbatim** in `graph_entities.properties` for the
  detail panel; producers should redact secrets in evidence (the fixtures use
  demo/redacted values). The graph API is tenant-scoped and RBAC-gated, but
  evidence content is visible to any viewer in the tenant.
- **v0.2 downgrade guard**: if the same finding/evidence id is re-ingested as
  v0.1 after a v0.2 record, the v0.2 content is kept (a legitimate v0.1-only
  update to such a record is ignored).
- **Graph layout**: deterministic force layout is rendered client-side; very
  large subgraphs (600 nodes) are visually dense — cluster focus and type
  filters are the intended way to explore them.
- **No dedicated STIX export** of graph clusters yet; existing alert TAXII
  remains unchanged. A graph-to-STIX/TAXII collection and scheduled ingest from
  the portfolio tools (Forensis/KalaScan/VulnBoard/GolekThreat exports) are
  natural next steps.
