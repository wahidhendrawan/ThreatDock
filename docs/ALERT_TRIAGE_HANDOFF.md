# Alert Triage, Alert-Fatigue Control and Case Handoff

This document describes the alert triage workflow added to ThreatDock:

- **Suppression / snooze** on individual alerts and in bulk, with a required reason
  and a bounded expiry window.
- **Duplicate / correlation groups** so the same CVE or advisory reported by
  several sources can be triaged as one cluster.
- **Alert-fatigue metrics** describing the actionable backlog, aging, SLA risk and
  noisiest sources.
- **Standard export** of alerts as a `security-findings` v0.1 bundle (plus JSON
  and CSV), and **case handoff** delivery to GolekThreat, Forensis or a generic
  webhook.

Everything is tenant-scoped: every query and mutation filters on `tenant_id`
from the authenticated request, and handoff records are isolated per tenant.

---

## 1. Alert triage model

Existing triage fields remain unchanged: `status`, `assignee`, `priority`,
`sla_due`, `tags`, `case_summary` and `attack_phase`. Two columns were added to
`alerts`:

| Column | Type | Meaning |
| --- | --- | --- |
| `suppressed_until` | `TIMESTAMPTZ` | End of the current suppression window. `NULL` or a past timestamp means the alert is not suppressed. |
| `suppressed_reason` | `TEXT` | Why the alert was suppressed. Required while a suppression window is active. |

Allowed `status` values: `Open`, `In Progress`, `Resolved`, `False Positive`,
`Accepted Risk`. Allowed priorities: `P1`–`P4`.

### Suppression rules

- Setting a suppression window requires a future `suppressed_until` (at most
  366 days ahead) and a non-empty `suppressed_reason` (max 500 characters).
- `suppress: false`, `suppressed_until: null` or `suppressed_until: ""` clears
  both suppression fields.
- Moving an alert to a terminal status (`Resolved`, `False Positive`,
  `Accepted Risk`) automatically clears suppression. Combining a terminal status
  with a new suppression window in the same request is rejected as contradictory.
- Extending an existing window with only `suppressed_until` reuses the stored
  reason; changing only the reason is allowed while the window is still active.
- A viewer can read suppression state; only an `editor` (or higher) can change it.

### Triage endpoints

#### `PATCH /api/alerts/{id}`

Updates one alert. Existing fields plus `suppressed_until`, `suppressed_reason`
and `suppress` are accepted. Validation errors return `400` with
`{ error, details }`; an unknown or cross-tenant id returns `404`.

```bash
curl -X PATCH http://localhost:5002/api/alerts/42 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"In Progress","assignee":"analyst@example.com","priority":"P1"}'
```

Suppress an alert until 08:00 UTC on 2 January 2027:

```bash
curl -X PATCH http://localhost:5002/api/alerts/42 \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"suppressed_until":"2027-01-02T08:00:00Z","suppressed_reason":"Known noisy feed during migration"}'
```

#### `POST /api/alerts/triage`

Bulk triage for up to **500** alerts. Select alerts with `alert_ids` **or**
`group_key` (exactly one). The remaining body contains the triage fields to
apply to every selected alert.

```bash
# Assign and escalate a cluster of duplicates
curl -X POST http://localhost:5002/api/alerts/triage \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"group_key":"cve:CVE-2026-1111","status":"In Progress","priority":"P1","assignee":"alice"}'

# Suppress noisy CVE alerts for 24 hours
curl -X POST http://localhost:5002/api/alerts/triage \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"alert_ids":[42,43],"suppressed_until":"2026-12-25T08:00:00Z","suppressed_reason":"Pending upstream patch"}'
```

Response:

```json
{
  "updated": 2,
  "skipped": [{ "id": 999, "reason": "not_found" }],
  "alerts": [ { "id": 42, "status": "In Progress", "...": "..." } ]
}
```

- `group_key` resolves against the current active clusters (same grouping as
  `GET /api/alerts/groups`). A key that no longer resolves returns `404`.
- IDs that do not exist in the caller's tenant are reported in `skipped`; if
  nothing was updated the endpoint returns `404`.
- Every updated alert writes an audit event with `entity_type = "alert"` and
  `entity_id = <alert id>`: `alert_triage_updated`, `alert_suppressed` or
  `alert_unsuppressed`. `GET /api/alerts/{id}/history` returns these events.
- Unknown body fields are rejected with `400` so typos are never silently
  ignored.

---

## 2. Duplicate / correlation groups

`GET /api/alerts/groups` clusters alerts so one analyst action can cover every
source reporting the same issue. Each alert belongs to exactly one group, so
group sizes sum to the analysed alert count.

Dedupe key precedence (first match wins):

1. `cve:<CVE id>` — first CVE found in `externalId`, `title` or `url`.
2. `ghsa:<GHSA id>` — first GitHub advisory id found in the same text.
3. `title:<16 hex>` — SHA-256 prefix of the normalised title (lower-case,
   punctuation collapsed), only when the normalised title is at least 32
   characters. Short or generic titles are not grouped by title.
4. `alert:<id>` — the alert itself.

Query parameters:

| Parameter | Default | Description |
| --- | --- | --- |
| `scope` | `active` | `active` includes Open/In Progress alerts; `all` includes terminal alerts too. |
| `include_singletons` | `false` | Include clusters of size 1. |
| `min_size` | `2` | Minimum cluster size when singletons are excluded (2–50). |
| `limit` | `5000` | Maximum recent alerts analysed (1–5000, ordered by severity then date desc). |
| `mode` | `deterministic` | `deterministic` (default) or `fuzzy`. |
| `threshold` | `0.78` | Fuzzy similarity threshold (`0.5`–`0.95`), only used when `mode=fuzzy`. |
| `severity`, `source`, `status`, `search`, `start`, `end`, `suppressed` | — | Same filters as `GET /api/alerts`. |

Each group reports `group_key`, `kind`, `title`, `size`, `active`, `suppressed`,
`severity` (highest in the cluster), `priority` (highest in the cluster),
`assignee` (only when every assigned member shares one assignee), `sources`,
`statuses`, `oldest_date`, `latest_date`, `alert_ids` and a compact `alerts`
list.

`summary` returns `analyzed`, `groups`, `clustered_alerts`, `singleton_alerts`,
`scope`, `min_size`, `include_singletons` and `truncated`.

The summary reports `truncated: true` when the analysed window hit `limit`; in
that case cluster counts are a lower bound over the most recent alerts only.

### Fuzzy dedupe (`mode=fuzzy`)

The default deterministic grouping above is unchanged. Pass `mode=fuzzy` to
also merge paraphrased headlines that have no shared CVE/GHSA identifier:

```bash
curl "http://localhost:5002/api/alerts/groups?mode=fuzzy&threshold=0.78" \
  -H "Authorization: Bearer $TOKEN"
```

How it works:

1. **CVE and GHSA clusters stay deterministic.** Alerts that share a CVE or
   GHSA are grouped exactly as in default mode, and two different CVE/GHSA
   groups are never merged with each other.
2. **Title-only alerts are scored pairwise.** Titles are normalised (CVE,
   GHSA and RHSA identifiers are stripped first, then punctuation and
   stopwords), token stems are compared with a containment-weighted overlap
   and character trigrams: `score = overlap * (0.75 + 0.25 * trigram_dice)`.
   Pairs at or above `threshold` are merged with union-find.
3. **Matching title clusters attach to an advisory anchor.** A title-only
   cluster whose best member-to-member similarity against a CVE/GHSA group
   clears `threshold` is merged into that group (best score wins, ties break
   on the stronger key). A weak cluster attaches to at most one anchor, so
   distinct CVEs are never joined through a paraphrased headline.
4. **Mixed clusters get a `fuzzy:<percent>:<digest>` key.** A cluster that
   differs from the deterministic composition (a fuzzy merge or an attached
   alert) is keyed as `fuzzy:78:<16 hex>` instead of `cve:...`, so resolving
   it through `POST /api/alerts/triage` or `POST /api/alerts/handoff` with
   `group_key` selects every member. Pure CVE/GHSA groups keep their
   deterministic `cve:`/`ghsa:` key. Pure same-title groups keep `title:`.
5. **`anchor` explains mixed clusters.** Mixed groups report
   `anchor: {kind, key}` (for example `{kind: "cve", key: "cve:CVE-2026-1111"}`).

Fuzzy groups additionally report `kind: "fuzzy"` and use the anchor's label as
their `title`. The response `summary` adds `mode`, `threshold`, `comparisons`,
`merged_pairs`, `attached_alerts`, `anchor_comparisons`, `blocked` (large-set
inverted-index path) and `comparison_limit_reached`.

Fuzzy clusters are opt-in: calling `/groups` without `mode` keeps the exact
deterministic contract above, and a `cve:`/`ghsa:` key created by the
deterministic mode only selects deterministic members. Thresholds are
clamped to `0.5`–`0.95`; invalid `mode` or `threshold` values return `400`.

Behaviour at the default threshold (`0.78`):

- `Supply chain compromise reported by researchers` and
  `Supply chain attack reported by researchers` merge.
- `Ransomware gang hits Acme Hospital` and `Ransomware gang hits Acme Bank`
  stay separate (score ≈ `0.754`).
- A paraphrase such as `Example Gateway RCE exploited in the wild` attaches
  to `CVE-2026-1111: remote code execution in Example Gateway` through the
  CVE anchor.
- Titles with fewer than two meaningful tokens only match when their
  normalised titles are identical; CVE/GHSA/RHSA identifiers are stripped
  before tokenisation.
- For more than 400 title-only alerts, comparisons are limited to alerts that
  share a token or an exact normalised title (inverted index), with a cap of
  500,000 candidate pairs. `summary.blocked` / `comparison_limit_reached`
  signal that path. On that path, anchor lookups also skip tokens that appear
  in more than 400 strong (CVE/GHSA) alerts; distinct title-only alerts with
  no shared token or exact normalised title are not compared.

---

## 3. Alert-fatigue metrics

`GET /api/alerts/fatigue` (viewer role) computes metrics for the caller's
tenant. `limit` caps how many recent alerts are analysed (default and maximum
`20000`), and `truncated` is `true` when that cap was reached.

| Metric | Definition |
| --- | --- |
| `totals.alerts` | Alerts analysed. |
| `totals.active` | `Open` or `In Progress` (suppressed or not). |
| `totals.actionable` | Active **and** not currently suppressed. |
| `totals.suppressed` | Currently suppressed, any status. |
| `totals.unassigned_actionable` | Actionable alerts without an assignee. |
| `totals.sla_overdue` | Actionable alerts whose `sla_due` is in the past. |
| `totals.sla_due_soon` | Actionable alerts due within the next 24 hours. |
| `totals.resolved` / `false_positive` / `accepted_risk` / `other_status` | Status counters. Unknown legacy statuses land in `other_status`. |
| `actionable_by_severity` | Actionable alerts by `critical`, `high`, `medium`, `low`, `unknown`. |
| `actionable_by_priority` | Actionable alerts by `P1`–`P4` and `unset`. |
| `aging` | Actionable alerts by age since `date` (falling back to `updated_at`): `0_24h`, `1_7d`, `7_30d`, `30d_plus`, `unknown`. |
| `oldest_actionable_days` | Age in whole days of the oldest actionable alert, or `null`. |
| `top_sources` | Five sources sorted by active count, then total: `{source, total, active, actionable, suppressed}`. |
| `top_assignees` | Five assignees sorted by actionable count: `{assignee, actionable}`. |

Suppressed alerts remain part of `active` but are excluded from the actionable
backlog, aging, SLA and workload counters, which is the intended alert-fatigue
behaviour.

---

## 4. Export formats

`GET /api/alerts/export` accepts the list filters plus:

| Parameter | Default | Description |
| --- | --- | --- |
| `format` | `security-findings` | `security-findings`, `json` (raw alert rows) or `csv`. |
| `limit` | `1000` | Maximum alerts exported (1–5000). |

Response headers:

- `X-ThreatDock-Export-Count`: number of alerts in the export.
- `X-ThreatDock-Export-Truncated`: `true` when more alerts matched than `limit`.

`format=csv` returns `text/csv` with a `Content-Disposition` attachment and
columns `id, source, externalId, title, severity, status, priority, assignee,
attack_phase, date, url, sla_due, suppressed_until, suppressed_reason,
case_summary`. Cells that begin with `=`, `+`, `-`, `@`, TAB or CR are prefixed
with `'` to neutralise spreadsheet formula injection, and values containing
commas, quotes or newlines are quoted.

### security-findings v0.1 mapping

The default format is a
[`security-findings`](https://github.com/wahidhendrawan/security-findings) v0.1
bundle. The v0.1 schemas are vendored under
`backend/schemas/security-findings/` so tests validate the export offline
against the exact contract.

| ThreatDock alert | Bundle / finding |
| --- | --- |
| One alert | One finding (`category: "alert"`) + one evidence record (`kind: "match"`). |
| `severity` Critical / High / Medium / Low / Unknown | `critical` / `high` / `medium` / `low` / `info` |
| `status` Open / In Progress / Resolved / False Positive / Accepted Risk / Triaged | `open` / `in_progress` / `resolved` / `false_positive` / `accepted` / `triaged` |
| `title` | Finding `title` (truncated to 512 characters). |
| `case_summary` | Finding `description` when non-empty. |
| `date` | `created_at` (parsed to RFC 3339); falls back to `updated_at`, then export time when unparseable. |
| `url` | `asset = {type: "url", id: url}` when it is a valid HTTP(S) URL; `references` also carries the URL. |
| `externalId` or fallback | `asset = {type: "other", id: <externalId>, name: <source>}`; last resort `alert:<id>`. |
| CVE / GHSA in text | `identifiers.cve` / `identifiers.ghsa` (GHSA prefix normalised to `GHSA-`, suffix lower-case). |
| `externalId` (or alert id) | `identifiers.alert_id`. |
| `tags`, `priority`, `assignee`, `attack_phase`, suppression fields, original severity/status | `finding.attributes` (and evidence `metadata`). |
| Alert snapshot | Evidence `content` (JSON), `hash` (`sha256:…`), `size_bytes`, `collected_at`, `summary`, `asset`. |
| Bundle `summary` | `total`, fixed `by_status` and `by_severity` buckets. |
| Bundle `attributes` | `tenant_id`, `exported_by`, `filters`, `limit`, `truncated`, `schema`, `mapping`. |

Finding IDs are `threatdock:alert:<sha256 prefix>` over
`source | externalId | url | alert row id`. ThreatDock upserts alerts on
`(source, externalId)`, so the row id — and therefore the finding ID — is
stable across re-ingestion and across exports. Evidence IDs are derived from the
finding ID, so they are stable too.

The export is read-only and writes an `alerts_exported` audit event.

---

## 5. Case handoff

A handoff packages a set of alerts as a `security-findings` bundle plus a case
envelope, records it in `alert_handoffs`, and optionally delivers it to a
webhook. A handoff is **always recorded before delivery is attempted**, so a
failed or unconfigured webhook never loses the bundle.

### Webhook configuration

Configure per destination through **Settings** (admin UI or `PUT /api/settings`)
or environment variables. A stored setting takes precedence over the
environment; an empty setting falls back to the environment.

| Destination | URL key | Optional bearer token key |
| --- | --- | --- |
| `golekthreat` | `GOLEKTHREAT_HANDOFF_URL` | `GOLEKTHREAT_HANDOFF_TOKEN` |
| `forensis` | `FORENSIS_HANDOFF_URL` | `FORENSIS_HANDOFF_TOKEN` |
| `generic` (default) | `HANDOFF_WEBHOOK_URL` | `HANDOFF_WEBHOOK_TOKEN` |

URL and token values are encrypted at rest by the settings store and masked in
`GET /api/settings`.

Handoff requests go through the same outbound policy as every other integration:

- HTTPS only, port 443, no credentials in the URL, no redirects.
- The destination hostname must be allowlisted (for non-built-in hosts, list it
  in `OUTBOUND_ALLOWED_HOSTS`, e.g. `golekthreat.internal.example,*.example.com`).
- The hostname must resolve to a public address; loopback, link-local,
  private and documentation ranges are refused.

### `POST /api/alerts/handoff`

Select alerts in exactly one of three ways:

1. `alert_ids` — up to 500 ids. Every id must exist in the caller's tenant.
2. `group_key` — a cluster from `GET /api/alerts/groups` (active scope).
3. `filters` — same filter fields as the list (`severity`, `source`, `status`,
   `search`, `start`, `end`, `suppressed`). **Default status is active**
   (`Open`/`In Progress`); use `status: "Active"`, a concrete status, or pass
   `filters.status: "Resolved"` to change that. `limit` defaults to 100 and is
   capped at 500; when more alerts match than `limit`, the request fails with
   `400` instead of silently truncating.

Optional fields: `destination` (`golekthreat` | `forensis` | `generic`, default
`generic`), `case_title` (max 200 characters; defaults to the alert title for a
single alert or `ThreatDock handoff: N alerts`), `notes` (max 2000).

Example — hand off a duplicate cluster:

```bash
curl -X POST http://localhost:5002/api/alerts/handoff \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"destination":"golekthreat","group_key":"cve:CVE-2026-1111","notes":"Escalated from triage"}'
```

Response `201`:

```json
{
  "id": 7,
  "case_key": "TD-20261224-A1B2C3",
  "title": "CVE-2026-1111",
  "destination": "golekthreat",
  "status": "delivered",
  "alert_count": 2,
  "delivery": {
    "attempted": true,
    "status": "delivered",
    "host": "golekthreat.example.com",
    "error": null,
    "delivered_at": "2026-12-24T12:00:00.000Z"
  },
  "handoff": { "version": "1.0", "case_key": "TD-20261224-A1B2C3", "summary": { "total": 2, "...": "..." } },
  "summary": { "total": 2, "by_status": { "open": 2, "...": "..." }, "by_severity": { "critical": 1, "high": 1, "...": "..." } },
  "bundle": { "schema_version": "0.1", "findings": [], "evidence": [], "...": "..." }
}
```

`status` is `delivered`, `recorded` (no webhook configured; import the bundle
manually) or `failed` (the webhook call failed). A failed or unconfigured
delivery still returns `201` because the handoff and its bundle were recorded;
inspect `delivery.error` and retry later.

Audit events: `alert_handoff_created` (`entity_type = "handoff"`), and
`alert_handoff_delivered` / `alert_handoff_delivery_failed` on retry.

### Webhook payload contract

The delivered body is JSON:

```json
{
  "event": "threatdock.case.handoff",
  "handoff": {
    "version": "1.0",
    "case_key": "TD-20261224-A1B2C3",
    "title": "CVE-2026-1111",
    "destination": "golekthreat",
    "notes": "Escalated from triage",
    "severity": "critical",
    "created_at": "2026-12-24T12:00:00.000Z",
    "created_by": "Test Analyst",
    "alert_count": 2,
    "source_alert_ids": [42, 43],
    "summary": { "total": 2, "by_status": {}, "by_severity": {} },
    "filters": { "group_key": "cve:CVE-2026-1111" },
    "source": { "tool": "ThreatDock", "version": "1.0.0", "url": "https://github.com/wahidhendrawan/ThreatDock" }
  },
  "bundle": { "schema_version": "0.1", "findings": [], "evidence": [], "summary": {} }
}
```

Request headers:

- `Content-Type: application/json`
- `X-ThreatDock-Event: case.handoff`
- `X-ThreatDock-Case: <case_key>`
- `Authorization: Bearer <token>` when a token is configured

Any `2xx` response counts as delivered; redirects are disabled and non-`2xx`
responses or transport errors are recorded as failures. Receiver errors are
truncated to 500 characters and never include the full webhook URL.

### Other handoff endpoints

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/alerts/handoffs` | viewer | List handoff metadata, newest first. Filters: `status`, `destination`, `limit` (default 50, max 500). |
| `GET` | `/api/alerts/handoffs/{id}` | viewer | Handoff metadata plus `handoff` envelope and `bundle`. |
| `POST` | `/api/alerts/handoffs/{id}/retry` | editor | Redeliver the stored payload. Returns `400` when the destination is not configured, `409` when already delivered or when the stored payload is incomplete. |

Handoffs form an append-only case trail: a delivered handoff cannot be retried
through the API (a new handoff creates a new `case_key`).

### GolekThreat / Forensis notes and limitations

At the time of writing, GolekThreat and Forensis do not expose a documented
inbound webhook endpoint that accepts an arbitrary external case payload.
ThreatDock therefore ships a generic, documented envelope around a
`security-findings` v0.1 bundle and lets the operator point each destination at
a receiver (a small webhook adapter, an automation workflow, or a future
first-party ingest endpoint). The `handoff` block carries the case key, title,
severity, notes and source alert ids needed to create a case / hunt session;
the `bundle` block is the interoperable data. Treat the destination URL as an
operator-provided adapter contract, not a first-party API guarantee.

---

## 6. Database changes and compatibility

`initializeDatabase` / `migrateSchema` applies these idempotently on startup:

- `ALTER TABLE alerts ADD COLUMN IF NOT EXISTS suppressed_until TIMESTAMPTZ`
- `ALTER TABLE alerts ADD COLUMN IF NOT EXISTS suppressed_reason TEXT`
- `CREATE TABLE IF NOT EXISTS alert_handoffs (...)` with a unique
  `(tenant_id, case_key)` key and `tenant_id` foreign key. After the optional
  partition migration, the table-level key becomes
  `(tenant_id, case_key, created_at)` because PostgreSQL requires the
  partition key in unique constraints, while a small
  `alert_handoff_keys` registry plus `BEFORE INSERT` trigger keeps
  `(tenant_id, case_key)` globally unique across all partitions (section 10).
- Indexes on `alerts(suppressed_until)` and
  `alert_handoffs(tenant_id, created_at DESC)` /
  `alert_handoffs(tenant_id, status)` / `alert_handoffs(created_at)`.
- `ensure_alert_handoff_partitions(months_ahead)` and
  `prune_old_alert_handoffs(retention_days)` SQL functions used by retention
  and by the optional partition migration (see section 10).

No existing column changes type or loses data. Alerts created before the upgrade
have `NULL` suppression fields and are treated as unsuppressed.

`alert_handoffs.payload` stores the full handoff envelope (including the
bundle) as JSON text. Bundles are immutable once recorded, matching the
append-only case-trail model. Retention pruning (section 10) removes expired
handoffs by `created_at`; the default window is 180 days.

---

## 7. Web UI

The **Triage & Handoff** page (`/triage`, sidebar entry "Triage & Handoff")
exposes the triage API in the browser. It is available to every authenticated
role; when the session's highest role is `viewer` the mutating controls are
disabled and explained in the page, while the API continues to enforce `editor`
for every write. Components live in `frontend/src/components/triage/` and the
shared API/payload helpers in `frontend/src/lib/triageApi.js`.

| Area | What it does | API |
| --- | --- | --- |
| Alert Fatigue | KPI strip (actionable backlog, snoozed, unassigned actionable, SLA overdue, SLA due within 24h, oldest actionable age) plus severity, priority, aging, noisiest-source, assignee and status breakdowns. Truncated analysis windows are flagged. | `GET /api/alerts/fatigue` |
| Triage Queue | Filter and search alerts, select alerts (including across pages), then apply status, priority, assignee/unassign, SLA (or clear), tags, attack phase, case summary and a snooze window/clear in one request. The page shows the active target and reports updated/skipped counts. | `GET /api/alerts`, `POST /api/alerts/triage` |
| Duplicate Clusters | Scope (active/all), dedupe mode (exact or fuzzy with a similarity threshold), minimum cluster size, singleton toggle and search; expand a cluster to inspect member alerts; "Triage cluster" sends `group_key`, while "Hand off" opens the handoff form with that cluster preselected. Fuzzy summaries show the threshold and number of attached alerts, and mixed clusters show their advisory anchor. | `GET /api/alerts/groups`, `POST /api/alerts/triage`, `POST /api/alerts/handoff` |
| Export | Builds an export with format (`security-findings`, `json` or `csv`), limit and list filters, downloads the file in the browser and reports the `X-ThreatDock-Export-Count` / `X-ThreatDock-Export-Truncated` metadata and filename. | `GET /api/alerts/export` |
| Case Handoff | Creates a handoff from selected alerts, a duplicate cluster or matching filters; choose destination, case title and notes; shows the case key, delivery state, bundle summary and a bundle download. | `POST /api/alerts/handoff` |
| Handoff History | Filter by status or destination, inspect a recorded handoff's envelope and bundle summary, download the bundle and retry failed or recorded deliveries (once a destination webhook is configured). Delivered handoffs are not retryable. | `GET /api/alerts/handoffs`, `GET /api/alerts/handoffs/{id}`, `POST /api/alerts/handoffs/{id}/retry` |

Per-alert snoozing is also available from the expanded alert panel on **Security
Alerts** (`/alerts`): choose an expiry (with `+24h` / `+3d` / `+7d` shortcuts),
enter the required reason and save, or clear an active suppression. Snoozed
alerts show a "Snoozed" badge in the alert row.

Handoff webhook URLs and bearer tokens for GolekThreat, Forensis and the generic
destination are configured under **Settings → Notifications → Case Handoff
Webhooks**. The values are encrypted at rest and masked in `GET /api/settings`;
the HTTPS and `OUTBOUND_ALLOWED_HOSTS` rules above still apply. Saving settings
requires an admin role, while creating and retrying handoffs requires an editor
role.

## 8. Tests

```bash
cd backend
npm test
```

New suites:

- `__tests__/triage.test.js` — security-findings schema validation (AJV 2020-12
  against the vendored v0.1 schemas), severity/status mapping, stable IDs,
  dedupe grouping, fatigue metrics, update validation and CSV safety.
- `__tests__/handoff.test.js` — request validation, envelope building, settings
  precedence and webhook delivery outcomes.
- `__tests__/alertTriage.integration.test.js` — HTTP-level triage, suppression,
  history, grouping, export and tenant-isolation tests.
- `__tests__/alertHandoff.integration.test.js` — HTTP-level export filters,
  handoff recording, webhook delivery, retry and tenant-isolation tests.
- `__tests__/fuzzyDedupe.test.js` — title similarity heuristics, deterministic
  strong-key preservation, anchoring, threshold/scope controls, blocking and
  fuzzy group-key parsing/resolution.
- `__tests__/fuzzyDedupe.integration.test.js` — HTTP-level fuzzy clusters, key
  validation, fuzzy cluster triage and handoff, tenant isolation and RBAC.
- `__tests__/retention.test.js` — retention config/clamping, SQL-function and
  fallback pruning paths, status aggregation, partition SQL builders and the
  partition migration orchestration.
- `__tests__/retention.integration.test.js` — admin retention status/run
  endpoints, validation, RBAC and audit events.
- `__tests__/stix.test.js` / `__tests__/taxii.integration.test.js` — STIX 2.1
  mapping and the read-only TAXII 2.1 server (see `docs/STIX_TAXII.md`).

The HTTP tests use `backend/test-helpers/fakeDb.js`, an in-memory database fake
that understands only the SQL emitted by the alert routes; unsupported SQL
throws so route changes cannot silently bypass coverage.

The frontend suite (`cd frontend && CI=true npm run test:ci`) covers the triage
helpers, per-alert suppression in the alert list, and the Triage & Handoff
workspace (bulk triage by alert or cluster, export metadata, handoff
creation/detail/retry, exact/fuzzy cluster controls and viewer read-only
behaviour). CI runs this suite and a production frontend build in addition to
the backend tests.

---

## 9. Known limitations and follow-ups

- **UI scale.** The triage queue is server-paginated at 100 alerts per page and
  bulk triage/handoff accept at most 500 alerts per request, so very large
  selections should use filters or cluster handoff. The handoff detail view
  shows the bundle summary and offers the bundle download rather than rendering
  the full envelope inline.
- **Fuzzy dedupe is opt-in and heuristic.** Default grouping remains
  deterministic. `mode=fuzzy` clusters paraphrased title-only alerts and
  attaches them to a matching CVE/GHSA anchor; it never merges two different
  CVE/GHSA groups, and fuzzy keys change when cluster membership changes.
  Indicators other than CVE/GHSA in the alert text are not used for grouping.
  Very large title-only sets use token blocking, so unrelated titles with no
  shared token or exact normalised title are not compared.
- **Fatigue metrics analyse at most the 20,000 most recent alerts** for the
  tenant; `truncated: true` signals the cap. Export and group analysis are
  capped at 5,000; triage and handoff at 500 alerts per request.
- **One primary group per alert.** An alert mentioning several CVEs joins only
  the first one; cross-CVE correlation remains the job of the existing
  `correlated_findings` engine.
- **Handoff delivery is at-most-once per POST.** A timeout where the receiver
  actually accepted the payload can produce a `failed` record; retry may create
  a duplicate case on the receiver unless it deduplicates by `case_key`.
- **No first-party GolekThreat/Forensis ingest endpoint is assumed.** The
  webhook envelope is the contract; see the notes above.
- **CSV formula neutralisation prefixes a single quote** to cells starting with
  formula characters. Consumers that need the untouched value should use
  `format=json` or `format=security-findings`.
- **Retention is global and time-based.** Alerts, case handoffs and audit logs
  are pruned by window (`ALERT_RETENTION_DAYS`, `ALERT_HANDOFF_RETENTION_DAYS`,
  `AUDIT_RETENTION_DAYS`) regardless of tenant or workflow state. On a fresh
  install without `scripts/migrate-partitioning.js`, alert pruning only removes
  terminal alerts whose `updated_at` is past the window. Partition migration is
  manual and requires a maintenance window; see section 10.

---

## 10. Retention and `alert_handoffs` partitioning

Retention runs weekly in the backend scheduler and can also be triggered by an
admin through the API:

| Job | Schedule | Function |
| --- | --- | --- |
| Alert retention | Sunday 03:00 | `pruneOldAlerts` → `prune_old_alerts(days)` or terminal-alert fallback |
| Handoff retention | Sunday 03:15 | `ensure_alert_handoff_partitions` → `prune_old_alert_handoffs(days)` (partition-aware) |
| Audit retention | Monday 02:00 | `pruneOldAuditLogs` |

Configuration (environment variables):

| Variable | Default | Meaning |
| --- | --- | --- |
| `ALERT_RETENTION_DAYS` | `90` | Alert retention window (1–3650 days). |
| `ALERT_HANDOFF_RETENTION_DAYS` | `180` | Case handoff retention window (1–3650 days). |
| `AUDIT_RETENTION_DAYS` | `90` | Audit log retention window (1–3650 days). |
| `RETENTION_BATCH_SIZE` | `5000` | Batch size for the fallback `DELETE` path (100–50000). |
| `HANDOFF_PARTITION_LOOKAHEAD_MONTHS` | `3` | Future monthly partitions maintained by the weekly job (0–120). |

### Admin endpoints

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| `GET` | `/api/retention/status` | admin | Retention config, row/oldest/newest stats per table and `alert_handoffs` partition state. |
| `POST` | `/api/retention/run` | admin | Run retention for `target` = `all`, `handoffs`, `alerts` or `audit`. `days` optionally overrides the window for a single target. |

```bash
# Inspect windows, table sizes and partitions
curl http://localhost:5002/api/retention/status \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Prune handoffs older than 365 days now
curl -X POST http://localhost:5002/api/retention/run \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":"handoffs","days":365}'
```

`POST /api/retention/run` rejects unknown fields, invalid targets, out-of-range
`days` and `days` combined with `target: "all"` (`400`). Every run writes a
`retention_run` audit event (`entity_type: "retention"`, metadata with target,
days and results). Retention is global across tenants, so both endpoints
require `admin`; `editor`/`viewer` receive `403`.

### Optional monthly partitioning

`alert_handoffs` is created as a plain table for compatibility. To switch an
existing deployment to PostgreSQL declarative range partitioning keyed on
`created_at`:

```bash
cd backend
npm run migrate:handoff-partitioning -- --dry-run   # print the SQL plan
npm run migrate:handoff-partitioning                # perform the migration
```

The migration:

1. Locks `alert_handoffs` (`ACCESS EXCLUSIVE`) inside one transaction and renames
   the old table to `alert_handoffs_unpartitioned`.
2. Creates a partitioned parent with `PRIMARY KEY (id, created_at)` and
   `UNIQUE (tenant_id, case_key, created_at)`, plus monthly partitions covering
   every month present in the old data through `now + 24 months`.
3. Copies rows (preserving ids and `COALESCE(created_at, CURRENT_TIMESTAMP)`),
   resets the `alert_handoffs_id_seq` sequence, backfills the
   `alert_handoff_keys` registry, installs the `BEFORE INSERT` key trigger,
   drops the old table and recreates the indexes.
4. Installs `ensure_alert_handoff_partitions` and `prune_old_alert_handoffs`.

It is idempotent: a table that is already partitioned only gets the functions
and missing future partitions. Schedule it during a maintenance window; while
the lock is held, handoff writes wait.

`prune_old_alert_handoffs(days)` drops whole `alert_handoffs_YYYY_MM` partitions
whose upper bound is at or before the cutoff, then deletes any remaining old
rows (for example rows in the current boundary month or a manually attached
partition), and returns the total removed. On a plain table it performs the
`DELETE` only. `ensure_alert_handoff_partitions(months_ahead)` creates missing
future month partitions; both are no-ops on a plain table.

- **Uniqueness after partitioning.** PostgreSQL requires the partition key in
  unique constraints, so the table-level key becomes
  `UNIQUE (tenant_id, case_key, created_at)`. `createSchema` and the migration
  keep a non-partitioned `alert_handoff_keys (tenant_id, case_key)` registry
  populated by a `BEFORE INSERT` trigger, so `(tenant_id, case_key)` remains
  globally unique across partitions; a duplicate key still raises a unique
  violation that the handoff route retries with a new key. `case_key`
  generation is unchanged. The key registry is not pruned by retention (one
  small row per case key ever created), so a pruned case key is never reused.
- **Id lookups.** `GET /api/alerts/handoffs/{id}` and retries look up by `id`
  (and `tenant_id`), which is not the partition key; with many partitions those
  lookups scan partitions. Retention keeps the partition count bounded.
- **Migration tested with a database fake, not a live PostgreSQL server in CI.**
  Dry-run the migration and take a backup before running it in production.

---

## 11. STIX 2.1 / TAXII 2.1

The same alerts are exposed read-only as STIX 2.1 through a TAXII 2.1 server at
`/taxii2/` through nginx (backend `/api/taxii2/` and `/api/v1/taxii2/`). It reuses the existing
JWT/tenant boundary and `viewer` role, supports the `alerts` and
`active-alerts` collections, `added_after`/`next` paging and `match[...]`
filters. See [`docs/STIX_TAXII.md`](STIX_TAXII.md) for the endpoint contract,
alert-to-STIX mapping and limitations.
