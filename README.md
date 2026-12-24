# ThreatDock 🛡️

[![CI](https://github.com/wahidhendrawan/ThreatDock/actions/workflows/ci.yml/badge.svg)](https://github.com/wahidhendrawan/ThreatDock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wahidhendrawan/ThreatDock?sort=semver)](https://github.com/wahidhendrawan/ThreatDock/releases/latest)
[![License](https://img.shields.io/github/license/wahidhendrawan/ThreatDock)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/wahidhendrawan/ThreatDock/badge)](https://scorecard.dev/viewer/?uri=github.com/wahidhendrawan/ThreatDock)
[![Pages](https://img.shields.io/badge/docs-🌐-orange.svg)](https://wahidhendrawan.github.io/ThreatDock/)

**Centralized Threat Intelligence & Security Alert Dashboard**

ThreatDock is a professional-grade security alert aggregator and threat intelligence platform. It seamlessly integrates multiple OSINT sources, CVE databases, and private intelligence feeds into a unified, actionable dashboard. Designed for security researchers and SOC analysts, it enables rapid identification, tracking, and response to emerging threats.

---

## 📸 Screenshot Gallery

| Dashboard | Description |
|---|---|
| **Main Dashboard** | Real-time KPI metrics (total alerts, critical incidents, assets monitored), severity distribution chart, alert timeline with filtering, and active case queue |
| **IntelOperations** | Live source-health pulse with animated indicators, manual fetch controls, ingestion history log, and IOC registry with export controls |
| **Asset Management** | Full inventory with CVE mapping, vendor risk scoring, indicator correlation, and per-asset threat details |
| **Alert Details** | Deep-dive view with severity badge, MITRE ATT&CK distribution, cross-source correlation graph, case ownership, SLA tracking, and audit trail |
| **Triage & Handoff** | Alert-fatigue KPIs, bulk triage queue with snooze/suppression, duplicate clusters, security-findings/JSON/CSV export, and case handoff trail with retry |
| **Settings** | UI-driven API key management (25+ integrations) with active validation badges, notification webhook config (Slack, Teams, Telegram, n8n), and threshold customization |
| **Correlations** | Visual relationship mapping between alerts, indicators, assets, and vendors — unified threat context in one view |

---

## ℹ️ About

ThreatDock is designed to centralize and automate the workflow of Security Operations Centers (SOC) and threat hunters. By aggregating external attack surface management (EASM) data, digital risk protection (DRP), and threat intelligence (TI) into a single pane of glass, ThreatDock drastically reduces the mean time to detect (MTTD) and mean time to respond (MTTR) to emerging threats and active exposures.

---

## 🚀 Key Features

### Intelligence & Ingestion
- **Intelligent Aggregation**: Unified feed from GitHub Security Advisories, NVD CVEs, Red Hat Security, AlienVault OTX, ThreatFox, and RSS feeds.
- **Advanced Ingestion**: Built-in collectors for SANS ISC, CISA (US-CERT), BleepingComputer, Dark Reading, and more.
- **IOC Registry**: Automatic extraction and correlation of CVEs, IPs, domains, hashes from all ingested sources.
- **CISA KEV / FIRST EPSS**: Automatic enrichment of CVEs with Known Exploited Vulnerability and Exploit Prediction scoring.
- **Cross-Source Correlations**: AI-free correlation engine linking alerts, indicators, assets, and vendors into unified findings.
- **Resilient Fetch**: Exponential backoff retry (per-source config) for NVD, OTX, and other external sources.

### Performance & Architecture (v1.2)
- **Batch Database Operations**: Bulk INSERT (1000 rows) for alerts, indicators, and CVE enrichment — 10-50x faster ingestion.
- **Worker Thread Processing**: CPU-intensive correlation rebuild runs in a dedicated worker thread — no event loop blocking.
- **Real-Time WebSocket Updates**: Dashboard, alerts, and IntelOperations auto-refresh via Socket.IO — no manual refresh needed.
- **Server-Side Pagination**: Scalable `{data, total, page, limit}` response format for alerts, assets, indicators, and correlations.
- **In-Memory Job Queue**: Lightweight queue with optional Redis/Bull backing for parallel source fetching.
- **Settings Cache**: 5-minute TTL cache on runtime settings reduces redundant DB queries per fetch cycle.
- **Redis Service**: Optional Redis 7 service for production-grade queue persistence and caching.
- **N+1 Query Elimination**: Word-index-based asset matching replaces O(n*m) nested loops in correlation engine.
- **Data Retention**: Weekly automatic pruning of alerts older than 90 days (configurable).
- **In-Memory Rate Limiter**: Per-IP sliding window — auth 120/min, API 600/min.
- **Decoupled Scheduler**: Cron jobs run via `process.nextTick` to prevent "missed execution" during long fetch cycles.

### Platform & UX
- **Real-Time Live Indicators**: IntelOperations shows live source-health pulse with animated dot indicators.
- **PWA Support**: Service worker with network-first caching, manifest.json, and push notification support.
- **Swagger/OpenAPI Docs**: Self-hosted interactive API documentation at `/api/docs` (no CDN dependencies).
- **Manual Fetch Trigger**: "Fetch Sources" button in IntelOperations triggers immediate ingestion cycle.
- **Timeout Safety**: 30-minute automatic lock reset for stuck ingestion runs.
- **Parallel Notifications**: Slack, Teams, Telegram, and n8n webhooks sent concurrently via `Promise.allSettled`.
- **Dark/Light Theme Toggle**: Built-in theme switcher with localStorage persistence.

### Detection & Response
- **Contextual Asset Intelligence**: Deeply enriches assets with mapped CVEs, active IOCs, vendor risks, and OSINT findings.
- **Unified Risk Prioritization**: Single scoring system across External Assets, Digital Risk, Brand Exposure, and Third-Party Risk Management.
- **Case Management Workflow**: Alert ownership, priority, SLA dates, tags, summaries, comments, and audit history for SOC triage.
- **Alert Triage & Fatigue Control**: Validate triage fields, bulk-update up to 500 alerts, snooze/suppress noisy alerts with an expiring reason, and track the actionable backlog, aging, SLA risk and noisiest sources (`GET /api/alerts/fatigue`).
- **Duplicate / Correlation Clusters**: Group alerts that share a CVE, GHSA or normalised title across sources and triage the whole cluster in one call (`GET /api/alerts/groups`, `POST /api/alerts/triage` with `group_key`).
- **Standard Export & Case Handoff**: Export alerts as a `security-findings` v0.1 bundle, JSON or CSV, and hand a case off to GolekThreat, Forensis or a generic webhook with retry (`GET /api/alerts/export`, `POST /api/alerts/handoff`).
- **Operational Intel Health**: Collector health dashboard, ingestion history, IOC registry, and cross-source correlations.
- **Context-Rich Threat Analysis**: Visual MITRE ATT&CK distribution and deep correlation mapping.
- **Dynamic Configuration**: UI-driven API key management with active validation status.
- **IOC Export**: Export indicators in JSON, CSV, or STIX 2.1 format for SIEM ingestion (`GET /api/intelligence/indicators/export`).

### Infrastructure
- **Enterprise Architecture**: Built-in Nginx Reverse Proxy handles API routing transparently.
- **PostgreSQL 16**: With composite indexes for time-series query performance.
- **Docker Compose**: Single-command deployment with 5 services (postgres, redis, backend, frontend, db-backup).
- **Automated DB Backups**: `db-backup` service runs `pg_dump` every 6 hours with 30-day retention.
- **Error Monitoring**: Global unhandled rejection/exception capture with rotating log files and optional webhook alerts.
- **Automated Notifications**: Slack, Microsoft Teams, Telegram, and n8n webhooks with customizable severity thresholds.
- **NVD Optimization**: Payload stripping reduces CVE response size by 90%+, AbortController timeout, 24h polling window.

---

## 🛠️ Tech Stack
- **Frontend**: React 18, React Router, Recharts, Lucide Icons, Vanilla CSS (Premium Dark/Light Themes), Socket.IO Client
- **Backend**: Node.js, Express.js, Socket.IO, Worker Threads, node-cron
- **Database**: PostgreSQL 16, optional Redis 7 for queue
- **Infrastructure**: Docker, Docker Compose, Nginx Reverse Proxy

---

## 🏁 Quick Start

### 1. Prerequisites
- Docker & Docker Compose installed.

### 2. Configuration
Clone the repository and prepare your environment variables:
```bash
git clone https://github.com/wahidhendrawan/ThreatDock.git
cd ThreatDock/backend
cp .env.example .env
```
Edit `.env` and add your API keys to enable full intelligence enrichment. The default local administrator will be seeded using `AUTH_USER` and `AUTH_PASSWORD`.

Set `SETTINGS_ENCRYPTION_KEY` (for example `openssl rand -hex 32`) before the first start; the backend refuses to store secret settings without it. Existing installs keep reading values encrypted under the old `JWT_SECRET`/built-in key derivation, and `docker compose exec backend node scripts/migrate-encrypt-credentials.js` re-encrypts them with the new key.

### 3. Deployment
Run the entire stack using Docker:
```bash
docker compose up -d --build
```

PostgreSQL data is persisted on the host at `./data/postgres` (in a major-version directory such as `./data/postgres/19/docker`). To override the default database credentials, set `POSTGRES_DB`, `POSTGRES_USER`, and `POSTGRES_PASSWORD` before starting. Upgrading from an older PostgreSQL major version requires migrating the existing cluster (for example with `pg_upgrade`) before starting the new image.

### 4. Access
- **Dashboard**: `http://localhost:3000` / `https://frontend.threatdock.orb.local`
- **Default login**: As configured in `.env` (`AUTH_USER` / `AUTH_PASSWORD`)
- **API Documentation**: `http://localhost:3000/api/docs`
- **Backend Health** (published on loopback only): `http://localhost:5002/`
- **Liveness / readiness**: `http://localhost:5002/healthz` and `http://localhost:5002/readyz`
- **Prometheus metrics**: `http://localhost:5002/metrics`

---

## 🔔 Alert Notifications

ThreatDock supports multi-channel alert notifications with per-channel configuration and customizable severity thresholds (`NOTIFY_THRESHOLD`):

| Channel | Config | Severity Filter |
|---|---|---|
| **Slack** | `SLACK_WEBHOOK_URL` | `NOTIFY_THRESHOLD` (High, Medium, Low) |
| **Microsoft Teams** | `TEAMS_WEBHOOK_URL` | `NOTIFY_THRESHOLD` |
| **Telegram** | `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` | `NOTIFY_THRESHOLD` |
| **n8n / Custom Webhook** | `N8N_WEBHOOK_URL` | `NOTIFY_THRESHOLD` |

Example notification rule config:

```json
// Sent via NOTIFICATION_RULES env var
[
  {
    "channel": "slack",
    "trigger": "cvssScore >= 7.0 || kev === true",
    "template": "Critical CVE {{cve_id}}: {{description[:200]}}"
  },
  {
    "channel": "telegram",
    "trigger": "epssScore > 0.1",
    "template": "High EPSS: {{cve_id}} ({{epssScore}})"
  }
]
```

All channels are dispatched concurrently via `Promise.allSettled` — one channel failure does not block others.

---

## 🎯 Alert Triage & Case Handoff

ThreatDock includes a full triage loop that keeps alert volume under control and
makes handoff to the rest of the portfolio repeatable:

- **Suppress / snooze** alerts with a required reason and a bounded expiry; terminal
  statuses clear suppression automatically.
- **Group duplicates** by CVE, GHSA or normalised title and triage an entire cluster
  with one request.
- **Measure alert fatigue** through the actionable backlog, unassigned and SLA-overdue
  counts, aging buckets and the noisiest sources.
- **Export** the current alert set as a [`security-findings`](https://github.com/wahidhendrawan/security-findings)
  v0.1 bundle (validated against the vendored v0.1 JSON Schemas), raw JSON or CSV.
- **Hand off** a case to GolekThreat, Forensis or a generic webhook. Every handoff is
  recorded before delivery is attempted, so a failed or unconfigured webhook never
  loses the bundle; failed deliveries can be retried with the stored payload.

```bash
# Triage a duplicate cluster
curl -X POST http://localhost:5002/api/alerts/triage \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"group_key":"cve:CVE-2026-1111","status":"In Progress","priority":"P1","assignee":"alice"}'

# Export open critical alerts as a security-findings v0.1 bundle
curl "http://localhost:5002/api/alerts/export?status=Open&severity=Critical" \
  -H "Authorization: Bearer $TOKEN"

# Hand off to GolekThreat (configure GOLEKTHREAT_HANDOFF_URL / _TOKEN first)
curl -X POST http://localhost:5002/api/alerts/handoff \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"destination":"golekthreat","group_key":"cve:CVE-2026-1111"}'
```

Handoff webhooks are HTTPS-only and must be allowlisted through
`OUTBOUND_ALLOWED_HOSTS`; configure URLs and tokens via Settings or
`GOLEKTHREAT_HANDOFF_URL`, `FORENSIS_HANDOFF_URL` and `HANDOFF_WEBHOOK_URL`.
See [docs/ALERT_TRIAGE_HANDOFF.md](docs/ALERT_TRIAGE_HANDOFF.md) for the full
contract, mapping tables, metric definitions and limitations.

The same workflow is available in the UI: open **Triage & Handoff** in the sidebar
to review fatigue metrics, bulk-triage selected alerts or an entire duplicate
cluster, snooze alerts with a required reason, export a bundle and create or
retry a case handoff. Per-alert snoozing lives in the expanded alert panel on
**Security Alerts**, and handoff webhook URLs/tokens are configured under
**Settings → Notifications → Case Handoff Webhooks**.

---

## 📊 Supported Integrations
| Source | Type | Description | Config |
| :--- | :--- | :--- | :--- |
| **AlienVault OTX** | IOC / Pulses | Subscription-based threat pulses | `OTX_API_KEY` |
| **ThreatFox** | IOCs | Real-time malware indicators | `THREATFOX_AUTH_KEY` |
| **MISP** | Threat Intel | Community-driven threat sharing. Supports any MISP-compatible instance | `MISP_URL` + `MISP_API_KEY` |
| **NVD / GitHub** | CVEs | Vulnerability data and security advisories | `NVD_API_KEY` + `GITHUB_TOKEN` |
| **Red Hat Security** | CVEs | Red Hat product vulnerability data | Built-in |
| **CISA KEV / FIRST EPSS** | Exploit Prioritization | Known exploited vulnerability and exploit-probability enrichment | Built-in |
| **BreachDirectory (RapidAPI)** | Credential Exposure | Credential breach lookup | `BREACHDIRECTORY_RAPIDAPI_KEY` |
| **IntelOwl** | Analysis | Comprehensive malware & file analysis | `INTELO_OWL_API_KEY` |
| **URLScan.io** | Brand Exposure | Domain and brand monitoring | `URLSCAN_API_KEY` |
| **SecurityTrails** | Domain Intel | Passive DNS and domain intelligence | `SECURITYTRAILS_API_KEY` |
| **IntelX** | Dark Web | Dark web intelligence and breach data | `INTELX_API_KEY` |
| **VirusTotal** | IOC | File hash and URL reputation | `VIRUSTOTAL_API_KEY` |
| **RSS Feeds** | News | Customizable RSS intelligence feeds | `.env` feed URLs |

### MISP Integration

Connect ThreatDock to any MISP instance for bidirectional intelligence sharing:

```env
MISP_URL=https://misp.internal
MISP_API_KEY=your-misp-api-key
```

ThreatDock will:
- Import MISP events as correlated findings
- Enrich CVEs, IPs, and domains shared across MISP events
- Link MISP attributes to assets and vendors in the ThreatDock inventory

---

## 📡 API Documentation

Interactive API documentation is available at `/api/docs` when the backend is running:

```bash
# OpenAPI 3.0 spec
curl http://localhost:5002/api/docs.json

# Swagger UI
open http://localhost:3000/api/docs
```

### Key Endpoints
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/alerts?page=&limit=` | Paginated alerts with filters |
| `GET` | `/api/alerts/export?format=security-findings` | Alert export: security-findings v0.1 bundle, JSON or CSV |
| `GET` | `/api/alerts/fatigue` | Alert-fatigue, aging and SLA backlog metrics |
| `GET` | `/api/alerts/groups` | Duplicate / correlation clusters for bulk triage |
| `POST` | `/api/alerts/triage` | Bulk triage, assignment, suppression or suppression clear |
| `POST` | `/api/alerts/handoff` | Create a case handoff and deliver it to a webhook |
| `GET` | `/api/alerts/handoffs` | Recorded case handoffs (metadata) |
| `GET` | `/api/alerts/handoffs/{id}` | Handoff record with handoff envelope and bundle |
| `POST` | `/api/alerts/handoffs/{id}/retry` | Redeliver a recorded or failed handoff |
| `GET` | `/api/assets?page=&limit=` | Paginated asset inventory |
| `GET` | `/api/intelligence/indicators` | IOC registry |
| `GET` | `/api/intelligence/indicators/export?format=csv` | IOC export (json, csv, stix) |
| `GET` | `/api/intelligence/correlations` | Correlated findings |
| `GET` | `/api/ingestion/health` | Source health status |
| `POST` | `/api/ingestion/fetch` | Manual source fetch trigger |
| `POST` | `/auth/local-login` | Authentication |

---

## 🧪 Testing

```bash
cd backend
npm test
```

Unit tests cover intelligence service (severity normalization, CVE extraction, domain parsing, indicator type detection), in-memory cache module (set/get/TTL/del/flush), job queue (buffered processing), API observability, and frontend UI flows. Alert triage tests additionally validate `security-findings` v0.1 export bundles against the vendored JSON Schemas (AJV 2020-12) and exercise triage, suppression, dedupe, fatigue, handoff and webhook retry over HTTP with an in-memory database fake.

### Frontend Unit Tests
```bash
cd frontend
CI=true npm run test:ci
```

The suite covers authentication, filters, alert-list triage and suppression,
settings, and the Triage & Handoff workspace (fatigue metrics, bulk triage by
alert or cluster, export metadata, handoff creation/detail/retry and viewer
read-only controls). CI runs these unit tests and a production frontend build
alongside the backend suite.

### Browser E2E Tests
Start the Docker Compose stack first, then run Playwright against the frontend proxy. The authenticated scenario requires the seeded administrator credentials.

```bash
docker compose up -d --build
cd frontend
npx playwright install chromium
E2E_BASE_URL=http://localhost:3000 \
E2E_USERNAME="${AUTH_USER:-threatdock}" \
E2E_PASSWORD="$AUTH_PASSWORD" \
npm run test:e2e
```

The suite verifies liveness (including a correlation ID response header), the local login form, self-hosted Swagger UI/OpenAPI, authenticated dashboard access, the Settings route, and the authenticated Triage & Handoff workspace.

### Performance Baseline
The portable Node.js benchmark exercises public read endpoints and, when `PERF_AUTH_TOKEN` is supplied, protected read endpoints. It reports P50/P95 latency and error rate as JSON. The default acceptance thresholds are **P95 < 500 ms** and **error rate < 1%**; set `PERF_ENFORCE_THRESHOLDS=true` to return a non-zero exit status when either is exceeded.

```bash
# Public endpoints only
PERF_BASE_URL=http://localhost:5002 \
PERF_ENFORCE_THRESHOLDS=true \
node scripts/benchmark-api.js

# Authenticated endpoints (obtain a JWT from POST /auth/local-login first)
PERF_BASE_URL=http://localhost:5002 \
PERF_AUTH_TOKEN="<jwt>" \
PERF_REQUESTS=50 PERF_CONCURRENCY=5 \
PERF_ENFORCE_THRESHOLDS=true \
node scripts/benchmark-api.js

# Optional sustained load profile (install k6 separately)
k6 run performance/k6/read-api.js
```

The Docker Compose smoke workflow runs the authenticated browser suite and a 30-request, five-concurrent-worker performance baseline against its ephemeral stack.

---

## 🗂️ Deployment Architecture

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│  Nginx:3000  │────▶│  Backend:5002 │────▶│ PostgreSQL   │
│  (Frontend)  │     │  (Express)   │     │  (Postgres)  │
└─────────────┘     │  + Socket.IO │     └──────────────┘
                    │  + Worker    │     ┌──────────────┐
                    │  + Scheduler │────▶│  Redis:6379  │
                    └──────────────┘     │  (Optional)  │
                    ┌──────────────┐     └──────────────┘
                    │  db-backup   │
                    │  (pg_dump    │
                    │   6h cron)   │
                    └──────────────┘
```

---

## 🛡️ Detection & Defensive Context
ThreatDock is designed to facilitate the **Blue Team** workflow. By aggregating various feeds, it provides:
1. **Early Warning**: Automated tracking of new CVEs relevant to your tech stack.
2. **Detection Enrichment**: Export IOCs in CSV/STIX format for ingestion into SIEM (Wazuh/ELK) or EDR.
3. **SOAR Integration**: Built-in webhooks allow easy connection to tools like **n8n** for automated incident response.

---

## 🤝 Contributing
Contributions are welcome! Please feel free to submit a Pull Request.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## 📄 License
This project is licensed under the GNU General Public License v3.0.
