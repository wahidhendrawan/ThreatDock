# Security Graph fixtures

Multi-source `security-findings` bundles used by the Unified Security Graph
tests and the CI end-to-end smoke flow. See
[`docs/SECURITY_GRAPH.md`](../../../docs/SECURITY_GRAPH.md) for the engine
contract.

## Vendor copies (`vendor/`)

Read-only copies of the upstream examples from
[`wahidhendrawan/security-findings`](https://github.com/wahidhendrawan/security-findings)
(`examples/`, GPL-3.0). They keep their original content and are used to prove
that the ingest accepts real v0.1/v0.2 producer output:

| File | Schema | Source | Content |
| :--- | :--- | :--- | :--- |
| `bundle-v01.json` | 0.1 | PagerWesi | Legacy v0.1 export (6 findings, no v0.2 fields). |
| `bundle-pagerwesi.json` | 0.2 | PagerWesi | Same findings as v0.2, with triage/priority/retest fields. |
| `bundle-kalascan.json` | 0.2 | KalaScan | 7 repository findings with `attributes.iocs` and `attributes.ttp`. |
| `bundle-triage.json` | 0.2 | ExampleTriage | Synthetic triage export (shop web app, CVE-2026-1111, build runner). |

## Scenario bundles

Authored by `backend/scripts/generate-graph-fixtures.js` (run it to regenerate;
it also validates every bundle and prints the expected clusters). They
deliberately overlap assets, identifiers, IOCs, ATT&CK techniques and evidence
hashes with each other and with the vendor examples:

| File | Schema | Source | What it adds |
| :--- | :--- | :--- | :--- |
| `vulnboard-shop-cve.v0.2.json` | 0.2 | VulnBoard | CVE-2026-1111 + CVSS/EPSS/KEV on `https://shop.acme.example`; reflected XSS on the same web app. |
| `forensis-incident.v0.2.json` | 0.2 | Forensis | Exploit attempt on the checkout API; build-runner-07 beaconing to `203.0.113.10` (IOC + T1071). |
| `threatdock-alerts.v0.2.json` | 0.2 | ThreatDock | Alert snapshot for CVE-2026-1111 on the shop; GHSA-2026-abcd-efgh on `acme/demo-extension`. |
| `golekthreat-campaign.v0.2.json` | 0.2 | GolekThreat | Malicious npm campaign on the repository; same C2 IP + Discord webhook URL + T1567.004; host hunt finding. |
| `pagerwesi-repo-audit.v0.1.json` | 0.1 | PagerWesi | Legacy repository audit: hardcoded secrets on `config.env` / `install.js`; one evidence record shares the KalaScan content hash. |

## Expected graph after ingesting all 9 bundles

`26` distinct findings (32 finding records; PagerWesi's v0.1 and v0.2 bundles
share finding ids and v0.2 wins), `15` assets, `26` identifiers, `2` IOCs, `9`
ATT&CK techniques, `26` evidence nodes and `181` edges (including 2 cross-tool
`evidence_related` links). Correlation produces 3 clusters:

| Cluster | Findings | Sources | Main signals |
| :--- | :---: | :--- | :--- |
| `acme/demo-extension` (`cross_tool`) | 14 | ExampleTriage, Forensis, GolekThreat, KalaScan, PagerWesi, ThreatDock | shared repository/host assets, IOC `203.0.113.10`, Discord webhook URL, T1567.004/T1105/T1552*/T1071, GHSA-2026-abcd-efgh |
| `acme/shop` (`cross_tool`) | 6 | ExampleTriage, Forensis, ThreatDock, VulnBoard | shared web app asset, CVE-2026-1111; 3-finding duplicate group |
| `/home/runner/work/demo/demo/src/config.py` (`same_tool`) | 3 | PagerWesi | shared file asset; 3-finding same-title duplicate group |

The three unclustered findings are the vendor PagerWesi findings on the AWS
account and GCP resources, which share no signal with another finding.

## Trying it manually

```bash
BASE=http://localhost:5002
TOKEN=$(curl -fsS -X POST "$BASE/auth/local-login" -H 'Content-Type: application/json' \
  -d '{"username":"threatdock","password":"<AUTH_PASSWORD>"}' | jq -r '.access_token')

for f in backend/fixtures/security-graph/vendor/*.json backend/fixtures/security-graph/*.json; do
  curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data-binary @"$f" "$BASE/api/graph/ingest" >/dev/null
done

curl -fsS -H "Authorization: Bearer $TOKEN" "$BASE/api/graph/summary" | jq '.counts, .clusters.top[].title'
```

The CI `e2e-smoke.yml` workflow runs the same ingest through the public API and
then drives the Security Graph page with Playwright.
