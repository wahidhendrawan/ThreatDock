# STIX 2.1 / TAXII 2.1 Server

ThreatDock exposes its tenant-scoped alerts through a read-only
**TAXII 2.1** server and maps every alert to a **STIX 2.1** object. Existing
REST APIs, authentication, RBAC and tenant isolation are unchanged; TAXII
reuses the same Bearer JWT authentication and `viewer` role.

- Through the nginx frontend (public): `http://localhost:3000/taxii2/`
- Backend direct: `http://localhost:5002/api/taxii2/`
- Versioned API path: `/api/v1/taxii2/`

All TAXII endpoints require `Authorization: Bearer <JWT>`. Discovery is
authenticated as well, so clients must send the token on every request. The
TAXII server is read-only: `can_write` is `false` for every collection and
`POST`/`DELETE` on collection/object resources return `403` (`405` for other
unsupported methods) with `Allow: GET`.

---

## 1. TAXII endpoints

Paths below use the public `/taxii2/` prefix exposed by nginx. When calling
the backend directly, replace `/taxii2/` with `/api/taxii2/` (or
`/api/v1/taxii2/`); discovery links are generated from the request prefix.

| Method | Path | Response |
| --- | --- | --- |
| `GET` | `/taxii2/` | Discovery (`title`, `description`, `default`, `api_roots`) |
| `GET` | `/taxii2/api/` | API Root (`title`, `description`, `versions`, `max_content_length`) |
| `GET` | `/taxii2/api/collections/` | Collection list |
| `GET` | `/taxii2/api/collections/{id}/` | One collection |
| `GET` | `/taxii2/api/collections/{id}/objects/` | Envelope of STIX 2.1 objects |
| `GET` | `/taxii2/api/collections/{id}/manifest/` | Manifest records |
| `GET` | `/taxii2/api/collections/{id}/objects/{object-id}/` | One object in an envelope |
| `GET` | `/taxii2/api/collections/{id}/objects/{object-id}/versions/` | Object versions |

Successful TAXII responses use `Content-Type: application/taxii+json;version=2.1`
and return TAXII error messages (`title`, `description`, `error_id`,
`error_code`, `http_status`) with the same media type on errors.

### Collections

| Collection id | Contents |
| --- | --- |
| `alerts` | Every alert for the authenticated tenant. |
| `active-alerts` | Only `Open` and `In Progress` alerts. |

Both collections advertise `media_types: ["application/stix+json;version=2.1"]`.

### Query parameters

Supported on `objects/` and `manifest/` (and the object-by-id/versions endpoints
where applicable):

| Parameter | Meaning |
| --- | --- |
| `added_after` | ISO timestamp; only objects whose `date_added` is strictly later are returned. |
| `limit` | Page size, `1..1000`; default `100`. |
| `next` | Opaque token from the previous page's `next` field. |
| `match[id]` | Comma-separated STIX object ids (OR). |
| `match[type]` | Comma-separated object types (`vulnerability`, `indicator`, `observed-data`). |
| `match[version]` | Comma-separated `modified` timestamps. |
| `match[spec_version]` | Comma-separated STIX spec versions; only `2.1` is produced. |

Responses include `X-TAXII-Date-Added-First` and `X-TAXII-Date-Added-Last`
headers. Objects are returned oldest-added first, with the alert id as a
stable tie-breaker. When no object matches, the `objects` key is omitted and
`more` is `false`.

Malformed `added_after`, `limit` or `next` values return `400`. Requests whose
`Accept` header does not allow `application/taxii+json` (for example
`text/html`) return `406`. `*/*` and requests without an `Accept` header are
accepted for convenience with generic TAXII clients.

### Example

```bash
# Get a token through the normal login API, then discover the server
curl -s http://localhost:5002/api/taxii2/ \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/taxii+json;version=2.1'

# List collections
curl -s http://localhost:5002/api/taxii2/api/collections/ \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/taxii+json;version=2.1'

# Fetch the first page of alerts, then follow the next token
curl -s 'http://localhost:5002/api/taxii2/api/collections/alerts/objects/?limit=50' \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/taxii+json;version=2.1'

curl -s 'http://localhost:5002/api/taxii2/api/collections/alerts/objects/?limit=50&next=<token>' \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/taxii+json;version=2.1'
```

### Client setup (TAXII 2.1)

Point a TAXII 2.1 client at the discovery URL
`http://<host>:3000/taxii2/` (nginx) or `http://<host>:5002/api/taxii2/`
(backend direct) and configure the same JWT in an `Authorization: Bearer`
header. The client
discovers the API Root from `api_roots[0]` and reads `alerts` or
`active-alerts`. Example with the OpenCTI TAXII connector: create a TAXII
"collection" feed with the discovery URL above, the collection id `alerts`
(or `active-alerts`), and an `Authorization: Bearer <token>` header. Note
that the connector must be able to reach the backend/frontend over HTTPS in
production; put ThreatDock behind TLS as usual.

---

## 2. STIX 2.1 mapping

One alert becomes exactly one STIX 2.1 object with a deterministic id, so
re-fetching a collection yields the same object ids. Ids are derived from
`(tenant, alert id, object type, identifier)` and are formatted as STIX UUIDs.

| Alert contents | STIX object | Notes |
| --- | --- | --- |
| CVE in `externalId`, `title` or `url` | `vulnerability` | `name` is the CVE id; `external_references` carries `source_name: "cve"`. |
| GHSA in `externalId`, `title` or `url` | `vulnerability` | `name` is the GHSA id; `external_references` carries `source_name: "ghsa"`. |
| IOC in `externalId` or `title` | `indicator` | Valid STIX 2.1 `pattern` for URL, IPv4, domain-name, email-addr, MD5/SHA-1/SHA-256 file hashes. |
| Everything else | `observed-data` | `objects["0"]` is an `x-threatdock-alert` custom observable. |

- **Timestamps:** `created` is the earliest valid alert `date`/`updated_at`;
  `modified` is the latest (never earlier than `created`); `date_added` (TAXII
  manifest) is `updated_at`, falling back to `date`, then current time.
  `valid_from`/`first_observed` use `created`.
- **Confidence:** Critical `90`, High `75`, Medium `60`, Low `40`,
  Unknown `30`.
- **External references:** CVE/GHSA identifiers plus the alert's source
  reference (source name, `externalId`, valid HTTP(S) `url`).
- **Custom properties:** `x_threatdock_alert_id`, `x_threatdock_source`,
  `x_threatdock_external_id`, `x_threatdock_title`, `x_threatdock_severity`,
  `x_threatdock_status`, `x_threatdock_priority`, `x_threatdock_assignee`,
  `x_threatdock_attack_phase`, `x_threatdock_tags`, `x_threatdock_url`,
  `x_threatdock_suppressed`, `x_threatdock_updated_at` and
  `x_threatdock_case_summary`. Custom properties follow STIX `x_` naming.
- **Pattern escaping:** single quotes and backslashes are escaped; control
  characters are replaced with spaces.

Indicators are derived only from the alert's own `externalId`/`title`;
advisory domains such as `nvd.nist.gov` and `github.com` and common file
extensions are not treated as IOCs.

### Mapping limitations

- IOC extraction is deliberately conservative (URL, hashes, IPv4, email,
  domain-name). Hostnames inside advisory URLs and other indicator types are
  not emitted as indicators. Extraction from free-text titles is heuristic:
  a domain or email mentioned in prose (for example a press contact) can be
  emitted as an indicator, so validate indicators before blocking on them.
- A single alert yields a single object: a CVE advisory is a `vulnerability`,
  not also an `indicator` for every mention in its text.
- There is no STIX `report` or `relationship` graph; cross-source correlation
  remains available through the REST correlation APIs.
- CVE/GHSA `vulnerability` objects are per alert (and per tenant), not globally
  deduplicated across sources.

---

## 3. Security and tenancy

- Every request is authenticated with the existing JWT middleware and requires
  the `viewer` role; editor/admin roles also satisfy it.
- All alert queries filter on `tenant_id` from the authenticated session.
  Collections never expose another tenant's alerts; object-by-id lookups for
  another tenant's object return `404`.
- TAXII collections are read-only; no alert or handoff state can be mutated
  through TAXII.
- The standard API rate limiter applies (`600` requests per minute per IP).
- Discovery links use the request's forwarded host and protocol, so run
  ThreatDock behind TLS in production (as with every other API).
- `TAXII_CONTACT` optionally adds a contact string to the discovery document.

---

## 4. Configuration and limits

| Variable | Default | Purpose |
| --- | --- | --- |
| `TAXII_CONTACT` | unset | Optional contact text in the discovery resource. |

- Up to `5000` most recently updated alerts per tenant are analysed per request
  (`triage.MAX_EXPORT_ALERTS`); when the tenant has more, the response carries
  `X-ThreatDock-Collection-Truncated: true`. Narrow with `added_after` or use
  the REST export APIs for bulk historical pulls.
- `max_content_length` is advertised as `1 MiB`; the server is read-only and
  does not accept object uploads.
- Pagination tokens are opaque offsets; clients should reuse the same filter
  parameters when following `next`.

---

## 5. Tests

```bash
cd backend
npx jest __tests__/stix.test.js __tests__/taxii.integration.test.js
```

- `__tests__/stix.test.js` — observable classification, STIX pattern escaping,
  vulnerability/indicator/observed-data mapping, deterministic ids, timestamps,
  sorting and bundle de-duplication.
- `__tests__/taxii.integration.test.js` — discovery/API root/collections,
  tenant isolation, active collection, pagination with `next`, `added_after`
  and `match[...]` filters, manifest/object/versions endpoints, content
  negotiation, authentication/RBAC, read-only enforcement and error payloads.
