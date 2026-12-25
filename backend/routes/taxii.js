/**
 * Read-only TAXII 2.1 server for ThreatDock alerts.
 *
 * Endpoints (all tenant-scoped and authenticated with the existing Bearer JWT):
 *
 *   GET {base}/                                       Discovery
 *   GET {base}/api/                                   API Root
 *   GET {base}/api/collections/                       Collections
 *   GET {base}/api/collections/{id}/                  Collection detail
 *   GET {base}/api/collections/{id}/objects/          Envelope of STIX 2.1 objects
 *   GET {base}/api/collections/{id}/manifest/         Manifest records
 *   GET {base}/api/collections/{id}/objects/{oid}/    One object
 *   GET {base}/api/collections/{id}/objects/{oid}/versions/  Object versions
 *
 * Collections are read-only (`can_write: false`); write methods return 405.
 * See docs/STIX_TAXII.md for the contract and docs examples.
 */
const express = require('express');
const crypto = require('crypto');
const { requireRole } = require('../services/identity');
const dbUtil = require('../services/db');
const stix = require('../services/stix');
const triage = require('../services/triage');

const TAXII_MEDIA_TYPE = stix.TAXII_MEDIA_TYPE;
const STIX_MEDIA_TYPE = stix.STIX_MEDIA_TYPE;
const MAX_COLLECTION_ALERTS = triage.MAX_EXPORT_ALERTS;
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1000;
const MAX_CONTENT_LENGTH = 1048576;

const COLLECTIONS = [
  {
    id: 'alerts',
    title: 'ThreatDock Alerts',
    description: 'Every ThreatDock alert for the authenticated tenant, mapped to STIX 2.1 (vulnerability, indicator or observed-data).',
    filter: () => true
  },
  {
    id: 'active-alerts',
    title: 'ThreatDock Active Alerts',
    description: 'Open and In Progress ThreatDock alerts for the authenticated tenant, mapped to STIX 2.1.',
    filter: alert => triage.ACTIVE_STATUSES.includes(triage.canonicalAlertStatus(alert.status) || 'Open')
  }
];

function collectionDescriptor(collection) {
  return {
    id: collection.id,
    title: collection.title,
    description: collection.description,
    can_read: true,
    can_write: false,
    media_types: [STIX_MEDIA_TYPE]
  };
}

function taxiiError(res, status, title, description, code) {
  // Write the bytes directly: res.json()/res.send() append a charset parameter
  // that strict TAXII clients do not expect on application/taxii+json.
  res.status(status);
  res.set('Content-Type', TAXII_MEDIA_TYPE);
  return res.end(JSON.stringify({
    title,
    description,
    error_id: crypto.randomUUID(),
    error_code: code || `http_${status}`,
    http_status: String(status)
  }));
}

function taxiiJson(res, status, body) {
  res.status(status);
  res.set('Content-Type', TAXII_MEDIA_TYPE);
  return res.end(JSON.stringify(body));
}

function firstString(value) {
  if (Array.isArray(value)) return value.length ? value[0] : undefined;
  return value;
}

function acceptNegotiable(req) {
  const raw = req.headers.accept;
  if (raw === undefined || raw === null || !String(raw).trim()) return true;
  const ranges = String(raw).split(',').map(part => part.trim().toLowerCase()).filter(Boolean);
  if (ranges.some(range => range === '*/*' || range.startsWith('application/*'))) return true;
  const allowed = ['application/taxii+json', 'application/stix+json', 'application/json'];
  let matched = false;
  for (const range of ranges) {
    const [media, ...params] = range.split(';').map(part => part.trim());
    if (!allowed.includes(media)) continue;
    const version = params.find(param => param.startsWith('version='));
    if (version && version.slice('version='.length).replace(/^"|"$/g, '') !== '2.1') continue;
    matched = true;
  }
  return matched;
}

function parseLimit(raw) {
  if (raw === undefined || raw === null || raw === '') return { valid: true, limit: DEFAULT_LIMIT };
  const text = String(firstString(raw)).trim();
  if (!/^\d+$/.test(text)) return { valid: false, error: 'limit must be a positive integer' };
  const value = Number.parseInt(text, 10);
  if (!Number.isFinite(value) || value < 1) return { valid: false, error: 'limit must be a positive integer' };
  return { valid: true, limit: Math.min(MAX_LIMIT, value) };
}

function parseAddedAfter(raw) {
  if (raw === undefined || raw === null || raw === '') return { valid: true, date: null };
  if (Array.isArray(raw)) return { valid: false, error: 'added_after must be a single timestamp' };
  const text = String(raw).trim();
  if (!text || text.length > 64) return { valid: false, error: 'added_after must be a timestamp' };
  const date = new Date(text);
  if (Number.isNaN(date.getTime())) return { valid: false, error: 'added_after must be a timestamp' };
  return { valid: true, date };
}

function parseNext(raw) {
  if (raw === undefined || raw === null || raw === '') return { valid: true, offset: 0 };
  if (Array.isArray(raw)) return { valid: false, error: 'next must be a single token' };
  try {
    const decoded = Buffer.from(String(raw), 'base64url').toString('utf8');
    const parsed = JSON.parse(decoded);
    const offset = Number(parsed && parsed.o);
    if (!Number.isInteger(offset) || offset < 0 || offset > 1000000) throw new Error('bad offset');
    return { valid: true, offset };
  } catch {
    return { valid: false, error: 'next is not a valid pagination token' };
  }
}

function encodeNext(offset) {
  return Buffer.from(JSON.stringify({ o: offset }), 'utf8').toString('base64url');
}

function matchValues(req, field) {
  const direct = req.query[`match[${field}]`];
  const nested = req.query.match && typeof req.query.match === 'object' ? req.query.match[field] : undefined;
  const raw = direct !== undefined ? direct : nested;
  if (raw === undefined || raw === null || raw === '') return [];
  const values = [];
  for (const entry of Array.isArray(raw) ? raw : [raw]) {
    for (const part of String(entry).split(',')) {
      const value = part.trim();
      if (value) values.push(value);
    }
  }
  return [...new Set(values)];
}

function parseQuery(req) {
  const limit = parseLimit(req.query.limit);
  if (!limit.valid) return { valid: false, error: limit.error };
  const addedAfter = parseAddedAfter(req.query.added_after);
  if (!addedAfter.valid) return { valid: false, error: addedAfter.error };
  const next = parseNext(req.query.next);
  if (!next.valid) return { valid: false, error: next.error };
  return {
    valid: true,
    limit: limit.limit,
    addedAfter: addedAfter.date,
    offset: next.offset,
    matches: {
      id: matchValues(req, 'id'),
      type: matchValues(req, 'type'),
      version: matchValues(req, 'version'),
      spec_version: matchValues(req, 'spec_version')
    }
  };
}

function applyFilters(items, query, options = {}) {
  const { matches, addedAfter } = query;
  return items.filter(item => {
    const object = item.object;
    if (matches.type.length > 0 && !matches.type.includes(object.type)) return false;
    if (matches.id.length > 0 && !matches.id.includes(object.id)) return false;
    if (!options.ignoreVersion && matches.version.length > 0 && !matches.version.includes(object.modified)) return false;
    if (matches.spec_version.length > 0 && !matches.spec_version.includes(object.spec_version)) return false;
    if (addedAfter) {
      const added = new Date(item.date_added).getTime();
      if (!(added > addedAfter.getTime())) return false;
    }
    return true;
  });
}

async function loadCollectionItems(db, tenantId, collection) {
  const rows = await dbUtil.all(
    db,
    'SELECT * FROM alerts WHERE tenant_id = ? ORDER BY updated_at DESC, id DESC LIMIT ?',
    [tenantId, MAX_COLLECTION_ALERTS + 1]
  );
  const truncated = rows.length > MAX_COLLECTION_ALERTS;
  const alerts = (truncated ? rows.slice(0, MAX_COLLECTION_ALERTS) : rows).filter(collection.filter);
  return {
    items: stix.buildStixItems(alerts, { tenantId }),
    truncated
  };
}

function setAddedHeaders(res, items) {
  if (items.length > 0) {
    res.set('X-TAXII-Date-Added-First', items[0].date_added);
    res.set('X-TAXII-Date-Added-Last', items[items.length - 1].date_added);
  } else {
    // Empty pages still carry the required headers so a polling client can
    // advance its added_after watermark without re-reading the collection.
    const now = new Date().toISOString();
    res.set('X-TAXII-Date-Added-First', now);
    res.set('X-TAXII-Date-Added-Last', now);
  }
}

function pageOf(items, offset, limit) {
  const page = items.slice(offset, offset + limit);
  const more = offset + page.length < items.length;
  return { page, more, nextOffset: offset + page.length };
}

function paginationFields(more, nextOffset) {
  return more ? { more: true, next: encodeNext(nextOffset) } : { more: false };
}

function basePathOf(options) {
  const raw = String(options.basePath || '/taxii2').trim();
  const trimmed = raw.replace(/\/+$/, '');
  return trimmed.startsWith('/') ? (trimmed || '') : `/${trimmed}`;
}

function requestBasePath(req, options) {
  if (options.basePath) return basePathOf(options);
  // The router is mounted at /api/taxii2 and /api/v1/taxii2; nginx forwards
  // the public /taxii2/ prefix when it proxies to the versioned backend path.
  const forwarded = req.get('x-forwarded-prefix');
  const candidates = [forwarded, req.baseUrl, '/taxii2'];
  for (const candidate of candidates) {
    if (candidate && /^\/[A-Za-z0-9_./-]*$/.test(candidate)) {
      return basePathOf({ basePath: candidate });
    }
  }
  return '/taxii2';
}

/**
 * @param {object} db database adapter (callback or promise API)
 * @param {object} [options]
 * @param {string} [options.basePath] mount path used to build discovery links
 */
module.exports = function createTaxiiRouter(db, options = {}) {
  const router = express.Router();
  const basePath = options.basePath ? basePathOf(options) : null;

  router.use(requireRole('viewer'));
  router.use((req, res, next) => {
    if (!acceptNegotiable(req)) {
      return taxiiError(res, 406, 'Not Acceptable', 'Accept must include application/taxii+json;version=2.1 (or */*).', 'invalid_accept');
    }
    if (req.query.version !== undefined && firstString(req.query.version) !== '2.1') {
      return taxiiError(res, 406, 'Not Acceptable', 'Only TAXII 2.1 is supported.', 'unsupported_version');
    }
    return next();
  });

  router.get('/', (req, res) => {
    // Prefer the proxy-supplied host so the advertised API roots keep the
    // public port when ThreatDock is reached through the nginx frontend.
    const host = req.get('x-forwarded-host') || req.get('host') || 'localhost';
    const origin = `${req.protocol}://${host}`;
    const apiRoot = `${origin}${requestBasePath(req, options)}/api/`;
    const discovery = {
      title: 'ThreatDock TAXII 2.1 Server',
      description: 'Read-only TAXII 2.1 collections exposing tenant-scoped ThreatDock alerts as STIX 2.1 objects.',
      default: apiRoot,
      api_roots: [apiRoot]
    };
    if (process.env.TAXII_CONTACT) discovery.contact = String(process.env.TAXII_CONTACT).slice(0, 512);
    return taxiiJson(res, 200, discovery);
  });

  router.get('/api', (req, res) => taxiiJson(res, 200, {
    title: 'ThreatDock',
    description: 'Tenant-scoped ThreatDock alerts exposed as read-only STIX 2.1 collections.',
    versions: [TAXII_MEDIA_TYPE],
    max_content_length: MAX_CONTENT_LENGTH
  }));

  router.get('/api/collections', (req, res) => taxiiJson(res, 200, {
    collections: COLLECTIONS.map(collectionDescriptor)
  }));

  router.get('/api/collections/:collectionId', (req, res) => {
    const collection = COLLECTIONS.find(candidate => candidate.id === req.params.collectionId);
    if (!collection) return taxiiError(res, 404, 'Not Found', 'Collection not found.', 'collection_not_found');
    return taxiiJson(res, 200, collectionDescriptor(collection));
  });

  async function handleObjects(req, res) {
    const collection = COLLECTIONS.find(candidate => candidate.id === req.params.collectionId);
    if (!collection) return taxiiError(res, 404, 'Not Found', 'Collection not found.', 'collection_not_found');
    if (!req.tenant_id) return taxiiError(res, 403, 'Forbidden', 'No tenant scope on the authenticated session.', 'tenant_required');
    const query = parseQuery(req);
    if (!query.valid) return taxiiError(res, 400, 'Bad Request', query.error, 'invalid_query');
    const { items, truncated } = await loadCollectionItems(db, req.tenant_id, collection);
    const filtered = applyFilters(items, query);
    const { page, more, nextOffset } = pageOf(filtered, query.offset, query.limit);
    setAddedHeaders(res, page);
    if (truncated) res.set('X-ThreatDock-Collection-Truncated', 'true');
    const envelope = paginationFields(more, nextOffset);
    if (page.length > 0) envelope.objects = page.map(item => item.object);
    return taxiiJson(res, 200, envelope);
  }

  async function handleManifest(req, res) {
    const collection = COLLECTIONS.find(candidate => candidate.id === req.params.collectionId);
    if (!collection) return taxiiError(res, 404, 'Not Found', 'Collection not found.', 'collection_not_found');
    if (!req.tenant_id) return taxiiError(res, 403, 'Forbidden', 'No tenant scope on the authenticated session.', 'tenant_required');
    const query = parseQuery(req);
    if (!query.valid) return taxiiError(res, 400, 'Bad Request', query.error, 'invalid_query');
    const { items, truncated } = await loadCollectionItems(db, req.tenant_id, collection);
    const filtered = applyFilters(items, query);
    const { page, more, nextOffset } = pageOf(filtered, query.offset, query.limit);
    setAddedHeaders(res, page);
    if (truncated) res.set('X-ThreatDock-Collection-Truncated', 'true');
    const envelope = paginationFields(more, nextOffset);
    if (page.length > 0) {
      envelope.objects = page.map(item => ({
        id: item.object.id,
        date_added: item.date_added,
        version: item.version,
        media_type: item.media_type
      }));
    }
    return taxiiJson(res, 200, envelope);
  }

  async function handleObjectById(req, res) {
    const collection = COLLECTIONS.find(candidate => candidate.id === req.params.collectionId);
    if (!collection) return taxiiError(res, 404, 'Not Found', 'Collection not found.', 'collection_not_found');
    if (!req.tenant_id) return taxiiError(res, 403, 'Forbidden', 'No tenant scope on the authenticated session.', 'tenant_required');
    const query = parseQuery(req);
    if (!query.valid) return taxiiError(res, 400, 'Bad Request', query.error, 'invalid_query');
    const { items } = await loadCollectionItems(db, req.tenant_id, collection);
    const objectId = String(req.params.objectId || '');
    const candidates = items.filter(item => item.object.id === objectId);
    if (candidates.length === 0) return taxiiError(res, 404, 'Not Found', 'Object not found.', 'object_not_found');
    const filtered = applyFilters(candidates, query);
    if (filtered.length === 0) return taxiiError(res, 404, 'Not Found', 'Object not found for the requested version filters.', 'object_not_found');
    const latest = filtered[filtered.length - 1];
    setAddedHeaders(res, [latest]);
    return taxiiJson(res, 200, { objects: [latest.object] });
  }

  async function handleObjectVersions(req, res) {
    const collection = COLLECTIONS.find(candidate => candidate.id === req.params.collectionId);
    if (!collection) return taxiiError(res, 404, 'Not Found', 'Collection not found.', 'collection_not_found');
    if (!req.tenant_id) return taxiiError(res, 403, 'Forbidden', 'No tenant scope on the authenticated session.', 'tenant_required');
    const query = parseQuery(req);
    if (!query.valid) return taxiiError(res, 400, 'Bad Request', query.error, 'invalid_query');
    const { items } = await loadCollectionItems(db, req.tenant_id, collection);
    const objectId = String(req.params.objectId || '');
    const candidates = items.filter(item => item.object.id === objectId);
    if (candidates.length === 0) return taxiiError(res, 404, 'Not Found', 'Object not found.', 'object_not_found');
    const matches = applyFilters(candidates, query, { ignoreVersion: true });
    if (matches.length === 0) return taxiiError(res, 404, 'Not Found', 'Object not found for the requested filters.', 'object_not_found');
    const versions = [...new Set(matches.map(item => item.version))].sort();
    setAddedHeaders(res, matches);
    return taxiiJson(res, 200, { versions });
  }

  router.get('/api/collections/:collectionId/objects', handleObjects);
  router.get('/api/collections/:collectionId/manifest', handleManifest);
  router.get('/api/collections/:collectionId/objects/:objectId/versions', handleObjectVersions);
  router.get('/api/collections/:collectionId/objects/:objectId', handleObjectById);

  // Read-only server. TAXII 2.1 asks a collections server with can_write=false
  // to answer Add Objects / Delete Object with 403 or 404; other unsupported
  // methods get the standard 405.
  const readOnly = (req, res) => {
    res.set('Allow', 'GET');
    if (req.method === 'POST' || req.method === 'DELETE') {
      return taxiiError(res, 403, 'Forbidden', 'ThreatDock TAXII collections are read-only.', 'read_only');
    }
    return taxiiError(res, 405, 'Method Not Allowed', 'ThreatDock TAXII collections are read-only.', 'read_only');
  };
  router.all('/api/collections/:collectionId/objects', readOnly);
  router.all('/api/collections/:collectionId/objects/:objectId', readOnly);
  router.all('/api/collections/:collectionId/objects/:objectId/versions', readOnly);
  router.all('/api/collections/:collectionId/manifest', readOnly);
  router.all('/api/collections/:collectionId', readOnly);
  router.all('/api/collections', readOnly);

  router.use((req, res) => taxiiError(res, 404, 'Not Found', 'Unknown TAXII resource.', 'not_found'));

  // Keep TAXII error framing even when the database or another dependency
  // throws; Express 5 forwards rejected async handlers here.
  router.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    console.error('TAXII request failed:', err && err.message ? err.message : err);
    return taxiiError(res, 500, 'Internal Server Error', 'Could not read the TAXII collection.', 'internal_error');
  });

  return router;
};

module.exports.COLLECTIONS = COLLECTIONS;
module.exports.MAX_COLLECTION_ALERTS = MAX_COLLECTION_ALERTS;
module.exports.TAXII_MEDIA_TYPE = TAXII_MEDIA_TYPE;
module.exports.STIX_MEDIA_TYPE = STIX_MEDIA_TYPE;
