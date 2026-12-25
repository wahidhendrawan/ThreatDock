/**
 * HTTP-level tests for the read-only TAXII 2.1 server.
 */
const express = require('express');
const request = require('supertest');
const { createFakeDb } = require('../test-helpers/fakeDb');

const TAXII_ACCEPT = 'application/taxii+json;version=2.1';
const TAXII_CONTENT_TYPE = 'application/taxii+json;version=2.1';
const TAXII = '/api/taxii2';

function seedAlerts() {
  return [
    {
      id: 1, tenant_id: 1, source: 'NVD', externalId: 'CVE-2026-1111',
      title: 'CVE-2026-1111: remote code execution in Example Gateway',
      severity: 'Critical', status: 'Open', date: '2026-12-20T00:00:00.000Z',
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
      attack_phase: 'Initial Access', assignee: null, priority: 'P2', sla_due: null,
      tags: '[]', case_summary: null, suppressed_until: null, suppressed_reason: null,
      updated_at: '2026-12-20T01:00:00.000Z'
    },
    {
      id: 2, tenant_id: 1, source: 'ThreatFox', externalId: '12345',
      title: 'evil.example.com', severity: 'High', status: 'In Progress',
      date: '2026-12-21T00:00:00.000Z', url: 'https://threatfox.abuse.ch/ioc/12345',
      attack_phase: 'Unknown', assignee: 'alice', priority: 'P1', sla_due: null,
      tags: '["ioc"]', case_summary: null, suppressed_until: null, suppressed_reason: null,
      updated_at: '2026-12-21T01:00:00.000Z'
    },
    {
      id: 3, tenant_id: 1, source: 'RSS', externalId: 'rss-1',
      title: 'Unrelated story about an incident somewhere', severity: 'Low', status: 'Open',
      date: '2026-12-22T00:00:00.000Z', url: 'https://news.example.com/a',
      attack_phase: 'Unknown', assignee: null, priority: 'P4', sla_due: null,
      tags: '[]', case_summary: null, suppressed_until: null, suppressed_reason: null,
      updated_at: '2026-12-22T01:00:00.000Z'
    },
    {
      id: 4, tenant_id: 1, source: 'RSS', externalId: 'rss-2',
      title: 'Resolved advisory about patched software', severity: 'Medium', status: 'Resolved',
      date: '2026-12-23T00:00:00.000Z', url: 'https://news.example.com/b',
      attack_phase: 'Unknown', assignee: null, priority: 'P3', sla_due: null,
      tags: '[]', case_summary: null, suppressed_until: null, suppressed_reason: null,
      updated_at: '2026-12-23T01:00:00.000Z'
    },
    {
      id: 5, tenant_id: 2, source: 'NVD', externalId: 'CVE-2026-2222',
      title: 'CVE-2026-2222: tenant two issue', severity: 'High', status: 'Open',
      date: '2026-12-20T00:00:00.000Z', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-2222',
      attack_phase: 'Unknown', assignee: null, priority: 'P2', sla_due: null,
      tags: '[]', case_summary: null, suppressed_until: null, suppressed_reason: null,
      updated_at: '2026-12-20T01:00:00.000Z'
    }
  ];
}

function makeApp(db, options = {}) {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.use((req, res, next) => {
    if (options.unauthenticated) return next();
    req.tenant_id = options.tenantId || 1;
    req.user = { id: 10, name: 'Test Viewer', email: 'viewer@example.com', roles: options.roles || ['viewer'] };
    req.db = db;
    next();
  });
  const createTaxii = require('../routes/taxii');
  app.use('/api/taxii2', createTaxii(db));
  app.use('/api/v1/taxii2', createTaxii(db));
  return app;
}

function expectTaxii(res, status = 200) {
  expect(res.status).toBe(status);
  expect(res.headers['content-type']).toBe(TAXII_CONTENT_TYPE);
  return res.body;
}

describe('TAXII 2.1 discovery and collections', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('serves discovery with absolute API root links and TAXII media type', async () => {
    const res = await request(makeApp(db)).get(`${TAXII}/`).set('Accept', TAXII_ACCEPT);
    const body = expectTaxii(res);
    expect(body.title).toMatch(/ThreatDock/);
    expect(body.api_roots).toHaveLength(1);
    expect(body.api_roots[0]).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/api\/taxii2\/api\/$/);
    expect(body.default).toBe(body.api_roots[0]);
  });

  test('advertises the public /taxii2/ prefix when nginx forwards it', async () => {
    const res = await request(makeApp(db))
      .get('/api/taxii2/')
      .set('Accept', TAXII_ACCEPT)
      .set('X-Forwarded-Prefix', '/taxii2')
      .set('X-Forwarded-Host', 'threatdock.example:3000')
      .set('X-Forwarded-Proto', 'https');
    const body = expectTaxii(res);
    expect(body.api_roots).toEqual(['https://threatdock.example:3000/taxii2/api/']);
  });

  test('advertises versioned API root paths when mounted under /api/v1', async () => {
    const res = await request(makeApp(db)).get('/api/v1/taxii2/').set('Accept', TAXII_ACCEPT);
    const body = expectTaxii(res);
    expect(body.api_roots[0]).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/api\/v1\/taxii2\/api\/$/);
  });

  test('serves the API root with versions and max_content_length', async () => {
    const res = await request(makeApp(db)).get(`${TAXII}/api/`).set('Accept', TAXII_ACCEPT);
    const body = expectTaxii(res);
    expect(body.versions).toEqual([TAXII_ACCEPT]);
    expect(body.max_content_length).toBeGreaterThan(0);
  });

  test('lists read-only collections and a single collection', async () => {
    const app = makeApp(db);
    const list = await request(app).get(`${TAXII}/api/collections/`).set('Accept', TAXII_ACCEPT);
    const listBody = expectTaxii(list);
    expect(listBody.collections.map(collection => collection.id)).toEqual(['alerts', 'active-alerts']);
    for (const collection of listBody.collections) {
      expect(collection).toEqual(expect.objectContaining({
        can_read: true,
        can_write: false,
        media_types: ['application/stix+json;version=2.1']
      }));
    }

    const detail = await request(app).get(`${TAXII}/api/collections/alerts/`).set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(detail)).toEqual(expect.objectContaining({ id: 'alerts', can_write: false }));
  });

  test('returns TAXII error payloads for unknown resources', async () => {
    const app = makeApp(db);
    const missingCollection = await request(app).get(`${TAXII}/api/collections/nope/`).set('Accept', TAXII_ACCEPT);
    const error = expectTaxii(missingCollection, 404);
    expect(error).toEqual(expect.objectContaining({
      title: 'Not Found',
      http_status: '404',
      error_code: 'collection_not_found'
    }));
    expect(error.error_id).toBeTruthy();

    const missingPath = await request(app).get(`${TAXII}/api/nope/`).set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(missingPath, 404).http_status).toBe('404');
  });
});

describe('TAXII object collections', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('returns tenant-scoped STIX objects oldest-added first', async () => {
    const res = await request(makeApp(db))
      .get(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', TAXII_ACCEPT);
    const body = expectTaxii(res);
    expect(body.more).toBe(false);
    expect(body.next).toBeUndefined();
    expect(body.objects).toHaveLength(4);
    expect(body.objects.map(object => object.type)).toEqual([
      'vulnerability', 'indicator', 'observed-data', 'observed-data'
    ]);
    expect(res.headers['x-taxii-date-added-first']).toBe('2026-12-20T01:00:00.000Z');
    expect(res.headers['x-taxii-date-added-last']).toBe('2026-12-23T01:00:00.000Z');

    const tenantTwo = await request(makeApp(db, { tenantId: 2 }))
      .get(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', TAXII_ACCEPT);
    const tenantTwoBody = expectTaxii(tenantTwo);
    expect(tenantTwoBody.objects).toHaveLength(1);
    expect(tenantTwoBody.objects[0].name).toBe('CVE-2026-2222');
  });

  test('active-alerts excludes terminal alerts', async () => {
    const res = await request(makeApp(db))
      .get(`${TAXII}/api/collections/active-alerts/objects/`)
      .set('Accept', TAXII_ACCEPT);
    const body = expectTaxii(res);
    expect(body.objects).toHaveLength(3);
    expect(body.objects.some(object => object.name === 'CVE-2026-2222')).toBe(false);
    expect(body.objects.some(object => object.x_threatdock_status === 'Resolved')).toBe(false);
  });

  test('paginates with an opaque next token and preserves order', async () => {
    const app = makeApp(db);
    const all = await request(app).get(`${TAXII}/api/collections/alerts/objects/?limit=100`).set('Accept', TAXII_ACCEPT);
    const allIds = expectTaxii(all).objects.map(object => object.id);

    const first = await request(app).get(`${TAXII}/api/collections/alerts/objects/?limit=2`).set('Accept', TAXII_ACCEPT);
    const firstBody = expectTaxii(first);
    expect(firstBody.more).toBe(true);
    expect(typeof firstBody.next).toBe('string');
    expect(firstBody.objects).toHaveLength(2);

    const second = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/?limit=2&next=${encodeURIComponent(firstBody.next)}`)
      .set('Accept', TAXII_ACCEPT);
    const secondBody = expectTaxii(second);
    expect(secondBody.more).toBe(false);
    expect(secondBody.next).toBeUndefined();
    expect(secondBody.objects).toHaveLength(2);
    expect([...firstBody.objects, ...secondBody.objects].map(object => object.id)).toEqual(allIds);
  });

  test('supports added_after, match filters, and empty responses', async () => {
    const app = makeApp(db);
    const added = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/?added_after=2026-12-21T01:00:00.000Z`)
      .set('Accept', TAXII_ACCEPT);
    const addedBody = expectTaxii(added);
    expect(addedBody.objects).toHaveLength(2);
    expect(addedBody.objects.every(object => new Date(object.x_threatdock_updated_at).getTime() > new Date('2026-12-21T01:00:00.000Z').getTime())).toBe(true);

    const typed = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/?match[type]=indicator,observed-data`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(typed).objects.map(object => object.type)).toEqual(['indicator', 'observed-data', 'observed-data']);

    const oneId = addedBody.objects[0].id;
    const byId = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/?match[id]=${encodeURIComponent(oneId)}`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(byId).objects.map(object => object.id)).toEqual([oneId]);

    const spec = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/?match[spec_version]=2.0`)
      .set('Accept', TAXII_ACCEPT);
    const specBody = expectTaxii(spec);
    expect(specBody.objects).toBeUndefined();
    expect(specBody.more).toBe(false);
    expect(spec.headers['x-taxii-date-added-first']).toBeTruthy();
  });

  test('rejects malformed query parameters with 400', async () => {
    const app = makeApp(db);
    const cases = [
      'limit=0',
      'limit=abc',
      'next=not-a-token',
      'added_after=not-a-date'
    ];
    for (const query of cases) {
      const res = await request(app)
        .get(`${TAXII}/api/collections/alerts/objects/?${query}`)
        .set('Accept', TAXII_ACCEPT);
      const error = expectTaxii(res, 400);
      expect(error).toEqual(expect.objectContaining({ title: 'Bad Request', http_status: '400' }));
    }
  });

  test('object-by-id, versions and manifest endpoints work and are tenant isolated', async () => {
    const app = makeApp(db);
    const list = await request(app).get(`${TAXII}/api/collections/alerts/objects/`).set('Accept', TAXII_ACCEPT);
    const indicator = expectTaxii(list).objects.find(object => object.type === 'indicator');
    const objectId = indicator.id;

    const byId = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/${encodeURIComponent(objectId)}/`)
      .set('Accept', TAXII_ACCEPT);
    const byIdBody = expectTaxii(byId);
    expect(byIdBody.objects).toEqual([indicator]);
    expect(byId.headers['x-taxii-date-added-first']).toBe('2026-12-21T01:00:00.000Z');

    const versions = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/${encodeURIComponent(objectId)}/versions/`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(versions).versions).toEqual([indicator.modified]);

    const manifest = await request(app)
      .get(`${TAXII}/api/collections/alerts/manifest/?limit=2`)
      .set('Accept', TAXII_ACCEPT);
    const manifestBody = expectTaxii(manifest);
    expect(manifestBody.more).toBe(true);
    expect(manifestBody.objects).toHaveLength(2);
    expect(manifestBody.objects[0]).toEqual(expect.objectContaining({
      id: expect.stringMatching(/^(vulnerability|indicator|observed-data)--/),
      date_added: '2026-12-20T01:00:00.000Z',
      version: '2026-12-20T01:00:00.000Z',
      media_type: 'application/stix+json;version=2.1'
    }));

    const otherTenant = await request(makeApp(db, { tenantId: 2 }))
      .get(`${TAXII}/api/collections/alerts/objects/${encodeURIComponent(objectId)}/`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(otherTenant, 404).error_code).toBe('object_not_found');

    const missingVersions = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/indicator--00000000-0000-4000-8000-000000000000/versions/`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(missingVersions, 404).error_code).toBe('object_not_found');
  });
});

describe('TAXII negotiation, auth and read-only enforcement', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('requires authentication and a viewer role', async () => {
    const unauthenticated = await request(makeApp(db, { unauthenticated: true }))
      .get(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', TAXII_ACCEPT);
    expect(unauthenticated.status).toBe(401);

    const forbidden = await request(makeApp(db, { roles: [] }))
      .get(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', TAXII_ACCEPT);
    expect(forbidden.status).toBe(403);
  });

  test('returns a TAXII error envelope when the database read fails', async () => {
    const broken = createFakeDb({ alerts: seedAlerts() });
    broken.all = (sql, params, callback) => {
      const cb = typeof params === 'function' ? params : callback;
      cb(new Error('database unavailable'));
      return undefined;
    };
    const res = await request(makeApp(broken))
      .get(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', TAXII_ACCEPT);
    const error = expectTaxii(res, 500);
    expect(error).toEqual(expect.objectContaining({
      title: 'Internal Server Error',
      http_status: '500',
      error_code: 'internal_error'
    }));
  });

  test('negotiates TAXII 2.1 media types', async () => {
    const app = makeApp(db);
    const wildcard = await request(app).get(`${TAXII}/api/collections/alerts/objects/`).set('Accept', '*/*');
    expect(wildcard.status).toBe(200);
    expect(wildcard.headers['content-type']).toBe(TAXII_CONTENT_TYPE);

    const noHeader = await request(app).get(`${TAXII}/api/collections/alerts/objects/`);
    expect(noHeader.status).toBe(200);

    const wrong = await request(app).get(`${TAXII}/api/collections/alerts/objects/`).set('Accept', 'text/html');
    expect(expectTaxii(wrong, 406).error_code).toBe('invalid_accept');

    const oldVersion = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', 'application/taxii+json;version=2.0');
    expect(expectTaxii(oldVersion, 406).error_code).toBe('invalid_accept');

    const queryVersion = await request(app)
      .get(`${TAXII}/api/collections/alerts/objects/?version=2.0`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(queryVersion, 406).error_code).toBe('unsupported_version');
  });

  test('collections are read-only: writes return 403/405 and never change data', async () => {
    const app = makeApp(db);
    const before = db._alerts().length;
    const paths = [
      `${TAXII}/api/collections/alerts/objects/`,
      `${TAXII}/api/collections/alerts/objects/indicator--00000000-0000-4000-8000-000000000000/`,
      `${TAXII}/api/collections/alerts/manifest/`,
      `${TAXII}/api/collections/alerts/`
    ];
    for (const path of paths) {
      const res = await request(app).post(path).set('Accept', TAXII_ACCEPT).send({ objects: [] });
      const error = expectTaxii(res, 403);
      expect(error.error_code).toBe('read_only');
      expect(res.headers.allow).toBe('GET');
    }
    const del = await request(app)
      .delete(`${TAXII}/api/collections/alerts/objects/indicator--00000000-0000-4000-8000-000000000000/`)
      .set('Accept', TAXII_ACCEPT);
    expect(expectTaxii(del, 403).error_code).toBe('read_only');
    const put = await request(app)
      .put(`${TAXII}/api/collections/alerts/objects/`)
      .set('Accept', TAXII_ACCEPT)
      .send({});
    expect(expectTaxii(put, 405).error_code).toBe('read_only');
    expect(db._alerts().length).toBe(before);
  });
});
