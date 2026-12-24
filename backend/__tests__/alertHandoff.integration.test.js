/**
 * HTTP-level tests for alert export filters, case handoff recording, webhook
 * delivery, retry and tenant isolation.
 */
const fs = require('fs');
const path = require('path');
const express = require('express');
const request = require('supertest');
const Ajv2020 = require('ajv/dist/2020');
const addFormats = require('ajv-formats');
const { createFakeDb } = require('../test-helpers/fakeDb');
const { outboundHttp } = require('../services/outboundHttp');

const DAY = 24 * 60 * 60 * 1000;
const HANDOFF_ENV_KEYS = [
  'GOLEKTHREAT_HANDOFF_URL',
  'GOLEKTHREAT_HANDOFF_TOKEN',
  'FORENSIS_HANDOFF_URL',
  'FORENSIS_HANDOFF_TOKEN',
  'HANDOFF_WEBHOOK_URL',
  'HANDOFF_WEBHOOK_TOKEN'
];

function schemaValidator() {
  const dir = path.join(__dirname, '..', 'schemas', 'security-findings');
  const read = name => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  addFormats(ajv);
  ajv.addSchema(read('finding.schema.json'));
  ajv.addSchema(read('evidence.schema.json'));
  const validate = ajv.compile(read('bundle.schema.json'));
  return bundle => {
    const ok = validate(bundle);
    if (!ok) throw new Error(JSON.stringify(validate.errors, null, 2));
    expect(ok).toBe(true);
  };
}

function seedAlerts() {
  const now = Date.now();
  const ago = (ms) => new Date(now - ms).toISOString();
  return [
    {
      id: 1, tenant_id: 1, source: 'NVD', externalId: 'CVE-2026-1111',
      title: 'CVE-2026-1111: remote code execution in Example Gateway',
      severity: 'Critical', status: 'Open', date: ago(2 * 60 * 60 * 1000),
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
      attack_phase: 'Initial Access', assignee: null, priority: 'P2',
      sla_due: new Date(now - 60 * 60 * 1000).toISOString(), tags: '[]', case_summary: null,
      suppressed_until: null, suppressed_reason: null, updated_at: ago(2 * 60 * 60 * 1000)
    },
    {
      id: 2, tenant_id: 1, source: 'Red Hat', externalId: 'RHSA-2026:1',
      title: 'CVE-2026-1111 patch available for Example Gateway',
      severity: 'High', status: 'In Progress', date: ago(3 * DAY),
      url: 'https://access.redhat.com/security/cve/CVE-2026-1111',
      attack_phase: 'Unknown', assignee: 'alice', priority: 'P1',
      sla_due: new Date(now + 6 * 60 * 60 * 1000).toISOString(), tags: '["patch"]', case_summary: null,
      suppressed_until: null, suppressed_reason: null, updated_at: ago(3 * DAY)
    },
    {
      id: 3, tenant_id: 1, source: 'RSS', externalId: 'rss-1',
      title: 'Unrelated story about an incident somewhere',
      severity: 'Low', status: 'Open', date: ago(40 * DAY),
      url: 'https://news.example.com/a',
      attack_phase: 'Unknown', assignee: 'bob', priority: 'P4',
      sla_due: null, tags: '[]', case_summary: null,
      suppressed_until: null, suppressed_reason: null, updated_at: ago(40 * DAY)
    },
    {
      id: 4, tenant_id: 1, source: 'RSS', externalId: 'rss-2',
      title: 'Resolved advisory about patched software',
      severity: 'Medium', status: 'Resolved', date: ago(10 * DAY),
      url: 'https://news.example.com/b',
      attack_phase: 'Unknown', assignee: 'alice', priority: 'P3',
      sla_due: null, tags: '[]', case_summary: null,
      suppressed_until: null, suppressed_reason: null, updated_at: ago(10 * DAY)
    },
    {
      id: 5, tenant_id: 2, source: 'NVD', externalId: 'CVE-2026-1111',
      title: 'CVE-2026-1111: other tenant alert',
      severity: 'Critical', status: 'Open', date: ago(2 * 60 * 60 * 1000),
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
      attack_phase: 'Initial Access', assignee: null, priority: 'P2',
      sla_due: null, tags: '[]', case_summary: null,
      suppressed_until: null, suppressed_reason: null, updated_at: ago(2 * 60 * 60 * 1000)
    }
  ];
}

function makeApp(db, options = {}) {
  const app = express();
  app.use(express.json());
  app.use((req, res, next) => {
    req.tenant_id = options.tenantId || 1;
    req.user = { id: 10, name: 'Test Analyst', email: 'analyst@example.com', roles: options.roles || ['editor'] };
    req.db = db;
    next();
  });
  app.use('/api/alerts', require('../routes/alerts')(db));
  return app;
}

describe('Case handoff — recording and export', () => {
  const expectValid = schemaValidator();
  let db;

  beforeEach(() => {
    db = createFakeDb({ alerts: seedAlerts() });
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
  });
  afterEach(() => {
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
    jest.restoreAllMocks();
  });

  test('records a handoff for explicit alert ids and exposes the bundle', async () => {
    const app = makeApp(db);
    const res = await request(app)
      .post('/api/alerts/handoff')
      .send({ destination: 'golekthreat', alert_ids: [1, 2], notes: 'Escalate to hunting' })
      .expect(201);

    expect(res.body).toEqual(expect.objectContaining({
      id: 1,
      destination: 'golekthreat',
      status: 'recorded',
      alert_count: 2
    }));
    expect(res.body.case_key).toMatch(/^TD-\d{8}-[0-9A-F]{6}$/);
    expect(res.body.title).toBe('ThreatDock handoff: 2 alerts');
    expect(res.body.delivery).toEqual(expect.objectContaining({
      attempted: false,
      status: 'not_configured',
      host: null,
      error: null
    }));
    expectValid(res.body.bundle);
    expect(res.body.bundle.summary.total).toBe(2);
    expect(res.body.handoff).toEqual(expect.objectContaining({
      version: '1.0',
      case_key: res.body.case_key,
      destination: 'golekthreat',
      notes: 'Escalate to hunting',
      created_by: 'Test Analyst',
      alert_count: 2,
      source_alert_ids: [1, 2]
    }));

    const stored = db._handoffs();
    expect(stored).toHaveLength(1);
    expect(stored[0]).toEqual(expect.objectContaining({
      tenant_id: 1,
      case_key: res.body.case_key,
      status: 'recorded',
      delivery_status: 'not_configured',
      created_by: 'Test Analyst'
    }));
    expect(JSON.parse(stored[0].alert_ids)).toEqual([1, 2]);
    const storedPayload = JSON.parse(stored[0].payload);
    expect(storedPayload.event).toBe('threatdock.case.handoff');
    expect(storedPayload.bundle.summary.total).toBe(2);

    const audit = db._auditLogs().find(entry => entry.event_name === 'alert_handoff_created');
    expect(audit).toEqual(expect.objectContaining({
      tenant_id: 1,
      entity_type: 'handoff',
      entity_id: '1',
      status: 'success'
    }));

    const list = await request(app).get('/api/alerts/handoffs').expect(200);
    expect(list.body).toHaveLength(1);
    expect(list.body[0]).toEqual(expect.objectContaining({
      id: 1,
      case_key: res.body.case_key,
      alert_ids: [1, 2],
      status: 'recorded'
    }));
    expect(list.body[0]).not.toHaveProperty('payload');

    const detail = await request(app).get('/api/alerts/handoffs/1').expect(200);
    expect(detail.body.case_key).toBe(res.body.case_key);
    expect(detail.body.alert_ids).toEqual([1, 2]);
    expect(detail.body.handoff.case_key).toBe(res.body.case_key);
    expectValid(detail.body.bundle);
    expect(detail.body.bundle.summary.total).toBe(2);
  });

  test('handoffs are tenant isolated', async () => {
    const app = makeApp(db);
    const created = await request(app).post('/api/alerts/handoff').send({ alert_ids: [1] }).expect(201);

    const otherList = await request(makeApp(db, { tenantId: 2 })).get('/api/alerts/handoffs').expect(200);
    expect(otherList.body).toEqual([]);
    await request(makeApp(db, { tenantId: 2 })).get(`/api/alerts/handoffs/${created.body.id}`).expect(404);
    await request(makeApp(db, { tenantId: 2 })).post(`/api/alerts/handoffs/${created.body.id}/retry`).expect(404);

    const crossTenantAlerts = await request(makeApp(db, { tenantId: 2 }))
      .post('/api/alerts/handoff')
      .send({ alert_ids: [1] })
      .expect(404);
    expect(crossTenantAlerts.body.missing).toEqual([1]);
  });

  test('selects alerts with filters (active by default) and derives the title', async () => {
    const app = makeApp(db);
    const high = await request(app)
      .post('/api/alerts/handoff')
      .send({ destination: 'forensis', filters: { severity: 'High' } })
      .expect(201);
    expect(high.body.alert_count).toBe(1);
    expect(high.body.title).toBe('CVE-2026-1111 patch available for Example Gateway');
    expect(high.body.handoff.filters).toEqual({ severity: 'High' });
    expect(high.body.bundle.findings[0].attributes.alert_id).toBe(2);

    const active = await request(app)
      .post('/api/alerts/handoff')
      .send({ filters: { status: 'Active' } })
      .expect(201);
    expect(active.body.alert_count).toBe(3);
    expect(active.body.title).toBe('ThreatDock handoff: 3 alerts');
    expectValid(active.body.bundle);
    expect(active.body.bundle.findings.map(finding => finding.attributes.alert_id)).toEqual([1, 2, 3]);

    const resolved = await request(app)
      .post('/api/alerts/handoff')
      .send({ filters: { status: 'Resolved' } })
      .expect(201);
    expect(resolved.body.alert_count).toBe(1);
    expect(resolved.body.bundle.findings[0].attributes.alert_id).toBe(4);

    const defaults = await request(app).post('/api/alerts/handoff').send({}).expect(201);
    expect(defaults.body.destination).toBe('generic');
    expect(defaults.body.alert_count).toBe(3);
  });

  test('refuses to silently truncate a filter selection or an empty selection', async () => {
    const app = makeApp(db);
    const tooMany = await request(app)
      .post('/api/alerts/handoff')
      .send({ filters: { status: 'Active' }, limit: 2 })
      .expect(400);
    expect(tooMany.body.error).toContain('matches more than 2 alerts');

    const none = await request(app)
      .post('/api/alerts/handoff')
      .send({ filters: { severity: 'Critical', source: 'Does Not Exist' } })
      .expect(400);
    expect(none.body.error).toContain('No alerts matched');
  });

  test('hands off a duplicate cluster by group_key', async () => {
    const res = await request(makeApp(db))
      .post('/api/alerts/handoff')
      .send({ destination: 'golekthreat', group_key: 'cve:CVE-2026-1111', case_title: 'CVE-2026-1111 cluster' })
      .expect(201);
    expect(res.body.alert_count).toBe(2);
    expect(res.body.title).toBe('CVE-2026-1111 cluster');
    expect(res.body.handoff.filters).toEqual({ group_key: 'cve:CVE-2026-1111' });
    expectValid(res.body.bundle);
    expect(res.body.bundle.findings.map(finding => finding.attributes.alert_id)).toEqual([1, 2]);

    await request(makeApp(db)).post('/api/alerts/handoff').send({ group_key: 'cve:CVE-2099-0000' }).expect(404);
  });

  test('validates handoff requests and missing alert ids', async () => {
    const app = makeApp(db);
    const invalid = await request(app).post('/api/alerts/handoff').send({ destination: 'jira', alert_ids: [1] }).expect(400);
    expect(invalid.body.details.join(' ')).toContain('destination must be one of');

    const unknownField = await request(app).post('/api/alerts/handoff').send({ alert_ids: [1], extra: true }).expect(400);
    expect(unknownField.body.details.join(' ')).toContain('Unknown handoff field: extra');

    const mixed = await request(app).post('/api/alerts/handoff').send({ alert_ids: [1], filters: { severity: 'High' } }).expect(400);
    expect(mixed.body.details.join(' ')).toContain('filters cannot be combined');

    const missing = await request(app).post('/api/alerts/handoff').send({ alert_ids: [1, 999] }).expect(404);
    expect(missing.body.missing).toEqual([999]);

    await request(app).get('/api/alerts/handoffs/not-a-number').expect(400);
    await request(app).get('/api/alerts/handoffs/999').expect(404);
    await request(app).post('/api/alerts/handoffs/999/retry').expect(404);
  });
});

describe('Case handoff — webhook delivery and retry', () => {
  let db;
  let postSpy;

  beforeEach(() => {
    db = createFakeDb({ alerts: seedAlerts() });
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
    postSpy = jest.spyOn(outboundHttp, 'post');
  });
  afterEach(() => {
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
    jest.restoreAllMocks();
  });

  test('delivers to the destination webhook with token and case headers', async () => {
    process.env.GOLEKTHREAT_HANDOFF_URL = 'https://golekthreat.example.com/api/handoffs';
    process.env.GOLEKTHREAT_HANDOFF_TOKEN = 'golek-secret';
    postSpy.mockResolvedValue({ status: 202 });

    const res = await request(makeApp(db))
      .post('/api/alerts/handoff')
      .send({ destination: 'golekthreat', alert_ids: [1, 2] })
      .expect(201);

    expect(res.body.status).toBe('delivered');
    expect(res.body.delivery).toEqual(expect.objectContaining({
      attempted: true,
      status: 'delivered',
      host: 'golekthreat.example.com',
      error: null
    }));
    expect(res.body.delivery.delivered_at).toBeTruthy();
    expect(postSpy).toHaveBeenCalledTimes(1);
    const [url, payload, options] = postSpy.mock.calls[0];
    expect(url).toBe('https://golekthreat.example.com/api/handoffs');
    expect(payload.event).toBe('threatdock.case.handoff');
    expect(payload.handoff.case_key).toBe(res.body.case_key);
    expect(payload.bundle.schema_version).toBe('0.1');
    expect(payload.bundle.summary.total).toBe(2);
    expect(options.headers).toEqual({
      'Content-Type': 'application/json',
      'X-ThreatDock-Event': 'case.handoff',
      'X-ThreatDock-Case': res.body.case_key,
      Authorization: 'Bearer golek-secret'
    });

    const stored = db._handoffs()[0];
    expect(stored.status).toBe('delivered');
    expect(stored.delivery_status).toBe('delivered');
    expect(stored.webhook_host).toBe('golekthreat.example.com');
    expect(stored.delivered_at).toBeTruthy();
    const audit = db._auditLogs().find(entry => entry.event_name === 'alert_handoff_created');
    expect(audit.metadata).toContain('"status":"delivered"');
  });

  test('prefers the stored setting over the environment URL', async () => {
    const storedDb = createFakeDb({
      alerts: seedAlerts(),
      settings: { FORENSIS_HANDOFF_URL: 'https://settings.example.com/handoff' }
    });
    process.env.FORENSIS_HANDOFF_URL = 'https://env.example.com/handoff';
    postSpy.mockResolvedValue({ status: 200 });

    const res = await request(makeApp(storedDb))
      .post('/api/alerts/handoff')
      .send({ destination: 'forensis', alert_ids: [1] })
      .expect(201);
    expect(res.body.status).toBe('delivered');
    expect(postSpy.mock.calls[0][0]).toBe('https://settings.example.com/handoff');
    expect(postSpy.mock.calls[0][2].headers).not.toHaveProperty('Authorization');
  });

  test('records a failed delivery and retries it after the webhook recovers', async () => {
    process.env.FORENSIS_HANDOFF_URL = 'https://forensis.example.com/handoff';
    postSpy.mockRejectedValueOnce(Object.assign(new Error('Request failed'), { response: { status: 502 } }));

    const created = await request(makeApp(db))
      .post('/api/alerts/handoff')
      .send({ destination: 'forensis', alert_ids: [1] })
      .expect(201);
    expect(created.body.status).toBe('failed');
    expect(created.body.delivery).toEqual(expect.objectContaining({
      attempted: true,
      status: 'failed',
      host: 'forensis.example.com',
      error: 'Webhook responded with HTTP 502'
    }));
    expect(created.body.bundle.summary.total).toBe(1);
    expect(db._handoffs()[0].status).toBe('failed');
    expect(db._handoffs()[0].delivered_at).toBeNull();

    postSpy.mockResolvedValueOnce({ status: 200 });
    const retried = await request(makeApp(db))
      .post(`/api/alerts/handoffs/${created.body.id}/retry`)
      .expect(200);
    expect(retried.body.status).toBe('delivered');
    expect(retried.body.delivery).toEqual(expect.objectContaining({ attempted: true, status: 'delivered' }));
    expect(retried.body.bundle.summary.total).toBe(1);
    expect(db._handoffs()[0].status).toBe('delivered');
    expect(db._handoffs()[0].delivered_at).toBeTruthy();
    const retryAudit = db._auditLogs().find(entry => entry.event_name === 'alert_handoff_delivered');
    expect(retryAudit).toEqual(expect.objectContaining({ entity_type: 'handoff', entity_id: '1' }));

    await request(makeApp(db)).post(`/api/alerts/handoffs/${created.body.id}/retry`).expect(409);
  });

  test('refuses retry when no webhook is configured or the handoff is already delivered', async () => {
    const created = await request(makeApp(db))
      .post('/api/alerts/handoff')
      .send({ destination: 'golekthreat', alert_ids: [1] })
      .expect(201);
    expect(created.body.status).toBe('recorded');

    const retry = await request(makeApp(db))
      .post(`/api/alerts/handoffs/${created.body.id}/retry`)
      .expect(400);
    expect(retry.body.error).toContain('No handoff webhook is configured for destination "golekthreat"');
    expect(retry.body.config_key).toBe('GOLEKTHREAT_HANDOFF_URL');

    db._handoffs()[0].status = 'delivered';
    const conflict = await request(makeApp(db))
      .post(`/api/alerts/handoffs/${created.body.id}/retry`)
      .expect(409);
    expect(conflict.body.error).toContain('already delivered');
  });

  test('delivers generic webhooks without a token', async () => {
    process.env.HANDOFF_WEBHOOK_URL = 'https://hooks.example.com/threatdock';
    postSpy.mockResolvedValueOnce({ status: 200 });
    const res = await request(makeApp(db))
      .post('/api/alerts/handoff')
      .send({ alert_ids: [2] })
      .expect(201);
    expect(res.body.status).toBe('delivered');
    expect(postSpy.mock.calls[0][0]).toBe('https://hooks.example.com/threatdock');
    expect(postSpy.mock.calls[0][2].headers).not.toHaveProperty('Authorization');
    expect(postSpy.mock.calls[0][2].headers['X-ThreatDock-Case']).toBe(res.body.case_key);
  });
});
