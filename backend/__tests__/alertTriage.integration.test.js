/**
 * HTTP-level tests for alert triage, suppression, duplicate grouping, fatigue
 * metrics and security-findings export. Uses an in-memory callback-style DB
 * fake so a real Postgres instance is not required.
 */
const fs = require('fs');
const path = require('path');
const express = require('express');
const request = require('supertest');
const Ajv2020 = require('ajv/dist/2020');
const addFormats = require('ajv-formats');
const { createFakeDb } = require('../test-helpers/fakeDb');

const DAY = 24 * 60 * 60 * 1000;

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
  const ahead = (ms) => new Date(now + ms).toISOString();
  return [
    {
      id: 1, tenant_id: 1, source: 'NVD', externalId: 'CVE-2026-1111',
      title: 'CVE-2026-1111: remote code execution in Example Gateway',
      severity: 'Critical', status: 'Open', date: ago(2 * 60 * 60 * 1000),
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
      attack_phase: 'Initial Access', assignee: null, priority: 'P2',
      sla_due: ago(60 * 60 * 1000), tags: '[]', case_summary: null,
      suppressed_until: null, suppressed_reason: null, updated_at: ago(2 * 60 * 60 * 1000)
    },
    {
      id: 2, tenant_id: 1, source: 'Red Hat', externalId: 'RHSA-2026:1',
      title: 'CVE-2026-1111 patch available for Example Gateway',
      severity: 'High', status: 'In Progress', date: ago(3 * DAY),
      url: 'https://access.redhat.com/security/cve/CVE-2026-1111',
      attack_phase: 'Unknown', assignee: 'alice', priority: 'P1',
      sla_due: ahead(6 * 60 * 60 * 1000), tags: '["patch"]', case_summary: null,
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
  const roles = options.roles || ['editor'];
  const tenantId = options.tenantId || 1;
  const app = express();
  app.use(express.json());
  app.use((req, res, next) => {
    if (options.unauthenticated) return next();
    req.tenant_id = tenantId;
    req.user = { id: 10, name: 'Test Analyst', email: 'analyst@example.com', roles };
    req.db = db;
    next();
  });
  app.use('/api/alerts', require('../routes/alerts')(db));
  return app;
}

function futureIso(hours = 24) {
  return new Date(Date.now() + hours * 60 * 60 * 1000).toISOString();
}

describe('GET /api/alerts/fatigue', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('returns tenant-scoped alert-fatigue metrics', async () => {
    const res = await request(makeApp(db, { roles: ['viewer'] }))
      .get('/api/alerts/fatigue')
      .expect(200);
    expect(res.body.analyzed).toBe(4);
    expect(res.body.truncated).toBe(false);
    expect(res.body.totals).toEqual({
      alerts: 4,
      active: 3,
      actionable: 3,
      suppressed: 0,
      unassigned_actionable: 1,
      sla_overdue: 1,
      sla_due_soon: 1,
      resolved: 1,
      false_positive: 0,
      accepted_risk: 0,
      other_status: 0
    });
    expect(res.body.actionable_by_severity).toEqual({ critical: 1, high: 1, medium: 0, low: 1, unknown: 0 });
    expect(res.body.aging).toEqual({ '0_24h': 1, '1_7d': 1, '7_30d': 0, '30d_plus': 1, unknown: 0 });
    expect(res.body.oldest_actionable_days).toBe(40);
    expect(res.body.top_sources).toEqual([
      { source: 'RSS', total: 2, active: 1, actionable: 1, suppressed: 0 },
      { source: 'NVD', total: 1, active: 1, actionable: 1, suppressed: 0 },
      { source: 'Red Hat', total: 1, active: 1, actionable: 1, suppressed: 0 }
    ]);
    expect(res.body.top_assignees).toEqual([
      { assignee: 'alice', actionable: 1 },
      { assignee: 'bob', actionable: 1 }
    ]);
  });

  test('tenant 2 only sees its own alert', async () => {
    const res = await request(makeApp(db, { roles: ['viewer'], tenantId: 2 }))
      .get('/api/alerts/fatigue')
      .expect(200);
    expect(res.body.analyzed).toBe(1);
    expect(res.body.totals.alerts).toBe(1);
    expect(res.body.totals.active).toBe(1);
    expect(res.body.totals.sla_overdue).toBe(0);
  });

  test('requires authentication', async () => {
    await request(makeApp(db, { unauthenticated: true }))
      .get('/api/alerts/fatigue')
      .expect(401);
  });
});

describe('GET /api/alerts list compatibility', () => {
  test('keeps tenant-scoped pagination for the existing alert list', async () => {
    const db = createFakeDb({ alerts: seedAlerts() });
    const app = makeApp(db, { roles: ['viewer'] });
    const res = await request(app).get('/api/alerts?page=1&limit=2').expect(200);
    expect(res.body).toEqual(expect.objectContaining({ total: 4, page: 1, limit: 2 }));
    expect(res.body.data).toHaveLength(2);
    expect(res.body.data[0]).toEqual(expect.objectContaining({ id: 1, tenant_id: 1 }));

    const filtered = await request(app).get('/api/alerts?status=Resolved').expect(200);
    expect(filtered.body.map(alert => alert.id)).toEqual([4]);
  });
});

describe('GET /api/alerts/groups', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('clusters active alerts sharing a CVE and hides singletons by default', async () => {
    const res = await request(makeApp(db, { roles: ['viewer'] }))
      .get('/api/alerts/groups')
      .expect(200);
    expect(res.body.summary).toEqual(expect.objectContaining({
      analyzed: 3,
      scope: 'active',
      groups: 1,
      clustered_alerts: 2,
      singleton_alerts: 1,
      truncated: false
    }));
    expect(res.body.groups).toHaveLength(1);
    const group = res.body.groups[0];
    expect(group).toEqual(expect.objectContaining({
      group_key: 'cve:CVE-2026-1111',
      kind: 'cve',
      title: 'CVE-2026-1111',
      size: 2,
      active: 2,
      severity: 'Critical',
      priority: 'P1',
      assignee: 'alice',
      sources: ['NVD', 'Red Hat'],
      alert_ids: [1, 2]
    }));
    expect(group.statuses).toEqual({ Open: 1, 'In Progress': 1 });
    expect(group.alerts.map(alert => alert.id)).toEqual([1, 2]);
    expect(group.alerts[0]).toEqual(expect.objectContaining({
      source: 'NVD',
      external_id: 'CVE-2026-1111',
      severity: 'Critical',
      suppressed: false
    }));
  });

  test('includes singletons and all scopes on request', async () => {
    const app = makeApp(db, { roles: ['viewer'] });
    const singletons = await request(app).get('/api/alerts/groups?include_singletons=true').expect(200);
    expect(singletons.body.groups).toHaveLength(2);
    expect(singletons.body.groups[0].group_key).toBe('cve:CVE-2026-1111');
    expect(singletons.body.groups[1]).toEqual(expect.objectContaining({ kind: 'title', size: 1, alert_ids: [3] }));
    expect(singletons.body.summary.singleton_alerts).toBe(1);

    const all = await request(app).get('/api/alerts/groups?scope=all&include_singletons=true').expect(200);
    expect(all.body.summary.analyzed).toBe(4);
    expect(all.body.groups).toHaveLength(3);
    expect(all.body.groups[0].group_key).toBe('cve:CVE-2026-1111');
    expect(all.body.groups[1]).toEqual(expect.objectContaining({ kind: 'title', size: 1, alert_ids: [4] }));
    expect(all.body.groups[2]).toEqual(expect.objectContaining({ kind: 'title', size: 1, alert_ids: [3] }));

    const minSize = await request(app).get('/api/alerts/groups?min_size=3').expect(200);
    expect(minSize.body.groups).toEqual([]);
    expect(minSize.body.summary.clustered_alerts).toBe(2);
  });

  test('tenant 2 never sees tenant 1 clusters', async () => {
    const res = await request(makeApp(db, { roles: ['viewer'], tenantId: 2 }))
      .get('/api/alerts/groups?include_singletons=true')
      .expect(200);
    expect(res.body.summary.analyzed).toBe(1);
    expect(res.body.groups).toHaveLength(1);
    expect(res.body.groups[0]).toEqual(expect.objectContaining({
      group_key: 'cve:CVE-2026-1111',
      alert_ids: [5]
    }));
  });
});

describe('GET /api/alerts/export', () => {
  const expectValid = schemaValidator();
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('exports a schema-valid security-findings bundle scoped to the tenant', async () => {
    const res = await request(makeApp(db, { roles: ['viewer'] }))
      .get('/api/alerts/export')
      .expect(200);
    expect(res.headers['x-threatdock-export-count']).toBe('4');
    expect(res.headers['x-threatdock-export-truncated']).toBe('false');
    expectValid(res.body);
    expect(res.body.summary.total).toBe(4);
    expect(res.body.summary.by_status).toEqual({ open: 2, triaged: 0, in_progress: 1, resolved: 1, accepted: 0, false_positive: 0 });
    expect(res.body.summary.by_severity).toEqual({ info: 0, low: 1, medium: 1, high: 1, critical: 1 });
    expect(res.body.attributes.tenant_id).toBe(1);
    expect(res.body.attributes.exported_by).toBe('Test Analyst');
    expect(res.body.findings.map(finding => finding.attributes.alert_id)).toEqual([1, 2, 4, 3]);
    expect(res.body.findings.every(finding => finding.category === 'alert')).toBe(true);
    const audit = db._auditLogs().find(entry => entry.event_name === 'alerts_exported');
    expect(audit).toEqual(expect.objectContaining({ tenant_id: 1, entity_type: 'export', entity_id: 'security-findings' }));
  });

  test('honours filters and reports truncation', async () => {
    const app = makeApp(db, { roles: ['viewer'] });
    const critical = await request(app).get('/api/alerts/export?severity=Critical').expect(200);
    expect(critical.body.summary.total).toBe(1);
    expect(critical.body.findings[0].identifiers.cve).toEqual(['CVE-2026-1111']);

    const search = await request(app).get('/api/alerts/export?search=CVE-2026-1111').expect(200);
    expect(search.body.summary.total).toBe(2);

    const resolved = await request(app).get('/api/alerts/export?status=Resolved').expect(200);
    expect(resolved.body.findings).toHaveLength(1);
    expect(resolved.body.findings[0].status).toBe('resolved');

    const truncated = await request(app).get('/api/alerts/export?limit=1').expect(200);
    expect(truncated.headers['x-threatdock-export-count']).toBe('1');
    expect(truncated.headers['x-threatdock-export-truncated']).toBe('true');
    expect(truncated.body.summary.total).toBe(1);
    expect(truncated.body.attributes.truncated).toBe(true);
    expect(truncated.body.attributes.limit).toBe(1);
  });

  test('exports raw JSON and CSV formats', async () => {
    const app = makeApp(db, { roles: ['viewer'] });
    const json = await request(app).get('/api/alerts/export?format=json').expect(200);
    expect(Array.isArray(json.body)).toBe(true);
    expect(json.body).toHaveLength(4);
    expect(json.body[0].tenant_id).toBe(1);

    const csv = await request(app).get('/api/alerts/export?format=csv').expect(200);
    expect(csv.headers['content-type']).toContain('text/csv');
    expect(csv.headers['content-disposition']).toContain('attachment; filename="threatdock-alerts-');
    const lines = csv.text.split('\r\n').filter(Boolean);
    expect(lines[0]).toContain('id,source,externalId,title,severity,status');
    expect(lines).toHaveLength(5);
    expect(csv.text).toContain('CVE-2026-1111: remote code execution in Example Gateway');
  });

  test('rejects unknown formats and keeps tenant isolation', async () => {
    const app = makeApp(db, { roles: ['viewer'] });
    const bad = await request(app).get('/api/alerts/export?format=stix').expect(400);
    expect(bad.body.error).toContain('format must be one of');

    const tenant2 = await request(makeApp(db, { roles: ['viewer'], tenantId: 2 }))
      .get('/api/alerts/export')
      .expect(200);
    expect(tenant2.body.summary.total).toBe(1);
    expect(tenant2.body.findings[0].attributes.alert_id).toBe(5);
  });
});

describe('POST /api/alerts/triage', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('bulk-updates alerts, audits each change and exposes history', async () => {
    const app = makeApp(db);
    const res = await request(app)
      .post('/api/alerts/triage')
      .send({ alert_ids: [1, 2], status: 'In Progress', assignee: 'carol', priority: 'P1', tags: ['cluster-1'] })
      .expect(200);
    expect(res.body.updated).toBe(2);
    expect(res.body.skipped).toEqual([]);
    expect(res.body.alerts).toHaveLength(2);
    expect(res.body.alerts.map(alert => alert.id)).toEqual([1, 2]);
    for (const alert of res.body.alerts) {
      expect(alert.status).toBe('In Progress');
      expect(alert.assignee).toBe('carol');
      expect(alert.priority).toBe('P1');
      expect(alert.tags).toBe('["cluster-1"]');
    }
    const audits = db._auditLogs().filter(entry => entry.event_name === 'alert_triage_updated');
    expect(audits).toHaveLength(2);
    expect(audits.map(entry => entry.entity_id)).toEqual(['1', '2']);
    expect(audits.every(entry => entry.entity_type === 'alert')).toBe(true);

    const history = await request(app).get('/api/alerts/1/history').expect(200);
    expect(history.body).toHaveLength(1);
    expect(history.body[0].event_name).toBe('alert_triage_updated');
    const tenant2History = await request(makeApp(db, { tenantId: 2 })).get('/api/alerts/1/history').expect(200);
    expect(tenant2History.body).toEqual([]);
  });

  test('triages a duplicate cluster by group_key', async () => {
    const res = await request(makeApp(db))
      .post('/api/alerts/triage')
      .send({ group_key: 'cve:CVE-2026-1111', status: 'In Progress', case_summary: 'Correlated CVE cluster', tags: ['cve-cluster'] })
      .expect(200);
    expect(res.body.updated).toBe(2);
    expect(res.body.alerts.map(alert => alert.id)).toEqual([1, 2]);
    expect(res.body.alerts.every(alert => alert.case_summary === 'Correlated CVE cluster')).toBe(true);
  });

  test('suppresses selected alerts and reflects them in fatigue/export/list filters', async () => {
    const app = makeApp(db);
    const until = futureIso(48);
    const res = await request(app)
      .post('/api/alerts/triage')
      .send({ alert_ids: [3], suppressed_until: until, suppressed_reason: 'Known noisy feed' })
      .expect(200);
    expect(res.body.updated).toBe(1);
    expect(res.body.alerts[0].suppressed_until).toBe(until);
    expect(res.body.alerts[0].suppressed_reason).toBe('Known noisy feed');
    const audit = db._auditLogs().find(entry => entry.event_name === 'alert_suppressed');
    expect(audit).toEqual(expect.objectContaining({ entity_type: 'alert', entity_id: '3' }));

    const fatigue = await request(app).get('/api/alerts/fatigue').expect(200);
    expect(fatigue.body.totals.suppressed).toBe(1);
    expect(fatigue.body.totals.active).toBe(3);
    expect(fatigue.body.totals.actionable).toBe(2);
    expect(fatigue.body.aging['30d_plus']).toBe(0);

    const suppressed = await request(app).get('/api/alerts?suppressed=true').expect(200);
    expect(suppressed.body.map(alert => alert.id)).toEqual([3]);
    const notSuppressed = await request(app).get('/api/alerts?suppressed=false').expect(200);
    expect(notSuppressed.body.map(alert => alert.id)).toEqual(expect.arrayContaining([1, 2, 4]));
    expect(notSuppressed.body.map(alert => alert.id)).not.toContain(3);

    const exported = await request(app).get('/api/alerts/export?suppressed=true').expect(200);
    expect(exported.body.summary.total).toBe(1);
    expect(exported.body.findings[0].attributes.suppressed_until).toBe(until);
  });

  test('clears suppression when an alert moves to a terminal status', async () => {
    const app = makeApp(db);
    await request(app).post('/api/alerts/triage')
      .send({ alert_ids: [1], suppressed_until: futureIso(12), suppressed_reason: 'Short snooze' })
      .expect(200);
    const resolved = await request(app).post('/api/alerts/triage')
      .send({ alert_ids: [1], status: 'Resolved' })
      .expect(200);
    expect(resolved.body.alerts[0].status).toBe('Resolved');
    expect(resolved.body.alerts[0].suppressed_until).toBeNull();
    expect(resolved.body.alerts[0].suppressed_reason).toBeNull();
  });

  test.each([
    [{}, 'alert_ids or group_key is required'],
    [{ alert_ids: [1], group_key: 'cve:CVE-2026-1111', status: 'Open' }, 'cannot be combined'],
    [{ alert_ids: [1], bogus: true }, 'Unknown triage field: bogus'],
    [{ alert_ids: [1], status: 'Closed' }, 'status must be one of'],
    [{ alert_ids: [1], priority: 'P9' }, 'priority must be one of'],
    [{ alert_ids: [1], suppressed_until: futureIso(1) }, 'suppressed_reason is required'],
    [{ alert_ids: [1], suppressed_until: '2020-01-01T00:00:00.000Z', suppressed_reason: 'x' }, 'must be in the future'],
    [{ alert_ids: [] }, 'non-empty array'],
    [{ alert_ids: ['abc'] }, 'positive integers'],
    [{ alert_ids: [1], status: 'Resolved', suppressed_until: futureIso(1), suppressed_reason: 'x' }, 'cannot suppress an alert while moving it to a terminal status'],
    [{ group_key: 'not-a-key' }, 'group_key is not a recognised']
  ])('rejects invalid request %j', async (body, expectedError) => {
    const res = await request(makeApp(db)).post('/api/alerts/triage').send(body).expect(400);
    expect(`${res.body.error} ${(res.body.details || []).join(' ')}`).toContain(expectedError);
  });

  test('returns 404 for unknown groups and cross-tenant alert ids', async () => {
    const app = makeApp(db);
    await request(app).post('/api/alerts/triage')
      .send({ group_key: 'cve:CVE-2099-9999', status: 'Open' })
      .expect(404);
    const crossTenant = await request(app).post('/api/alerts/triage')
      .send({ alert_ids: [5], status: 'In Progress' })
      .expect(404);
    expect(crossTenant.body.skipped).toEqual([{ id: 5, reason: 'not_found' }]);
    expect(db._alerts().find(alert => alert.id === 5).status).toBe('Open');
  });

  test('partially succeeds and reports missing ids', async () => {
    const res = await request(makeApp(db))
      .post('/api/alerts/triage')
      .send({ alert_ids: [1, 999], status: 'In Progress' })
      .expect(200);
    expect(res.body.updated).toBe(1);
    expect(res.body.skipped).toEqual([{ id: 999, reason: 'not_found' }]);
  });

  test('viewers cannot triage or hand off', async () => {
    const app = makeApp(db, { roles: ['viewer'] });
    await request(app).post('/api/alerts/triage').send({ alert_ids: [1], status: 'In Progress' }).expect(403);
    await request(app).post('/api/alerts/handoff').send({ alert_ids: [1] }).expect(403);
    await request(app).patch('/api/alerts/1').send({ status: 'In Progress' }).expect(403);
  });
});

describe('PATCH /api/alerts/:id triage fields', () => {
  let db;
  beforeEach(() => { db = createFakeDb({ alerts: seedAlerts() }); });

  test('updates fields, writes an entity-linked audit event and validates input', async () => {
    const app = makeApp(db);
    const res = await request(app)
      .patch('/api/alerts/1')
      .send({ status: 'In Progress', assignee: 'dave', tags: ['a', 'b'] })
      .expect(200);
    expect(res.body).toEqual(expect.objectContaining({
      id: 1,
      status: 'In Progress',
      assignee: 'dave',
      tags: '["a","b"]'
    }));
    const audit = db._auditLogs().find(entry => entry.event_name === 'alert_updated');
    expect(audit).toEqual(expect.objectContaining({ entity_type: 'alert', entity_id: '1' }));

    const invalid = await request(app).patch('/api/alerts/1').send({ status: 'Nope' }).expect(400);
    expect(invalid.body.error).toContain('status must be one of');
    await request(app).patch('/api/alerts/1').send({}).expect(400);
  });

  test('supports suppression and explicit clearing through PATCH', async () => {
    const app = makeApp(db);
    const until = futureIso(24);
    const suppressed = await request(app)
      .patch('/api/alerts/1')
      .send({ suppressed_until: until, suppressed_reason: 'Maintenance window' })
      .expect(200);
    expect(suppressed.body.suppressed_until).toBe(until);
    expect(suppressed.body.suppressed_reason).toBe('Maintenance window');

    const cleared = await request(app).patch('/api/alerts/1').send({ suppress: false }).expect(200);
    expect(cleared.body.suppressed_until).toBeNull();
    expect(cleared.body.suppressed_reason).toBeNull();
  });

  test('terminal status clears suppression and cross-tenant ids stay hidden', async () => {
    const app = makeApp(db);
    await request(app).patch('/api/alerts/1')
      .send({ suppressed_until: futureIso(10), suppressed_reason: 'Snooze' })
      .expect(200);
    const resolved = await request(app).patch('/api/alerts/1').send({ status: 'Resolved' }).expect(200);
    expect(resolved.body.suppressed_until).toBeNull();
    expect(resolved.body.suppressed_reason).toBeNull();

    await request(app).patch('/api/alerts/5').send({ status: 'Resolved' }).expect(404);
  });
});
