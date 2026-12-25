/**
 * HTTP-level tests for fuzzy duplicate clusters, fuzzy group triage and handoff.
 */
const express = require('express');
const request = require('supertest');
const { createFakeDb } = require('../test-helpers/fakeDb');

const HANDOFF_ENV_KEYS = [
  'GOLEKTHREAT_HANDOFF_URL',
  'GOLEKTHREAT_HANDOFF_TOKEN',
  'FORENSIS_HANDOFF_URL',
  'FORENSIS_HANDOFF_TOKEN',
  'HANDOFF_WEBHOOK_URL',
  'HANDOFF_WEBHOOK_TOKEN'
];

function seedAlerts() {
  const base = {
    tenant_id: 1,
    attack_phase: 'Unknown',
    assignee: null,
    priority: 'P2',
    sla_due: null,
    tags: '[]',
    case_summary: null,
    suppressed_until: null,
    suppressed_reason: null,
    date: '2026-12-23T00:00:00.000Z',
    updated_at: '2026-12-23T02:00:00.000Z'
  };
  return [
    {
      ...base, id: 1, source: 'NVD', externalId: 'CVE-2026-1111',
      title: 'CVE-2026-1111: remote code execution in Example Gateway',
      severity: 'Critical', status: 'Open',
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111'
    },
    {
      ...base, id: 2, source: 'RSS', externalId: 'rss-1',
      title: 'Example Gateway remote code execution flaw lets attackers take over',
      severity: 'High', status: 'Open', url: 'https://news.example.com/2'
    },
    {
      ...base, id: 3, source: 'RSS', externalId: 'rss-2',
      title: 'Example Gateway RCE exploited in the wild',
      severity: 'High', status: 'In Progress', url: 'https://news.example.com/3'
    },
    {
      ...base, id: 4, source: 'RSS', externalId: 'rss-3',
      title: 'Ransomware gang hits Acme Hospital',
      severity: 'Medium', status: 'Open', url: 'https://news.example.com/4'
    },
    {
      ...base, id: 5, source: 'RSS', externalId: 'rss-4',
      title: 'Ransomware gang hits Acme Bank',
      severity: 'Medium', status: 'Open', url: 'https://news.example.com/5'
    },
    {
      ...base, id: 6, source: 'RSS', externalId: 'rss-5',
      title: 'Unrelated story about an incident somewhere',
      severity: 'Low', status: 'Resolved', url: 'https://news.example.com/6'
    },
    {
      ...base, id: 7, tenant_id: 2, source: 'NVD', externalId: 'CVE-2026-1111',
      title: 'CVE-2026-1111: other tenant alert', severity: 'Critical', status: 'Open',
      url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111'
    }
  ];
}

function makeApp(db, options = {}) {
  const app = express();
  app.use(express.json());
  app.use((req, res, next) => {
    if (options.unauthenticated) return next();
    req.tenant_id = options.tenantId || 1;
    req.user = { id: 10, name: 'Test Analyst', email: 'analyst@example.com', roles: options.roles || ['editor'] };
    req.db = db;
    next();
  });
  app.use('/api/alerts', require('../routes/alerts')(db));
  return app;
}

async function fetchFuzzyGroup(app, query = '') {
  const res = await request(app)
    .get(`/api/alerts/groups?mode=fuzzy&include_singletons=true${query}`)
    .expect(200);
  return res.body;
}

describe('GET /api/alerts/groups fuzzy mode', () => {
  let db;
  beforeEach(() => {
    db = createFakeDb({ alerts: seedAlerts() });
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
  });
  afterEach(() => {
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
  });

  test('clusters paraphrased alerts with a CVE anchor under a resolvable fuzzy key', async () => {
    const body = await fetchFuzzyGroup(makeApp(db));
    expect(body.summary).toEqual(expect.objectContaining({
      analyzed: 5,
      mode: 'fuzzy',
      threshold: 0.78,
      scope: 'active',
      include_singletons: true,
      groups: 3,
      clustered_alerts: 3,
      singleton_alerts: 2,
      attached_alerts: 2
    }));
    expect(body.limit).toBe(5000);
    const merged = body.groups.find(group => group.size === 3);
    expect(merged).toEqual(expect.objectContaining({
      kind: 'fuzzy',
      title: 'CVE-2026-1111',
      alert_ids: [1, 2, 3],
      sources: ['NVD', 'RSS'],
      severity: 'Critical',
      statuses: { Open: 2, 'In Progress': 1 },
      anchor: { kind: 'cve', key: 'cve:CVE-2026-1111' }
    }));
    expect(merged.group_key).toMatch(/^fuzzy:78:[0-9a-f]{16}$/);
    expect(merged.alerts.map(alert => alert.id)).toEqual([1, 2, 3]);
    expect(merged.alerts[0]).toEqual(expect.objectContaining({
      source: 'NVD', external_id: 'CVE-2026-1111', severity: 'Critical', suppressed: false
    }));
    // Acme Hospital / Acme Bank stay separate at the default threshold.
    expect(body.groups.filter(group => group.alert_ids.includes(4))).toHaveLength(1);
    expect(body.groups.filter(group => group.alert_ids.includes(5))).toHaveLength(1);
  });

  test('default deterministic grouping is unchanged and knows no fuzzy mode', async () => {
    const res = await request(makeApp(db)).get('/api/alerts/groups?include_singletons=true').expect(200);
    expect(res.body.summary.mode).toBeUndefined();
    expect(res.body.summary.threshold).toBeUndefined();
    expect(res.body.groups.find(group => group.group_key === 'cve:CVE-2026-1111')).toEqual(
      expect.objectContaining({ kind: 'cve', size: 1, alert_ids: [1] })
    );
    expect(res.body.groups.some(group => group.size === 3)).toBe(false);
  });

  test('scope=all includes resolved alerts and tenant 2 only sees its own alert', async () => {
    const app = makeApp(db);
    const all = await fetchFuzzyGroup(app, '&scope=all');
    expect(all.summary.analyzed).toBe(6);
    expect(all.groups.some(group => group.alert_ids.includes(6))).toBe(true);

    const tenantTwo = await fetchFuzzyGroup(makeApp(db, { tenantId: 2 }));
    expect(tenantTwo.summary.analyzed).toBe(1);
    expect(tenantTwo.groups).toHaveLength(1);
    expect(tenantTwo.groups[0]).toEqual(expect.objectContaining({
      kind: 'cve', group_key: 'cve:CVE-2026-1111', alert_ids: [7]
    }));
  });

  test('validates mode and threshold query parameters', async () => {
    const app = makeApp(db);
    await request(app).get('/api/alerts/groups?mode=nonsense').expect(400);
    await request(app).get('/api/alerts/groups?mode=fuzzy&threshold=0.1').expect(400);
    await request(app).get('/api/alerts/groups?mode=fuzzy&threshold=abc').expect(400);
    await request(app).get('/api/alerts/groups?mode=exact').expect(200);
    const loose = await fetchFuzzyGroup(app, '&threshold=0.75');
    expect(loose.summary.threshold).toBe(0.75);
    const acme = loose.groups.find(group => group.alert_ids.includes(4));
    expect(acme.alert_ids).toEqual([4, 5]);
    expect(acme.group_key).toMatch(/^fuzzy:75:/);
  });

  test('requires authentication', async () => {
    await request(makeApp(db, { unauthenticated: true }))
      .get('/api/alerts/groups?mode=fuzzy')
      .expect(401);
  });
});

describe('fuzzy group triage and handoff', () => {
  let db;
  beforeEach(() => {
    db = createFakeDb({ alerts: seedAlerts() });
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
  });
  afterEach(() => {
    for (const key of HANDOFF_ENV_KEYS) delete process.env[key];
  });

  test('POST /api/alerts/triage updates every member of the fuzzy cluster', async () => {
    const app = makeApp(db);
    const groups = await fetchFuzzyGroup(app);
    const merged = groups.groups.find(group => group.size === 3);

    const res = await request(app)
      .post('/api/alerts/triage')
      .send({ group_key: merged.group_key, status: 'In Progress', priority: 'P1', assignee: 'alice' })
      .expect(200);
    expect(res.body.updated).toBe(3);
    expect(res.body.skipped).toEqual([]);
    expect(res.body.alerts.map(alert => alert.id).sort()).toEqual([1, 2, 3]);
    expect(res.body.alerts.every(alert => alert.status === 'In Progress' && alert.priority === 'P1' && alert.assignee === 'alice')).toBe(true);
    expect(db._alerts().find(alert => alert.id === 4).status).toBe('Open');
    const audit = db._auditLogs().filter(event => event.event_name === 'alert_triage_updated');
    expect(audit).toHaveLength(3);
  });

  test('deterministic CVE group_key still triages only deterministic members', async () => {
    const app = makeApp(db);
    const res = await request(app)
      .post('/api/alerts/triage')
      .send({ group_key: 'cve:CVE-2026-1111', status: 'In Progress' })
      .expect(200);
    expect(res.body.updated).toBe(1);
    expect(res.body.alerts.map(alert => alert.id)).toEqual([1]);
  });

  test('POST /api/alerts/handoff packages every fuzzy cluster member', async () => {
    const app = makeApp(db);
    const groups = await fetchFuzzyGroup(app);
    const merged = groups.groups.find(group => group.size === 3);

    const res = await request(app)
      .post('/api/alerts/handoff')
      .send({ destination: 'generic', group_key: merged.group_key, notes: 'Fuzzy cluster escalation' })
      .expect(201);
    expect(res.body).toEqual(expect.objectContaining({
      status: 'recorded',
      alert_count: 3,
      destination: 'generic'
    }));
    expect(res.body.handoff.source_alert_ids).toEqual([1, 2, 3]);
    expect(res.body.bundle.findings).toHaveLength(3);
    expect(res.body.handoff.filters).toEqual({ group_key: merged.group_key });

    const stored = db._handoffs()[0];
    expect(JSON.parse(stored.alert_ids)).toEqual([1, 2, 3]);
    const row = await request(app).get(`/api/alerts/handoffs/${stored.id}`).expect(200);
    expect(row.body.bundle.findings.map(finding => finding.attributes.alert_id).sort()).toEqual([1, 2, 3]);
  });

  test('rejects fuzzy group keys that do not belong to the tenant and viewer writes', async () => {
    const app = makeApp(db);
    const groups = await fetchFuzzyGroup(app);
    const merged = groups.groups.find(group => group.size === 3);

    const crossTenant = await request(makeApp(db, { tenantId: 2 }))
      .post('/api/alerts/triage')
      .send({ group_key: merged.group_key, status: 'In Progress' })
      .expect(404);
    expect(crossTenant.body.error).toBe('Alert group not found');

    await request(makeApp(db, { roles: ['viewer'] }))
      .post('/api/alerts/triage')
      .send({ group_key: merged.group_key, status: 'In Progress' })
      .expect(403);
    await request(makeApp(db, { roles: ['viewer'] }))
      .post('/api/alerts/handoff')
      .send({ group_key: merged.group_key })
      .expect(403);
  });
});
