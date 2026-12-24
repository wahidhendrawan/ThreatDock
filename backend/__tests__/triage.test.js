/**
 * Unit tests for alert triage, duplicate grouping, alert-fatigue analytics and
 * security-findings v0.1 export.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const Ajv2020 = require('ajv/dist/2020');
const addFormats = require('ajv-formats');
const triage = require('../services/triage');

const NOW = new Date('2026-12-24T12:00:00.000Z');

function sampleAlert(overrides = {}) {
  return {
    id: 1,
    tenant_id: 1,
    source: 'NVD',
    externalId: 'CVE-2026-1111',
    title: 'CVE-2026-1111: remote code execution in Example Gateway',
    severity: 'Critical',
    status: 'Open',
    date: '2026-12-23T00:00:00.000Z',
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
    attack_phase: 'Initial Access',
    assignee: null,
    priority: 'P2',
    sla_due: '2026-12-24T06:00:00.000Z',
    tags: '[]',
    case_summary: null,
    suppressed_until: null,
    suppressed_reason: null,
    updated_at: '2026-12-23T01:00:00.000Z',
    ...overrides
  };
}

describe('security-findings v0.1 export', () => {
  const schemaDir = path.join(__dirname, '..', 'schemas', 'security-findings');
  const readSchema = name => JSON.parse(fs.readFileSync(path.join(schemaDir, name), 'utf8'));
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  addFormats(ajv);
  ajv.addSchema(readSchema('finding.schema.json'));
  ajv.addSchema(readSchema('evidence.schema.json'));
  const validateBundle = ajv.compile(readSchema('bundle.schema.json'));

  function expectValid(bundle) {
    const ok = validateBundle(bundle);
    if (!ok) {
      throw new Error(`Bundle failed schema validation:\n${JSON.stringify(validateBundle.errors, null, 2)}`);
    }
    expect(ok).toBe(true);
  }

  test('emits a bundle that validates against the vendored v0.1 schemas', () => {
    const alerts = [
      sampleAlert({ id: 1, case_summary: 'Investigate exposed gateway before EOD.', tags: '["cve","prod"]' }),
      sampleAlert({
        id: 2,
        source: 'Red Hat',
        externalId: 'GHSA-abcd-efgh-ijkl',
        title: 'GHSA-abcd-efgh-ijkl affects example package',
        severity: 'High',
        status: 'In Progress',
        url: 'https://access.redhat.com/security/cve/GHSA-abcd-efgh-ijkl',
        tags: null,
        updated_at: '2026-12-23T05:00:00.000Z'
      }),
      sampleAlert({
        id: 3,
        source: 'RSS',
        externalId: 'rss-1',
        title: 'Supply chain compromise reported by researchers',
        severity: 'Low',
        status: 'Resolved',
        date: 'not-a-date',
        url: 'not a url',
        tags: '["news"]',
        updated_at: null
      }),
      sampleAlert({
        id: 9,
        source: 'CISA',
        externalId: null,
        title: 'Advisory without an external id',
        severity: 'Moderate',
        status: '',
        url: null
      })
    ];

    const generatedAt = '2026-12-24T12:00:00.000Z';
    const bundle = triage.buildSecurityFindingsBundle(alerts, {
      generatedAt,
      tenantId: 7,
      actor: 'analyst@example.com',
      filters: { severity: 'Critical' },
      limit: 100,
      truncated: false
    });

    expectValid(bundle);
    expect(bundle.schema_version).toBe('0.1');
    expect(bundle.generated_at).toBe(generatedAt);
    expect(bundle.source).toEqual(expect.objectContaining({ tool: 'ThreatDock' }));
    expect(bundle.findings).toHaveLength(4);
    expect(bundle.evidence).toHaveLength(4);
    expect(bundle.summary).toEqual({
      total: 4,
      by_status: { open: 2, triaged: 0, in_progress: 1, resolved: 1, accepted: 0, false_positive: 0 },
      by_severity: { info: 0, low: 1, medium: 1, high: 1, critical: 1 }
    });
    expect(bundle.attributes).toEqual(expect.objectContaining({
      tenant_id: 7,
      exported_by: 'analyst@example.com',
      filters: { severity: 'Critical' },
      limit: 100,
      truncated: false
    }));

    const [first, second, third, fourth] = bundle.findings;
    expect(first.severity).toBe('critical');
    expect(first.status).toBe('open');
    expect(first.category).toBe('alert');
    expect(first.description).toBe('Investigate exposed gateway before EOD.');
    expect(first.identifiers).toEqual(expect.objectContaining({
      cve: ['CVE-2026-1111'],
      alert_id: 'CVE-2026-1111'
    }));
    expect(first.references).toEqual(['https://nvd.nist.gov/vuln/detail/CVE-2026-1111']);
    expect(first.asset).toEqual({ type: 'url', id: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111' });
    expect(first.attributes).toEqual(expect.objectContaining({
      original_severity: 'Critical',
      original_status: 'Open',
      priority: 'P2',
      tags: ['cve', 'prod']
    }));

    expect(second.severity).toBe('high');
    expect(second.status).toBe('in_progress');
    expect(second.identifiers).toEqual(expect.objectContaining({ ghsa: ['GHSA-abcd-efgh-ijkl'] }));
    expect(second.description).toBeUndefined();

    expect(third.severity).toBe('low');
    expect(third.status).toBe('resolved');
    expect(third.created_at).toBe(generatedAt);
    expect(third.asset).toEqual({ type: 'other', id: 'rss-1', name: 'RSS' });
    expect(third.references).toBeUndefined();

    expect(fourth.severity).toBe('medium');
    expect(fourth.status).toBe('open');
    expect(fourth.asset).toEqual({ type: 'other', id: 'alert:9' });
    expect(fourth.identifiers).toEqual({ alert_id: '9' });

    // Referential integrity and content hashes.
    const evidenceIds = new Set(bundle.evidence.map(record => record.id));
    expect(evidenceIds.size).toBe(bundle.evidence.length);
    const findingIds = new Set(bundle.findings.map(finding => finding.id));
    expect(findingIds.size).toBe(bundle.findings.length);
    for (const finding of bundle.findings) {
      expect(finding.evidence).toHaveLength(1);
      for (const evidenceId of finding.evidence) expect(evidenceIds.has(evidenceId)).toBe(true);
    }
    for (const record of bundle.evidence) {
      expect(findingIds.has(record.finding_id)).toBe(true);
      expect(record.kind).toBe('match');
      expect(record.source_tool).toBe('ThreatDock');
      const expectedHash = crypto.createHash('sha256').update(record.content).digest('hex');
      expect(record.hash).toBe(`sha256:${expectedHash}`);
      expect(record.size_bytes).toBe(Buffer.byteLength(record.content, 'utf8'));
    }
  });

  test.each([
    ['Critical', 'Open', 'critical', 'open'],
    ['High', 'In Progress', 'high', 'in_progress'],
    ['Medium', 'Resolved', 'medium', 'resolved'],
    ['Low', 'False Positive', 'low', 'false_positive'],
    ['Unknown', 'Accepted Risk', 'info', 'accepted'],
    ['Moderate', 'Triaged', 'medium', 'triaged']
  ])('maps alert severity %s and status %s to %s/%s', (severity, status, expectedSeverity, expectedStatus) => {
    const bundle = triage.buildSecurityFindingsBundle([
      sampleAlert({ id: 1, severity, status, title: 'Generic advisory title', date: '2026-12-20' })
    ], { generatedAt: NOW.toISOString() });
    expectValid(bundle);
    expect(bundle.findings[0].severity).toBe(expectedSeverity);
    expect(bundle.findings[0].status).toBe(expectedStatus);
    expect(bundle.findings[0].attributes).toEqual(expect.objectContaining({
      original_severity: severity,
      original_status: status
    }));
  });

  test('empty alert list produces a valid empty bundle', () => {
    const bundle = triage.buildSecurityFindingsBundle([], { generatedAt: NOW.toISOString() });
    expectValid(bundle);
    expect(bundle.summary).toEqual({
      total: 0,
      by_status: { open: 0, triaged: 0, in_progress: 0, resolved: 0, accepted: 0, false_positive: 0 },
      by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 }
    });
    expect(bundle.findings).toEqual([]);
    expect(bundle.evidence).toEqual([]);
  });

  test('uses stable finding ids across runs and unique ids for duplicate keys', () => {
    const alerts = [
      sampleAlert({ id: 1, source: 'NVD', externalId: 'CVE-2026-1111' }),
      sampleAlert({ id: 2, source: 'CISA', externalId: 'CVE-2026-1111' }),
      sampleAlert({ id: 3, source: 'NVD', externalId: 'CVE-2026-1111' })
    ];
    const first = triage.buildSecurityFindingsBundle(alerts, { generatedAt: '2026-12-24T00:00:00.000Z' });
    const second = triage.buildSecurityFindingsBundle([...alerts].reverse(), { generatedAt: '2026-12-25T00:00:00.000Z' });
    const byAlert = bundle => Object.fromEntries(bundle.findings.map(finding => [
      finding.attributes.alert_id,
      finding.id
    ]));
    const firstIds = byAlert(first);
    const secondIds = byAlert(second);
    expect(firstIds[1]).toBe(secondIds[1]);
    expect(firstIds[2]).toBe(secondIds[2]);
    expect(firstIds[3]).toBe(secondIds[3]);
    expect(firstIds[1]).not.toBe(firstIds[3]);
    expect(new Set(first.findings.map(finding => finding.id)).size).toBe(3);
    expectValid(first);
    expectValid(second);
  });

  test('truncates over-long text to schema bounds', () => {
    const bundle = triage.buildSecurityFindingsBundle([sampleAlert({
      id: 1,
      title: 'A'.repeat(600),
      case_summary: 'B'.repeat(9000),
      externalId: 'E'.repeat(400)
    })], { generatedAt: NOW.toISOString() });
    expectValid(bundle);
    expect(bundle.findings[0].title).toHaveLength(512);
    expect(bundle.findings[0].description).toHaveLength(8192);
    expect(bundle.findings[0].identifiers.alert_id).toHaveLength(256);
  });
});

describe('dedupe / duplicate grouping', () => {
  test('dedupeKeyFor prefers CVE, then GHSA, then long normalised titles', () => {
    expect(triage.dedupeKeyFor(sampleAlert({ title: 'cve-2026-1111 flaw' }))).toEqual({
      key: 'cve:CVE-2026-1111',
      kind: 'cve',
      label: 'CVE-2026-1111'
    });
    expect(triage.dedupeKeyFor(sampleAlert({ externalId: 'X', title: 'GHSA-ABCD-EFGH-IJKL advisory', url: '' }))).toEqual({
      key: 'ghsa:ghsa-abcd-efgh-ijkl',
      kind: 'ghsa',
      label: 'ghsa-abcd-efgh-ijkl'
    });
    const longTitle = triage.dedupeKeyFor(sampleAlert({ externalId: 'X', title: 'Critical supply chain compromise affects many organizations', url: '' }));
    expect(longTitle.kind).toBe('title');
    expect(longTitle.key).toMatch(/^title:[0-9a-f]{16}$/);
    expect(triage.dedupeKeyFor(sampleAlert({ externalId: 'X', title: 'Short', url: '' }))).toEqual({
      key: 'alert:1',
      kind: 'alert',
      label: 'Short'
    });
  });

  test('groups alerts sharing a CVE or a long title and excludes resolved from the default scope', () => {
    const sharedTitle = 'Critical supply chain compromise affects many organizations';
    const alerts = [
      sampleAlert({ id: 1, source: 'NVD', externalId: 'CVE-2026-1111', priority: 'P2' }),
      sampleAlert({ id: 2, source: 'Red Hat', externalId: 'RHSA-2026:1', title: 'CVE-2026-1111 patch available', status: 'In Progress', priority: 'P1', assignee: 'alice' }),
      sampleAlert({ id: 3, source: 'RSS', externalId: 'rss-1', title: sharedTitle, url: 'https://news.example.com/1', priority: 'P3' }),
      sampleAlert({ id: 4, source: 'RSS', externalId: 'rss-2', title: sharedTitle, url: 'https://news.example.com/2', status: 'Resolved' }),
      sampleAlert({ id: 5, source: 'CISA', externalId: 'cisa-1', title: sharedTitle, url: 'https://www.cisa.gov/1', priority: 'P4' }),
      sampleAlert({ id: 6, source: 'RSS', externalId: 'rss-3', title: 'Small unrelated note', url: 'https://news.example.com/3' })
    ];

    const active = triage.buildDedupeGroups(alerts, { now: NOW });
    expect(active.summary).toEqual(expect.objectContaining({
      analyzed: 5,
      scope: 'active',
      groups: 2,
      clustered_alerts: 4,
      singleton_alerts: 1,
      truncated: false
    }));
    expect(active.groups.map(group => group.group_key)).toEqual(['cve:CVE-2026-1111', expect.stringMatching(/^title:/)]);
    const cveGroup = active.groups[0];
    expect(cveGroup).toEqual(expect.objectContaining({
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
    expect(cveGroup.statuses).toEqual({ Open: 1, 'In Progress': 1 });
    expect(cveGroup.alerts).toHaveLength(2);
    expect(cveGroup.oldest_date).toBe('2026-12-23T00:00:00.000Z');

    const withSingletons = triage.buildDedupeGroups(alerts, { now: NOW, includeSingletons: true });
    expect(withSingletons.groups).toHaveLength(3);
    expect(withSingletons.groups.reduce((sum, group) => sum + group.size, 0)).toBe(5);
    expect(withSingletons.groups[2].group_key).toBe('alert:6');

    const allScope = triage.buildDedupeGroups(alerts, { now: NOW, scope: 'all' });
    expect(allScope.summary.analyzed).toBe(6);
    const titleGroup = allScope.groups.find(group => group.kind === 'title');
    expect(titleGroup.size).toBe(3);
    expect(titleGroup.alert_ids).toEqual(expect.arrayContaining([3, 4, 5]));
    expect(titleGroup.statuses).toEqual({ Open: 2, Resolved: 1 });
    expect(titleGroup.sources).toEqual(['CISA', 'RSS']);
  });

  test('a min_size above 2 hides smaller clusters', () => {
    const alerts = [
      sampleAlert({ id: 1, source: 'NVD', externalId: 'CVE-2026-1111' }),
      sampleAlert({ id: 2, source: 'Red Hat', externalId: 'RHSA-1' })
    ];
    expect(triage.buildDedupeGroups(alerts, { now: NOW, minSize: 3 }).groups).toEqual([]);
    expect(triage.buildDedupeGroups(alerts, { now: NOW, minSize: 3 }).summary.clustered_alerts).toBe(2);
  });
});

describe('alert-fatigue metrics', () => {
  const alerts = [
    sampleAlert({ id: 1, source: 'NVD', severity: 'Critical', status: 'Open', priority: 'P2', assignee: null, date: '2026-12-24T00:00:00.000Z', sla_due: '2026-12-24T06:00:00.000Z' }),
    sampleAlert({ id: 2, source: 'Red Hat', severity: 'High', status: 'In Progress', priority: null, assignee: 'alice', date: '2026-12-15T12:00:00.000Z', sla_due: '2026-12-25T00:00:00.000Z', externalId: 'RHSA-2', title: 'High severity issue' }),
    sampleAlert({ id: 3, source: 'RSS', severity: 'Low', status: 'Open', priority: 'P3', assignee: 'bob', date: '2026-11-01T00:00:00.000Z', sla_due: '2026-12-01T00:00:00.000Z', suppressed_until: '2027-01-01T00:00:00.000Z', suppressed_reason: 'Known maintenance', externalId: 'rss-1', title: 'Low severity issue' }),
    sampleAlert({ id: 4, source: 'RSS', severity: 'Medium', status: 'Resolved', priority: 'P3', assignee: 'alice', date: '2026-12-20T00:00:00.000Z', externalId: 'rss-2', title: 'Resolved issue' }),
    sampleAlert({ id: 5, source: 'NVD', severity: 'High', status: 'Open', priority: 'P1', assignee: null, date: '2026-12-22T12:00:00.000Z', sla_due: '2026-12-30T00:00:00.000Z', externalId: 'CVE-2026-2222', title: 'CVE-2026-2222 high issue' }),
    sampleAlert({ id: 6, source: 'RSS', severity: 'Medium', status: 'Closed', priority: 'P4', assignee: 'carol', date: '2026-12-01T00:00:00.000Z', externalId: 'rss-3', title: 'Legacy closed issue' })
  ];

  test('separates active, actionable and suppressed backlog', () => {
    const metrics = triage.computeFatigueMetrics(alerts, { now: NOW });
    expect(metrics.generated_at).toBe(NOW.toISOString());
    expect(metrics.analyzed).toBe(6);
    expect(metrics.truncated).toBe(false);
    expect(metrics.totals).toEqual({
      alerts: 6,
      active: 4,
      actionable: 3,
      suppressed: 1,
      unassigned_actionable: 2,
      sla_overdue: 1,
      sla_due_soon: 1,
      resolved: 1,
      false_positive: 0,
      accepted_risk: 0,
      other_status: 1
    });
    expect(metrics.actionable_by_severity).toEqual({ critical: 1, high: 2, medium: 0, low: 0, unknown: 0 });
    expect(metrics.actionable_by_priority).toEqual({ P1: 1, P2: 1, P3: 0, P4: 0, unset: 1 });
    expect(metrics.aging).toEqual({ '0_24h': 1, '1_7d': 1, '7_30d': 1, '30d_plus': 0, unknown: 0 });
    expect(metrics.oldest_actionable_days).toBe(9);
    expect(metrics.top_sources).toEqual([
      { source: 'NVD', total: 2, active: 2, actionable: 2, suppressed: 0 },
      { source: 'RSS', total: 3, active: 1, actionable: 0, suppressed: 1 },
      { source: 'Red Hat', total: 1, active: 1, actionable: 1, suppressed: 0 }
    ]);
    expect(metrics.top_assignees).toEqual([{ assignee: 'alice', actionable: 1 }]);
  });

  test('suppressed and non-active alerts do not inflate aging or SLA counters', () => {
    const onlySuppressed = [
      sampleAlert({ id: 1, status: 'Open', suppressed_until: '2027-01-01T00:00:00.000Z', suppressed_reason: 'noise', date: '2025-01-01T00:00:00.000Z', sla_due: '2025-01-02T00:00:00.000Z' })
    ];
    const metrics = triage.computeFatigueMetrics(onlySuppressed, { now: NOW, truncated: true });
    expect(metrics.truncated).toBe(true);
    expect(metrics.totals).toEqual(expect.objectContaining({ active: 1, actionable: 0, suppressed: 1, sla_overdue: 0 }));
    expect(metrics.aging).toEqual({ '0_24h': 0, '1_7d': 0, '7_30d': 0, '30d_plus': 0, unknown: 0 });
    expect(metrics.oldest_actionable_days).toBeNull();
    expect(metrics.top_assignees).toEqual([]);
  });

  test('returns zeroed counters for an empty tenant', () => {
    const metrics = triage.computeFatigueMetrics([], { now: NOW });
    expect(metrics.analyzed).toBe(0);
    expect(metrics.totals.actionable).toBe(0);
    expect(metrics.oldest_actionable_days).toBeNull();
    expect(metrics.top_sources).toEqual([]);
  });
});

describe('validateAlertUpdates', () => {
  const base = { now: NOW };

  test('normalises status, priority, tags, assignment and summary', () => {
    const result = triage.validateAlertUpdates({
      status: 'in progress',
      assignee: '  alice  ',
      priority: 'p1',
      tags: ['prod', 'prod', ' cve ', ''],
      case_summary: '  Investigating  ',
      sla_due: '2026-12-31',
      attack_phase: 'Execution'
    }, base);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.updates).toEqual({
      status: 'In Progress',
      assignee: 'alice',
      priority: 'P1',
      tags: '["prod","cve"]',
      case_summary: 'Investigating',
      sla_due: '2026-12-31',
      attack_phase: 'Execution'
    });
  });

  test('accepts a JSON array string for tags', () => {
    const result = triage.validateAlertUpdates({ tags: '["a","b"]' }, base);
    expect(result.valid).toBe(true);
    expect(result.updates.tags).toBe('["a","b"]');
  });

  test('rejects unknown fields in strict mode', () => {
    const result = triage.validateAlertUpdates({ status: 'Open', bogus: true }, { ...base, strict: true });
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('Unknown triage field: bogus');
  });

  test.each([
    [{ status: 'Closed' }, 'status must be one of'],
    [{ priority: 'P9' }, 'priority must be one of'],
    [{ assignee: 'x'.repeat(129) }, 'assignee must be'],
    [{ tags: Array.from({ length: 21 }, (_, i) => `t${i}`) }, 'at most 20 tags'],
    [{ tags: ['x'.repeat(65)] }, 'at most 64 characters'],
    [{ sla_due: 'not-a-date' }, 'sla_due must be'],
    [{ case_summary: 'x'.repeat(8193) }, 'case_summary must be'],
    [{ attack_phase: 'x'.repeat(129) }, 'attack_phase must be'],
    [{}, 'No supported alert fields provided']
  ])('rejects %j', (body, expectedError) => {
    const result = triage.validateAlertUpdates(body, base);
    expect(result.valid).toBe(false);
    expect(result.errors.join(' ')).toContain(expectedError);
  });

  test('requires a future until date and a reason to suppress', () => {
    const future = '2027-01-01T00:00:00.000Z';
    expect(triage.validateAlertUpdates({ suppressed_until: future }, base).errors)
      .toContain('suppressed_reason is required when setting suppressed_until');
    expect(triage.validateAlertUpdates({ suppressed_until: '2026-12-20T00:00:00.000Z', suppressed_reason: 'x' }, base).errors)
      .toContain('suppressed_until must be in the future');
    expect(triage.validateAlertUpdates({ suppressed_until: '2028-06-01T00:00:00.000Z', suppressed_reason: 'x' }, base).errors)
      .toContain('suppressed_until must be within 366 days');
    expect(triage.validateAlertUpdates({ suppress: true, suppressed_reason: 'x' }, base).errors)
      .toContain('suppressed_until is required when suppress is true');
    expect(triage.validateAlertUpdates({ suppress: true, suppressed_until: null }, base).errors)
      .toContain('suppress: true requires a future suppressed_until value');
    expect(triage.validateAlertUpdates({ suppressed_reason: 'x' }, base).errors)
      .toContain('suppressed_until is required when setting suppressed_reason');

    const ok = triage.validateAlertUpdates({ suppressed_until: future, suppressed_reason: 'Known maintenance' }, base);
    expect(ok.valid).toBe(true);
    expect(ok.updates).toEqual({
      suppressed_until: future,
      suppressed_reason: 'Known maintenance'
    });
  });

  test('reuses the existing reason when extending a suppression window', () => {
    const current = sampleAlert({ suppressed_until: '2026-12-30T00:00:00.000Z', suppressed_reason: 'Existing reason' });
    const result = triage.validateAlertUpdates({ suppressed_until: '2027-01-05T00:00:00.000Z' }, { now: NOW, currentAlert: current });
    expect(result.valid).toBe(true);
    expect(result.updates).toEqual({
      suppressed_until: '2027-01-05T00:00:00.000Z',
      suppressed_reason: 'Existing reason'
    });
  });

  test('clears suppression with suppress:false or a null until', () => {
    expect(triage.validateAlertUpdates({ suppress: false }, base).updates).toEqual({
      suppressed_until: null,
      suppressed_reason: null
    });
    expect(triage.validateAlertUpdates({ suppressed_until: null }, base).updates).toEqual({
      suppressed_until: null,
      suppressed_reason: null
    });
  });

  test('terminal statuses clear suppression and reject a simultaneous suppression', () => {
    const cleared = triage.validateAlertUpdates({ status: 'Resolved' }, base);
    expect(cleared.valid).toBe(true);
    expect(cleared.updates).toEqual({ status: 'Resolved', suppressed_until: null, suppressed_reason: null });

    const conflict = triage.validateAlertUpdates({
      status: 'Resolved',
      suppressed_until: '2027-01-01T00:00:00.000Z',
      suppressed_reason: 'x'
    }, base);
    expect(conflict.valid).toBe(false);
    expect(conflict.errors).toContain('cannot suppress an alert while moving it to a terminal status');
  });

  test('allows clearing assignment/priority and tag list', () => {
    const result = triage.validateAlertUpdates({ assignee: null, priority: null, tags: [] }, base);
    expect(result.valid).toBe(true);
    expect(result.updates).toEqual({ assignee: null, priority: null, tags: '[]' });
  });
});

describe('CSV export', () => {
  test('writes a header, escapes CSV values and neutralises formulas', () => {
    const csv = triage.buildAlertsCsv([
      sampleAlert({
        id: 1,
        title: '=HYPERLINK("https://evil.example","click")',
        case_summary: 'line one\nline two',
        url: 'https://example.com/a,b',
        suppressed_until: '2027-01-01T00:00:00.000Z',
        suppressed_reason: 'known issue',
        tags: '["prod"]'
      })
    ]);
    const lines = csv.split('\r\n');
    expect(lines[0]).toBe(triage.CSV_COLUMNS.join(','));
    expect(csv).toContain(`"'=HYPERLINK(""https://evil.example"",""click"")"`);
    expect(csv).toContain('"line one\nline two"');
    expect(csv).toContain('"https://example.com/a,b"');
    expect(csv).toContain('2027-01-01T00:00:00.000Z');
    expect(csv.endsWith('\r\n')).toBe(true);
  });

  test('handles an empty list', () => {
    expect(triage.buildAlertsCsv([])).toBe(`${triage.CSV_COLUMNS.join(',')}\r\n`);
  });
});
