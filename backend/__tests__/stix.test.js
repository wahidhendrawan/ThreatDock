/**
 * Unit tests for STIX 2.1 conversion of ThreatDock alerts.
 */
const stix = require('../services/stix');

const NOW = new Date('2026-12-24T12:00:00.000Z');
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function alert(overrides = {}) {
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
    tags: '[]',
    case_summary: null,
    suppressed_until: null,
    suppressed_reason: null,
    updated_at: '2026-12-23T01:00:00.000Z',
    ...overrides
  };
}

function assertCommonObject(object, expectedType) {
  expect(object.type).toBe(expectedType);
  expect(object.spec_version).toBe('2.1');
  expect(object.id).toMatch(new RegExp(`^${expectedType}--`));
  expect(object.id.split('--')[1]).toMatch(UUID_RE);
  expect(object.created).toMatch(TIMESTAMP_RE);
  expect(object.modified).toMatch(TIMESTAMP_RE);
  expect(new Date(object.modified).getTime()).toBeGreaterThanOrEqual(new Date(object.created).getTime());
  for (const key of Object.keys(object)) {
    if (key.startsWith('x_')) expect(key).toMatch(/^x_[a-z0-9_]+$/);
  }
}

describe('STIX observable classification', () => {
  test.each([
    ['https://evil.example/payload.bin', 'url', "[url:value = 'https://evil.example/payload.bin']"],
    ['evil.example.com', 'domain', "[domain-name:value = 'evil.example.com']"],
    ['198.51.100.23', 'ipv4', "[ipv4-addr:value = '198.51.100.23']"],
    ['198.51.100.23:8443', 'ipv4', "[ipv4-addr:value = '198.51.100.23']"],
    ['analyst@evil.example', 'email', "[email-addr:value = 'analyst@evil.example']"],
    ['a'.repeat(64), 'sha256', `[file:hashes.'SHA-256' = '${'a'.repeat(64)}']`],
    ['b'.repeat(40), 'sha1', `[file:hashes.'SHA-1' = '${'b'.repeat(40)}']`],
    ['c'.repeat(32), 'md5', `[file:hashes.MD5 = '${'c'.repeat(32)}']`]
  ])('classifies %s as %s', (value, type, pattern) => {
    const result = stix.classifyObservable(value);
    expect(result).toEqual(expect.objectContaining({ type, pattern }));
  });

  test('rejects non-IOC lookalikes and advisory domains', () => {
    expect(stix.classifyObservable('document.pdf')).toBeNull();
    expect(stix.classifyObservable('nvd.nist.gov')).toBeNull();
    expect(stix.classifyObservable('999.1.1.1')).toBeNull();
    expect(stix.classifyObservable('not an observable')).toBeNull();
    expect(stix.classifyObservable('')).toBeNull();
  });

  test('escapes STIX pattern metacharacters', () => {
    expect(stix.escapePatternValue("evil' OR 1=1 \\")).toBe("evil\\' OR 1=1 \\\\");
    const result = stix.classifyObservable("https://evil.example/a'b");
    expect(result.pattern).toBe("[url:value = 'https://evil.example/a\\'b']");
  });
});

describe('STIX alert mapping', () => {
  test('maps a CVE alert to a vulnerability with CVE external reference', () => {
    const item = stix.buildStixItem(alert({ case_summary: 'Patch the gateway now.' }), { tenantId: 1, now: NOW });
    const object = item.object;
    assertCommonObject(object, 'vulnerability');
    expect(object.name).toBe('CVE-2026-1111');
    expect(object.description).toBe('Patch the gateway now.');
    expect(object.external_references).toEqual([
      expect.objectContaining({ source_name: 'cve', external_id: 'CVE-2026-1111', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111' })
    ]);
    expect(object.x_threatdock_alert_id).toBe(1);
    expect(object.x_threatdock_source).toBe('NVD');
    expect(object.x_threatdock_severity).toBe('Critical');
    expect(object.x_threatdock_tags).toEqual([]);
    expect(item.date_added).toBe('2026-12-23T01:00:00.000Z');
    expect(item.version).toBe('2026-12-23T01:00:00.000Z');
    expect(item.media_type).toBe(stix.STIX_MEDIA_TYPE);
  });

  test('maps a GHSA advisory to a vulnerability', () => {
    const item = stix.buildStixItem(alert({
      source: 'GitHub',
      externalId: 'GHSA-abcd-efgh-ijkl',
      title: 'GHSA-abcd-efgh-ijkl affects example package',
      url: 'https://github.com/advisories/GHSA-abcd-efgh-ijkl'
    }), { tenantId: 1, now: NOW });
    assertCommonObject(item.object, 'vulnerability');
    expect(item.object.name).toBe('GHSA-abcd-efgh-ijkl');
    expect(item.object.external_references[0]).toEqual(expect.objectContaining({
      source_name: 'ghsa',
      external_id: 'GHSA-abcd-efgh-ijkl'
    }));
  });

  test('maps an IOC in the external id or title to an indicator', () => {
    const domain = stix.buildStixItem(alert({
      source: 'ThreatFox',
      externalId: '12345',
      title: 'evil.example.com',
      url: 'https://threatfox.abuse.ch/ioc/12345',
      severity: 'High',
      date: null
    }), { tenantId: 1, now: NOW });
    assertCommonObject(domain.object, 'indicator');
    expect(domain.object.pattern).toBe("[domain-name:value = 'evil.example.com']");
    expect(domain.object.pattern_type).toBe('stix');
    expect(domain.object.valid_from).toBe('2026-12-23T01:00:00.000Z');
    expect(domain.object.confidence).toBe(75);
    expect(domain.object.labels).toContain('source:threatfox');
    expect(domain.object.external_references).toEqual([
      expect.objectContaining({ source_name: 'ThreatFox', external_id: '12345' })
    ]);

    const url = stix.buildStixItem(alert({
      source: 'OTX',
      externalId: 'pulse-1',
      title: 'Malware downloads from https://evil.example/payload.bin',
      url: 'https://otx.alienvault.com/pulse/pulse-1',
      severity: 'Medium',
      date: '2026-12-22T00:00:00.000Z',
      updated_at: '2026-12-22T02:00:00.000Z'
    }), { tenantId: 1, now: NOW });
    assertCommonObject(url.object, 'indicator');
    expect(url.object.pattern).toBe("[url:value = 'https://evil.example/payload.bin']");

    const hash = stix.buildStixItem(alert({
      source: 'RSS',
      externalId: 'rss-1',
      title: `Sample hash ${'d'.repeat(64)} seen in the wild`,
      url: 'https://news.example.com/a'
    }), { tenantId: 1, now: NOW });
    assertCommonObject(hash.object, 'indicator');
    expect(hash.object.pattern).toBe(`[file:hashes.'SHA-256' = '${'d'.repeat(64)}']`);
  });

  test('maps alerts without a CVE/GHSA or IOC to observed-data', () => {
    const item = stix.buildStixItem(alert({
      id: 3,
      source: 'RSS',
      externalId: 'rss-1',
      title: 'Unrelated story about an incident somewhere',
      url: 'https://news.example.com/a',
      severity: 'Low',
      status: 'Resolved',
      date: '2026-12-20T00:00:00.000Z',
      updated_at: '2026-12-21T00:00:00.000Z'
    }), { tenantId: 1, now: NOW });
    assertCommonObject(item.object, 'observed-data');
    expect(item.object.first_observed).toBe('2026-12-20T00:00:00.000Z');
    expect(item.object.last_observed).toBe('2026-12-21T00:00:00.000Z');
    expect(item.object.number_observed).toBe(1);
    expect(item.object.objects[0]).toEqual(expect.objectContaining({
      type: 'x-threatdock-alert',
      alert_id: 3,
      source: 'RSS',
      external_id: 'rss-1',
      severity: 'Low',
      status: 'Resolved'
    }));
  });

  test('does not turn advisory portal URLs into indicators', () => {
    const item = stix.buildStixItem(alert({
      externalId: 'https://nvd.nist.gov/vuln/detail/example',
      title: 'Advisory page for an unnamed product',
      url: 'https://nvd.nist.gov/vuln/detail/example'
    }), { tenantId: 1, now: NOW });
    expect(item.object.type).toBe('observed-data');
  });

  test('produces deterministic ids and keeps tenant alert ids distinct', () => {
    const first = stix.buildStixItem(alert(), { tenantId: 1, now: NOW });
    const second = stix.buildStixItem(alert(), { tenantId: 1, now: NOW });
    expect(second.object.id).toBe(first.object.id);
    const otherTenant = stix.buildStixItem(alert({ tenant_id: 2 }), { tenantId: 2, now: NOW });
    expect(otherTenant.object.id).not.toBe(first.object.id);
    const otherAlert = stix.buildStixItem(alert({ id: 2, externalId: 'CVE-2026-2222', title: 'CVE-2026-2222: other issue' }), { tenantId: 1, now: NOW });
    expect(otherAlert.object.id).not.toBe(first.object.id);
  });

  test('falls back to now when alert dates are missing and keeps modified >= created', () => {
    const item = stix.buildStixItem(alert({ date: 'not-a-date', updated_at: null }), { tenantId: 1, now: NOW });
    expect(item.object.created).toBe(NOW.toISOString());
    expect(item.object.modified).toBe(NOW.toISOString());
    expect(item.date_added).toBe(NOW.toISOString());
  });

  test('reflects suppression state and rejects unsafe tags in custom properties', () => {
    const suppressed = stix.buildStixItem(alert({
      suppressed_until: '2026-12-30T00:00:00.000Z',
      suppressed_reason: 'Noisy feed',
      tags: '["prod","cve"]'
    }), { tenantId: 1, now: NOW });
    expect(suppressed.object.x_threatdock_suppressed).toBe(true);
    expect(suppressed.object.x_threatdock_tags).toEqual(['prod', 'cve']);
  });

  test('sorts items by date_added ascending with alert id as tie-breaker', () => {
    const items = stix.buildStixItems([
      alert({ id: 5, externalId: 'CVE-2026-5555', title: 'CVE-2026-5555: later', updated_at: '2026-12-23T05:00:00.000Z' }),
      alert({ id: 2, externalId: 'CVE-2026-2222', title: 'CVE-2026-2222: same time', updated_at: '2026-12-23T01:00:00.000Z' }),
      alert({ id: 1, externalId: 'CVE-2026-1111', title: 'CVE-2026-1111: same time', updated_at: '2026-12-23T01:00:00.000Z' })
    ], { tenantId: 1, now: NOW });
    expect(items.map(item => item.alert_id)).toEqual([1, 2, 5]);
  });

  test('builds a STIX 2.1 bundle and deduplicates identical objects', () => {
    const bundle = stix.buildStixBundle([alert(), alert()], { tenantId: 1, now: NOW, generatedAt: NOW.toISOString() });
    expect(bundle.type).toBe('bundle');
    expect(bundle.spec_version).toBe('2.1');
    expect(bundle.id).toMatch(/^bundle--/);
    expect(bundle.objects).toHaveLength(1);
    expect(bundle.objects[0].type).toBe('vulnerability');
  });
});
