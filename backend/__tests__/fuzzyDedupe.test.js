/**
 * Unit tests for fuzzy duplicate clustering.
 */
const fuzzy = require('../services/fuzzyDedupe');
const triage = require('../services/triage');

const NOW = new Date('2026-12-24T12:00:00.000Z');

function alert(id, title, overrides = {}) {
  return {
    id,
    tenant_id: 1,
    source: 'RSS',
    externalId: `rss-${id}`,
    title,
    severity: 'Medium',
    status: 'Open',
    date: '2026-12-23T00:00:00.000Z',
    url: `https://news.example.com/${id}`,
    priority: 'P3',
    assignee: null,
    tags: '[]',
    suppressed_until: null,
    suppressed_reason: null,
    updated_at: '2026-12-23T02:00:00.000Z',
    ...overrides
  };
}

describe('title similarity', () => {
  test.each([
    ['Supply chain compromise reported by researchers', 'Supply chain attack reported by researchers'],
    ['New malware campaign targets Linux servers', 'Malware campaign targeting Linux servers discovered'],
    ['Example Gateway remote code execution', 'Remote code execution in Example Gateway'],
    ['Acme Corp data breach exposes customer records', 'Acme Corp breach exposes customer data'],
    ['Example Gateway zero-day exploited in attacks', 'Example Gateway zero-day under active exploitation']
  ])('merges paraphrased titles: %s || %s', (left, right) => {
    expect(fuzzy.titleSimilarity(left, right).score).toBeGreaterThanOrEqual(fuzzy.DEFAULT_THRESHOLD);
  });

  test.each([
    ['Ransomware gang hits Acme Hospital', 'Ransomware gang hits Acme Bank'],
    ['Example Gateway RCE', 'Example Product RCE'],
    ['Example Gateway authentication bypass', 'Example Gateway authorization bypass'],
    ['SQL injection in Example Portal', 'Remote code execution in Example Gateway'],
    ['Critical vulnerability in Chrome browser', 'Critical vulnerability in Firefox browser'],
    ['Unrelated story about an incident somewhere', 'Critical remote code execution vulnerability in Example Gateway']
  ])('keeps distinct stories apart: %s || %s', (left, right) => {
    expect(fuzzy.titleSimilarity(left, right).score).toBeLessThan(fuzzy.DEFAULT_THRESHOLD);
  });

  test('CVE/GHSA identifiers do not inflate token similarity', () => {
    const withId = fuzzy.titleSimilarity(
      'CVE-2026-1111: remote code execution in Example Gateway',
      'Example Gateway RCE exploited in the wild'
    );
    expect(withId.score).toBeGreaterThanOrEqual(fuzzy.DEFAULT_THRESHOLD);
    expect(fuzzy.tokenizeTitle('CVE-2026-1111: remote code execution in Example Gateway'))
      .toEqual(['example', 'gateway']);
  });

  test('short titles need at least two meaningful tokens or an exact normalised match', () => {
    expect(fuzzy.titleSimilarity('Short title', 'Short title').score).toBe(1);
    expect(fuzzy.titleSimilarity('Short title', 'Short title updated').score)
      .toBeGreaterThanOrEqual(fuzzy.DEFAULT_THRESHOLD);
    expect(fuzzy.titleSimilarity('Short title', 'Different title').score)
      .toBeLessThan(fuzzy.DEFAULT_THRESHOLD);
    expect(fuzzy.titleSimilarity('alpha', 'alpha beta').score).toBe(0);
    expect(fuzzy.titleSimilarity('', '')).toEqual(expect.objectContaining({ score: 0 }));
    expect(fuzzy.titleSimilarity('onlyone', 'onlyone!').score).toBe(1);
  });

  test('clamps the configurable threshold to 0.5..0.95', () => {
    expect(fuzzy.clampThreshold(0.2)).toBe(0.5);
    expect(fuzzy.clampThreshold(2)).toBe(0.95);
    expect(fuzzy.clampThreshold('0.8')).toBe(0.8);
    expect(fuzzy.clampThreshold('nope')).toBe(fuzzy.DEFAULT_THRESHOLD);
  });
});

describe('buildFuzzyGroups', () => {
  test('keeps CVE and GHSA groups deterministic when no fuzzy alerts attach', () => {
    const alerts = [
      alert(1, 'CVE-2026-1111: remote code execution in Example Gateway', { source: 'NVD', externalId: 'CVE-2026-1111' }),
      alert(2, 'CVE-2026-1111 patch available for Example Gateway', { source: 'Red Hat', externalId: 'CVE-2026-1111' }),
      alert(3, 'GHSA-abcd-efgh-ijkl affects example package', { source: 'GitHub', externalId: 'GHSA-abcd-efgh-ijkl' }),
      alert(4, 'GHSA-abcd-efgh-ijkl dependency advisory', { source: 'NVD', externalId: 'GHSA-abcd-efgh-ijkl' })
    ];
    const result = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    const cve = result.groups.find(group => group.group_key === 'cve:CVE-2026-1111');
    const ghsa = result.groups.find(group => group.kind === 'ghsa');
    expect(cve).toEqual(expect.objectContaining({ kind: 'cve', size: 2, alert_ids: [1, 2] }));
    expect(ghsa).toEqual(expect.objectContaining({ size: 2, alert_ids: [3, 4] }));
    expect(cve.anchor).toBeUndefined();
    expect(result.summary.mode).toBe('fuzzy');
    expect(result.summary.threshold).toBe(fuzzy.DEFAULT_THRESHOLD);
  });

  test('clusters paraphrased title-only alerts and resolves the fuzzy key', () => {
    const alerts = [
      alert(1, 'Supply chain compromise reported by researchers'),
      alert(2, 'Supply chain attack reported by researchers'),
      alert(3, 'Ransomware gang hits Acme Hospital'),
      alert(4, 'Unrelated story about an incident somewhere')
    ];
    const result = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    const merged = result.groups.find(group => group.size === 2);
    expect(merged).toEqual(expect.objectContaining({
      kind: 'fuzzy',
      alert_ids: [1, 2],
      size: 2,
      title: 'Supply chain compromise reported by researchers'
    }));
    expect(merged.group_key).toMatch(/^fuzzy:78:[0-9a-f]{16}$/);
    expect(merged.sources).toEqual(['RSS']);
    expect(merged.statuses).toEqual({ Open: 2 });
    expect(result.summary).toEqual(expect.objectContaining({
      analyzed: 4,
      groups: 3,
      clustered_alerts: 2,
      singleton_alerts: 2,
      merged_pairs: 1
    }));

    const parsed = fuzzy.parseFuzzyGroupKey(merged.group_key);
    expect(parsed).toEqual(expect.objectContaining({ threshold: 0.78, groupKey: merged.group_key }));
    const resolved = fuzzy.resolveFuzzyGroup(alerts, merged.group_key, { now: NOW });
    expect(resolved.alert_ids).toEqual([1, 2]);
    expect(fuzzy.resolveFuzzyGroup(alerts, 'fuzzy:78:0000000000000000', { now: NOW })).toBeNull();
  });

  test('attaches paraphrased alerts to a matching CVE group without mutating the deterministic key', () => {
    const alerts = [
      alert(1, 'CVE-2026-1111: remote code execution in Example Gateway', { source: 'NVD', externalId: 'CVE-2026-1111', severity: 'Critical' }),
      alert(2, 'Example Gateway remote code execution flaw lets attackers take over', { severity: 'High' }),
      alert(3, 'Example Gateway RCE exploited in the wild', { severity: 'High' })
    ];
    const result = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    const merged = result.groups.find(group => group.size === 3);
    expect(merged).toEqual(expect.objectContaining({
      kind: 'fuzzy',
      title: 'CVE-2026-1111',
      alert_ids: [1, 2, 3],
      severity: 'Critical',
      anchor: { kind: 'cve', key: 'cve:CVE-2026-1111' }
    }));
    expect(merged.group_key).toMatch(/^fuzzy:78:[0-9a-f]{16}$/);
    expect(merged.group_key).not.toBe('cve:CVE-2026-1111');
    expect(result.summary.attached_alerts).toBe(2);
    expect(fuzzy.resolveFuzzyGroup(alerts, merged.group_key, { now: NOW }).alert_ids).toEqual([1, 2, 3]);
  });

  test('never merges two different CVE or GHSA groups even when titles match', () => {
    const alerts = [
      alert(1, 'CVE-2026-1111: remote code execution in Example Gateway', { externalId: 'CVE-2026-1111' }),
      alert(2, 'CVE-2026-2222: remote code execution in Example Gateway', { externalId: 'CVE-2026-2222' }),
      alert(3, 'Example Gateway remote code execution exploited', { externalId: 'rss-3' })
    ];
    const result = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    const cveGroups = result.groups.filter(group => group.anchor && group.anchor.kind === 'cve');
    const direct = result.groups.filter(group => group.kind === 'cve');
    // Keys remain separate; CVE-1111 wins the tie because its key sorts first.
    expect(direct.map(group => group.group_key)).toEqual(['cve:CVE-2026-2222']);
    expect(cveGroups).toHaveLength(1);
    expect(cveGroups[0].anchor.key).toBe('cve:CVE-2026-1111');
    expect(cveGroups[0].alert_ids).toEqual([1, 3]);
    expect(result.groups.find(group => group.group_key === 'cve:CVE-2026-2222').alert_ids).toEqual([2]);
  });

  test('honours scope, include_singletons, min_size and threshold', () => {
    const alerts = [
      alert(1, 'Ransomware gang hits Acme Hospital'),
      alert(2, 'Ransomware gang hits Acme Bank'),
      alert(3, 'Resolved duplicate story about Acme Hospital', { status: 'Resolved' }),
      alert(4, 'Supply chain compromise reported by researchers')
    ];
    const defaults = fuzzy.buildFuzzyGroups(alerts, { now: NOW });
    expect(defaults.groups).toEqual([]);

    const singletons = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    expect(singletons.groups).toHaveLength(3);

    const all = fuzzy.buildFuzzyGroups(alerts, { scope: 'all', includeSingletons: true, now: NOW });
    expect(all.summary.analyzed).toBe(4);
    expect(all.summary.scope).toBe('all');

    // Acme Hospital/Bank score is below 0.78 but above 0.75.
    const loose = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, threshold: 0.75, now: NOW });
    const merged = loose.groups.find(group => group.alert_ids.includes(1));
    expect(merged.alert_ids).toEqual([1, 2]);
    expect(merged.group_key).toMatch(/^fuzzy:75:/);
    expect(loose.summary.threshold).toBe(0.75);

    const strict = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, threshold: 0.95, now: NOW });
    expect(strict.groups.every(group => group.size === 1)).toBe(true);
  });

  test('suppressed alerts remain grouped and counted', () => {
    const alerts = [
      alert(1, 'Supply chain compromise reported by researchers', { suppressed_until: '2026-12-30T00:00:00.000Z', suppressed_reason: 'Noise' }),
      alert(2, 'Supply chain attack reported by researchers', { status: 'In Progress', assignee: 'alice' })
    ];
    const result = fuzzy.buildFuzzyGroups(alerts, { now: NOW });
    expect(result.groups).toHaveLength(1);
    expect(result.groups[0]).toEqual(expect.objectContaining({
      suppressed: 1,
      size: 2,
      assignee: 'alice'
    }));
    expect(result.groups[0].alerts[0].suppressed).toBe(true);
  });

  test('uses inverted-index blocking for large weak-alert sets and still merges exact titles', () => {
    const alerts = [];
    for (let index = 1; index <= 405; index += 1) {
      alerts.push(alert(index, `Vendor${index} portal compromise investigation ${index}`));
    }
    alerts.push(alert(500, 'Alpha Corp breach exposes customer records'));
    alerts.push(alert(501, 'Alpha Corp breach exposes customer records'));
    const result = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    const exact = result.groups.find(group => group.alert_ids.includes(500));
    expect(exact).toEqual(expect.objectContaining({ size: 2, alert_ids: [500, 501] }));
    expect(result.summary.blocked).toBe(true);
    expect(result.summary.comparison_limit_reached).toBe(false);
    expect(result.summary.analyzed).toBe(407);
  });

  test('reports parity for scoped counts and keeps source/status metadata', () => {
    const alerts = [
      alert(1, 'Supply chain compromise reported by researchers', { source: 'RSS', status: 'Open', assignee: 'alice', severity: 'High' }),
      alert(2, 'Supply chain attack reported by researchers', { source: 'OTX', status: 'In Progress', assignee: 'alice', severity: 'Critical', priority: 'P1' }),
      alert(3, 'Unrelated story about an incident somewhere', { source: 'RSS', status: 'Resolved' })
    ];
    const result = fuzzy.buildFuzzyGroups(alerts, { includeSingletons: true, now: NOW });
    const group = result.groups.find(candidate => candidate.size === 2);
    expect(group).toEqual(expect.objectContaining({
      sources: ['OTX', 'RSS'],
      severity: 'Critical',
      priority: 'P1',
      assignee: 'alice',
      active: 2
    }));
    const deterministic = triage.buildDedupeGroups(alerts, { includeSingletons: true, now: NOW });
    expect(result.summary.analyzed).toBe(deterministic.summary.analyzed);
  });

  test('rejects malformed fuzzy group keys', () => {
    expect(fuzzy.parseFuzzyGroupKey('cve:CVE-2026-1111')).toBeNull();
    expect(fuzzy.parseFuzzyGroupKey('fuzzy:0.78:abc')).toBeNull();
    expect(fuzzy.parseFuzzyGroupKey('fuzzy:78:xyz')).toBeNull();
    expect(fuzzy.parseFuzzyGroupKey('fuzzy:10:0123456789abcdef')).toBeNull();
  });
});
