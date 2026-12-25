'use strict';

/**
 * Unit tests for the Unified Security Graph engine: bundle validation,
 * normalization, risk scoring, correlation, dedupe groups and read models.
 * The HTTP layer is covered by securityGraph.integration.test.js.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const engine = require('../services/securityGraph');

const FIXTURE_DIR = path.join(__dirname, '..', 'fixtures', 'security-graph');

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

const STATUS_ZERO = { open: 0, triaged: 0, in_progress: 0, resolved: 0, accepted: 0, false_positive: 0 };
const SEVERITY_ZERO = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
const PRIORITY_ZERO = { p1: 0, p2: 0, p3: 0, p4: 0, unset: 0 };
const RETEST_ZERO = { not_requested: 0, requested: 0, passed: 0, failed: 0, unset: 0 };

function source(tool, version = '1.0.0') {
  return { tool, version, url: `https://example.com/${tool.toLowerCase()}` };
}

function makeFinding(options = {}) {
  const tool = options.tool || 'ToolA';
  const id = options.id || `${tool.toLowerCase()}:finding:1`;
  const base = {
    schema_version: options.schema_version || '0.2',
    id,
    source: source(tool),
    title: options.title || 'Synthetic finding',
    description: options.description || 'Synthetic description',
    severity: options.severity || 'high',
    status: options.status || 'open',
    category: options.category || 'other',
    created_at: options.created_at || '2026-12-20T00:00:00Z',
    asset: options.asset || { type: 'host', id: 'host:test' },
    identifiers: options.identifiers || {},
    evidence: options.evidence || [`ev:${id.replace(/[^A-Za-z0-9]/g, '-')}`],
    attributes: options.attributes || {}
  };
  if (options.schema_version === '0.1') return base;
  for (const key of ['updated_at', 'remediation', 'references', 'impact', 'assignee', 'priority', 'tags', 'triaged_at', 'triaged_by', 'due_at', 'sla', 'triage_note', 'remediation_note', 'retest_status', 'retested_at', 'resolved_at', 'cvss', 'epss', 'kev', 'ticket', 'before', 'after']) {
    if (options[key] !== undefined) base[key] = options[key];
  }
  return base;
}

function makeBundle(findings, options = {}) {
  const version = options.version || findings[0]?.schema_version || '0.2';
  const evidenceMap = new Map();
  for (const finding of findings) {
    for (const evidenceId of finding.evidence || []) {
      if (evidenceMap.has(evidenceId)) continue;
      evidenceMap.set(evidenceId, {
        schema_version: version,
        id: evidenceId,
        finding_id: finding.id,
        kind: options.evidenceKind || 'log',
        source_tool: finding.source.tool,
        collected_at: finding.created_at,
        summary: `Evidence for ${finding.id}`,
        content: `evidence body for ${finding.id}`,
        asset: finding.asset,
        reference: `${finding.asset.id}:1`,
        hash: `sha256:${sha256(evidenceId)}`
      });
    }
  }
  for (const custom of options.evidence || []) {
    evidenceMap.set(custom.id, custom);
  }
  const evidence = [...evidenceMap.values()];
  const summary = {
    total: findings.length,
    by_status: { ...STATUS_ZERO },
    by_severity: { ...SEVERITY_ZERO }
  };
  for (const finding of findings) {
    if (finding.status in summary.by_status) summary.by_status[finding.status] += 1;
    if (finding.severity in summary.by_severity) summary.by_severity[finding.severity] += 1;
  }
  if (version === '0.2') {
    summary.by_priority = { ...PRIORITY_ZERO };
    summary.by_retest_status = { ...RETEST_ZERO };
    for (const finding of findings) {
      summary.by_priority[finding.priority in summary.by_priority ? finding.priority : 'unset'] += 1;
      summary.by_retest_status[finding.retest_status in summary.by_retest_status ? finding.retest_status : 'unset'] += 1;
    }
  }
  return {
    schema_version: version,
    generated_at: options.generated_at || '2026-12-24T00:00:00Z',
    source: findings[0]?.source || source(options.tool || 'ToolA'),
    findings,
    evidence,
    summary,
    attributes: options.attributes || {}
  };
}

function graphOf(...bundles) {
  const graph = engine.mergeGraphs(bundles.map(bundle => engine.buildGraphFromBundle(bundle)));
  const { clusters, entityUpdates } = engine.correlateGraph(graph);
  graph.clusters = new Map(clusters.map(cluster => [cluster.id, cluster]));
  return { graph, clusters, entityUpdates };
}

function applyRisk(graph, entityUpdates) {
  for (const update of entityUpdates) {
    const entity = graph.entities.get(update.id);
    if (entity) {
      entity.risk_score = update.risk_score;
      entity.risk_breakdown = update.risk_breakdown;
    }
  }
  return graph;
}

function loadFixtures() {
  const files = [
    ...fs.readdirSync(path.join(FIXTURE_DIR, 'vendor')).filter(name => name.endsWith('.json')).sort().map(name => path.join(FIXTURE_DIR, 'vendor', name)),
    ...fs.readdirSync(FIXTURE_DIR).filter(name => name.endsWith('.json')).sort().map(name => path.join(FIXTURE_DIR, name))
  ];
  return files.map(file => ({ file: path.basename(file), bundle: JSON.parse(fs.readFileSync(file, 'utf8')) }));
}

// ────────────────────────────────────────────────────────────────────────────
// Validation
// ────────────────────────────────────────────────────────────────────────────

describe('securityGraph.validateBundle', () => {
  test('accepts a valid v0.2 bundle and a valid v0.1 bundle', () => {
    const v02 = engine.validateBundle(makeBundle([makeFinding({ tool: 'KalaScan' })]));
    expect(v02).toMatchObject({ valid: true, schemaVersion: '0.2', sourceTool: 'KalaScan' });
    expect(v02.errors).toEqual([]);

    const v01 = engine.validateBundle(makeBundle([makeFinding({ tool: 'PagerWesi', schema_version: '0.1' })]));
    expect(v01).toMatchObject({ valid: true, schemaVersion: '0.1', sourceTool: 'PagerWesi' });
  });

  test('accepts an empty v0.1 bundle with zeroed counters', () => {
    const bundle = {
      schema_version: '0.1',
      generated_at: '2026-12-24T00:00:00Z',
      source: source('PagerWesi'),
      findings: [],
      evidence: [],
      summary: { total: 0, by_status: { ...STATUS_ZERO }, by_severity: { ...SEVERITY_ZERO } }
    };
    expect(engine.validateBundle(bundle).valid).toBe(true);
  });

  test('rejects non-object input', () => {
    const result = engine.validateBundle([1, 2, 3]);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toEqual({ path: '$', message: 'bundle must be a JSON object' });
  });

  test('rejects unknown finding fields with a path', () => {
    const finding = makeFinding({ tool: 'KalaScan' });
    finding.unexpected = true;
    const result = engine.validateBundle(makeBundle([finding]));
    expect(result.valid).toBe(false);
    expect(result.errors).toContainEqual({ path: '$.findings[0]', message: 'must not have additional property "unexpected"' });
  });

  test('rejects v0.2-only fields on v0.1 records', () => {
    const finding = makeFinding({ tool: 'PagerWesi', schema_version: '0.1' });
    finding.priority = 'p1';
    const bundle = makeBundle([finding], { version: '0.1' });
    const result = engine.validateBundle(bundle);
    expect(result.valid).toBe(false);
    expect(result.errors.some(error => error.path === '$.findings[0].priority')).toBe(true);
  });

  test('rejects v0.1 summary counters on a v0.2 bundle', () => {
    const bundle = makeBundle([makeFinding({ tool: 'KalaScan' })]);
    delete bundle.summary.by_priority;
    delete bundle.summary.by_retest_status;
    const result = engine.validateBundle(bundle);
    expect(result.valid).toBe(false);
    expect(result.errors).toContainEqual({ path: '$.summary.by_priority', message: 'by_priority is required for bundle schema_version "0.2"' });
    expect(result.errors).toContainEqual({ path: '$.summary.by_retest_status', message: 'by_retest_status is required for bundle schema_version "0.2"' });
  });

  test('rejects missing/dangling evidence references', () => {
    const finding = makeFinding({ tool: 'KalaScan' });
    finding.evidence = ['ev:does-not-exist'];
    const bundle = makeBundle([finding]);
    bundle.evidence = [];
    const result = engine.validateBundle(bundle);
    expect(result.valid).toBe(false);
    expect(result.errors.some(error => error.path === '$.findings[0].evidence')).toBe(true);
    expect(result.errors.some(error => /is not in the bundle/.test(error.message))).toBe(true);
  });

  test('rejects duplicate finding ids and duplicate evidence ids', () => {
    const first = makeFinding({ tool: 'KalaScan', id: 'kala:dup' });
    const second = makeFinding({ tool: 'KalaScan', id: 'kala:dup' });
    second.evidence = ['ev:second'];
    const result = engine.validateBundle(makeBundle([first, second]));
    expect(result.valid).toBe(false);
    expect(result.errors).toContainEqual({ path: '$.findings', message: 'duplicate id "kala:dup"' });
  });

  test('rejects summary counters that do not match the findings', () => {
    const bundle = makeBundle([makeFinding({ tool: 'KalaScan' })]);
    bundle.summary.total = 5;
    bundle.summary.by_severity.high = 0;
    const result = engine.validateBundle(bundle);
    expect(result.valid).toBe(false);
    expect(result.errors.some(error => error.path === '$.summary.total')).toBe(true);
    expect(result.errors.some(error => error.path === '$.summary.by_severity.high')).toBe(true);
  });

  test('rejects CVSS severity pairing mismatches', () => {
    const finding = makeFinding({ tool: 'VulnBoard', cvss: { version: '3.1', score: 9.8, severity: 'low' } });
    const result = engine.validateBundle(makeBundle([finding]));
    expect(result.valid).toBe(false);
    expect(result.errors.some(error => error.path === '$.findings[0].cvss.severity')).toBe(true);
  });

  test('rejects KEV, SLA and retest consistency violations', () => {
    const finding = makeFinding({
      tool: 'VulnBoard',
      kev: { listed: false, ransomware: true },
      sla: { state: 'overdue' },
      retest_status: 'not_requested',
      retested_at: '2026-12-24T00:00:00Z'
    });
    const result = engine.validateBundle(makeBundle([finding]));
    expect(result.valid).toBe(false);
    expect(result.errors.some(error => /kev\.ransomware/.test(error.message))).toBe(true);
    expect(result.errors.some(error => /sla\.state/.test(error.message))).toBe(true);
    expect(result.errors.some(error => /retested_at/.test(error.message))).toBe(true);
  });

  test('accepts every committed fixture (vendor v0.1/v0.2 + scenario bundles)', () => {
    const fixtures = loadFixtures();
    expect(fixtures.length).toBe(9);
    for (const fixture of fixtures) {
      const result = engine.validateBundle(fixture.bundle);
      expect({ file: fixture.file, valid: result.valid, errors: result.errors }).toEqual({ file: fixture.file, valid: true, errors: [] });
    }
  });
});

// ────────────────────────────────────────────────────────────────────────────
// Normalization
// ────────────────────────────────────────────────────────────────────────────

describe('securityGraph normalization', () => {
  test('normalizes IP IOCs to their host so URL and plain-IP reports correlate', () => {
    const fromUrl = engine.normalizeIoc({ kind: 'ip', value: 'http://203.0.113.10:8080/beacon', host: '203.0.113.10' });
    const fromPlainIp = engine.normalizeIoc({ kind: 'ip', value: '203.0.113.10' });
    const parsedHost = engine.normalizeIoc({ kind: 'ip', value: 'http://203.0.113.10:8080/beacon' });
    expect(fromUrl).toMatchObject({ kind: 'ip', identity: '203.0.113.10', host: '203.0.113.10' });
    expect(fromPlainIp.identity).toBe('203.0.113.10');
    expect(parsedHost.identity).toBe('203.0.113.10');
    expect(engine.iocEntityId('ip', fromUrl.identity)).toBe(engine.iocEntityId('ip', fromPlainIp.identity));
  });

  test('normalizes URL/domain IOCs case-insensitively', () => {
    const upper = engine.normalizeIoc({ kind: 'url', value: 'HTTPS://CDN.EVIL.EXAMPLE/Beacon' });
    const lower = engine.normalizeIoc({ kind: 'url', value: 'https://cdn.evil.example/Beacon' });
    expect(upper.identity).toBe(lower.identity);
  });

  test('extracts only IOCs the producer recorded', () => {
    const withIocs = makeFinding({
      tool: 'KalaScan',
      attributes: {
        iocs: [
          { kind: 'ip', value: 'http://203.0.113.10:8080/beacon', host: '203.0.113.10', files: ['install.js'] },
          { kind: 'url', value: 'https://discord.com/api/webhooks/1/demo' },
          { kind: 'domain', value: '' },
          { kind: 'domain', value: 12345 }
        ],
        indicators: ['evil.example']
      }
    });
    const entries = engine.extractIocEntries(withIocs);
    expect(entries.map(entry => entry.kind)).toEqual(['ip', 'url', 'unknown']);
    expect(engine.extractIocEntries(makeFinding({ tool: 'PagerWesi' }))).toEqual([]);
  });

  test('extracts ATT&CK techniques from TTP attributes, rule_match.attack and references, without inventing', () => {
    const finding = makeFinding({
      tool: 'KalaScan',
      references: ['https://attack.mitre.org/techniques/T1567/004/'],
      attributes: {
        rule_match: {
          attack: [{ id: 'T1552.001', name: 'Credentials In Files', tactic: 'Credential Access' }]
        },
        ttp: {
          techniques: [
            { id: 'T1567.004', name: 'Exfiltration Over Webhook', tactic: 'Exfiltration' },
            { id: 't1552.001', name: 'Credentials In Files', tactic: 'Credential Access' },
            { id: 'NOT-A-TECHNIQUE' },
            { id: 'T1105', name: 'Ingress Tool Transfer' }
          ]
        }
      }
    });
    const techniques = engine.extractTechniques(finding);
    expect(techniques.map(item => item.id).sort()).toEqual(['T1105', 'T1552.001', 'T1567.004']);
    expect(techniques.find(item => item.id === 'T1567.004')).toMatchObject({ name: 'Exfiltration Over Webhook', tactics: ['Exfiltration'] });
    expect(techniques.find(item => item.id === 'T1552.001').name).toBe('Credentials In Files');
    expect(engine.extractTechniques(makeFinding({ tool: 'PagerWesi' }))).toEqual([]);
  });

  test('builds normalized entities and edges with stable ids', () => {
    const finding = makeFinding({
      tool: 'KalaScan',
      title: 'Discord Webhook',
      category: 'malware',
      identifiers: { rule_id: 'discord-webhook', cve: ['CVE-2026-1111'] },
      attributes: {
        iocs: [{ kind: 'ip', value: '203.0.113.10', host: '203.0.113.10' }],
        ttp: { techniques: [{ id: 'T1567.004', name: 'Exfiltration Over Webhook', tactic: 'Exfiltration' }] }
      }
    });
    const bundle = makeBundle([finding]);
    const first = engine.buildGraphFromBundle(bundle);
    const second = engine.buildGraphFromBundle(bundle);
    expect([...first.entities.keys()].sort()).toEqual([...second.entities.keys()].sort());
    expect([...first.edges.keys()].sort()).toEqual([...second.edges.keys()].sort());

    const byType = {};
    for (const entity of first.entities.values()) byType[entity.type] = (byType[entity.type] || 0) + 1;
    expect(byType).toEqual({ finding: 1, asset: 1, identifier: 2, ioc: 1, technique: 1, evidence: 1 });
    const edgeTypes = [...first.edges.values()].map(edge => edge.type).sort();
    expect(edgeTypes).toEqual([
      'evidence_asset',
      'finding_asset',
      'finding_evidence',
      'finding_identifier',
      'finding_identifier',
      'finding_ioc',
      'finding_technique'
    ]);
    const findingEntity = [...first.entities.values()].find(entity => entity.type === 'finding');
    expect(findingEntity).toMatchObject({ label: 'Discord Webhook', severity: 'high', schema_version: '0.2', kind: 'malware' });
    expect(findingEntity.sources).toEqual(['KalaScan']);
  });

  test('links evidence with identical content hashes across bundles', () => {
    const hash = `sha256:${sha256('shared snippet')}`;
    const findingA = makeFinding({ tool: 'ToolA', id: 'a:1' });
    const findingB = makeFinding({ tool: 'ToolB', id: 'b:1' });
    const bundleA = makeBundle([findingA]);
    bundleA.evidence[0].hash = hash;
    bundleA.evidence[0].content = 'shared snippet';
    const bundleB = makeBundle([findingB]);
    bundleB.evidence[0].hash = hash;
    bundleB.evidence[0].content = 'shared snippet';

    const graph = engine.mergeGraphs([engine.buildGraphFromBundle(bundleA), engine.buildGraphFromBundle(bundleB)]);
    const related = [...graph.edges.values()].filter(edge => edge.type === 'evidence_related');
    expect(related).toHaveLength(1);
    expect(related[0].label).toBe('same_content_hash');
    expect(related[0].properties.hash).toBe(hash);
  });
});

// ────────────────────────────────────────────────────────────────────────────
// Risk scoring
// ────────────────────────────────────────────────────────────────────────────

describe('securityGraph.calculateFindingRisk', () => {
  test('adds severity, CVSS, EPSS, KEV and exposure context and caps at 100', () => {
    const { score, breakdown } = engine.calculateFindingRisk(makeFinding({
      severity: 'critical',
      asset: { type: 'web_application', id: 'https://shop.example' },
      tags: ['internet-facing'],
      attributes: { asset_criticality: 'high', exposure: 'internet-facing' },
      cvss: { version: '3.1', score: 9.8, severity: 'critical' },
      epss: { score: 0.91 },
      kev: { listed: true, ransomware: true },
      status: 'open'
    }));
    expect(score).toBe(100);
    expect(breakdown).toMatchObject({
      severity: 70,
      cvss: 24.5,
      epss: 13.7,
      kev: 20,
      exposure: 17,
      subtotal: 145.2,
      status_factor: 1
    });
    expect(breakdown.exposure_detail).toEqual({ asset_type: 6, internet_facing: 6, asset_criticality: 5 });
    expect(breakdown.inputs).toMatchObject({ cvss_score: 9.8, epss_score: 0.91, kev_listed: true });
  });

  test('keeps medium findings modest and applies the status factor', () => {
    const base = {
      severity: 'medium',
      asset: { type: 'file', id: 'config.env' },
      status: 'open'
    };
    const open = engine.calculateFindingRisk(makeFinding(base));
    expect(open).toMatchObject({ score: 32, breakdown: { severity: 30, cvss: 0, epss: 0, kev: 0, exposure: 2 } });

    const resolved = engine.calculateFindingRisk(makeFinding({ ...base, status: 'resolved' }));
    expect(resolved.score).toBe(19.2);
    expect(resolved.breakdown.status_factor).toBe(0.6);

    const falsePositive = engine.calculateFindingRisk(makeFinding({ ...base, status: 'false_positive' }));
    expect(falsePositive.score).toBe(4.8);
    expect(falsePositive.breakdown.status_factor).toBe(0.15);
  });

  test('ignores missing CVSS/EPSS/KEV data instead of inventing values', () => {
    const result = engine.calculateFindingRisk(makeFinding({ severity: 'info', asset: { type: 'other', id: 'x' } }));
    expect(result.score).toBe(6);
    expect(result.breakdown.inputs).toMatchObject({ cvss_score: null, epss_score: null, kev_listed: false });
  });

  test('is deterministic', () => {
    const finding = makeFinding({ severity: 'high', cvss: { version: '3.1', score: 8.1, severity: 'high' }, epss: { score: 0.4 } });
    expect(engine.calculateFindingRisk(finding)).toEqual(engine.calculateFindingRisk(finding));
  });
});

// ────────────────────────────────────────────────────────────────────────────
// Correlation
// ────────────────────────────────────────────────────────────────────────────

describe('securityGraph.correlateGraph', () => {
  test('correlates findings from different tools on the same asset', () => {
    const sharedAsset = { type: 'repository', id: 'https://github.com/acme/demo', name: 'acme/demo' };
    const bundleA = makeBundle([makeFinding({ tool: 'ToolA', id: 'a:1', asset: sharedAsset })]);
    const bundleB = makeBundle([makeFinding({ tool: 'ToolB', id: 'b:1', asset: sharedAsset })]);
    const { clusters } = graphOf(bundleA, bundleB);
    expect(clusters).toHaveLength(1);
    expect(clusters[0]).toMatchObject({ kind: 'cross_tool', cross_tool: true, title: 'acme/demo' });
    expect(clusters[0].sources).toEqual(['ToolA', 'ToolB']);
    expect(clusters[0].signals).toEqual([
      expect.objectContaining({ type: 'asset', count: 2, sources: ['ToolA', 'ToolB'] })
    ]);
    // max member risk = 51 (50 high + 1 other asset? asset repository=4 => 54), + 5 corroboration
    expect(clusters[0].risk_score).toBe(59);
    expect(clusters[0].risk_breakdown).toMatchObject({ corroboration_bonus: 5, distinct_sources: 2 });
  });

  test('correlates findings on different assets through a shared CVE', () => {
    const findingA = makeFinding({
      tool: 'VulnBoard',
      id: 'vuln:1',
      asset: { type: 'web_application', id: 'https://a.example' },
      identifiers: { cve: ['CVE-2026-1111'] }
    });
    const findingB = makeFinding({
      tool: 'ThreatDock',
      id: 'td:1',
      asset: { type: 'url', id: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111' },
      identifiers: { cve: ['CVE-2026-1111'] }
    });
    const { clusters } = graphOf(makeBundle([findingA]), makeBundle([findingB]));
    expect(clusters).toHaveLength(1);
    expect(clusters[0]).toMatchObject({ kind: 'cross_tool', title: 'CVE-2026-1111', cluster_key: 'cve:CVE-2026-1111' });
    expect(clusters[0].signals.map(signal => signal.type)).toEqual(['identifier']);
  });

  test('correlates IP IOCs across tools and URL vs plain IP forms', () => {
    const findingA = makeFinding({
      tool: 'KalaScan',
      id: 'kala:1',
      asset: { type: 'repository', id: 'https://github.com/acme/demo' },
      attributes: { iocs: [{ kind: 'ip', value: 'http://203.0.113.10:8080/beacon', host: '203.0.113.10' }] }
    });
    const findingB = makeFinding({
      tool: 'Forensis',
      id: 'forensis:1',
      asset: { type: 'host', id: 'host:build-runner-07' },
      attributes: { iocs: [{ kind: 'ip', value: '203.0.113.10' }] }
    });
    const { graph, clusters } = graphOf(makeBundle([findingA]), makeBundle([findingB]));
    const iocs = [...graph.entities.values()].filter(entity => entity.type === 'ioc');
    expect(iocs).toHaveLength(1);
    expect(clusters).toHaveLength(1);
    expect(clusters[0]).toMatchObject({ kind: 'cross_tool', title: 'IOC 203.0.113.10', cluster_key: 'ioc:ip:203.0.113.10' });
    expect(iocs[0].sources).toEqual(['Forensis', 'KalaScan']);
  });

  test('correlates findings through a shared ATT&CK technique', () => {
    const findingA = makeFinding({
      tool: 'KalaScan',
      id: 'kala:1',
      asset: { type: 'repository', id: 'https://github.com/acme/demo' },
      attributes: { ttp: { techniques: [{ id: 'T1567.004', name: 'Exfiltration Over Webhook', tactic: 'Exfiltration' }] } }
    });
    const findingB = makeFinding({
      tool: 'GolekThreat',
      id: 'golek:1',
      asset: { type: 'host', id: 'host:other' },
      attributes: { techniques: ['T1567.004'] }
    });
    const { clusters } = graphOf(makeBundle([findingA]), makeBundle([findingB]));
    expect(clusters).toHaveLength(1);
    expect(clusters[0]).toMatchObject({ kind: 'cross_tool', title: 'ATT&CK T1567.004 Exfiltration Over Webhook', cluster_key: 'technique:T1567.004' });
    expect(clusters[0].signals[0]).toMatchObject({ type: 'technique', count: 2 });
  });

  test('does not merge unrelated findings or singletons', () => {
    const findingA = makeFinding({ tool: 'ToolA', id: 'a:1', asset: { type: 'host', id: 'host:a' } });
    const findingB = makeFinding({ tool: 'ToolB', id: 'b:1', asset: { type: 'host', id: 'host:b' } });
    const { clusters } = graphOf(makeBundle([findingA]), makeBundle([findingB]));
    expect(clusters).toEqual([]);
  });

  test('groups same-tool findings on one asset as a same_tool cluster', () => {
    const asset = { type: 'file', id: '/etc/config.py' };
    const bundle = makeBundle([
      makeFinding({ tool: 'PagerWesi', id: 'pw:1', asset, title: 'Hardcoded secret detected' }),
      makeFinding({ tool: 'PagerWesi', id: 'pw:2', asset, title: 'Hardcoded secret detected' })
    ]);
    const { clusters } = graphOf(bundle);
    expect(clusters).toHaveLength(1);
    expect(clusters[0]).toMatchObject({ kind: 'same_tool', cross_tool: false, title: '/etc/config.py' });
    expect(clusters[0].duplicate_groups).toEqual([
      expect.objectContaining({ kind: 'same_title', finding_count: 2, sources: ['PagerWesi'] })
    ]);
  });

  test('reports duplicate groups for same asset + same identifier across tools', () => {
    const asset = { type: 'web_application', id: 'https://shop.example' };
    const bundleA = makeBundle([makeFinding({ tool: 'VulnBoard', id: 'vb:1', asset, identifiers: { cve: ['CVE-2026-1111'] }, title: 'Prototype pollution' })]);
    const bundleB = makeBundle([makeFinding({ tool: 'ThreatDock', id: 'td:1', asset, identifiers: { cve: ['CVE-2026-1111'] }, title: 'CVE-2026-1111 exploited' })]);
    const { clusters } = graphOf(bundleA, bundleB);
    expect(clusters).toHaveLength(1);
    expect(clusters[0].duplicate_groups).toEqual([
      expect.objectContaining({ kind: 'shared_identifier', identifier_kind: 'cve', identifier: 'CVE-2026-1111', finding_count: 2, sources: ['ThreatDock', 'VulnBoard'] })
    ]);
  });

  test('adds a corroboration bonus of 5 per additional source, capped at 15', () => {
    const asset = { type: 'host', id: 'host:shared' };
    const findings = ['ToolA', 'ToolB', 'ToolC', 'ToolD'].map((tool, index) => makeFinding({ tool, id: `${tool}:1`, asset }));
    const { clusters } = graphOf(...findings.map(finding => makeBundle([finding])));
    expect(clusters).toHaveLength(1);
    expect(clusters[0].sources).toHaveLength(4);
    expect(clusters[0].risk_breakdown).toMatchObject({ corroboration_bonus: 15, distinct_sources: 4 });
    expect(clusters[0].risk_score).toBe(Math.min(100, 50 + 4 + 15));
  });

  test('does not link on an overly common ATT&CK technique', () => {
    const findings = Array.from({ length: 30 }, (_, index) => makeFinding({
      tool: index % 2 === 0 ? 'ToolA' : 'ToolB',
      id: `common:${index}`,
      asset: { type: 'host', id: `host:${index}` },
      attributes: { techniques: ['T1059'] }
    }));
    const bundle = makeBundle(findings);
    const defaultGraph = graphOf(bundle);
    expect(defaultGraph.clusters).toEqual([]);
    const graph = engine.mergeGraphs([engine.buildGraphFromBundle(bundle)]);
    const { clusters } = engine.correlateGraph(graph, { techniqueFanout: 100 });
    expect(clusters).toHaveLength(1);
    expect(clusters[0].finding_ids).toHaveLength(30);
  });

  test('returns deterministic cluster ids and recomputed entity risk', () => {
    const asset = { type: 'web_application', id: 'https://shop.example' };
    const bundleA = makeBundle([makeFinding({ tool: 'VulnBoard', id: 'vb:1', asset, severity: 'critical', identifiers: { cve: ['CVE-2026-1111'] } })]);
    const bundleB = makeBundle([makeFinding({ tool: 'ThreatDock', id: 'td:1', asset, severity: 'high', identifiers: { cve: ['CVE-2026-1111'] } })]);
    const first = graphOf(bundleA, bundleB);
    const second = graphOf(bundleB, bundleA);
    expect(first.clusters[0].id).toBe(second.clusters[0].id);
    expect(first.clusters[0].id).toMatch(/^cluster_[0-9a-f]{16}$/);

    const finding = [...first.graph.entities.values()].find(entity => entity.type === 'finding');
    const assetEntity = [...first.graph.entities.values()].find(entity => entity.type === 'asset');
    const updateFor = id => first.entityUpdates.find(update => update.id === id);
    expect(updateFor(finding.id).risk_score).toBe(engine.calculateFindingRisk(finding.properties).score);
    expect(updateFor(assetEntity.id)).toMatchObject({ risk_score: 76, risk_breakdown: { finding_count: 2, sources: ['ThreatDock', 'VulnBoard'] } });
  });
});

// ────────────────────────────────────────────────────────────────────────────
// Read models + fixtures
// ────────────────────────────────────────────────────────────────────────────

describe('securityGraph fixtures scenario', () => {
  const fixtures = loadFixtures();
  const graph = engine.mergeGraphs(fixtures.map(fixture => engine.buildGraphFromBundle(fixture.bundle)));
  const { clusters, entityUpdates } = engine.correlateGraph(graph);
  applyRisk(graph, entityUpdates);
  graph.clusters = new Map(clusters.map(cluster => [cluster.id, cluster]));
  const clusterByTitle = title => clusters.find(cluster => cluster.title === title);

  test('covers v0.1 and v0.2 bundles from the expected tools', () => {
    const tools = new Set(fixtures.map(fixture => fixture.bundle.source.tool));
    for (const tool of ['Forensis', 'KalaScan', 'VulnBoard', 'PagerWesi', 'ThreatDock', 'GolekThreat', 'ExampleTriage']) {
      expect(tools.has(tool)).toBe(true);
    }
    expect(new Set(fixtures.map(fixture => fixture.bundle.schema_version))).toEqual(new Set(['0.1', '0.2']));
  });

  test('produces the expected cross-tool clusters', () => {
    expect(clusters).toHaveLength(3);
    expect(clusters.filter(cluster => cluster.cross_tool)).toHaveLength(2);

    const repoCluster = clusterByTitle('acme/demo-extension');
    expect(repoCluster).toBeDefined();
    expect(repoCluster.sources).toEqual(['ExampleTriage', 'Forensis', 'GolekThreat', 'KalaScan', 'PagerWesi', 'ThreatDock']);
    expect(repoCluster.finding_ids).toHaveLength(14);
    expect(repoCluster.signals.map(signal => signal.type)).toEqual(expect.arrayContaining(['asset', 'identifier', 'ioc', 'technique']));
    expect(repoCluster.signals.find(signal => signal.type === 'identifier')).toMatchObject({ kind: 'ghsa', label: 'GHSA-2026-abcd-efgh', count: 2 });

    const shopCluster = clusterByTitle('acme/shop');
    expect(shopCluster).toBeDefined();
    expect(shopCluster.sources).toEqual(['ExampleTriage', 'Forensis', 'ThreatDock', 'VulnBoard']);
    expect(shopCluster.finding_ids).toHaveLength(6);
    expect(shopCluster.signals.find(signal => signal.type === 'identifier')).toMatchObject({ kind: 'cve', label: 'CVE-2026-1111', count: 3 });
    expect(shopCluster.duplicate_groups[0]).toMatchObject({ kind: 'shared_identifier', identifier: 'CVE-2026-1111', finding_count: 3 });

    const configCluster = clusterByTitle('/home/runner/work/demo/demo/src/config.py');
    expect(configCluster).toMatchObject({ kind: 'same_tool', cross_tool: false, sources: ['PagerWesi'] });
    expect(configCluster.finding_ids).toHaveLength(3);
    expect(configCluster.duplicate_groups[0]).toMatchObject({ kind: 'same_title', finding_count: 3 });
  });

  test('links evidence with matching content hashes across tools', () => {
    const related = [...graph.edges.values()].filter(edge => edge.type === 'evidence_related');
    expect(related.length).toBe(2);
    const kalaFinding = [...graph.entities.values()].find(entity => entity.type === 'finding' && entity.properties.id === 'kalascan:discord-webhook:877f64bee08e');
    const pagerFinding = [...graph.entities.values()].find(entity => entity.type === 'finding' && entity.properties.id === 'pagerwesi:SECRETS-002:repo-webhook');
    const evidenceFor = finding => [...graph.edges.values()].filter(edge => edge.type === 'finding_evidence' && edge.source_id === finding.id).map(edge => edge.target_id);
    const kalaEvidence = evidenceFor(kalaFinding)[0];
    const pagerEvidence = evidenceFor(pagerFinding)[0];
    expect(related.some(edge => [edge.source_id, edge.target_id].sort().join('|') === [kalaEvidence, pagerEvidence].sort().join('|'))).toBe(true);
  });

  test('summary counts findings, sources, risk bands and unclustered findings', () => {
    const summary = engine.summarizeGraph(graph);
    expect(summary.counts).toMatchObject({
      findings: 26,
      findings_clustered: 23,
      findings_unclustered: 3,
      clusters: 3,
      cross_tool_clusters: 2
    });
    expect(summary.findings.by_schema_version).toEqual({ '0.1': 2, '0.2': 24 });
    expect(summary.findings.by_source.map(entry => entry.tool)).toEqual(['PagerWesi', 'KalaScan', 'ExampleTriage', 'Forensis', 'GolekThreat', 'ThreatDock', 'VulnBoard']);
    expect(summary.findings.by_severity).toMatchObject({ critical: 12, high: 8, medium: 5, low: 1, info: 0 });
    expect(summary.clusters.top).toHaveLength(3);
    expect(summary.available.sources.map(entry => entry.tool)).toEqual(['PagerWesi', 'KalaScan', 'ExampleTriage', 'Forensis', 'GolekThreat', 'ThreatDock', 'VulnBoard']);
  });

  test('GET /graph view filters and expands only correlation signals', () => {
    const forensis = engine.buildGraphView(graph, engine.parseGraphQuery({ source: 'Forensis' }).filters);
    expect(forensis.meta.matched_findings).toBe(2);
    expect(forensis.meta.included_findings).toBe(20);
    const titles = forensis.nodes.filter(node => node.type === 'finding').map(node => node.meta.original_id);
    // PagerWesi's config.py findings share only a tool-local control_id with
    // its repository findings, so they must not be pulled into the Forensis view.
    const pagerWesiConfigFindings = [
      'pagerwesi:SECRETS-001:1f031effbf44',
      'pagerwesi:SECRETS-001:d105b7e513f5',
      'pagerwesi:SECRETS-001:d50ca0a6ec96',
      'pagerwesi:AWS-CT-001:6182570736ac',
      'pagerwesi:GCP-STORAGE-001:9f307acff009',
      'pagerwesi:GCP-KMS-001:a0102fd914ce'
    ];
    expect(titles.some(title => pagerWesiConfigFindings.includes(title))).toBe(false);
    expect(new Set(forensis.nodes.map(node => node.type))).toEqual(new Set(['finding', 'asset', 'identifier', 'ioc', 'technique', 'evidence']));

    const findingsOnly = engine.buildGraphView(graph, engine.parseGraphQuery({ source: 'Forensis', type: 'finding' }).filters);
    expect(findingsOnly.nodes.every(node => node.type === 'finding')).toBe(true);
    expect(findingsOnly.meta.included_findings).toBe(20);

    const cve = engine.buildGraphView(graph, engine.parseGraphQuery({ identifier: 'CVE-2026-1111', type: 'finding' }).filters);
    expect(cve.meta.matched_findings).toBe(3);
    expect(cve.meta.included_findings).toBe(6);

    const technique = engine.buildGraphView(graph, engine.parseGraphQuery({ technique: 'T1567', type: 'finding' }).filters);
    expect(technique.meta.matched_findings).toBe(8);

    const ioc = engine.buildGraphView(graph, engine.parseGraphQuery({ ioc: '203.0.113.10', type: 'finding' }).filters);
    expect(ioc.meta.matched_findings).toBe(10);

    const search = engine.buildGraphView(graph, engine.parseGraphQuery({ search: 'webhook', type: 'finding' }).filters);
    expect(search.meta.matched_findings).toBeGreaterThanOrEqual(8);

    const noEvidence = engine.buildGraphView(graph, engine.parseGraphQuery({ include_evidence: 'false' }).filters);
    expect(noEvidence.nodes.some(node => node.type === 'evidence')).toBe(false);

    const limited = engine.buildGraphView(graph, engine.parseGraphQuery({ limit: 10 }).filters);
    expect(limited.nodes).toHaveLength(10);
    expect(limited.meta.truncated).toBe(true);
    expect(limited.meta.truncated_nodes).toBe(true);
    // Truncated views keep findings first.
    expect(limited.nodes.slice(0, 3).every(node => node.type === 'finding')).toBe(true);

    const repoCluster = clusterByTitle('acme/demo-extension');
    const clusterView = engine.buildGraphView(graph, engine.parseGraphQuery({ cluster: repoCluster.id, type: 'finding,asset,identifier,ioc,technique' }).filters);
    expect(clusterView.meta.matched_findings).toBe(14);
    expect(clusterView.nodes.some(node => node.type === 'evidence')).toBe(false);
    expect(clusterView.nodes.some(node => node.cluster_id === repoCluster.id)).toBe(true);
  });

  test('parseGraphQuery rejects invalid limits, types and severities', () => {
    expect(engine.parseGraphQuery({ limit: 'abc' }).errors).toContain('limit must be a positive integer');
    expect(engine.parseGraphQuery({ type: 'bogus' }).errors[0]).toMatch(/type must be one of/);
    expect(engine.parseGraphQuery({ severity: 'urgent' }).errors[0]).toMatch(/severity must be one of/);
    expect(engine.parseGraphQuery({ min_risk: '120' }).errors).toContain('min_risk must be a number between 0 and 100');
    expect(engine.parseGraphQuery({ limit: '9999' }).filters.limit).toBe(engine.LIMITS.maxViewNodes);
    expect(engine.parseGraphQuery({}).errors).toEqual([]);
  });

  test('buildEntityDetail returns finding, evidence, neighbours and clusters', () => {
    const repoCluster = clusterByTitle('acme/demo-extension');
    const findingId = repoCluster.finding_ids.find(id => graph.entities.get(id).properties.id === 'golekthreat:hunt:demo-extension-exfil');
    const detail = engine.buildEntityDetail(graph, findingId);
    expect(detail.entity.type).toBe('finding');
    expect(detail.finding.id).toBe('golekthreat:hunt:demo-extension-exfil');
    expect(detail.finding.attributes.ttp.techniques.length).toBe(3);
    expect(detail.evidence).toHaveLength(1);
    expect(detail.evidence[0].content).toContain('discord.com/api/webhooks');
    expect(detail.clusters.map(cluster => cluster.id)).toContain(repoCluster.id);
    expect(detail.neighbors.map(node => node.type)).toEqual(expect.arrayContaining(['asset', 'identifier', 'ioc', 'technique', 'evidence']));
    expect(detail.neighbors.find(node => node.type === 'ioc' && node.meta.ioc_kind === 'ip')).toMatchObject({ label: '203.0.113.10' });
    expect(detail.stats.neighbors).toBe(detail.neighbors.length);

    const assetId = [...graph.entities.values()].find(entity => entity.type === 'asset' && entity.label === 'acme/shop').id;
    const assetDetail = engine.buildEntityDetail(graph, assetId);
    expect(assetDetail.entity.type).toBe('asset');
    expect(assetDetail.findings.length).toBeGreaterThanOrEqual(5);
    expect(assetDetail.finding).toBeNull();
    expect(assetDetail.evidence.length).toBeGreaterThan(0);
    expect(assetDetail.clusters).toHaveLength(1);

    const evidenceId = repoCluster.evidence_ids.find(id => graph.entities.get(id).properties.id === 'ev:ad395b062f53453a');
    const evidenceDetail = engine.buildEntityDetail(graph, evidenceId);
    expect(evidenceDetail.entity.type).toBe('evidence');
    expect(evidenceDetail.evidence[0].id).toBe('ev:ad395b062f53453a');
    expect(evidenceDetail.findings.length).toBeGreaterThanOrEqual(1);
    expect(evidenceDetail.neighbors.some(node => node.type === 'evidence' && node.edge.type === 'evidence_related')).toBe(true);

    expect(engine.buildEntityDetail(graph, 'finding_missing')).toBeNull();
  });

  test('cluster list and detail expose signals, duplicate groups and members', () => {
    const list = engine.listClusters(graph, engine.parseClusterQuery({}).filters);
    expect(list.total).toBe(3);
    expect(list.clusters[0].title).toBe('acme/demo-extension');
    expect(list.clusters[0].findings_preview.length).toBeGreaterThan(0);
    expect(list.clusters[0].counts.duplicate_groups).toBe(1);

    const crossTool = engine.listClusters(graph, engine.parseClusterQuery({ kind: 'cross_tool' }).filters);
    expect(crossTool.clusters).toHaveLength(2);
    const pagerOnly = engine.listClusters(graph, engine.parseClusterQuery({ source: 'PagerWesi', min_sources: 1 }).filters);
    expect(pagerOnly.clusters.map(cluster => cluster.title)).toContain('acme/demo-extension');
    expect(pagerOnly.clusters.map(cluster => cluster.title)).toContain('/home/runner/work/demo/demo/src/config.py');
    expect(pagerOnly.clusters.every(cluster => cluster.sources.includes('PagerWesi'))).toBe(true);

    const repoCluster = clusterByTitle('acme/demo-extension');
    const detail = engine.clusterDetailView(repoCluster, graph);
    expect(detail.findings).toHaveLength(14);
    expect(detail.findings[0].risk_score).toBeGreaterThanOrEqual(detail.findings[detail.findings.length - 1].risk_score);
    expect(detail.findings.some(finding => finding.techniques.includes('T1567.004'))).toBe(true);
    expect(detail.entities.length).toBeGreaterThan(20);
    expect(detail.duplicate_groups[0]).toMatchObject({ identifier_kind: 'ghsa', finding_count: 2 });
    expect(detail.signals.map(signal => signal.type)).toEqual(expect.arrayContaining(['asset', 'identifier', 'ioc', 'technique']));
  });
});
