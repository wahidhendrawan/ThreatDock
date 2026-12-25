'use strict';

/**
 * HTTP-level tests for the Unified Security Graph API: multi-source ingest
 * (v0.1 + v0.2), correlation clusters, risk scoring, tenant isolation,
 * idempotency, RBAC, size limits and input validation. Runs against an
 * in-memory graph DB fake that mirrors the PostgreSQL store's query shapes.
 */

const fs = require('fs');
const path = require('path');
const express = require('express');
const request = require('supertest');
const engine = require('../services/securityGraph');
const { createGraphFakeDb } = require('../test-helpers/graphFakeDb');

const FIXTURE_DIR = path.join(__dirname, '..', 'fixtures', 'security-graph');

function loadFixtureBundles() {
  const files = [
    ...fs.readdirSync(path.join(FIXTURE_DIR, 'vendor')).filter(name => name.endsWith('.json')).sort().map(name => path.join(FIXTURE_DIR, 'vendor', name)),
    ...fs.readdirSync(FIXTURE_DIR).filter(name => name.endsWith('.json')).sort().map(name => path.join(FIXTURE_DIR, name))
  ];
  return files.map(file => JSON.parse(fs.readFileSync(file, 'utf8')));
}

function fixtureBundle(relativePath) {
  return JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, relativePath), 'utf8'));
}

function makeApp(db, options = {}) {
  const app = express();
  app.use(express.json({ limit: '10mb' }));
  app.use((req, res, next) => {
    if (options.unauthenticated) return next();
    req.tenant_id = options.tenantId || 1;
    req.user = {
      id: 10,
      sub: '10',
      name: options.userName || 'Test Analyst',
      email: 'analyst@example.com',
      roles: options.roles || ['editor']
    };
    req.db = db;
    next();
  });
  const createRouter = require('../routes/graph');
  app.use('/api/graph', createRouter(db));
  app.use('/api/v1/graph', createRouter(db));
  return app;
}

async function ingestAll(app, bundles = loadFixtureBundles()) {
  const response = await request(app).post('/api/graph/ingest').send(bundles);
  expect(response.status).toBe(200);
  return response.body;
}

const GOLEK_REPO_FINDING_ID = engine.findingEntityId('GolekThreat', 'golekthreat:hunt:demo-extension-exfil');
const KALA_WEBHOOK_FINDING_ID = engine.findingEntityId('KalaScan', 'kalascan:discord-webhook:877f64bee08e');
const SHOP_ASSET_ID = engine.assetEntityId({ type: 'web_application', id: 'https://shop.acme.example' });
const KALA_WEBHOOK_EVIDENCE_ID = engine.evidenceEntityId('KalaScan', 'ev:ad395b062f53453a');

describe('POST /api/graph/ingest', () => {
  let db;
  beforeEach(() => { db = createGraphFakeDb(); });

  test('requires the editor role and authentication', async () => {
    const viewer = makeApp(db, { roles: ['viewer'] });
    const denied = await request(viewer).post('/api/graph/ingest').send(fixtureBundle('vulnboard-shop-cve.v0.2.json'));
    expect(denied.status).toBe(403);
    expect(db._entities(1)).toHaveLength(0);

    const anonymous = makeApp(db, { unauthenticated: true });
    const unauth = await request(anonymous).post('/api/graph/ingest').send(fixtureBundle('vulnboard-shop-cve.v0.2.json'));
    expect(unauth.status).toBe(401);
    expect(db._entities(1)).toHaveLength(0);
  });

  test('ingests a v0.1 bundle, then upgrades the same findings with v0.2 without downgrading on replay', async () => {
    const app = makeApp(db);
    const v01 = fixtureBundle('vendor/bundle-v01.json');
    const v02 = fixtureBundle('vendor/bundle-pagerwesi.json');

    const first = await request(app).post('/api/graph/ingest').send(v01).expect(200);
    expect(first.body).toMatchObject({
      ok: true,
      schema_versions: ['0.1'],
      sources: ['PagerWesi'],
      summary: {
        findings: 6,
        evidence: 6,
        findings_detail: { created: 6, updated: 0, unchanged: 0 },
        clusters: { total: 1, same_tool: 1, cross_tool: 0 }
      }
    });
    expect(first.body.clusters[0].title).toBe('/home/runner/work/demo/demo/src/config.py');

    const upgraded = await request(app).post('/api/graph/ingest').send(v02).expect(200);
    expect(upgraded.body.schema_versions).toEqual(['0.2']);
    expect(upgraded.body.summary.findings_detail).toEqual({ created: 0, updated: 6, unchanged: 0 });
    expect(upgraded.body.summary.edges).toMatchObject({ created: 0, updated: 0 });
    expect(upgraded.body.summary.entities.updated).toBeGreaterThanOrEqual(6);

    // Replaying the legacy v0.1 export must not downgrade the stored v0.2 records.
    const replayLegacy = await request(app).post('/api/graph/ingest').send(v01).expect(200);
    expect(replayLegacy.body.summary.findings_detail).toEqual({ created: 0, updated: 0, unchanged: 6 });
    expect(replayLegacy.body.summary.entities.updated).toBe(0);

    const summary = await request(app).get('/api/graph/summary').expect(200);
    expect(summary.body.findings.by_schema_version).toEqual({ '0.1': 0, '0.2': 6 });
    expect(summary.body.ingestions.total).toBe(3);
  });

  test('ingests all multi-source fixtures and reports counters and clusters', async () => {
    const app = makeApp(db);
    const body = await ingestAll(app);
    expect(body).toMatchObject({
      ok: true,
      sources: ['ExampleTriage', 'Forensis', 'GolekThreat', 'KalaScan', 'PagerWesi', 'ThreatDock', 'VulnBoard'],
      schema_versions: ['0.1', '0.2'],
      summary: {
        bundles: 9,
        findings: 32,
        evidence: 32,
        entities: { created: 104, updated: 0, unchanged: 0, risk_updated: 0 },
        findings_detail: { created: 26, updated: 0, unchanged: 0 },
        edges: { created: 181, updated: 0, unchanged: 0 },
        clusters: { total: 3, cross_tool: 2, same_tool: 1 }
      }
    });
    expect(body.clusters.map(cluster => cluster.title)).toEqual(['acme/demo-extension', 'acme/shop', '/home/runner/work/demo/demo/src/config.py']);
    expect(body.results).toHaveLength(9);
    expect(body.results.find(result => result.source_tool === 'VulnBoard')).toMatchObject({ schema_version: '0.2', findings: 2 });
    expect(body.results.filter(result => result.source_tool === 'PagerWesi' && result.schema_version === '0.1').map(result => result.findings).sort()).toEqual([2, 6]);
    expect(db._ingestions(1)).toHaveLength(1);
    expect(db._ingestions(1)[0]).toMatchObject({
      source_tool: 'multi-source',
      bundle_count: 9,
      findings_count: 32,
      entities_created: 104,
      cluster_count: 3,
      status: 'completed',
      created_by: 'Test Analyst'
    });
  });

  test('is idempotent when the same bundles are ingested again', async () => {
    const app = makeApp(db);
    const bundles = loadFixtureBundles();
    await ingestAll(app, bundles);
    const second = await request(app).post('/api/graph/ingest').send(bundles).expect(200);
    expect(second.body.summary).toMatchObject({
      entities: { created: 0, updated: 0, unchanged: 104, risk_updated: 0 },
      findings_detail: { created: 0, updated: 0, unchanged: 26 },
      edges: { created: 0, updated: 0, unchanged: 181 },
      clusters: { total: 3, cross_tool: 2, same_tool: 1 }
    });
    expect(db._entities(1)).toHaveLength(104);
    expect(db._edges(1)).toHaveLength(181);
    expect(db._clusters(1)).toHaveLength(3);
    expect(db._ingestions(1)).toHaveLength(2);
  });

  test('links evidence with identical content hashes across sequential ingests', async () => {
    const app = makeApp(db);
    await request(app).post('/api/graph/ingest').send(fixtureBundle('vendor/bundle-kalascan.json')).expect(200);
    let summary = await request(app).get('/api/graph/summary').expect(200);
    expect(summary.body.counts.by_edge_type.evidence_related).toBe(0);

    // PagerWesi captured the same install.js:3 snippet as KalaScan, so the
    // incremental ingest must add the cross-tool evidence_related edge.
    await request(app).post('/api/graph/ingest').send(fixtureBundle('pagerwesi-repo-audit.v0.1.json')).expect(200);
    summary = await request(app).get('/api/graph/summary').expect(200);
    expect(summary.body.counts.by_edge_type.evidence_related).toBe(1);

    await request(app).post('/api/graph/ingest').send(fixtureBundle('vendor/bundle-pagerwesi.json')).expect(200);
    summary = await request(app).get('/api/graph/summary').expect(200);
    expect(summary.body.counts.by_edge_type.evidence_related).toBe(2);
    expect(summary.body.counts.findings).toBe(15);
    expect(summary.body.counts.clusters).toBe(2);

    const replay = await request(app).post('/api/graph/ingest').send([
      fixtureBundle('vendor/bundle-kalascan.json'),
      fixtureBundle('pagerwesi-repo-audit.v0.1.json'),
      fixtureBundle('vendor/bundle-pagerwesi.json')
    ]).expect(200);
    expect(replay.body.summary.entities.created).toBe(0);
    expect(replay.body.summary.edges.created).toBe(0);
    expect(replay.body.summary.clusters.total).toBe(2);
  });

  test('accepts a single bundle, { bundle }, { bundles } and an array body', async () => {
    const app = makeApp(db);
    await request(app).post('/api/graph/ingest').send({ bundle: fixtureBundle('vulnboard-shop-cve.v0.2.json') }).expect(200);
    await request(app).post('/api/graph/ingest').send({ bundles: [fixtureBundle('golekthreat-campaign.v0.2.json')] }).expect(200);
    await request(app).post('/api/graph/ingest').send([fixtureBundle('threatdock-alerts.v0.2.json')]).expect(200);
    const summary = await request(app).get('/api/graph/summary').expect(200);
    expect(summary.body.counts.findings).toBe(6);
    expect(summary.body.findings.by_source.map(entry => entry.tool).sort()).toEqual(['GolekThreat', 'ThreatDock', 'VulnBoard']);
  });

  test('rejects invalid bundles with details and stores nothing', async () => {
    const app = makeApp(db);
    const invalid = fixtureBundle('vulnboard-shop-cve.v0.2.json');
    invalid.summary.total = 99;
    delete invalid.findings[0].evidence;
    const response = await request(app).post('/api/graph/ingest').send(invalid).expect(400);
    expect(response.body.error).toBe('Bundle validation failed');
    expect(response.body.details).toHaveLength(1);
    expect(response.body.details[0]).toMatchObject({ bundle: 0, source_tool: 'VulnBoard', schema_version: '0.2' });
    expect(response.body.details[0].errors.some(message => message.includes('$.summary.total'))).toBe(true);
    expect(response.body.details[0].errors.some(message => message.includes('$.findings[0].evidence'))).toBe(true);
    expect(db._entities(1)).toHaveLength(0);
    expect(db._ingestions(1)).toHaveLength(0);
  });

  test('rejects a mixed request atomically when one bundle is invalid', async () => {
    const app = makeApp(db);
    const good = fixtureBundle('golekthreat-campaign.v0.2.json');
    const bad = fixtureBundle('threatdock-alerts.v0.2.json');
    bad.findings[0].priority = 'p9';
    const response = await request(app).post('/api/graph/ingest').send([good, bad]).expect(400);
    expect(response.body.details[0]).toMatchObject({ bundle: 1, source_tool: 'ThreatDock' });
    expect(db._entities(1)).toHaveLength(0);
    expect(db._ingestions(1)).toHaveLength(0);
  });

  test('rejects malformed bodies and oversized payloads', async () => {
    const app = makeApp(db);
    await request(app).post('/api/graph/ingest').send({}).expect(400);
    await request(app).post('/api/graph/ingest').send([]).expect(400);
    await request(app).post('/api/graph/ingest').send({ foo: 'bar' }).expect(400);

    const emptyBundle = index => ({
      schema_version: '0.1',
      generated_at: '2026-12-24T00:00:00Z',
      source: { tool: `Empty${index}` },
      findings: [],
      evidence: [],
      summary: {
        total: 0,
        by_status: { open: 0, triaged: 0, in_progress: 0, resolved: 0, accepted: 0, false_positive: 0 },
        by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 }
      }
    });
    const tooManyBundles = await request(app).post('/api/graph/ingest').send(Array.from({ length: engine.LIMITS.bundlesPerRequest + 1 }, (_, index) => emptyBundle(index))).expect(413);
    expect(tooManyBundles.body.error).toMatch(/size limits/);

    const tooManyFindings = {
      ...emptyBundle(0),
      findings: Array.from({ length: engine.LIMITS.findingsPerBundle + 1 }, () => ({}))
    };
    const oversized = await request(app).post('/api/graph/ingest').send(tooManyFindings).expect(413);
    expect(oversized.body.details[0].message).toMatch(/limit is 2000/);
    expect(db._entities(1)).toHaveLength(0);
  });
});

describe('Graph read API', () => {
  let db;
  let editor;
  let viewer;

  beforeEach(async () => {
    db = createGraphFakeDb();
    editor = makeApp(db, { roles: ['editor'] });
    viewer = makeApp(db, { roles: ['viewer'] });
    await ingestAll(editor);
  });

  test('GET /api/graph/summary returns a tenant overview with sources, schema versions and risk bands', async () => {
    const response = await request(viewer).get('/api/graph/summary').expect(200);
    expect(response.body).toMatchObject({
      schema_version: '0.2',
      counts: {
        entities: 104,
        edges: 181,
        findings: 26,
        clusters: 3,
        cross_tool_clusters: 2,
        same_tool_clusters: 1,
        findings_clustered: 23,
        findings_unclustered: 3
      },
      findings: {
        total: 26,
        by_schema_version: { '0.1': 2, '0.2': 24 },
        by_severity: { critical: 12, high: 8, medium: 5, low: 1, info: 0 }
      }
    });
    expect(response.body.counts.by_type).toMatchObject({ finding: 26, asset: 15, identifier: 26, ioc: 2, technique: 9, evidence: 26 });
    expect(response.body.findings.by_source.map(entry => entry.tool)).toEqual(['PagerWesi', 'KalaScan', 'ExampleTriage', 'Forensis', 'GolekThreat', 'ThreatDock', 'VulnBoard']);
    expect(response.body.findings.risk.bands.critical).toBeGreaterThan(0);
    expect(response.body.clusters.top.map(cluster => cluster.title)).toEqual(['acme/demo-extension', 'acme/shop', '/home/runner/work/demo/demo/src/config.py']);
    expect(response.body.available.sources.length).toBe(7);
    expect(response.body.ingestions).toMatchObject({ total: 1 });
    expect(response.body.ingestions.last).toMatchObject({ source_tool: 'multi-source', findings_count: 32, entities_created: 104 });
    expect(response.body.generated_at).toBeTruthy();

    const versioned = await request(viewer).get('/api/v1/graph/summary').expect(200);
    expect(versioned.body.counts.findings).toBe(26);
    expect(versioned.headers['x-api-version']).toBeUndefined();
  });

  test('GET /api/graph supports source, type, cluster, identifier, technique, IOC, search and limits', async () => {
    const bySource = await request(viewer).get('/api/graph?source=Forensis').expect(200);
    expect(bySource.body.meta).toMatchObject({ matched_findings: 2, included_findings: 20, truncated: false });
    const sourceTitles = bySource.body.nodes.filter(node => node.type === 'finding').map(node => node.meta.original_id);
    expect(sourceTitles).not.toContain('pagerwesi:SECRETS-001:1f031effbf44');
    expect(sourceTitles).toContain('forensis:alert:9002');
    expect(bySource.body.nodes.find(node => node.type === 'finding').meta).toHaveProperty('source_tool');

    const findingsOnly = await request(viewer).get('/api/graph?source=Forensis&type=finding').expect(200);
    expect(findingsOnly.body.nodes.every(node => node.type === 'finding')).toBe(true);
    expect(findingsOnly.body.edges).toEqual([]);
    expect(findingsOnly.body.meta.included_findings).toBe(20);

    const byCve = await request(viewer).get('/api/graph?identifier=CVE-2026-1111&type=finding').expect(200);
    expect(byCve.body.meta.matched_findings).toBe(3);
    expect(byCve.body.nodes).toHaveLength(6);
    expect(byCve.body.nodes.map(node => node.meta.source_tool).sort()).toEqual(['ExampleTriage', 'ExampleTriage', 'Forensis', 'ThreatDock', 'VulnBoard', 'VulnBoard']);

    const byTechnique = await request(viewer).get('/api/graph?technique=T1567.004&type=finding').expect(200);
    expect(byTechnique.body.meta.matched_findings).toBe(8);
    expect(byTechnique.body.meta.included_findings).toBe(14);

    const byIoc = await request(viewer).get('/api/graph?ioc=203.0.113.10&type=finding').expect(200);
    expect(byIoc.body.meta.matched_findings).toBe(10);
    expect(byIoc.body.meta.included_findings).toBe(14);

    const byAsset = await request(viewer).get('/api/graph?asset=shop.acme.example&type=finding').expect(200);
    expect(byAsset.body.meta.matched_findings).toBe(6);

    const bySearch = await request(viewer).get('/api/graph?search=webhook&type=finding').expect(200);
    expect(bySearch.body.meta.matched_findings).toBe(9);

    const clusters = await request(viewer).get('/api/graph/clusters').expect(200);
    const repoCluster = clusters.body.clusters.find(cluster => cluster.title === 'acme/demo-extension');
    const byCluster = await request(viewer).get(`/api/graph?cluster=${repoCluster.id}&type=finding,asset,identifier,ioc,technique`).expect(200);
    expect(byCluster.body.meta.matched_findings).toBe(14);
    expect(byCluster.body.nodes.some(node => node.type === 'evidence')).toBe(false);
    expect(byCluster.body.nodes.some(node => node.cluster_id === repoCluster.id)).toBe(true);
    expect(byCluster.body.edges.length).toBeGreaterThan(20);

    const noEvidence = await request(viewer).get('/api/graph?include_evidence=false').expect(200);
    expect(noEvidence.body.nodes.some(node => node.type === 'evidence')).toBe(false);

    const limited = await request(viewer).get('/api/graph?limit=12').expect(200);
    expect(limited.body.nodes).toHaveLength(12);
    expect(limited.body.meta).toMatchObject({ truncated: true, truncated_nodes: true, node_limit: 12 });
    expect(limited.body.nodes.slice(0, 3).every(node => node.type === 'finding')).toBe(true);

    const minRisk = await request(viewer).get('/api/graph?min_risk=85&type=finding').expect(200);
    expect(minRisk.body.meta.matched_findings).toBeGreaterThan(0);
    expect(minRisk.body.meta.matched_findings).toBeLessThan(26);
    expect(minRisk.body.filters.min_risk).toBe(85);
  });

  test('GET /api/graph validates query parameters and requires authentication', async () => {
    const badLimit = await request(viewer).get('/api/graph?limit=abc').expect(400);
    expect(badLimit.body.error).toBe('Invalid graph query');
    expect(badLimit.body.details).toContain('limit must be a positive integer');

    const badType = await request(viewer).get('/api/graph?type=widget').expect(400);
    expect(badType.body.details[0]).toMatch(/type must be one of/);

    await request(viewer).get('/api/graph?severity=urgent').expect(400);
    await request(viewer).get('/api/graph?min_risk=200').expect(400);

    const anonymous = makeApp(db, { unauthenticated: true });
    await request(anonymous).get('/api/graph').expect(401);
    await request(anonymous).get('/api/graph/summary').expect(401);
  });

  test('GET /api/graph/entities/:id returns detail, neighbours, evidence and clusters', async () => {
    const finding = await request(viewer).get(`/api/graph/entities/${GOLEK_REPO_FINDING_ID}`).expect(200);
    expect(finding.body).toMatchObject({
      entity: { id: GOLEK_REPO_FINDING_ID, type: 'finding', schema_version: '0.2' },
      finding: {
        id: 'golekthreat:hunt:demo-extension-exfil',
        severity: 'critical',
        identifiers: { ghsa: ['GHSA-2026-abcd-efgh'], advisory: ['GOLEK-2026-0001'] }
      }
    });
    expect(finding.body.finding.attributes.ttp.techniques).toHaveLength(3);
    expect(finding.body.finding.attributes.iocs).toHaveLength(2);
    expect(finding.body.evidence).toHaveLength(1);
    expect(finding.body.evidence[0]).toMatchObject({ id: 'ev:golekthreat-0001', kind: 'artifact', source_tool: 'GolekThreat' });
    expect(finding.body.evidence[0].content).toContain('discord.com/api/webhooks');
    expect(finding.body.clusters[0].title).toBe('acme/demo-extension');
    expect(finding.body.neighbors.map(node => node.type)).toEqual(expect.arrayContaining(['asset', 'identifier', 'ioc', 'technique', 'evidence']));
    expect(finding.body.neighbors.find(node => node.type === 'ioc' && node.meta.ioc_kind === 'ip')).toMatchObject({ label: '203.0.113.10' });
    expect(finding.body.stats.neighbors).toBe(finding.body.neighbors.length);
    expect(finding.body.entity.risk_score).toBeGreaterThan(0);

    const asset = await request(viewer).get(`/api/graph/entities/${SHOP_ASSET_ID}`).expect(200);
    expect(asset.body.entity).toMatchObject({ type: 'asset', label: 'acme/shop', kind: 'web_application' });
    expect(asset.body.finding).toBeNull();
    expect(asset.body.findings.length).toBeGreaterThanOrEqual(5);
    expect(asset.body.evidence.length).toBeGreaterThan(0);
    expect(asset.body.clusters).toHaveLength(1);

    const evidence = await request(viewer).get(`/api/graph/entities/${KALA_WEBHOOK_EVIDENCE_ID}`).expect(200);
    expect(evidence.body.entity).toMatchObject({ type: 'evidence', kind: 'snippet' });
    expect(evidence.body.evidence[0].id).toBe('ev:ad395b062f53453a');
    expect(evidence.body.neighbors.some(node => node.type === 'evidence' && node.edge.type === 'evidence_related')).toBe(true);
    expect(evidence.body.findings.length).toBeGreaterThanOrEqual(1);

    const missing = await request(viewer).get('/api/graph/entities/finding_0000000000000000').expect(404);
    expect(missing.body.error).toBe('Entity not found');
    await request(viewer).get('/api/graph/entities/bad%20id!').expect(400);
  });

  test('GET /api/graph/clusters lists, filters and details correlation clusters', async () => {
    const list = await request(viewer).get('/api/graph/clusters').expect(200);
    expect(list.body.total).toBe(3);
    expect(list.body.clusters[0]).toMatchObject({
      title: 'acme/demo-extension',
      kind: 'cross_tool',
      cross_tool: true,
      finding_count: 14,
      sources: ['ExampleTriage', 'Forensis', 'GolekThreat', 'KalaScan', 'PagerWesi', 'ThreatDock']
    });
    expect(list.body.clusters[0].findings_preview.length).toBe(5);
    expect(list.body.clusters[0].counts).toMatchObject({ duplicate_groups: 1 });

    const crossTool = await request(viewer).get('/api/graph/clusters?kind=cross_tool').expect(200);
    expect(crossTool.body.total).toBe(2);
    expect(crossTool.body.clusters.every(cluster => cluster.cross_tool)).toBe(true);

    const sameTool = await request(viewer).get('/api/graph/clusters?kind=same_tool').expect(200);
    expect(sameTool.body.total).toBe(1);
    expect(sameTool.body.clusters[0].title).toBe('/home/runner/work/demo/demo/src/config.py');

    const forensis = await request(viewer).get('/api/graph/clusters?source=Forensis').expect(200);
    expect(forensis.body.total).toBe(2);
    expect(forensis.body.clusters.map(cluster => cluster.title).sort()).toEqual(['acme/demo-extension', 'acme/shop']);

    const minSources = await request(viewer).get('/api/graph/clusters?min_sources=5').expect(200);
    expect(minSources.body.total).toBe(1);
    expect(minSources.body.clusters[0].title).toBe('acme/demo-extension');

    const search = await request(viewer).get('/api/graph/clusters?search=shop').expect(200);
    expect(search.body.total).toBe(1);

    const limited = await request(viewer).get('/api/graph/clusters?limit=1').expect(200);
    expect(limited.body.clusters).toHaveLength(1);
    expect(limited.body.truncated).toBe(true);

    const detail = await request(viewer).get(`/api/graph/clusters/${list.body.clusters[0].id}`).expect(200);
    expect(detail.body).toMatchObject({
      title: 'acme/demo-extension',
      cross_tool: true,
      finding_count: 14,
      risk_breakdown: expect.objectContaining({ distinct_sources: 6 })
    });
    expect(detail.body.findings).toHaveLength(14);
    expect(detail.body.findings[0]).toMatchObject({
      entity_id: expect.any(String),
      original_id: expect.any(String),
      source_tool: expect.any(String),
      risk_score: expect.any(Number)
    });
    expect(detail.body.findings.some(item => item.techniques.includes('T1567.004'))).toBe(true);
    expect(detail.body.entities.length).toBeGreaterThan(20);
    expect(detail.body.duplicate_groups[0]).toMatchObject({ identifier_kind: 'ghsa', finding_count: 2 });
    expect(detail.body.signals.map(signal => signal.type)).toEqual(expect.arrayContaining(['asset', 'identifier', 'ioc', 'technique']));

    await request(viewer).get('/api/graph/clusters?min_sources=99').expect(400);
    await request(viewer).get('/api/graph/clusters?limit=nan').expect(400);
    await request(viewer).get('/api/graph/clusters/cluster_0000000000000000').expect(404);
    await request(viewer).get('/api/graph/clusters/bad%20id!').expect(400);
  });

  test('POST /api/graph/correlate is editor-only, idempotent and repairs risk scores', async () => {
    const viewerDenied = await request(viewer).post('/api/graph/correlate').send({}).expect(403);
    expect(viewerDenied.body.error).toMatch(/editor/);

    const first = await request(editor).post('/api/graph/correlate').send({}).expect(200);
    expect(first.body).toMatchObject({
      ok: true,
      findings: 26,
      entities_updated: 0,
      clusters: { total: 3, cross_tool: 2, same_tool: 1 }
    });
    const second = await request(editor).post('/api/graph/correlate').send({}).expect(200);
    expect(second.body.entities_updated).toBe(0);
    expect(second.body.clusters_list.map(cluster => cluster.title)).toEqual(['acme/demo-extension', 'acme/shop', '/home/runner/work/demo/demo/src/config.py']);

    // Correlate heals missing cross-bundle evidence links as well.
    for (const [key, row] of [...db._state.graphEdges.entries()]) {
      if (row.type === 'evidence_related') db._state.graphEdges.delete(key);
    }
    const healed = await request(editor).post('/api/graph/correlate').send({}).expect(200);
    expect(healed.body.edges_updated).toBe(2);
    expect(db._edges(1).filter(row => row.type === 'evidence_related')).toHaveLength(2);
    const afterHeal = await request(editor).post('/api/graph/correlate').send({}).expect(200);
    expect(afterHeal.body.edges_updated).toBe(0);

    // Simulate a stale risk score in storage, then verify correlate recomputes it.
    const rowKey = `1|${GOLEK_REPO_FINDING_ID}`;
    const row = db._state.graphEntities.get(rowKey);
    expect(row).toBeDefined();
    const expectedRisk = engine.calculateFindingRisk(JSON.parse(row.properties)).score;
    row.risk_score = 1;
    row.risk_breakdown = '{}';
    const repaired = await request(editor).post('/api/graph/correlate').send({}).expect(200);
    expect(repaired.body.entities_updated).toBe(1);
    expect(db._state.graphEntities.get(rowKey).risk_score).toBe(expectedRisk);
    expect(db._state.graphEntities.get(rowKey).risk_breakdown).not.toBe('{}');
    const again = await request(editor).post('/api/graph/correlate').send({}).expect(200);
    expect(again.body.entities_updated).toBe(0);
  });

  test('records graph audit events without leaking evidence content', async () => {
    await request(editor).post('/api/graph/correlate').send({}).expect(200);
    const logs = db._auditLogs();
    expect(logs.map(log => log.event_name)).toEqual(expect.arrayContaining(['graph_ingest', 'graph_correlate']));
    const ingest = logs.find(log => log.event_name === 'graph_ingest');
    expect(ingest).toMatchObject({ tenant_id: 1, entity_type: 'graph', status: 'success' });
    expect(JSON.parse(ingest.metadata)).toMatchObject({ bundles: 9, findings: 32, clusters: 3 });
    const serialized = JSON.stringify(logs);
    expect(serialized).not.toContain('discord.com/api/webhooks');
    expect(serialized).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(serialized).not.toContain('ev:golekthreat-0001');
  });
});

describe('Graph tenant isolation', () => {
  let db;
  let tenantOne;
  let tenantTwoEditor;
  let tenantTwoViewer;

  beforeEach(async () => {
    db = createGraphFakeDb();
    tenantOne = makeApp(db, { tenantId: 1, roles: ['editor'] });
    tenantTwoEditor = makeApp(db, { tenantId: 2, roles: ['editor'] });
    tenantTwoViewer = makeApp(db, { tenantId: 2, roles: ['viewer'] });
    await ingestAll(tenantOne);
  });

  test('tenant 2 cannot see tenant 1 entities, clusters, summary or ingestions', async () => {
    const summary = await request(tenantTwoViewer).get('/api/graph/summary').expect(200);
    expect(summary.body.counts).toMatchObject({ entities: 0, edges: 0, findings: 0, clusters: 0 });
    expect(summary.body.ingestions).toMatchObject({ total: 0, last: null });

    const graph = await request(tenantTwoViewer).get('/api/graph').expect(200);
    expect(graph.body.nodes).toEqual([]);
    expect(graph.body.edges).toEqual([]);
    expect(graph.body.meta).toMatchObject({ total_entities: 0, total_findings: 0, matched_findings: 0 });

    const clusters = await request(tenantTwoViewer).get('/api/graph/clusters').expect(200);
    expect(clusters.body.total).toBe(0);
    expect(clusters.body.clusters).toEqual([]);

    await request(tenantTwoViewer).get(`/api/graph/entities/${GOLEK_REPO_FINDING_ID}`).expect(404);
    await request(tenantTwoViewer).get(`/api/graph/entities/${SHOP_ASSET_ID}`).expect(404);

    const oneClusters = await request(tenantOne).get('/api/graph/clusters').expect(200);
    const clusterId = oneClusters.body.clusters[0].id;
    await request(tenantTwoViewer).get(`/api/graph/clusters/${clusterId}`).expect(404);
    await request(tenantTwoViewer).get(`/api/graph?cluster=${clusterId}`).expect(200).expect(response => {
      expect(response.body.meta.matched_findings).toBe(0);
      expect(response.body.nodes).toEqual([]);
    });
  });

  test('ingesting for tenant 2 leaves tenant 1 untouched and isolates counters', async () => {
    const ingest = await request(tenantTwoEditor).post('/api/graph/ingest').send(fixtureBundle('golekthreat-campaign.v0.2.json')).expect(200);
    expect(ingest.body).toMatchObject({
      ok: true,
      sources: ['GolekThreat'],
      summary: {
        bundles: 1,
        findings: 2,
        findings_detail: { created: 2, updated: 0, unchanged: 0 },
        clusters: { total: 1, same_tool: 1, cross_tool: 0 }
      }
    });
    expect(ingest.body.clusters[0]).toMatchObject({ title: 'IOC 203.0.113.10', finding_count: 2, sources: ['GolekThreat'], kind: 'same_tool' });

    const twoSummary = await request(tenantTwoViewer).get('/api/graph/summary').expect(200);
    expect(twoSummary.body.counts).toMatchObject({ findings: 2, clusters: 1, cross_tool_clusters: 0, same_tool_clusters: 1 });
    expect(twoSummary.body.ingestions).toMatchObject({ total: 1 });
    expect(twoSummary.body.ingestions.last.source_tool).toBe('GolekThreat');

    const twoGraph = await request(tenantTwoViewer).get('/api/graph').expect(200);
    expect(twoGraph.body.meta.total_findings).toBe(2);
    expect(twoGraph.body.nodes.filter(node => node.type === 'finding')).toHaveLength(2);
    expect(twoGraph.body.nodes.every(node => node.sources.includes('GolekThreat'))).toBe(true);

    const oneSummary = await request(tenantOne).get('/api/graph/summary').expect(200);
    expect(oneSummary.body.counts).toMatchObject({ findings: 26, clusters: 3, cross_tool_clusters: 2, same_tool_clusters: 1 });
    expect(oneSummary.body.ingestions.total).toBe(1);

    const twoFindingId = engine.findingEntityId('GolekThreat', 'golekthreat:hunt:demo-extension-exfil');
    await request(tenantOne).get(`/api/graph/entities/${twoFindingId}`).expect(200);
    const both = db._entities(1).concat(db._entities(2));
    expect(both.every(row => row.tenant_id === 1 || row.tenant_id === 2)).toBe(true);
    expect(db._entities(2).length).toBeLessThan(30);
    expect(db._entities(1)).toHaveLength(104);
  });
});
