import {
  ALL_GRAPH_TYPES,
  DEFAULT_GRAPH_TYPES,
  canIngestGraph,
  computeGraphLayout,
  correlateGraph,
  describeIngestResult,
  fetchGraph,
  fetchGraphCluster,
  fetchGraphClusters,
  fetchGraphEntity,
  fetchGraphSummary,
  formatRisk,
  graphQueryParams,
  ingestGraphBundles,
  neighborIdsFor,
  nodeColor,
  nodeRadius,
  parseIngestInput,
  riskBadgeTone,
  riskBand,
  signalLabel,
  truncateLabel
} from './graphApi';

const EDITOR = { token: 'editor-token', user: { name: 'Editor', role: 'editor', roles: ['editor'] } };
const VIEWER = { token: 'viewer-token', user: { name: 'Viewer', role: 'viewer', roles: ['viewer'] } };
const SESSIONLESS = { token: 'token', user: { name: 'Unknown' } };

function jsonResponse(data, status = 200) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status, json: async () => data });
}

const NODES = [
  { id: 'finding_a', type: 'finding', label: 'Finding A', severity: 'critical', risk_score: 95, sources: ['KalaScan'] },
  { id: 'finding_b', type: 'finding', label: 'Finding B', severity: 'high', risk_score: 70, sources: ['GolekThreat'] },
  { id: 'asset_a', type: 'asset', label: 'acme/demo', risk_score: 95, sources: ['KalaScan', 'GolekThreat'] },
  { id: 'ioc_a', type: 'ioc', label: '203.0.113.10', risk_score: 95, sources: ['KalaScan'] },
  { id: 'evidence_a', type: 'evidence', label: 'evidence', risk_score: 95, sources: ['KalaScan'] }
];
const EDGES = [
  { id: 'e1', type: 'finding_asset', source: 'finding_a', target: 'asset_a', weight: 1 },
  { id: 'e2', type: 'finding_ioc', source: 'finding_a', target: 'ioc_a', weight: 1 },
  { id: 'e3', type: 'finding_evidence', source: 'finding_a', target: 'evidence_a', weight: 1 },
  { id: 'e4', type: 'finding_asset', source: 'finding_b', target: 'asset_a', weight: 1 }
];

describe('graphApi permission and parse helpers', () => {
  test('canIngestGraph follows the editor role and remains optimistic without role data', () => {
    expect(canIngestGraph(EDITOR)).toBe(true);
    expect(canIngestGraph(VIEWER)).toBe(false);
    expect(canIngestGraph(SESSIONLESS)).toBe(true);
    expect(canIngestGraph(null)).toBe(true);
  });

  test('parseIngestInput accepts the supported envelope shapes', () => {
    const finding = { schema_version: '0.2', id: 't:1', title: 'x', findings: undefined };
    const bundle = { schema_version: '0.2', generated_at: '2026-12-24T00:00:00Z', source: { tool: 'ToolA' }, findings: [finding], evidence: [], summary: {} };
    expect(parseIngestInput(JSON.stringify(bundle))).toEqual([bundle]);
    expect(parseIngestInput(JSON.stringify([bundle, bundle]))).toEqual([bundle, bundle]);
    expect(parseIngestInput(JSON.stringify({ bundle }))).toEqual([bundle]);
    expect(parseIngestInput(JSON.stringify({ bundles: [bundle] }))).toEqual([bundle]);
  });

  test('parseIngestInput rejects empty, malformed, non-bundle and oversized payloads', () => {
    expect(() => parseIngestInput('')).toThrow(/Paste a security-findings bundle/);
    expect(() => parseIngestInput('{nope')).toThrow(/Invalid JSON/);
    expect(() => parseIngestInput(JSON.stringify({ hello: 'world' }))).toThrow(/Expected a security-findings bundle/);
    expect(() => parseIngestInput(JSON.stringify({ bundles: [] }))).toThrow(/No bundles found/);
    expect(() => parseIngestInput(JSON.stringify(Array.from({ length: 21 }, () => ({}))))).toThrow(/At most 20 bundles/);
  });

  test('describeIngestResult summarizes counters for the feedback banner', () => {
    const text = describeIngestResult({
      sources: ['VulnBoard', 'ThreatDock'],
      summary: {
        bundles: 2,
        findings: 4,
        evidence: 4,
        entities: { created: 9, updated: 2 },
        clusters: { total: 1, cross_tool: 1 }
      }
    });
    expect(text).toBe('Ingested 2 bundles from VulnBoard, ThreatDock · 4 findings / 4 evidence records · stored 9 new and 2 updated entities · 1 cluster (1 cross-tool)');
  });

  test('graphQueryParams only includes active filters', () => {
    expect(graphQueryParams({})).toEqual({});
    expect(graphQueryParams({
      source: 'KalaScan',
      types: ['finding', 'asset'],
      search: 'webhook',
      cluster: 'cluster_1',
      min_risk: 70,
      limit: 50,
      include_evidence: false
    })).toEqual({
      source: 'KalaScan',
      type: 'finding,asset',
      search: 'webhook',
      cluster: 'cluster_1',
      min_risk: 70,
      include_evidence: 'false',
      limit: 50
    });
  });
});

describe('graphApi fetch wrappers', () => {
  afterEach(() => {
    delete global.fetch;
  });

  test('fetchGraph builds the query string and bearer header', async () => {
    global.fetch = jest.fn(() => jsonResponse({ nodes: [], edges: [], meta: {} }));
    await fetchGraph(EDITOR, { source: 'KalaScan', types: ['finding', 'asset'], search: 'webhook', limit: 25 });
    expect(global.fetch).toHaveBeenCalledTimes(1);
    const [url, init] = global.fetch.mock.calls[0];
    expect(url).toBe('/api/graph?source=KalaScan&type=finding%2Casset&search=webhook&limit=25');
    expect(init.headers.Authorization).toBe('Bearer editor-token');
    expect(init.method).toBe('GET');
  });

  test('entity and cluster fetches encode the path id', async () => {
    global.fetch = jest.fn(() => jsonResponse({}));
    await fetchGraphEntity(VIEWER, 'identifier_cve_abc:123');
    await fetchGraphCluster(VIEWER, 'cluster_abc');
    expect(global.fetch.mock.calls[0][0]).toBe('/api/graph/entities/identifier_cve_abc%3A123');
    expect(global.fetch.mock.calls[1][0]).toBe('/api/graph/clusters/cluster_abc');
  });

  test('cluster, summary and mutation wrappers use the expected verbs and bodies', async () => {
    global.fetch = jest.fn(() => jsonResponse({}));
    await fetchGraphSummary(EDITOR);
    await fetchGraphClusters(EDITOR, { source: 'KalaScan', kind: 'cross_tool', min_sources: 2, limit: 50 });
    await ingestGraphBundles(EDITOR, [{ schema_version: '0.2' }]);
    await correlateGraph(EDITOR);

    expect(global.fetch.mock.calls[0][0]).toBe('/api/graph/summary');
    expect(global.fetch.mock.calls[1][0]).toBe('/api/graph/clusters?source=KalaScan&kind=cross_tool&min_sources=2&limit=50');
    const [ingestUrl, ingestInit] = global.fetch.mock.calls[2];
    expect(ingestUrl).toBe('/api/graph/ingest');
    expect(ingestInit.method).toBe('POST');
    expect(ingestInit.headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(ingestInit.body)).toEqual({ bundles: [{ schema_version: '0.2' }] });
    const [correlateUrl, correlateInit] = global.fetch.mock.calls[3];
    expect(correlateUrl).toBe('/api/graph/correlate');
    expect(correlateInit.method).toBe('POST');
    expect(JSON.parse(correlateInit.body)).toEqual({});
  });

  test('surfaces API error messages', async () => {
    global.fetch = jest.fn(() => jsonResponse({ error: 'Invalid graph query', details: ['limit must be a positive integer'] }, 400));
    await expect(fetchGraph(EDITOR, { limit: 'abc' })).rejects.toThrow('Invalid graph query: limit must be a positive integer');
  });
});

describe('graph presentation helpers', () => {
  test('risk bands and badge tones follow the documented thresholds', () => {
    expect(riskBand(100)).toBe('critical');
    expect(riskBand(85)).toBe('critical');
    expect(riskBand(84.9)).toBe('high');
    expect(riskBand(70)).toBe('high');
    expect(riskBand(69.9)).toBe('medium');
    expect(riskBand(40)).toBe('medium');
    expect(riskBand(39.9)).toBe('low');
    expect(riskBadgeTone(90)).toBe('danger');
    expect(riskBadgeTone(75)).toBe('warning');
    expect(riskBadgeTone(50)).toBe('primary');
    expect(riskBadgeTone(10)).toBe('success');
    expect(formatRisk(88.5)).toBe(89);
    expect(formatRisk(null)).toBe(0);
  });

  test('node colours and radii distinguish findings by severity and types by palette', () => {
    expect(nodeColor({ type: 'finding', severity: 'critical' })).toBe('#ef4444');
    expect(nodeColor({ type: 'finding', severity: 'unknown' })).toBe('#94a3b8');
    expect(nodeColor({ type: 'ioc' })).toBe('#22d3ee');
    expect(nodeColor(null)).toBe('#94a3b8');
    expect(nodeRadius({ type: 'finding', risk_score: 100 })).toBeGreaterThan(nodeRadius({ type: 'finding', risk_score: 10 }));
    expect(nodeRadius({ type: 'evidence' })).toBe(4);
    expect(nodeRadius({ type: 'asset' })).toBe(5.5);
  });

  test('label and signal helpers stay safe for missing values', () => {
    expect(truncateLabel('abcdefghij', 5)).toBe('abcd…');
    expect(truncateLabel('abc', 5)).toBe('abc');
    expect(truncateLabel(null)).toBe('');
    expect(signalLabel({ type: 'asset', label: 'acme/demo' })).toBe('acme/demo');
    expect(signalLabel(null)).toBe('');
    expect(DEFAULT_GRAPH_TYPES).not.toContain('evidence');
    expect(ALL_GRAPH_TYPES).toContain('evidence');
  });

  test('neighborIdsFor collects the selected node and its direct neighbours', () => {
    expect(neighborIdsFor(null, EDGES)).toBeNull();
    expect([...neighborIdsFor('finding_a', EDGES)].sort()).toEqual(['asset_a', 'evidence_a', 'finding_a', 'ioc_a']);
  });
});

describe('computeGraphLayout', () => {
  test('returns an empty layout for no nodes', () => {
    const layout = computeGraphLayout([], []);
    expect(layout.positions.size).toBe(0);
    expect(layout.width).toBe(960);
    expect(layout.height).toBe(640);
  });

  test('places every node deterministically inside the viewBox', () => {
    const first = computeGraphLayout(NODES, EDGES, { width: 800, height: 500 });
    const reversed = computeGraphLayout([...NODES].reverse(), [...EDGES].reverse(), { width: 800, height: 500 });
    expect(first.positions.size).toBe(NODES.length);
    expect(reversed.positions.size).toBe(NODES.length);
    for (const node of NODES) {
      const point = first.positions.get(node.id);
      expect(Number.isFinite(point.x)).toBe(true);
      expect(Number.isFinite(point.y)).toBe(true);
      expect(point.x).toBeGreaterThanOrEqual(26);
      expect(point.x).toBeLessThanOrEqual(774);
      expect(point.y).toBeGreaterThanOrEqual(26);
      expect(point.y).toBeLessThanOrEqual(474);
      expect(point.node).toBe(node);
      expect(reversed.positions.get(node.id)).toEqual(point);
    }
    expect(computeGraphLayout(NODES, EDGES, { width: 800, height: 500 })).toEqual(first);
  });

  test('ignores edges that reference missing nodes or self loops', () => {
    const layout = computeGraphLayout(NODES, [
      ...EDGES,
      { id: 'missing', type: 'finding_asset', source: 'finding_a', target: 'nope', weight: 1 },
      { id: 'self', type: 'finding_asset', source: 'finding_a', target: 'finding_a', weight: 1 }
    ]);
    expect(layout.positions.size).toBe(NODES.length);
  });
});
