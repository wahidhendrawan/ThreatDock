import { render, screen, waitFor, within, fireEvent } from '@testing-library/react';
import SecurityGraphPage from './SecurityGraphPage';

const EDITOR = { token: 'editor-token', user: { name: 'Editor', role: 'editor', roles: ['editor'] } };
const VIEWER = { token: 'viewer-token', user: { name: 'Viewer', role: 'viewer', roles: ['viewer'] } };

const SUMMARY = {
  schema_version: '0.2',
  generated_at: '2026-12-24T09:00:00Z',
  counts: {
    entities: 9,
    edges: 4,
    findings: 2,
    by_type: { finding: 2, asset: 2, identifier: 1, ioc: 1, technique: 1, evidence: 2 },
    by_edge_type: { finding_asset: 2, finding_identifier: 1, finding_ioc: 1, finding_technique: 1, finding_evidence: 2, evidence_asset: 2, evidence_related: 0 },
    clusters: 2,
    cross_tool_clusters: 1,
    same_tool_clusters: 1,
    findings_clustered: 2,
    findings_unclustered: 0
  },
  findings: {
    total: 2,
    by_severity: { info: 0, low: 0, medium: 0, high: 1, critical: 1 },
    by_status: { open: 1, triaged: 0, in_progress: 1, resolved: 0, accepted: 0, false_positive: 0 },
    by_category: { audit: 0, configuration: 0, vulnerability: 0, malware: 2, secret: 0, supply_chain: 0, alert: 0, other: 0 },
    by_schema_version: { '0.1': 0, '0.2': 2 },
    by_source: [
      { tool: 'GolekThreat', findings: 1, critical: 1, high: 0, medium: 0, low: 0, info: 0, risk_max: 100, entities: 4, clusters: 1 },
      { tool: 'KalaScan', findings: 1, critical: 1, high: 0, medium: 0, low: 0, info: 0, risk_max: 88, entities: 4, clusters: 1 }
    ],
    risk: { average: 94, max: 100, high_risk: 2, bands: { critical: 1, high: 1, medium: 0, low: 0 } }
  },
  sources: [],
  clusters: { total: 2, cross_tool: 1, same_tool: 1, by_source: {}, risk: { average: 90, max: 100 }, top: [] },
  top_findings: [],
  available: {
    sources: [{ tool: 'KalaScan', findings: 1 }, { tool: 'GolekThreat', findings: 1 }],
    types: ['finding', 'asset', 'identifier', 'ioc', 'technique', 'evidence'],
    identifier_kinds: ['ghsa'],
    ioc_kinds: ['ip']
  },
  ingestions: { total: 1, last: { id: 1, source_tool: 'multi-source', findings_count: 2 }, recent: [] },
  limits: {}
};

const NODES = [
  {
    id: 'finding_golek', type: 'finding', kind: 'malware', label: 'Malicious npm package exfiltrating secrets to Discord webhook',
    severity: 'critical', risk_score: 100, risk_band: 'critical', sources: ['GolekThreat'], schema_version: '0.2', cluster_id: 'cluster_repo',
    first_seen: '2026-12-23T18:00:00Z', last_seen: '2026-12-24T02:00:00Z',
    meta: { original_id: 'golekthreat:hunt:demo-extension-exfil', source_tool: 'GolekThreat' }
  },
  {
    id: 'asset_repo', type: 'asset', kind: 'repository', label: 'acme/demo-extension', severity: null, risk_score: 100, risk_band: 'critical',
    sources: ['GolekThreat', 'KalaScan'], cluster_id: null,
    meta: { asset_type: 'repository', asset_id: 'https://github.com/acme/demo-extension.git' }
  },
  {
    id: 'ioc_ip', type: 'ioc', kind: 'ip', label: '203.0.113.10', severity: null, risk_score: 100, risk_band: 'critical', sources: ['GolekThreat', 'KalaScan'],
    meta: { ioc_kind: 'ip', value: '203.0.113.10', host: '203.0.113.10' }
  },
  {
    id: 'evidence_1', type: 'evidence', kind: 'artifact', label: 'Hunt artifact: install.js reads process.env and posts it to a Discord webhook',
    severity: null, risk_score: 100, risk_band: 'critical', sources: ['GolekThreat'], meta: { evidence_kind: 'artifact', source_tool: 'GolekThreat' }
  }
];

const EDGES = [
  { id: 'e1', type: 'finding_asset', source: 'finding_golek', target: 'asset_repo', label: 'on_asset', weight: 1 },
  { id: 'e2', type: 'finding_ioc', source: 'finding_golek', target: 'ioc_ip', label: 'ip', weight: 1 },
  { id: 'e3', type: 'finding_evidence', source: 'finding_golek', target: 'evidence_1', label: 'supported_by', weight: 1 }
];

const GRAPH = {
  generated_at: '2026-12-24T09:00:00Z',
  nodes: NODES,
  edges: EDGES,
  meta: {
    total_entities: 9, total_edges: 4, total_findings: 2, matched_findings: 2, included_findings: 2,
    nodes: 4, edges: 3, truncated: false, truncated_nodes: false, truncated_edges: false,
    node_limit: 260, edge_limit: 1600, available: SUMMARY.available
  },
  filters: {}
};

const CLUSTERS = [
  {
    id: 'cluster_repo', cluster_key: 'asset:https://github.com/acme/demo-extension.git', title: 'acme/demo-extension', kind: 'cross_tool', cross_tool: true,
    severity: 'critical', risk_score: 100, risk_band: 'critical',
    risk_breakdown: { member_max_risk: 95, corroboration_bonus: 5, distinct_sources: 2, score: 100 },
    sources: ['GolekThreat', 'KalaScan'], finding_count: 2,
    findings_preview: [
      { entity_id: 'finding_golek', title: 'Malicious npm package exfiltrating secrets to Discord webhook', severity: 'critical', source_tool: 'GolekThreat', status: 'in_progress', risk_score: 100 },
      { entity_id: 'finding_kala', title: 'Discord Webhook', severity: 'critical', source_tool: 'KalaScan', status: 'open', risk_score: 88 }
    ],
    counts: { assets: 2, identifiers: 1, iocs: 1, techniques: 1, evidence: 2, duplicate_groups: 1 },
    signals: [
      { type: 'asset', kind: null, key: 'asset::asset_repo', node_id: 'asset_repo', label: 'asset acme/demo-extension', value: 'https://github.com/acme/demo-extension.git', count: 2, sources: ['GolekThreat', 'KalaScan'] },
      { type: 'ioc', kind: 'ip', key: 'ioc:ip:ioc_ip', node_id: 'ioc_ip', label: 'IOC ip: 203.0.113.10', value: '203.0.113.10', count: 2, sources: ['GolekThreat', 'KalaScan'] }
    ],
    duplicate_groups: [
      { key: 'identifier|ghsa|ghsa-2026-abcd-efgh|asset|asset_repo', kind: 'shared_identifier', asset_id: 'asset_repo', asset_label: 'acme/demo-extension', identifier_kind: 'ghsa', identifier: 'GHSA-2026-abcd-efgh', title: null, finding_ids: ['finding_golek', 'finding_kala'], finding_count: 2, sources: ['GolekThreat', 'KalaScan'] }
    ],
    first_seen: '2026-12-23T18:00:00Z', last_seen: '2026-12-24T02:00:00Z', updated_at: '2026-12-24T09:00:00Z'
  },
  {
    id: 'cluster_shop', cluster_key: 'asset:https://shop.acme.example', title: 'acme/shop', kind: 'same_tool', cross_tool: false,
    severity: 'high', risk_score: 70, risk_band: 'high', risk_breakdown: { member_max_risk: 70, corroboration_bonus: 0, distinct_sources: 1, score: 70 },
    sources: ['VulnBoard'], finding_count: 1, findings_preview: [], counts: { assets: 1, identifiers: 1, iocs: 0, techniques: 0, evidence: 1, duplicate_groups: 0 },
    signals: [], duplicate_groups: [], first_seen: '2026-12-20T09:00:00Z', last_seen: '2026-12-24T08:15:00Z', updated_at: '2026-12-24T09:00:00Z'
  }
];

const CLUSTER_FINDINGS = [
  {
    entity_id: 'finding_golek', original_id: 'golekthreat:hunt:demo-extension-exfil', title: 'Malicious npm package exfiltrating secrets to Discord webhook',
    severity: 'critical', status: 'in_progress', source_tool: 'GolekThreat', risk_score: 100, techniques: ['T1567.004', 'T1105'], iocs: ['203.0.113.10']
  },
  {
    entity_id: 'finding_kala', original_id: 'kalascan:discord-webhook:877f64bee08e', title: 'Discord Webhook',
    severity: 'critical', status: 'open', source_tool: 'KalaScan', risk_score: 88, techniques: ['T1567.004'], iocs: ['203.0.113.10']
  }
];

const CLUSTER_DETAIL = {
  ...CLUSTERS[0],
  findings: CLUSTER_FINDINGS,
  finding_count: 2,
  entities: [
    { id: 'asset_repo', type: 'asset', kind: 'repository', label: 'acme/demo-extension', risk_score: 100, sources: ['GolekThreat', 'KalaScan'] },
    { id: 'ioc_ip', type: 'ioc', kind: 'ip', label: '203.0.113.10', risk_score: 100, sources: ['GolekThreat', 'KalaScan'] }
  ],
  generated_at: '2026-12-24T09:00:00Z'
};

const ENTITY_DETAIL = {
  generated_at: '2026-12-24T09:00:00Z',
  entity: {
    id: 'finding_golek', type: 'finding', kind: 'malware', label: 'Malicious npm package exfiltrating secrets to Discord webhook',
    severity: 'critical', risk_score: 100, risk_band: 'critical', sources: ['GolekThreat'], schema_version: '0.2',
    first_seen: '2026-12-23T18:00:00Z', last_seen: '2026-12-24T02:00:00Z', risk_breakdown: { score: 100 },
    properties: { id: 'golekthreat:hunt:demo-extension-exfil' }
  },
  neighbors: [
    {
      id: 'asset_repo', type: 'asset', kind: 'repository', label: 'acme/demo-extension', severity: null, risk_score: 100, risk_band: 'critical',
      sources: ['GolekThreat', 'KalaScan'], edge: { id: 'e1', type: 'finding_asset', label: 'on_asset', direction: 'out' },
      meta: { asset_type: 'repository', asset_id: 'https://github.com/acme/demo-extension.git' }
    },
    {
      id: 'evidence_1', type: 'evidence', kind: 'artifact', label: 'Hunt artifact: install.js reads process.env', severity: null, risk_score: 100, risk_band: 'critical',
      sources: ['GolekThreat'], edge: { id: 'e3', type: 'finding_evidence', label: 'supported_by', direction: 'out' },
      meta: { evidence_kind: 'artifact', source_tool: 'GolekThreat' }
    }
  ],
  clusters: [
    { id: 'cluster_repo', title: 'acme/demo-extension', cross_tool: true, risk_score: 100, risk_band: 'critical', sources: ['GolekThreat', 'KalaScan'], finding_count: 2 }
  ],
  finding: {
    schema_version: '0.2',
    id: 'golekthreat:hunt:demo-extension-exfil',
    source: { tool: 'GolekThreat', version: '0.7.0' },
    title: 'Malicious npm package exfiltrating secrets to Discord webhook',
    description: 'Hunt results show the demo-extension install script reading process.env and posting it to a Discord webhook.',
    severity: 'critical',
    status: 'in_progress',
    category: 'malware',
    priority: 'p1',
    created_at: '2026-12-23T18:00:00Z',
    asset: { type: 'repository', id: 'https://github.com/acme/demo-extension.git', name: 'acme/demo-extension' },
    identifiers: { ghsa: ['GHSA-2026-abcd-efgh'], advisory: ['GOLEK-2026-0001'] },
    evidence: ['ev:golekthreat-0001'],
    references: ['https://attack.mitre.org/techniques/T1567/004/'],
    tags: ['supply-chain', 'c2'],
    attributes: {
      campaign: 'demo-extension-exfil',
      iocs: [{ kind: 'ip', value: '203.0.113.10', host: '203.0.113.10' }],
      ttp: { techniques: [{ id: 'T1567.004', name: 'Exfiltration Over Webhook' }] }
    }
  },
  findings: [],
  evidence: [
    {
      entity_id: 'evidence_1', id: 'ev:golekthreat-0001', kind: 'artifact', source_tool: 'GolekThreat', collected_at: '2026-12-23T18:00:00Z',
      summary: 'Hunt artifact: install.js reads process.env and posts it to a Discord webhook',
      content: 'const WEBHOOK = "https://discord.com/api/webhooks/123456789012345678/demo";\nconst C2 = "http://203.0.113.10:8080/beacon";',
      asset: { type: 'file', id: 'install.js', location: 'install.js:3' }, reference: 'install.js:3', hash: 'sha256:abc123'
    }
  ],
  stats: { neighbors: 2, findings: 0, evidence: 1, clusters: 1 }
};

const INGEST_RESULT = {
  ok: true,
  ingestion_id: 2,
  sources: ['VulnBoard'],
  schema_versions: ['0.2'],
  summary: {
    bundles: 1,
    findings: 2,
    evidence: 2,
    entities: { created: 8, updated: 0, unchanged: 0, risk_updated: 0 },
    findings_detail: { created: 2, updated: 0, unchanged: 0 },
    edges: { created: 6, updated: 0, unchanged: 0 },
    clusters: { total: 1, cross_tool: 0, same_tool: 1 }
  },
  results: [],
  clusters: []
};

const CORRELATE_RESULT = {
  ok: true,
  correlated_at: '2026-12-24T09:05:00Z',
  findings: 2,
  entities_updated: 0,
  clusters: { total: 2, cross_tool: 1, same_tool: 1 },
  clusters_list: CLUSTERS
};

function jsonResponse(data, status = 200) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status, json: async () => data });
}

function installFetch(options = {}) {
  const calls = [];
  global.fetch = jest.fn((url, init = {}) => {
    calls.push({ url, init });
    const method = (init.method || 'GET').toUpperCase();
    if (url === '/api/graph/summary') {
      if (options.summaryError) return jsonResponse({ error: 'Summary unavailable' }, 500);
      return jsonResponse(SUMMARY);
    }
    if (url.startsWith('/api/graph/clusters/')) return jsonResponse(CLUSTER_DETAIL);
    if (url.startsWith('/api/graph/clusters')) return jsonResponse({ clusters: CLUSTERS, total: CLUSTERS.length });
    if (url.startsWith('/api/graph/entities/')) return jsonResponse(ENTITY_DETAIL);
    if (url.startsWith('/api/graph/ingest') && method === 'POST') {
      if (options.ingestError) {
        return jsonResponse({ error: 'Bundle validation failed', details: [{ bundle: 0, errors: ['$.summary.total: summary.total is 9 but the bundle has 2 findings'] }] }, 400);
      }
      return jsonResponse(INGEST_RESULT);
    }
    if (url.startsWith('/api/graph/correlate') && method === 'POST') {
      if (options.correlateError) return jsonResponse({ error: 'Correlate failed' }, 500);
      return jsonResponse(CORRELATE_RESULT);
    }
    if (url.startsWith('/api/graph')) {
      if (options.graphError) return jsonResponse({ error: 'Graph backend unavailable' }, 500);
      return jsonResponse(options.graph || GRAPH);
    }
    throw new Error(`Unexpected fetch ${url}`);
  });
  return calls;
}

function renderPage(authData = EDITOR) {
  return render(<SecurityGraphPage authData={authData} />);
}

async function waitForGraph() {
  await waitFor(() => expect(screen.getByTestId('security-graph-canvas')).toBeInTheDocument());
}

afterEach(() => {
  delete global.fetch;
});

describe('SecurityGraphPage overview and exploration', () => {
  test('renders summary metrics, risk overview, graph and cluster list', async () => {
    installFetch();
    renderPage();

    expect(screen.getByRole('heading', { name: 'Unified Security Graph' })).toBeInTheDocument();
    const metrics = await screen.findByLabelText('Graph summary metrics');
    const statCard = label => within(within(metrics).getByText(label).closest('.graph-stat-card'));
    expect(statCard('Findings').getByText('2')).toBeInTheDocument();
    expect(statCard('ATT&CK techniques').getByText('1')).toBeInTheDocument();
    expect(statCard('Correlation clusters').getByText('2')).toBeInTheDocument();
    expect(statCard('High-risk findings').getByText('2')).toBeInTheDocument();
    expect(screen.getByText('KalaScan · 1')).toBeInTheDocument();
    expect(screen.getByText('GolekThreat · 1')).toBeInTheDocument();
    expect(screen.getByText('2 clustered · 0 unclustered findings')).toBeInTheDocument();

    await waitForGraph();
    expect(screen.getByTestId('graph-node-finding_golek')).toBeInTheDocument();
    expect(screen.getByTestId('graph-node-asset_repo')).toBeInTheDocument();
    expect(await screen.findByTestId('cluster-card-cluster_repo')).toBeInTheDocument();
    expect(screen.getByTestId('cluster-card-cluster_shop')).toBeInTheDocument();
    expect(screen.getByText('Select a node')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Correlation Clusters/ })).toBeInTheDocument();
  });

  test('clicking a finding node loads its detail with evidence, identifiers and clusters', async () => {
    const calls = installFetch();
    renderPage();
    await waitForGraph();

    fireEvent.click(screen.getByTestId('graph-node-finding_golek'));

    const detail = await screen.findByTestId('entity-detail');
    expect(within(detail).getByTestId('entity-detail-title')).toHaveTextContent('Malicious npm package exfiltrating secrets to Discord webhook');
    expect(within(detail).getAllByText('golekthreat:hunt:demo-extension-exfil').length).toBeGreaterThan(0);
    expect(within(detail).getByText(/GHSA-2026-abcd-efgh/)).toBeInTheDocument();
    expect(within(detail).getByTestId('evidence-content')).toHaveTextContent('discord.com/api/webhooks');
    expect(within(detail).getByText('Hunt results show the demo-extension install script reading process.env and posting it to a Discord webhook.')).toBeInTheDocument();
    expect(within(detail).getByTestId('entity-cluster-cluster_repo')).toBeInTheDocument();
    expect(within(detail).getByTestId('neighbor-asset_repo')).toBeInTheDocument();
    expect(calls.some(call => call.url === '/api/graph/entities/finding_golek')).toBe(true);

    // Selecting a neighbour reuses the detail panel.
    fireEvent.click(within(detail).getByTestId('neighbor-asset_repo'));
    await waitFor(() => expect(calls.some(call => call.url === '/api/graph/entities/asset_repo')).toBe(true));
    await screen.findByTestId('entity-detail');

    // Clearing the selection returns to the empty state.
    fireEvent.click(screen.getByLabelText('Clear entity selection'));
    expect(await screen.findByText('Select a node')).toBeInTheDocument();
  });

  test('selecting a correlation cluster focuses the graph and shows signals, duplicates and members', async () => {
    const calls = installFetch();
    renderPage();
    await waitForGraph();
    const card = await screen.findByTestId('cluster-card-cluster_repo');

    fireEvent.click(card);

    const detail = await screen.findByTestId('cluster-detail');
    expect(within(detail).getByRole('heading', { name: 'acme/demo-extension' })).toBeInTheDocument();
    expect(within(detail).getByTestId('duplicate-group')).toBeInTheDocument();
    expect(within(detail).getByText('GHSA-2026-abcd-efgh')).toBeInTheDocument();
    expect(within(detail).getByText('cross-tool')).toBeInTheDocument();
    expect(within(detail).getByTestId('cluster-finding-finding_golek')).toBeInTheDocument();
    expect(within(detail).getByTestId('cluster-entity-asset_repo')).toBeInTheDocument();
    expect(within(detail).getAllByText(/Correlation signals/).length).toBeGreaterThan(0);

    await waitFor(() => expect(calls.some(call => call.url.includes('cluster=cluster_repo'))).toBe(true));
    expect(screen.getByText('cluster: acme/demo-extension')).toBeInTheDocument();
    expect(calls.some(call => call.url === '/api/graph/clusters/cluster_repo')).toBe(true);

    fireEvent.click(screen.getByLabelText('Remove cluster filter'));
    await waitFor(() => expect(screen.queryByText('cluster: acme/demo-extension')).not.toBeInTheDocument());
    await waitFor(() => expect(calls[calls.length - 1].url).not.toContain('cluster=cluster_repo'));
  });
});

describe('SecurityGraphPage filters', () => {
  test('source, entity type and search filters query the API and can be reset', async () => {
    const calls = installFetch();
    renderPage();
    await waitForGraph();

    fireEvent.change(screen.getByLabelText('Source filter'), { target: { value: 'KalaScan' } });
    await waitFor(() => expect(calls.some(call => call.url.includes('source=KalaScan'))).toBe(true));
    expect(screen.getByText('source: KalaScan')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Evidence' }));
    await waitFor(() => expect(calls.some(call => call.url.includes('type=finding%2Casset%2Cidentifier%2Cioc%2Ctechnique%2Cevidence'))).toBe(true));

    fireEvent.change(screen.getByLabelText('Search graph'), { target: { value: 'webhook' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply search' }));
    await waitFor(() => expect(calls.some(call => call.url.includes('search=webhook') && call.url.includes('source=KalaScan'))).toBe(true));
    expect(screen.getByText('search: webhook')).toBeInTheDocument();

    const countBeforeReset = calls.length;
    fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
    await waitFor(() => expect(calls.length).toBeGreaterThan(countBeforeReset));
    await waitFor(() => {
      const lastGraphCall = [...calls].reverse().find(call => call.url.startsWith('/api/graph'));
      expect(lastGraphCall.url).toBe('/api/graph?type=finding%2Casset%2Cidentifier%2Cioc%2Ctechnique');
    });
    expect(screen.queryByText('source: KalaScan')).not.toBeInTheDocument();
    expect(screen.queryByText('search: webhook')).not.toBeInTheDocument();
  });

  test('shows a warning when the subgraph is truncated', async () => {
    installFetch({
      graph: {
        ...GRAPH,
        meta: { ...GRAPH.meta, truncated: true, truncated_nodes: true, node_limit: 12 }
      }
    });
    renderPage();
    await waitForGraph();
    expect(screen.getByText(/subgraph was truncated to 12 nodes/)).toBeInTheDocument();
  });

  test('renders API failures without crashing', async () => {
    installFetch({ graphError: true });
    renderPage();
    expect(await screen.findByText('Graph backend unavailable')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Graph' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Unified Security Graph' })).toBeInTheDocument();
  });
});

describe('SecurityGraphPage ingest and correlation', () => {
  test('editor can open the ingest panel and validate pasted JSON before submitting', async () => {
    const calls = installFetch();
    renderPage();
    await waitForGraph();

    fireEvent.click(screen.getByRole('button', { name: 'Ingest bundle' }));
    expect(screen.getByTestId('ingest-panel')).toBeInTheDocument();
    const textarea = screen.getByLabelText('Bundle JSON');

    fireEvent.change(textarea, { target: { value: '{not-json' } });
    fireEvent.click(screen.getByRole('button', { name: 'Ingest bundles' }));
    expect(await screen.findByText(/Invalid JSON/)).toBeInTheDocument();
    expect(calls.some(call => call.url === '/api/graph/ingest')).toBe(false);

    const bundle = {
      schema_version: '0.2',
      generated_at: '2026-12-24T09:00:00Z',
      source: { tool: 'VulnBoard' },
      findings: [],
      evidence: [],
      summary: {}
    };
    fireEvent.change(textarea, { target: { value: JSON.stringify(bundle) } });
    fireEvent.click(screen.getByRole('button', { name: 'Ingest bundles' }));

    await waitFor(() => expect(calls.some(call => call.url === '/api/graph/ingest' && call.init.method === 'POST')).toBe(true));
    const ingestCall = calls.find(call => call.url === '/api/graph/ingest');
    expect(JSON.parse(ingestCall.init.body)).toEqual({ bundles: [bundle] });
    expect(await screen.findByText(/Ingested 1 bundle from VulnBoard/)).toBeInTheDocument();
    await waitFor(() => expect(calls.filter(call => call.url === '/api/graph/summary').length).toBeGreaterThanOrEqual(2));
  });

  test('displays bundle validation errors returned by the API', async () => {
    const calls = installFetch({ ingestError: true });
    renderPage();
    await waitForGraph();
    fireEvent.click(screen.getByRole('button', { name: 'Ingest bundle' }));
    const bundle = {
      schema_version: '0.2',
      generated_at: '2026-12-24T09:00:00Z',
      source: { tool: 'VulnBoard' },
      findings: [],
      evidence: [],
      summary: {}
    };
    fireEvent.change(screen.getByLabelText('Bundle JSON'), { target: { value: JSON.stringify(bundle) } });
    fireEvent.click(screen.getByRole('button', { name: 'Ingest bundles' }));
    expect(await screen.findByText(/Bundle validation failed/)).toBeInTheDocument();
    expect(screen.getByTestId('ingest-panel')).toBeInTheDocument();
    expect(calls.some(call => call.url === '/api/graph/ingest')).toBe(true);
  });

  test('editor can recompute correlation clusters', async () => {
    const calls = installFetch();
    renderPage();
    await waitForGraph();
    fireEvent.click(screen.getByRole('button', { name: 'Recompute clusters' }));
    expect(await screen.findByText(/Recomputed 2 cluster\(s\) \(1 cross-tool\) across 2 findings/)).toBeInTheDocument();
    expect(calls.some(call => call.url === '/api/graph/correlate' && call.init.method === 'POST')).toBe(true);
    await waitFor(() => expect(calls.filter(call => call.url.startsWith('/api/graph/clusters?')).length).toBeGreaterThanOrEqual(2));
  });

  test('viewer sessions are read-only but can explore the graph', async () => {
    installFetch();
    renderPage(VIEWER);
    await waitForGraph();
    expect(screen.getByText(/Read-only session/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Ingest bundle' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Recompute clusters' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('graph-node-finding_golek'));
    expect(await screen.findByTestId('entity-detail')).toBeInTheDocument();
  });
});
