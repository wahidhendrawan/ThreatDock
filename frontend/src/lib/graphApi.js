/**
 * Client helpers, pure layout/colour utilities and payload builders for the
 * Security Graph workspace. The API contract is documented in
 * docs/SECURITY_GRAPH.md.
 */

import {
  apiFetch,
  buildQueryString,
  canEditAlerts,
  formatDateTime,
  formatNumber,
  pluralize
} from './triageApi';

export const GRAPH_ENTITY_TYPES = [
  { id: 'finding', label: 'Findings', singular: 'Finding' },
  { id: 'asset', label: 'Assets', singular: 'Asset' },
  { id: 'identifier', label: 'Identifiers', singular: 'Identifier' },
  { id: 'ioc', label: 'IOCs', singular: 'IOC' },
  { id: 'technique', label: 'ATT&CK', singular: 'ATT&CK technique' },
  { id: 'evidence', label: 'Evidence', singular: 'Evidence' }
];

export const GRAPH_TYPE_LABELS = Object.fromEntries(GRAPH_ENTITY_TYPES.map(type => [type.id, type.label]));
export const GRAPH_TYPE_SINGULAR = Object.fromEntries(GRAPH_ENTITY_TYPES.map(type => [type.id, type.singular]));
export const DEFAULT_GRAPH_TYPES = ['finding', 'asset', 'identifier', 'ioc', 'technique'];
export const ALL_GRAPH_TYPES = GRAPH_ENTITY_TYPES.map(type => type.id);
export const MAX_INGEST_BUNDLES = 20;
export const DEFAULT_GRAPH_LIMIT = 260;

export const SEVERITY_COLORS = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#3b82f6',
  low: '#10b981',
  info: '#94a3b8'
};

export const TYPE_COLORS = {
  finding: '#3b82f6',
  asset: '#a78bfa',
  identifier: '#fbbf24',
  ioc: '#22d3ee',
  technique: '#f472b6',
  evidence: '#94a3b8'
};

export const RISK_BAND_COLORS = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#3b82f6',
  low: '#10b981'
};

export const RISK_BAND_ORDER = ['critical', 'high', 'medium', 'low'];

const TYPE_ORDER = { finding: 0, asset: 1, identifier: 2, ioc: 3, technique: 4, evidence: 5 };
const TYPE_RING = { finding: 0.38, asset: 0.62, identifier: 0.82, ioc: 0.7, technique: 0.9, evidence: 0.98 };
const LABEL_TYPES = new Set(['finding', 'asset', 'identifier', 'ioc', 'technique']);

/** Whether the session may ingest bundles and recompute clusters. */
export function canIngestGraph(authData) {
  return canEditAlerts(authData);
}

// ── API wrappers ───────────────────────────────────────────────────────────

export function fetchGraphSummary(authData) {
  return apiFetch('/api/graph/summary', { authData });
}

export function graphQueryParams(filters = {}) {
  const params = {};
  if (filters.source) params.source = filters.source;
  const types = Array.isArray(filters.types) ? filters.types.filter(Boolean) : [];
  if (types.length) params.type = [...new Set(types)].join(',');
  if (filters.search) params.search = filters.search;
  if (filters.cluster) params.cluster = filters.cluster;
  if (filters.min_risk !== undefined && filters.min_risk !== null && filters.min_risk !== '') params.min_risk = filters.min_risk;
  if (filters.include_evidence === false) params.include_evidence = 'false';
  if (filters.limit) params.limit = filters.limit;
  return params;
}

export function fetchGraph(authData, filters = {}) {
  return apiFetch(`/api/graph${buildQueryString(graphQueryParams(filters))}`, { authData });
}

export function fetchGraphEntity(authData, id) {
  return apiFetch(`/api/graph/entities/${encodeURIComponent(id)}`, { authData });
}

export function fetchGraphClusters(authData, filters = {}) {
  const params = {};
  if (filters.source) params.source = filters.source;
  if (filters.kind) params.kind = filters.kind;
  if (filters.search) params.search = filters.search;
  if (filters.min_sources) params.min_sources = filters.min_sources;
  if (filters.min_risk !== undefined && filters.min_risk !== null && filters.min_risk !== '') params.min_risk = filters.min_risk;
  if (filters.limit) params.limit = filters.limit;
  return apiFetch(`/api/graph/clusters${buildQueryString(params)}`, { authData });
}

export function fetchGraphCluster(authData, id) {
  return apiFetch(`/api/graph/clusters/${encodeURIComponent(id)}`, { authData });
}

export function ingestGraphBundles(authData, bundles) {
  return apiFetch('/api/graph/ingest', { authData, method: 'POST', body: { bundles } });
}

export function correlateGraph(authData) {
  return apiFetch('/api/graph/correlate', { authData, method: 'POST', body: {} });
}

// ── Ingest payload parsing ─────────────────────────────────────────────────

/**
 * Parse the textarea / uploaded file content into an array of bundles.
 * Accepts one bundle, an array of bundles, { bundle }, or { bundles }.
 */
export function parseIngestInput(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) throw new Error('Paste a security-findings bundle or upload a JSON file first.');
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error) {
    throw new Error(`Invalid JSON: ${error.message}`);
  }
  let bundles;
  if (Array.isArray(parsed)) bundles = parsed;
  else if (parsed && typeof parsed === 'object' && Array.isArray(parsed.bundles)) bundles = parsed.bundles;
  else if (parsed && typeof parsed === 'object' && parsed.bundle && typeof parsed.bundle === 'object') bundles = [parsed.bundle];
  else if (parsed && typeof parsed === 'object' && parsed.schema_version && Array.isArray(parsed.findings)) bundles = [parsed];
  else throw new Error('Expected a security-findings bundle, an array of bundles, or { "bundles": [...] }.');

  if (!bundles.length) throw new Error('No bundles found in the payload.');
  if (bundles.length > MAX_INGEST_BUNDLES) {
    throw new Error(`At most ${MAX_INGEST_BUNDLES} bundles can be ingested in one request.`);
  }
  return bundles;
}

/** Summarize an ingest response for the feedback banner. */
export function describeIngestResult(result) {
  const summary = result?.summary || {};
  const sources = Array.isArray(result?.sources) ? result.sources : [];
  const clusters = summary.clusters?.total ?? 0;
  const crossTool = summary.clusters?.cross_tool ?? 0;
  return [
    `Ingested ${pluralize(summary.bundles ?? 0, 'bundle')} from ${sources.length ? sources.join(', ') : 'unknown sources'}`,
    `${pluralize(summary.findings ?? 0, 'finding')} / ${pluralize(summary.evidence ?? 0, 'evidence record')}`,
    `stored ${summary.entities?.created ?? 0} new and ${summary.entities?.updated ?? 0} updated entities`,
    `${pluralize(clusters, 'cluster')} (${crossTool} cross-tool)`
  ].join(' · ');
}

// ── Presentation helpers ───────────────────────────────────────────────────

export function truncateLabel(value, max = 22) {
  const text = String(value ?? '');
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

export function riskBand(score) {
  const numeric = Number(score) || 0;
  if (numeric >= 85) return 'critical';
  if (numeric >= 70) return 'high';
  if (numeric >= 40) return 'medium';
  return 'low';
}

export function riskTone(score) {
  return riskBand(score);
}

/** Map a risk score to a TriageUi Badge tone. */
export function riskBadgeTone(score) {
  switch (riskBand(score)) {
    case 'critical': return 'danger';
    case 'high': return 'warning';
    case 'medium': return 'primary';
    case 'low': return 'success';
    default: return 'muted';
  }
}

export function formatRisk(score) {
  return Math.round(Number(score) || 0);
}

export function nodeColor(node) {
  if (!node) return '#94a3b8';
  if (node.type === 'finding') return SEVERITY_COLORS[node.severity] || SEVERITY_COLORS.info;
  return TYPE_COLORS[node.type] || '#94a3b8';
}

export function nodeRadius(node) {
  if (!node) return 5;
  if (node.type === 'finding') return 7 + Math.min(8, (Number(node.risk_score) || 0) / 12);
  if (node.type === 'evidence') return 4;
  return 5.5;
}

export function typeLabel(type) {
  return GRAPH_TYPE_LABELS[type] || type || 'Entity';
}

export function typeSingular(type) {
  return GRAPH_TYPE_SINGULAR[type] || type || 'Entity';
}

export function formatTimestamp(value) {
  if (!value) return '—';
  return formatDateTime(value);
}

export function formatCount(value) {
  return formatNumber(value);
}

/** Short label for a signal chip in the cluster panels. */
export function signalLabel(signal) {
  if (!signal || typeof signal !== 'object') return '';
  const label = signal.label || signal.value || signal.key || '';
  return String(label);
}

export { LABEL_TYPES };

// ── Deterministic SVG layout ───────────────────────────────────────────────

function round2(value) {
  return Math.round(value * 100) / 100;
}

/**
 * Deterministic force-directed layout for an SVG graph.
 *
 * The layout seeds nodes on typed rings, runs a bounded number of repulsion /
 * spring / gravity iterations and clamps every point inside the viewBox.
 * Sorting by id keeps the result stable across renders and tests; no canvas or
 * heavy graph dependency is required.
 */
export function computeGraphLayout(nodes, edges, options = {}) {
  const width = options.width || 960;
  const height = options.height || 640;
  const iterations = options.iterations || 150;
  const springLength = options.springLength || 104;
  const repulsion = options.repulsion || 7600;
  const springK = options.springK || 0.032;
  const gravity = options.gravity || 0.012;
  const damping = 0.8;

  const list = [...(nodes || [])].sort((left, right) => String(left.id).localeCompare(String(right.id)));
  const positions = new Map();
  if (list.length === 0) return { width, height, positions };

  const centerX = width / 2;
  const centerY = height / 2;
  const maxRadius = Math.min(width, height) * 0.4;
  const sorted = [...list].sort((left, right) => (
    (TYPE_ORDER[left.type] ?? 9) - (TYPE_ORDER[right.type] ?? 9)
    || (Number(right.risk_score) || 0) - (Number(left.risk_score) || 0)
    || String(left.id).localeCompare(String(right.id))
  ));

  sorted.forEach((node, index) => {
    const ring = TYPE_RING[node.type] ?? 0.8;
    const angle = (index * 137.508 * Math.PI) / 180 + (TYPE_ORDER[node.type] ?? 9) * 0.45;
    const radius = maxRadius * ring * (0.55 + 0.45 * ((index % 7) / 6));
    positions.set(node.id, {
      node,
      x: centerX + Math.cos(angle) * radius,
      y: centerY + Math.sin(angle) * radius,
      vx: 0,
      vy: 0
    });
  });

  const validEdges = (edges || []).filter(edge => (
    edge && edge.source !== edge.target && positions.has(edge.source) && positions.has(edge.target)
  ));

  for (let iteration = 0; iteration < iterations; iteration += 1) {
    const cooling = 1 - iteration / iterations;

    for (let i = 0; i < sorted.length; i += 1) {
      const a = positions.get(sorted[i].id);
      for (let j = i + 1; j < sorted.length; j += 1) {
        const b = positions.get(sorted[j].id);
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let distanceSq = dx * dx + dy * dy;
        if (distanceSq < 1) {
          dx = (i - j) * 0.5 || 1;
          dy = (i + j) * 0.5 || 1;
          distanceSq = dx * dx + dy * dy;
        }
        const distance = Math.sqrt(distanceSq);
        const force = (repulsion / distanceSq) * cooling;
        const fx = (dx / distance) * force;
        const fy = (dy / distance) * force;
        a.vx += fx;
        a.vy += fy;
        b.vx -= fx;
        b.vy -= fy;
      }
    }

    for (const edge of validEdges) {
      const a = positions.get(edge.source);
      const b = positions.get(edge.target);
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const distance = Math.sqrt(dx * dx + dy * dy) || 1;
      const force = (distance - springLength) * springK * cooling;
      const fx = (dx / distance) * force;
      const fy = (dy / distance) * force;
      a.vx += fx;
      a.vy += fy;
      b.vx -= fx;
      b.vy -= fy;
    }

    for (const node of sorted) {
      const point = positions.get(node.id);
      point.vx += (centerX - point.x) * gravity;
      point.vy += (centerY - point.y) * gravity;
      point.vx *= damping;
      point.vy *= damping;
      point.x += Math.max(-22, Math.min(22, point.vx));
      point.y += Math.max(-22, Math.min(22, point.vy));
      point.x = Math.max(26, Math.min(width - 26, point.x));
      point.y = Math.max(26, Math.min(height - 26, point.y));
    }
  }

  const output = new Map();
  for (const node of sorted) {
    const point = positions.get(node.id);
    output.set(node.id, { x: round2(point.x), y: round2(point.y), node });
  }
  return { width, height, positions: output };
}

/** Build the neighbour id set around a selected node (for highlighting). */
export function neighborIdsFor(selectedId, edges) {
  if (!selectedId) return null;
  const ids = new Set([selectedId]);
  for (const edge of edges || []) {
    if (edge.source === selectedId) ids.add(edge.target);
    if (edge.target === selectedId) ids.add(edge.source);
  }
  return ids;
}
