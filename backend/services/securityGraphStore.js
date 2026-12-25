'use strict';

/**
 * Persistence for the Unified Security Graph.
 *
 * All SQL is tenant-scoped: every SELECT/UPDATE/DELETE filters on tenant_id
 * and every INSERT writes the caller's tenant_id. Rows are stored in four
 * tables created by services/database.js:
 *
 *   graph_entities   — normalized nodes (finding, asset, identifier, ioc, technique, evidence)
 *   graph_edges      — typed, directed edges between entities
 *   graph_clusters   — correlation clusters computed by services/securityGraph.js
 *   graph_ingestions — audit trail of ingested bundles and row counters
 *
 * v0 loads a tenant's graph into memory for correlation and response shaping;
 * LIMITS.tenantFindings bounds that work. See docs/SECURITY_GRAPH.md.
 */

const crypto = require('crypto');

function safeJson(value, fallback) {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'object') return value;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function toNumber(value, fallback = 0) {
  const numeric = Number(value);
  return Number.isFinite(numeric) ? numeric : fallback;
}

function toIso(value) {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

const ENTITY_COLUMNS = `id, type, kind, label, dedupe_key, properties, sources, severity,
  risk_score, risk_breakdown, first_seen, last_seen, content_hash, schema_version,
  created_at, updated_at`;

const EDGE_COLUMNS = `id, type, source_id, target_id, label, weight, properties, sources,
  first_seen, last_seen, content_hash, created_at, updated_at`;

function rowToEntity(row) {
  return {
    id: row.id,
    type: row.type,
    kind: row.kind || null,
    label: row.label || row.id,
    dedupe_key: row.dedupe_key || null,
    properties: safeJson(row.properties, {}),
    sources: safeJson(row.sources, []),
    severity: row.severity || null,
    risk_score: toNumber(row.risk_score, 0),
    risk_breakdown: safeJson(row.risk_breakdown, {}),
    first_seen: toIso(row.first_seen),
    last_seen: toIso(row.last_seen),
    content_hash: row.content_hash || null,
    schema_version: row.schema_version || null,
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at)
  };
}

function rowToEdge(row) {
  return {
    id: row.id,
    type: row.type,
    source_id: row.source_id,
    target_id: row.target_id,
    label: row.label || row.type,
    weight: toNumber(row.weight, 1),
    properties: safeJson(row.properties, {}),
    sources: safeJson(row.sources, []),
    first_seen: toIso(row.first_seen),
    last_seen: toIso(row.last_seen),
    content_hash: row.content_hash || null,
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at)
  };
}

function rowToCluster(row) {
  const payload = safeJson(row.payload, null);
  if (payload && typeof payload === 'object' && payload.id) {
    return {
      ...payload,
      sources: payload.sources || safeJson(row.sources, []),
      finding_ids: payload.finding_ids || safeJson(row.finding_ids, []),
      kind: payload.kind || row.kind || null,
      cross_tool: payload.cross_tool !== undefined ? Boolean(payload.cross_tool) : Boolean(row.cross_tool),
      risk_score: toNumber(payload.risk_score ?? row.risk_score, 0)
    };
  }
  return {
    id: row.id,
    cluster_key: row.cluster_key || null,
    title: row.title || row.id,
    kind: row.kind || null,
    cross_tool: Boolean(row.cross_tool),
    severity: row.severity || null,
    risk_score: toNumber(row.risk_score, 0),
    risk_breakdown: {},
    sources: safeJson(row.sources, []),
    finding_ids: safeJson(row.finding_ids, []),
    finding_count: safeJson(row.finding_ids, []).length,
    asset_ids: [],
    identifier_ids: [],
    ioc_ids: [],
    technique_ids: [],
    evidence_ids: [],
    signals: [],
    duplicate_groups: [],
    first_seen: toIso(row.first_seen),
    last_seen: toIso(row.last_seen),
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at)
  };
}

/** Load every entity, edge and cluster for one tenant. */
async function loadTenantGraph(db, tenantId) {
  const [entityResult, edgeResult, clusterResult] = await Promise.all([
    db.query(`SELECT ${ENTITY_COLUMNS} FROM graph_entities WHERE tenant_id = ? ORDER BY id`, [tenantId]),
    db.query(`SELECT ${EDGE_COLUMNS} FROM graph_edges WHERE tenant_id = ? ORDER BY id`, [tenantId]),
    db.query('SELECT * FROM graph_clusters WHERE tenant_id = ? ORDER BY id', [tenantId])
  ]);
  const entityRows = entityResult.rows || entityResult || [];
  const edgeRows = edgeResult.rows || edgeResult || [];
  const clusterRows = clusterResult.rows || clusterResult || [];
  return {
    entities: new Map(entityRows.map(row => [row.id, rowToEntity(row)])),
    edges: new Map(edgeRows.map(row => [row.id, rowToEdge(row)])),
    clusters: new Map(clusterRows.map(row => [row.id, rowToCluster(row)]))
  };
}

/** Insert or update entities. Callers pass the full merged entity. */
async function upsertEntities(db, tenantId, entities) {
  const list = Array.isArray(entities) ? entities : [...(entities?.values?.() || [])];
  if (!list.length) return 0;
  for (const entity of list) {
    await db.query(
      `INSERT INTO graph_entities
        (tenant_id, id, type, kind, label, dedupe_key, properties, sources, severity,
         risk_score, risk_breakdown, first_seen, last_seen, content_hash, schema_version, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
       ON CONFLICT (tenant_id, id) DO UPDATE SET
         type = excluded.type,
         kind = excluded.kind,
         label = excluded.label,
         dedupe_key = excluded.dedupe_key,
         properties = excluded.properties,
         sources = excluded.sources,
         severity = excluded.severity,
         risk_score = excluded.risk_score,
         risk_breakdown = excluded.risk_breakdown,
         first_seen = excluded.first_seen,
         last_seen = excluded.last_seen,
         content_hash = excluded.content_hash,
         schema_version = excluded.schema_version,
         updated_at = CURRENT_TIMESTAMP`,
      [
        tenantId,
        entity.id,
        entity.type,
        entity.kind || null,
        entity.label || entity.id,
        entity.dedupe_key || null,
        JSON.stringify(entity.properties || {}),
        JSON.stringify(entity.sources || []),
        entity.severity || null,
        toNumber(entity.risk_score, 0),
        JSON.stringify(entity.risk_breakdown || {}),
        entity.first_seen || null,
        entity.last_seen || null,
        entity.content_hash || null,
        entity.schema_version || null
      ]
    );
  }
  return list.length;
}

/** Insert or update edges. Callers pass the full merged edge. */
async function upsertEdges(db, tenantId, edges) {
  const list = Array.isArray(edges) ? edges : [...(edges?.values?.() || [])];
  if (!list.length) return 0;
  for (const edge of list) {
    await db.query(
      `INSERT INTO graph_edges
        (tenant_id, id, type, source_id, target_id, label, weight, properties, sources,
         first_seen, last_seen, content_hash, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
       ON CONFLICT (tenant_id, id) DO UPDATE SET
         type = excluded.type,
         source_id = excluded.source_id,
         target_id = excluded.target_id,
         label = excluded.label,
         weight = excluded.weight,
         properties = excluded.properties,
         sources = excluded.sources,
         first_seen = excluded.first_seen,
         last_seen = excluded.last_seen,
         content_hash = excluded.content_hash,
         updated_at = CURRENT_TIMESTAMP`,
      [
        tenantId,
        edge.id,
        edge.type,
        edge.source_id,
        edge.target_id,
        edge.label || edge.type,
        toNumber(edge.weight, 1),
        JSON.stringify(edge.properties || {}),
        JSON.stringify(edge.sources || []),
        edge.first_seen || null,
        edge.last_seen || null,
        edge.content_hash || null
      ]
    );
  }
  return list.length;
}

/** Replace all clusters for a tenant with a freshly correlated set. */
async function replaceClusters(db, tenantId, clusters) {
  const list = Array.isArray(clusters) ? clusters : [...(clusters?.values?.() || [])];
  await db.query('DELETE FROM graph_clusters WHERE tenant_id = ?', [tenantId]);
  for (const cluster of list) {
    await db.query(
      `INSERT INTO graph_clusters
        (tenant_id, id, cluster_key, title, kind, cross_tool, severity, risk_score,
         sources, finding_ids, payload, first_seen, last_seen, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
      [
        tenantId,
        cluster.id,
        cluster.cluster_key || null,
        cluster.title || cluster.id,
        cluster.kind || null,
        Boolean(cluster.cross_tool),
        cluster.severity || null,
        toNumber(cluster.risk_score, 0),
        JSON.stringify(cluster.sources || []),
        JSON.stringify(cluster.finding_ids || []),
        JSON.stringify(cluster),
        cluster.first_seen || null,
        cluster.last_seen || null
      ]
    );
  }
  return list.length;
}

/** Record one ingest request. Returns the generated row id. */
async function recordIngestion(db, tenantId, record = {}) {
  const result = await db.query(
    `INSERT INTO graph_ingestions
      (tenant_id, source_tool, source_tools, schema_version, bundle_hash, bundle_count,
       findings_count, evidence_count, entities_created, entities_updated, entities_unchanged,
       edges_created, edges_updated, edges_unchanged, cluster_count, status, error, created_by)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      tenantId,
      record.source_tool || 'unknown',
      JSON.stringify(record.source_tools || []),
      record.schema_version || null,
      record.bundle_hash || null,
      toNumber(record.bundle_count, 0),
      toNumber(record.findings_count, 0),
      toNumber(record.evidence_count, 0),
      toNumber(record.entities_created, 0),
      toNumber(record.entities_updated, 0),
      toNumber(record.entities_unchanged, 0),
      toNumber(record.edges_created, 0),
      toNumber(record.edges_updated, 0),
      toNumber(record.edges_unchanged, 0),
      toNumber(record.cluster_count, 0),
      record.status || 'completed',
      record.error || null,
      record.created_by || null
    ]
  );
  const row = result && result.rows && result.rows[0];
  return row ? row.id : null;
}

function rowToIngestion(row) {
  return {
    id: row.id,
    source_tool: row.source_tool || null,
    source_tools: safeJson(row.source_tools, []),
    schema_version: row.schema_version || null,
    bundle_hash: row.bundle_hash || null,
    bundle_count: toNumber(row.bundle_count, 0),
    findings_count: toNumber(row.findings_count, 0),
    evidence_count: toNumber(row.evidence_count, 0),
    entities_created: toNumber(row.entities_created, 0),
    entities_updated: toNumber(row.entities_updated, 0),
    entities_unchanged: toNumber(row.entities_unchanged, 0),
    edges_created: toNumber(row.edges_created, 0),
    edges_updated: toNumber(row.edges_updated, 0),
    edges_unchanged: toNumber(row.edges_unchanged, 0),
    cluster_count: toNumber(row.cluster_count, 0),
    status: row.status || 'completed',
    error: row.error || null,
    created_by: row.created_by || null,
    created_at: toIso(row.created_at)
  };
}

async function listIngestions(db, tenantId, limit = 10) {
  const safeLimit = Math.min(Math.max(1, Number(limit) || 10), 100);
  const result = await db.query(
    `SELECT id, source_tool, source_tools, schema_version, bundle_hash, bundle_count,
            findings_count, evidence_count, entities_created, entities_updated, entities_unchanged,
            edges_created, edges_updated, edges_unchanged, cluster_count, status, error, created_by, created_at
     FROM graph_ingestions WHERE tenant_id = ? ORDER BY id DESC LIMIT ?`,
    [tenantId, safeLimit]
  );
  const rows = result.rows || result || [];
  return rows.map(rowToIngestion);
}

async function countIngestions(db, tenantId) {
  const result = await db.query('SELECT COUNT(*) AS count FROM graph_ingestions WHERE tenant_id = ?', [tenantId]);
  const rows = result.rows || result || [];
  return toNumber(rows[0]?.count, 0);
}

/** Deterministic hash of one bundle or a list of bundles; used for ingestion bookkeeping. */
function hashPayload(value) {
  const stable = (input) => {
    if (input === null || typeof input !== 'object') return JSON.stringify(input);
    if (Array.isArray(input)) return `[${input.map(stable).join(',')}]`;
    return `{${Object.keys(input).sort().map(key => `${JSON.stringify(key)}:${stable(input[key])}`).join(',')}}`;
  };
  return crypto.createHash('sha256').update(stable(value)).digest('hex');
}

module.exports = {
  loadTenantGraph,
  upsertEntities,
  upsertEdges,
  replaceClusters,
  recordIngestion,
  listIngestions,
  countIngestions,
  hashPayload,
  rowToEntity,
  rowToEdge,
  rowToCluster,
  rowToIngestion
};
