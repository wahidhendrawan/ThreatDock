'use strict';

/**
 * Persistence-layer tests for the Security Graph store. A recording mock
 * database asserts every statement is tenant-scoped before it reaches SQL.
 */

const store = require('../services/securityGraphStore');

function createRecordingDb() {
  const calls = [];
  const db = {
    calls,
    async query(sql, params = []) {
      calls.push({ sql: String(sql).replace(/\s+/g, ' ').trim(), params });
      if (/^SELECT .* FROM graph_ingestions WHERE tenant_id = \? ORDER BY id DESC LIMIT \?$/i.test(sql.replace(/\s+/g, ' ').trim())) {
        return {
          rows: [{
            id: 3,
            source_tool: 'KalaScan',
            source_tools: '["KalaScan"]',
            schema_version: '0.2',
            bundle_hash: 'abc',
            bundle_count: 1,
            findings_count: 7,
            evidence_count: 7,
            entities_created: 40,
            entities_updated: 0,
            entities_unchanged: 0,
            edges_created: 70,
            edges_updated: 0,
            edges_unchanged: 0,
            cluster_count: 1,
            status: 'completed',
            error: null,
            created_by: 'analyst',
            created_at: '2026-12-24T00:00:00Z'
          }]
        };
      }
      if (/^SELECT COUNT\(\*\) AS count FROM graph_ingestions/i.test(sql)) return { rows: [{ count: '4' }] };
      if (/^INSERT INTO graph_ingestions/i.test(sql)) return { rows: [{ id: 9 }] };
      return { rows: [], rowCount: 0 };
    }
  };
  return db;
}

const ENTITY = {
  id: 'finding_0123456789abcdef0123',
  type: 'finding',
  kind: 'malware',
  label: 'Discord Webhook',
  dedupe_key: 'finding|KalaScan|kalascan:discord-webhook:1',
  properties: { id: 'kalascan:discord-webhook:1', title: 'Discord Webhook' },
  sources: ['KalaScan'],
  severity: 'critical',
  risk_score: 88.5,
  risk_breakdown: { severity: 70 },
  first_seen: '2026-12-24T00:00:00Z',
  last_seen: '2026-12-24T00:00:00Z',
  content_hash: 'hash',
  schema_version: '0.2'
};

const EDGE = {
  id: 'edge_0123456789abcdef0123',
  type: 'finding_asset',
  source_id: ENTITY.id,
  target_id: 'asset_0123456789abcdef0123',
  label: 'on_asset',
  weight: 1,
  properties: { location: 'install.js:3' },
  sources: ['KalaScan'],
  first_seen: '2026-12-24T00:00:00Z',
  last_seen: '2026-12-24T00:00:00Z',
  content_hash: 'edgehash'
};

const CLUSTER = {
  id: 'cluster_0123456789abcdef',
  cluster_key: 'asset:https://github.com/acme/demo',
  title: 'acme/demo',
  kind: 'cross_tool',
  cross_tool: true,
  severity: 'critical',
  risk_score: 93,
  risk_breakdown: { member_max_risk: 88, corroboration_bonus: 5 },
  sources: ['GolekThreat', 'KalaScan'],
  finding_ids: [ENTITY.id],
  asset_ids: ['asset_0123456789abcdef0123'],
  identifier_ids: [],
  ioc_ids: [],
  technique_ids: [],
  evidence_ids: [],
  signals: [],
  duplicate_groups: [],
  first_seen: '2026-12-24T00:00:00Z',
  last_seen: '2026-12-24T00:00:00Z',
  created_at: '2026-12-24T00:00:00Z',
  updated_at: '2026-12-24T00:00:00Z'
};

describe('securityGraphStore tenant scoping', () => {
  test('loadTenantGraph filters every query by tenant_id and parses JSON columns', async () => {
    const db = {
      async query(sql, params) {
        const text = String(sql).replace(/\s+/g, ' ').trim();
        expect(text).toContain('tenant_id = ?');
        expect(params).toEqual([7]);
        if (text.includes('FROM graph_entities')) {
          return {
            rows: [{
              id: 'finding_1', type: 'finding', kind: 'malware', label: 'x', dedupe_key: 'k',
              properties: '{"id":"f:1"}', sources: '["ToolA"]', severity: 'high', risk_score: '42.5',
              risk_breakdown: '{"severity":50}', first_seen: '2026-12-24T00:00:00Z', last_seen: '2026-12-24T00:00:00Z',
              content_hash: 'h', schema_version: '0.2', created_at: '2026-12-24T00:00:00Z', updated_at: '2026-12-24T00:00:00Z'
            }]
          };
        }
        if (text.includes('FROM graph_edges')) {
          return {
            rows: [{
              id: 'edge_1', type: 'finding_asset', source_id: 'finding_1', target_id: 'asset_1', label: 'on_asset',
              weight: '1', properties: '{}', sources: '["ToolA"]', first_seen: null, last_seen: null,
              content_hash: 'eh', created_at: '2026-12-24T00:00:00Z', updated_at: '2026-12-24T00:00:00Z'
            }]
          };
        }
        return {
          rows: [{
            tenant_id: 7, id: CLUSTER.id, cluster_key: CLUSTER.cluster_key, title: CLUSTER.title, kind: 'cross_tool',
            cross_tool: true, severity: 'critical', risk_score: 93, sources: '["KalaScan"]', finding_ids: '["finding_1"]',
            payload: JSON.stringify(CLUSTER), first_seen: null, last_seen: null,
            created_at: '2026-12-24T00:00:00Z', updated_at: '2026-12-24T00:00:00Z'
          }]
        };
      }
    };
    const graph = await store.loadTenantGraph(db, 7);
    expect(graph.entities.get('finding_1')).toMatchObject({
      id: 'finding_1',
      properties: { id: 'f:1' },
      sources: ['ToolA'],
      risk_score: 42.5,
      risk_breakdown: { severity: 50 }
    });
    expect(graph.edges.get('edge_1')).toMatchObject({ id: 'edge_1', source_id: 'finding_1', weight: 1 });
    expect(graph.clusters.get(CLUSTER.id)).toMatchObject({ id: CLUSTER.id, title: CLUSTER.title, cross_tool: true, finding_ids: [ENTITY.id] });
  });

  test('upsertEntities writes tenant_id and upserts on (tenant_id, id)', async () => {
    const db = createRecordingDb();
    const count = await store.upsertEntities(db, 7, [ENTITY]);
    expect(count).toBe(1);
    expect(db.calls).toHaveLength(1);
    const call = db.calls[0];
    expect(call.sql).toMatch(/^INSERT INTO graph_entities/);
    expect(call.sql).toContain('ON CONFLICT (tenant_id, id) DO UPDATE');
    expect(call.params[0]).toBe(7);
    expect(call.params[1]).toBe(ENTITY.id);
    expect(call.params[2]).toBe('finding');
    expect(call.params[6]).toBe(JSON.stringify(ENTITY.properties));
    expect(call.params[7]).toBe(JSON.stringify(ENTITY.sources));
    expect(call.params[14]).toBe('0.2');
  });

  test('upsertEdges writes tenant_id and edge endpoints', async () => {
    const db = createRecordingDb();
    await store.upsertEdges(db, 7, [EDGE]);
    const call = db.calls[0];
    expect(call.sql).toMatch(/^INSERT INTO graph_edges/);
    expect(call.sql).toContain('ON CONFLICT (tenant_id, id) DO UPDATE');
    expect(call.params[0]).toBe(7);
    expect(call.params[1]).toBe(EDGE.id);
    expect(call.params[3]).toBe(EDGE.source_id);
    expect(call.params[4]).toBe(EDGE.target_id);
  });

  test('replaceClusters deletes only the tenant rows, then inserts payload', async () => {
    const db = createRecordingDb();
    await store.replaceClusters(db, 7, [CLUSTER]);
    expect(db.calls[0]).toEqual({ sql: 'DELETE FROM graph_clusters WHERE tenant_id = ?', params: [7] });
    const insert = db.calls[1];
    expect(insert.sql).toMatch(/^INSERT INTO graph_clusters/);
    expect(insert.params[0]).toBe(7);
    expect(insert.params[1]).toBe(CLUSTER.id);
    expect(insert.params[10]).toBe(JSON.stringify(CLUSTER));
  });

  test('recordIngestion stores tenant, sources and counters, and returns the row id', async () => {
    const db = createRecordingDb();
    const id = await store.recordIngestion(db, 7, {
      source_tool: 'multi-source',
      source_tools: ['KalaScan', 'PagerWesi'],
      schema_version: 'mixed',
      bundle_hash: 'hash',
      bundle_count: 2,
      findings_count: 9,
      evidence_count: 9,
      entities_created: 1,
      entities_updated: 2,
      entities_unchanged: 3,
      edges_created: 4,
      edges_updated: 5,
      edges_unchanged: 6,
      cluster_count: 1,
      created_by: 'analyst'
    });
    expect(id).toBe(9);
    const call = db.calls[0];
    expect(call.sql).toMatch(/^INSERT INTO graph_ingestions/);
    expect(call.params[0]).toBe(7);
    expect(call.params[1]).toBe('multi-source');
    expect(call.params[2]).toBe('["KalaScan","PagerWesi"]');
    expect(call.params[6]).toBe(9);
    expect(call.params[17]).toBe('analyst');
  });

  test('listIngestions and countIngestions are tenant-scoped', async () => {
    const db = createRecordingDb();
    const rows = await store.listIngestions(db, 7, 5);
    expect(db.calls[0].sql).toContain('WHERE tenant_id = ?');
    expect(db.calls[0].params).toEqual([7, 5]);
    expect(rows[0]).toMatchObject({ id: 3, source_tool: 'KalaScan', source_tools: ['KalaScan'], findings_count: 7, cluster_count: 1 });

    const count = await store.countIngestions(db, 7);
    expect(db.calls[1].sql).toContain('WHERE tenant_id = ?');
    expect(db.calls[1].params).toEqual([7]);
    expect(count).toBe(4);
  });

  test('hashPayload is stable regardless of key order', () => {
    expect(store.hashPayload({ b: 1, a: [2, 3] })).toBe(store.hashPayload({ a: [2, 3], b: 1 }));
    expect(store.hashPayload({ a: 1 })).not.toBe(store.hashPayload({ a: 2 }));
  });
});
