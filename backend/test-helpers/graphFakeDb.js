'use strict';

/**
 * In-memory database fake for the Unified Security Graph.
 *
 * It implements the small async `query`/`transaction` surface the graph store
 * uses (plus `run` for audit_logs writes) so route and service tests can run
 * without PostgreSQL. Any unsupported SQL throws, so a store change cannot
 * silently pass tests.
 */

function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function normalizeSql(sql) {
  return String(sql || '').replace(/\s+/g, ' ').trim();
}

function nowIso() {
  return new Date().toISOString();
}

function parseInsert(sql) {
  const match = /^INSERT INTO (\w+)\s*\(([^)]+)\)/i.exec(sql);
  if (!match) return null;
  const table = match[1].toLowerCase();
  const columns = match[2].split(',').map(part => part.trim().replace(/^"|"$/g, ''));
  return { table, columns };
}

function createGraphFakeDb(options = {}) {
  const initial = options.initial || {};
  const state = {
    graphEntities: new Map(),
    graphEdges: new Map(),
    graphClusters: new Map(),
    graphIngestions: [],
    auditLogs: [],
    nextIngestionId: 1
  };

  for (const row of initial.entities || []) {
    state.graphEntities.set(`${row.tenant_id}|${row.id}`, clone(row));
  }
  for (const row of initial.edges || []) {
    state.graphEdges.set(`${row.tenant_id}|${row.id}`, clone(row));
  }
  for (const row of initial.clusters || []) {
    state.graphClusters.set(`${row.tenant_id}|${row.id}`, clone(row));
  }
  for (const row of initial.ingestions || []) {
    state.graphIngestions.push(clone(row));
    state.nextIngestionId = Math.max(state.nextIngestionId, Number(row.id) + 1);
  }

  function snapshot() {
    return {
      graphEntities: new Map([...state.graphEntities].map(([key, row]) => [key, clone(row)])),
      graphEdges: new Map([...state.graphEdges].map(([key, row]) => [key, clone(row)])),
      graphClusters: new Map([...state.graphClusters].map(([key, row]) => [key, clone(row)])),
      graphIngestions: state.graphIngestions.map(clone),
      auditLogs: state.auditLogs.map(clone),
      nextIngestionId: state.nextIngestionId
    };
  }

  function restore(previous) {
    state.graphEntities = previous.graphEntities;
    state.graphEdges = previous.graphEdges;
    state.graphClusters = previous.graphClusters;
    state.graphIngestions = previous.graphIngestions;
    state.auditLogs = previous.auditLogs;
    state.nextIngestionId = previous.nextIngestionId;
  }

  async function query(sql, params = []) {
    const text = normalizeSql(sql);

    if (/^SELECT .* FROM graph_entities WHERE tenant_id = \? ORDER BY id$/i.test(text)) {
      const tenantId = Number(params[0]);
      const rows = [...state.graphEntities.values()]
        .filter(row => Number(row.tenant_id) === tenantId)
        .sort((left, right) => String(left.id).localeCompare(String(right.id)))
        .map(clone);
      return { rows, rowCount: rows.length };
    }

    if (/^SELECT .* FROM graph_edges WHERE tenant_id = \? ORDER BY id$/i.test(text)) {
      const tenantId = Number(params[0]);
      const rows = [...state.graphEdges.values()]
        .filter(row => Number(row.tenant_id) === tenantId)
        .sort((left, right) => String(left.id).localeCompare(String(right.id)))
        .map(clone);
      return { rows, rowCount: rows.length };
    }

    if (/^SELECT \* FROM graph_clusters WHERE tenant_id = \? ORDER BY id$/i.test(text)) {
      const tenantId = Number(params[0]);
      const rows = [...state.graphClusters.values()]
        .filter(row => Number(row.tenant_id) === tenantId)
        .sort((left, right) => String(left.id).localeCompare(String(right.id)))
        .map(clone);
      return { rows, rowCount: rows.length };
    }

    if (/^SELECT .* FROM graph_ingestions WHERE tenant_id = \? ORDER BY id DESC LIMIT \?$/i.test(text)) {
      const tenantId = Number(params[0]);
      const limit = Number(params[1]);
      const rows = state.graphIngestions
        .filter(row => Number(row.tenant_id) === tenantId)
        .sort((left, right) => Number(right.id) - Number(left.id))
        .slice(0, limit)
        .map(clone);
      return { rows, rowCount: rows.length };
    }

    if (/^SELECT COUNT\(\*\) AS count FROM graph_ingestions WHERE tenant_id = \?$/i.test(text)) {
      const tenantId = Number(params[0]);
      const count = state.graphIngestions.filter(row => Number(row.tenant_id) === tenantId).length;
      return { rows: [{ count }], rowCount: 1 };
    }

    if (/^DELETE FROM graph_clusters WHERE tenant_id = \?$/i.test(text)) {
      const tenantId = Number(params[0]);
      let deleted = 0;
      for (const [key, row] of [...state.graphClusters.entries()]) {
        if (Number(row.tenant_id) === tenantId) {
          state.graphClusters.delete(key);
          deleted += 1;
        }
      }
      return { rows: [], rowCount: deleted };
    }

    const insert = parseInsert(text);
    if (insert) {
      const row = {};
      insert.columns.forEach((column, index) => { row[column] = params[index]; });
      row.tenant_id = Number(row.tenant_id);
      row.created_at = row.created_at || nowIso();
      row.updated_at = row.updated_at || nowIso();

      if (insert.table === 'graph_entities') {
        const key = `${row.tenant_id}|${row.id}`;
        const prior = state.graphEntities.get(key);
        if (prior) row.created_at = prior.created_at;
        state.graphEntities.set(key, row);
        return { rows: [], rowCount: 1 };
      }
      if (insert.table === 'graph_edges') {
        const key = `${row.tenant_id}|${row.id}`;
        const prior = state.graphEdges.get(key);
        if (prior) row.created_at = prior.created_at;
        state.graphEdges.set(key, row);
        return { rows: [], rowCount: 1 };
      }
      if (insert.table === 'graph_clusters') {
        state.graphClusters.set(`${row.tenant_id}|${row.id}`, row);
        return { rows: [], rowCount: 1 };
      }
      if (insert.table === 'graph_ingestions') {
        row.id = state.nextIngestionId;
        state.nextIngestionId += 1;
        state.graphIngestions.push(row);
        return { rows: [{ id: row.id }], rowCount: 1 };
      }
      throw new Error(`graphFakeDb: unsupported INSERT table: ${insert.table}`);
    }

    throw new Error(`graphFakeDb: unsupported SQL: ${text}`);
  }

  async function run(sql, params = [], callback) {
    const text = normalizeSql(sql);
    if (/^INSERT INTO audit_logs/i.test(text)) {
      const columns = parseInsert(text).columns;
      const row = {};
      columns.forEach((column, index) => { row[column] = params[index]; });
      row.id = state.auditLogs.length + 1;
      row.created_at = nowIso();
      state.auditLogs.push(row);
      const context = { lastID: row.id, changes: 1 };
      if (typeof callback === 'function') callback.call(context, null);
      return context;
    }
    throw new Error(`graphFakeDb: unsupported run SQL: ${text}`);
  }

  async function transaction(work) {
    const previous = snapshot();
    try {
      return await work(db);
    } catch (error) {
      restore(previous);
      throw error;
    }
  }

  const db = {
    kind: 'fake',
    query,
    run,
    transaction,
    _state: state,
    _entities: tenantId => [...state.graphEntities.values()].filter(row => Number(row.tenant_id) === Number(tenantId)).map(clone),
    _edges: tenantId => [...state.graphEdges.values()].filter(row => Number(row.tenant_id) === Number(tenantId)).map(clone),
    _clusters: tenantId => [...state.graphClusters.values()].filter(row => Number(row.tenant_id) === Number(tenantId)).map(clone),
    _ingestions: tenantId => state.graphIngestions.filter(row => Number(row.tenant_id) === Number(tenantId)).map(clone),
    _auditLogs: () => state.auditLogs.map(clone)
  };
  return db;
}

module.exports = { createGraphFakeDb };
