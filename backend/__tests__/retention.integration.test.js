/**
 * HTTP-level tests for the admin retention / partition maintenance endpoints.
 */
const express = require('express');
const request = require('supertest');

function makeRetentionDb(options = {}) {
  const state = { queries: [], audits: [] };
  const db = {
    _state: state,
    query: jest.fn(async (sql, params) => {
      state.queries.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
      if (options.fail) throw new Error('database unavailable');
      if (/FROM alert_handoffs/.test(sql) && /MIN\(created_at\)/.test(sql)) {
        return { rows: [{ row_count: '12', oldest: '2026-10-01T00:00:00.000Z', newest: '2026-12-01T00:00:00.000Z' }] };
      }
      if (/FROM alerts/.test(sql)) {
        return { rows: [{ row_count: '40', oldest: '2026-11-01T00:00:00.000Z', newest: '2026-12-24T00:00:00.000Z' }] };
      }
      if (/FROM audit_logs/.test(sql) && /MIN\(created_at\)/.test(sql)) {
        return { rows: [{ row_count: '99', oldest: '2026-11-01T00:00:00.000Z', newest: '2026-12-24T00:00:00.000Z' }] };
      }
      if (/pg_partitioned_table/.test(sql)) return { rows: [{ partitioned: true }] };
      if (/pg_inherits/.test(sql)) return { rows: [{ name: 'alert_handoffs_2026_12' }, { name: 'alert_handoffs_2027_01' }] };
      if (/SELECT prune_old_alert_handoffs/.test(sql)) return { rows: [{ pruned: 2 }] };
      if (/SELECT prune_old_alerts/.test(sql)) return { rows: [{ pruned: 1 }] };
      if (/SELECT ensure_alert_handoff_partitions/.test(sql)) return { rows: [{ created: 1 }] };
      if (/DELETE FROM audit_logs/.test(sql)) return { rowCount: 3 };
      return { rows: [], rowCount: 0 };
    }),
    run: jest.fn(async (sql, params) => {
      if (/INSERT INTO audit_logs/.test(sql)) {
        state.audits.push(params);
        return { lastID: state.audits.length, changes: 1 };
      }
      return { lastID: 1, changes: 1 };
    })
  };
  return db;
}

function makeApp(db, options = {}) {
  const app = express();
  app.use(express.json());
  app.use((req, res, next) => {
    if (options.unauthenticated) return next();
    req.tenant_id = options.tenantId || 1;
    req.user = { id: 10, name: 'Test Admin', email: 'admin@example.com', roles: options.roles || ['admin'] };
    req.db = db;
    next();
  });
  app.use('/api/retention', require('../routes/retention')(db));
  return app;
}

function auditEventNames(db) {
  return db._state.audits.map(params => params[5]);
}

describe('GET /api/retention/status', () => {
  test('admin reads retention configuration, table sizes and partition state', async () => {
    const db = makeRetentionDb();
    const res = await request(makeApp(db)).get('/api/retention/status').expect(200);
    expect(res.body.config).toEqual(expect.objectContaining({
      alerts_days: 90,
      handoffs_days: 180,
      audit_days: 90
    }));
    expect(res.body.tables.alert_handoffs.rows).toBe(12);
    expect(res.body.tables.alerts.rows).toBe(40);
    expect(res.body.tables.audit_logs.rows).toBe(99);
    expect(res.body.handoff_partitions).toEqual({
      partitioned: true,
      count: 2,
      names: ['alert_handoffs_2026_12', 'alert_handoffs_2027_01']
    });
  });

  test('requires an admin role', async () => {
    const db = makeRetentionDb();
    await request(makeApp(db, { roles: ['viewer'] })).get('/api/retention/status').expect(403);
    await request(makeApp(db, { roles: ['editor'] })).get('/api/retention/status').expect(403);
    await request(makeApp(db, { unauthenticated: true })).get('/api/retention/status').expect(401);
  });

  test('degrades gracefully when table statistics are unavailable', async () => {
    const db = makeRetentionDb({ fail: true });
    const res = await request(makeApp(db)).get('/api/retention/status').expect(200);
    expect(res.body.tables.alert_handoffs.rows).toBeNull();
    expect(res.body.tables.alert_handoffs.error).toContain('database unavailable');
    expect(res.body.handoff_partitions.partitioned).toBe(false);
  });
});

describe('POST /api/retention/run', () => {
  test('runs handoff retention with an explicit window and audits the run', async () => {
    const db = makeRetentionDb();
    const res = await request(makeApp(db))
      .post('/api/retention/run')
      .send({ target: 'handoffs', days: 45 })
      .expect(200);
    expect(res.body.target).toBe('handoffs');
    expect(res.body.results).toEqual([
      { target: 'handoffs', days: 45, deleted: 2, method: 'sql_function' }
    ]);
    expect(db._state.queries.some(call => call.sql === 'SELECT prune_old_alert_handoffs(?) AS pruned' && call.params[0] === 45)).toBe(true);
    expect(auditEventNames(db)).toEqual(['retention_run']);
    const auditParams = db._state.audits[0];
    expect(auditParams[1]).toBe('retention');
    expect(auditParams[2]).toBe('handoffs');
    expect(JSON.parse(auditParams[7])).toEqual(expect.objectContaining({
      target: 'handoffs',
      days: 45
    }));
  });

  test('runs all datasets and ensures partitions first', async () => {
    const db = makeRetentionDb();
    const res = await request(makeApp(db))
      .post('/api/retention/run')
      .send({ target: 'all' })
      .expect(200);
    expect(res.body.results.map(result => result.phase || result.target)).toEqual([
      'ensure_partitions', 'handoffs', 'alerts', 'audit'
    ]);
    expect(res.body.results[0].created).toBe(1);
    expect(res.body.results[1].deleted).toBe(2);
    expect(res.body.results[2].deleted).toBe(1);
    expect(res.body.results[3].deleted).toBe(3);
  });

  test('defaults to target=all when no target is supplied', async () => {
    const db = makeRetentionDb();
    const res = await request(makeApp(db)).post('/api/retention/run').send({}).expect(200);
    expect(res.body.target).toBe('all');
    expect(res.body.results).toHaveLength(4);
  });

  test.each([
    [{ target: 'nope' }, 'target must be one of'],
    [{ target: 'all', days: 30 }, 'days can only be provided'],
    [{ target: 'handoffs', days: 0 }, 'days must be an integer between'],
    [{ target: 'handoffs', days: 99999 }, 'days must be an integer between'],
    [{ target: 'handoffs', days: 1.5 }, 'days must be an integer between'],
    [{ target: 'handoffs', days: true }, 'days must be an integer between'],
    [{ target: 'handoffs', surprise: true }, 'Unknown retention field']
  ])('rejects invalid body %j', async (body, error) => {
    const db = makeRetentionDb();
    const res = await request(makeApp(db)).post('/api/retention/run').send(body).expect(400);
    expect(res.body.error).toContain(error);
    expect(db._state.audits).toEqual([]);
  });

  test('requires an admin role', async () => {
    const db = makeRetentionDb();
    await request(makeApp(db, { roles: ['editor'] }))
      .post('/api/retention/run')
      .send({ target: 'handoffs' })
      .expect(403);
    await request(makeApp(db, { unauthenticated: true }))
      .post('/api/retention/run')
      .send({ target: 'handoffs' })
      .expect(401);
    expect(db._state.audits).toEqual([]);
  });

  test('hides internal errors from the caller', async () => {
    const db = makeRetentionDb({ fail: true });
    const res = await request(makeApp(db))
      .post('/api/retention/run')
      .send({ target: 'handoffs' })
      .expect(500);
    expect(res.body).toEqual({ error: 'Retention run failed' });
    expect(res.body.stack).toBeUndefined();
  });
});
