/**
 * Unit tests for alert_handoffs retention, partition SQL builders and the
 * partition migration orchestration.
 */
const retention = require('../services/retention');
const partitioning = require('../services/handoffPartitioning');
const migration = require('../services/handoffMigration');
const auditService = require('../services/audit');

function undefinedFunctionError() {
  const err = new Error('function prune_old_alert_handoffs(integer) does not exist');
  err.code = '42883';
  return err;
}

describe('retention configuration', () => {
  test('uses documented defaults', () => {
    expect(retention.getRetentionConfig({})).toEqual({
      alerts_days: 90,
      handoffs_days: 180,
      audit_days: 90,
      batch_size: 5000,
      partition_lookahead_months: 3
    });
  });

  test('reads environment overrides and clamps unsafe values', () => {
    const config = retention.getRetentionConfig({
      ALERT_RETENTION_DAYS: '30',
      ALERT_HANDOFF_RETENTION_DAYS: '365',
      AUDIT_RETENTION_DAYS: '45',
      RETENTION_BATCH_SIZE: '250',
      HANDOFF_PARTITION_LOOKAHEAD_MONTHS: '6'
    });
    expect(config).toEqual({
      alerts_days: 30,
      handoffs_days: 365,
      audit_days: 45,
      batch_size: 250,
      partition_lookahead_months: 6
    });
    expect(retention.parseRetentionDays('0', 180)).toBe(1);
    expect(retention.parseRetentionDays('99999', 180)).toBe(3650);
    expect(retention.parseRetentionDays('nope', 180)).toBe(180);
    expect(retention.getRetentionConfig({
      ALERT_RETENTION_DAYS: '-5',
      ALERT_HANDOFF_RETENTION_DAYS: 'abc',
      RETENTION_BATCH_SIZE: '5',
      HANDOFF_PARTITION_LOOKAHEAD_MONTHS: '999'
    })).toEqual(expect.objectContaining({
      alerts_days: 1,
      handoffs_days: 180,
      batch_size: 100,
      partition_lookahead_months: 120
    }));
  });
});

describe('pruneOldHandoffs', () => {
  test('uses the partition-aware SQL function when available', async () => {
    const db = { query: jest.fn().mockResolvedValue({ rows: [{ pruned: 7 }] }) };
    const result = await retention.pruneOldHandoffs(db, 30);
    expect(db.query).toHaveBeenCalledWith('SELECT prune_old_alert_handoffs(?) AS pruned', [30]);
    expect(result).toEqual({ target: 'handoffs', days: 30, deleted: 7, method: 'sql_function' });
  });

  test('falls back to a batched DELETE when the SQL function is missing', async () => {
    const db = {
      query: jest.fn()
        .mockRejectedValueOnce(undefinedFunctionError())
        .mockResolvedValueOnce({ rowCount: 100 })
        .mockResolvedValueOnce({ rowCount: 4 })
    };
    const result = await retention.pruneOldHandoffs(db, 45, { batchSize: 100 });
    expect(result).toEqual({ target: 'handoffs', days: 45, deleted: 104, method: 'delete', batches: 2 });
    expect(db.query).toHaveBeenCalledTimes(3);
    const deleteSql = db.query.mock.calls[1][0];
    expect(deleteSql).toContain('DELETE FROM alert_handoffs');
    expect(deleteSql).toContain("created_at < CURRENT_TIMESTAMP - (? * INTERVAL '1 day')");
    expect(db.query.mock.calls[1][1]).toEqual([45, 100]);
  });

  test('propagates unexpected database errors', async () => {
    const db = { query: jest.fn().mockRejectedValue(new Error('connection reset')) };
    await expect(retention.pruneOldHandoffs(db, 30)).rejects.toThrow('connection reset');
  });

  test('forceDelete skips the SQL function and clamps invalid retention windows', async () => {
    const db = { query: jest.fn().mockResolvedValue({ rowCount: 0 }) };
    const result = await retention.pruneOldHandoffs(db, 0, { forceDelete: true, batchSize: 500 });
    expect(result.days).toBe(1);
    expect(result.method).toBe('delete');
    expect(db.query).toHaveBeenCalledTimes(1);
    expect(db.query.mock.calls[0][0]).toContain('DELETE FROM alert_handoffs');
  });
});

describe('pruneOldAlerts', () => {
  test('uses the prune_old_alerts function when installed', async () => {
    const db = { query: jest.fn().mockResolvedValue({ rows: [{ pruned: 4 }] }) };
    const result = await retention.pruneOldAlerts(db, 90);
    expect(result).toEqual({ target: 'alerts', days: 90, deleted: 4, method: 'sql_function' });
    expect(db.query).toHaveBeenCalledWith('SELECT prune_old_alerts(?) AS pruned', [90]);
  });

  test('only deletes terminal alerts on fresh installs without the SQL function', async () => {
    const db = {
      query: jest.fn()
        .mockRejectedValueOnce(undefinedFunctionError())
        .mockResolvedValueOnce({ rowCount: 2 })
    };
    const result = await retention.pruneOldAlerts(db, 90);
    expect(result).toEqual({ target: 'alerts', days: 90, deleted: 2, method: 'terminal_delete' });
    const sql = db.query.mock.calls[1][0];
    expect(sql).toContain("status IN ('Resolved', 'False Positive', 'Accepted Risk')");
    expect(sql).toContain('updated_at < CURRENT_TIMESTAMP');
    expect(db.query.mock.calls[1][1]).toEqual([90]);
  });
});

describe('pruneOldAudit', () => {
  afterEach(() => jest.restoreAllMocks());

  test('delegates to the audit retention helper', async () => {
    const spy = jest.spyOn(auditService, 'pruneOldAuditLogs').mockResolvedValue(9);
    const result = await retention.pruneOldAudit({}, 60);
    expect(spy).toHaveBeenCalledWith({}, 60);
    expect(result).toEqual({ target: 'audit', days: 60, deleted: 9, method: 'delete' });
  });
});

describe('ensureHandoffPartitions', () => {
  test('returns the number of partitions created by the SQL function', async () => {
    const db = { query: jest.fn().mockResolvedValue({ rows: [{ created: 2 }] }) };
    const result = await retention.ensureHandoffPartitions(db, { env: {}, monthsAhead: 4 });
    expect(db.query).toHaveBeenCalledWith('SELECT ensure_alert_handoff_partitions(?) AS created', [4]);
    expect(result).toEqual({ target: 'handoffs', months_ahead: 4, created: 2, method: 'sql_function' });
  });

  test('is a no-op when the function is absent', async () => {
    const db = { query: jest.fn().mockRejectedValue(undefinedFunctionError()) };
    const result = await retention.ensureHandoffPartitions(db, { monthsAhead: 2 });
    expect(result).toEqual({ target: 'handoffs', months_ahead: 2, created: 0, method: 'unavailable' });
  });
});

describe('getRetentionStatus and runRetention', () => {
  function statusDb() {
    return {
      query: jest.fn(async (sql, params) => {
        if (/FROM alert_handoffs/.test(sql) && /MIN\(created_at\)/.test(sql)) {
          return { rows: [{ row_count: '12', oldest: '2026-10-01T00:00:00.000Z', newest: '2026-12-01T00:00:00.000Z' }] };
        }
        if (/FROM alerts/.test(sql)) {
          return { rows: [{ row_count: '40', oldest: '2026-11-01T00:00:00.000Z', newest: '2026-12-24T00:00:00.000Z' }] };
        }
        if (/FROM audit_logs/.test(sql)) {
          return { rows: [{ row_count: '99', oldest: '2026-11-01T00:00:00.000Z', newest: '2026-12-24T00:00:00.000Z' }] };
        }
        if (/pg_partitioned_table/.test(sql)) return { rows: [{ partitioned: true }] };
        if (/pg_inherits/.test(sql)) return { rows: [{ name: 'alert_handoffs_2026_12' }, { name: 'alert_handoffs_2027_01' }] };
        return { rows: [], rowCount: 0 };
      })
    };
  }

  test('reports table stats, config and partition state', async () => {
    const status = await retention.getRetentionStatus(statusDb(), { ALERT_HANDOFF_RETENTION_DAYS: '200' });
    expect(status.config.handoffs_days).toBe(200);
    expect(status.tables.alert_handoffs).toEqual({
      rows: 12,
      oldest: '2026-10-01T00:00:00.000Z',
      newest: '2026-12-01T00:00:00.000Z'
    });
    expect(status.tables.alerts.rows).toBe(40);
    expect(status.tables.audit_logs.rows).toBe(99);
    expect(status.handoff_partitions).toEqual({
      partitioned: true,
      count: 2,
      names: ['alert_handoffs_2026_12', 'alert_handoffs_2027_01']
    });
  });

  test('degrades gracefully when individual status queries fail', async () => {
    const status = await retention.getRetentionStatus({
      query: jest.fn().mockRejectedValue(new Error('relation does not exist'))
    });
    expect(status.tables.alerts).toEqual(expect.objectContaining({ rows: null, error: expect.stringContaining('relation') }));
    expect(status.handoff_partitions.partitioned).toBe(false);
    expect(status.config.handoffs_days).toBe(180);
  });

  test('runRetention validates target and days combinations', async () => {
    const db = statusDb();
    await expect(retention.runRetention(db, { target: 'nope' })).rejects.toThrow('target must be one of');
    await expect(retention.runRetention(db, { target: 'all', days: 30 })).rejects.toThrow('days can only be provided');
    await expect(retention.runRetention(db, { target: 'handoffs', days: 'abc' })).rejects.toThrow('days must be a positive integer');
  });

  test('runRetention runs handoffs, alerts and audit for target=all', async () => {
    const queries = [];
    const db = {
      query: jest.fn(async (sql, params) => {
        queries.push({ sql, params });
        if (/SELECT prune_old_alert_handoffs/.test(sql)) return { rows: [{ pruned: 3 }] };
        if (/SELECT prune_old_alerts/.test(sql)) return { rows: [{ pruned: 5 }] };
        if (/SELECT ensure_alert_handoff_partitions/.test(sql)) return { rows: [{ created: 1 }] };
        if (/DELETE FROM audit_logs/.test(sql)) return { rowCount: 6 };
        return { rows: [], rowCount: 0 };
      })
    };
    const result = await retention.runRetention(db, { target: 'all', env: {} });
    expect(result.target).toBe('all');
    expect(result.results).toEqual([
      { target: 'handoffs', months_ahead: 3, created: 1, method: 'sql_function', phase: 'ensure_partitions' },
      { target: 'handoffs', days: 180, deleted: 3, method: 'sql_function' },
      { target: 'alerts', days: 90, deleted: 5, method: 'sql_function' },
      { target: 'audit', days: 90, deleted: 6, method: 'delete' }
    ]);
    expect(queries.some(call => call.sql === 'SELECT prune_old_alert_handoffs(?) AS pruned' && call.params[0] === 180)).toBe(true);
    expect(queries.some(call => call.sql === 'SELECT prune_old_alerts(?) AS pruned' && call.params[0] === 90)).toBe(true);
    expect(queries.some(call => /DELETE FROM audit_logs/.test(call.sql) && call.params[0] === 90)).toBe(true);
  });

  test('runRetention honours an explicit days override for a single target', async () => {
    const db = {
      query: jest.fn(async (sql) => {
        if (/SELECT prune_old_alert_handoffs/.test(sql)) return { rows: [{ pruned: 1 }] };
        return { rows: [], rowCount: 0 };
      })
    };
    const result = await retention.runRetention(db, { target: 'handoffs', days: 30, env: {} });
    expect(result.results).toEqual([
      { target: 'handoffs', days: 30, deleted: 1, method: 'sql_function' }
    ]);
  });
});

describe('handoff partition SQL builders', () => {
  test('builds UTC month names and bounds', () => {
    const month = partitioning.monthStartUtc('2026-12-24T23:59:59.000Z');
    expect(month.toISOString()).toBe('2026-12-01T00:00:00.000Z');
    expect(partitioning.partitionNameFor(month)).toBe('alert_handoffs_2026_12');
    expect(partitioning.partitionBoundsFor(month)).toEqual({
      from: '2026-12-01T00:00:00.000Z',
      to: '2027-01-01T00:00:00.000Z'
    });
    expect(partitioning.monthsBetween('2026-10-15T00:00:00.000Z', '2027-01-02T00:00:00.000Z')
      .map(partitioning.partitionNameFor)).toEqual([
      'alert_handoffs_2026_10',
      'alert_handoffs_2026_11',
      'alert_handoffs_2026_12',
      'alert_handoffs_2027_01'
    ]);
    expect(() => partitioning.monthsBetween('2000-01-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z', { maxMonths: 12 }))
      .toThrow('exceeds 12 months');
  });

  test('migration plan wraps the conversion in a transaction-safe sequence', () => {
    const now = new Date('2026-12-24T00:00:00.000Z');
    const plan = partitioning.buildMigrationStatements({
      minCreatedAt: '2026-10-15T00:00:00.000Z',
      maxCreatedAt: '2026-12-24T00:00:00.000Z',
      now,
      monthsAhead: 2
    });
    const sql = plan.statements.join('\n');
    expect(plan.months.map(partitioning.partitionNameFor)).toEqual([
      'alert_handoffs_2026_10',
      'alert_handoffs_2026_11',
      'alert_handoffs_2026_12',
      'alert_handoffs_2027_01',
      'alert_handoffs_2027_02'
    ]);
    expect(plan.statements[0]).toBe('LOCK TABLE alert_handoffs IN ACCESS EXCLUSIVE MODE');
    expect(plan.statements[1]).toBe('ALTER TABLE alert_handoffs RENAME TO alert_handoffs_unpartitioned');
    expect(sql).toContain('CREATE SEQUENCE IF NOT EXISTS alert_handoffs_id_seq');
    expect(sql).toContain('ALTER SEQUENCE alert_handoffs_id_seq OWNED BY NONE');
    expect(sql).toContain('PARTITION BY RANGE (created_at)');
    expect(sql).toContain('PRIMARY KEY (id, created_at)');
    expect(sql).toContain('UNIQUE (tenant_id, case_key, created_at)');
    expect(sql).toContain("PARTITION OF alert_handoffs FOR VALUES FROM ('2026-10-01T00:00:00.000Z') TO ('2026-11-01T00:00:00.000Z')");
    expect(sql).toContain("COALESCE(created_at, CURRENT_TIMESTAMP)");
    expect(sql).toContain("SELECT setval('alert_handoffs_id_seq', COALESCE((SELECT MAX(id) FROM alert_handoffs), 0) + 1, false)");
    expect(sql).toContain('DROP TABLE alert_handoffs_unpartitioned');
    expect(sql).toContain('CREATE INDEX IF NOT EXISTS idx_alert_handoffs_created_at');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS alert_handoff_keys');
    expect(sql).toContain('INSERT INTO alert_handoff_keys (tenant_id, case_key)');
    expect(sql).toContain('CREATE TRIGGER trg_alert_handoffs_register_key');
    expect(sql).toContain('BEFORE INSERT ON alert_handoffs');
    expect(sql).toContain('CREATE OR REPLACE FUNCTION prune_old_alert_handoffs');
    expect(sql).toContain('CREATE OR REPLACE FUNCTION ensure_alert_handoff_partitions');
    expect(sql).not.toContain('alert_handoffs_default');
  });

  test('keeps case_key globally unique across partitions with a key registry trigger', () => {
    const sql = [
      partitioning.keyTableSql(),
      partitioning.keyBackfillSql(),
      ...partitioning.keyTriggerStatements()
    ].join('\n');
    expect(partitioning.keyTableSql()).toContain('PRIMARY KEY (tenant_id, case_key)');
    expect(partitioning.keyTableSql()).not.toContain('created_at');
    expect(sql).toContain('ON CONFLICT (tenant_id, case_key) DO NOTHING');
    expect(sql).toContain('INSERT INTO alert_handoff_keys (tenant_id, case_key)');
    expect(sql).toContain('BEFORE INSERT ON alert_handoffs');
    expect(sql).toContain('EXECUTE FUNCTION register_alert_handoff_key()');
  });

  test('maintenance functions are partition-aware and bounded', () => {
    const ensureSql = partitioning.ensurePartitionsFunctionSql();
    expect(ensureSql).toContain('pg_partitioned_table');
    expect(ensureSql).toContain("CREATE TABLE %I PARTITION OF alert_handoffs");
    expect(ensureSql).toContain('LEAST(COALESCE(months_ahead, 3), 120)');
    expect(ensureSql).toContain('WHEN undefined_table THEN');

    const pruneSql = partitioning.pruneHandoffsFunctionSql();
    expect(pruneSql).toContain('pg_partitioned_table');
    expect(pruneSql).toContain('pg_inherits');
    expect(pruneSql).toContain("regexp_match(part_name, '^alert_handoffs_([0-9]{4})_([0-9]{2})$')");
    expect(pruneSql).toContain('DROP TABLE %I');
    expect(pruneSql).toContain('DELETE FROM alert_handoffs WHERE created_at < cutoff');
    expect(pruneSql).toContain('retention_days IS NULL OR retention_days < 1');
  });
});

describe('migrateHandoffPartitioning', () => {
  function inspectionDb(state) {
    const calls = [];
    const db = {
      calls,
      query: jest.fn(async (sql, params) => {
        calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
        if (/AS table_exists/.test(sql)) {
          return { rows: [{ table_exists: state.exists !== false, partitioned: Boolean(state.partitioned) }] };
        }
        if (/AS row_count/.test(sql)) {
          return { rows: [{ row_count: state.rows || 0, min_created: state.min || null, max_created: state.max || null }] };
        }
        return { rows: [], rowCount: 0 };
      }),
      transaction: jest.fn(async (work) => {
        const txCalls = [];
        await work({ query: async (sql, params) => { txCalls.push(sql.replace(/\s+/g, ' ').trim()); calls.push({ sql: 'TX ' + sql.replace(/\s+/g, ' ').trim(), params }); return { rows: [] }; } });
        state.txQueries = txCalls;
      })
    };
    return db;
  }

  test('skips when the alert_handoffs table does not exist', async () => {
    const db = inspectionDb({ exists: false });
    const result = await migration.migrateHandoffPartitioning(db);
    expect(result.action).toBe('skipped');
    expect(result.reason).toContain('alert_handoffs table does not exist');
    expect(db.transaction).not.toHaveBeenCalled();
  });

  test('is idempotent for an already partitioned table', async () => {
    const db = inspectionDb({ partitioned: true });
    const result = await migration.migrateHandoffPartitioning(db, { monthsAhead: 4 });
    expect(result.action).toBe('already_partitioned');
    expect(result.monthsAhead).toBe(4);
    const sql = db.calls.map(call => call.sql).join('\n');
    expect(sql).toContain('CREATE OR REPLACE FUNCTION ensure_alert_handoff_partitions');
    expect(sql).toContain('CREATE OR REPLACE FUNCTION prune_old_alert_handoffs');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS alert_handoff_keys');
    expect(sql).toContain('CREATE TRIGGER trg_alert_handoffs_register_key');
    expect(db.calls.some(call => call.sql === 'SELECT ensure_alert_handoff_partitions(?) AS created' && call.params[0] === 4)).toBe(true);
    expect(db.transaction).not.toHaveBeenCalled();
  });

  test('dry run returns the plan without touching data', async () => {
    const db = inspectionDb({
      rows: 3,
      min: '2026-10-15T00:00:00.000Z',
      max: '2026-12-24T00:00:00.000Z'
    });
    const result = await migration.migrateHandoffPartitioning(db, { dryRun: true, monthsAhead: 2, now: new Date('2026-12-24T00:00:00.000Z') });
    expect(result.action).toBe('plan');
    expect(result.rows).toBe(3);
    expect(result.partitions).toBe(5);
    expect(result.statements).toHaveLength(23);
    expect(result.statements.join('\n')).toContain('CREATE TABLE IF NOT EXISTS alert_handoff_keys');
    expect(db.transaction).not.toHaveBeenCalled();
    expect(db.calls.some(call => /LOCK TABLE/.test(call.sql))).toBe(false);
  });

  test('runs the conversion and ensure step inside one transaction', async () => {
    const db = inspectionDb({
      rows: 3,
      min: '2026-10-15T00:00:00.000Z',
      max: '2026-12-24T00:00:00.000Z'
    });
    const result = await migration.migrateHandoffPartitioning(db, { monthsAhead: 2, now: new Date('2026-12-24T00:00:00.000Z') });
    expect(result).toEqual({
      action: 'migrated',
      monthsAhead: 2,
      rows: 3,
      partitions: 5,
      statements: 23
    });
    expect(db.transaction).toHaveBeenCalledTimes(1);
    const txSql = db.calls.filter(call => call.sql.startsWith('TX ')).map(call => call.sql);
    expect(txSql[0]).toContain('LOCK TABLE alert_handoffs');
    expect(txSql.some(sql => sql.includes('CREATE TABLE alert_handoffs ('))).toBe(true);
    expect(txSql.some(sql => sql.includes('PARTITION OF alert_handoffs'))).toBe(true);
    expect(txSql.some(sql => sql.includes('CREATE TABLE IF NOT EXISTS alert_handoff_keys'))).toBe(true);
    expect(txSql.some(sql => sql.includes('CREATE TRIGGER trg_alert_handoffs_register_key'))).toBe(true);
    expect(txSql.some(sql => sql.includes('DROP TABLE alert_handoffs_unpartitioned'))).toBe(true);
    expect(txSql[txSql.length - 1]).toContain('ensure_alert_handoff_partitions(?) AS created');
  });

  test('requires transaction support for the destructive path', async () => {
    const db = inspectionDb({ rows: 1, min: '2026-12-01T00:00:00.000Z', max: '2026-12-01T00:00:00.000Z' });
    delete db.transaction;
    await expect(migration.migrateHandoffPartitioning(db, { dryRun: false })).rejects.toThrow('requires transaction()');
  });
});

describe('database schema wiring', () => {
  test('migrateSchema creates the handoff retention index and maintenance functions', async () => {
    const { migrateSchema } = require('../services/database');
    const statements = [];
    const db = { query: jest.fn(async (sql) => { statements.push(String(sql)); return { rows: [] }; }) };
    await migrateSchema(db);
    const sql = statements.join('\n');
    expect(sql).toContain('CREATE INDEX IF NOT EXISTS idx_alert_handoffs_created_at ON alert_handoffs(created_at)');
    expect(sql).toContain('CREATE OR REPLACE FUNCTION ensure_alert_handoff_partitions');
    expect(sql).toContain('CREATE OR REPLACE FUNCTION prune_old_alert_handoffs');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS alert_handoffs');
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS alert_handoff_keys');
    expect(sql).toContain('CREATE TRIGGER trg_alert_handoffs_register_key');
  });
});
