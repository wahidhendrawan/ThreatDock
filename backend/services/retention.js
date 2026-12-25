/**
 * Data-retention helpers for alerts, case handoffs and audit logs.
 *
 * Defaults can be overridden with environment variables:
 *   ALERT_RETENTION_DAYS              (default 90)
 *   ALERT_HANDOFF_RETENTION_DAYS      (default 180)
 *   AUDIT_RETENTION_DAYS              (default 90)
 *   RETENTION_BATCH_SIZE              (default 5000, fallback DELETE path)
 *   HANDOFF_PARTITION_LOOKAHEAD_MONTHS (default 3, future partitions to keep)
 *
 * `alert_handoffs` pruning prefers the `prune_old_alert_handoffs(days)` SQL
 * function (created by createSchema/migration). On partitioned tables it drops
 * whole expired month partitions before deleting any remaining old rows; on a
 * plain table it simply deletes old rows. When the function is unavailable
 * (for example a database restored from an older dump) a batched DELETE is
 * used instead.
 */
const auditService = require('./audit');

const DEFAULT_ALERT_RETENTION_DAYS = 90;
const DEFAULT_HANDOFF_RETENTION_DAYS = 180;
const DEFAULT_AUDIT_RETENTION_DAYS = 90;
const DEFAULT_BATCH_SIZE = 5000;
const MIN_RETENTION_DAYS = 1;
const MAX_RETENTION_DAYS = 3650;
const MAX_BATCHES = 1000;

function parsePositiveInt(value, fallback, min, max) {
  const numeric = Number.parseInt(value, 10);
  if (!Number.isFinite(numeric)) return fallback;
  return Math.min(max, Math.max(min, numeric));
}

function parseRetentionDays(value, fallback) {
  return parsePositiveInt(value, fallback, MIN_RETENTION_DAYS, MAX_RETENTION_DAYS);
}

function getRetentionConfig(env = process.env) {
  const source = env || {};
  return {
    alerts_days: parseRetentionDays(source.ALERT_RETENTION_DAYS, DEFAULT_ALERT_RETENTION_DAYS),
    handoffs_days: parseRetentionDays(source.ALERT_HANDOFF_RETENTION_DAYS, DEFAULT_HANDOFF_RETENTION_DAYS),
    audit_days: parseRetentionDays(source.AUDIT_RETENTION_DAYS, DEFAULT_AUDIT_RETENTION_DAYS),
    batch_size: parsePositiveInt(source.RETENTION_BATCH_SIZE, DEFAULT_BATCH_SIZE, 100, 50000),
    partition_lookahead_months: parsePositiveInt(source.HANDOFF_PARTITION_LOOKAHEAD_MONTHS, 3, 0, 120)
  };
}

function isUndefinedFunctionError(err) {
  const code = err && err.code;
  const message = String((err && err.message) || '');
  return code === '42883' || code === '42P01'
    || /function .* does not exist|undefined_function|relation .* does not exist/i.test(message);
}

function rowCountOf(result) {
  if (!result) return 0;
  if (typeof result.rowCount === 'number') return result.rowCount;
  if (Array.isArray(result.rows) && result.rows[0] && result.rows[0].count !== undefined) {
    return Number(result.rows[0].count) || 0;
  }
  return 0;
}

/**
 * Delete `alert_handoffs` older than `retentionDays`.
 *
 * Returns `{ target, days, deleted, method, batches? }`. Uses the SQL function
 * when available so monthly partitions can be dropped as a unit.
 */
async function pruneOldHandoffs(db, retentionDays, options = {}) {
  if (!db || typeof db.query !== 'function') throw new Error('pruneOldHandoffs requires a database with query()');
  const days = parseRetentionDays(retentionDays, DEFAULT_HANDOFF_RETENTION_DAYS);
  const batchSize = parsePositiveInt(options.batchSize, DEFAULT_BATCH_SIZE, 100, 50000);

  if (!options.forceDelete) {
    try {
      const result = await db.query('SELECT prune_old_alert_handoffs(?) AS pruned', [days]);
      const row = result && result.rows && result.rows[0];
      if (row && row.pruned !== undefined && row.pruned !== null) {
        return { target: 'handoffs', days, deleted: Number(row.pruned) || 0, method: 'sql_function' };
      }
    } catch (err) {
      if (!isUndefinedFunctionError(err)) throw err;
    }
  }

  let deleted = 0;
  let batches = 0;
  for (let attempt = 0; attempt < MAX_BATCHES; attempt += 1) {
    const result = await db.query(
      `DELETE FROM alert_handoffs
       WHERE id IN (
         SELECT id FROM alert_handoffs
         WHERE created_at < CURRENT_TIMESTAMP - (? * INTERVAL '1 day')
         ORDER BY created_at ASC, id ASC
         LIMIT ?
       )`,
      [days, batchSize]
    );
    const removed = rowCountOf(result);
    deleted += removed;
    batches += 1;
    if (removed < batchSize) break;
  }
  return { target: 'handoffs', days, deleted, method: 'delete', batches };
}

/**
 * Prune alerts. Prefers the `prune_old_alerts(days)` function installed by
 * scripts/migrate-partitioning.js; when it is missing (fresh installs) only
 * terminal alerts whose `updated_at` is older than the retention window are
 * deleted so active investigations are never silently dropped.
 */
async function pruneOldAlerts(db, retentionDays, options = {}) {
  if (!db || typeof db.query !== 'function') throw new Error('pruneOldAlerts requires a database with query()');
  const days = parseRetentionDays(retentionDays, DEFAULT_ALERT_RETENTION_DAYS);
  if (!options.forceDelete) {
    try {
      const result = await db.query('SELECT prune_old_alerts(?) AS pruned', [days]);
      const row = result && result.rows && result.rows[0];
      if (row && row.pruned !== undefined && row.pruned !== null) {
        return { target: 'alerts', days, deleted: Number(row.pruned) || 0, method: 'sql_function' };
      }
    } catch (err) {
      if (!isUndefinedFunctionError(err)) throw err;
    }
  }
  const result = await db.query(
    `DELETE FROM alerts
     WHERE status IN ('Resolved', 'False Positive', 'Accepted Risk')
       AND updated_at < CURRENT_TIMESTAMP - (? * INTERVAL '1 day')`,
    [days]
  );
  return { target: 'alerts', days, deleted: rowCountOf(result), method: 'terminal_delete' };
}

async function pruneOldAudit(db, retentionDays) {
  const days = parseRetentionDays(retentionDays, DEFAULT_AUDIT_RETENTION_DAYS);
  const deleted = await auditService.pruneOldAuditLogs(db, days);
  return { target: 'audit', days, deleted: Number(deleted) || 0, method: 'delete' };
}

/**
 * Create/ensure future monthly `alert_handoffs` partitions. No-op on a plain
 * (non-partitioned) table.
 */
async function ensureHandoffPartitions(db, options = {}) {
  if (!db || typeof db.query !== 'function') throw new Error('ensureHandoffPartitions requires a database with query()');
  const config = getRetentionConfig(options.env || process.env);
  const monthsAhead = parsePositiveInt(
    options.monthsAhead,
    config.partition_lookahead_months,
    0,
    120
  );
  try {
    const result = await db.query('SELECT ensure_alert_handoff_partitions(?) AS created', [monthsAhead]);
    const row = result && result.rows && result.rows[0];
    return {
      target: 'handoffs',
      months_ahead: monthsAhead,
      created: Number(row && row.created) || 0,
      method: 'sql_function'
    };
  } catch (err) {
    if (!isUndefinedFunctionError(err)) throw err;
    return { target: 'handoffs', months_ahead: monthsAhead, created: 0, method: 'unavailable' };
  }
}

async function tableStats(db, table, timeColumn) {
  try {
    const result = await db.query(
      `SELECT COUNT(*)::bigint AS row_count, MIN(${timeColumn}) AS oldest, MAX(${timeColumn}) AS newest FROM ${table}`
    );
    const row = (result && result.rows && result.rows[0]) || {};
    return {
      rows: row.row_count === undefined || row.row_count === null ? null : Number(row.row_count),
      oldest: row.oldest || null,
      newest: row.newest || null
    };
  } catch (err) {
    return { rows: null, oldest: null, newest: null, error: String(err.message || err).slice(0, 200) };
  }
}

/** Retention configuration, table sizes and handoff partition state. */
async function getRetentionStatus(db, env = process.env) {
  const config = getRetentionConfig(env);
  const [handoffs, alerts, audit, parted, partitionRows] = await Promise.all([
    tableStats(db, 'alert_handoffs', 'created_at'),
    tableStats(db, 'alerts', 'updated_at'),
    tableStats(db, 'audit_logs', 'created_at'),
    db.query(
      `SELECT EXISTS (
         SELECT 1 FROM pg_partitioned_table WHERE partrelid = to_regclass('alert_handoffs')
       ) AS partitioned`
    ).then(result => Boolean(result && result.rows && result.rows[0] && result.rows[0].partitioned)).catch(() => false),
    db.query(
      `SELECT c.relname AS name
       FROM pg_inherits i
       JOIN pg_class c ON c.oid = i.inhrelid
       WHERE i.inhparent = to_regclass('alert_handoffs') AND c.relispartition
       ORDER BY c.relname`
    ).then(result => (result && result.rows ? result.rows.map(row => row.name) : [])).catch(() => [])
  ]);

  let partitioned = parted;
  if (!partitioned && partitionRows.length > 0) partitioned = true;

  return {
    generated_at: new Date().toISOString(),
    config,
    tables: {
      alert_handoffs: handoffs,
      alerts,
      audit_logs: audit
    },
    handoff_partitions: {
      partitioned,
      count: partitionRows.length,
      names: partitionRows
    }
  };
}

/**
 * Run retention for one target or all targets. `days` overrides the configured
 * window for a single target; it is rejected for `target: 'all'` so one call
 * cannot accidentally apply a short window to every dataset.
 */
async function runRetention(db, options = {}) {
  const env = options.env || process.env;
  const config = getRetentionConfig(env);
  const target = String(options.target || 'all').trim().toLowerCase();
  if (!['all', 'handoffs', 'alerts', 'audit'].includes(target)) {
    throw new Error('target must be one of: all, handoffs, alerts, audit');
  }
  let overrideDays = null;
  if (options.days !== undefined && options.days !== null && options.days !== '') {
    if (target === 'all') throw new Error('days can only be provided when target is handoffs, alerts or audit');
    if (!Number.isFinite(Number(options.days))) throw new Error('days must be a positive integer');
    overrideDays = parseRetentionDays(options.days, null);
    if (overrideDays === null) throw new Error('days must be a positive integer');
  }

  const results = [];
  if (target === 'all' || target === 'handoffs') {
    if (target === 'all') {
      try {
        const ensured = await ensureHandoffPartitions(db, { env });
        results.push({ ...ensured, phase: 'ensure_partitions' });
      } catch (err) {
        results.push({ target: 'handoffs', phase: 'ensure_partitions', error: String(err.message || err).slice(0, 200) });
      }
    }
    results.push(await pruneOldHandoffs(db, overrideDays || config.handoffs_days));
  }
  if (target === 'all' || target === 'alerts') {
    results.push(await pruneOldAlerts(db, overrideDays || config.alerts_days));
  }
  if (target === 'all' || target === 'audit') {
    results.push(await pruneOldAudit(db, overrideDays || config.audit_days));
  }
  return { target, config, results };
}

module.exports = {
  DEFAULT_ALERT_RETENTION_DAYS,
  DEFAULT_HANDOFF_RETENTION_DAYS,
  DEFAULT_AUDIT_RETENTION_DAYS,
  DEFAULT_BATCH_SIZE,
  MIN_RETENTION_DAYS,
  MAX_RETENTION_DAYS,
  parsePositiveInt,
  parseRetentionDays,
  getRetentionConfig,
  isUndefinedFunctionError,
  pruneOldHandoffs,
  pruneOldAlerts,
  pruneOldAudit,
  ensureHandoffPartitions,
  getRetentionStatus,
  runRetention
};
