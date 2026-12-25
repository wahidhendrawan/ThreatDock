/**
 * Orchestrates the optional alert_handoffs -> monthly range partition migration.
 *
 * Run through `scripts/migrate-handoff-partitioning.js`. The migration takes an
 * ACCESS EXCLUSIVE lock on alert_handoffs inside a transaction, so schedule it
 * during a maintenance window. It is idempotent: a table that is already
 * partitioned is only checked for missing future partitions.
 */
const {
  buildMigrationStatements,
  ensurePartitionsFunctionSql,
  pruneHandoffsFunctionSql,
  keyTableSql,
  keyBackfillSql,
  keyTriggerStatements
} = require('./handoffPartitioning');

function lookaheadMonths(value) {
  const numeric = Number.parseInt(value, 10);
  if (!Number.isFinite(numeric)) return 24;
  return Math.min(120, Math.max(1, numeric));
}

async function inspectTable(db) {
  const result = await db.query(
    `SELECT to_regclass('alert_handoffs') IS NOT NULL AS table_exists,
            EXISTS (
              SELECT 1 FROM pg_partitioned_table WHERE partrelid = to_regclass('alert_handoffs')
            ) AS partitioned`
  );
  const row = (result && result.rows && result.rows[0]) || {};
  return { tableExists: Boolean(row.table_exists), partitioned: Boolean(row.partitioned) };
}

async function tableSummary(db) {
  const result = await db.query(
    `SELECT COUNT(*)::bigint AS row_count, MIN(created_at) AS min_created, MAX(created_at) AS max_created
     FROM alert_handoffs`
  );
  const row = (result && result.rows && result.rows[0]) || {};
  return {
    rows: Number(row.row_count) || 0,
    minCreatedAt: row.min_created || null,
    maxCreatedAt: row.max_created || null
  };
}

async function ensureFuturePartitions(db, monthsAhead) {
  await db.query('SELECT ensure_alert_handoff_partitions(?) AS created', [monthsAhead]);
}

/**
 * @param {object} db database adapter exposing query() and transaction()
 * @param {object} [options]
 * @param {Date} [options.now]
 * @param {number} [options.monthsAhead] future partitions to pre-create (default 24, max 120)
 * @param {boolean} [options.dryRun] return the plan without touching the database
 */
async function migrateHandoffPartitioning(db, options = {}) {
  if (!db || typeof db.query !== 'function') throw new Error('migrateHandoffPartitioning requires a database with query()');
  const monthsAhead = lookaheadMonths(options.monthsAhead !== undefined ? options.monthsAhead : 24);
  const inspection = await inspectTable(db);

  if (!inspection.tableExists) {
    return {
      action: 'skipped',
      reason: 'alert_handoffs table does not exist; start the backend once to initialize the schema',
      monthsAhead
    };
  }

  if (inspection.partitioned) {
    const keyStatements = [keyTableSql(), keyBackfillSql(), ...keyTriggerStatements()];
    if (options.dryRun) {
      return {
        action: 'already_partitioned',
        monthsAhead,
        plan: [
          'ensure alert_handoff_keys + trg_alert_handoffs_register_key',
          'SELECT ensure_alert_handoff_partitions(...)'
        ]
      };
    }
    await db.query(ensurePartitionsFunctionSql());
    await db.query(pruneHandoffsFunctionSql());
    for (const statement of keyStatements) {
      await db.query(statement);
    }
    await ensureFuturePartitions(db, monthsAhead);
    return { action: 'already_partitioned', monthsAhead };
  }

  const summary = await tableSummary(db);
  const plan = buildMigrationStatements({
    minCreatedAt: summary.minCreatedAt,
    maxCreatedAt: summary.maxCreatedAt,
    now: options.now instanceof Date ? options.now : new Date(),
    monthsAhead
  });

  if (options.dryRun) {
    return {
      action: 'plan',
      monthsAhead,
      rows: summary.rows,
      partitions: plan.months.length,
      statements: plan.statements
    };
  }

  if (typeof db.transaction !== 'function') {
    throw new Error('migrateHandoffPartitioning requires transaction() support on the database adapter');
  }

  await db.transaction(async txDb => {
    for (const statement of plan.statements) {
      await txDb.query(statement);
    }
    await ensureFuturePartitions(txDb, monthsAhead);
  });

  return {
    action: 'migrated',
    monthsAhead,
    rows: summary.rows,
    partitions: plan.months.length,
    statements: plan.statements.length
  };
}

module.exports = {
  lookaheadMonths,
  inspectTable,
  tableSummary,
  migrateHandoffPartitioning
};
