/**
 * Convert `alert_handoffs` to monthly PostgreSQL range partitions keyed on
 * created_at, and install the partition-maintenance SQL functions.
 *
 * Usage:
 *   npm run migrate:handoff-partitioning
 *   npm run migrate:handoff-partitioning -- --dry-run
 *
 * The migration is idempotent and safe to re-run. It takes an ACCESS EXCLUSIVE
 * lock on alert_handoffs for the duration of the conversion, so run it during a
 * maintenance window while ingestion/triage writes are paused.
 */
const { createDatabase } = require('../services/database');
const { migrateHandoffPartitioning } = require('../services/handoffMigration');
const { getRetentionConfig } = require('../services/retention');

async function main() {
  const dryRun = process.argv.includes('--dry-run');
  const config = getRetentionConfig(process.env);
  const monthsAhead = process.env.HANDOFF_PARTITION_MIGRATION_MONTHS || 24;
  const db = createDatabase();
  let exitCode = 0;
  try {
    const result = await migrateHandoffPartitioning(db, { dryRun, monthsAhead });
    if (result.action === 'skipped') {
      console.error(`Migration skipped: ${result.reason}`);
      exitCode = 1;
    } else if (result.action === 'plan') {
      console.log(`Dry run: ${result.rows} existing row(s), ${result.partitions} monthly partition(s) would be created.`);
      result.statements.forEach((statement, index) => {
        console.log(`-- ${index + 1}`);
        console.log(`${statement};`);
      });
    } else if (result.action === 'already_partitioned') {
      console.log(`alert_handoffs is already partitioned; future partitions ensured (lookahead ${result.monthsAhead} months).`);
    } else {
      console.log(`Migrated alert_handoffs to monthly partitions: ${result.rows} row(s), ${result.partitions} partition(s), lookahead ${result.monthsAhead} months.`);
    }
    console.log(`Retention window: alerts ${config.alerts_days}d, handoffs ${config.handoffs_days}d, audit ${config.audit_days}d.`);
  } catch (err) {
    console.error('Handoff partitioning migration failed:', err.message);
    exitCode = 1;
  } finally {
    try {
      await db.close();
    } catch {
      // The pool may already be closed after a connection failure.
    }
  }
  process.exit(exitCode);
}

main();
