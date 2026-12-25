/**
 * SQL builders for monthly range partitioning of `alert_handoffs`.
 *
 * ThreatDock keeps a plain `alert_handoffs` table on fresh installs so existing
 * deployments and the callback-style test fake keep working. Operators can run
 * `npm run migrate:handoff-partitioning` (scripts/migrate-handoff-partitioning.js)
 * to convert the table to PostgreSQL declarative range partitions keyed on
 * `created_at`, month by month.
 *
 * The maintenance functions below are also created by `createSchema`, so
 * retention pruning works on both plain and partitioned tables.
 */

const HANDOFF_COLUMNS = [
  'id',
  'tenant_id',
  'case_key',
  'title',
  'destination',
  'status',
  'alert_ids',
  'payload',
  'notes',
  'delivery_status',
  'delivery_error',
  'webhook_host',
  'created_by',
  'created_at',
  'delivered_at'
];

const PARTITION_TABLE_PREFIX = 'alert_handoffs_';

function pad2(value) {
  return String(value).padStart(2, '0');
}

function monthStartUtc(value) {
  const date = value instanceof Date ? value : new Date(value);
  const safe = Number.isNaN(date.getTime()) ? new Date() : date;
  return new Date(Date.UTC(safe.getUTCFullYear(), safe.getUTCMonth(), 1, 0, 0, 0, 0));
}

function addMonthsUtc(date, months) {
  const base = monthStartUtc(date);
  return new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth() + months, 1, 0, 0, 0, 0));
}

function partitionNameFor(value) {
  const month = monthStartUtc(value);
  return `${PARTITION_TABLE_PREFIX}${month.getUTCFullYear()}_${pad2(month.getUTCMonth() + 1)}`;
}

function partitionBoundsFor(value) {
  const from = monthStartUtc(value);
  const to = addMonthsUtc(from, 1);
  return { from: from.toISOString(), to: to.toISOString() };
}

/** Inclusive list of UTC month starts between two dates. */
function monthsBetween(startValue, endValue, options = {}) {
  const maxMonths = options.maxMonths || 240;
  let current = monthStartUtc(startValue);
  const end = monthStartUtc(endValue);
  const months = [];
  while (current.getTime() <= end.getTime()) {
    months.push(new Date(current.getTime()));
    if (months.length > maxMonths) {
      throw new Error(`Partition range exceeds ${maxMonths} months; refusing to create an excessive number of partitions`);
    }
    current = addMonthsUtc(current, 1);
  }
  return months;
}

function partitionStatementsForMonths(months) {
  return months.map(month => {
    const bounds = partitionBoundsFor(month);
    return `CREATE TABLE IF NOT EXISTS ${partitionNameFor(month)} PARTITION OF alert_handoffs FOR VALUES FROM ('${bounds.from}') TO ('${bounds.to}')`;
  });
}

function parentTableSql() {
  return `CREATE TABLE alert_handoffs (
    id INTEGER NOT NULL DEFAULT nextval('alert_handoffs_id_seq'),
    tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_key TEXT NOT NULL,
    title TEXT NOT NULL,
    destination TEXT NOT NULL DEFAULT 'generic',
    status TEXT NOT NULL DEFAULT 'recorded',
    alert_ids TEXT NOT NULL DEFAULT '[]',
    payload TEXT NOT NULL DEFAULT '{}',
    notes TEXT,
    delivery_status TEXT,
    delivery_error TEXT,
    webhook_host TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    delivered_at TIMESTAMPTZ,
    PRIMARY KEY (id, created_at),
    UNIQUE (tenant_id, case_key, created_at)
  ) PARTITION BY RANGE (created_at)`;
}

function indexStatements() {
  return [
    'CREATE INDEX IF NOT EXISTS idx_alert_handoffs_tenant_created ON alert_handoffs (tenant_id, created_at DESC)',
    'CREATE INDEX IF NOT EXISTS idx_alert_handoffs_tenant_status ON alert_handoffs (tenant_id, status)',
    'CREATE INDEX IF NOT EXISTS idx_alert_handoffs_created_at ON alert_handoffs (created_at)'
  ];
}

/**
 * A partitioned table cannot enforce a plain UNIQUE (tenant_id, case_key) key:
 * PostgreSQL requires the partition key in every unique constraint. Keep a
 * small non-partitioned key registry and populate it from a BEFORE INSERT
 * trigger so case_key stays globally unique across all partitions, exactly as
 * on the plain table.
 */
function keyTableSql() {
  return `CREATE TABLE IF NOT EXISTS alert_handoff_keys (
    tenant_id INTEGER NOT NULL,
    case_key TEXT NOT NULL,
    PRIMARY KEY (tenant_id, case_key)
  )`;
}

function keyBackfillSql() {
  return `INSERT INTO alert_handoff_keys (tenant_id, case_key)
    SELECT tenant_id, case_key FROM alert_handoffs
    ON CONFLICT (tenant_id, case_key) DO NOTHING`;
}

function keyTriggerStatements() {
  return [
    `CREATE OR REPLACE FUNCTION register_alert_handoff_key()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO alert_handoff_keys (tenant_id, case_key)
  VALUES (NEW.tenant_id, NEW.case_key);
  RETURN NEW;
END;
$$ LANGUAGE plpgsql`,
    'DROP TRIGGER IF EXISTS trg_alert_handoffs_register_key ON alert_handoffs',
    `CREATE TRIGGER trg_alert_handoffs_register_key
      BEFORE INSERT ON alert_handoffs
      FOR EACH ROW EXECUTE FUNCTION register_alert_handoff_key()`
  ];
}

function ensurePartitionsFunctionSql() {
  return `CREATE OR REPLACE FUNCTION ensure_alert_handoff_partitions(months_ahead INTEGER DEFAULT 3)
RETURNS INTEGER AS $$
DECLARE
  is_partitioned BOOLEAN;
  month_start TIMESTAMPTZ;
  next_start TIMESTAMPTZ;
  part_name TEXT;
  created INTEGER := 0;
  i INTEGER := 0;
  ahead INTEGER;
BEGIN
  ahead := GREATEST(0, LEAST(COALESCE(months_ahead, 3), 120));
  SELECT EXISTS (
    SELECT 1 FROM pg_partitioned_table WHERE partrelid = 'alert_handoffs'::regclass
  ) INTO is_partitioned;
  IF NOT is_partitioned THEN
    RETURN 0;
  END IF;
  month_start := date_trunc('month', CURRENT_TIMESTAMP AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
  WHILE i <= ahead LOOP
    next_start := month_start + INTERVAL '1 month';
    part_name := 'alert_handoffs_' || to_char(month_start AT TIME ZONE 'UTC', 'YYYY_MM');
    IF to_regclass(part_name) IS NULL THEN
      EXECUTE format(
        'CREATE TABLE %I PARTITION OF alert_handoffs FOR VALUES FROM (%L) TO (%L)',
        part_name,
        to_char(month_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        to_char(next_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
      );
      created := created + 1;
    END IF;
    month_start := next_start;
    i := i + 1;
  END LOOP;
  RETURN created;
EXCEPTION
  WHEN undefined_table THEN
    RETURN 0;
END;
$$ LANGUAGE plpgsql`;
}

function pruneHandoffsFunctionSql() {
  return `CREATE OR REPLACE FUNCTION prune_old_alert_handoffs(retention_days INTEGER DEFAULT 180)
RETURNS INTEGER AS $$
DECLARE
  cutoff TIMESTAMPTZ;
  is_partitioned BOOLEAN;
  partition_names TEXT[];
  part_name TEXT;
  part_match TEXT[];
  part_rows INTEGER;
  dropped INTEGER := 0;
  deleted INTEGER := 0;
BEGIN
  IF retention_days IS NULL OR retention_days < 1 THEN
    RAISE EXCEPTION 'retention_days must be a positive integer';
  END IF;
  cutoff := CURRENT_TIMESTAMP - (retention_days || ' days')::INTERVAL;
  SELECT EXISTS (
    SELECT 1 FROM pg_partitioned_table WHERE partrelid = 'alert_handoffs'::regclass
  ) INTO is_partitioned;
  IF is_partitioned THEN
    SELECT array_agg(c.relname ORDER BY c.relname) INTO partition_names
      FROM pg_inherits i
      JOIN pg_class c ON c.oid = i.inhrelid
      WHERE i.inhparent = 'alert_handoffs'::regclass
        AND c.relispartition;
    IF partition_names IS NOT NULL THEN
      FOREACH part_name IN ARRAY partition_names LOOP
      part_match := regexp_match(part_name, '^alert_handoffs_([0-9]{4})_([0-9]{2})$');
      IF part_match IS NOT NULL THEN
        IF make_timestamptz(part_match[1]::INTEGER, part_match[2]::INTEGER, 1, 0, 0, 0, 'UTC') + INTERVAL '1 month' <= cutoff THEN
          EXECUTE format('SELECT count(*) FROM %I', part_name) INTO part_rows;
          EXECUTE format('DROP TABLE %I', part_name);
          dropped := dropped + COALESCE(part_rows, 0);
        END IF;
      END IF;
      END LOOP;
    END IF;
  END IF;
  DELETE FROM alert_handoffs WHERE created_at < cutoff;
  GET DIAGNOSTICS deleted = ROW_COUNT;
  RETURN dropped + deleted;
EXCEPTION
  WHEN undefined_table THEN
    RETURN 0;
END;
$$ LANGUAGE plpgsql`;
}

/**
 * Build the statements that convert an existing plain alert_handoffs table to
 * monthly range partitions. Run inside a transaction after printing the plan.
 *
 * @param {object} options
 * @param {Date|string} options.minCreatedAt earliest existing created_at
 * @param {Date|string} options.maxCreatedAt latest existing created_at
 * @param {Date} [options.now]
 * @param {number} [options.monthsAhead] future months to pre-create (default 24)
 */
function buildMigrationStatements(options = {}) {
  const now = options.now instanceof Date ? options.now : new Date();
  const monthsAhead = Math.min(120, Math.max(1, Number.parseInt(options.monthsAhead, 10) || 24));
  const minCreated = options.minCreatedAt ? new Date(options.minCreatedAt) : now;
  const maxCreated = options.maxCreatedAt ? new Date(options.maxCreatedAt) : now;
  const earliestMonth = monthStartUtc(Number.isNaN(minCreated.getTime()) ? now : minCreated);
  const latestMonth = monthStartUtc(Number.isNaN(maxCreated.getTime()) ? now : maxCreated);
  const futureMonth = addMonthsUtc(now, monthsAhead);
  const lastMonth = new Date(Math.max(latestMonth.getTime(), futureMonth.getTime()));
  const months = monthsBetween(earliestMonth, lastMonth);

  const copyColumns = HANDOFF_COLUMNS.join(', ');
  const copySelect = HANDOFF_COLUMNS
    .map(column => (column === 'created_at' ? 'COALESCE(created_at, CURRENT_TIMESTAMP)' : column))
    .join(', ');

  const statements = [
    'LOCK TABLE alert_handoffs IN ACCESS EXCLUSIVE MODE',
    'ALTER TABLE alert_handoffs RENAME TO alert_handoffs_unpartitioned',
    'CREATE SEQUENCE IF NOT EXISTS alert_handoffs_id_seq',
    'ALTER SEQUENCE alert_handoffs_id_seq OWNED BY NONE',
    keyTableSql(),
    parentTableSql(),
    ...partitionStatementsForMonths(months),
    `INSERT INTO alert_handoffs (${copyColumns}) SELECT ${copySelect} FROM alert_handoffs_unpartitioned`,
    "SELECT setval('alert_handoffs_id_seq', COALESCE((SELECT MAX(id) FROM alert_handoffs), 0) + 1, false)",
    keyBackfillSql(),
    ...keyTriggerStatements(),
    'DROP TABLE alert_handoffs_unpartitioned',
    ...indexStatements(),
    ensurePartitionsFunctionSql(),
    pruneHandoffsFunctionSql()
  ];
  return { statements, months, monthsAhead };
}

module.exports = {
  HANDOFF_COLUMNS,
  PARTITION_TABLE_PREFIX,
  monthStartUtc,
  addMonthsUtc,
  partitionNameFor,
  partitionBoundsFor,
  monthsBetween,
  partitionStatementsForMonths,
  parentTableSql,
  indexStatements,
  keyTableSql,
  keyBackfillSql,
  keyTriggerStatements,
  ensurePartitionsFunctionSql,
  pruneHandoffsFunctionSql,
  buildMigrationStatements
};
