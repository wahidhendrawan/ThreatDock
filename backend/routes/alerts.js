const express = require('express');
const { requireRole } = require('../services/identity');
const { auditLog, actorName } = require('../services/audit');
const dbUtil = require('../services/db');
const triage = require('../services/triage');
const fuzzyDedupe = require('../services/fuzzyDedupe');
const handoffService = require('../services/handoff');

const ALERT_ORDER = " ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END, date DESC";
const MAX_FATIGUE_ALERTS = 20000;

/**
 * Simple schema validation for advanced filter queries.
 * Supports operators: eq, ne, gte, lte, in, nin, contains
 * Returns { valid: boolean, errors: string[], parsed: object }
 */
function validateAdvancedFilter(filter) {
  const errors = [];
  const parsed = {};
  
  if (!filter || typeof filter !== 'object') {
    return { valid: true, errors: [], parsed: {} };
  }
  
  const allowedFields = ['severity', 'source', 'status', 'priority', 'attack_phase', 'assignee', 'date'];
  const allowedOperators = ['eq', 'ne', 'gte', 'lte', 'in', 'nin', 'contains'];
  
  for (const [field, conditions] of Object.entries(filter)) {
    if (!allowedFields.includes(field)) {
      errors.push(`Unknown field: ${field}`);
      continue;
    }
    if (typeof conditions !== 'object' || conditions === null) {
      parsed[field] = { eq: conditions };
      continue;
    }
    parsed[field] = {};
    for (const [op, value] of Object.entries(conditions)) {
      if (!allowedOperators.includes(op)) {
        errors.push(`Unknown operator: ${op} for field ${field}`);
        continue;
      }
      // Validate value types
      if (op === 'in' || op === 'nin') {
        if (!Array.isArray(value)) {
          errors.push(`Operator ${op} requires an array value for field ${field}`);
          continue;
        }
        parsed[field][op] = value.map(v => String(v).slice(0, 200));
      } else if (op === 'contains') {
        parsed[field][op] = String(value).slice(0, 200);
      } else {
        parsed[field][op] = String(value).slice(0, 200);
      }
    }
  }
  
  return { valid: errors.length === 0, errors, parsed };
}

/**
 * Build SQL WHERE conditions from parsed filter object.
 */
function buildFilterConditions(parsed, tenantId) {
  const conditions = ['tenant_id = ?'];
  const params = [tenantId];
  
  for (const [field, ops] of Object.entries(parsed)) {
    const dbField = field === 'date' ? 'date' : field;
    
    if (ops.eq !== undefined) {
      conditions.push(`${dbField} = ?`);
      params.push(ops.eq);
    }
    if (ops.ne !== undefined) {
      conditions.push(`${dbField} != ?`);
      params.push(ops.ne);
    }
    if (ops.gte !== undefined) {
      conditions.push(`${dbField} >= ?`);
      params.push(ops.gte);
    }
    if (ops.lte !== undefined) {
      conditions.push(`${dbField} <= ?`);
      params.push(ops.lte);
    }
    if (ops.in !== undefined && Array.isArray(ops.in) && ops.in.length > 0) {
      const placeholders = ops.in.map(() => '?').join(', ');
      conditions.push(`${dbField} IN (${placeholders})`);
      params.push(...ops.in);
    }
    if (ops.nin !== undefined && Array.isArray(ops.nin) && ops.nin.length > 0) {
      const placeholders = ops.nin.map(() => '?').join(', ');
      conditions.push(`${dbField} NOT IN (${placeholders})`);
      params.push(...ops.nin);
    }
    if (ops.contains !== undefined) {
      conditions.push(`${dbField} LIKE ?`);
      params.push(`%${ops.contains}%`);
    }
  }
  
  return { where: `WHERE ${conditions.join(' AND ')}`, params };
}

/** Build tenant-scoped WHERE conditions shared by list, export and analytics. */
function buildAlertConditions(query, tenantId) {
  const conditions = ['tenant_id = ?'];
  const params = [tenantId];
  const { severity, source, start, end, status, search: rawSearch, suppressed } = query || {};
  if (severity) { conditions.push('severity = ?'); params.push(severity); }
  if (source) { conditions.push('source = ?'); params.push(source); }
  if (start) { conditions.push('date >= ?'); params.push(start); }
  if (end) { conditions.push('date <= ?'); params.push(end); }
  if (status) { conditions.push('status = ?'); params.push(status); }
  if (rawSearch) {
    conditions.push('(title LIKE ? OR "externalId" LIKE ? OR source LIKE ?)');
    const value = `%${rawSearch}%`;
    params.push(value, value, value);
  }
  if (suppressed === 'true') {
    conditions.push('suppressed_until IS NOT NULL AND suppressed_until > NOW()');
  } else if (suppressed === 'false') {
    conditions.push('(suppressed_until IS NULL OR suppressed_until <= NOW())');
  }
  return { conditions, params };
}

/** Build WHERE conditions for a handoff selection (filters default to active alerts). */
function buildHandoffConditions(filters, tenantId) {
  const conditions = ['tenant_id = ?'];
  const params = [tenantId];
  const selected = filters || {};
  if (selected.severity) { conditions.push('severity = ?'); params.push(selected.severity); }
  if (selected.source) { conditions.push('source = ?'); params.push(selected.source); }
  if (selected.start) { conditions.push('date >= ?'); params.push(selected.start); }
  if (selected.end) { conditions.push('date <= ?'); params.push(selected.end); }
  if (selected.search) {
    conditions.push('(title LIKE ? OR "externalId" LIKE ? OR source LIKE ?)');
    const value = `%${selected.search}%`;
    params.push(value, value, value);
  }
  if (selected.suppressed === 'true') {
    conditions.push('suppressed_until IS NOT NULL AND suppressed_until > NOW()');
  } else if (selected.suppressed === 'false') {
    conditions.push('(suppressed_until IS NULL OR suppressed_until <= NOW())');
  }
  if (selected.status === 'Active') {
    conditions.push("status IN ('Open', 'In Progress')");
  } else if (selected.status) {
    conditions.push('status = ?');
    params.push(selected.status);
  } else {
    conditions.push("status IN ('Open', 'In Progress')");
  }
  return { conditions, params };
}

function parseJsonArray(value) {
  try {
    const parsed = JSON.parse(value || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function parseJsonObject(value) {
  try {
    const parsed = JSON.parse(value || '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function pickTriageFields(alert) {
  if (!alert) return null;
  return {
    id: alert.id,
    status: alert.status,
    assignee: alert.assignee,
    priority: alert.priority,
    sla_due: alert.sla_due,
    attack_phase: alert.attack_phase,
    tags: triage.parseTags(alert.tags),
    case_summary: alert.case_summary,
    suppressed_until: alert.suppressed_until,
    suppressed_reason: alert.suppressed_reason
  };
}

function isValidGroupKey(value) {
  return typeof value === 'string' && /^[a-z]+:[A-Za-z0-9._:-]{1,180}$/.test(value.trim());
}

function validateAlertIdList(raw, max) {
  if (!Array.isArray(raw) || raw.length === 0) {
    return { valid: false, errors: ['alert_ids must be a non-empty array of alert ids'], ids: [] };
  }
  if (raw.length > max) {
    return { valid: false, errors: [`alert_ids supports at most ${max} alerts per request`], ids: [] };
  }
  const ids = [];
  for (const candidate of raw) {
    const id = Number(candidate);
    if (!Number.isInteger(id) || id <= 0) {
      return { valid: false, errors: ['alert_ids must contain positive integers'], ids: [] };
    }
    if (!ids.includes(id)) ids.push(id);
  }
  return { valid: true, errors: [], ids };
}

/** Load recent tenant alerts and report whether the limit truncated the set. */
async function loadTenantAlerts(db, tenantId, query, limit) {
  const { conditions, params } = buildAlertConditions(query, tenantId);
  const rows = await dbUtil.all(
    db,
    `SELECT * FROM alerts WHERE ${conditions.join(' AND ')}${ALERT_ORDER} LIMIT ?`,
    [...params, limit + 1]
  );
  const truncated = rows.length > limit;
  return { alerts: truncated ? rows.slice(0, limit) : rows, truncated };
}

async function findActiveGroup(db, tenantId, groupKey) {
  const { conditions, params } = buildAlertConditions({}, tenantId);
  const rows = await dbUtil.all(
    db,
    `SELECT * FROM alerts WHERE ${conditions.join(' AND ')}${ALERT_ORDER} LIMIT ?`,
    [...params, triage.MAX_EXPORT_ALERTS + 1]
  );
  const truncated = rows.length > triage.MAX_EXPORT_ALERTS;
  const alerts = truncated ? rows.slice(0, triage.MAX_EXPORT_ALERTS) : rows;
  if (fuzzyDedupe.parseFuzzyGroupKey(groupKey)) {
    return fuzzyDedupe.resolveFuzzyGroup(alerts, groupKey, { scope: 'active', truncated });
  }
  const { groups } = triage.buildDedupeGroups(alerts, {
    scope: 'active',
    includeSingletons: true,
    truncated
  });
  return groups.find(group => group.group_key === groupKey) || null;
}

function firstQueryValue(value) {
  return Array.isArray(value) ? value[0] : value;
}

/** Validate the optional fuzzy-dedupe query parameters for GET /groups. */
function parseGroupingOptions(query) {
  const rawMode = firstQueryValue(query.mode);
  let mode = 'deterministic';
  if (rawMode !== undefined && rawMode !== '') {
    const candidate = String(rawMode).trim().toLowerCase();
    if (candidate === 'fuzzy') mode = 'fuzzy';
    else if (candidate !== 'deterministic' && candidate !== 'exact') {
      return { valid: false, error: 'mode must be one of: deterministic, fuzzy' };
    }
  }
  let threshold = fuzzyDedupe.DEFAULT_THRESHOLD;
  const rawThreshold = firstQueryValue(query.threshold);
  if (rawThreshold !== undefined && rawThreshold !== '') {
    const numeric = Number(rawThreshold);
    if (!Number.isFinite(numeric) || numeric < fuzzyDedupe.MIN_THRESHOLD || numeric > fuzzyDedupe.MAX_THRESHOLD) {
      return {
        valid: false,
        error: `threshold must be a number between ${fuzzyDedupe.MIN_THRESHOLD} and ${fuzzyDedupe.MAX_THRESHOLD}`
      };
    }
    threshold = fuzzyDedupe.clampThreshold(numeric);
  }
  return { valid: true, mode, threshold };
}

/** Tenant-isolated alert triage, dedupe, export and case-handoff routes. */
module.exports = function createAlertsRouter(db) {
  const router = express.Router();

  router.get('/', requireRole('viewer'), async (req, res) => {
    try {
      const { conditions, params } = buildAlertConditions(req.query, req.tenant_id);
      const where = ` WHERE ${conditions.join(' AND ')}`;
      const order = ALERT_ORDER;
      const hasPagination = req.query.page !== undefined || req.query.limit !== undefined;
      if (!hasPagination) {
        const rows = await dbUtil.all(db, `SELECT * FROM alerts${where}${order}`, params);
        return res.json(rows || []);
      }
      const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
      const limit = Math.min(500, Math.max(1, Number.parseInt(req.query.limit, 10) || 100));
      const offset = (page - 1) * limit;
      const countRow = await dbUtil.get(db, `SELECT COUNT(*) AS count FROM alerts${where}`, params);
      const rows = await dbUtil.all(db, `SELECT * FROM alerts${where}${order} LIMIT ? OFFSET ?`, [...params, limit, offset]);
      return res.json({ data: rows || [], total: Number(countRow && countRow.count) || 0, page, limit });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * POST /filter applies a validated, tenant-scoped advanced filter.
   * The filter structure is `{ field: { operator: value } }`; supported
   * fields and operators are allow-listed by validateAdvancedFilter above.
   */
  router.post('/filter', requireRole('viewer'), (req, res) => {
    const validation = validateAdvancedFilter(req.body?.filter);
    if (!validation.valid) {
      return res.status(400).json({ error: 'Invalid advanced filter', details: validation.errors });
    }

    const page = Math.max(1, Number.parseInt(req.body?.page, 10) || 1);
    const limit = Math.min(500, Math.max(1, Number.parseInt(req.body?.limit, 10) || 100));
    const offset = (page - 1) * limit;
    const { where, params } = buildFilterConditions(validation.parsed, req.tenant_id);
    const order = ALERT_ORDER;

    return db.get(`SELECT COUNT(*) AS count FROM alerts ${where}`, params, (countErr, countRow) => {
      if (countErr) return res.status(500).json({ error: 'Internal server error' });
      return db.all(
        `SELECT * FROM alerts ${where}${order} LIMIT ? OFFSET ?`,
        [...params, limit, offset],
        (err, rows) => {
          if (err) return res.status(500).json({ error: 'Internal server error' });
          return res.json({
            data: rows || [],
            total: Number(countRow?.count) || 0,
            page,
            limit,
            filter: validation.parsed
          });
        }
      );
    });
  });

  /**
   * GET /export — SIEM / case-handoff export.
   *
   * format=security-findings (default) returns a security-findings v0.1 bundle;
   * format=json returns the raw alert rows; format=csv returns a spreadsheet /
   * SIEM friendly CSV. `limit` defaults to 1000 and is capped at 5000.
   */
  router.get('/export', requireRole('viewer'), async (req, res) => {
    try {
      const format = String(req.query.format || 'security-findings').trim().toLowerCase();
      if (!['security-findings', 'json', 'csv'].includes(format)) {
        return res.status(400).json({ error: 'format must be one of: security-findings, json, csv' });
      }
      const requested = Number.parseInt(req.query.limit, 10);
      const limit = Math.min(triage.MAX_EXPORT_ALERTS, Math.max(1, Number.isFinite(requested) ? requested : 1000));
      const { alerts, truncated } = await loadTenantAlerts(db, req.tenant_id, req.query, limit);
      const filters = {
        severity: req.query.severity || null,
        source: req.query.source || null,
        status: req.query.status || null,
        search: req.query.search || null,
        start: req.query.start || null,
        end: req.query.end || null,
        suppressed: req.query.suppressed || null
      };

      await auditLog(db, {
        tenant_id: req.tenant_id,
        actor: req.user,
        event_name: 'alerts_exported',
        entity_type: 'export',
        entity_id: format,
        status: 'success',
        metadata: { format, count: alerts.length, truncated, filters }
      });

      res.set('X-ThreatDock-Export-Count', String(alerts.length));
      res.set('X-ThreatDock-Export-Truncated', truncated ? 'true' : 'false');

      if (format === 'json') return res.json(alerts);
      if (format === 'csv') {
        const date = new Date().toISOString().slice(0, 10);
        res.set('Content-Type', 'text/csv; charset=utf-8');
        res.set('Content-Disposition', `attachment; filename="threatdock-alerts-${date}.csv"`);
        return res.send(triage.buildAlertsCsv(alerts));
      }

      const bundle = triage.buildSecurityFindingsBundle(alerts, {
        tenantId: req.tenant_id,
        actor: actorName(req.user),
        filters,
        limit,
        truncated
      });
      return res.json(bundle);
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * GET /fatigue — alert-fatigue metrics for the caller's tenant.
   *
   * Metrics describe Open/In Progress ("active") alerts and exclude currently
   * suppressed alerts from the actionable backlog, aging, SLA and workload
   * counters. See docs/ALERT_TRIAGE_HANDOFF.md for the field definitions.
   */
  router.get('/fatigue', requireRole('viewer'), async (req, res) => {
    try {
      const requested = Number.parseInt(req.query.limit, 10);
      const limit = Math.min(MAX_FATIGUE_ALERTS, Math.max(1, Number.isFinite(requested) ? requested : MAX_FATIGUE_ALERTS));
      const { alerts, truncated } = await loadTenantAlerts(db, req.tenant_id, req.query, limit);
      const metrics = triage.computeFatigueMetrics(alerts, { truncated });
      return res.json({ ...metrics, limit });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * GET /groups — duplicate/correlation clusters used for bulk triage.
   *
   * Default scope is active alerts; pass scope=all to include resolved or
   * dismissed alerts, and include_singletons=true to include unclustered alerts.
   */
  router.get('/groups', requireRole('viewer'), async (req, res) => {
    try {
      const grouping = parseGroupingOptions(req.query);
      if (!grouping.valid) return res.status(400).json({ error: grouping.error });
      const scope = String(req.query.scope || 'active').toLowerCase() === 'all' ? 'all' : 'active';
      const includeSingletons = ['true', '1', 'yes'].includes(String(req.query.include_singletons || '').toLowerCase());
      const rawMinSize = Number.parseInt(req.query.min_size, 10);
      const minSize = Math.min(50, Math.max(2, Number.isFinite(rawMinSize) ? rawMinSize : 2));
      const requested = Number.parseInt(req.query.limit, 10);
      const limit = Math.min(triage.MAX_EXPORT_ALERTS, Math.max(1, Number.isFinite(requested) ? requested : triage.MAX_EXPORT_ALERTS));
      const { alerts, truncated } = await loadTenantAlerts(db, req.tenant_id, req.query, limit);
      const result = grouping.mode === 'fuzzy'
        ? fuzzyDedupe.buildFuzzyGroups(alerts, {
          scope,
          includeSingletons,
          minSize,
          threshold: grouping.threshold,
          truncated
        })
        : triage.buildDedupeGroups(alerts, { scope, includeSingletons, minSize, truncated });
      return res.json({ ...result, limit });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * POST /triage — bulk triage, assignment, suppression and group triage.
   *
   * Body: { alert_ids?: number[], group_key?: string, ...triage fields }.
   * Exactly one of alert_ids or group_key is required (max 500 alerts). Each
   * updated alert produces an audit event and is returned in `alerts`.
   */
  router.post('/triage', requireRole('editor'), async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      const hasIds = body.alert_ids !== undefined && body.alert_ids !== null;
      const hasGroup = body.group_key !== undefined && body.group_key !== null && body.group_key !== '';
      if (hasIds && hasGroup) {
        return res.status(400).json({ error: 'alert_ids and group_key cannot be combined' });
      }
      if (!hasIds && !hasGroup) {
        return res.status(400).json({ error: 'alert_ids or group_key is required' });
      }

      let targetIds;
      let pendingGroupKey = null;
      if (hasIds) {
        const list = validateAlertIdList(body.alert_ids, triage.MAX_TRIAGE_ALERTS);
        if (!list.valid) return res.status(400).json({ error: list.errors[0], details: list.errors });
        targetIds = list.ids;
      } else {
        if (!isValidGroupKey(body.group_key)) {
          return res.status(400).json({ error: 'group_key is not a recognised duplicate-group key (see GET /api/alerts/groups)' });
        }
        pendingGroupKey = body.group_key.trim();
      }

      const updateBody = {};
      for (const [key, value] of Object.entries(body)) {
        if (key !== 'alert_ids' && key !== 'group_key') updateBody[key] = value;
      }
      const validation = triage.validateAlertUpdates(updateBody, { strict: true });
      if (!validation.valid) {
        return res.status(400).json({ error: validation.errors[0], details: validation.errors });
      }

      if (pendingGroupKey) {
        const group = await findActiveGroup(db, req.tenant_id, pendingGroupKey);
        if (!group) return res.status(404).json({ error: 'Alert group not found' });
        if (group.alert_ids.length > triage.MAX_TRIAGE_ALERTS) {
          return res.status(400).json({ error: `Alert group exceeds the ${triage.MAX_TRIAGE_ALERTS}-alert triage limit` });
        }
        targetIds = group.alert_ids;
      }

      const updates = validation.updates;
      const onlySuppression = Object.keys(updates).every(key => key === 'suppressed_until' || key === 'suppressed_reason');
      const eventName = onlySuppression
        ? (updates.suppressed_until ? 'alert_suppressed' : 'alert_unsuppressed')
        : 'alert_triage_updated';
      const { assignments, params } = triage.buildUpdateSql(updates);

      const updatedAlerts = [];
      const skipped = [];
      for (const id of targetIds) {
        const before = await dbUtil.get(db, 'SELECT * FROM alerts WHERE id = ? AND tenant_id = ?', [id, req.tenant_id]);
        if (!before) {
          skipped.push({ id, reason: 'not_found' });
          continue;
        }
        await dbUtil.run(
          db,
          `UPDATE alerts SET ${assignments.join(', ')}, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
          [...params, id, req.tenant_id]
        );
        const after = await dbUtil.get(db, 'SELECT * FROM alerts WHERE id = ? AND tenant_id = ?', [id, req.tenant_id]);
        if (after) updatedAlerts.push(after);
        await auditLog(db, {
          tenant_id: req.tenant_id,
          actor: req.user,
          event_name: eventName,
          entity_type: 'alert',
          entity_id: id,
          status: 'success',
          metadata: { alert_id: id, before: pickTriageFields(before), after: pickTriageFields(after), fields: Object.keys(updates) }
        });
      }

      if (updatedAlerts.length === 0) {
        return res.status(404).json({ error: 'No matching alerts found', skipped });
      }
      return res.json({ updated: updatedAlerts.length, skipped, alerts: updatedAlerts });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * GET /handoffs — recorded case handoffs for the caller's tenant (metadata
   * only; fetch one handoff for the full bundle).
   */
  router.get('/handoffs', requireRole('viewer'), async (req, res) => {
    try {
      const conditions = ['tenant_id = ?'];
      const params = [req.tenant_id];
      if (req.query.status) { conditions.push('status = ?'); params.push(String(req.query.status)); }
      if (req.query.destination) { conditions.push('destination = ?'); params.push(String(req.query.destination)); }
      const requested = Number.parseInt(req.query.limit, 10);
      const limit = Math.min(500, Math.max(1, Number.isFinite(requested) ? requested : 50));
      const rows = await dbUtil.all(
        db,
        `SELECT id, tenant_id, case_key, title, destination, status, alert_ids, notes, delivery_status, delivery_error, webhook_host, created_by, created_at, delivered_at
         FROM alert_handoffs WHERE ${conditions.join(' AND ')} ORDER BY created_at DESC, id DESC LIMIT ?`,
        [...params, limit]
      );
      return res.json(rows.map(row => ({ ...row, alert_ids: parseJsonArray(row.alert_ids) })));
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/handoffs/:id', requireRole('viewer'), async (req, res) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid handoff id' });
      const row = await dbUtil.get(db, 'SELECT * FROM alert_handoffs WHERE id = ? AND tenant_id = ?', [id, req.tenant_id]);
      if (!row) return res.status(404).json({ error: 'Handoff not found' });
      const payload = parseJsonObject(row.payload);
      return res.json({
        id: row.id,
        tenant_id: row.tenant_id,
        case_key: row.case_key,
        title: row.title,
        destination: row.destination,
        status: row.status,
        alert_ids: parseJsonArray(row.alert_ids),
        notes: row.notes,
        delivery_status: row.delivery_status,
        delivery_error: row.delivery_error,
        webhook_host: row.webhook_host,
        created_by: row.created_by,
        created_at: row.created_at,
        delivered_at: row.delivered_at,
        handoff: payload.handoff || null,
        bundle: payload.bundle || null
      });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * POST /handoffs/:id/retry — redeliver a recorded/failed handoff using the
   * payload stored at creation time. A handoff that is already delivered is
   * rejected with 409 to avoid creating duplicate cases.
   */
  router.post('/handoffs/:id/retry', requireRole('editor'), async (req, res) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid handoff id' });
      const row = await dbUtil.get(db, 'SELECT * FROM alert_handoffs WHERE id = ? AND tenant_id = ?', [id, req.tenant_id]);
      if (!row) return res.status(404).json({ error: 'Handoff not found' });
      if (row.status === 'delivered') {
        return res.status(409).json({ error: 'Handoff was already delivered', handoff_id: row.id, case_key: row.case_key });
      }
      const payload = parseJsonObject(row.payload);
      if (!payload.bundle || !payload.handoff) {
        return res.status(409).json({ error: 'Stored handoff payload is incomplete and cannot be redelivered' });
      }
      const delivery = await handoffService.deliverHandoff({
        db,
        destination: row.destination,
        payload,
        caseKey: row.case_key,
        env: process.env
      });
      if (delivery.delivery_status === 'not_configured') {
        return res.status(400).json({
          error: `No handoff webhook is configured for destination "${row.destination}"`,
          config_key: delivery.configKey || null
        });
      }
      if (delivery.status === 'delivered') {
        await dbUtil.run(
          db,
          `UPDATE alert_handoffs SET status = 'delivered', delivery_status = 'delivered', delivery_error = NULL,
             webhook_host = ?, delivered_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
          [delivery.host || null, id, req.tenant_id]
        );
      } else {
        await dbUtil.run(
          db,
          `UPDATE alert_handoffs SET status = 'failed', delivery_status = 'failed', delivery_error = ?, webhook_host = ? WHERE id = ? AND tenant_id = ?`,
          [delivery.error || 'Handoff delivery failed', delivery.host || null, id, req.tenant_id]
        );
      }
      const after = await dbUtil.get(db, 'SELECT * FROM alert_handoffs WHERE id = ? AND tenant_id = ?', [id, req.tenant_id]);
      await auditLog(db, {
        tenant_id: req.tenant_id,
        actor: req.user,
        event_name: delivery.status === 'delivered' ? 'alert_handoff_delivered' : 'alert_handoff_delivery_failed',
        entity_type: 'handoff',
        entity_id: id,
        status: 'success',
        metadata: {
          handoff_id: id,
          case_key: row.case_key,
          destination: row.destination,
          delivery_status: delivery.delivery_status,
          webhook_host: delivery.host || null,
          error: delivery.error || null,
          retry: true
        }
      });
      return res.json({
        id: after.id,
        tenant_id: after.tenant_id,
        case_key: after.case_key,
        title: after.title,
        destination: after.destination,
        status: after.status,
        alert_ids: parseJsonArray(after.alert_ids),
        notes: after.notes,
        delivery_status: after.delivery_status,
        delivery_error: after.delivery_error,
        webhook_host: after.webhook_host,
        created_by: after.created_by,
        created_at: after.created_at,
        delivered_at: after.delivered_at,
        delivery: {
          attempted: delivery.attempted,
          status: delivery.delivery_status,
          host: delivery.host || null,
          error: delivery.error || null
        },
        bundle: payload.bundle
      });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  /**
   * POST /handoff — create a case handoff record and (when a webhook is
   * configured for the destination) deliver the security-findings bundle.
   *
   * Select alerts with alert_ids, group_key, or filters (default: active
   * alerts, capped at 500). The handoff is always recorded before delivery is
   * attempted so a failed or unconfigured webhook never loses the bundle.
   */
  router.post('/handoff', requireRole('editor'), async (req, res) => {
    try {
      const validation = handoffService.validateHandoffRequest(req.body);
      if (!validation.valid) {
        return res.status(400).json({ error: 'Invalid handoff request', details: validation.errors });
      }
      const options = validation.value;
      let alerts;
      let configuredFilters = null;

      if (options.alert_ids) {
        const rows = await Promise.all(options.alert_ids.map(id => dbUtil.get(
          db,
          'SELECT * FROM alerts WHERE id = ? AND tenant_id = ?',
          [id, req.tenant_id]
        )));
        const missing = options.alert_ids.filter((id, index) => !rows[index]);
        if (missing.length > 0) {
          return res.status(404).json({ error: 'Some alerts were not found', missing });
        }
        alerts = rows;
      } else if (options.group_key) {
        const group = await findActiveGroup(db, req.tenant_id, options.group_key);
        if (!group) return res.status(404).json({ error: 'Alert group not found' });
        const rows = await Promise.all(group.alert_ids.map(id => dbUtil.get(
          db,
          'SELECT * FROM alerts WHERE id = ? AND tenant_id = ?',
          [id, req.tenant_id]
        )));
        alerts = rows.filter(Boolean);
        configuredFilters = { group_key: options.group_key };
      } else {
        configuredFilters = options.filters || {};
        const { conditions, params } = buildHandoffConditions(options.filters, req.tenant_id);
        const rows = await dbUtil.all(
          db,
          `SELECT * FROM alerts WHERE ${conditions.join(' AND ')}${ALERT_ORDER} LIMIT ?`,
          [...params, options.limit + 1]
        );
        if (rows.length > options.limit) {
          return res.status(400).json({
            error: `Handoff selection matches more than ${options.limit} alerts; narrow the filters or pass alert_ids explicitly`
          });
        }
        alerts = rows;
      }

      if (!alerts || alerts.length === 0) {
        return res.status(400).json({ error: 'No alerts matched the handoff selection' });
      }
      if (alerts.length > triage.MAX_HANDOFF_ALERTS) {
        return res.status(400).json({ error: `At most ${triage.MAX_HANDOFF_ALERTS} alerts can be handed off at once` });
      }

      const actor = actorName(req.user);
      const now = new Date();
      let built;
      let handoffId = null;
      for (let attempt = 0; attempt < 3 && handoffId === null; attempt += 1) {
        built = handoffService.buildHandoff({
          alerts,
          destination: options.destination,
          caseTitle: options.case_title,
          notes: options.notes,
          actor,
          tenantId: req.tenant_id,
          filters: configuredFilters,
          now
        });
        try {
          const context = await dbUtil.run(
            db,
            `INSERT INTO alert_handoffs (tenant_id, case_key, title, destination, status, alert_ids, payload, notes, delivery_status, created_by)
             VALUES (?, ?, ?, ?, 'recorded', ?, ?, ?, 'pending', ?)`,
            [
              req.tenant_id,
              built.case_key,
              built.title,
              options.destination,
              JSON.stringify(alerts.map(alert => alert.id)),
              JSON.stringify(built.payload),
              options.notes || null,
              actor
            ]
          );
          handoffId = context && context.lastID;
        } catch (insertErr) {
          const uniqueClash = /UNIQUE|duplicate/i.test(String(insertErr.message || ''));
          if (!uniqueClash || attempt === 2) throw insertErr;
        }
      }
      if (handoffId === null) {
        return res.status(500).json({ error: 'Could not allocate a unique case key' });
      }

      const delivery = await handoffService.deliverHandoff({
        db,
        destination: options.destination,
        payload: built.payload,
        caseKey: built.case_key,
        env: process.env
      });

      if (delivery.status === 'delivered') {
        await dbUtil.run(
          db,
          `UPDATE alert_handoffs SET status = 'delivered', delivery_status = 'delivered', delivery_error = NULL,
             webhook_host = ?, delivered_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
          [delivery.host || null, handoffId, req.tenant_id]
        );
      } else {
        await dbUtil.run(
          db,
          `UPDATE alert_handoffs SET status = ?, delivery_status = ?, delivery_error = ?, webhook_host = ? WHERE id = ? AND tenant_id = ?`,
          [delivery.status, delivery.delivery_status, delivery.error || null, delivery.host || null, handoffId, req.tenant_id]
        );
      }

      await auditLog(db, {
        tenant_id: req.tenant_id,
        actor: req.user,
        event_name: 'alert_handoff_created',
        entity_type: 'handoff',
        entity_id: handoffId,
        status: 'success',
        metadata: {
          handoff_id: handoffId,
          case_key: built.case_key,
          destination: options.destination,
          alert_count: alerts.length,
          status: delivery.status,
          delivery_status: delivery.delivery_status,
          webhook_host: delivery.host || null,
          error: delivery.error || null
        }
      });

      return res.status(201).json({
        id: handoffId,
        case_key: built.case_key,
        title: built.title,
        destination: options.destination,
        status: delivery.status,
        alert_count: alerts.length,
        delivery: {
          attempted: delivery.attempted,
          status: delivery.delivery_status,
          host: delivery.host || null,
          error: delivery.error || null,
          delivered_at: delivery.status === 'delivered' ? now.toISOString() : null
        },
        handoff: built.handoff,
        summary: built.bundle.summary,
        bundle: built.bundle
      });
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.patch('/:id', requireRole('editor'), async (req, res) => {
    try {
      const before = await dbUtil.get(db, 'SELECT * FROM alerts WHERE id = ? AND tenant_id = ?', [req.params.id, req.tenant_id]);
      if (!before) return res.status(404).json({ error: 'Alert not found' });
      const validation = triage.validateAlertUpdates(req.body, { currentAlert: before });
      if (!validation.valid) {
        return res.status(400).json({ error: validation.errors[0], details: validation.errors });
      }
      const { assignments, params } = triage.buildUpdateSql(validation.updates);
      await dbUtil.run(
        db,
        `UPDATE alerts SET ${assignments.join(', ')}, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
        [...params, req.params.id, req.tenant_id]
      );
      const after = await dbUtil.get(db, 'SELECT * FROM alerts WHERE id = ? AND tenant_id = ?', [req.params.id, req.tenant_id]);
      await auditLog(db, {
        tenant_id: req.tenant_id,
        actor: req.user,
        event_name: 'alert_updated',
        entity_type: 'alert',
        entity_id: req.params.id,
        status: 'success',
        metadata: { alert_id: req.params.id, before, after }
      });
      return res.json(after);
    } catch (err) {
      return res.status(500).json({ error: 'Internal server error' });
    }
  });

  router.get('/:id/comments', requireRole('viewer'), (req, res) => {
    const sql = `SELECT c.* FROM alert_comments c JOIN alerts a ON a.id = c.alert_id
                 WHERE c.alert_id = ? AND a.tenant_id = ? ORDER BY c.created_at ASC`;
    db.all(sql, [req.params.id, req.tenant_id], (err, rows) => err ? res.status(500).json({ error: err.message }) : res.json(rows || []));
  });

  router.post('/:id/comments', requireRole('editor'), (req, res) => {
    const body = String(req.body.body || '').trim();
    if (!body) return res.status(400).json({ error: 'Comment body is required' });
    db.get('SELECT id FROM alerts WHERE id = ? AND tenant_id = ?', [req.params.id, req.tenant_id], (findErr, alert) => {
      if (findErr) return res.status(500).json({ error: findErr.message });
      if (!alert) return res.status(404).json({ error: 'Alert not found' });
      db.run('INSERT INTO alert_comments (alert_id, "user", body) VALUES (?, ?, ?)', [alert.id, actorName(req.user), body], async function onInsert(err) {
        if (err) return res.status(500).json({ error: err.message });
        await auditLog(db, { tenant_id: req.tenant_id, actor: req.user, event_name: 'alert_comment_created', status: 'success', metadata: { alert_id: alert.id, comment_id: this.lastID } });
        return res.status(201).json({ id: this.lastID, alert_id: alert.id, user: actorName(req.user), body });
      });
    });
  });

  router.get('/:id/history', requireRole('viewer'), (req, res) => {
    db.all(`SELECT * FROM audit_logs WHERE tenant_id = ? AND entity_type = 'alert' AND entity_id = ? ORDER BY created_at DESC LIMIT 100`, [req.tenant_id, String(req.params.id)], (err, rows) => err ? res.status(500).json({ error: err.message }) : res.json(rows || []));
  });

  router.delete('/:id/comments/:commentId', requireRole('editor'), (req, res) => {
    const sql = `DELETE FROM alert_comments WHERE id = ? AND alert_id = ?
                 AND EXISTS (SELECT 1 FROM alerts WHERE id = ? AND tenant_id = ?)`;
    db.run(sql, [req.params.commentId, req.params.id, req.params.id, req.tenant_id], async function onDelete(err) {
      if (err) return res.status(500).json({ error: err.message });
      if (!this.changes) return res.status(404).json({ error: 'Comment not found' });
      await auditLog(db, { tenant_id: req.tenant_id, actor: req.user, event_name: 'alert_comment_deleted', status: 'success', metadata: { alert_id: req.params.id, comment_id: req.params.commentId } });
      return res.json({ success: true });
    });
  });

  return router;
};
