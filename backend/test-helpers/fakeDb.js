/**
 * In-memory database fake for alert triage / handoff route tests.
 *
 * It mimics the callback API used by services/db.js and understands only the
 * SQL shapes emitted by routes/alerts.js and the audit/settings helpers. Any
 * unsupported SQL throws so a route change cannot silently pass tests.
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

function evaluateWhere(whereSql, params) {
  const conditions = whereSql.split(/\s+AND\s+/i).map(part => part.trim()).filter(Boolean);
  let index = 0;
  const nextParam = () => params[index++];

  const predicates = conditions.map(condition => {
    if (/^tenant_id = \?$/i.test(condition)) {
      const value = Number(nextParam());
      return row => Number(row.tenant_id) === value;
    }
    if (/^id = \?$/i.test(condition)) {
      const value = Number(nextParam());
      return row => Number(row.id) === value;
    }
    if (/^(severity|source|status|priority|assignee|attack_phase|entity_type|entity_id) = \?$/i.test(condition)) {
      const column = condition.split(' ')[0];
      const value = String(nextParam());
      return row => String(row[column] ?? '') === value;
    }
    if (/^date >= \?$/i.test(condition)) {
      const value = new Date(nextParam()).getTime();
      return row => new Date(row.date).getTime() >= value;
    }
    if (/^date <= \?$/i.test(condition)) {
      const value = new Date(nextParam()).getTime();
      return row => new Date(row.date).getTime() <= value;
    }
    if (/^\(title LIKE \? OR "externalId" LIKE \? OR source LIKE \?\)$/i.test(condition)) {
      const a = String(nextParam()).replace(/%/g, '').toLowerCase();
      const b = String(nextParam()).replace(/%/g, '').toLowerCase();
      const c = String(nextParam()).replace(/%/g, '').toLowerCase();
      return row => String(row.title || '').toLowerCase().includes(a)
        || String(row.externalId || '').toLowerCase().includes(b)
        || String(row.source || '').toLowerCase().includes(c);
    }
    if (/^status IN \('Open', 'In Progress'\)$/i.test(condition)) {
      return row => ['Open', 'In Progress'].includes(row.status);
    }
    if (/^status IN \('Resolved'\)$/i.test(condition)) return row => row.status === 'Resolved';
    if (/^suppressed_until IS NOT NULL$/i.test(condition)) return row => Boolean(row.suppressed_until);
    if (/^suppressed_until IS NULL$/i.test(condition)) return row => !row.suppressed_until;
    if (/^suppressed_until > (CURRENT_TIMESTAMP|NOW\(\))$/i.test(condition)) {
      return row => Boolean(row.suppressed_until) && new Date(row.suppressed_until).getTime() > Date.now();
    }
    if (/^suppressed_until <= (CURRENT_TIMESTAMP|NOW\(\))$/i.test(condition)) {
      return row => !row.suppressed_until || new Date(row.suppressed_until).getTime() <= Date.now();
    }
    if (/^\(suppressed_until IS NULL OR suppressed_until <= (CURRENT_TIMESTAMP|NOW\(\))\)$/i.test(condition)) {
      return row => !row.suppressed_until || new Date(row.suppressed_until).getTime() <= Date.now();
    }
    if (/^entity_type = 'alert'$/i.test(condition)) return row => row.entity_type === 'alert';
    throw new Error(`fakeDb: unsupported WHERE condition: ${condition}`);
  });

  return row => predicates.every(predicate => predicate(row));
}

function splitWhere(sql) {
  const match = String(sql).match(/\bWHERE\s+(.*?)(?:\s+ORDER BY|\s+LIMIT|$)/i);
  return match ? match[1].trim() : '';
}

function alertSort(left, right) {
  const order = { Critical: 4, High: 3, Medium: 2, Low: 1, Unknown: 0 };
  const bySeverity = (order[right.severity] || 0) - (order[left.severity] || 0);
  if (bySeverity !== 0) return bySeverity;
  return String(right.date || '').localeCompare(String(left.date || ''));
}

function createFakeDb(options = {}) {
  const state = {
    alerts: new Map((options.alerts || []).map(alert => [Number(alert.id), { ...clone(alert) }])),
    handoffs: new Map((options.handoffs || []).map(handoff => [Number(handoff.id), { ...clone(handoff) }])),
    settings: new Map(Object.entries(options.settings || {})),
    auditLogs: [],
    nextAlertId: Math.max(0, ...(options.alerts || []).map(alert => Number(alert.id) || 0)) + 1,
    nextHandoffId: Math.max(0, ...(options.handoffs || []).map(handoff => Number(handoff.id) || 0)) + 1,
    nextAuditId: 1
  };

  function handleRun(sql, params) {
    const text = normalizeSql(sql);

    if (/^INSERT INTO audit_logs/i.test(text)) {
      const id = state.nextAuditId++;
      if (text.includes('entity_type')) {
        const [tenant_id, entity_type, entity_id, actor_sub, actor_email, event_name, status, metadata] = params;
        state.auditLogs.push({ id, tenant_id, entity_type, entity_id, actor_sub, actor_email, event_name, status, metadata, created_at: nowIso() });
      } else {
        const [tenant_id, actor_sub, actor_email, event_name, status, metadata] = params;
        state.auditLogs.push({ id, tenant_id, entity_type: null, entity_id: null, actor_sub, actor_email, event_name, status, metadata, created_at: nowIso() });
      }
      return { lastID: id, changes: 1 };
    }

    if (/^INSERT INTO alert_handoffs/i.test(text)) {
      const [tenant_id, case_key, title, destination, alert_ids, payload, notes, created_by] = params;
      const id = state.nextHandoffId++;
      state.handoffs.set(id, {
        id,
        tenant_id: Number(tenant_id),
        case_key,
        title,
        destination,
        status: 'recorded',
        alert_ids,
        payload,
        notes,
        delivery_status: 'pending',
        delivery_error: null,
        webhook_host: null,
        created_by,
        created_at: nowIso(),
        delivered_at: null
      });
      return { lastID: id, changes: 1 };
    }

    if (/^UPDATE alert_handoffs SET status = 'delivered'/i.test(text)) {
      const [webhookHost, id, tenantId] = params;
      const row = state.handoffs.get(Number(id));
      if (!row || Number(row.tenant_id) !== Number(tenantId)) return { lastID: undefined, changes: 0 };
      row.status = 'delivered';
      row.delivery_status = 'delivered';
      row.delivery_error = null;
      row.webhook_host = webhookHost;
      row.delivered_at = nowIso();
      return { lastID: id, changes: 1 };
    }

    if (/^UPDATE alert_handoffs SET status = 'failed'/i.test(text)) {
      const [error, webhookHost, id, tenantId] = params;
      const row = state.handoffs.get(Number(id));
      if (!row || Number(row.tenant_id) !== Number(tenantId)) return { lastID: undefined, changes: 0 };
      row.status = 'failed';
      row.delivery_status = 'failed';
      row.delivery_error = error;
      row.webhook_host = webhookHost;
      return { lastID: id, changes: 1 };
    }

    if (/^UPDATE alert_handoffs SET status = \?/i.test(text)) {
      const [status, deliveryStatus, deliveryError, webhookHost, id, tenantId] = params;
      const row = state.handoffs.get(Number(id));
      if (!row || Number(row.tenant_id) !== Number(tenantId)) return { lastID: undefined, changes: 0 };
      row.status = status;
      row.delivery_status = deliveryStatus;
      row.delivery_error = deliveryError;
      row.webhook_host = webhookHost;
      return { lastID: id, changes: 1 };
    }

    if (/^UPDATE alerts SET /i.test(text)) {
      const setMatch = text.match(/^UPDATE alerts SET (.*?) WHERE id = \? AND tenant_id = \?$/i);
      if (!setMatch) throw new Error(`fakeDb: unsupported alert UPDATE: ${text}`);
      const assignments = setMatch[1].split(',').map(part => part.trim());
      const id = Number(params[params.length - 2]);
      const tenantId = Number(params[params.length - 1]);
      const row = state.alerts.get(id);
      if (!row || Number(row.tenant_id) !== tenantId) return { lastID: undefined, changes: 0 };
      let index = 0;
      for (const assignment of assignments) {
        const [column, valueSql] = assignment.split('=').map(part => part.trim());
        if (/^CURRENT_TIMESTAMP$/i.test(valueSql)) {
          row[column] = nowIso();
        } else {
          row[column] = params[index++];
        }
      }
      return { lastID: id, changes: 1 };
    }

    if (/^INSERT INTO alert_comments/i.test(text)) {
      const id = state.nextAuditId++;
      return { lastID: id, changes: 1 };
    }

    if (/^DELETE FROM alert_comments/i.test(text)) {
      return { lastID: undefined, changes: 1 };
    }

    throw new Error(`fakeDb: unsupported run SQL: ${text}`);
  }

  function handleAll(sql, params) {
    const text = normalizeSql(sql);

    if (/FROM settings/i.test(text)) {
      if (/WHERE key = \?/i.test(text)) {
        const key = String(params[0]);
        return state.settings.has(key) ? [{ key, value: state.settings.get(key) }] : [];
      }
      return [...state.settings.entries()].map(([key, value]) => ({ key, value }));
    }

    if (/FROM audit_logs/i.test(text)) {
      const where = splitWhere(text);
      const matches = evaluateWhere(where, params);
      const rows = state.auditLogs.filter(matches);
      const limitMatch = text.match(/LIMIT (\d+)/i);
      const limit = limitMatch ? Number(limitMatch[1]) : rows.length;
      return rows.slice(0, limit).map(clone);
    }

    if (/FROM alert_handoffs/i.test(text)) {
      const where = splitWhere(text);
      const matches = evaluateWhere(where, params);
      let rows = [...state.handoffs.values()].filter(matches);
      rows.sort((left, right) => String(right.created_at).localeCompare(String(left.created_at)) || right.id - left.id);
      if (/LIMIT \?/i.test(text)) rows = rows.slice(0, Number(params[params.length - 1]));
      const limitMatch = text.match(/LIMIT (\d+)/i);
      if (limitMatch) rows = rows.slice(0, Number(limitMatch[1]));
      if (/SELECT \*/i.test(text)) return rows.map(clone);
      return rows.map(row => ({
        id: row.id,
        tenant_id: row.tenant_id,
        case_key: row.case_key,
        title: row.title,
        destination: row.destination,
        status: row.status,
        alert_ids: row.alert_ids,
        notes: row.notes,
        delivery_status: row.delivery_status,
        delivery_error: row.delivery_error,
        webhook_host: row.webhook_host,
        created_by: row.created_by,
        created_at: row.created_at,
        delivered_at: row.delivered_at
      }));
    }

    if (/FROM alerts/i.test(text)) {
      const where = splitWhere(text);
      const matches = evaluateWhere(where, params);
      let rows = [...state.alerts.values()].filter(matches).map(clone);
      if (/COUNT\(\*\)/i.test(text)) {
        return [{ count: rows.length }];
      }
      rows.sort(alertSort);
      const hasOffsetPlaceholder = /OFFSET \?/i.test(text);
      const hasLimitPlaceholder = /LIMIT \?/i.test(text);
      const limitMatch = text.match(/LIMIT (\d+)/i);
      const offsetMatch = text.match(/OFFSET (\d+)/i);
      const limit = hasLimitPlaceholder
        ? Number(params[params.length - (hasOffsetPlaceholder ? 2 : 1)])
        : (limitMatch ? Number(limitMatch[1]) : null);
      const offset = hasOffsetPlaceholder
        ? Number(params[params.length - 1])
        : (offsetMatch ? Number(offsetMatch[1]) : 0);
      if (limit !== null && Number.isFinite(limit)) rows = rows.slice(offset, offset + limit);
      else if (offset > 0) rows = rows.slice(offset);
      return rows;
    }

    throw new Error(`fakeDb: unsupported SELECT: ${text}`);
  }

  function handleGet(sql, params) {
    const text = normalizeSql(sql);

    if (/FROM settings/i.test(text)) {
      const rows = handleAll(sql, params);
      return rows[0] || null;
    }
    if (/FROM alert_handoffs WHERE id = \? AND tenant_id = \?/i.test(text)) {
      const row = state.handoffs.get(Number(params[0]));
      if (!row || Number(row.tenant_id) !== Number(params[1])) return null;
      return clone(row);
    }
    if (/FROM alerts WHERE id = \? AND tenant_id = \?/i.test(text)) {
      const row = state.alerts.get(Number(params[0]));
      if (!row || Number(row.tenant_id) !== Number(params[1])) return null;
      if (/SELECT id FROM alerts/i.test(text)) return { id: row.id };
      return clone(row);
    }
    if (/COUNT\(\*\)/i.test(text) && /FROM alerts/i.test(text)) {
      const rows = handleAll(sql, params);
      return rows[0] || { count: 0 };
    }
    throw new Error(`fakeDb: unsupported get SQL: ${text}`);
  }

  const db = {
    _state: state,
    _alerts: () => [...state.alerts.values()],
    _handoffs: () => [...state.handoffs.values()],
    _auditLogs: () => state.auditLogs,
    _settings: state.settings,
    nextAlertId: () => state.nextAlertId++,
    all(sql, params, callback) {
      if (typeof params === 'function') { callback = params; params = []; }
      try {
        const rows = handleAll(sql, params || []);
        if (callback) return callback(null, rows);
        return Promise.resolve(rows);
      } catch (err) {
        if (callback) return callback(err);
        return Promise.reject(err);
      }
    },
    get(sql, params, callback) {
      if (typeof params === 'function') { callback = params; params = []; }
      try {
        const row = handleGet(sql, params || []);
        if (callback) return callback(null, row);
        return Promise.resolve(row);
      } catch (err) {
        if (callback) return callback(err);
        return Promise.reject(err);
      }
    },
    run(sql, params, callback) {
      if (typeof params === 'function') { callback = params; params = []; }
      return Promise.resolve().then(() => {
        const context = handleRun(sql, params || []);
        if (callback) callback.call(context, null);
        return context;
      }).catch(err => {
        if (callback) { callback.call({}, err); return undefined; }
        throw err;
      });
    }
  };

  return db;
}

module.exports = { createFakeDb };
