/**
 * Alert triage, duplicate/correlation grouping, alert-fatigue analytics and
 * security-findings v0.1 export helpers.
 *
 * Everything in this module is pure (no database or network access) so the
 * behaviour can be unit tested and reused by routes, scripts and tests.
 *
 * See docs/ALERT_TRIAGE_HANDOFF.md for the API contract and mapping tables.
 */
const crypto = require('crypto');
const packageJson = require('../package.json');
const { extractCves, normalizeSeverity } = require('./intelligence');

const TOOL = {
  name: 'ThreatDock',
  version: packageJson.version || '1.0.0',
  url: 'https://github.com/wahidhendrawan/ThreatDock'
};

const ALERT_STATUSES = ['Open', 'In Progress', 'Resolved', 'False Positive', 'Accepted Risk'];
const ACTIVE_STATUSES = ['Open', 'In Progress'];
const TERMINAL_STATUSES = ['Resolved', 'False Positive', 'Accepted Risk'];
const ALERT_PRIORITIES = ['P1', 'P2', 'P3', 'P4'];
const ALERT_UPDATE_FIELDS = [
  'status', 'assignee', 'priority', 'sla_due', 'tags', 'case_summary',
  'attack_phase', 'suppressed_until', 'suppressed_reason', 'suppress'
];

const SEVERITY_ORDER = { Critical: 4, High: 3, Medium: 2, Low: 1, Unknown: 0 };
const PRIORITY_ORDER = { P1: 4, P2: 3, P3: 2, P4: 1 };

const FINDING_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const FINDING_STATUSES = ['open', 'triaged', 'in_progress', 'resolved', 'accepted', 'false_positive'];
const SEVERITY_TO_FINDING = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  unknown: 'info'
};
const STATUS_TO_FINDING = {
  'open': 'open',
  'triaged': 'triaged',
  'in progress': 'in_progress',
  'in_progress': 'in_progress',
  'resolved': 'resolved',
  'false positive': 'false_positive',
  'false_positive': 'false_positive',
  'accepted risk': 'accepted',
  'accepted': 'accepted'
};

const MAX_SUPPRESSION_MS = 366 * 24 * 60 * 60 * 1000;
const MAX_EXPORT_ALERTS = 5000;
const MAX_HANDOFF_ALERTS = 500;
const MAX_TRIAGE_ALERTS = 500;
const DAY_MS = 24 * 60 * 60 * 1000;

function toDate(value) {
  if (value === undefined || value === null || value === '') return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  const date = new Date(String(value).trim());
  return Number.isNaN(date.getTime()) ? null : date;
}

function toIso(value) {
  const date = toDate(value);
  return date ? date.toISOString() : null;
}

/** Return the canonical alert status string, or null when unrecognised. */
function canonicalAlertStatus(value) {
  if (value === undefined || value === null) return null;
  const needle = String(value).trim().toLowerCase().replace(/[_-]+/g, ' ');
  return ALERT_STATUSES.find(status => status.toLowerCase() === needle) || null;
}

/** Return the canonical priority string (P1-P4), or null when unrecognised. */
function canonicalPriority(value) {
  if (value === undefined || value === null || value === '') return null;
  const candidate = String(value).trim().toUpperCase();
  return ALERT_PRIORITIES.includes(candidate) ? candidate : null;
}

function alertSeverity(alert) {
  return normalizeSeverity(alert && alert.severity);
}

function findingSeverityFor(alert) {
  return SEVERITY_TO_FINDING[alertSeverity(alert).toLowerCase()] || 'info';
}

function findingStatusFor(alert) {
  const raw = alert && alert.status;
  if (raw === undefined || raw === null || raw === '') return 'open';
  const canonical = canonicalAlertStatus(raw) || String(raw).trim();
  return STATUS_TO_FINDING[canonical.toLowerCase()] || 'open';
}

function parseTags(tags) {
  if (Array.isArray(tags)) {
    return tags.map(tag => String(tag).trim()).filter(Boolean);
  }
  if (typeof tags === 'string' && tags.trim()) {
    try {
      const parsed = JSON.parse(tags);
      if (Array.isArray(parsed)) {
        return parsed.map(tag => String(tag).trim()).filter(Boolean);
      }
    } catch {
      // Fall through to comma-separated parsing for legacy rows.
    }
    return tags.split(',').map(tag => tag.trim()).filter(Boolean);
  }
  return [];
}

function normalizeTagsInput(value) {
  let raw;
  if (Array.isArray(value)) raw = value;
  else if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        raw = Array.isArray(parsed) ? parsed : trimmed.split(',');
      } catch {
        raw = trimmed.split(',');
      }
    } else {
      raw = trimmed.split(',');
    }
  } else return { ok: false, tags: [], errors: ['tags must be an array of strings or a comma-separated string'] };

  const errors = [];
  const tags = [];
  for (const item of raw) {
    if (typeof item !== 'string' && typeof item !== 'number') {
      errors.push('each tag must be a string');
      continue;
    }
    const tag = String(item).trim();
    if (!tag) continue;
    if (tag.length > 64) {
      errors.push('each tag must be at most 64 characters');
      continue;
    }
    if (!tags.includes(tag)) tags.push(tag);
  }
  if (tags.length > 20) errors.push('at most 20 tags are allowed');
  return { ok: errors.length === 0, tags: tags.slice(0, 20), errors };
}

/** True when an alert currently carries a non-expired suppression window. */
function isSuppressed(alert, now = new Date()) {
  const until = toDate(alert && alert.suppressed_until);
  if (!until) return false;
  const reference = now instanceof Date ? now : toDate(now) || new Date();
  return until.getTime() > reference.getTime();
}

/**
 * Validate and normalise alert triage fields from a request body.
 *
 * Supported fields: status, assignee, priority, sla_due, tags, case_summary,
 * attack_phase, suppressed_until, suppressed_reason and suppress (boolean).
 *
 * Returns `{ valid, errors, updates }` where `updates` maps database columns to
 * the values that should be written. Moving an alert to a terminal status
 * clears any suppression window unless the caller explicitly asked to suppress
 * it in the same request (which is rejected as contradictory).
 */
function validateAlertUpdates(input, options = {}) {
  const body = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const errors = [];
  const updates = {};
  const current = options.currentAlert || null;
  const strict = Boolean(options.strict);
  const now = options.now instanceof Date ? options.now : toDate(options.now) || new Date();

  if (strict) {
    for (const key of Object.keys(body)) {
      if (!ALERT_UPDATE_FIELDS.includes(key)) errors.push(`Unknown triage field: ${key}`);
    }
  }

  if (body.status !== undefined) {
    const status = canonicalAlertStatus(body.status);
    if (!status) errors.push(`status must be one of: ${ALERT_STATUSES.join(', ')}`);
    else updates.status = status;
  }

  if (body.assignee !== undefined) {
    if (body.assignee === null || body.assignee === '') updates.assignee = null;
    else if (typeof body.assignee !== 'string' || !body.assignee.trim() || body.assignee.trim().length > 128) {
      errors.push('assignee must be a non-empty string up to 128 characters, or null to unassign');
    } else {
      updates.assignee = body.assignee.trim();
    }
  }

  if (body.priority !== undefined) {
    if (body.priority === null || body.priority === '') updates.priority = null;
    else {
      const priority = canonicalPriority(body.priority);
      if (!priority) errors.push(`priority must be one of: ${ALERT_PRIORITIES.join(', ')}`);
      else updates.priority = priority;
    }
  }

  if (body.sla_due !== undefined) {
    if (body.sla_due === null || body.sla_due === '') updates.sla_due = null;
    else if (!toDate(body.sla_due)) errors.push('sla_due must be an ISO 8601 date or date-time, or null');
    else updates.sla_due = String(body.sla_due).trim();
  }

  if (body.tags !== undefined) {
    const result = normalizeTagsInput(body.tags);
    if (!result.ok) errors.push(...result.errors);
    else updates.tags = JSON.stringify(result.tags);
  }

  if (body.case_summary !== undefined) {
    if (body.case_summary === null || body.case_summary === '') updates.case_summary = null;
    else if (typeof body.case_summary !== 'string') errors.push('case_summary must be a string or null');
    else if (body.case_summary.trim().length > 8192) errors.push('case_summary must be at most 8192 characters');
    else updates.case_summary = body.case_summary.trim() || null;
  }

  if (body.attack_phase !== undefined) {
    if (body.attack_phase === null || body.attack_phase === '') updates.attack_phase = null;
    else if (typeof body.attack_phase !== 'string') errors.push('attack_phase must be a string or null');
    else if (body.attack_phase.trim().length > 128) errors.push('attack_phase must be at most 128 characters');
    else updates.attack_phase = body.attack_phase.trim() || null;
  }

  let clearSuppression = false;
  let setSuppression = false;
  let reasonValue;

  if (body.suppress !== undefined && typeof body.suppress !== 'boolean') {
    errors.push('suppress must be a boolean');
  }
  if (body.suppress === true && body.suppressed_until === undefined) {
    errors.push('suppressed_until is required when suppress is true');
  }
  if (body.suppress === false) clearSuppression = true;

  if (body.suppressed_until === null || body.suppressed_until === '' || body.suppressed_until === false) {
    clearSuppression = true;
  } else if (body.suppressed_until !== undefined) {
    const until = toDate(body.suppressed_until);
    if (!until) {
      errors.push('suppressed_until must be an ISO 8601 date-time, or null to clear suppression');
    } else if (until.getTime() <= now.getTime()) {
      errors.push('suppressed_until must be in the future');
    } else if (until.getTime() > now.getTime() + MAX_SUPPRESSION_MS) {
      errors.push('suppressed_until must be within 366 days');
    } else {
      setSuppression = true;
      updates.suppressed_until = until.toISOString();
    }
  }

  if (clearSuppression && setSuppression) {
    errors.push('suppress: false cannot be combined with suppressed_until');
  }
  if (body.suppress === true && clearSuppression) {
    errors.push('suppress: true requires a future suppressed_until value');
  }

  if (body.suppressed_reason !== undefined) {
    if (body.suppressed_reason !== null && typeof body.suppressed_reason !== 'string') {
      errors.push('suppressed_reason must be a string or null');
    } else {
      reasonValue = body.suppressed_reason === null ? null : body.suppressed_reason.trim() || null;
      if (reasonValue && reasonValue.length > 500) {
        errors.push('suppressed_reason must be at most 500 characters');
      }
    }
  }

  if (setSuppression) {
    const fallbackReason = current && current.suppressed_reason
      ? String(current.suppressed_reason).trim()
      : '';
    const finalReason = reasonValue || fallbackReason;
    if (!finalReason) errors.push('suppressed_reason is required when setting suppressed_until');
    updates.suppressed_reason = finalReason || null;
  } else if (clearSuppression) {
    updates.suppressed_until = null;
    updates.suppressed_reason = null;
  } else if (body.suppressed_reason !== undefined) {
    if (reasonValue) {
      const existingUntil = current ? toDate(current.suppressed_until) : null;
      if (!existingUntil || existingUntil.getTime() <= now.getTime()) {
        errors.push('suppressed_until is required when setting suppressed_reason');
      } else {
        updates.suppressed_reason = reasonValue;
      }
    } else if (current && isSuppressed(current, now)) {
      // Explicit null reason is not allowed while a suppression window is active.
      errors.push('suppressed_reason is required while suppression is active; clear suppressed_until to remove it');
    } else {
      updates.suppressed_reason = null;
    }
  }

  if (updates.status && TERMINAL_STATUSES.includes(updates.status)) {
    if (setSuppression) {
      errors.push('cannot suppress an alert while moving it to a terminal status');
    } else if (!clearSuppression) {
      updates.suppressed_until = null;
      updates.suppressed_reason = null;
    }
  }

  if (errors.length === 0 && Object.keys(updates).length === 0) {
    errors.push('No supported alert fields provided');
  }

  return { valid: errors.length === 0, errors, updates };
}

/** Map database column names from validateAlertUpdates to SQL assignments. */
function buildUpdateSql(updates) {
  const columns = Object.keys(updates);
  const assignments = columns.map(column => `${column} = ?`);
  return { assignments, params: columns.map(column => updates[column]) };
}

// ────────────────────────────────────────────────────────────────────────────
// Duplicate / correlation grouping (alert fatigue control)
// ────────────────────────────────────────────────────────────────────────────

function normalizeTitle(title) {
  return String(title || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

/**
 * Compute the deterministic dedupe key for an alert.
 *
 * Priority order: CVE identifier, GHSA identifier, normalised title hash (only
 * for titles long enough to avoid grouping generic wording), then the alert
 * itself. Each alert belongs to exactly one group, so group sizes add up to the
 * analysed alert count.
 */
function dedupeKeyFor(alert) {
  const text = `${alert.externalId || ''} ${alert.title || ''} ${alert.url || ''}`;
  const cves = extractCves(text);
  if (cves.length > 0) {
    return { key: `cve:${cves[0]}`, kind: 'cve', label: cves[0] };
  }
  const ghsa = (text.match(/GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/i) || [])[0];
  if (ghsa) {
    const normalized = ghsa.toLowerCase();
    return { key: `ghsa:${normalized}`, kind: 'ghsa', label: normalized };
  }
  const title = normalizeTitle(alert.title);
  if (title.length >= 32) {
    const digest = crypto.createHash('sha256').update(title).digest('hex').slice(0, 16);
    return { key: `title:${digest}`, kind: 'title', label: String(alert.title).trim() };
  }
  return { key: `alert:${alert.id}`, kind: 'alert', label: String(alert.title || `Alert ${alert.id}`).trim() };
}

function alertIsActive(alert) {
  const raw = alert && alert.status;
  if (raw === undefined || raw === null || raw === '') return true;
  return ACTIVE_STATUSES.includes(canonicalAlertStatus(raw));
}

/**
 * Group alerts into duplicate / correlated clusters.
 *
 * options.scope: 'active' (default) only clusters Open/In Progress alerts;
 *                'all' also clusters resolved or dismissed alerts.
 * options.includeSingletons: include unclustered alerts as size-1 groups.
 * options.minSize: minimum cluster size when singletons are excluded (default 2).
 */
function buildDedupeGroups(alerts, options = {}) {
  const list = Array.isArray(alerts) ? alerts : [];
  const scope = options.scope === 'all' ? 'all' : 'active';
  const includeSingletons = Boolean(options.includeSingletons);
  const minSize = Math.max(2, Number.parseInt(options.minSize, 10) || 2);
  const now = options.now instanceof Date ? options.now : toDate(options.now) || new Date();
  const scoped = scope === 'all' ? list : list.filter(alertIsActive);

  const map = new Map();
  for (const alert of scoped) {
    const { key, kind, label } = dedupeKeyFor(alert);
    if (!map.has(key)) {
      map.set(key, {
        group_key: key,
        kind,
        title: label,
        alerts: [],
        sources: new Set(),
        statuses: {},
        assignees: new Set(),
        suppressed: 0,
        severity: 'Unknown',
        priority: null,
        oldest: null,
        latest: null
      });
    }
    const group = map.get(key);
    group.alerts.push(alert);
    if (alert.source) group.sources.add(String(alert.source));
    const status = canonicalAlertStatus(alert.status) || 'Open';
    group.statuses[status] = (group.statuses[status] || 0) + 1;
    if (alert.assignee && String(alert.assignee).trim()) group.assignees.add(String(alert.assignee).trim());
    if (isSuppressed(alert, now)) group.suppressed += 1;
    const severity = alertSeverity(alert);
    if ((SEVERITY_ORDER[severity] || 0) > (SEVERITY_ORDER[group.severity] || 0)) group.severity = severity;
    const priority = canonicalPriority(alert.priority);
    if (priority && (!group.priority || PRIORITY_ORDER[priority] > PRIORITY_ORDER[group.priority])) {
      group.priority = priority;
    }
    const date = toDate(alert.date) || toDate(alert.updated_at);
    if (date) {
      if (!group.oldest || date < group.oldest) group.oldest = date;
      if (!group.latest || date > group.latest) group.latest = date;
    }
  }

  const allGroups = [...map.values()].map(group => ({
    group_key: group.group_key,
    kind: group.kind,
    title: String(group.title || group.group_key).slice(0, 512),
    size: group.alerts.length,
    active: group.alerts.filter(alertIsActive).length,
    suppressed: group.suppressed,
    severity: group.severity,
    priority: group.priority,
    assignee: group.assignees.size === 1 ? [...group.assignees][0] : null,
    sources: [...group.sources].sort(),
    statuses: group.statuses,
    oldest_date: group.oldest ? group.oldest.toISOString() : null,
    latest_date: group.latest ? group.latest.toISOString() : null,
    alert_ids: group.alerts.map(alert => alert.id),
    alerts: group.alerts.map(alert => ({
      id: alert.id,
      source: alert.source || null,
      external_id: alert.externalId ?? null,
      title: alert.title || null,
      severity: alertSeverity(alert),
      status: canonicalAlertStatus(alert.status) || alert.status || 'Open',
      priority: canonicalPriority(alert.priority) || alert.priority || null,
      assignee: alert.assignee || null,
      date: alert.date || null,
      suppressed: isSuppressed(alert, now)
    }))
  }));

  allGroups.sort((left, right) => (
    right.size - left.size
    || (SEVERITY_ORDER[right.severity] || 0) - (SEVERITY_ORDER[left.severity] || 0)
    || String(left.group_key).localeCompare(String(right.group_key))
  ));

  const groups = allGroups.filter(group => (includeSingletons ? true : group.size >= minSize));
  const clusteredAlerts = allGroups
    .filter(group => group.size >= 2)
    .reduce((sum, group) => sum + group.size, 0);

  return {
    groups,
    summary: {
      analyzed: scoped.length,
      scope,
      min_size: minSize,
      include_singletons: includeSingletons,
      groups: groups.length,
      clustered_alerts: clusteredAlerts,
      singleton_alerts: scoped.length - clusteredAlerts,
      truncated: Boolean(options.truncated)
    }
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Alert-fatigue analytics
// ────────────────────────────────────────────────────────────────────────────

function startOfDayDiff(now, date) {
  return (now.getTime() - date.getTime()) / DAY_MS;
}

/**
 * Compute alert-fatigue metrics for a tenant-scoped alert list.
 *
 * Definitions:
 * - active: Open or In Progress (whether or not currently suppressed).
 * - actionable: active and not currently suppressed.
 * - aging and oldest_actionable_days use the alert date (or updated_at when
 *   the date is missing) over actionable alerts.
 * - sla_overdue / sla_due_soon compare actionable alerts' sla_due against now.
 */
function computeFatigueMetrics(alerts, options = {}) {
  const list = Array.isArray(alerts) ? alerts : [];
  const now = options.now instanceof Date ? options.now : toDate(options.now) || new Date();
  const soon = new Date(now.getTime() + DAY_MS);

  const totals = {
    alerts: list.length,
    active: 0,
    actionable: 0,
    suppressed: 0,
    unassigned_actionable: 0,
    sla_overdue: 0,
    sla_due_soon: 0,
    resolved: 0,
    false_positive: 0,
    accepted_risk: 0,
    other_status: 0
  };
  const actionableBySeverity = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  const actionableByPriority = { P1: 0, P2: 0, P3: 0, P4: 0, unset: 0 };
  const aging = { '0_24h': 0, '1_7d': 0, '7_30d': 0, '30d_plus': 0, unknown: 0 };
  const sourceStats = new Map();
  const assigneeStats = new Map();
  let oldestActionableDays = null;

  for (const alert of list) {
    const rawStatus = alert.status;
    const status = (rawStatus === undefined || rawStatus === null || rawStatus === '')
      ? 'Open'
      : canonicalAlertStatus(rawStatus);
    const suppressed = isSuppressed(alert, now);
    if (suppressed) totals.suppressed += 1;

    if (status === 'Resolved') totals.resolved += 1;
    else if (status === 'False Positive') totals.false_positive += 1;
    else if (status === 'Accepted Risk') totals.accepted_risk += 1;
    else if (!status) totals.other_status += 1;

    const sourceKey = alert.source ? String(alert.source) : 'Unknown';
    if (!sourceStats.has(sourceKey)) {
      sourceStats.set(sourceKey, { source: sourceKey, total: 0, active: 0, actionable: 0, suppressed: 0 });
    }
    const source = sourceStats.get(sourceKey);
    source.total += 1;
    if (suppressed) source.suppressed += 1;

    const active = ACTIVE_STATUSES.includes(status);
    if (active) {
      totals.active += 1;
      source.active += 1;
    }
    if (!active || suppressed) continue;

    totals.actionable += 1;
    source.actionable += 1;

    const severityKey = alertSeverity(alert).toLowerCase();
    actionableBySeverity[severityKey in actionableBySeverity ? severityKey : 'unknown'] += 1;
    const priorityKey = canonicalPriority(alert.priority);
    actionableByPriority[priorityKey || 'unset'] += 1;

    const assignee = alert.assignee && String(alert.assignee).trim();
    if (!assignee) totals.unassigned_actionable += 1;
    else assigneeStats.set(assignee, (assigneeStats.get(assignee) || 0) + 1);

    const slaDue = toDate(alert.sla_due);
    if (slaDue) {
      if (slaDue.getTime() < now.getTime()) totals.sla_overdue += 1;
      else if (slaDue.getTime() <= soon.getTime()) totals.sla_due_soon += 1;
    }

    const observed = toDate(alert.date) || toDate(alert.updated_at);
    if (observed) {
      const ageDays = Math.max(0, startOfDayDiff(now, observed));
      if (ageDays < 1) aging['0_24h'] += 1;
      else if (ageDays < 7) aging['1_7d'] += 1;
      else if (ageDays < 30) aging['7_30d'] += 1;
      else aging['30d_plus'] += 1;
      if (oldestActionableDays === null || ageDays > oldestActionableDays) oldestActionableDays = ageDays;
    } else {
      aging.unknown += 1;
    }
  }

  const topSources = [...sourceStats.values()]
    .sort((left, right) => (
      right.active - left.active
      || right.total - left.total
      || left.source.localeCompare(right.source)
    ))
    .slice(0, 5)
    .map(entry => ({ ...entry }));

  const topAssignees = [...assigneeStats.entries()]
    .map(([assignee, actionable]) => ({ assignee, actionable }))
    .sort((left, right) => right.actionable - left.actionable || left.assignee.localeCompare(right.assignee))
    .slice(0, 5);

  return {
    generated_at: now.toISOString(),
    analyzed: list.length,
    truncated: Boolean(options.truncated),
    totals,
    actionable_by_severity: actionableBySeverity,
    actionable_by_priority: actionableByPriority,
    aging,
    oldest_actionable_days: oldestActionableDays === null ? null : Math.floor(oldestActionableDays),
    top_sources: topSources,
    top_assignees: topAssignees
  };
}

// ────────────────────────────────────────────────────────────────────────────
// security-findings v0.1 export (docs: backend/schemas/security-findings/)
// ────────────────────────────────────────────────────────────────────────────

function isValidHttpUrl(value) {
  const text = String(value || '').trim();
  if (!text || text.length > 2048 || /\s/.test(text)) return false;
  return /^https?:\/\//i.test(text);
}

function deriveAsset(alert) {
  const url = String(alert.url || '').trim();
  if (isValidHttpUrl(url) && url.length <= 1024) {
    return { type: 'url', id: url };
  }
  const externalId = String(alert.externalId || '').trim();
  if (externalId) {
    return {
      type: 'other',
      id: externalId.slice(0, 1024),
      name: String(alert.source || TOOL.name).slice(0, 512)
    };
  }
  return { type: 'other', id: `alert:${alert.id ?? 'unknown'}`.slice(0, 1024) };
}

function deriveIdentifiers(alert) {
  const text = `${alert.externalId || ''} ${alert.title || ''} ${alert.url || ''}`;
  const identifiers = {};
  const cves = extractCves(text);
  if (cves.length > 0) identifiers.cve = cves;
  const ghsas = [...new Set((text.match(/GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/gi) || [])
    .map(id => `GHSA-${id.slice(5).toLowerCase()}`))];
  if (ghsas.length > 0) identifiers.ghsa = ghsas;
  const alertId = String(alert.externalId || (alert.id !== undefined && alert.id !== null ? alert.id : '')).trim();
  if (alertId) identifiers.alert_id = alertId.slice(0, 256);
  return identifiers;
}

function alertSnapshot(alert) {
  return {
    id: alert.id ?? null,
    source: alert.source ?? null,
    external_id: alert.externalId ?? null,
    title: alert.title ?? null,
    severity: alert.severity ?? null,
    status: alert.status ?? null,
    date: alert.date ?? null,
    url: alert.url ?? null,
    attack_phase: alert.attack_phase ?? null,
    assignee: alert.assignee ?? null,
    priority: alert.priority ?? null,
    sla_due: alert.sla_due ?? null,
    tags: parseTags(alert.tags),
    case_summary: alert.case_summary ?? null,
    suppressed_until: toIso(alert.suppressed_until),
    suppressed_reason: alert.suppressed_reason ?? null,
    updated_at: toIso(alert.updated_at)
  };
}

function buildFindingId(alert, taken) {
  const externalId = alert.externalId || '';
  // Include the alert row id: ThreatDock upserts on (source, externalId), so a
  // row's id is stable across re-ingestion and export runs. Including it keeps
  // ids unique even if a caller passes two rows with the same source/externalId.
  const identity = `${alert.source || 'unknown'}|${externalId}|${alert.url || ''}|${alert.id ?? ''}`;
  const digest = crypto.createHash('sha256').update(identity).digest('hex').slice(0, 16);
  let id = `threatdock:alert:${digest}`;
  while (taken.has(id)) id = `${id}:${taken.size}`;
  taken.add(id);
  return id;
}

function buildEvidenceId(findingId) {
  return `ev:${crypto.createHash('sha256').update(`threatdock:evidence:${findingId}`).digest('hex').slice(0, 16)}`;
}

/**
 * Build a security-findings v0.1 bundle from ThreatDock alert rows.
 *
 * One alert becomes one finding (category "alert") plus one "match" evidence
 * record containing a JSON snapshot of the alert. Severity and status are
 * mapped to the shared v0.1 enums; the original values stay in attributes.
 */
function buildSecurityFindingsBundle(alerts, options = {}) {
  const list = Array.isArray(alerts) ? alerts : [];
  const generatedAt = toIso(options.generatedAt) || new Date().toISOString();
  const now = options.now instanceof Date ? options.now : toDate(options.now) || new Date();
  const taken = new Set();
  const findings = [];
  const evidence = [];
  const byStatus = Object.fromEntries(FINDING_STATUSES.map(status => [status, 0]));
  const bySeverity = Object.fromEntries(FINDING_SEVERITIES.map(severity => [severity, 0]));

  for (const alert of list) {
    const id = buildFindingId(alert, taken);
    const createdAt = toIso(alert.date) || toIso(alert.updated_at) || generatedAt;
    const updatedAt = toIso(alert.updated_at);
    const severity = findingSeverityFor(alert);
    const status = findingStatusFor(alert);
    const asset = deriveAsset(alert);
    const identifiers = deriveIdentifiers(alert);
    const evidenceId = buildEvidenceId(id);
    const snapshot = alertSnapshot(alert);
    const content = JSON.stringify(snapshot);
    const summary = `Alert ${snapshot.external_id || snapshot.id || 'unknown'} from ${snapshot.source || 'unknown source'} (${alertSeverity(alert)} severity, ${canonicalAlertStatus(alert.status) || 'Open'} status)`;
    const evidenceRecord = {
      schema_version: '0.1',
      id: evidenceId,
      finding_id: id,
      kind: 'match',
      source_tool: TOOL.name,
      collected_at: createdAt,
      summary: summary.slice(0, 2048),
      content,
      asset,
      hash: `sha256:${crypto.createHash('sha256').update(content).digest('hex')}`,
      size_bytes: Buffer.byteLength(content, 'utf8'),
      metadata: {
        alert_id: snapshot.id,
        source: snapshot.source,
        external_id: snapshot.external_id,
        severity: snapshot.severity,
        status: snapshot.status,
        attack_phase: snapshot.attack_phase,
        priority: snapshot.priority,
        assignee: snapshot.assignee,
        suppressed: isSuppressed(alert, now),
        tags: snapshot.tags,
        url: snapshot.url
      }
    };
    evidence.push(evidenceRecord);

    const finding = {
      schema_version: '0.1',
      id,
      source: { tool: TOOL.name, version: TOOL.version, url: TOOL.url },
      title: String(alert.title || `Alert ${alert.id ?? 'unknown'}`).slice(0, 512),
      severity,
      status,
      category: 'alert',
      created_at: createdAt,
      asset,
      evidence: [evidenceId],
      attributes: {
        source: snapshot.source,
        external_id: snapshot.external_id,
        alert_id: snapshot.id,
        original_severity: snapshot.severity,
        original_status: snapshot.status,
        priority: snapshot.priority,
        assignee: snapshot.assignee,
        attack_phase: snapshot.attack_phase,
        original_date: snapshot.date,
        tags: snapshot.tags,
        suppressed_until: snapshot.suppressed_until,
        suppressed_reason: snapshot.suppressed_reason,
        updated_at: snapshot.updated_at,
        url: snapshot.url
      }
    };
    const description = String(alert.case_summary || '').trim();
    if (description) finding.description = description.slice(0, 8192);
    if (updatedAt) finding.updated_at = updatedAt;
    if (Object.keys(identifiers).length > 0) finding.identifiers = identifiers;
    if (isValidHttpUrl(snapshot.url)) finding.references = [snapshot.url];
    findings.push(finding);

    byStatus[status] += 1;
    bySeverity[severity] += 1;
  }

  return {
    schema_version: '0.1',
    generated_at: generatedAt,
    source: { tool: TOOL.name, version: TOOL.version, url: TOOL.url },
    findings,
    evidence,
    summary: {
      total: findings.length,
      by_status: byStatus,
      by_severity: bySeverity
    },
    attributes: {
      tenant_id: options.tenantId ?? null,
      exported_by: options.actor ?? null,
      filters: options.filters || {},
      limit: options.limit ?? null,
      truncated: Boolean(options.truncated),
      schema: 'security-findings v0.1',
      mapping: 'one finding per ThreatDock alert; evidence is a match record holding the alert snapshot; original severity/status live in finding.attributes'
    }
  };
}

// ────────────────────────────────────────────────────────────────────────────
// CSV export (SIEM / spreadsheet import)
// ────────────────────────────────────────────────────────────────────────────

const CSV_COLUMNS = [
  'id', 'source', 'externalId', 'title', 'severity', 'status', 'priority',
  'assignee', 'attack_phase', 'date', 'url', 'sla_due', 'suppressed_until',
  'suppressed_reason', 'case_summary'
];

function csvEscape(value) {
  if (value === undefined || value === null) return '';
  let text = typeof value === 'object' ? JSON.stringify(value) : String(value);
  // Neutralise spreadsheet formula injection before quoting.
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function buildAlertsCsv(alerts) {
  const list = Array.isArray(alerts) ? alerts : [];
  const lines = [CSV_COLUMNS.join(',')];
  for (const alert of list) {
    lines.push(CSV_COLUMNS.map(column => {
      if (column === 'suppressed_until') return csvEscape(toIso(alert[column]));
      return csvEscape(alert[column]);
    }).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

module.exports = {
  TOOL,
  ALERT_STATUSES,
  ACTIVE_STATUSES,
  TERMINAL_STATUSES,
  ALERT_PRIORITIES,
  ALERT_UPDATE_FIELDS,
  FINDING_SEVERITIES,
  FINDING_STATUSES,
  CSV_COLUMNS,
  MAX_EXPORT_ALERTS,
  MAX_HANDOFF_ALERTS,
  MAX_TRIAGE_ALERTS,
  toDate,
  toIso,
  canonicalAlertStatus,
  canonicalPriority,
  alertSeverity,
  findingSeverityFor,
  findingStatusFor,
  parseTags,
  normalizeTagsInput,
  isValidHttpUrl,
  isSuppressed,
  validateAlertUpdates,
  buildUpdateSql,
  dedupeKeyFor,
  buildDedupeGroups,
  computeFatigueMetrics,
  deriveAsset,
  deriveIdentifiers,
  buildSecurityFindingsBundle,
  buildAlertsCsv
};
