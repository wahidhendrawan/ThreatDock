/**
 * Client helpers for the alert triage UI: role checks, API wrappers and the
 * pure payload builders shared by the triage page, the alert list and tests.
 */

export const ALERT_STATUSES = ['Open', 'In Progress', 'Resolved', 'False Positive', 'Accepted Risk'];
export const TERMINAL_STATUSES = ['Resolved', 'False Positive', 'Accepted Risk'];
export const ALERT_PRIORITIES = ['P1', 'P2', 'P3', 'P4'];
export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];
export const ATTACK_PHASES = [
  'Unknown',
  'Reconnaissance',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Command and Control',
  'Exfiltration',
  'Impact'
];
export const EXPORT_FORMATS = [
  { value: 'security-findings', label: 'security-findings v0.1 bundle' },
  { value: 'json', label: 'Raw alert JSON' },
  { value: 'csv', label: 'CSV spreadsheet' }
];
export const HANDOFF_DESTINATIONS = [
  { value: 'golekthreat', label: 'GolekThreat' },
  { value: 'forensis', label: 'Forensis' },
  { value: 'generic', label: 'Generic webhook' }
];
export const HANDOFF_STATUSES = ['delivered', 'recorded', 'failed'];
export const GROUP_DEDUPE_MODES = [
  { value: 'deterministic', label: 'Exact (CVE / GHSA / title)' },
  { value: 'fuzzy', label: 'Fuzzy title matching' }
];
export const DEFAULT_FUZZY_THRESHOLD = 0.78;
export const FUZZY_THRESHOLD_OPTIONS = [0.65, 0.7, 0.75, 0.78, 0.8, 0.85, 0.9];
export const UNASSIGN_VALUE = '__unassign__';
export const MAX_TRIAGE_ALERTS = 500;
export const MAX_HANDOFF_ALERTS = 500;
export const MAX_EXPORT_ALERTS = 5000;
export const MAX_SUPPRESSION_DAYS = 366;

const ROLE_RANK = { viewer: 0, editor: 1, admin: 2, super_admin: 3 };
const ROLE_ALIASES = {
  viewer: 'viewer',
  reader: 'viewer',
  read_only: 'viewer',
  'read-only': 'viewer',
  readonly: 'viewer',
  auditor: 'viewer',
  guest: 'viewer',
  editor: 'editor',
  analyst: 'editor',
  operator: 'editor',
  member: 'editor',
  user: 'editor',
  responder: 'editor',
  admin: 'admin',
  administrator: 'admin',
  owner: 'admin',
  super_admin: 'super_admin',
  'super-admin': 'super_admin',
  superadmin: 'super_admin',
  superuser: 'super_admin',
  root: 'super_admin'
};

function normalizeRole(role) {
  if (role === undefined || role === null) return null;
  const key = String(role).trim().toLowerCase().replace(/\s+/g, '_');
  if (!key) return null;
  return ROLE_ALIASES[key] || null;
}

function parseRoles(raw) {
  if (Array.isArray(raw)) return raw;
  if (typeof raw !== 'string') return [];
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return trimmed.split(',').map(value => value.trim()).filter(Boolean);
}

/** Return the canonical roles carried by a logged-in session. */
export function userRoles(authData) {
  const user = authData?.user;
  if (!user || typeof user !== 'object') return [];
  const values = [...parseRoles(user.roles), ...parseRoles(user.role)];
  return [...new Set(values.map(normalizeRole).filter(Boolean))];
}

/**
 * Whether the session may mutate triage state. Sessions without role
 * information are treated as editable so the API remains the source of truth.
 */
export function canEditAlerts(authData) {
  const roles = userRoles(authData);
  if (roles.length === 0) return true;
  return roles.some(role => (ROLE_RANK[role] ?? -1) >= ROLE_RANK.editor);
}

/** Human-readable role for headers and read-only notices. */
export function roleLabel(authData) {
  const roles = userRoles(authData);
  if (roles.length === 0) return 'unknown';
  return roles.reduce((best, role) => ((ROLE_RANK[role] ?? -1) > (ROLE_RANK[best] ?? -1) ? role : best), roles[0]);
}

/** Whether a session has an admin role (settings writes). */
export function canManageSettings(authData) {
  const roles = userRoles(authData);
  if (roles.length === 0) return false;
  return roles.some(role => (ROLE_RANK[role] ?? -1) >= ROLE_RANK.admin);
}

export function authHeaders(authData, extra = {}) {
  const headers = { ...extra };
  if (authData?.token) headers.Authorization = `Bearer ${authData.token}`;
  return headers;
}

function describeDetails(data) {
  if (!data || typeof data !== 'object') return '';
  if (Array.isArray(data.details) && data.details.length > 0) {
    return data.details.map(item => (typeof item === 'string' ? item : JSON.stringify(item))).join('; ');
  }
  if (Array.isArray(data.missing) && data.missing.length > 0) {
    return `missing: ${data.missing.join(', ')}`;
  }
  return '';
}

/**
 * Fetch JSON from the API with bearer auth and a readable error message.
 * Throws an Error with `status` and `details` attached on non-2xx responses.
 */
export async function apiFetch(path, { authData, method = 'GET', body, signal } = {}) {
  const headers = authHeaders(authData);
  const init = { method, headers, signal };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (err) {
    const network = new Error('Network error. Check that the ThreatDock API is reachable.');
    network.cause = err;
    throw network;
  }
  if (!res.ok) {
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    const base = (data && typeof data === 'object' && data.error) || `Request failed with HTTP ${res.status}`;
    const details = describeDetails(data);
    const error = new Error(details ? `${base}: ${details}` : base);
    error.status = res.status;
    error.details = data?.details || null;
    error.missing = data?.missing || null;
    throw error;
  }
  if (res.status === 204) return null;
  return res.json();
}

export function buildQueryString(params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null || value === '') return;
    search.set(key, String(value));
  });
  const query = search.toString();
  return query ? `?${query}` : '';
}

export function fetchFatigue(authData, params = {}) {
  return apiFetch(`/api/alerts/fatigue${buildQueryString(params)}`, { authData });
}

export function fetchAlertGroups(authData, params = {}) {
  return apiFetch(`/api/alerts/groups${buildQueryString(params)}`, { authData });
}

/**
 * Build the query parameters for GET /api/alerts/groups. Deterministic mode
 * keeps the original query shape; fuzzy mode adds mode + a bounded threshold.
 */
export function groupQueryParams(filters = {}) {
  const params = {
    scope: filters.scope || 'active',
    include_singletons: Boolean(filters.include_singletons),
    min_size: Number(filters.min_size) || 2,
    search: filters.search || ''
  };
  if (filters.mode === 'fuzzy') {
    params.mode = 'fuzzy';
    const threshold = Number(filters.threshold);
    params.threshold = Number.isFinite(threshold)
      ? Math.min(0.95, Math.max(0.5, threshold))
      : DEFAULT_FUZZY_THRESHOLD;
  }
  return params;
}

export function fetchTriageAlerts(authData, params = {}) {
  return apiFetch(`/api/alerts${buildQueryString({ page: 1, limit: 100, ...params })}`, { authData });
}

export function fetchAlertHistory(authData, id) {
  return apiFetch(`/api/alerts/${encodeURIComponent(id)}/history`, { authData });
}

export function fetchSimpleUsers(authData) {
  return apiFetch('/api/users/list/simple', { authData });
}

export function submitBulkTriage(authData, payload) {
  return apiFetch('/api/alerts/triage', { authData, method: 'POST', body: payload });
}

export function updateAlert(authData, id, patch) {
  return apiFetch(`/api/alerts/${encodeURIComponent(id)}`, { authData, method: 'PATCH', body: patch });
}

export function fetchHandoffs(authData, params = {}) {
  return apiFetch(`/api/alerts/handoffs${buildQueryString(params)}`, { authData });
}

export function fetchHandoff(authData, id) {
  return apiFetch(`/api/alerts/handoffs/${encodeURIComponent(id)}`, { authData });
}

export function createHandoff(authData, payload) {
  return apiFetch('/api/alerts/handoff', { authData, method: 'POST', body: payload });
}

export function retryHandoff(authData, id) {
  return apiFetch(`/api/alerts/handoffs/${encodeURIComponent(id)}/retry`, { authData, method: 'POST' });
}

// ── Formatting helpers ─────────────────────────────────────────────────────

export function toDate(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(value) {
  const date = toDate(value);
  if (!date) return '—';
  return date.toLocaleString();
}

export function formatDateShort(value) {
  const date = toDate(value);
  if (!date) return '—';
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatNumber(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '0';
  return number.toLocaleString();
}

export function pluralize(count, singular, plural) {
  return `${count} ${count === 1 ? singular : (plural || `${singular}s`)}`;
}

function pad(value) {
  return String(value).padStart(2, '0');
}

/** Convert a Date to the local `YYYY-MM-DDTHH:mm` format used by datetime-local inputs. */
export function toDateTimeLocal(value) {
  const date = toDate(value);
  if (!date) return '';
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Default expiry for a snooze window, expressed as a datetime-local value. */
export function defaultSuppressionInput(hours = 24, now = new Date()) {
  return toDateTimeLocal(new Date(now.getTime() + hours * 60 * 60 * 1000));
}

// ── Suppression helpers ────────────────────────────────────────────────────

export function isAlertSuppressed(alert, now = new Date()) {
  const until = toDate(alert?.suppressed_until);
  const reference = toDate(now) || new Date();
  return Boolean(until && until.getTime() > reference.getTime());
}

/**
 * Validate a snooze/suppress form and build the PATCH/POST body.
 * `until` is a datetime-local string; it is converted to an ISO instant.
 */
export function buildSuppressionPatch({ until, reason, now = new Date() } = {}) {
  const errors = [];
  const trimmedReason = String(reason ?? '').trim();
  const expiry = toDate(until);
  const reference = toDate(now) || new Date();

  if (!trimmedReason) errors.push('A suppression reason is required.');
  if (trimmedReason.length > 500) errors.push('Suppression reason must be at most 500 characters.');
  if (!expiry) {
    errors.push('Choose when the suppression should expire.');
  } else if (expiry.getTime() <= reference.getTime()) {
    errors.push('Suppression expiry must be in the future.');
  } else if (expiry.getTime() > reference.getTime() + MAX_SUPPRESSION_DAYS * 24 * 60 * 60 * 1000) {
    errors.push(`Suppression expiry must be within ${MAX_SUPPRESSION_DAYS} days.`);
  }

  if (errors.length > 0) return { valid: false, errors, payload: null };
  return {
    valid: true,
    errors: [],
    payload: { suppressed_until: expiry.toISOString(), suppressed_reason: trimmedReason }
  };
}

// ── Bulk triage helpers ────────────────────────────────────────────────────

export const EMPTY_TRIAGE_FORM = {
  status: '',
  priority: '',
  assignee: '',
  sla_due: '',
  clearSla: false,
  tags: '',
  case_summary: '',
  attack_phase: '',
  suppressionMode: 'unchanged',
  suppressed_until: '',
  suppressed_reason: ''
};

/**
 * Build a POST /api/alerts/triage body from the bulk form and its target.
 * Target is either `{ groupKey }` or `{ alertIds: [...] }`.
 */
export function buildBulkTriageRequest(form = {}, target = null, now = new Date()) {
  const errors = [];
  const updates = {};
  const hasGroup = Boolean(target && target.groupKey);
  const alertIds = Array.isArray(target?.alertIds) ? target.alertIds : [];
  const hasIds = !hasGroup && alertIds.length > 0;

  if (!hasGroup && !hasIds) {
    errors.push('Select at least one alert or a duplicate cluster.');
  }
  if (hasIds && alertIds.length > MAX_TRIAGE_ALERTS) {
    errors.push(`Bulk triage supports at most ${MAX_TRIAGE_ALERTS} alerts at once.`);
  }

  if (form.status) updates.status = form.status;
  if (form.priority) updates.priority = form.priority;
  if (form.assignee) updates.assignee = form.assignee === UNASSIGN_VALUE ? null : form.assignee;
  if (form.clearSla) updates.sla_due = null;
  else if (form.sla_due) updates.sla_due = form.sla_due;
  if (String(form.tags || '').trim()) {
    updates.tags = String(form.tags).split(',').map(tag => tag.trim()).filter(Boolean);
  }
  if (String(form.case_summary || '').trim()) updates.case_summary = String(form.case_summary).trim();
  if (form.attack_phase) updates.attack_phase = form.attack_phase;

  const suppressionMode = form.suppressionMode || 'unchanged';
  if (suppressionMode === 'clear') {
    updates.suppress = false;
  } else if (suppressionMode === 'set') {
    const suppression = buildSuppressionPatch({
      until: form.suppressed_until,
      reason: form.suppressed_reason,
      now
    });
    suppression.errors.forEach(message => errors.push(message));
    if (suppression.valid) Object.assign(updates, suppression.payload);
    if (form.status && TERMINAL_STATUSES.includes(form.status)) {
      errors.push('A terminal status clears suppression; choose either a terminal status or a suppression window.');
    }
  }

  if (errors.length === 0 && Object.keys(updates).length === 0) {
    errors.push('Choose at least one triage change to apply.');
  }

  if (errors.length > 0) return { valid: false, errors, payload: null };
  const targetPayload = hasGroup ? { group_key: target.groupKey } : { alert_ids: alertIds };
  return { valid: true, errors: [], payload: { ...targetPayload, ...updates } };
}

/** Describe what a triage response changed for the feedback banner. */
export function summarizeTriageResult(result) {
  const updated = Number(result?.updated) || 0;
  const skipped = Array.isArray(result?.skipped) ? result.skipped.length : 0;
  const parts = [`Triage applied to ${pluralize(updated, 'alert')}.`];
  if (skipped > 0) parts.push(`${pluralize(skipped, 'alert')} skipped (not found in this tenant).`);
  return parts.join(' ');
}

// ── Export helpers ─────────────────────────────────────────────────────────

export function defaultExportFilename(format, now = new Date()) {
  const date = toDate(now) || new Date();
  const stamp = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  if (format === 'csv') return `threatdock-alerts-${stamp}.csv`;
  if (format === 'json') return `threatdock-alerts-${stamp}.json`;
  return `threatdock-security-findings-${stamp}.json`;
}

export function buildExportQuery({ format = 'security-findings', filters = {}, limit = 1000 } = {}) {
  return buildQueryString({ format, ...filters, limit });
}

/**
 * Request an alert export. Returns the decoded payload plus the count and
 * truncation headers so the UI can report exactly what was downloaded.
 */
export async function requestExport(authData, { format = 'security-findings', filters = {}, limit = 1000 } = {}) {
  const url = `/api/alerts/export${buildExportQuery({ format, filters, limit })}`;
  let res;
  try {
    res = await fetch(url, { headers: authHeaders(authData) });
  } catch (err) {
    const network = new Error('Network error while requesting the export.');
    network.cause = err;
    throw network;
  }
  if (!res.ok) {
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    const base = (data && typeof data === 'object' && data.error) || `Export failed with HTTP ${res.status}`;
    const details = describeDetails(data);
    const error = new Error(details ? `${base}: ${details}` : base);
    error.status = res.status;
    throw error;
  }
  const text = await res.text();
  let data = null;
  if (format !== 'csv') {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  const countHeader = res.headers?.get?.('X-ThreatDock-Export-Count');
  const truncatedHeader = res.headers?.get?.('X-ThreatDock-Export-Truncated');
  const disposition = res.headers?.get?.('Content-Disposition') || '';
  const filenameMatch = /filename="?([^";]+)"?/i.exec(disposition);
  const fallbackCount = Array.isArray(data) ? data.length : (data?.summary?.total ?? null);
  return {
    format,
    url,
    text,
    data,
    count: countHeader !== null && countHeader !== undefined && countHeader !== '' ? Number(countHeader) : fallbackCount,
    truncated: String(truncatedHeader || '').toLowerCase() === 'true',
    filename: filenameMatch ? filenameMatch[1] : defaultExportFilename(format),
    contentType: res.headers?.get?.('Content-Type') || (format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json')
  };
}

/**
 * Trigger a browser download for a completed export. Kept separate from
 * `requestExport` so the request logic stays easy to test.
 */
export function saveExportFile(result) {
  if (!result) return false;
  let content = result.text;
  if (result.format !== 'csv' && result.data !== null && result.data !== undefined) {
    content = JSON.stringify(result.data, null, 2);
  }
  const blob = new Blob([content], { type: result.contentType || 'application/octet-stream' });
  const objectUrl = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = result.filename;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
  return true;
}

// ── Handoff helpers ────────────────────────────────────────────────────────

export const EMPTY_HANDOFF_FILTERS = {
  severity: '',
  source: '',
  status: 'Active',
  search: '',
  suppressed: ''
};

export function createEmptyHandoffForm() {
  return {
    destination: 'golekthreat',
    case_title: '',
    notes: '',
    limit: 100,
    filters: { ...EMPTY_HANDOFF_FILTERS }
  };
}

/**
 * Build a POST /api/alerts/handoff body from the selected target and form.
 * Target modes: `ids`, `group` or `filters`.
 */
export function buildHandoffRequest(target = {}, form = {}) {
  const errors = [];
  const payload = { destination: form.destination || 'generic' };
  const title = String(form.case_title || '').trim();
  const notes = String(form.notes || '').trim();
  if (title.length > 200) errors.push('Case title must be at most 200 characters.');
  else if (title) payload.case_title = title;
  if (notes.length > 2000) errors.push('Notes must be at most 2000 characters.');
  else if (notes) payload.notes = notes;

  if (target.mode === 'ids') {
    const ids = Array.isArray(target.alertIds) ? target.alertIds : [];
    if (ids.length === 0) errors.push('Select at least one alert to hand off.');
    else if (ids.length > MAX_HANDOFF_ALERTS) errors.push(`At most ${MAX_HANDOFF_ALERTS} alerts can be handed off at once.`);
    else payload.alert_ids = ids;
  } else if (target.mode === 'group') {
    if (!target.groupKey) errors.push('Choose a duplicate cluster to hand off.');
    else payload.group_key = target.groupKey;
  } else {
    const filters = {};
    Object.entries(form.filters || {}).forEach(([key, value]) => {
      if (value === undefined || value === null || value === '') return;
      filters[key] = String(value);
    });
    payload.filters = filters;
    const limit = Number(form.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_HANDOFF_ALERTS) {
      errors.push(`Limit must be an integer between 1 and ${MAX_HANDOFF_ALERTS}.`);
    } else {
      payload.limit = limit;
    }
  }

  if (errors.length > 0) return { valid: false, errors, payload: null };
  return { valid: true, errors: [], payload };
}

export function handoffStatusLabel(status, deliveryStatus) {
  if (status === 'delivered') return 'Delivered';
  if (status === 'failed') return 'Delivery failed';
  if (status === 'recorded') {
    return deliveryStatus === 'not_configured' ? 'Recorded — webhook not configured' : 'Recorded';
  }
  return status ? String(status) : 'Unknown';
}

export function handoffStatusClass(status) {
  if (status === 'delivered') return 'delivered';
  if (status === 'failed') return 'failed';
  return 'recorded';
}

/**
 * Whether the retry action is available for a handoff row/detail. The API
 * rejects only already-delivered handoffs (409); a recorded handoff can be
 * redelivered once its destination webhook is configured.
 */
export function canRetryHandoff(handoff) {
  if (!handoff) return false;
  return handoff.status !== 'delivered';
}

export function describeMetrics(metrics) {
  if (!metrics || !metrics.totals) return [];
  const totals = metrics.totals;
  return [
    { key: 'actionable', label: 'Actionable backlog', value: totals.actionable, tone: 'primary' },
    { key: 'suppressed', label: 'Currently snoozed', value: totals.suppressed, tone: 'muted' },
    { key: 'unassigned', label: 'Unassigned actionable', value: totals.unassigned_actionable, tone: 'warning' },
    { key: 'sla_overdue', label: 'SLA overdue', value: totals.sla_overdue, tone: 'danger' },
    { key: 'sla_due_soon', label: 'SLA due within 24h', value: totals.sla_due_soon, tone: 'warning' },
    {
      key: 'oldest',
      label: 'Oldest actionable age',
      value: metrics.oldest_actionable_days === null || metrics.oldest_actionable_days === undefined
        ? '—'
        : `${metrics.oldest_actionable_days}d`,
      tone: 'muted'
    }
  ];
}
