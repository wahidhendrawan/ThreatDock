/**
 * Case handoff helpers: validate handoff requests, build the handoff envelope
 * around a security-findings v0.1 bundle, and deliver it to a configured
 * GolekThreat / Forensis / generic webhook.
 *
 * Handoff webhooks are configured through settings (preferred) or environment
 * variables:
 *   GOLEKTHREAT_HANDOFF_URL  + GOLEKTHREAT_HANDOFF_TOKEN
 *   FORENSIS_HANDOFF_URL     + FORENSIS_HANDOFF_TOKEN
 *   HANDOFF_WEBHOOK_URL      + HANDOFF_WEBHOOK_TOKEN
 *
 * Delivery always goes through outboundHttp, which enforces the HTTPS,
 * allowlisted-host and public-address policy.
 */
const crypto = require('crypto');
const dbUtil = require('./db');
const settingsStore = require('./settingsStore');
const triage = require('./triage');
const { outboundHttp } = require('./outboundHttp');

const HANDOFF_DESTINATIONS = ['golekthreat', 'forensis', 'generic'];

const DESTINATION_CONFIG = {
  golekthreat: {
    label: 'GolekThreat',
    urlKey: 'GOLEKTHREAT_HANDOFF_URL',
    tokenKey: 'GOLEKTHREAT_HANDOFF_TOKEN'
  },
  forensis: {
    label: 'Forensis',
    urlKey: 'FORENSIS_HANDOFF_URL',
    tokenKey: 'FORENSIS_HANDOFF_TOKEN'
  },
  generic: {
    label: 'Generic webhook',
    urlKey: 'HANDOFF_WEBHOOK_URL',
    tokenKey: 'HANDOFF_WEBHOOK_TOKEN'
  }
};

const HANDOFF_FIELDS = ['destination', 'case_title', 'notes', 'alert_ids', 'group_key', 'filters', 'limit'];
const FILTER_KEYS = ['severity', 'source', 'status', 'search', 'start', 'end', 'suppressed'];
const CASE_TITLE_MAX = 200;
const NOTES_MAX = 2000;

function validateHandoffRequest(input) {
  const body = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const errors = [];
  const value = {
    destination: 'generic',
    case_title: null,
    notes: null,
    alert_ids: null,
    group_key: null,
    filters: null,
    limit: 100
  };

  for (const key of Object.keys(body)) {
    if (!HANDOFF_FIELDS.includes(key)) errors.push(`Unknown handoff field: ${key}`);
  }

  if (body.destination !== undefined && body.destination !== null && body.destination !== '') {
    const destination = String(body.destination).trim().toLowerCase();
    if (!HANDOFF_DESTINATIONS.includes(destination)) {
      errors.push(`destination must be one of: ${HANDOFF_DESTINATIONS.join(', ')}`);
    } else {
      value.destination = destination;
    }
  }

  if (body.case_title !== undefined && body.case_title !== null && body.case_title !== '') {
    if (typeof body.case_title !== 'string') errors.push('case_title must be a string');
    else {
      const title = body.case_title.trim();
      if (!title) errors.push('case_title must not be empty');
      else if (title.length > CASE_TITLE_MAX) errors.push(`case_title must be at most ${CASE_TITLE_MAX} characters`);
      else value.case_title = title;
    }
  }

  if (body.notes !== undefined && body.notes !== null && body.notes !== '') {
    if (typeof body.notes !== 'string') errors.push('notes must be a string');
    else {
      const notes = body.notes.trim();
      if (notes.length > NOTES_MAX) errors.push(`notes must be at most ${NOTES_MAX} characters`);
      else value.notes = notes || null;
    }
  }

  if (body.alert_ids !== undefined && body.alert_ids !== null) {
    if (!Array.isArray(body.alert_ids) || body.alert_ids.length === 0) {
      errors.push('alert_ids must be a non-empty array of alert ids');
    } else if (body.alert_ids.length > triage.MAX_HANDOFF_ALERTS) {
      errors.push(`alert_ids supports at most ${triage.MAX_HANDOFF_ALERTS} alerts per handoff`);
    } else {
      const ids = [];
      for (const raw of body.alert_ids) {
        const id = Number(raw);
        if (!Number.isInteger(id) || id <= 0) {
          errors.push('alert_ids must contain positive integers');
          break;
        }
        if (!ids.includes(id)) ids.push(id);
      }
      value.alert_ids = ids;
    }
  }

  if (body.group_key !== undefined && body.group_key !== null && body.group_key !== '') {
    if (typeof body.group_key !== 'string') errors.push('group_key must be a string');
    else {
      const groupKey = body.group_key.trim();
      if (!/^[a-z]+:[A-Za-z0-9._:-]{1,180}$/.test(groupKey)) {
        errors.push('group_key is not a recognised duplicate-group key (see GET /api/alerts/groups)');
      } else {
        value.group_key = groupKey;
      }
    }
  }

  if (body.filters !== undefined && body.filters !== null) {
    if (typeof body.filters !== 'object' || Array.isArray(body.filters)) {
      errors.push('filters must be an object');
    } else {
      const filters = {};
      for (const [key, raw] of Object.entries(body.filters)) {
        if (!FILTER_KEYS.includes(key)) {
          errors.push(`Unknown filter field: ${key}`);
          continue;
        }
        if (raw === undefined || raw === null || raw === '') continue;
        if (typeof raw !== 'string' && typeof raw !== 'number') {
          errors.push(`filter ${key} must be a string`);
          continue;
        }
        const text = String(raw).trim();
        if (!text) continue;
        if (text.length > 200) {
          errors.push(`filter ${key} must be at most 200 characters`);
          continue;
        }
        if (key === 'status') {
          if (text.toLowerCase() === 'active') {
            filters.status = 'Active';
          } else {
            const canonical = triage.canonicalAlertStatus(text);
            if (!canonical) errors.push(`filter status must be one of: ${triage.ALERT_STATUSES.join(', ')} or Active`);
            else filters.status = canonical;
          }
        } else if (key === 'suppressed') {
          if (!['true', 'false'].includes(text.toLowerCase())) errors.push('filter suppressed must be true or false');
          else filters.suppressed = text.toLowerCase();
        } else if (key === 'start' || key === 'end') {
          if (!triage.toDate(text)) errors.push(`filter ${key} must be a date or date-time`);
          else filters[key] = text;
        } else {
          filters[key] = text;
        }
      }
      value.filters = filters;
    }
  }

  if (value.alert_ids && value.group_key) errors.push('alert_ids and group_key cannot be combined');
  if (value.filters && (value.alert_ids || value.group_key)) {
    errors.push('filters cannot be combined with alert_ids or group_key');
  }

  if (body.limit !== undefined && body.limit !== null && body.limit !== '') {
    const limit = Number(body.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > triage.MAX_HANDOFF_ALERTS) {
      errors.push(`limit must be an integer between 1 and ${triage.MAX_HANDOFF_ALERTS}`);
    } else {
      value.limit = limit;
    }
  }

  return { valid: errors.length === 0, errors, value };
}

function generateCaseKey(now = new Date()) {
  const date = now instanceof Date ? now : triage.toDate(now) || new Date();
  const stamp = [
    date.getUTCFullYear(),
    String(date.getUTCMonth() + 1).padStart(2, '0'),
    String(date.getUTCDate()).padStart(2, '0')
  ].join('');
  return `TD-${stamp}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
}

const FINDING_SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function highestFindingSeverity(findings) {
  let highest = null;
  for (const finding of findings || []) {
    const severity = finding && finding.severity;
    if (severity && FINDING_SEVERITY_RANK[severity] !== undefined
      && (highest === null || FINDING_SEVERITY_RANK[severity] > FINDING_SEVERITY_RANK[highest])) {
      highest = severity;
    }
  }
  return highest;
}

function deriveCaseTitle(alerts) {
  const list = Array.isArray(alerts) ? alerts : [];
  if (list.length === 1) {
    return String(list[0].title || `ThreatDock alert ${list[0].id}`).trim().slice(0, CASE_TITLE_MAX);
  }
  return `ThreatDock handoff: ${list.length} alerts`;
}

/**
 * Build the handoff envelope and embedded security-findings v0.1 bundle.
 *
 * The exported bundle is the interoperable payload; the handoff block carries
 * case-level context (case key, title, destination, actor and notes) so a
 * GolekThreat / Forensis / generic receiver can create one case from it.
 */
function buildHandoff(options = {}) {
  const alerts = Array.isArray(options.alerts) ? options.alerts : [];
  const now = options.now instanceof Date ? options.now : triage.toDate(options.now) || new Date();
  const destination = HANDOFF_DESTINATIONS.includes(options.destination) ? options.destination : 'generic';
  const generatedAt = now.toISOString();
  const bundle = triage.buildSecurityFindingsBundle(alerts, {
    generatedAt,
    now,
    tenantId: options.tenantId ?? null,
    actor: options.actor ?? null,
    filters: options.filters || {},
    limit: alerts.length,
    truncated: false
  });
  const caseKey = generateCaseKey(now);
  const title = options.caseTitle
    ? String(options.caseTitle).trim().slice(0, CASE_TITLE_MAX)
    : deriveCaseTitle(alerts);
  const handoff = {
    version: '1.0',
    case_key: caseKey,
    title,
    destination,
    notes: options.notes || null,
    severity: highestFindingSeverity(bundle.findings),
    created_at: generatedAt,
    created_by: options.actor || null,
    alert_count: alerts.length,
    source_alert_ids: alerts.map(alert => alert.id),
    summary: bundle.summary,
    filters: options.filters || null,
    source: triage.TOOL
  };
  return {
    case_key: caseKey,
    title,
    handoff,
    bundle,
    payload: { event: 'threatdock.case.handoff', handoff, bundle }
  };
}

async function readSetting(db, key, env) {
  let value = '';
  if (db && typeof db.all === 'function') {
    try {
      const rows = await dbUtil.all(db, 'SELECT key, value FROM settings WHERE key = ?', [key]);
      const row = rows && rows[0];
      if (row && row.value !== undefined && row.value !== null) {
        value = settingsStore.decryptValue(row.value);
      }
    } catch {
      value = '';
    }
  }
  if (!value && env && env[key]) value = env[key];
  return String(value || '').trim();
}

async function resolveHandoffConfig(db, destination, env = process.env) {
  const meta = DESTINATION_CONFIG[destination];
  if (!meta) throw new Error(`Unsupported handoff destination: ${destination}`);
  const [url, token] = await Promise.all([
    readSetting(db, meta.urlKey, env),
    readSetting(db, meta.tokenKey, env)
  ]);
  return {
    destination,
    label: meta.label,
    url,
    token,
    urlKey: meta.urlKey,
    tokenKey: meta.tokenKey
  };
}

/**
 * Deliver a handoff payload to the configured webhook for its destination.
 *
 * When no webhook is configured the handoff is still recorded and returned
 * (status "recorded") so an analyst can import the bundle manually.
 */
async function deliverHandoff(options = {}) {
  const { db, destination, payload, caseKey, env = process.env, httpClient = outboundHttp } = options;
  let config;
  try {
    config = await resolveHandoffConfig(db, destination, env);
  } catch (err) {
    return {
      status: 'failed',
      delivery_status: 'failed',
      attempted: false,
      host: null,
      error: String(err.message || err).slice(0, 500)
    };
  }

  if (!config.url) {
    return {
      status: 'recorded',
      delivery_status: 'not_configured',
      attempted: false,
      host: null,
      error: null,
      configKey: config.urlKey
    };
  }

  let host;
  try {
    host = new URL(config.url).hostname;
  } catch {
    return {
      status: 'failed',
      delivery_status: 'failed',
      attempted: true,
      host: null,
      error: 'Handoff webhook URL is invalid'
    };
  }

  const headers = {
    'Content-Type': 'application/json',
    'X-ThreatDock-Event': 'case.handoff',
    'X-ThreatDock-Case': caseKey
  };
  if (config.token) headers.Authorization = `Bearer ${config.token}`;

  try {
    const response = await httpClient.post(config.url, payload, { headers, timeout: 10000, maxRedirects: 0 });
    const statusCode = response && typeof response.status === 'number' ? response.status : null;
    if (statusCode === null || (statusCode >= 200 && statusCode < 300)) {
      return { status: 'delivered', delivery_status: 'delivered', attempted: true, host, error: null };
    }
    return {
      status: 'failed',
      delivery_status: 'failed',
      attempted: true,
      host,
      error: `Webhook responded with HTTP ${statusCode}`
    };
  } catch (err) {
    const statusCode = err && err.response && err.response.status;
    const message = statusCode
      ? `Webhook responded with HTTP ${statusCode}`
      : String((err && err.message) || err || 'Handoff delivery failed');
    return {
      status: 'failed',
      delivery_status: 'failed',
      attempted: true,
      host,
      error: message.slice(0, 500)
    };
  }
}

module.exports = {
  HANDOFF_DESTINATIONS,
  DESTINATION_CONFIG,
  FILTER_KEYS,
  validateHandoffRequest,
  generateCaseKey,
  deriveCaseTitle,
  buildHandoff,
  readSetting,
  resolveHandoffConfig,
  deliverHandoff
};
