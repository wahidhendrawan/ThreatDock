/**
 * STIX 2.1 conversion helpers for ThreatDock alerts.
 *
 * Every alert becomes exactly one STIX 2.1 object with a deterministic id:
 *
 *   CVE / GHSA advisory -> vulnerability
 *   IOC in the external id or title -> indicator (valid STIX 2.1 pattern)
 *   anything else -> observed-data wrapping an x-threatdock-alert object
 *
 * The module is pure (no database or network access) so the mapping can be
 * unit tested and reused by the TAXII 2.1 server and any future STIX export.
 *
 * See docs/STIX_TAXII.md for the mapping table and the TAXII contract.
 */
const crypto = require('crypto');
const triage = require('./triage');

const STIX_VERSION = '2.1';
const STIX_MEDIA_TYPE = 'application/stix+json;version=2.1';
const TAXII_MEDIA_TYPE = 'application/taxii+json;version=2.1';

const SEVERITY_CONFIDENCE = {
  critical: 90,
  high: 75,
  medium: 60,
  low: 40,
  unknown: 30
};

const URL_PATTERN = /https?:\/\/[^\s"'<>]+/gi;
const HASH_PATTERN = /\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi;
const IPV4_PATTERN = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/g;
const EMAIL_PATTERN = /\b[^\s@]+@[^\s@]+\.[a-z]{2,24}\b/gi;
const DOMAIN_PATTERN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi;

// Common file names that look like domains but are not useful indicators.
const FILE_EXTENSIONS = new Set([
  'exe', 'dll', 'sys', 'js', 'mjs', 'cjs', 'ts', 'css', 'json', 'xml', 'yaml', 'yml',
  'html', 'htm', 'php', 'py', 'rb', 'sh', 'bat', 'cmd', 'ps1', 'txt', 'log', 'csv',
  'md', 'pdf', 'zip', 'gz', 'tar', 'rar', '7z', 'png', 'jpg', 'jpeg', 'gif', 'svg',
  'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'cfg', 'ini', 'conf', 'tmp', 'bak'
]);

// Domains that describe the advisory / vendor rather than an attacker IOC.
const NON_IOC_DOMAINS = new Set([
  'nvd.nist.gov', 'github.com', 'access.redhat.com', 'cve.org', 'cve.mitre.org',
  'www.cisa.gov', 'cisa.gov', 'otx.alienvault.com', 'threatfox.abuse.ch'
]);

function toDate(value) {
  return triage.toDate(value);
}

function validHttpUrl(value) {
  return triage.isValidHttpUrl(value);
}

function truncate(value, max) {
  const text = String(value ?? '');
  return text.length > max ? text.slice(0, max) : text;
}

/** Deterministic UUID-shaped identifier for stable STIX ids across exports. */
function uuidFromSeed(seed) {
  const hex = crypto.createHash('sha256').update(String(seed)).digest('hex').slice(0, 32).split('');
  hex[12] = '4';
  hex[16] = ((Number.parseInt(hex[16], 16) & 0x3) | 0x8).toString(16);
  const text = hex.join('');
  return `${text.slice(0, 8)}-${text.slice(8, 12)}-${text.slice(12, 16)}-${text.slice(16, 20)}-${text.slice(20, 32)}`;
}

function stixId(type, seed) {
  return `${type}--${uuidFromSeed(`${type}|${seed}`)}`;
}

function escapePatternValue(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'");
}

function normalizeDomain(value) {
  return String(value || '').trim().toLowerCase().replace(/\.$/, '');
}

function isAdvisoryUrl(value) {
  try {
    return NON_IOC_DOMAINS.has(new URL(value).hostname.toLowerCase());
  } catch {
    return false;
  }
}

function classifyObservable(value) {
  const raw = String(value ?? '').trim().replace(/[),.;]+$/, '');
  if (!raw || raw.length > 2048) return null;

  if (/^https?:\/\/\S+$/i.test(raw)) {
    return {
      type: 'url',
      value: raw,
      pattern: `[url:value = '${escapePatternValue(raw)}']`
    };
  }

  if (/^[a-f0-9]{64}$/i.test(raw)) {
    return {
      type: 'sha256',
      value: raw.toLowerCase(),
      pattern: `[file:hashes.'SHA-256' = '${escapePatternValue(raw.toLowerCase())}']`
    };
  }
  if (/^[a-f0-9]{40}$/i.test(raw)) {
    return {
      type: 'sha1',
      value: raw.toLowerCase(),
      pattern: `[file:hashes.'SHA-1' = '${escapePatternValue(raw.toLowerCase())}']`
    };
  }
  if (/^[a-f0-9]{32}$/i.test(raw)) {
    return {
      type: 'md5',
      value: raw.toLowerCase(),
      pattern: `[file:hashes.MD5 = '${escapePatternValue(raw.toLowerCase())}']`
    };
  }

  const ipMatch = raw.match(/^((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?::\d{1,5})?$/);
  if (ipMatch) {
    return {
      type: 'ipv4',
      value: ipMatch[1],
      pattern: `[ipv4-addr:value = '${escapePatternValue(ipMatch[1])}']`
    };
  }

  if (/^[^\s@]+@[^\s@]+\.[a-z]{2,24}$/i.test(raw)) {
    const email = raw.toLowerCase();
    return {
      type: 'email',
      value: email,
      pattern: `[email-addr:value = '${escapePatternValue(email)}']`
    };
  }

  if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i.test(raw)) {
    const domain = normalizeDomain(raw);
    const tld = domain.split('.').pop();
    if (FILE_EXTENSIONS.has(tld) || NON_IOC_DOMAINS.has(domain)) return null;
    return {
      type: 'domain',
      value: domain,
      pattern: `[domain-name:value = '${escapePatternValue(domain)}']`
    };
  }

  return null;
}

/**
 * Extract IOC candidates from an alert, most specific first. The external id is
 * treated as a whole value first; free text in the title is scanned for URL,
 * hash, IPv4, email and domain-name observables.
 */
function extractObservable(alert) {
  const externalId = String(alert.externalId || '').trim();
  if (externalId) {
    const direct = classifyObservable(externalId);
    if (direct && !NON_IOC_DOMAINS.has(direct.value) && !(direct.type === 'url' && isAdvisoryUrl(direct.value))) {
      return direct;
    }
  }

  const text = String(alert.title || '');
  if (!text) return null;

  for (const match of text.match(URL_PATTERN) || []) {
    const candidate = classifyObservable(match);
    if (candidate && !isAdvisoryUrl(candidate.value)) return candidate;
  }
  for (const match of text.match(HASH_PATTERN) || []) {
    const candidate = classifyObservable(match);
    if (candidate) return candidate;
  }
  for (const match of text.match(IPV4_PATTERN) || []) {
    const candidate = classifyObservable(match);
    if (candidate) return candidate;
  }
  for (const match of text.match(EMAIL_PATTERN) || []) {
    const candidate = classifyObservable(match);
    if (candidate && !NON_IOC_DOMAINS.has(candidate.value.split('@').pop())) return candidate;
  }
  for (const match of text.match(DOMAIN_PATTERN) || []) {
    const candidate = classifyObservable(match);
    if (candidate) return candidate;
  }
  return null;
}

function alertIdentifiers(alert) {
  const identifiers = triage.deriveIdentifiers(alert) || {};
  return {
    cves: Array.isArray(identifiers.cve) ? identifiers.cve : [],
    ghsas: Array.isArray(identifiers.ghsa) ? identifiers.ghsa : []
  };
}

function timestampsFor(alert, options = {}) {
  const now = options.now instanceof Date ? options.now : toDate(options.now) || new Date();
  const fallback = now.toISOString();
  const candidates = [triage.toIso(alert.date), triage.toIso(alert.updated_at)]
    .filter(Boolean)
    .sort();
  const created = candidates[0] || fallback;
  const modified = candidates.length > 0 && candidates[candidates.length - 1] > created
    ? candidates[candidates.length - 1]
    : created;
  const dateAdded = triage.toIso(alert.updated_at) || triage.toIso(alert.date) || fallback;
  return { created, modified, dateAdded, now };
}

function externalReferenceFor(sourceName, externalId, url) {
  const reference = { source_name: truncate(sourceName || 'ThreatDock', 128) };
  if (externalId) reference.external_id = truncate(externalId, 256);
  if (validHttpUrl(url)) reference.url = truncate(url, 2048);
  return reference;
}

function buildExternalReferences(alert, identifiers) {
  const references = [];
  const seen = new Set();
  const push = (sourceName, externalId, url) => {
    const key = `${String(sourceName || '').toLowerCase()}|${externalId || ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    references.push(externalReferenceFor(sourceName, externalId, url));
  };

  for (const cve of identifiers.cves.slice(0, 5)) push('cve', cve, alert.url);
  for (const ghsa of identifiers.ghsas.slice(0, 5)) push('ghsa', ghsa, alert.url);
  const externalId = String(alert.externalId || '').trim();
  if (externalId && !identifiers.cves.includes(externalId.toUpperCase())
    && !identifiers.ghsas.some(ghsa => ghsa.toLowerCase() === externalId.toLowerCase())) {
    push(alert.source || 'ThreatDock', externalId, alert.url);
  }
  return references.slice(0, 10);
}

function labelsFor(alert) {
  const labels = ['threatdock', 'alert'];
  const source = String(alert.source || '').trim().toLowerCase();
  const severity = triage.alertSeverity(alert).toLowerCase();
  if (source) labels.push(`source:${truncate(source, 48)}`);
  labels.push(`severity:${severity}`);
  return [...new Set(labels)];
}

function attachThreatDockProperties(object, alert, now) {
  const custom = {
    x_threatdock_alert_id: alert.id ?? null,
    x_threatdock_source: alert.source ?? null,
    x_threatdock_external_id: alert.externalId ?? null,
    x_threatdock_title: truncate(alert.title || '', 512) || null,
    x_threatdock_severity: triage.alertSeverity(alert),
    x_threatdock_status: triage.canonicalAlertStatus(alert.status) || alert.status || 'Open',
    x_threatdock_priority: triage.canonicalPriority(alert.priority) || alert.priority || null,
    x_threatdock_assignee: alert.assignee ?? null,
    x_threatdock_attack_phase: alert.attack_phase ?? null,
    x_threatdock_tags: triage.parseTags(alert.tags),
    x_threatdock_url: validHttpUrl(alert.url) ? truncate(alert.url, 2048) : null,
    x_threatdock_suppressed: triage.isSuppressed(alert, now),
    x_threatdock_updated_at: triage.toIso(alert.updated_at),
    x_threatdock_case_summary: alert.case_summary ? truncate(alert.case_summary, 2048) : null
  };
  for (const [key, value] of Object.entries(custom)) {
    if (value !== null && value !== undefined) object[key] = value;
  }
  return object;
}

/**
 * Map one alert row to one deterministic STIX 2.1 SDO.
 *
 * Returns `{ alert_id, object, date_added, version, media_type }` so callers
 * can build TAXII envelopes and manifests without re-deriving timestamps.
 */
function buildStixItem(alert, options = {}) {
  const { created, modified, dateAdded, now } = timestampsFor(alert, options);
  const tenantId = options.tenantId ?? alert.tenant_id ?? 'default';
  const identifiers = alertIdentifiers(alert);
  let object;

  if (identifiers.cves.length > 0 || identifiers.ghsas.length > 0) {
    const name = identifiers.cves[0] || identifiers.ghsas[0];
    const seed = `${tenantId}|${alert.id ?? 'unknown'}|vulnerability|${name}`;
    const description = truncate(
      String(alert.case_summary || alert.title || `ThreatDock alert ${alert.id ?? 'unknown'}`).trim(),
      4096
    );
    object = {
      type: 'vulnerability',
      spec_version: STIX_VERSION,
      id: stixId('vulnerability', seed),
      created,
      modified,
      name: truncate(name, 256),
      description: description || `ThreatDock alert ${alert.id ?? 'unknown'}`,
      external_references: buildExternalReferences(alert, identifiers)
    };
  } else {
    const observable = extractObservable(alert);
    if (observable) {
      const seed = `${tenantId}|${alert.id ?? 'unknown'}|indicator|${observable.type}|${observable.value}`;
      const reference = [externalReferenceFor(alert.source || 'ThreatDock', alert.externalId, alert.url)];
      const title = truncate(String(alert.title || observable.value).trim(), 256);
      object = {
        type: 'indicator',
        spec_version: STIX_VERSION,
        id: stixId('indicator', seed),
        created,
        modified,
        name: title || `ThreatDock ${observable.type} indicator`,
        description: `ThreatDock alert from ${alert.source || 'unknown source'} (${triage.alertSeverity(alert)} severity)`,
        pattern: observable.pattern,
        pattern_type: 'stix',
        valid_from: created,
        indicator_types: ['malicious-activity'],
        labels: labelsFor(alert),
        confidence: SEVERITY_CONFIDENCE[triage.alertSeverity(alert).toLowerCase()] ?? 30,
        external_references: reference
      };
      if (observable.type !== 'domain' && observable.type !== 'url') {
        object.x_threatdock_observable_type = observable.type;
      }
    } else {
      const seed = `${tenantId}|${alert.id ?? 'unknown'}|observed-data`;
      const summary = truncate(String(alert.title || `ThreatDock alert ${alert.id ?? 'unknown'}`).trim(), 256);
      const observableObject = {
        type: 'x-threatdock-alert',
        alert_id: alert.id ?? null,
        source: alert.source ?? null,
        external_id: alert.externalId ?? null,
        title: truncate(alert.title || '', 512) || null,
        severity: triage.alertSeverity(alert),
        status: triage.canonicalAlertStatus(alert.status) || alert.status || 'Open',
        url: validHttpUrl(alert.url) ? truncate(alert.url, 2048) : null
      };
      object = {
        type: 'observed-data',
        spec_version: STIX_VERSION,
        id: stixId('observed-data', seed),
        created,
        modified,
        first_observed: created,
        last_observed: modified >= created ? modified : created,
        number_observed: 1,
        objects: { 0: observableObject },
        x_threatdock_alert: {
          source: alert.source ?? null,
          external_id: alert.externalId ?? null,
          severity: triage.alertSeverity(alert),
          status: triage.canonicalAlertStatus(alert.status) || alert.status || 'Open'
        },
        x_threatdock_summary: summary
      };
    }
  }

  attachThreatDockProperties(object, alert, now);

  return {
    alert_id: alert.id ?? null,
    object,
    date_added: dateAdded,
    version: object.modified,
    media_type: STIX_MEDIA_TYPE
  };
}

/**
 * Map alert rows to STIX items sorted oldest-added first (the order TAXII
 * clients expect when paging a collection).
 */
function buildStixItems(alerts, options = {}) {
  const list = Array.isArray(alerts) ? alerts : [];
  const items = list.map(alert => buildStixItem(alert, options));
  items.sort((left, right) => (
    String(left.date_added).localeCompare(String(right.date_added))
    || Number(left.alert_id ?? 0) - Number(right.alert_id ?? 0)
    || String(left.object.id).localeCompare(String(right.object.id))
  ));
  return items;
}

/** Build a STIX 2.1 bundle from alerts (objects deduplicated by id). */
function buildStixBundle(alerts, options = {}) {
  const items = buildStixItems(alerts, options);
  const objects = [];
  const seen = new Set();
  for (const item of items) {
    if (seen.has(item.object.id)) continue;
    seen.add(item.object.id);
    objects.push(item.object);
  }
  const now = options.now instanceof Date ? options.now : toDate(options.now) || new Date();
  const generatedAt = triage.toIso(options.generatedAt) || now.toISOString();
  return {
    type: 'bundle',
    id: stixId('bundle', `${options.tenantId ?? 'default'}|${generatedAt}|${objects.map(object => object.id).join(',')}`),
    spec_version: STIX_VERSION,
    objects
  };
}

module.exports = {
  STIX_VERSION,
  STIX_MEDIA_TYPE,
  TAXII_MEDIA_TYPE,
  SEVERITY_CONFIDENCE,
  uuidFromSeed,
  stixId,
  escapePatternValue,
  classifyObservable,
  extractObservable,
  buildStixItem,
  buildStixItems,
  buildStixBundle
};
