'use strict';

/**
 * Unified Security Graph / Correlation Engine v0 — pure graph engine.
 *
 * This module has no database dependency. It turns `security-findings` bundles
 * (v0.1 and v0.2) into a normalized graph of entities and edges, correlates
 * findings across tools, scores risk and builds the read models returned by
 * the graph API. See docs/SECURITY_GRAPH.md for the full contract.
 *
 * Entity types: finding, asset, identifier, ioc, technique, evidence.
 * Edge types: finding_asset, finding_identifier, finding_ioc, finding_technique,
 *             finding_evidence, evidence_asset, evidence_related.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const Ajv2020 = require('ajv/dist/2020');
const addFormats = require('ajv-formats');

const SCHEMA_VERSION = '0.2';
const SUPPORTED_BUNDLE_VERSIONS = ['0.1', '0.2'];
const SCHEMA_DIR = path.join(__dirname, '..', 'schemas', 'security-findings-v0.2');

const ENTITY_TYPES = ['finding', 'asset', 'identifier', 'ioc', 'technique', 'evidence'];
const EDGE_TYPES = [
  'finding_asset',
  'finding_identifier',
  'finding_ioc',
  'finding_technique',
  'finding_evidence',
  'evidence_asset',
  'evidence_related'
];
const TYPE_ORDER = { finding: 0, asset: 1, identifier: 2, ioc: 3, technique: 4, evidence: 5 };
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const CORRELATION_IDENTIFIER_KINDS = ['cve', 'ghsa', 'advisory'];
const SIGNAL_TYPE_ORDER = { identifier: 0, asset: 1, ioc: 2, technique: 3 };
const ARRAY_IDENTIFIER_KINDS = ['cve', 'cwe', 'ghsa', 'advisory'];
const SCALAR_IDENTIFIER_KINDS = ['package', 'control_id', 'rule_id', 'signature_id', 'alert_id'];
const IDENTIFIER_KINDS = [...ARRAY_IDENTIFIER_KINDS, ...SCALAR_IDENTIFIER_KINDS];

/** Request and payload limits. Every route/document that exposes graph data honours these. */
const LIMITS = {
  bundlesPerRequest: 20,
  findingsPerBundle: 2000,
  evidencePerBundle: 5000,
  findingsPerIngest: 5000,
  tenantFindings: 10000,
  viewNodes: 260,
  maxViewNodes: 600,
  viewEdges: 1600,
  maxViewEdges: 3000,
  entityNeighbors: 150,
  clusters: 60,
  maxClusters: 200,
  clusterFindings: 500,
  techniqueFanout: 25
};

/**
 * Risk model (documented in docs/SECURITY_GRAPH.md).
 *
 * A finding's risk is additive and explainable:
 *   severity band (0-70) + CVSS (0-25) + EPSS (0-15) + KEV (0-20)
 *   + exposure/asset context (0-20), multiplied by a status factor and capped
 *   at 100. Cluster risk adds a corroboration bonus (+5 per additional source
 *   tool, max +15) on top of the highest member finding risk.
 */
const RISK_WEIGHTS = Object.freeze({
  severity: Object.freeze({ info: 5, low: 15, medium: 30, high: 50, critical: 70 }),
  cvssFactor: 2.5,
  cvssMax: 25,
  epssFactor: 15,
  epssMax: 15,
  kevListed: 15,
  kevRansomware: 5,
  kevMax: 20,
  assetType: Object.freeze({
    web_application: 6,
    url: 6,
    cloud_resource: 5,
    repository: 4,
    host: 4,
    account: 3,
    container: 3,
    kubernetes_resource: 3,
    package: 2,
    file: 2,
    network: 2,
    directory: 1,
    resource: 1,
    other: 1
  }),
  internetFacing: 6,
  assetCriticality: Object.freeze({ critical: 8, high: 5, medium: 2, low: 0 }),
  exposureMax: 20,
  statusFactor: Object.freeze({
    open: 1,
    triaged: 1,
    in_progress: 1,
    accepted: 0.85,
    resolved: 0.6,
    false_positive: 0.15
  }),
  clusterCorroborationPerSource: 5,
  clusterCorroborationMax: 15
});

const EXPOSURE_TAGS = new Set(['internet-facing', 'internet_facing', 'public', 'external', 'exposed']);
const RISK_BANDS = [
  { name: 'critical', min: 85 },
  { name: 'high', min: 70 },
  { name: 'medium', min: 40 },
  { name: 'low', min: 0 }
];

// ────────────────────────────────────────────────────────────────────────────
// Small deterministic helpers
// ────────────────────────────────────────────────────────────────────────────

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function stableStringify(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map(key => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(',')}}`;
}

function clone(value) {
  if (value === undefined) return undefined;
  return JSON.parse(JSON.stringify(value));
}

function round(value, digits = 1) {
  const factor = 10 ** digits;
  return Math.round((Number(value) || 0) * factor) / factor;
}

function round1(value) {
  return round(value, 1);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Lowercase, collapse runs of unsafe characters into single underscores and
 * trim underscores. Implemented as a linear scan rather than a regex because
 * the input is producer-controlled and a backtracking pattern would be a ReDoS
 * risk on long runs of separators.
 */
function slug(value, max = 24) {
  const input = String(value || '').toLowerCase();
  let output = '';
  let pendingUnderscore = false;
  for (let index = 0; index < input.length; index += 1) {
    const char = input[index];
    const code = input.charCodeAt(index);
    const safe = (code >= 97 && code <= 122) || (code >= 48 && code <= 57);
    if (safe) {
      if (pendingUnderscore && output.length > 0) output += '_';
      pendingUnderscore = false;
      output += char;
    } else {
      pendingUnderscore = output.length > 0;
    }
    if (output.length >= max) break;
  }
  return output.slice(0, max) || 'unknown';
}

function truncate(value, max = 240) {
  const text = String(value ?? '');
  return text.length > max ? `${text.slice(0, Math.max(0, max - 1))}…` : text;
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  if (value === undefined || value === null) return [];
  return [value];
}

function toMinIso(left, right) {
  if (!left) return right || null;
  if (!right) return left;
  const leftTime = new Date(left).getTime();
  const rightTime = new Date(right).getTime();
  if (Number.isNaN(leftTime)) return right;
  if (Number.isNaN(rightTime)) return left;
  return leftTime <= rightTime ? left : right;
}

function toMaxIso(left, right) {
  if (!left) return right || null;
  if (!right) return left;
  const leftTime = new Date(left).getTime();
  const rightTime = new Date(right).getTime();
  if (Number.isNaN(leftTime)) return left;
  if (Number.isNaN(rightTime)) return right;
  return leftTime >= rightTime ? left : right;
}

function unionArrays(left, right) {
  const output = [];
  const seen = new Set();
  for (const item of [...asArray(left), ...asArray(right)]) {
    const key = stableStringify(item);
    if (seen.has(key)) continue;
    seen.add(key);
    output.push(clone(item));
  }
  return output;
}

function mergeValues(left, right) {
  if (left === undefined || left === null) return clone(right);
  if (right === undefined || right === null) return clone(left);
  if (Array.isArray(left) || Array.isArray(right)) return unionArrays(left, right);
  if (isPlainObject(left) && isPlainObject(right)) {
    const output = {};
    for (const key of new Set([...Object.keys(left), ...Object.keys(right)])) {
      output[key] = mergeValues(left[key], right[key]);
    }
    return output;
  }
  return clone(right);
}

function riskBand(score) {
  const numeric = Number(score) || 0;
  for (const band of RISK_BANDS) {
    if (numeric >= band.min) return band.name;
  }
  return 'low';
}

function severityRank(severity) {
  return SEVERITY_RANK[String(severity || '').toLowerCase()] ?? -1;
}

function maxSeverity(severities) {
  let best = null;
  for (const severity of severities) {
    if (best === null || severityRank(severity) > severityRank(best)) best = severity;
  }
  return best;
}

// ────────────────────────────────────────────────────────────────────────────
// Entity ids, dedupe keys and content hashes
// ────────────────────────────────────────────────────────────────────────────

function hashId(prefix, key, length = 20) {
  return `${prefix}_${sha256(key).slice(0, length)}`;
}

function findingEntityId(sourceTool, findingId) {
  return hashId('finding', `${sourceTool}|${findingId}`, 20);
}

function assetEntityId(asset) {
  return hashId('asset', `${asset.type}|${asset.id}`, 20);
}

function identifierEntityId(kind, identity) {
  return hashId(`identifier_${slug(kind)}`, `${kind}|${identity}`, 16);
}

function iocEntityId(kind, identity) {
  return hashId(`ioc_${slug(kind)}`, `${kind}|${identity}`, 16);
}

function techniqueEntityId(techniqueId) {
  return `technique_${techniqueId}`;
}

function evidenceEntityId(sourceTool, evidenceId) {
  return hashId('evidence', `${sourceTool}|${evidenceId}`, 20);
}

function edgeId(type, sourceId, targetId) {
  return hashId('edge', `${type}|${sourceId}|${targetId}`, 20);
}

function entityContentHash(entity) {
  return sha256(stableStringify({
    type: entity.type,
    kind: entity.kind || null,
    label: entity.label || '',
    properties: entity.properties || {},
    sources: [...(entity.sources || [])].sort(),
    first_seen: entity.first_seen || null,
    last_seen: entity.last_seen || null,
    severity: entity.severity || null,
    schema_version: entity.schema_version || null
  }));
}

function edgeContentHash(edge) {
  return sha256(stableStringify({
    type: edge.type,
    source_id: edge.source_id,
    target_id: edge.target_id,
    label: edge.label || null,
    weight: edge.weight ?? 1,
    properties: edge.properties || {},
    sources: [...(edge.sources || [])].sort(),
    first_seen: edge.first_seen || null,
    last_seen: edge.last_seen || null
  }));
}

// ────────────────────────────────────────────────────────────────────────────
// Bundle validation (Ajv against the vendored v0.2 schemas + contract rules)
// ────────────────────────────────────────────────────────────────────────────

let cachedValidators = null;

function loadSchemaValidators() {
  if (cachedValidators) return cachedValidators;
  const read = name => JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, name), 'utf8'));
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  addFormats(ajv);
  ajv.addSchema(read('finding.schema.json'));
  ajv.addSchema(read('evidence.schema.json'));
  cachedValidators = ajv.compile(read('bundle.schema.json'));
  return cachedValidators;
}

function toJsonPath(instancePath, extra) {
  let output = '$';
  const segments = String(instancePath || '').split('/').filter(Boolean);
  for (const segment of segments) {
    if (/^\d+$/.test(segment)) output += `[${segment}]`;
    else output += `.${segment}`;
  }
  if (extra) output += `.${extra}`;
  return output;
}

function ajvErrorParts(error) {
  const path = error.keyword === 'required'
    ? toJsonPath(error.instancePath, error.params?.missingProperty)
    : toJsonPath(error.instancePath);
  let message;
  switch (error.keyword) {
    case 'enum':
      message = `must be one of ${(error.params?.allowedValues || []).map(value => JSON.stringify(value)).join(', ')}`;
      break;
    case 'additionalProperties':
      message = `must not have additional property ${JSON.stringify(error.params?.additionalProperty)}`;
      break;
    case 'required':
      message = 'is required';
      break;
    case 'pattern':
      message = `must match pattern ${error.params?.pattern}`;
      break;
    case 'minItems':
      message = `must contain at least ${error.params?.limit} item(s)`;
      break;
    case 'maxItems':
      message = `must contain at most ${error.params?.limit} item(s)`;
      break;
    case 'minLength':
      message = `must be at least ${error.params?.limit} character(s) long`;
      break;
    case 'maxLength':
      message = `must be at most ${error.params?.limit} character(s) long`;
      break;
    case 'minimum':
      message = `must be >= ${error.params?.limit}`;
      break;
    case 'maximum':
      message = `must be <= ${error.params?.limit}`;
      break;
    case 'format':
      message = `must match format ${JSON.stringify(error.params?.format)}`;
      break;
    case 'false schema':
      message = 'is not allowed for this schema_version';
      break;
    default:
      message = error.message || 'is invalid';
  }
  return { path, message };
}

function formatValidationError(error) {
  return `${error.path}: ${error.message}`;
}

function expectedCvssSeverity(version, score) {
  if (version === '2.0') return null;
  if (score === 0) return 'none';
  if (score < 4.0) return 'low';
  if (score < 7.0) return 'medium';
  if (score < 9.0) return 'high';
  return 'critical';
}

function findingLabel(finding, index) {
  if (finding && typeof finding === 'object' && typeof finding.id === 'string' && finding.id) {
    return `finding ${JSON.stringify(finding.id)}`;
  }
  return index === undefined ? 'finding' : `findings[${index}]`;
}

const V02_FINDING_FIELDS = [
  'impact',
  'assignee',
  'priority',
  'tags',
  'triaged_at',
  'triaged_by',
  'due_at',
  'sla',
  'triage_note',
  'remediation_note',
  'retest_status',
  'retested_at',
  'resolved_at',
  'cvss',
  'epss',
  'kev',
  'ticket',
  'before',
  'after'
];

function validateFindingConsistency(finding, label) {
  const errors = [];
  if (!isPlainObject(finding)) return errors;
  const rawName = label || findingLabel(finding);
  const name = rawName.startsWith('$') ? rawName : `$.${rawName}`;

  if (finding.schema_version === '0.1') {
    const present = V02_FINDING_FIELDS.filter(field => field in finding);
    if (present.length) {
      errors.push({ path: name, message: `v0.2 field(s) ${present.join(', ')} require schema_version "0.2"` });
    }
  }

  const cvss = finding.cvss;
  if (isPlainObject(cvss)) {
    const { version, score, severity, vector } = cvss;
    if (typeof vector === 'string' && typeof version === 'string') {
      const prefix = /^CVSS:([234]\.[0-9])\//.exec(vector);
      if (prefix && prefix[1] !== version) {
        errors.push({ path: `${name}.cvss.vector`, message: `cvss.version ${JSON.stringify(version)} does not match the vector prefix ${JSON.stringify(prefix[1])}` });
      }
    }
    if (typeof score === 'number' && !Number.isNaN(score) && typeof severity === 'string') {
      const expected = expectedCvssSeverity(version, score);
      if (expected !== null && severity !== expected) {
        errors.push({ path: `${name}.cvss.severity`, message: `cvss.severity is ${JSON.stringify(severity)} but CVSS ${version} score ${score} maps to ${JSON.stringify(expected)}` });
      }
    }
  }

  const kev = finding.kev;
  if (isPlainObject(kev) && kev.listed === false) {
    if (kev.due_at !== undefined && kev.due_at !== null) {
      errors.push({ path: `${name}.kev`, message: 'kev.due_at requires kev.listed true' });
    }
    if (kev.ransomware === true) {
      errors.push({ path: `${name}.kev`, message: 'kev.ransomware requires kev.listed true' });
    }
  }

  const sla = finding.sla;
  if (isPlainObject(sla)) {
    const state = sla.state;
    if (['on_track', 'due_soon', 'overdue', 'closed'].includes(state) && (finding.due_at === undefined || finding.due_at === null)) {
      errors.push({ path: `${name}.sla`, message: `sla.state ${JSON.stringify(state)} requires due_at` });
    }
  }

  if (finding.retested_at !== undefined && finding.retested_at !== null) {
    if (!['passed', 'failed'].includes(finding.retest_status)) {
      errors.push({ path: `${name}.retested_at`, message: "retested_at requires retest_status 'passed' or 'failed'" });
    }
  }

  return errors;
}

function validateBundleReferences(bundle) {
  const errors = [];
  const findings = bundle.findings;
  const evidence = bundle.evidence;
  if (!Array.isArray(findings) || !Array.isArray(evidence)) return errors;
  const bundleVersion = bundle.schema_version;

  const findingIds = [];
  findings.forEach((finding, index) => {
    if (isPlainObject(finding) && typeof finding.id === 'string') findingIds.push(finding.id);
    else errors.push({ path: `$.findings[${index}].id`, message: 'missing string id' });
  });
  const duplicateFindingIds = [...new Set(findingIds.filter((id, index) => findingIds.indexOf(id) !== index))];
  for (const value of duplicateFindingIds) {
    errors.push({ path: '$.findings', message: `duplicate id ${JSON.stringify(value)}` });
  }

  const evidenceIds = [];
  evidence.forEach((record, index) => {
    if (isPlainObject(record) && typeof record.id === 'string') evidenceIds.push(record.id);
    else errors.push({ path: `$.evidence[${index}].id`, message: 'missing string id' });
  });
  const duplicateEvidenceIds = [...new Set(evidenceIds.filter((id, index) => evidenceIds.indexOf(id) !== index))];
  for (const value of duplicateEvidenceIds) {
    errors.push({ path: '$.evidence', message: `duplicate id ${JSON.stringify(value)}` });
  }

  const knownFindings = new Set(findingIds);
  const knownEvidence = new Set(evidenceIds);
  const referencedBy = new Map(evidenceIds.map(id => [id, []]));

  findings.forEach((finding, index) => {
    if (!isPlainObject(finding)) return;
    const id = typeof finding.id === 'string' ? finding.id : `findings[${index}]`;
    for (const ref of asArray(finding.evidence)) {
      if (typeof ref !== 'string') continue;
      if (!knownEvidence.has(ref)) {
        errors.push({ path: `$.findings[${index}].evidence`, message: `finding ${JSON.stringify(id)}: evidence ${JSON.stringify(ref)} is not in the bundle` });
      } else {
        referencedBy.get(ref).push(id);
      }
    }
  });

  evidence.forEach((record, index) => {
    if (!isPlainObject(record) || typeof record.id !== 'string') return;
    const finders = referencedBy.get(record.id) || [];
    if (finders.length === 0) {
      errors.push({ path: `$.evidence[${index}]`, message: `evidence ${JSON.stringify(record.id)}: not referenced by any finding` });
    }
    const findingId = record.finding_id;
    if (findingId !== undefined && findingId !== null) {
      if (!knownFindings.has(findingId)) {
        errors.push({ path: `$.evidence[${index}].finding_id`, message: `evidence ${JSON.stringify(record.id)}: finding_id ${JSON.stringify(findingId)} is not in the bundle` });
      } else if (!finders.includes(findingId)) {
        errors.push({ path: `$.evidence[${index}].finding_id`, message: `evidence ${JSON.stringify(record.id)}: finding_id ${JSON.stringify(findingId)} does not reference this evidence` });
      } else if (finders.length > 1) {
        errors.push({ path: `$.evidence[${index}].finding_id`, message: `evidence ${JSON.stringify(record.id)}: finding_id is set but ${finders.length} findings reference it` });
      }
    }
  });

  if (typeof bundleVersion === 'string') {
    findings.forEach((finding, index) => {
      if (!isPlainObject(finding)) return;
      if (typeof finding.schema_version === 'string' && finding.schema_version !== bundleVersion) {
        errors.push({ path: `$.findings[${index}].schema_version`, message: `${findingLabel(finding, index)}: schema_version ${JSON.stringify(finding.schema_version)} does not match bundle schema_version ${JSON.stringify(bundleVersion)}` });
      }
      errors.push(...validateFindingConsistency(finding, `findings[${index}]`));
    });
    evidence.forEach((record, index) => {
      if (!isPlainObject(record)) return;
      if (typeof record.schema_version === 'string' && record.schema_version !== bundleVersion) {
        errors.push({ path: `$.evidence[${index}].schema_version`, message: `evidence ${JSON.stringify(record.id ?? index)}: schema_version ${JSON.stringify(record.schema_version)} does not match bundle schema_version ${JSON.stringify(bundleVersion)}` });
      }
    });
  }

  const summary = bundle.summary;
  if (bundleVersion === '0.1' && isPlainObject(summary)) {
    for (const bucket of ['by_priority', 'by_retest_status']) {
      if (bucket in summary) {
        errors.push({ path: `$.summary.${bucket}`, message: `${bucket} requires bundle schema_version "0.2"` });
      }
    }
  }
  if (bundleVersion === '0.2' && isPlainObject(summary)) {
    for (const bucket of ['by_priority', 'by_retest_status']) {
      if (!(bucket in summary)) {
        errors.push({ path: `$.summary.${bucket}`, message: `${bucket} is required for bundle schema_version "0.2"` });
      }
    }
  }
  if (isPlainObject(summary)) {
    const actual = {
      status: { open: 0, triaged: 0, in_progress: 0, resolved: 0, accepted: 0, false_positive: 0 },
      severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
      priority: { p1: 0, p2: 0, p3: 0, p4: 0, unset: 0 },
      retest: { not_requested: 0, requested: 0, passed: 0, failed: 0, unset: 0 }
    };
    for (const finding of findings) {
      if (!isPlainObject(finding)) continue;
      if (finding.status in actual.status) actual.status[finding.status] += 1;
      if (finding.severity in actual.severity) actual.severity[finding.severity] += 1;
      actual.priority[finding.priority in actual.priority ? finding.priority : 'unset'] += 1;
      actual.retest[finding.retest_status in actual.retest ? finding.retest_status : 'unset'] += 1;
    }
    if (summary.total !== findings.length) {
      errors.push({ path: '$.summary.total', message: `summary.total is ${JSON.stringify(summary.total)} but the bundle has ${findings.length} findings` });
    }
    const buckets = [
      ['by_status', actual.status],
      ['by_severity', actual.severity],
      ['by_priority', actual.priority],
      ['by_retest_status', actual.retest]
    ];
    for (const [bucketName, counts] of buckets) {
      const bucket = summary[bucketName];
      if (!isPlainObject(bucket)) continue;
      for (const [key, count] of Object.entries(counts)) {
        if (key in bucket && bucket[key] !== count) {
          errors.push({ path: `$.summary.${bucketName}.${key}`, message: `summary.${bucketName}.${key} is ${JSON.stringify(bucket[key])} but ${count} findings have that value` });
        }
      }
    }
  }

  return errors;
}

/**
 * Validate one security-findings bundle (v0.1 or v0.2).
 *
 * Runs the vendored Draft 2020-12 JSON Schema (which accepts v0.1 records and
 * rejects v0.2-only fields on them) plus the cross-record rules from the
 * upstream validator: evidence referential integrity, unique ids, summary
 * counters, CVSS severity pairing, KEV/SLA/retest consistency.
 *
 * @returns {{valid: boolean, schemaVersion: string|null, sourceTool: string|null, errors: Array<{path: string, message: string}>}}
 */
function validateBundle(bundle) {
  const errors = [];
  if (!isPlainObject(bundle)) {
    return { valid: false, schemaVersion: null, sourceTool: null, errors: [{ path: '$', message: 'bundle must be a JSON object' }] };
  }
  const validate = loadSchemaValidators();
  const ok = validate(bundle);
  if (!ok) {
    for (const error of validate.errors || []) errors.push(ajvErrorParts(error));
  }
  errors.push(...validateBundleReferences(bundle));
  const sourceTool = isPlainObject(bundle.source) && typeof bundle.source.tool === 'string' ? bundle.source.tool : null;
  return {
    valid: errors.length === 0,
    schemaVersion: typeof bundle.schema_version === 'string' ? bundle.schema_version : null,
    sourceTool,
    errors
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Normalization: identifiers, IOCs, ATT&CK techniques, assets, evidence
// ────────────────────────────────────────────────────────────────────────────

function normalizeIdentifier(kind, rawValue) {
  if (typeof rawValue !== 'string') return null;
  const value = rawValue.trim();
  if (!value || value.length > 1024) return null;
  let display = value;
  let identity = value.toLowerCase();
  if (kind === 'cve') {
    identity = value.toUpperCase();
    display = identity;
  } else if (kind === 'cwe') {
    identity = value.toUpperCase();
    display = identity;
  } else if (kind === 'ghsa') {
    const match = /^ghsa-(.+)$/i.exec(value);
    display = match ? `GHSA-${match[1].toLowerCase()}` : value;
    identity = display.toLowerCase();
  } else if (kind === 'advisory' || kind === 'package') {
    identity = value.toLowerCase();
  }
  return { kind, value: display, identity };
}

function identifierEntity(kind, normalized, context) {
  const id = identifierEntityId(kind, normalized.identity);
  return {
    id,
    type: 'identifier',
    kind,
    label: truncate(normalized.value, 240),
    dedupe_key: `identifier|${kind}|${normalized.identity}`,
    properties: { identifier_kind: kind, value: normalized.value, identity: normalized.identity },
    sources: [context.tool],
    severity: null,
    risk_score: 0,
    risk_breakdown: {},
    first_seen: context.firstSeen || null,
    last_seen: context.lastSeen || null,
    content_hash: null,
    schema_version: null
  };
}

/**
 * Extract IOC entries from a finding's attributes. Only values the source tool
 * actually recorded are used: KalaScan puts them in `attributes.iocs`; other
 * tools may use `attributes.indicators`. Nothing is derived from free text.
 */
function extractIocEntries(finding) {
  const attributes = isPlainObject(finding.attributes) ? finding.attributes : {};
  const candidates = [...asArray(attributes.iocs), ...asArray(attributes.indicators)];
  const entries = [];
  for (const candidate of candidates) {
    if (typeof candidate === 'string') {
      const value = candidate.trim();
      if (value && value.length <= 2048) entries.push({ kind: 'unknown', value });
      continue;
    }
    if (!isPlainObject(candidate)) continue;
    const value = typeof candidate.value === 'string' ? candidate.value.trim() : '';
    if (!value || value.length > 2048) continue;
    const rawKind = typeof candidate.kind === 'string' && candidate.kind.trim() ? candidate.kind.trim() : 'unknown';
    const kind = slug(rawKind, 32);
    const host = typeof candidate.host === 'string' && candidate.host.trim() ? candidate.host.trim() : undefined;
    entries.push({ kind, value, host, raw: candidate });
  }
  return entries;
}

/**
 * IOC identity rules:
 *  - kind "ip": identity is the host (explicit `host`, or parsed from a URL
 *    value), so `kind=ip, value=http://203.0.113.10:8080/beacon` and
 *    `kind=ip, value=203.0.113.10` from another tool resolve to one node.
 *  - every other kind: identity is kind + lowercased trimmed value.
 */
function normalizeIoc(entry) {
  const kind = slug(entry.kind || 'unknown', 32);
  let host = entry.host || null;
  let identity;
  if (kind === 'ip') {
    if (!host) {
      try {
        const parsed = new URL(entry.value);
        if (parsed.hostname) host = parsed.hostname;
      } catch {
        host = null;
      }
    }
    if (!host) host = entry.value.replace(/^\[|\]$/g, '');
    identity = host.trim().toLowerCase();
    return { kind: 'ip', identity, host, value: entry.value };
  }
  identity = entry.value.trim().toLowerCase();
  return { kind, identity, host, value: entry.value };
}

function iocEntity(normalized, entry, context) {
  const id = iocEntityId(normalized.kind, normalized.identity);
  const raw = isPlainObject(entry.raw) ? entry.raw : {};
  const properties = {
    ioc_kind: normalized.kind,
    value: normalized.value,
    identity: normalized.identity,
    host: normalized.host || null,
    observed_values: [normalized.value]
  };
  if (Array.isArray(raw.files) && raw.files.length) properties.files = raw.files.filter(item => typeof item === 'string').slice(0, 50);
  if (typeof raw.role === 'string') properties.role = raw.role.slice(0, 64);
  if (typeof raw.source === 'string') properties.source = raw.source.slice(0, 128);
  return {
    id,
    type: 'ioc',
    kind: normalized.kind,
    label: truncate(normalized.kind === 'ip' ? (normalized.host || normalized.value) : normalized.value, 240),
    dedupe_key: `ioc|${normalized.kind}|${normalized.identity}`,
    properties,
    sources: [context.tool],
    severity: null,
    risk_score: 0,
    risk_breakdown: {},
    first_seen: context.firstSeen || null,
    last_seen: context.lastSeen || null,
    content_hash: null,
    schema_version: null
  };
}

function normalizeTechniqueId(value) {
  const match = /^T\d{4}(?:\.\d{3})?$/i.exec(String(value || '').trim());
  return match ? match[0].toUpperCase() : null;
}

function addTechniqueCandidate(target, value) {
  if (typeof value === 'string') {
    const id = normalizeTechniqueId(value);
    if (id) target.push({ id, name: null, tactics: [] });
    return;
  }
  if (!isPlainObject(value)) return;
  const id = normalizeTechniqueId(value.id ?? value.technique_id ?? value.technique ?? value.attack_id);
  if (!id) return;
  const name = typeof value.name === 'string' ? value.name.slice(0, 200) : null;
  let tactics = [];
  if (Array.isArray(value.tactics)) tactics = value.tactics.filter(item => typeof item === 'string').slice(0, 10);
  else if (typeof value.tactic === 'string') tactics = [value.tactic.slice(0, 80)];
  target.push({ id, name, tactics });
}

/**
 * Extract ATT&CK techniques the producer recorded:
 *  - `attributes.ttp.techniques[]` (KalaScan TTP engine)
 *  - `attributes.techniques[]`, `attributes.attack[]` (generic attribute bags)
 *  - `attributes.rule_match.attack[]` (KalaScan per-rule attack mapping)
 *  - `references[]` links to attack.mitre.org/techniques/<id>
 */
function extractTechniques(finding) {
  const attributes = isPlainObject(finding.attributes) ? finding.attributes : {};
  const candidates = [];
  if (isPlainObject(attributes.ttp)) {
    for (const technique of asArray(attributes.ttp.techniques)) addTechniqueCandidate(candidates, technique);
  }
  for (const technique of asArray(attributes.techniques)) addTechniqueCandidate(candidates, technique);
  for (const technique of asArray(attributes.attack)) addTechniqueCandidate(candidates, technique);
  if (isPlainObject(attributes.rule_match)) {
    for (const technique of asArray(attributes.rule_match.attack)) addTechniqueCandidate(candidates, technique);
  }
  for (const reference of asArray(finding.references)) {
    if (typeof reference !== 'string') continue;
    const match = /attack\.mitre\.org\/techniques\/(T\d{4})(?:\/(\d{3}))?/i.exec(reference);
    if (match) addTechniqueCandidate(candidates, match[2] ? `${match[1]}.${match[2]}`.toUpperCase() : match[1].toUpperCase());
  }

  const byId = new Map();
  for (const candidate of candidates) {
    const existing = byId.get(candidate.id);
    if (!existing) {
      byId.set(candidate.id, { id: candidate.id, name: candidate.name || null, tactics: [...candidate.tactics] });
      continue;
    }
    if (!existing.name && candidate.name) existing.name = candidate.name;
    existing.tactics = unionArrays(existing.tactics, candidate.tactics);
  }
  return [...byId.values()];
}

function techniqueEntity(technique, context) {
  const id = techniqueEntityId(technique.id);
  return {
    id,
    type: 'technique',
    kind: 'technique',
    label: truncate(technique.name ? `${technique.id} ${technique.name}` : technique.id, 240),
    dedupe_key: `technique|${technique.id}`,
    properties: {
      technique_id: technique.id,
      name: technique.name || null,
      tactics: technique.tactics || []
    },
    sources: [context.tool],
    severity: null,
    risk_score: 0,
    risk_breakdown: {},
    first_seen: context.firstSeen || null,
    last_seen: context.lastSeen || null,
    content_hash: null,
    schema_version: null
  };
}

function assetEntity(asset, context) {
  const id = assetEntityId(asset);
  const properties = {
    asset_type: asset.type,
    asset_id: asset.id,
    name: asset.name || null,
    locations: asset.location ? [asset.location] : []
  };
  return {
    id,
    type: 'asset',
    kind: asset.type,
    label: truncate(asset.name || asset.id, 240),
    dedupe_key: `asset|${asset.type}|${asset.id}`,
    properties,
    sources: [context.tool],
    severity: null,
    risk_score: 0,
    risk_breakdown: {},
    first_seen: context.firstSeen || null,
    last_seen: context.lastSeen || null,
    content_hash: null,
    schema_version: null
  };
}

function evidenceEntity(record, context) {
  const sourceTool = record.source_tool || context.tool;
  const id = evidenceEntityId(sourceTool, record.id);
  const properties = { ...clone(record), source_tool: sourceTool };
  return {
    id,
    type: 'evidence',
    kind: record.kind,
    label: truncate(record.summary || record.id, 240),
    dedupe_key: `evidence|${sourceTool}|${record.id}`,
    properties,
    sources: [sourceTool],
    severity: null,
    risk_score: 0,
    risk_breakdown: {},
    first_seen: record.collected_at || null,
    last_seen: record.collected_at || null,
    content_hash: null,
    schema_version: record.schema_version || null
  };
}

function findingEntity(finding) {
  const sourceTool = finding.source.tool;
  const firstSeen = finding.created_at || null;
  const lastSeen = finding.updated_at || finding.created_at || null;
  const risk = calculateFindingRisk(finding);
  return {
    id: findingEntityId(sourceTool, finding.id),
    type: 'finding',
    kind: finding.category || null,
    label: truncate(finding.title, 240),
    dedupe_key: `finding|${sourceTool}|${finding.id}`,
    properties: clone(finding),
    sources: [sourceTool],
    severity: finding.severity || null,
    risk_score: risk.score,
    risk_breakdown: risk.breakdown,
    first_seen: firstSeen,
    last_seen: lastSeen,
    content_hash: null,
    schema_version: finding.schema_version || null
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Risk scoring
// ────────────────────────────────────────────────────────────────────────────

function exposureContext(finding) {
  const asset = isPlainObject(finding.asset) ? finding.asset : {};
  const attributes = isPlainObject(finding.attributes) ? finding.attributes : {};
  const assetTypeWeight = RISK_WEIGHTS.assetType[asset.type] ?? 0;

  let internetFacing = 0;
  const exposureValues = [];
  if (typeof attributes.exposure === 'string') exposureValues.push(attributes.exposure.toLowerCase());
  if (Array.isArray(attributes.exposure)) {
    for (const value of attributes.exposure) if (typeof value === 'string') exposureValues.push(value.toLowerCase());
  }
  for (const tag of asArray(finding.tags)) {
    if (typeof tag === 'string') exposureValues.push(tag.trim().toLowerCase());
  }
  if (exposureValues.some(value => EXPOSURE_TAGS.has(value))) internetFacing = RISK_WEIGHTS.internetFacing;

  let criticality = 0;
  const criticalityRaw = attributes.asset_criticality ?? attributes.assetCriticality ?? attributes.criticality;
  if (typeof criticalityRaw === 'string') {
    criticality = RISK_WEIGHTS.assetCriticality[criticalityRaw.trim().toLowerCase()] ?? 0;
  }

  return {
    assetTypeWeight,
    internetFacing,
    assetCriticality: criticality,
    total: Math.min(RISK_WEIGHTS.exposureMax, assetTypeWeight + internetFacing + criticality)
  };
}

/**
 * Compute a finding risk score (0-100) with an auditable breakdown.
 * See the RISK_WEIGHTS block above for the weights.
 */
function calculateFindingRisk(finding) {
  const target = isPlainObject(finding) ? finding : {};
  const severity = String(target.severity || '').toLowerCase();
  const severityScore = RISK_WEIGHTS.severity[severity] ?? 0;

  let cvssScore = 0;
  let cvssValue = null;
  if (isPlainObject(target.cvss) && typeof target.cvss.score === 'number' && Number.isFinite(target.cvss.score)) {
    cvssValue = Math.min(10, Math.max(0, target.cvss.score));
    cvssScore = Math.min(RISK_WEIGHTS.cvssMax, cvssValue * RISK_WEIGHTS.cvssFactor);
  }

  let epssScore = 0;
  let epssValue = null;
  if (isPlainObject(target.epss) && typeof target.epss.score === 'number' && Number.isFinite(target.epss.score)) {
    epssValue = Math.min(1, Math.max(0, target.epss.score));
    epssScore = Math.min(RISK_WEIGHTS.epssMax, epssValue * RISK_WEIGHTS.epssFactor);
  }

  let kevScore = 0;
  if (isPlainObject(target.kev) && target.kev.listed === true) {
    kevScore = RISK_WEIGHTS.kevListed + (target.kev.ransomware === true ? RISK_WEIGHTS.kevRansomware : 0);
    kevScore = Math.min(RISK_WEIGHTS.kevMax, kevScore);
  }

  const exposure = exposureContext(target);
  const subtotal = severityScore + cvssScore + epssScore + kevScore + exposure.total;
  const status = String(target.status || 'open').toLowerCase();
  const statusFactor = RISK_WEIGHTS.statusFactor[status] ?? 1;
  const score = round1(Math.min(100, Math.max(0, subtotal * statusFactor)));

  return {
    score,
    breakdown: {
      severity: round1(severityScore),
      cvss: round1(cvssScore),
      epss: round1(epssScore),
      kev: round1(kevScore),
      exposure: round1(exposure.total),
      exposure_detail: {
        asset_type: exposure.assetTypeWeight,
        internet_facing: exposure.internetFacing,
        asset_criticality: exposure.assetCriticality
      },
      subtotal: round1(subtotal),
      status_factor: statusFactor,
      score,
      inputs: {
        severity: severity || null,
        cvss_score: cvssValue,
        epss_score: epssValue,
        kev_listed: isPlainObject(target.kev) ? Boolean(target.kev.listed) : false,
        status: status || 'open'
      }
    }
  };
}

// ────────────────────────────────────────────────────────────────────────────
// Graph construction and merging
// ────────────────────────────────────────────────────────────────────────────

function emptyGraph() {
  return { entities: new Map(), edges: new Map(), clusters: new Map() };
}

function mergeEntity(existing, incoming) {
  if (!existing) return incoming;
  const base = {
    ...incoming,
    sources: unionArrays(existing.sources, incoming.sources).sort(),
    first_seen: toMinIso(existing.first_seen, incoming.first_seen),
    last_seen: toMaxIso(existing.last_seen, incoming.last_seen)
  };

  if (existing.type === 'finding') {
    const sameContent = existing.content_hash && incoming.content_hash && existing.content_hash === incoming.content_hash;
    // A v0.2 record is a superset of v0.1 for the same finding id; never let a
    // legacy v0.1 re-export downgrade a stored v0.2 record.
    const existingVersion = existing.schema_version || existing.properties?.schema_version;
    const incomingVersion = incoming.schema_version || incoming.properties?.schema_version;
    const legacyDowngrade = existingVersion === '0.2' && incomingVersion === '0.1';
    if (sameContent || legacyDowngrade) {
      return {
        ...existing,
        ...base,
        properties: existing.properties,
        risk_score: existing.risk_score,
        risk_breakdown: existing.risk_breakdown,
        label: existing.label,
        schema_version: existing.schema_version
      };
    }
    return base;
  }

  if (existing.type === 'evidence') {
    const existingVersion = existing.schema_version || existing.properties?.schema_version;
    const incomingVersion = incoming.schema_version || incoming.properties?.schema_version;
    if (existingVersion === '0.2' && incomingVersion === '0.1') {
      return {
        ...base,
        properties: existing.properties,
        label: existing.label,
        kind: existing.kind,
        schema_version: existing.schema_version
      };
    }
    return { ...base, properties: incoming.properties, label: incoming.label, kind: incoming.kind };
  }

  const properties = mergeValues(existing.properties, incoming.properties);
  if (existing.type === 'ioc') {
    properties.value = existing.properties?.value ?? incoming.properties?.value;
    properties.host = existing.properties?.host || incoming.properties?.host || null;
    properties.observed_values = unionArrays(existing.properties?.observed_values, incoming.properties?.observed_values);
    if (!properties.observed_values.length && properties.value) properties.observed_values = [properties.value];
  }
  if (existing.type === 'identifier') {
    properties.value = existing.properties?.value ?? incoming.properties?.value;
  }
  if (existing.type === 'asset') {
    properties.name = existing.properties?.name || incoming.properties?.name || null;
    properties.locations = unionArrays(existing.properties?.locations, incoming.properties?.locations);
  }
  if (existing.type === 'technique') {
    properties.name = existing.properties?.name || incoming.properties?.name || null;
    properties.tactics = unionArrays(existing.properties?.tactics, incoming.properties?.tactics);
  }

  return {
    ...base,
    label: existing.label || incoming.label,
    properties,
    severity: existing.severity ?? incoming.severity ?? null,
    risk_score: Math.max(existing.risk_score || 0, incoming.risk_score || 0),
    risk_breakdown: existing.risk_breakdown && Object.keys(existing.risk_breakdown || {}).length
      ? existing.risk_breakdown
      : (incoming.risk_breakdown || {})
  };
}

function mergeEdge(existing, incoming) {
  if (!existing) return incoming;
  return {
    ...incoming,
    label: existing.label || incoming.label || null,
    weight: Math.max(Number(existing.weight) || 1, Number(incoming.weight) || 1),
    properties: mergeValues(existing.properties, incoming.properties),
    sources: unionArrays(existing.sources, incoming.sources).sort(),
    first_seen: toMinIso(existing.first_seen, incoming.first_seen),
    last_seen: toMaxIso(existing.last_seen, incoming.last_seen)
  };
}

function addEntity(map, entity) {
  const existing = map.get(entity.id);
  map.set(entity.id, existing ? mergeEntity(existing, entity) : entity);
}

function addEdge(map, edge) {
  const existing = map.get(edge.id);
  map.set(edge.id, existing ? mergeEdge(existing, edge) : edge);
}

function makeEdge(type, sourceId, targetId, options = {}) {
  return {
    id: edgeId(type, sourceId, targetId),
    type,
    source_id: sourceId,
    target_id: targetId,
    label: options.label || type,
    weight: options.weight ?? 1,
    properties: options.properties || {},
    sources: options.sources || [],
    first_seen: options.firstSeen || null,
    last_seen: options.lastSeen || null,
    content_hash: null
  };
}

/**
 * Normalize one validated bundle into entities and edges.
 * @returns {{entities: Map, edges: Map, findings: string[], evidence: string[]}}
 */
function buildGraphFromBundle(bundle) {
  const entities = new Map();
  const edges = new Map();
  const bundleTool = bundle.source.tool;
  const evidenceById = new Map((bundle.evidence || []).map(record => [record.id, record]));
  const evidenceNodes = [];

  // Evidence nodes and evidence → asset edges.
  for (const record of bundle.evidence || []) {
    const tool = record.source_tool || bundleTool;
    const node = evidenceEntity(record, { tool });
    addEntity(entities, node);
    evidenceNodes.push({ node, record });
    if (record.asset) {
      const asset = assetEntity(record.asset, { tool, firstSeen: record.collected_at, lastSeen: record.collected_at });
      addEntity(entities, asset);
      addEdge(edges, makeEdge('evidence_asset', node.id, asset.id, {
        label: 'evidence_asset',
        properties: { location: record.asset.location || null },
        sources: [tool],
        firstSeen: record.collected_at,
        lastSeen: record.collected_at
      }));
    }
  }

  const findingIds = [];
  for (const finding of bundle.findings || []) {
    const tool = finding.source.tool || bundleTool;
    const firstSeen = finding.created_at || null;
    const lastSeen = finding.updated_at || finding.created_at || null;
    const context = { tool, firstSeen, lastSeen };
    const entity = findingEntity(finding);
    addEntity(entities, entity);
    findingIds.push(entity.id);

    if (finding.asset) {
      const asset = assetEntity(finding.asset, context);
      addEntity(entities, asset);
      addEdge(edges, makeEdge('finding_asset', entity.id, asset.id, {
        label: 'on_asset',
        properties: { location: finding.asset.location || null },
        sources: [tool],
        firstSeen,
        lastSeen
      }));
    }

    const identifiers = isPlainObject(finding.identifiers) ? finding.identifiers : {};
    for (const kind of ARRAY_IDENTIFIER_KINDS) {
      for (const rawValue of asArray(identifiers[kind])) {
        const normalized = normalizeIdentifier(kind, rawValue);
        if (!normalized) continue;
        const node = identifierEntity(kind, normalized, context);
        addEntity(entities, node);
        addEdge(edges, makeEdge('finding_identifier', entity.id, node.id, {
          label: kind,
          properties: { identifier_kind: kind },
          sources: [tool],
          firstSeen,
          lastSeen
        }));
      }
    }
    for (const kind of SCALAR_IDENTIFIER_KINDS) {
      const normalized = normalizeIdentifier(kind, identifiers[kind]);
      if (!normalized) continue;
      const node = identifierEntity(kind, normalized, context);
      addEntity(entities, node);
      addEdge(edges, makeEdge('finding_identifier', entity.id, node.id, {
        label: kind,
        properties: { identifier_kind: kind },
        sources: [tool],
        firstSeen,
        lastSeen
      }));
    }

    for (const entry of extractIocEntries(finding)) {
      const normalized = normalizeIoc(entry);
      if (!normalized.identity) continue;
      const node = iocEntity(normalized, entry, context);
      addEntity(entities, node);
      addEdge(edges, makeEdge('finding_ioc', entity.id, node.id, {
        label: normalized.kind,
        properties: { ioc_kind: normalized.kind, value: normalized.value, host: normalized.host || null },
        sources: [tool],
        firstSeen,
        lastSeen
      }));
    }

    for (const technique of extractTechniques(finding)) {
      const node = techniqueEntity(technique, context);
      addEntity(entities, node);
      addEdge(edges, makeEdge('finding_technique', entity.id, node.id, {
        label: technique.id,
        properties: { technique_id: technique.id },
        sources: [tool],
        firstSeen,
        lastSeen
      }));
    }

    for (const evidenceRef of asArray(finding.evidence)) {
      const record = evidenceById.get(evidenceRef);
      if (!record) continue;
      const evidenceTool = record.source_tool || tool;
      const evidenceNodeId = evidenceEntityId(evidenceTool, record.id);
      addEdge(edges, makeEdge('finding_evidence', entity.id, evidenceNodeId, {
        label: 'supported_by',
        properties: { evidence_kind: record.kind || null },
        sources: unionArrays([tool], [evidenceTool]).sort(),
        firstSeen,
        lastSeen
      }));
    }
  }

  linkRelatedEvidence({ entities, edges });

  return {
    entities,
    edges,
    findings: findingIds,
    evidence: evidenceNodes.map(item => item.node.id)
  };
}

/**
 * Connect evidence records that carry the same content hash (within one
 * bundle or across tools). The edge is derived only from an explicit
 * `evidence.hash`; no similarity matching is attempted in v0.
 */
function linkRelatedEvidence(graph) {
  const entities = toMap(graph.entities);
  const edges = graph.edges instanceof Map ? graph.edges : toMap(graph.edges);
  const groups = new Map();
  for (const entity of entities.values()) {
    if (entity.type !== 'evidence') continue;
    const hash = typeof entity.properties?.hash === 'string' ? entity.properties.hash.toLowerCase() : '';
    if (!hash) continue;
    if (!groups.has(hash)) groups.set(hash, []);
    groups.get(hash).push(entity);
  }
  for (const [hash, list] of groups) {
    if (list.length < 2) continue;
    for (let left = 0; left < list.length; left += 1) {
      for (let right = left + 1; right < list.length; right += 1) {
        const a = list[left];
        const b = list[right];
        if (a.id === b.id) continue;
        // Canonical direction keeps the edge id stable regardless of the order
        // evidence nodes were loaded or ingested in.
        const [firstId, secondId] = [a.id, b.id].sort();
        addEdge(edges, makeEdge('evidence_related', firstId, secondId, {
          label: 'same_content_hash',
          weight: 1,
          properties: { hash },
          sources: unionArrays(a.sources, b.sources).sort(),
          firstSeen: toMinIso(a.first_seen, b.first_seen),
          lastSeen: toMaxIso(a.last_seen, b.last_seen)
        }));
      }
    }
  }
  return graph;
}

/** Merge several graph parts into a new graph and link cross-bundle evidence. */
function mergeGraphs(parts) {
  const output = emptyGraph();
  for (const part of parts) {
    if (!part) continue;
    for (const entity of toArray(part.entities)) addEntity(output.entities, entity);
    for (const edge of toArray(part.edges)) addEdge(output.edges, edge);
    for (const cluster of toArray(part.clusters)) output.clusters.set(cluster.id, cluster);
  }
  linkRelatedEvidence(output);
  return output;
}

function toMap(collection) {
  if (collection instanceof Map) return collection;
  if (Array.isArray(collection)) return new Map(collection.map(item => [item.id, item]));
  if (isPlainObject(collection)) return new Map(Object.values(collection).map(item => [item.id, item]));
  return new Map();
}

function toArray(collection) {
  return collection instanceof Map ? [...collection.values()] : asArray(collection);
}

// ────────────────────────────────────────────────────────────────────────────
// Correlation: union-find over shared asset / identifier / IOC / ATT&CK
// ────────────────────────────────────────────────────────────────────────────

function iocSignalLabel(entity) {
  const properties = entity.properties || {};
  if (entity.kind === 'ip') return properties.host || properties.identity || properties.value || entity.label;
  return properties.value || entity.label;
}

function normalizeTitle(title) {
  return String(title || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function collectSignals(findings, edges, entities) {
  const findingIds = new Set(findings.map(finding => finding.id));
  const signalsByFinding = new Map(findings.map(finding => [finding.id, []]));
  const groups = new Map();

  for (const edge of edges.values()) {
    if (!findingIds.has(edge.source_id)) continue;
    const target = entities.get(edge.target_id);
    if (!target) continue;
    let signal = null;
    if (edge.type === 'finding_asset') {
      signal = {
        type: 'asset',
        key: target.id,
        label: target.label,
        value: target.properties?.asset_id || target.label
      };
    } else if (edge.type === 'finding_identifier' && CORRELATION_IDENTIFIER_KINDS.includes(target.kind)) {
      signal = {
        type: 'identifier',
        kind: target.kind,
        key: target.id,
        label: target.properties?.value || target.label,
        value: target.properties?.value || target.label
      };
    } else if (edge.type === 'finding_ioc') {
      signal = {
        type: 'ioc',
        kind: target.kind,
        key: target.id,
        label: iocSignalLabel(target),
        value: target.properties?.host || target.properties?.identity || target.properties?.value || target.label
      };
    } else if (edge.type === 'finding_technique') {
      signal = {
        type: 'technique',
        kind: 'technique',
        key: target.id,
        label: target.label,
        value: target.properties?.technique_id || target.label
      };
    }
    if (!signal) continue;
    const groupKey = `${signal.type}:${signal.kind || ''}:${signal.key}`;
    if (!groups.has(groupKey)) {
      groups.set(groupKey, { ...signal, groupKey, nodeId: signal.key, findings: new Set(), sources: new Set() });
    }
    const group = groups.get(groupKey);
    group.findings.add(edge.source_id);
    for (const source of edge.sources || []) group.sources.add(source);
    signalsByFinding.get(edge.source_id).push(groupKey);
  }

  // One finding may list the same signal twice (e.g. two edges to one IOC in a
  // malformed bundle); dedupe per finding.
  for (const [findingId, keys] of signalsByFinding) {
    signalsByFinding.set(findingId, [...new Set(keys)]);
  }
  return { signalsByFinding, groups };
}

function duplicateGroupsFor(findings, signalsByFinding, groups) {
  const findingById = new Map(findings.map(finding => [finding.id, finding]));
  const candidates = new Map();

  const addCandidate = (key, kind, finding, meta) => {
    if (!candidates.has(key)) {
      candidates.set(key, { key, kind, ...meta, finding_ids: new Set(), sources: new Set() });
    }
    const group = candidates.get(key);
    group.finding_ids.add(finding.id);
    for (const source of finding.sources || []) group.sources.add(source);
  };

  for (const finding of findings) {
    const keys = signalsByFinding.get(finding.id) || [];
    const assetGroups = keys.map(key => groups.get(key)).filter(group => group && group.type === 'asset');
    const identifierGroups = keys.map(key => groups.get(key)).filter(group => group && group.type === 'identifier');
    for (const asset of assetGroups) {
      for (const identifier of identifierGroups) {
        addCandidate(
          `identifier|${identifier.kind}|${String(identifier.value).toLowerCase()}|asset|${asset.key}`,
          'shared_identifier',
          finding,
          { asset_id: asset.key, asset_label: asset.label, identifier_kind: identifier.kind, identifier: identifier.value }
        );
      }
      const title = normalizeTitle(finding.label);
      if (title.length >= 8) {
        addCandidate(
          `title|${title}|asset|${asset.key}`,
          'same_title',
          finding,
          { asset_id: asset.key, asset_label: asset.label, identifier_kind: null, identifier: null, title: finding.label }
        );
      }
    }
  }

  const findingExists = id => findingById.has(id);
  return [...candidates.values()]
    .filter(group => group.finding_ids.size >= 2 && [...group.finding_ids].every(findingExists))
    .map(group => ({
      key: group.key,
      kind: group.kind,
      asset_id: group.asset_id,
      asset_label: group.asset_label,
      identifier_kind: group.identifier_kind || null,
      identifier: group.identifier || null,
      title: group.title || null,
      finding_ids: [...group.finding_ids].sort(),
      finding_count: group.finding_ids.size,
      sources: [...group.sources].sort()
    }))
    .sort((left, right) => {
      if (right.finding_count !== left.finding_count) return right.finding_count - left.finding_count;
      if (left.kind !== right.kind) return left.kind === 'shared_identifier' ? -1 : 1;
      return left.key.localeCompare(right.key);
    });
}

function unionFind(size) {
  const parent = Array.from({ length: size }, (_, index) => index);
  const find = index => {
    let current = index;
    while (parent[current] !== current) {
      parent[current] = parent[parent[current]];
      current = parent[current];
    }
    return current;
  };
  const union = (left, right) => {
    const rootLeft = find(left);
    const rootRight = find(right);
    if (rootLeft !== rootRight) parent[rootRight] = rootLeft;
  };
  return { find, union };
}

function clusterSignalLabel(group) {
  switch (group.type) {
    case 'identifier':
      return group.label;
    case 'asset':
      return `asset ${group.label}`;
    case 'ioc':
      return `IOC ${group.kind}: ${group.label}`;
    case 'technique':
      return group.label;
    default:
      return group.label;
  }
}

function clusterTitleFor(group) {
  switch (group.type) {
    case 'identifier':
      return group.label;
    case 'asset':
      return group.label;
    case 'ioc':
      return `IOC ${group.label}`;
    case 'technique':
      return group.label.startsWith('ATT&CK') || /^T\d{4}/.test(group.label) ? `ATT&CK ${group.label}` : group.label;
    default:
      return group.label;
  }
}

function clusterKeyFor(group) {
  switch (group.type) {
    case 'identifier':
      return `${group.kind}:${group.value}`;
    case 'asset':
      return `asset:${group.value}`;
    case 'ioc':
      return `ioc:${group.kind}:${group.value}`;
    case 'technique':
      return `technique:${group.value}`;
    default:
      return group.groupKey;
  }
}

/**
 * Correlate findings and score the graph.
 *
 * Findings are linked transitively (union-find) when they share a normalized
 * asset, vulnerability identifier (CVE/GHSA/advisory), IOC or ATT&CK
 * technique. Each connected component with two or more findings becomes a
 * correlation cluster. A technique shared by more than
 * LIMITS.techniqueFanout findings is ignored for linking (common TTPs such as
 * T1059 would otherwise over-merge unrelated findings); the signal is dropped
 * from the linking step but the findings still cluster through other signals.
 *
 * @returns {{clusters: Array, entityUpdates: Array<{id: string, risk_score: number, risk_breakdown: object}>}}
 */
function correlateGraph(graph, options = {}) {
  const entities = toMap(graph.entities);
  const edges = toMap(graph.edges);
  const now = options.now || new Date().toISOString();
  const fanoutLimit = options.techniqueFanout ?? LIMITS.techniqueFanout;
  const findings = [...entities.values()].filter(entity => entity.type === 'finding');
  const findingIds = new Set(findings.map(finding => finding.id));
  const { signalsByFinding, groups } = collectSignals(findings, edges, entities);

  // Finding risk is recomputed from the stored finding so weight changes and
  // re-correlation stay consistent.
  const riskByFinding = new Map();
  for (const finding of findings) {
    riskByFinding.set(finding.id, calculateFindingRisk(finding.properties || {}));
  }

  const orderedFindings = [...findings].sort((left, right) => left.id.localeCompare(right.id));
  const indexByFinding = new Map(orderedFindings.map((finding, index) => [finding.id, index]));
  const uf = unionFind(orderedFindings.length);

  for (const group of groups.values()) {
    const members = [...group.findings].filter(id => findingIds.has(id));
    if (members.length < 2) continue;
    if (group.type === 'technique' && members.length > fanoutLimit) continue;
    const [first, ...rest] = members;
    for (const member of rest) uf.union(indexByFinding.get(first), indexByFinding.get(member));
  }

  const components = new Map();
  orderedFindings.forEach((finding, index) => {
    const root = uf.find(index);
    if (!components.has(root)) components.set(root, []);
    components.get(root).push(finding);
  });

  const clustersById = new Map();
  for (const component of components.values()) {
    if (component.length < 2) continue;
    const memberIds = new Set(component.map(finding => finding.id));
    const memberSignals = [...groups.values()]
      .filter(group => {
        const members = [...group.findings].filter(id => findingIds.has(id));
        return members.length >= 2 && members.every(id => memberIds.has(id));
      })
      .map(group => ({
        type: group.type,
        kind: group.kind || null,
        key: group.groupKey,
        node_id: group.nodeId,
        label: clusterSignalLabel(group),
        value: group.type === 'technique' ? group.value : (group.type === 'ioc' ? group.value : group.value),
        count: [...group.findings].filter(id => memberIds.has(id)).length,
        sources: [...group.sources].sort()
      }))
      .sort((left, right) => {
        const typeDelta = (SIGNAL_TYPE_ORDER[left.type] ?? 9) - (SIGNAL_TYPE_ORDER[right.type] ?? 9);
        if (right.count !== left.count) return right.count - left.count;
        if (typeDelta !== 0) return typeDelta;
        return left.key.localeCompare(right.key);
      });
    if (!memberSignals.length) continue;

    // The widest signal names the cluster; ties prefer identifier > asset > IOC > technique.
    const dominant = [...memberSignals].sort((left, right) => {
      if (right.count !== left.count) return right.count - left.count;
      const typeDelta = (SIGNAL_TYPE_ORDER[left.type] ?? 9) - (SIGNAL_TYPE_ORDER[right.type] ?? 9);
      if (typeDelta !== 0) return typeDelta;
      return left.key.localeCompare(right.key);
    })[0];
    const dominantGroup = groups.get(dominant.key);
    const sources = [...new Set(component.flatMap(finding => finding.sources || []))].sort();
    const severities = component.map(finding => finding.severity || null).filter(Boolean);
    const severity = maxSeverity(severities) || 'info';
    const maxMemberRisk = Math.max(...component.map(finding => riskByFinding.get(finding.id).score));
    const bonus = Math.min(
      RISK_WEIGHTS.clusterCorroborationMax,
      Math.max(0, sources.length - 1) * RISK_WEIGHTS.clusterCorroborationPerSource
    );
    const riskScore = round1(Math.min(100, maxMemberRisk + bonus));

    // Entity id collections for cluster detail: all direct neighbours of member
    // findings, plus assets/related evidence reached through evidence records.
    const assetIds = new Set();
    const identifierIds = new Set();
    const iocIds = new Set();
    const techniqueIds = new Set();
    const evidenceIds = new Set();
    for (const finding of component) {
      for (const edge of edges.values()) {
        if (edge.source_id !== finding.id) continue;
        const target = entities.get(edge.target_id);
        if (!target) continue;
        if (edge.type === 'finding_asset') assetIds.add(target.id);
        else if (edge.type === 'finding_identifier') identifierIds.add(target.id);
        else if (edge.type === 'finding_ioc') iocIds.add(target.id);
        else if (edge.type === 'finding_technique') techniqueIds.add(target.id);
        else if (edge.type === 'finding_evidence') evidenceIds.add(target.id);
      }
    }
    for (const evidenceId of [...evidenceIds]) {
      for (const edge of edges.values()) {
        if (edge.type === 'evidence_asset' && edge.source_id === evidenceId) assetIds.add(edge.target_id);
        if (edge.type === 'evidence_related' && edge.source_id === evidenceId) evidenceIds.add(edge.target_id);
        if (edge.type === 'evidence_related' && edge.target_id === evidenceId) evidenceIds.add(edge.source_id);
      }
    }

    const duplicateGroups = duplicateGroupsFor(component, signalsByFinding, groups);
    const firstSeen = component.reduce((acc, finding) => toMinIso(acc, finding.first_seen || null), null);
    const lastSeen = component.reduce((acc, finding) => toMaxIso(acc, finding.last_seen || null), null);
    const sortedFindingIds = [...memberIds].sort();
    const cluster = {
      id: hashId('cluster', sortedFindingIds.join('|'), 16),
      cluster_key: clusterKeyFor(dominantGroup),
      title: truncate(clusterTitleFor(dominantGroup), 200),
      kind: sources.length >= 2 ? 'cross_tool' : 'same_tool',
      cross_tool: sources.length >= 2,
      severity,
      risk_score: riskScore,
      risk_band: riskBand(riskScore),
      risk_breakdown: {
        member_max_risk: round1(maxMemberRisk),
        corroboration_bonus: round1(bonus),
        distinct_sources: sources.length,
        score: riskScore
      },
      sources,
      finding_ids: sortedFindingIds,
      finding_count: sortedFindingIds.length,
      asset_ids: [...assetIds].sort(),
      identifier_ids: [...identifierIds].sort(),
      ioc_ids: [...iocIds].sort(),
      technique_ids: [...techniqueIds].sort(),
      evidence_ids: [...evidenceIds].sort(),
      signals: memberSignals.map(signal => ({
        type: signal.type,
        kind: signal.kind,
        key: signal.key,
        node_id: signal.node_id,
        label: signal.label,
        value: signal.value,
        count: signal.count,
        sources: signal.sources
      })),
      duplicate_groups: duplicateGroups,
      first_seen: firstSeen,
      last_seen: lastSeen,
      created_at: now,
      updated_at: now
    };
    clustersById.set(cluster.id, cluster);
  }

  // Entity risk: findings keep their own score; every other node takes the
  // maximum risk of the findings it is attached to.
  const aggregate = new Map();
  for (const edge of edges.values()) {
    if (!findingIds.has(edge.source_id)) continue;
    if (!entities.has(edge.target_id)) continue;
    const risk = riskByFinding.get(edge.source_id);
    const finding = entities.get(edge.source_id);
    const current = aggregate.get(edge.target_id) || { max: 0, count: 0, sources: new Set() };
    current.count += 1;
    if (risk.score > current.max) current.max = risk.score;
    for (const source of finding.sources || []) current.sources.add(source);
    aggregate.set(edge.target_id, current);
  }

  const entityUpdates = [];
  for (const finding of findings) {
    const risk = riskByFinding.get(finding.id);
    entityUpdates.push({ id: finding.id, risk_score: risk.score, risk_breakdown: risk.breakdown });
  }
  for (const [id, stats] of aggregate) {
    const entity = entities.get(id);
    if (!entity || entity.type === 'finding') continue;
    entityUpdates.push({
      id,
      risk_score: round1(stats.max),
      risk_breakdown: {
        max_finding_risk: round1(stats.max),
        finding_count: stats.count,
        sources: [...stats.sources].sort()
      }
    });
  }

  const clustersList = [...clustersById.values()].sort((left, right) => {
    if (right.risk_score !== left.risk_score) return right.risk_score - left.risk_score;
    return left.id.localeCompare(right.id);
  });

  return { clusters: clustersList, entityUpdates };
}

// ────────────────────────────────────────────────────────────────────────────
// Read models
// ────────────────────────────────────────────────────────────────────────────

function findingSummary(entity, cluster) {
  const properties = entity.properties || {};
  return {
    entity_id: entity.id,
    original_id: properties.id || null,
    title: properties.title || entity.label,
    severity: properties.severity || entity.severity || null,
    status: properties.status || null,
    category: properties.category || entity.kind || null,
    schema_version: properties.schema_version || entity.schema_version || null,
    source_tool: properties.source?.tool || (entity.sources || [])[0] || null,
    sources: entity.sources || [],
    risk_score: round1(entity.risk_score || 0),
    risk_band: riskBand(entity.risk_score || 0),
    priority: properties.priority || null,
    cvss_score: properties.cvss?.score ?? null,
    epss_score: properties.epss?.score ?? null,
    kev_listed: properties.kev?.listed ?? null,
    tags: Array.isArray(properties.tags) ? properties.tags : [],
    created_at: properties.created_at || entity.first_seen || null,
    updated_at: properties.updated_at || entity.last_seen || null,
    cluster_id: cluster ? cluster.id : null
  };
}

function toNodeView(entity, cluster) {
  const properties = entity.properties || {};
  const base = {
    id: entity.id,
    type: entity.type,
    kind: entity.kind || null,
    label: entity.label || entity.id,
    severity: entity.severity || null,
    risk_score: round1(entity.risk_score || 0),
    risk_band: riskBand(entity.risk_score || 0),
    sources: entity.sources || [],
    schema_version: entity.schema_version || null,
    first_seen: entity.first_seen || null,
    last_seen: entity.last_seen || null,
    cluster_id: cluster ? cluster.id : null
  };

  switch (entity.type) {
    case 'finding':
      base.meta = {
        original_id: properties.id || null,
        source_tool: properties.source?.tool || null,
        status: properties.status || null,
        category: properties.category || null,
        priority: properties.priority || null,
        cvss_score: properties.cvss?.score ?? null,
        epss_score: properties.epss?.score ?? null,
        kev_listed: properties.kev?.listed ?? null,
        asset_type: properties.asset?.type || null,
        asset_id: properties.asset?.id || null
      };
      break;
    case 'asset':
      base.meta = {
        asset_type: properties.asset_type || entity.kind || null,
        asset_id: properties.asset_id || null,
        name: properties.name || null,
        location_count: Array.isArray(properties.locations) ? properties.locations.length : 0
      };
      break;
    case 'identifier':
      base.meta = { identifier_kind: entity.kind || null, value: properties.value || entity.label };
      break;
    case 'ioc':
      base.meta = {
        ioc_kind: entity.kind || null,
        value: properties.value || entity.label,
        host: properties.host || null,
        observed_count: Array.isArray(properties.observed_values) ? properties.observed_values.length : 1
      };
      break;
    case 'technique':
      base.meta = {
        technique_id: properties.technique_id || null,
        name: properties.name || null,
        tactics: Array.isArray(properties.tactics) ? properties.tactics : []
      };
      break;
    case 'evidence':
      base.meta = {
        evidence_kind: entity.kind || properties.kind || null,
        source_tool: properties.source_tool || null,
        summary: properties.summary || entity.label,
        reference: properties.reference || null,
        hash: properties.hash || null,
        finding_id: properties.finding_id || null,
        collected_at: properties.collected_at || entity.first_seen || null
      };
      break;
    default:
      base.meta = {};
  }
  return base;
}

function entityFullView(entity, cluster) {
  const base = toNodeView(entity, cluster);
  return {
    ...base,
    dedupe_key: entity.dedupe_key || null,
    risk_breakdown: entity.risk_breakdown || {},
    properties: clone(entity.properties || {})
  };
}

function clusterIncludesEntity(cluster, entityId) {
  return [
    'finding_ids',
    'asset_ids',
    'identifier_ids',
    'ioc_ids',
    'technique_ids',
    'evidence_ids'
  ].some(field => (cluster[field] || []).includes(entityId));
}

function clusterSummaryView(cluster, graph) {
  const entities = toMap(graph.entities);
  const findings = (cluster.finding_ids || [])
    .map(id => entities.get(id))
    .filter(Boolean)
    .sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id));
  const preview = findings.slice(0, 5).map(finding => {
    const properties = finding.properties || {};
    return {
      entity_id: finding.id,
      title: properties.title || finding.label,
      severity: properties.severity || finding.severity || null,
      source_tool: properties.source?.tool || (finding.sources || [])[0] || null,
      status: properties.status || null,
      risk_score: round1(finding.risk_score || 0)
    };
  });
  return {
    id: cluster.id,
    cluster_key: cluster.cluster_key,
    title: cluster.title,
    kind: cluster.kind,
    cross_tool: Boolean(cluster.cross_tool),
    severity: cluster.severity,
    risk_score: round1(cluster.risk_score || 0),
    risk_band: riskBand(cluster.risk_score || 0),
    risk_breakdown: cluster.risk_breakdown || {},
    sources: cluster.sources || [],
    finding_count: (cluster.finding_ids || []).length,
    findings_preview: preview,
    counts: {
      assets: (cluster.asset_ids || []).length,
      identifiers: (cluster.identifier_ids || []).length,
      iocs: (cluster.ioc_ids || []).length,
      techniques: (cluster.technique_ids || []).length,
      evidence: (cluster.evidence_ids || []).length,
      duplicate_groups: (cluster.duplicate_groups || []).length
    },
    signals: (cluster.signals || []).slice(0, 12),
    duplicate_groups: (cluster.duplicate_groups || []).slice(0, 8),
    first_seen: cluster.first_seen || null,
    last_seen: cluster.last_seen || null,
    updated_at: cluster.updated_at || null
  };
}

function clusterDetailView(cluster, graph) {
  const entities = toMap(graph.entities);
  const edges = toMap(graph.edges);
  const summary = clusterSummaryView(cluster, graph);
  const findings = (cluster.finding_ids || [])
    .map(id => entities.get(id))
    .filter(Boolean)
    .sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id))
    .slice(0, LIMITS.clusterFindings)
    .map(finding => {
      const base = findingSummary(finding, cluster);
      const techniques = [];
      const iocs = [];
      for (const edge of edges.values()) {
        if (edge.source_id !== finding.id) continue;
        const target = entities.get(edge.target_id);
        if (!target) continue;
        if (edge.type === 'finding_technique') techniques.push(target.properties?.technique_id || target.label);
        if (edge.type === 'finding_ioc') iocs.push(target.properties?.host || target.properties?.value || target.label);
      }
      return {
        ...base,
        asset: finding.properties?.asset || null,
        identifiers: finding.properties?.identifiers || {},
        techniques: [...new Set(techniques)],
        iocs: [...new Set(iocs)]
      };
    });

  const entityIds = [
    ...(cluster.asset_ids || []),
    ...(cluster.identifier_ids || []),
    ...(cluster.ioc_ids || []),
    ...(cluster.technique_ids || []),
    ...(cluster.evidence_ids || [])
  ];
  const memberEntities = entityIds
    .map(id => entities.get(id))
    .filter(Boolean)
    .sort((left, right) => (TYPE_ORDER[left.type] ?? 9) - (TYPE_ORDER[right.type] ?? 9) || (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id))
    .map(entity => toNodeView(entity, cluster));

  return {
    ...summary,
    findings,
    entities: memberEntities,
    finding_count: findings.length,
    generated_at: new Date().toISOString()
  };
}

function availableFacets(graph) {
  const entities = toArray(graph.entities);
  const findings = entities.filter(entity => entity.type === 'finding');
  const sourceCounts = new Map();
  for (const finding of findings) {
    for (const source of finding.sources || []) sourceCounts.set(source, (sourceCounts.get(source) || 0) + 1);
  }
  const types = new Set(entities.map(entity => entity.type));
  const identifierKinds = new Set(entities.filter(entity => entity.type === 'identifier').map(entity => entity.kind));
  const iocKinds = new Set(entities.filter(entity => entity.type === 'ioc').map(entity => entity.kind));
  return {
    sources: [...sourceCounts.entries()]
      .map(([tool, count]) => ({ tool, findings: count }))
      .sort((left, right) => right.findings - left.findings || left.tool.localeCompare(right.tool)),
    types: ENTITY_TYPES.filter(type => types.has(type)),
    identifier_kinds: [...identifierKinds].sort(),
    ioc_kinds: [...iocKinds].sort()
  };
}

function countBy(items, pick) {
  const counts = {};
  for (const item of items) {
    const key = pick(item);
    if (key === undefined || key === null) continue;
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

/** Build the tenant-level summary returned by GET /api/graph/summary. */
function summarizeGraph(graph, options = {}) {
  const entities = toArray(graph.entities);
  const edges = toArray(graph.edges);
  const clusters = toArray(graph.clusters);
  const findings = entities.filter(entity => entity.type === 'finding');
  const byType = Object.fromEntries(ENTITY_TYPES.map(type => [type, entities.filter(entity => entity.type === type).length]));
  const byEdgeType = Object.fromEntries(EDGE_TYPES.map(type => [type, edges.filter(edge => edge.type === type).length]));
  const clusterByFinding = new Map();
  let clusteredFindings = 0;
  for (const cluster of clusters) {
    for (const findingId of cluster.finding_ids || []) {
      clusterByFinding.set(findingId, cluster.id);
      clusteredFindings += 1;
    }
  }

  const severityCounts = Object.fromEntries(SEVERITIES.map(severity => [severity, 0]));
  const statusCounts = { open: 0, triaged: 0, in_progress: 0, resolved: 0, accepted: 0, false_positive: 0 };
  const categoryCounts = { audit: 0, configuration: 0, vulnerability: 0, malware: 0, secret: 0, supply_chain: 0, alert: 0, other: 0 };
  const schemaCounts = { '0.1': 0, '0.2': 0 };
  const sourceMap = new Map();
  const riskBands = { critical: 0, high: 0, medium: 0, low: 0 };
  let riskSum = 0;
  let riskMax = 0;

  const ensureSource = tool => {
    if (!sourceMap.has(tool)) {
      sourceMap.set(tool, { tool, findings: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, risk_max: 0, entities: 0, clusters: 0 });
    }
    return sourceMap.get(tool);
  };

  for (const entity of entities) {
    for (const source of entity.sources || []) ensureSource(source).entities += 1;
  }
  for (const cluster of clusters) {
    for (const source of cluster.sources || []) ensureSource(source).clusters += 1;
  }
  for (const finding of findings) {
    const properties = finding.properties || {};
    if (properties.severity in severityCounts) severityCounts[properties.severity] += 1;
    if (properties.status in statusCounts) statusCounts[properties.status] += 1;
    if (properties.category in categoryCounts) categoryCounts[properties.category] += 1;
    if (properties.schema_version in schemaCounts) schemaCounts[properties.schema_version] += 1;
    const score = Number(finding.risk_score) || 0;
    riskSum += score;
    if (score > riskMax) riskMax = score;
    riskBands[riskBand(score)] += 1;
    for (const source of finding.sources || []) {
      const entry = ensureSource(source);
      entry.findings += 1;
      if (properties.severity in entry) entry[properties.severity] += 1;
      if (score > entry.risk_max) entry.risk_max = round1(score);
    }
  }

  const topFindings = [...findings]
    .sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || String(right.last_seen || '').localeCompare(String(left.last_seen || '')) || left.id.localeCompare(right.id))
    .slice(0, options.topFindings || 5)
    .map(finding => findingSummary(finding, clusters.find(cluster => (cluster.finding_ids || []).includes(finding.id))));
  const topClusters = [...clusters]
    .sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id))
    .slice(0, options.topClusters || 5)
    .map(cluster => clusterSummaryView(cluster, graph));
  const clusterRisk = clusters.map(cluster => Number(cluster.risk_score) || 0);

  return {
    schema_version: SCHEMA_VERSION,
    generated_at: new Date().toISOString(),
    counts: {
      entities: entities.length,
      edges: edges.length,
      findings: findings.length,
      by_type: byType,
      by_edge_type: byEdgeType,
      clusters: clusters.length,
      cross_tool_clusters: clusters.filter(cluster => cluster.cross_tool).length,
      same_tool_clusters: clusters.filter(cluster => !cluster.cross_tool).length,
      findings_clustered: clusteredFindings,
      findings_unclustered: findings.length - clusteredFindings
    },
    findings: {
      total: findings.length,
      by_severity: severityCounts,
      by_status: statusCounts,
      by_category: categoryCounts,
      by_schema_version: schemaCounts,
      by_source: [...sourceMap.values()]
        .filter(entry => entry.findings > 0)
        .sort((left, right) => right.findings - left.findings || left.tool.localeCompare(right.tool)),
      risk: {
        average: findings.length ? round1(riskSum / findings.length) : 0,
        max: round1(riskMax),
        high_risk: riskBands.critical + riskBands.high,
        bands: riskBands
      }
    },
    sources: [...sourceMap.values()].sort((left, right) => right.findings - left.findings || left.tool.localeCompare(right.tool)),
    clusters: {
      total: clusters.length,
      cross_tool: clusters.filter(cluster => cluster.cross_tool).length,
      same_tool: clusters.filter(cluster => !cluster.cross_tool).length,
      by_source: (() => {
        const counts = {};
        for (const cluster of clusters) {
          const key = (cluster.sources || []).join('+') || 'unknown';
          counts[key] = (counts[key] || 0) + 1;
        }
        return counts;
      })(),
      risk: {
        average: clusterRisk.length ? round1(clusterRisk.reduce((sum, value) => sum + value, 0) / clusterRisk.length) : 0,
        max: clusterRisk.length ? round1(Math.max(...clusterRisk)) : 0
      },
      top: topClusters
    },
    top_findings: topFindings,
    available: availableFacets(graph),
    limits: LIMITS
  };
}

function parseGraphQuery(query = {}) {
  const errors = [];
  const first = value => (Array.isArray(value) ? value[0] : value);
  const text = (value, max = 200) => {
    const raw = first(value);
    if (raw === undefined || raw === null) return '';
    return String(raw).trim().slice(0, max);
  };
  const filters = {
    source: text(query.source, 128) || null,
    types: null,
    kinds: null,
    severity: text(query.severity, 32).toLowerCase() || null,
    asset: text(query.asset, 300) || null,
    identifier: text(query.identifier, 256) || null,
    ioc: text(query.ioc, 512) || null,
    technique: text(query.technique, 32) || null,
    cluster: text(query.cluster, 128) || null,
    search: text(query.search, 160) || null,
    min_risk: null,
    include_evidence: true,
    limit: LIMITS.viewNodes,
    edge_limit: LIMITS.viewEdges
  };

  const rawTypes = first(query.type ?? query.types);
  if (rawTypes !== undefined && rawTypes !== null && String(rawTypes).trim()) {
    const list = String(rawTypes).split(',').map(item => item.trim().toLowerCase()).filter(Boolean);
    const invalid = list.filter(item => !ENTITY_TYPES.includes(item));
    if (invalid.length) errors.push(`type must be one of ${ENTITY_TYPES.join(', ')}`);
    else filters.types = [...new Set(list)];
  }
  const rawKinds = first(query.kind ?? query.kinds);
  if (rawKinds !== undefined && rawKinds !== null && String(rawKinds).trim()) {
    filters.kinds = String(rawKinds).split(',').map(item => item.trim().toLowerCase()).filter(Boolean).slice(0, 20);
  }
  if (filters.severity && !SEVERITIES.includes(filters.severity)) {
    errors.push(`severity must be one of ${SEVERITIES.join(', ')}`);
  }
  const rawMinRisk = first(query.min_risk);
  if (rawMinRisk !== undefined && rawMinRisk !== null && String(rawMinRisk).trim() !== '') {
    const value = Number(rawMinRisk);
    if (!Number.isFinite(value) || value < 0 || value > 100) errors.push('min_risk must be a number between 0 and 100');
    else filters.min_risk = value;
  }
  const rawLimit = first(query.limit);
  if (rawLimit !== undefined && rawLimit !== null && String(rawLimit).trim() !== '') {
    const value = Number(rawLimit);
    if (!Number.isInteger(value) || value < 1) errors.push('limit must be a positive integer');
    else filters.limit = Math.min(LIMITS.maxViewNodes, value);
  }
  const rawEdgeLimit = first(query.edge_limit ?? query.edgeLimit);
  if (rawEdgeLimit !== undefined && rawEdgeLimit !== null && String(rawEdgeLimit).trim() !== '') {
    const value = Number(rawEdgeLimit);
    if (!Number.isInteger(value) || value < 1) errors.push('edge_limit must be a positive integer');
    else filters.edge_limit = Math.min(LIMITS.maxViewEdges, value);
  }
  const rawIncludesEvidence = first(query.include_evidence ?? query.includeEvidence);
  if (rawIncludesEvidence !== undefined && rawIncludesEvidence !== null && String(rawIncludesEvidence).trim() !== '') {
    filters.include_evidence = !['false', '0', 'no', 'off'].includes(String(rawIncludesEvidence).trim().toLowerCase());
  }
  return { filters, errors };
}

function matchesFinding(finding, signals, filters, clusterByFinding) {
  if (filters.source) {
    const wanted = filters.source.toLowerCase();
    if (!(finding.sources || []).some(source => String(source).toLowerCase() === wanted)) return false;
  }
  if (filters.severity && String(finding.severity || '').toLowerCase() !== filters.severity) return false;
  if (filters.min_risk !== null && filters.min_risk !== undefined && (Number(finding.risk_score) || 0) < filters.min_risk) return false;
  if (filters.cluster) {
    const cluster = clusterByFinding.get(finding.id);
    if (!cluster) return false;
    if (cluster.id !== filters.cluster && cluster.cluster_key !== filters.cluster) return false;
  }
  if (filters.asset) {
    const wanted = filters.asset.toLowerCase();
    if (!signals.assets.some(node => [node.id, node.label, node.properties?.asset_id, node.properties?.name]
      .some(value => value && String(value).toLowerCase().includes(wanted)))) return false;
  }
  if (filters.identifier) {
    const wanted = filters.identifier.toLowerCase();
    if (!signals.identifiers.some(node => [node.properties?.value, node.properties?.identity, node.label]
      .some(value => value && String(value).toLowerCase() === wanted))) return false;
  }
  if (filters.ioc) {
    const wanted = filters.ioc.toLowerCase();
    if (!signals.iocs.some(node => [
      node.properties?.value,
      node.properties?.host,
      node.properties?.identity,
      ...(node.properties?.observed_values || [])
    ].some(value => value && String(value).toLowerCase().includes(wanted)))) return false;
  }
  if (filters.technique) {
    const wanted = filters.technique.toUpperCase();
    if (!signals.techniques.some(node => String(node.properties?.technique_id || '').toUpperCase().startsWith(wanted))) return false;
  }
  if (filters.search) {
    const wanted = filters.search.toLowerCase();
    const properties = finding.properties || {};
    const haystack = [
      finding.id,
      finding.label,
      properties.id,
      properties.title,
      properties.description,
      properties.category,
      properties.status,
      ...(finding.sources || []),
      ...signals.assets.map(node => node.label),
      ...signals.identifiers.map(node => node.properties?.value),
      ...signals.iocs.map(node => node.properties?.value),
      ...signals.techniques.map(node => node.properties?.technique_id)
    ].filter(Boolean).join(' ').toLowerCase();
    if (!haystack.includes(wanted)) return false;
  }
  return true;
}

function buildGraphView(graph, filters = {}) {
  const entities = toMap(graph.entities);
  const edges = toMap(graph.edges);
  const clusterMap = toMap(graph.clusters);
  const findings = [...entities.values()].filter(entity => entity.type === 'finding');
  const clusterByFinding = new Map();
  const clusterByKey = new Map();
  for (const cluster of clusterMap.values()) {
    clusterByKey.set(cluster.id, cluster);
    clusterByKey.set(cluster.cluster_key, cluster);
    for (const findingId of cluster.finding_ids || []) clusterByFinding.set(findingId, cluster);
  }

  const adjacency = new Map();
  for (const edge of edges.values()) {
    if (!entities.has(edge.source_id) || !entities.has(edge.target_id)) continue;
    if (!adjacency.has(edge.source_id)) adjacency.set(edge.source_id, []);
    if (!adjacency.has(edge.target_id)) adjacency.set(edge.target_id, []);
    adjacency.get(edge.source_id).push({ edge, other: edge.target_id });
    adjacency.get(edge.target_id).push({ edge, other: edge.source_id });
  }

  const signalsByFinding = new Map();
  for (const finding of findings) {
    const signals = { assets: [], identifiers: [], iocs: [], techniques: [], evidence: [] };
    for (const { edge, other } of adjacency.get(finding.id) || []) {
      const node = entities.get(other);
      if (!node) continue;
      if (edge.type === 'finding_asset') signals.assets.push(node);
      else if (edge.type === 'finding_identifier') signals.identifiers.push(node);
      else if (edge.type === 'finding_ioc') signals.iocs.push(node);
      else if (edge.type === 'finding_technique') signals.techniques.push(node);
      else if (edge.type === 'finding_evidence') signals.evidence.push(node);
    }
    signalsByFinding.set(finding.id, signals);
  }
  const correlationSignals = findingId => {
    const signals = signalsByFinding.get(findingId);
    if (!signals) return null;
    return {
      assets: signals.assets,
      identifiers: signals.identifiers.filter(node => CORRELATION_IDENTIFIER_KINDS.includes(node.kind)),
      iocs: signals.iocs,
      techniques: signals.techniques
    };
  };

  const matched = findings.filter(finding => matchesFinding(finding, signalsByFinding.get(finding.id), filters, clusterByFinding));

  // Expand to directly correlated findings (same asset/identifier/IOC/technique)
  // so a filtered view still shows why findings belong together.
  const includedFindings = new Set(matched.map(finding => finding.id));
  let changed = true;
  while (changed) {
    changed = false;
    for (const findingId of [...includedFindings]) {
      const signals = correlationSignals(findingId);
      if (!signals) continue;
      const linkedNodes = [...signals.assets, ...signals.identifiers, ...signals.iocs, ...signals.techniques];
      for (const node of linkedNodes) {
        for (const { edge, other } of adjacency.get(node.id) || []) {
          if (!edge.type.startsWith('finding_')) continue;
          if (!includedFindings.has(other) && entities.get(other)?.type === 'finding') {
            includedFindings.add(other);
            changed = true;
          }
        }
      }
    }
  }

  const allowedTypes = filters.types ? new Set(filters.types) : null;
  const includeEvidence = filters.include_evidence !== false && (!allowedTypes || allowedTypes.has('evidence'));
  const allowedType = type => !allowedTypes || allowedTypes.has(type);

  const nodeIds = new Set();
  for (const findingId of includedFindings) {
    if (allowedType('finding')) nodeIds.add(findingId);
    const signals = signalsByFinding.get(findingId);
    if (!signals) continue;
    for (const node of [...signals.assets, ...signals.identifiers, ...signals.iocs, ...signals.techniques]) {
      if (allowedType(node.type)) nodeIds.add(node.id);
    }
    if (includeEvidence) {
      for (const node of signals.evidence) {
        if (allowedType(node.type)) nodeIds.add(node.id);
        for (const { edge, other } of adjacency.get(node.id) || []) {
          if (edge.type === 'evidence_related') {
            const related = entities.get(other);
            if (related && related.type === 'evidence' && allowedType(related.type)) nodeIds.add(related.id);
          }
        }
      }
    }
  }
  // If the caller asked for non-finding types only and no filters were applied,
  // include every entity of the allowed types and any finding context edges.
  if (!matched.length && !findings.length) {
    for (const entity of entities.values()) {
      if (allowedType(entity.type) && (entity.type !== 'evidence' || includeEvidence)) nodeIds.add(entity.id);
    }
  }

  if (filters.kinds && filters.kinds.length) {
    const allowedKinds = new Set(filters.kinds);
    for (const id of [...nodeIds]) {
      const entity = entities.get(id);
      if (!entity) continue;
      if (entity.kind && !allowedKinds.has(String(entity.kind).toLowerCase())) nodeIds.delete(id);
    }
  }

  const candidates = [...nodeIds].map(id => entities.get(id)).filter(Boolean);
  candidates.sort((left, right) => {
    const leftFinding = left.type === 'finding' ? 0 : 1;
    const rightFinding = right.type === 'finding' ? 0 : 1;
    if (leftFinding !== rightFinding) return leftFinding - rightFinding;
    const riskDelta = (right.risk_score || 0) - (left.risk_score || 0);
    if (riskDelta !== 0) return riskDelta;
    const typeDelta = (TYPE_ORDER[left.type] ?? 9) - (TYPE_ORDER[right.type] ?? 9);
    if (typeDelta !== 0) return typeDelta;
    return left.id.localeCompare(right.id);
  });
  const nodeLimit = filters.limit || LIMITS.viewNodes;
  const truncatedNodes = candidates.length > nodeLimit;
  const selected = candidates.slice(0, nodeLimit);
  const selectedIds = new Set(selected.map(entity => entity.id));

  const edgeCandidates = [...edges.values()].filter(edge => selectedIds.has(edge.source_id) && selectedIds.has(edge.target_id));
  edgeCandidates.sort((left, right) => (TYPE_ORDER[left.type] ?? 9) - (TYPE_ORDER[right.type] ?? 9) || right.weight - left.weight || left.id.localeCompare(right.id));
  const edgeLimit = filters.edge_limit || LIMITS.viewEdges;
  const truncatedEdges = edgeCandidates.length > edgeLimit;
  const selectedEdges = edgeCandidates.slice(0, edgeLimit);

  const nodes = selected.map(entity => toNodeView(entity, clusterByFinding.get(entity.id)));
  const edgeViews = selectedEdges.map(edge => ({
    id: edge.id,
    type: edge.type,
    source: edge.source_id,
    target: edge.target_id,
    label: edge.label || edge.type,
    weight: edge.weight ?? 1
  }));

  return {
    generated_at: new Date().toISOString(),
    filters: {
      ...filters,
      types: filters.types || null,
      kinds: filters.kinds || null,
      cluster: filters.cluster || null
    },
    nodes,
    edges: edgeViews,
    meta: {
      total_entities: entities.size,
      total_edges: edges.size,
      total_findings: findings.length,
      matched_findings: matched.length,
      included_findings: includedFindings.size,
      nodes: nodes.length,
      edges: edgeViews.length,
      truncated: truncatedNodes || truncatedEdges,
      truncated_nodes: truncatedNodes,
      truncated_edges: truncatedEdges,
      node_limit: nodeLimit,
      edge_limit: edgeLimit,
      available: availableFacets(graph)
    }
  };
}

function buildEntityDetail(graph, entityId) {
  const entities = toMap(graph.entities);
  const edges = toMap(graph.edges);
  const clusters = toMap(graph.clusters);
  const entity = entities.get(entityId);
  if (!entity) return null;

  const neighborEntries = [];
  for (const edge of edges.values()) {
    let otherId = null;
    if (edge.source_id === entityId) otherId = edge.target_id;
    else if (edge.target_id === entityId) otherId = edge.source_id;
    if (!otherId) continue;
    const other = entities.get(otherId);
    if (!other) continue;
    neighborEntries.push({ edge, other });
  }
  const uniqueNeighbors = new Map();
  for (const entry of neighborEntries) {
    const existing = uniqueNeighbors.get(entry.other.id);
    if (!existing) {
      uniqueNeighbors.set(entry.other.id, { edge: entry.edge, other: entry.other });
    }
  }
  const neighbors = [...uniqueNeighbors.values()]
    .sort((left, right) => {
      const typeDelta = (TYPE_ORDER[left.other.type] ?? 9) - (TYPE_ORDER[right.other.type] ?? 9);
      if (typeDelta !== 0) return typeDelta;
      return (right.other.risk_score || 0) - (left.other.risk_score || 0) || left.other.id.localeCompare(right.other.id);
    })
    .slice(0, LIMITS.entityNeighbors)
    .map(({ edge, other }) => ({
      ...toNodeView(other, null),
      edge: { id: edge.id, type: edge.type, label: edge.label || edge.type, direction: edge.source_id === entityId ? 'out' : 'in' }
    }));

  const relatedClusterList = [...clusters.values()]
    .filter(cluster => clusterIncludesEntity(cluster, entityId))
    .sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id))
    .map(cluster => clusterSummaryView(cluster, graph));

  const relatedFindingEntities = [];
  for (const { other } of uniqueNeighbors.values()) {
    if (other.type === 'finding') relatedFindingEntities.push(other);
  }
  if (entity.type === 'finding') relatedFindingEntities.unshift(entity);
  const dedupedFindings = [...new Map(relatedFindingEntities.map(item => [item.id, item])).values()]
    .sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id));
  const findings = dedupedFindings.map(finding => findingSummary(
    finding,
    [...clusters.values()].find(cluster => (cluster.finding_ids || []).includes(finding.id)) || null
  ));

  const evidenceEntityIds = new Set();
  if (entity.type === 'evidence') evidenceEntityIds.add(entity.id);
  for (const { other } of uniqueNeighbors.values()) {
    if (other.type === 'evidence') evidenceEntityIds.add(other.id);
    if (other.type === 'finding') {
      for (const edge of edges.values()) {
        if (edge.source_id === other.id && edge.type === 'finding_evidence') evidenceEntityIds.add(edge.target_id);
      }
    }
  }
  const evidence = [...evidenceEntityIds]
    .map(id => entities.get(id))
    .filter(node => node && node.type === 'evidence')
    .sort((left, right) => String(right.first_seen || '').localeCompare(String(left.first_seen || '')) || left.id.localeCompare(right.id))
    .map(node => ({
      entity_id: node.id,
      ...clone(node.properties || {})
    }));

  return {
    generated_at: new Date().toISOString(),
    entity: entityFullView(entity, relatedClusterList[0] || null),
    neighbors,
    clusters: relatedClusterList,
    finding: entity.type === 'finding' ? clone(entity.properties || {}) : null,
    findings,
    evidence,
    stats: {
      neighbors: neighbors.length,
      findings: findings.length,
      evidence: evidence.length,
      clusters: relatedClusterList.length
    }
  };
}

function parseClusterQuery(query = {}) {
  const errors = [];
  const first = value => (Array.isArray(value) ? value[0] : value);
  const text = (value, max = 160) => {
    const raw = first(value);
    if (raw === undefined || raw === null) return '';
    return String(raw).trim().slice(0, max);
  };
  const filters = {
    source: text(query.source, 128) || null,
    kind: text(query.kind, 32).toLowerCase() || null,
    search: text(query.search, 120) || null,
    min_sources: 1,
    min_risk: null,
    limit: LIMITS.clusters
  };
  const rawMinSources = first(query.min_sources ?? query.minSources);
  if (rawMinSources !== undefined && rawMinSources !== null && String(rawMinSources).trim() !== '') {
    const value = Number(rawMinSources);
    if (!Number.isInteger(value) || value < 1 || value > 20) errors.push('min_sources must be an integer between 1 and 20');
    else filters.min_sources = value;
  }
  const rawMinRisk = first(query.min_risk ?? query.minRisk);
  if (rawMinRisk !== undefined && rawMinRisk !== null && String(rawMinRisk).trim() !== '') {
    const value = Number(rawMinRisk);
    if (!Number.isFinite(value) || value < 0 || value > 100) errors.push('min_risk must be a number between 0 and 100');
    else filters.min_risk = value;
  }
  const rawLimit = first(query.limit);
  if (rawLimit !== undefined && rawLimit !== null && String(rawLimit).trim() !== '') {
    const value = Number(rawLimit);
    if (!Number.isInteger(value) || value < 1) errors.push('limit must be a positive integer');
    else filters.limit = Math.min(LIMITS.maxClusters, value);
  }
  return { filters, errors };
}

function listClusters(graph, filters = {}) {
  const clusterMap = toMap(graph.clusters);
  let clusters = [...clusterMap.values()];
  if (filters.source) {
    const wanted = filters.source.toLowerCase();
    clusters = clusters.filter(cluster => (cluster.sources || []).some(source => String(source).toLowerCase() === wanted));
  }
  if (filters.kind) {
    const wanted = filters.kind;
    clusters = clusters.filter(cluster => cluster.kind === wanted || (wanted === 'cross_tool' && cluster.cross_tool) || (wanted === 'same_tool' && !cluster.cross_tool));
  }
  if (filters.min_sources) {
    clusters = clusters.filter(cluster => (cluster.sources || []).length >= filters.min_sources);
  }
  if (filters.min_risk !== null && filters.min_risk !== undefined) {
    clusters = clusters.filter(cluster => (Number(cluster.risk_score) || 0) >= filters.min_risk);
  }
  if (filters.search) {
    const wanted = filters.search.toLowerCase();
    clusters = clusters.filter(cluster => {
      const haystack = [
        cluster.title,
        cluster.cluster_key,
        ...(cluster.sources || []),
        ...(cluster.signals || []).map(signal => signal.label)
      ].filter(Boolean).join(' ').toLowerCase();
      return haystack.includes(wanted);
    });
  }
  clusters.sort((left, right) => (right.risk_score || 0) - (left.risk_score || 0) || left.id.localeCompare(right.id));
  const total = clusters.length;
  const limit = filters.limit || LIMITS.clusters;
  const truncated = total > limit;
  const selected = clusters.slice(0, limit).map(cluster => clusterSummaryView(cluster, graph));
  const allClusters = [...clusterMap.values()];
  return {
    generated_at: new Date().toISOString(),
    clusters: selected,
    total,
    truncated,
    filters: { ...filters },
    summary: {
      total: allClusters.length,
      cross_tool: allClusters.filter(cluster => cluster.cross_tool).length,
      same_tool: allClusters.filter(cluster => !cluster.cross_tool).length,
      findings_clustered: allClusters.reduce((sum, cluster) => sum + (cluster.finding_ids || []).length, 0),
      duplicate_groups: allClusters.reduce((sum, cluster) => sum + (cluster.duplicate_groups || []).length, 0)
    }
  };
}

module.exports = {
  SCHEMA_VERSION,
  SUPPORTED_BUNDLE_VERSIONS,
  ENTITY_TYPES,
  EDGE_TYPES,
  CORRELATION_IDENTIFIER_KINDS,
  IDENTIFIER_KINDS,
  LIMITS,
  RISK_WEIGHTS,
  RISK_BANDS,
  // validation
  validateBundle,
  formatValidationError,
  expectedCvssSeverity,
  validateFindingConsistency,
  validateBundleReferences,
  // normalization helpers
  normalizeIdentifier,
  normalizeIoc,
  extractIocEntries,
  extractTechniques,
  normalizeTechniqueId,
  hashId,
  // ids/hashes
  findingEntityId,
  assetEntityId,
  identifierEntityId,
  iocEntityId,
  techniqueEntityId,
  evidenceEntityId,
  edgeId,
  entityContentHash,
  edgeContentHash,
  // graph building
  emptyGraph,
  buildGraphFromBundle,
  linkRelatedEvidence,
  mergeGraphs,
  mergeEntity,
  mergeEdge,
  // risk + correlation
  calculateFindingRisk,
  riskBand,
  correlateGraph,
  clusterIncludesEntity,
  // read models
  summarizeGraph,
  buildGraphView,
  parseGraphQuery,
  buildEntityDetail,
  listClusters,
  parseClusterQuery,
  clusterSummaryView,
  clusterDetailView,
  availableFacets,
  toNodeView,
  findingSummary,
  toMap,
  toArray
};
