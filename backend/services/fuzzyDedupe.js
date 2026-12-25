/**
 * Fuzzy duplicate clustering for alerts.
 *
 * The deterministic grouper in services/triage.js clusters alerts by CVE, GHSA
 * or exact normalised title. Paraphrased headlines (for example a news article
 * and a vendor advisory describing the same incident without an identifier)
 * stay separate there. This module adds an opt-in fuzzy mode:
 *
 * - CVE and GHSA clusters remain deterministic and are never merged with each
 *   other or with title-only alerts.
 * - Title-only alerts are compared pairwise with a token-overlap + character
 *   trigram score; pairs at or above the threshold are merged with union-find.
 * - Clusters are deterministic for a given input order and threshold, and get
 *   a group key of the form `fuzzy:<threshold-percent>:<digest>` that can be
 *   passed back to /api/alerts/triage and /api/alerts/handoff.
 *
 * See docs/ALERT_TRIAGE_HANDOFF.md (fuzzy dedupe section) for the contract.
 */
const crypto = require('crypto');
const triage = require('./triage');

const DEFAULT_THRESHOLD = 0.78;
const MIN_THRESHOLD = 0.5;
const MAX_THRESHOLD = 0.95;
const ALL_PAIRS_LIMIT = 400;
const MAX_POSTING_LIST = 120;
const MAX_COMPARISONS = 500000;
const MAX_ANCHOR_POSTING = 400;

const SEVERITY_ORDER = { Critical: 4, High: 3, Medium: 2, Low: 1, Unknown: 0 };
const PRIORITY_ORDER = { P1: 4, P2: 3, P3: 2, P4: 1 };

// Grammar, editorial and generic advisory words that carry no identifying
// information. Technical words (product, component, vulnerability class) stay.
const STOPWORDS = new Set([
  'the', 'a', 'an', 'and', 'or', 'of', 'in', 'on', 'for', 'to', 'with', 'from', 'by',
  'at', 'as', 'is', 'are', 'was', 'were', 'be', 'been', 'being', 'this', 'that',
  'these', 'those', 'it', 'its', 'has', 'have', 'had', 'will', 'would', 'can',
  'could', 'may', 'might', 'should', 'not', 'no', 'new', 'update', 'updated',
  'updates', 'advisory', 'advisories', 'vulnerability', 'vulnerabilities', 'vuln',
  'vulns', 'flaw', 'flaws', 'issue', 'issues', 'bug', 'bugs', 'security', 'critical',
  'high', 'medium', 'low', 'severity', 'alert', 'alerts', 'report', 'reports',
  'reported', 'news', 'story', 'article', 'week', 'today', 'patch', 'patches',
  'patched', 'available', 'allows', 'allow', 'lets', 'let', 'attack', 'attacks',
  'attacker', 'attackers', 'exploit', 'exploits', 'exploited', 'exploitation',
  'remote', 'code', 'execution', 'about', 'somewhere', 'incident', 'take', 'takes',
  'taken', 'over', 'under', 'via', 'after', 'before', 'amid',
  'against', 'while', 'when', 'where', 'who', 'what', 'how', 'why', 'also', 'more',
  'most', 'than', 'then', 'into', 'onto', 'per', 'versus', 'using', 'used', 'use',
  'make', 'makes', 'made', 'get', 'gets', 'got', 'one', 'two', 'three', 'first',
  'last', 'latest', 'recent', 'recently', 'major', 'minor', 'serious', 'severe',
  'dangerous', 'important', 'urgent', 'actively', 'active'
]);

function clampThreshold(value, fallback = DEFAULT_THRESHOLD) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return fallback;
  return Math.min(MAX_THRESHOLD, Math.max(MIN_THRESHOLD, Math.round(numeric * 100) / 100));
}

function normalizeTitle(title) {
  // Identifier tokens (CVE/GHSA/RHSA) are handled by the deterministic grouper;
  // stripping them here keeps title similarity focused on the prose and stops
  // a CVE id from inflating the token set it is compared against.
  const stripped = String(title || '')
    .replace(/\b(?:cve-\d{4}-\d{4,}|ghsa-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|rhsa-\d{4}:\d+)\b/gi, ' ');
  return stripped.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function stemToken(token) {
  let stem = token;
  if (stem.length > 4 && stem.endsWith('ies')) return `${stem.slice(0, -3)}y`;
  if (stem.length > 5 && stem.endsWith('ing')) return stem.slice(0, -3);
  if (stem.length > 4 && stem.endsWith('ed')) return stem.slice(0, -2);
  if (stem.length > 4 && stem.endsWith('es')) return stem.slice(0, -2);
  if (stem.length > 3 && stem.endsWith('s') && !stem.endsWith('ss')) return stem.slice(0, -1);
  return stem;
}

function tokenizeTitle(title) {
  const normalized = normalizeTitle(title);
  if (!normalized) return [];
  const tokens = [];
  for (const token of normalized.split(' ')) {
    const stem = stemToken(token);
    if (stem.length < 2 || STOPWORDS.has(stem)) continue;
    if (!tokens.includes(stem)) tokens.push(stem);
  }
  return tokens;
}

function trigramSet(compact) {
  const grams = new Set();
  if (compact.length < 4) return grams;
  for (let index = 0; index <= compact.length - 3; index += 1) {
    grams.add(compact.slice(index, index + 3));
  }
  return grams;
}

function buildProfile(alert) {
  const normalized = normalizeTitle(alert && alert.title);
  const tokenList = tokenizeTitle(alert && alert.title);
  return {
    normalized,
    compact: normalized.replace(/ /g, ''),
    tokens: new Set(tokenList),
    tokenList,
    trigrams: trigramSet(normalized.replace(/ /g, ''))
  };
}

function trigramDice(left, right) {
  if (left.size === 0 || right.size === 0) return 0;
  let shared = 0;
  for (const gram of left) if (right.has(gram)) shared += 1;
  return (2 * shared) / (left.size + right.size);
}

function profileSimilarity(left, right) {
  if (!left.normalized || !right.normalized) {
    return { score: 0, exact: false, overlap: 0, trigram: 0, shared: 0 };
  }
  if (left.normalized === right.normalized) {
    return { score: 1, exact: true, overlap: 1, trigram: 1, shared: left.tokens.size };
  }
  // Titles with fewer than two meaningful tokens are too generic to merge
  // unless they are exactly equal.
  if (left.tokens.size < 2 || right.tokens.size < 2) {
    return { score: 0, exact: false, overlap: 0, trigram: 0, shared: 0 };
  }
  let shared = 0;
  for (const token of left.tokens) if (right.tokens.has(token)) shared += 1;
  if (shared === 0) {
    return { score: 0, exact: false, overlap: 0, trigram: 0, shared: 0 };
  }
  const overlap = shared / Math.min(left.tokens.size, right.tokens.size);
  const trigram = trigramDice(left.trigrams, right.trigrams);
  // Weight token containment heavily so additive context ("... actively
  // exploited") still matches, while requiring a high share of the shorter
  // title's meaningful tokens so different products/entities stay separate.
  const score = overlap * (0.75 + 0.25 * trigram);
  return { score: Math.min(1, score), exact: false, overlap, trigram, shared };
}

/** Similarity score between two alert titles (0..1). */
function titleSimilarity(leftTitle, rightTitle) {
  return profileSimilarity(buildProfile({ title: leftTitle }), buildProfile({ title: rightTitle }));
}

function createUnionFind(size) {
  const parent = Array.from({ length: size }, (_, index) => index);
  const rank = new Array(size).fill(0);
  const find = (item) => {
    let current = item;
    while (parent[current] !== current) {
      parent[current] = parent[parent[current]];
      current = parent[current];
    }
    return current;
  };
  const union = (left, right) => {
    const rootLeft = find(left);
    const rootRight = find(right);
    if (rootLeft === rootRight) return false;
    if (rank[rootLeft] < rank[rootRight]) parent[rootLeft] = rootRight;
    else if (rank[rootLeft] > rank[rootRight]) parent[rootRight] = rootLeft;
    else {
      parent[rootRight] = rootLeft;
      rank[rootLeft] += 1;
    }
    return true;
  };
  return { find, union };
}

function collectCandidatePairs(weakIndices, profiles, normalizedMap) {
  const pairs = new Map();
  const addPair = (left, right) => {
    if (left === right) return;
    const a = Math.min(left, right);
    const b = Math.max(left, right);
    pairs.set(`${a}:${b}`, [a, b]);
  };

  // Exact normalised titles always get compared (even when the token list is
  // too short for the blocked pass).
  for (const indices of normalizedMap.values()) {
    for (let x = 0; x < indices.length; x += 1) {
      for (let y = x + 1; y < indices.length; y += 1) addPair(indices[x], indices[y]);
    }
  }

  if (weakIndices.length <= ALL_PAIRS_LIMIT) {
    for (let x = 0; x < weakIndices.length; x += 1) {
      for (let y = x + 1; y < weakIndices.length; y += 1) addPair(weakIndices[x], weakIndices[y]);
    }
    return { pairs: [...pairs.values()], blocked: false, limitReached: false };
  }

  const inverted = new Map();
  for (const index of weakIndices) {
    for (const token of profiles.get(index).tokenList) {
      if (!inverted.has(token)) inverted.set(token, []);
      inverted.get(token).push(index);
    }
  }
  for (const posting of inverted.values()) {
    if (posting.length > MAX_POSTING_LIST) continue;
    for (let x = 0; x < posting.length; x += 1) {
      for (let y = x + 1; y < posting.length; y += 1) addPair(posting[x], posting[y]);
    }
  }
  let list = [...pairs.values()];
  let limitReached = false;
  if (list.length > MAX_COMPARISONS) {
    list = list.slice(0, MAX_COMPARISONS);
    limitReached = true;
  }
  list.sort((left, right) => left[0] - right[0] || left[1] - right[1]);
  return { pairs: list, blocked: true, limitReached };
}

function groupKeyFor(threshold, memberKeys) {
  const digest = crypto.createHash('sha256')
    .update([...memberKeys].sort().join('|'))
    .digest('hex')
    .slice(0, 16);
  return `fuzzy:${Math.round(threshold * 100)}:${digest}`;
}

function compactAlert(alert, now) {
  return {
    id: alert.id,
    source: alert.source || null,
    external_id: alert.externalId ?? null,
    title: alert.title || null,
    severity: triage.alertSeverity(alert),
    status: triage.canonicalAlertStatus(alert.status) || alert.status || 'Open',
    priority: triage.canonicalPriority(alert.priority) || alert.priority || null,
    assignee: alert.assignee || null,
    date: alert.date || null,
    suppressed: triage.isSuppressed(alert, now)
  };
}

/**
 * Cluster alerts with deterministic strong keys and fuzzy title matching.
 *
 * options.scope: 'active' (default) or 'all'.
 * options.includeSingletons: include unclustered alerts as size-1 groups.
 * options.minSize: minimum cluster size when singletons are excluded (2..50).
 * options.threshold: 0.5..0.95, default 0.78.
 * options.now: reference time for suppression state.
 */
function buildFuzzyGroups(alerts, options = {}) {
  const list = Array.isArray(alerts) ? alerts : [];
  const scope = options.scope === 'all' ? 'all' : 'active';
  const includeSingletons = Boolean(options.includeSingletons);
  const minSize = Math.min(50, Math.max(2, Number.parseInt(options.minSize, 10) || 2));
  const threshold = clampThreshold(options.threshold);
  const now = options.now instanceof Date ? options.now : triage.toDate(options.now) || new Date();

  const scoped = scope === 'all' ? list : list.filter(alert => {
    const raw = alert && alert.status;
    if (raw === undefined || raw === null || raw === '') return true;
    return triage.ACTIVE_STATUSES.includes(triage.canonicalAlertStatus(raw));
  });

  const keys = scoped.map(alert => triage.dedupeKeyFor(alert));
  const unionFind = createUnionFind(scoped.length);

  // 1. Deterministic strong keys (CVE, GHSA) and exact-title keys from the
  //    existing grouper are merged first.
  const strongMap = new Map();
  const weakMap = new Map();
  const weakIndices = [];
  for (let index = 0; index < scoped.length; index += 1) {
    const key = keys[index];
    if (key.kind === 'cve' || key.kind === 'ghsa') {
      if (strongMap.has(key.key)) {
        const group = strongMap.get(key.key);
        unionFind.union(group[0], index);
        group.push(index);
      } else {
        strongMap.set(key.key, [index]);
      }
    } else {
      weakIndices.push(index);
      if (key.kind === 'title') {
        if (weakMap.has(key.key)) unionFind.union(weakMap.get(key.key), index);
        else weakMap.set(key.key, index);
      }
    }
  }

  // 2. Fuzzy matching among title-only alerts (never across CVE/GHSA groups).
  const profiles = new Map();
  const profileFor = (index) => {
    if (!profiles.has(index)) profiles.set(index, buildProfile(scoped[index]));
    return profiles.get(index);
  };
  for (const index of weakIndices) profileFor(index);
  const normalizedMap = new Map();
  for (const index of weakIndices) {
    const normalized = profileFor(index).normalized;
    if (!normalized) continue;
    if (!normalizedMap.has(normalized)) normalizedMap.set(normalized, []);
    normalizedMap.get(normalized).push(index);
  }
  const candidateResult = collectCandidatePairs(weakIndices, profiles, normalizedMap);
  let comparisons = 0;
  let mergedPairs = 0;
  for (const [left, right] of candidateResult.pairs) {
    comparisons += 1;
    const similarity = profileSimilarity(profileFor(left), profileFor(right));
    if (similarity.score >= threshold) {
      if (unionFind.union(left, right)) mergedPairs += 1;
    }
  }

  // 3. Attach weak title clusters to a matching CVE/GHSA anchor when the
  //    similarity clears the threshold. A weak component attaches to at most
  //    one strong key, and strong keys are never merged with each other.
  const strongKeysList = [...strongMap.keys()];
  const bruteForceAnchors = scoped.length <= 500;
  const strongTokenIndex = new Map();
  if (!bruteForceAnchors) {
    for (const [strongKey, indices] of strongMap.entries()) {
      for (const index of indices) {
        for (const token of profileFor(index).tokenList) {
          if (!strongTokenIndex.has(token)) strongTokenIndex.set(token, new Set());
          strongTokenIndex.get(token).add(strongKey);
        }
      }
    }
  }
  const weakComponents = new Map();
  for (const index of weakIndices) {
    const root = unionFind.find(index);
    if (!weakComponents.has(root)) weakComponents.set(root, []);
    weakComponents.get(root).push(index);
  }
  let attachedAlerts = 0;
  let anchorComparisons = 0;
  for (const members of weakComponents.values()) {
    let candidateKeys;
    if (bruteForceAnchors) {
      candidateKeys = strongKeysList;
    } else {
      const candidates = new Set();
      for (const index of members) {
        for (const token of profileFor(index).tokenList) {
          const posting = strongTokenIndex.get(token);
          if (!posting || posting.size > MAX_ANCHOR_POSTING) continue;
          for (const key of posting) candidates.add(key);
        }
      }
      candidateKeys = [...candidates];
    }
    let best = null;
    for (const strongKey of candidateKeys) {
      const strongMembers = strongMap.get(strongKey);
      let score = 0;
      for (const weakIndex of members) {
        for (const strongIndex of strongMembers) {
          anchorComparisons += 1;
          const similarity = profileSimilarity(profileFor(weakIndex), profileFor(strongIndex));
          if (similarity.score > score) score = similarity.score;
        }
      }
      if (score >= threshold && (
        !best || score > best.score || (score === best.score && strongKey < best.key)
      )) {
        best = { key: strongKey, score, members: strongMembers };
      }
    }
    if (best) {
      for (const index of members) unionFind.union(index, best.members[0]);
      attachedAlerts += members.length;
    }
  }

  // 4. Build groups from connected components, preserving input order for
  //    alert_ids and the member list.
  const components = new Map();
  for (let index = 0; index < scoped.length; index += 1) {
    const root = unionFind.find(index);
    if (!components.has(root)) components.set(root, []);
    components.get(root).push(index);
  }

  const allGroups = [];
  for (const memberIndices of components.values()) {
    const members = memberIndices.map(index => scoped[index]);
    const memberKeys = memberIndices.map(index => keys[index]);
    const strongKey = memberKeys.find(key => key.kind === 'cve' || key.kind === 'ghsa') || null;
    const allStrong = Boolean(strongKey) && memberKeys.every(key => (
      key.key === strongKey.key && key.kind === strongKey.kind
    ));
    const deterministicKeys = memberKeys.map(key => key.key);

    let groupKey;
    let kind;
    let label;
    let anchor = null;
    if (strongKey && allStrong) {
      groupKey = strongKey.key;
      kind = strongKey.kind;
      label = strongKey.label;
    } else if (strongKey) {
      // Mixed cluster: a deterministic CVE/GHSA group plus paraphrased alerts.
      // The fuzzy key ensures resolving it by group_key uses the same full
      // member set instead of the smaller deterministic group.
      groupKey = groupKeyFor(threshold, deterministicKeys);
      kind = 'fuzzy';
      label = strongKey.label;
      anchor = { kind: strongKey.kind, key: strongKey.key };
    } else {
      const allSameTitleKey = memberKeys.every(key => key.kind === 'title')
        && new Set(deterministicKeys).size === 1;
      if (members.length === 1) {
        groupKey = keys[memberIndices[0]].key;
        kind = keys[memberIndices[0]].kind;
        label = keys[memberIndices[0]].label;
      } else if (allSameTitleKey) {
        groupKey = deterministicKeys[0];
        kind = 'title';
        label = memberKeys[0].label;
      } else {
        groupKey = groupKeyFor(threshold, deterministicKeys);
        kind = 'fuzzy';
        // Representative: highest severity, then earliest id, then input order.
        const representative = members
          .map((alert, position) => ({ alert, position }))
          .sort((left, right) => (
            (SEVERITY_ORDER[triage.alertSeverity(right.alert)] || 0) - (SEVERITY_ORDER[triage.alertSeverity(left.alert)] || 0)
            || Number(left.alert.id ?? 0) - Number(right.alert.id ?? 0)
            || left.position - right.position
          ))[0].alert;
        label = String(representative.title || `Alert ${representative.id ?? 'unknown'}`).trim();
      }
    }

    const sources = new Set();
    const statuses = {};
    const assignees = new Set();
    let suppressed = 0;
    let severity = 'Unknown';
    let priority = null;
    let oldest = null;
    let latest = null;
    for (const alert of members) {
      if (alert.source) sources.add(String(alert.source));
      const status = triage.canonicalAlertStatus(alert.status) || 'Open';
      statuses[status] = (statuses[status] || 0) + 1;
      if (alert.assignee && String(alert.assignee).trim()) assignees.add(String(alert.assignee).trim());
      if (triage.isSuppressed(alert, now)) suppressed += 1;
      const alertSeverity = triage.alertSeverity(alert);
      if ((SEVERITY_ORDER[alertSeverity] || 0) > (SEVERITY_ORDER[severity] || 0)) severity = alertSeverity;
      const canonicalPriority = triage.canonicalPriority(alert.priority);
      if (canonicalPriority && (!priority || PRIORITY_ORDER[canonicalPriority] > PRIORITY_ORDER[priority])) {
        priority = canonicalPriority;
      }
      const date = triage.toDate(alert.date) || triage.toDate(alert.updated_at);
      if (date) {
        if (!oldest || date < oldest) oldest = date;
        if (!latest || date > latest) latest = date;
      }
    }

    allGroups.push({
      group_key: groupKey,
      kind,
      title: String(label || groupKey).slice(0, 512),
      size: members.length,
      active: members.filter(alert => {
        const raw = alert.status;
        if (raw === undefined || raw === null || raw === '') return true;
        return triage.ACTIVE_STATUSES.includes(triage.canonicalAlertStatus(raw));
      }).length,
      suppressed,
      severity,
      priority,
      assignee: assignees.size === 1 ? [...assignees][0] : null,
      sources: [...sources].sort(),
      statuses,
      oldest_date: oldest ? oldest.toISOString() : null,
      latest_date: latest ? latest.toISOString() : null,
      alert_ids: members.map(alert => alert.id),
      alerts: members.map(alert => compactAlert(alert, now))
    });
    if (anchor) allGroups[allGroups.length - 1].anchor = anchor;
  }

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
      truncated: Boolean(options.truncated),
      mode: 'fuzzy',
      threshold: Number(threshold.toFixed(2)),
      comparisons,
      merged_pairs: mergedPairs,
      attached_alerts: attachedAlerts,
      anchor_comparisons: anchorComparisons,
      blocked: candidateResult.blocked,
      comparison_limit_reached: candidateResult.limitReached
    }
  };
}

function parseFuzzyGroupKey(groupKey) {
  const match = /^fuzzy:(\d{2}):([0-9a-f]{16})$/.exec(String(groupKey || '').trim());
  if (!match) return null;
  const threshold = Number.parseInt(match[1], 10) / 100;
  if (!Number.isFinite(threshold) || threshold < MIN_THRESHOLD || threshold > MAX_THRESHOLD) return null;
  return { threshold, digest: match[2], groupKey: String(groupKey).trim() };
}

/** Resolve a `fuzzy:<pct>:<digest>` group key against active alerts. */
function resolveFuzzyGroup(alerts, groupKey, options = {}) {
  const parsed = parseFuzzyGroupKey(groupKey);
  if (!parsed) return null;
  const result = buildFuzzyGroups(alerts, {
    scope: options.scope || 'active',
    includeSingletons: true,
    threshold: parsed.threshold,
    truncated: Boolean(options.truncated),
    now: options.now
  });
  return result.groups.find(group => group.group_key === parsed.groupKey) || null;
}

module.exports = {
  DEFAULT_THRESHOLD,
  MIN_THRESHOLD,
  MAX_THRESHOLD,
  STOPWORDS,
  clampThreshold,
  normalizeTitle,
  tokenizeTitle,
  stemToken,
  buildProfile,
  profileSimilarity,
  titleSimilarity,
  buildFuzzyGroups,
  parseFuzzyGroupKey,
  resolveFuzzyGroup
};
