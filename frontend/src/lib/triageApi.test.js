import {
  EMPTY_TRIAGE_FORM,
  DEFAULT_FUZZY_THRESHOLD,
  GROUP_DEDUPE_MODES,
  UNASSIGN_VALUE,
  buildBulkTriageRequest,
  buildExportQuery,
  buildHandoffRequest,
  buildQueryString,
  buildSuppressionPatch,
  canEditAlerts,
  canManageSettings,
  canRetryHandoff,
  defaultExportFilename,
  defaultSuppressionInput,
  describeMetrics,
  groupQueryParams,
  handoffStatusLabel,
  isAlertSuppressed,
  pluralize,
  roleLabel,
  saveExportFile,
  summarizeTriageResult,
  toDateTimeLocal,
  userRoles
} from './triageApi';

const NOW = new Date(2026, 0, 10, 12, 0, 0);
const FUTURE = new Date(2026, 0, 11, 12, 0, 0);

describe('role helpers', () => {
  test('recognises editor and admin sessions but not viewers', () => {
    expect(canEditAlerts({ user: { role: 'viewer', roles: ['viewer'] } })).toBe(false);
    expect(canEditAlerts({ user: { role: 'editor', roles: ['editor'] } })).toBe(true);
    expect(canEditAlerts({ user: { role: 'Analyst', roles: '["editor"]' } })).toBe(true);
    expect(canEditAlerts({ user: { role: 'Admin' } })).toBe(true);
    expect(canEditAlerts({})).toBe(true);
  });

  test('normalises role aliases and labels the highest role', () => {
    expect(userRoles({ user: { roles: ['Analyst', 'viewer'] } })).toEqual(['editor', 'viewer']);
    expect(roleLabel({ user: { roles: ['viewer', 'admin'] } })).toBe('admin');
    expect(roleLabel({})).toBe('unknown');
    expect(canManageSettings({ user: { roles: ['editor'] } })).toBe(false);
    expect(canManageSettings({ user: { roles: ['admin'] } })).toBe(true);
  });
});

describe('query and export helpers', () => {
  test('skips empty values and encodes the rest', () => {
    expect(buildQueryString({ a: 0, b: false, c: '', d: null, e: 'x y' })).toBe('?a=0&b=false&e=x+y');
    expect(buildQueryString({})).toBe('');
  });

  test('builds export queries with format and filters', () => {
    expect(buildExportQuery({ format: 'csv', filters: { severity: 'Critical', source: '' }, limit: 50 }))
      .toBe('?format=csv&severity=Critical&limit=50');
    expect(defaultExportFilename('csv', new Date(2026, 11, 24))).toBe('threatdock-alerts-2026-12-24.csv');
    expect(defaultExportFilename('security-findings', new Date(2026, 11, 24))).toBe('threatdock-security-findings-2026-12-24.json');
  });

  test('builds deterministic and fuzzy group queries', () => {
    expect(GROUP_DEDUPE_MODES.map(mode => mode.value)).toEqual(['deterministic', 'fuzzy']);
    expect(groupQueryParams({ scope: 'active', include_singletons: false, min_size: 2, search: '' })).toEqual({
      scope: 'active',
      include_singletons: false,
      min_size: 2,
      search: ''
    });
    expect(groupQueryParams({ scope: 'all', include_singletons: true, min_size: 3, search: 'gateway', mode: 'fuzzy', threshold: 0.8 })).toEqual({
      scope: 'all',
      include_singletons: true,
      min_size: 3,
      search: 'gateway',
      mode: 'fuzzy',
      threshold: 0.8
    });
    expect(groupQueryParams({ mode: 'fuzzy', threshold: 5 }).threshold).toBe(0.95);
    expect(groupQueryParams({ mode: 'fuzzy', threshold: 0.1 }).threshold).toBe(0.5);
    expect(groupQueryParams({ mode: 'fuzzy' }).threshold).toBe(DEFAULT_FUZZY_THRESHOLD);
    expect(groupQueryParams({ mode: 'deterministic', threshold: 0.8 }).mode).toBeUndefined();
  });

  test('downloads an export through a blob link', () => {
    const originalCreate = URL.createObjectURL;
    const originalRevoke = URL.revokeObjectURL;
    const createObjectURL = jest.fn(() => 'blob:mock-url');
    const revokeObjectURL = jest.fn();
    URL.createObjectURL = createObjectURL;
    URL.revokeObjectURL = revokeObjectURL;
    const clickSpy = jest.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    try {
      const ok = saveExportFile({
        format: 'csv',
        text: 'id,title\n1,Test\n',
        data: null,
        filename: 'threatdock-alerts-2026-12-24.csv',
        contentType: 'text/csv'
      });
      expect(ok).toBe(true);
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(createObjectURL.mock.calls[0][0]).toBeInstanceOf(Blob);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock-url');
      expect(saveExportFile(null)).toBe(false);
    } finally {
      clickSpy.mockRestore();
      if (originalCreate) URL.createObjectURL = originalCreate; else delete URL.createObjectURL;
      if (originalRevoke) URL.revokeObjectURL = originalRevoke; else delete URL.revokeObjectURL;
    }
  });
});

describe('suppression helpers', () => {
  test('detects active suppression windows only', () => {
    expect(isAlertSuppressed({ suppressed_until: '2026-01-11T00:00:00Z' }, NOW)).toBe(true);
    expect(isAlertSuppressed({ suppressed_until: '2026-01-09T00:00:00Z' }, NOW)).toBe(false);
    expect(isAlertSuppressed({}, NOW)).toBe(false);
  });

  test('builds a PATCH body from a valid future window', () => {
    const result = buildSuppressionPatch({ until: toDateTimeLocal(FUTURE), reason: '  Known noisy feed  ', now: NOW });
    expect(result.valid).toBe(true);
    expect(result.payload).toEqual({ suppressed_until: FUTURE.toISOString(), suppressed_reason: 'Known noisy feed' });
  });

  test('rejects missing reason, past expiry and windows beyond 366 days', () => {
    expect(buildSuppressionPatch({ until: toDateTimeLocal(FUTURE), reason: '   ', now: NOW }).errors)
      .toContain('A suppression reason is required.');
    expect(buildSuppressionPatch({ until: toDateTimeLocal(new Date(2026, 0, 9, 12, 0)), reason: 'old', now: NOW }).errors)
      .toContain('Suppression expiry must be in the future.');
    const tooFar = new Date(2027, 2, 1, 12, 0);
    expect(buildSuppressionPatch({ until: toDateTimeLocal(tooFar), reason: 'far', now: NOW }).errors)
      .toContain('Suppression expiry must be within 366 days.');
    expect(buildSuppressionPatch({ until: toDateTimeLocal(FUTURE), reason: 'x'.repeat(501), now: NOW }).valid).toBe(false);
  });

  test('default suppression window is a future datetime-local value', () => {
    expect(defaultSuppressionInput(24, NOW)).toBe(toDateTimeLocal(FUTURE));
    expect(toDateTimeLocal(null)).toBe('');
  });
});

describe('bulk triage request builder', () => {
  test('applies selected alerts and every triage field', () => {
    const built = buildBulkTriageRequest(
      {
        ...EMPTY_TRIAGE_FORM,
        status: 'In Progress',
        priority: 'P1',
        assignee: 'alice',
        tags: 'cve-match, production',
        case_summary: '  Escalated  ',
        attack_phase: 'Initial Access',
        suppressionMode: 'set',
        suppressed_until: toDateTimeLocal(FUTURE),
        suppressed_reason: 'noise'
      },
      { alertIds: [1, 2] },
      NOW
    );
    expect(built.valid).toBe(true);
    expect(built.payload).toEqual({
      alert_ids: [1, 2],
      status: 'In Progress',
      priority: 'P1',
      assignee: 'alice',
      tags: ['cve-match', 'production'],
      case_summary: 'Escalated',
      attack_phase: 'Initial Access',
      suppressed_until: FUTURE.toISOString(),
      suppressed_reason: 'noise'
    });
  });

  test('targets a duplicate cluster with group_key', () => {
    const built = buildBulkTriageRequest({ ...EMPTY_TRIAGE_FORM, priority: 'P2' }, { groupKey: 'cve:CVE-2026-1111' }, NOW);
    expect(built.valid).toBe(true);
    expect(built.payload).toEqual({ group_key: 'cve:CVE-2026-1111', priority: 'P2' });
  });

  test('supports unassign, clearing SLA and clearing suppression', () => {
    const unassign = buildBulkTriageRequest(
      { ...EMPTY_TRIAGE_FORM, assignee: UNASSIGN_VALUE, clearSla: true, sla_due: '2026-02-01', suppressionMode: 'clear' },
      { alertIds: [7] },
      NOW
    );
    expect(unassign.payload).toEqual({ alert_ids: [7], assignee: null, sla_due: null, suppress: false });
  });

  test('rejects missing targets, empty changes and oversized selections', () => {
    expect(buildBulkTriageRequest({ ...EMPTY_TRIAGE_FORM, priority: 'P1' }, null, NOW).errors)
      .toContain('Select at least one alert or a duplicate cluster.');
    expect(buildBulkTriageRequest({ ...EMPTY_TRIAGE_FORM }, { alertIds: [1] }, NOW).errors)
      .toContain('Choose at least one triage change to apply.');
    const many = Array.from({ length: 501 }, (_, index) => index + 1);
    expect(buildBulkTriageRequest({ ...EMPTY_TRIAGE_FORM, priority: 'P1' }, { alertIds: many }, NOW).errors)
      .toContain('Bulk triage supports at most 500 alerts at once.');
  });

  test('rejects a suppression window combined with a terminal status', () => {
    const built = buildBulkTriageRequest(
      {
        ...EMPTY_TRIAGE_FORM,
        status: 'Resolved',
        suppressionMode: 'set',
        suppressed_until: toDateTimeLocal(FUTURE),
        suppressed_reason: 'noise'
      },
      { alertIds: [1] },
      NOW
    );
    expect(built.valid).toBe(false);
    expect(built.errors.join(' ')).toMatch(/terminal status clears suppression/);
  });
});

describe('handoff request builder', () => {
  test('builds alert_ids, group_key and filter selections', () => {
    expect(buildHandoffRequest({ mode: 'ids', alertIds: [3, 4] }, { destination: 'golekthreat', case_title: ' Case ', notes: ' note ' }))
      .toEqual({
        valid: true,
        errors: [],
        payload: { destination: 'golekthreat', case_title: 'Case', notes: 'note', alert_ids: [3, 4] }
      });
    expect(buildHandoffRequest({ mode: 'group', groupKey: 'cve:CVE-2026-1111' }, { destination: 'forensis' }).payload)
      .toEqual({ destination: 'forensis', group_key: 'cve:CVE-2026-1111' });
    const filters = buildHandoffRequest(
      { mode: 'filters' },
      { destination: 'generic', limit: '25', filters: { status: 'Active', severity: '', source: 'NVD', suppressed: 'false' } }
    );
    expect(filters.payload).toEqual({
      destination: 'generic',
      filters: { status: 'Active', source: 'NVD', suppressed: 'false' },
      limit: 25
    });
  });

  test('validates targets, limits and field lengths', () => {
    expect(buildHandoffRequest({ mode: 'ids', alertIds: [] }, {}).errors).toContain('Select at least one alert to hand off.');
    expect(buildHandoffRequest({ mode: 'group', groupKey: '' }, {}).errors).toContain('Choose a duplicate cluster to hand off.');
    expect(buildHandoffRequest({ mode: 'filters' }, { limit: 0, filters: {} }).errors.join(' ')).toMatch(/Limit must be an integer/);
    expect(buildHandoffRequest({ mode: 'filters' }, { limit: 501, filters: {} }).valid).toBe(false);
    expect(buildHandoffRequest({ mode: 'filters' }, { limit: 10, filters: {}, case_title: 'x'.repeat(201) }).valid).toBe(false);
    expect(buildHandoffRequest({ mode: 'filters' }, { limit: 10, filters: {}, notes: 'x'.repeat(2001) }).valid).toBe(false);
  });
});

describe('result presentation helpers', () => {
  test('labels handoff delivery states', () => {
    expect(handoffStatusLabel('delivered')).toBe('Delivered');
    expect(handoffStatusLabel('failed')).toBe('Delivery failed');
    expect(handoffStatusLabel('recorded', 'not_configured')).toBe('Recorded — webhook not configured');
    expect(handoffStatusLabel('recorded', 'pending')).toBe('Recorded');
  });

  test('everything except an already-delivered handoff is retryable', () => {
    expect(canRetryHandoff({ status: 'failed', delivery_status: 'failed' })).toBe(true);
    expect(canRetryHandoff({ status: 'delivered', delivery_status: 'delivered' })).toBe(false);
    expect(canRetryHandoff({ status: 'recorded', delivery_status: 'not_configured' })).toBe(true);
    expect(canRetryHandoff(null)).toBe(false);
  });

  test('summarises triage results and fatigue metrics', () => {
    expect(summarizeTriageResult({ updated: 2, skipped: [{ id: 9, reason: 'not_found' }] }))
      .toBe('Triage applied to 2 alerts. 1 alert skipped (not found in this tenant).');
    expect(pluralize(1, 'alert')).toBe('1 alert');
    const metrics = describeMetrics({
      totals: { actionable: 5, suppressed: 2, unassigned_actionable: 1, sla_overdue: 3, sla_due_soon: 0 },
      oldest_actionable_days: 12
    });
    expect(metrics.map(item => item.key)).toEqual(['actionable', 'suppressed', 'unassigned', 'sla_overdue', 'sla_due_soon', 'oldest']);
    expect(metrics[5].value).toBe('12d');
    expect(describeMetrics({ totals: { actionable: 0, suppressed: 0, unassigned_actionable: 0, sla_overdue: 0, sla_due_soon: 0 }, oldest_actionable_days: null })[5].value).toBe('—');
    expect(describeMetrics(null)).toEqual([]);
  });
});
