import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import TriagePage from './TriagePage';
import { saveExportFile } from '../../lib/triageApi';

jest.mock('../../lib/triageApi', () => {
  const actual = jest.requireActual('../../lib/triageApi');
  return { ...actual, saveExportFile: jest.fn(() => true) };
});

const EDITOR = { token: 'editor-token', user: { name: 'Editor', role: 'editor', roles: ['editor'] } };
const VIEWER = { token: 'viewer-token', user: { name: 'Viewer', role: 'viewer', roles: ['viewer'] } };

const ALERT_ONE = {
  id: 1,
  source: 'NVD',
  externalId: 'CVE-2026-1111',
  title: 'Critical remote execution vulnerability',
  severity: 'Critical',
  status: 'Open',
  priority: 'P1',
  assignee: 'alice',
  date: '2026-12-20T00:00:00Z',
  suppressed_until: null,
  suppressed_reason: null
};

const ALERT_TWO = {
  id: 2,
  source: 'GitHub',
  externalId: 'GHSA-xxxx-yyyy-zzzz',
  title: 'High severity dependency issue',
  severity: 'High',
  status: 'In Progress',
  priority: 'P2',
  assignee: null,
  date: '2026-12-19T00:00:00Z',
  suppressed_until: null,
  suppressed_reason: null
};

const FATIGUE = {
  generated_at: '2026-12-24T12:00:00Z',
  analyzed: 12,
  truncated: false,
  totals: {
    alerts: 12,
    active: 7,
    actionable: 5,
    suppressed: 2,
    unassigned_actionable: 1,
    sla_overdue: 3,
    sla_due_soon: 1,
    resolved: 3,
    false_positive: 1,
    accepted_risk: 0,
    other_status: 0
  },
  actionable_by_severity: { critical: 2, high: 1, medium: 1, low: 1, unknown: 0 },
  actionable_by_priority: { P1: 2, P2: 1, P3: 1, P4: 0, unset: 1 },
  aging: { '0_24h': 1, '1_7d': 2, '7_30d': 1, '30d_plus': 1, unknown: 0 },
  oldest_actionable_days: 34,
  top_sources: [{ source: 'NVD', total: 5, active: 3, actionable: 2, suppressed: 1 }],
  top_assignees: [{ assignee: 'alice', actionable: 2 }]
};

const GROUPS = {
  groups: [
    {
      group_key: 'cve:CVE-2026-1111',
      kind: 'cve',
      title: 'CVE-2026-1111',
      size: 2,
      active: 2,
      suppressed: 0,
      severity: 'Critical',
      priority: 'P1',
      assignee: null,
      sources: ['GitHub', 'NVD'],
      statuses: { Open: 1, 'In Progress': 1 },
      oldest_date: '2026-12-19T00:00:00Z',
      latest_date: '2026-12-20T00:00:00Z',
      alert_ids: [1, 2],
      alerts: [
        { id: 1, source: 'NVD', severity: 'Critical', status: 'Open', assignee: 'alice', title: ALERT_ONE.title, suppressed: false },
        { id: 2, source: 'GitHub', severity: 'High', status: 'In Progress', assignee: null, title: ALERT_TWO.title, suppressed: false }
      ]
    }
  ],
  summary: {
    analyzed: 2,
    scope: 'active',
    min_size: 2,
    include_singletons: false,
    groups: 1,
    clustered_alerts: 2,
    singleton_alerts: 0,
    truncated: false
  }
};

function jsonResponse(data, status = 200, headers = {}) {
  const normalized = {};
  Object.entries(headers).forEach(([key, value]) => { normalized[key.toLowerCase()] = value; });
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name) => normalized[String(name).toLowerCase()] ?? null },
    json: async () => data,
    text: async () => (typeof data === 'string' ? data : JSON.stringify(data))
  });
}

function baseFetch(overrides = {}) {
  return jest.fn((url, options = {}) => {
    const method = options.method || 'GET';
    const key = `${method} ${url}`;
    if (overrides[key]) return overrides[key](url, options);
    if (url.startsWith('/api/alerts/fatigue')) return jsonResponse(FATIGUE);
    if (url === '/api/users/list/simple') return jsonResponse(['alice', 'bob']);
    if (url.startsWith('/api/alerts/groups')) return jsonResponse(GROUPS);
    if (url.startsWith('/api/alerts/handoffs')) return jsonResponse([]);
    if (url.startsWith('/api/alerts/export')) {
      return jsonResponse('id,title\n1,Test\n', 200, {
        'X-ThreatDock-Export-Count': '3',
        'X-ThreatDock-Export-Truncated': 'true',
        'Content-Disposition': 'attachment; filename="threatdock-alerts-2026-12-24.csv"',
        'Content-Type': 'text/csv; charset=utf-8'
      });
    }
    if (url.startsWith('/api/alerts?') || url === '/api/alerts') {
      return jsonResponse({ data: [ALERT_ONE, ALERT_TWO], total: 2, page: 1, limit: 100 });
    }
    throw new Error(`Unexpected request: ${method} ${url}`);
  });
}

describe('TriagePage', () => {
  test('shows fatigue metrics and triages selected alerts in bulk', async () => {
    const user = userEvent.setup();
    const fetchMock = baseFetch({
      'POST /api/alerts/triage': () => jsonResponse({
        updated: 1,
        skipped: [],
        alerts: [{ ...ALERT_ONE, status: 'In Progress', priority: 'P1', assignee: 'alice' }]
      })
    });
    global.fetch = fetchMock;

    render(<TriagePage authData={EDITOR} />);

    const actionableCard = (await screen.findByText('Actionable backlog')).closest('.metric-card');
    expect(within(actionableCard).getByText('5')).toBeInTheDocument();
    expect(screen.getByText('Actionable by severity')).toBeInTheDocument();
    expect(screen.getByText('Noisiest sources')).toBeInTheDocument();
    expect(await screen.findByText('Critical remote execution vulnerability')).toBeInTheDocument();

    await user.click(screen.getByLabelText('Select alert Critical remote execution vulnerability'));
    expect(screen.getByText(/1 selected\./)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Set status'), 'In Progress');
    await user.selectOptions(screen.getByLabelText('Set priority'), 'P1');
    await user.selectOptions(screen.getByLabelText('Assign to'), 'alice');
    await user.type(screen.getByLabelText('Set tags'), 'cve-match, urgent');
    await user.selectOptions(screen.getByLabelText('Action'), 'set');
    await user.type(screen.getByLabelText('Reason (required)'), 'Known noisy feed');
    await user.click(screen.getByRole('button', { name: 'Apply triage' }));

    expect(await screen.findByText('Triage applied to 1 alert.')).toBeInTheDocument();
    const triageCall = fetchMock.mock.calls.find(([url, options]) => url === '/api/alerts/triage' && options.method === 'POST');
    const body = JSON.parse(triageCall[1].body);
    expect(body).toMatchObject({
      alert_ids: [1],
      status: 'In Progress',
      priority: 'P1',
      assignee: 'alice',
      tags: ['cve-match', 'urgent'],
      suppressed_reason: 'Known noisy feed'
    });
    expect(new Date(body.suppressed_until).getTime()).toBeGreaterThan(Date.now());
    await waitFor(() => {
      expect(fetchMock.mock.calls.filter(([url]) => url.startsWith('/api/alerts?page=')).length).toBeGreaterThanOrEqual(2);
    });
    expect(screen.queryByText(/1 selected\./)).not.toBeInTheDocument();
  });

  test('triages a duplicate cluster using group_key', async () => {
    const user = userEvent.setup();
    const fetchMock = baseFetch({
      'POST /api/alerts/triage': () => jsonResponse({ updated: 2, skipped: [], alerts: [ALERT_ONE, ALERT_TWO] })
    });
    global.fetch = fetchMock;

    render(<TriagePage authData={EDITOR} />);
    await screen.findByText('Critical remote execution vulnerability');

    await user.click(screen.getByRole('tab', { name: 'Duplicate Clusters' }));
    expect(await screen.findByText('CVE-2026-1111')).toBeInTheDocument();
    expect(screen.getByText('cve:CVE-2026-1111')).toBeInTheDocument();
    expect(screen.getByText('2 alerts clustered')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Triage cluster' }));
    const targetBanner = (await screen.findByText('Target:')).closest('div');
    expect(targetBanner).toHaveTextContent('duplicate cluster cve:CVE-2026-1111');
    expect(screen.getByText('cve:CVE-2026-1111')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Set priority'), 'P2');
    await user.click(screen.getByRole('button', { name: 'Apply triage' }));

    expect(await screen.findByText('Triage applied to 2 alerts.')).toBeInTheDocument();
    const triageCall = fetchMock.mock.calls.find(([url, options]) => url === '/api/alerts/triage' && options.method === 'POST');
    expect(JSON.parse(triageCall[1].body)).toEqual({ group_key: 'cve:CVE-2026-1111', priority: 'P2' });
    await waitFor(() => {
      expect(fetchMock.mock.calls.filter(([url]) => url.startsWith('/api/alerts/groups')).length).toBeGreaterThanOrEqual(2);
    });
  });

  test('creates a handoff, inspects its detail and retries a failed delivery', async () => {
    const user = userEvent.setup();
    const failedRow = {
      id: 7,
      case_key: 'TD-20261224-ABC123',
      title: 'Escalated case',
      destination: 'forensis',
      status: 'failed',
      alert_ids: [1, 2],
      notes: 'Escalate for hunting',
      delivery_status: 'failed',
      delivery_error: 'Webhook responded with HTTP 500',
      webhook_host: 'forensis.example.com',
      created_by: 'Editor',
      created_at: '2026-12-24T12:00:00Z',
      delivered_at: null
    };
    const deliveredRow = {
      ...failedRow,
      status: 'delivered',
      delivery_status: 'delivered',
      delivery_error: null,
      delivered_at: '2026-12-24T12:05:00Z'
    };
    const bundle = {
      schema_version: '0.1',
      findings: [{ id: 'finding-1' }],
      evidence: [{ id: 'evidence-1' }],
      summary: { total: 2, by_status: { open: 2 }, by_severity: { critical: 1, high: 1 } }
    };
    const handoffEnvelope = {
      version: '1.0',
      case_key: failedRow.case_key,
      title: failedRow.title,
      destination: 'forensis',
      source_alert_ids: [1, 2],
      summary: bundle.summary
    };
    const state = { history: [], detail: null };
    const fetchMock = baseFetch({
      'POST /api/alerts/handoff': () => {
        state.history = [failedRow];
        return jsonResponse({
          id: 7,
          case_key: failedRow.case_key,
          title: failedRow.title,
          destination: 'forensis',
          status: 'recorded',
          alert_count: 2,
          delivery: { attempted: false, status: 'not_configured', host: null, error: null, delivered_at: null },
          handoff: handoffEnvelope,
          summary: bundle.summary,
          bundle
        }, 201);
      },
      'GET /api/alerts/handoffs?limit=100': () => jsonResponse(state.history),
      'GET /api/alerts/handoffs/7': () => jsonResponse({
        ...failedRow,
        handoff: handoffEnvelope,
        bundle
      }),
      'POST /api/alerts/handoffs/7/retry': () => {
        state.history = [deliveredRow];
        return jsonResponse({
          ...deliveredRow,
          delivery: { attempted: true, status: 'delivered', host: 'forensis.example.com', error: null },
          handoff: handoffEnvelope,
          bundle
        });
      }
    });
    global.fetch = fetchMock;

    render(<TriagePage authData={EDITOR} />);
    await screen.findByText('Critical remote execution vulnerability');
    await user.click(screen.getByRole('tab', { name: 'Case Handoff' }));

    expect(await screen.findByText('No handoffs recorded yet.')).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Destination'), 'forensis');
    await user.type(screen.getByLabelText('Case title'), 'Escalated case');
    await user.type(screen.getByLabelText('Analyst notes'), 'Escalate for hunting');
    await user.click(screen.getByRole('button', { name: 'Create handoff' }));

    expect(await screen.findByText('Case TD-20261224-ABC123 created: Recorded — webhook not configured.')).toBeInTheDocument();
    const createCall = fetchMock.mock.calls.find(([url, options]) => url === '/api/alerts/handoff' && options.method === 'POST');
    expect(JSON.parse(createCall[1].body)).toEqual({
      destination: 'forensis',
      case_title: 'Escalated case',
      notes: 'Escalate for hunting',
      filters: { status: 'Active' },
      limit: 100
    });

    const historyRow = (await screen.findByText('TD-20261224-ABC123')).closest('tr');
    expect(within(historyRow).getByText('Delivery failed')).toBeInTheDocument();

    await user.click(screen.getByLabelText('View handoff TD-20261224-ABC123'));
    const detail = await screen.findByLabelText('Handoff detail TD-20261224-ABC123');
    expect(within(detail).getByText('Bundle summary')).toBeInTheDocument();
    expect(within(detail).getByText('Findings: 1 · Evidence: 1')).toBeInTheDocument();
    expect(within(detail).getByText(/Webhook responded with HTTP 500/)).toBeInTheDocument();

    await user.click(screen.getByLabelText('Retry handoff TD-20261224-ABC123'));
    expect(await screen.findByText('Handoff TD-20261224-ABC123 retry result: Delivered.')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByLabelText('Retry handoff TD-20261224-ABC123')).not.toBeInTheDocument());
    expect(fetchMock.mock.calls.some(([url, options]) => url === '/api/alerts/handoffs/7/retry' && options.method === 'POST')).toBe(true);
  });

  test('switches duplicate clusters between exact and fuzzy matching', async () => {
    const user = userEvent.setup();
    const fetchMock = baseFetch();
    global.fetch = fetchMock;

    render(<TriagePage authData={EDITOR} />);
    await screen.findByText('Critical remote execution vulnerability');
    await user.click(screen.getByRole('tab', { name: 'Duplicate Clusters' }));
    expect(await screen.findByText('CVE-2026-1111')).toBeInTheDocument();
    expect(screen.queryByLabelText('Fuzzy threshold')).not.toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Dedupe mode'), 'fuzzy');
    expect(await screen.findByLabelText('Fuzzy threshold')).toBeInTheDocument();
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([url]) => url.startsWith('/api/alerts/groups') && url.includes('mode=fuzzy') && url.includes('threshold=0.78'))).toBe(true);
    });
    expect(screen.getByText(/Fuzzy mode keeps CVE\/GHSA clusters exact/)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Fuzzy threshold'), '0.8');
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([url]) => url.startsWith('/api/alerts/groups') && url.includes('threshold=0.8'))).toBe(true);
    });

    await user.selectOptions(screen.getByLabelText('Dedupe mode'), 'deterministic');
    await waitFor(() => {
      expect(screen.queryByLabelText('Fuzzy threshold')).not.toBeInTheDocument();
    });
  });

  test('exports alerts as CSV and reports count, truncation and filename', async () => {
    const user = userEvent.setup();
    const fetchMock = baseFetch();
    global.fetch = fetchMock;
    saveExportFile.mockClear();

    render(<TriagePage authData={EDITOR} />);
    await screen.findByText('Critical remote execution vulnerability');
    await user.click(screen.getByRole('tab', { name: 'Export' }));

    await user.selectOptions(screen.getByLabelText('Format'), 'csv');
    const limitInput = screen.getByLabelText(/Limit/);
    await user.clear(limitInput);
    await user.type(limitInput, '50');
    await user.selectOptions(screen.getByLabelText('Severity'), 'Critical');
    await user.click(screen.getByRole('button', { name: /Export & download/ }));

    expect(await screen.findByText(/Export ready: 3 alerts as CSV spreadsheet/)).toBeInTheDocument();
    expect(screen.getByText(/File:/)).toHaveTextContent('threatdock-alerts-2026-12-24.csv');
    expect(screen.getByText(/The export hit the limit/)).toBeInTheDocument();

    const exportCall = fetchMock.mock.calls.find(([url]) => url.startsWith('/api/alerts/export'));
    expect(exportCall[0]).toBe('/api/alerts/export?format=csv&severity=Critical&limit=50');
    expect(saveExportFile).toHaveBeenCalledWith(expect.objectContaining({
      format: 'csv',
      count: 3,
      truncated: true,
      filename: 'threatdock-alerts-2026-12-24.csv'
    }));
  });

  test('renders read-only controls for viewer sessions while keeping history and export available', async () => {
    const user = userEvent.setup();
    const fetchMock = baseFetch();
    global.fetch = fetchMock;

    render(<TriagePage authData={VIEWER} />);
    await screen.findByText('Critical remote execution vulnerability');

    expect(screen.getByText(/· read-only/)).toBeInTheDocument();
    expect(screen.getAllByText(/require an editor role/).length).toBeGreaterThan(0);
    expect(screen.queryByLabelText('Set status')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Hand off selected/ })).toBeDisabled();

    await user.click(screen.getByRole('tab', { name: 'Duplicate Clusters' }));
    expect(await screen.findByText('CVE-2026-1111')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Triage cluster' })).toBeDisabled();
    expect(screen.getByText(/triage and handoff require an editor role/)).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: 'Case Handoff' }));
    expect(await screen.findByText(/creating and retrying handoffs requires an editor role/)).toBeInTheDocument();
    expect(await screen.findByText('No handoffs recorded yet.')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: 'Export' }));
    expect(screen.getByRole('button', { name: /Export & download/ })).toBeInTheDocument();
  });
});
