import { useState } from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AlertList from './AlertList';

function jsonResponse(data) {
  return Promise.resolve({ ok: true, status: 200, json: async () => data });
}

test('renders a useful empty state', async () => {
  global.fetch = jest.fn(() => jsonResponse([]));
  render(<AlertList alerts={[]} authData={{ token: 'token' }} />);
  expect(screen.getByText('No alerts found matching your criteria.')).toBeInTheDocument();
  await waitFor(() => expect(global.fetch).toHaveBeenCalledWith('/api/users/list/simple', expect.anything()));
});

test('expands an alert and propagates triage status changes', async () => {
  const user = userEvent.setup();
  const onStatusChange = jest.fn();
  global.fetch = jest.fn((url) => {
    if (url === '/api/users/list/simple') return jsonResponse(['analyst']);
    if (url === '/api/alerts/alert-1/comments') return jsonResponse([]);
    throw new Error(`Unexpected request: ${url}`);
  });

  render(
    <AlertList
      alerts={[{
        id: 'alert-1',
        source: 'NVD',
        severity: 'Critical',
        priority: 'P1',
        status: 'Open',
        title: 'Critical remote execution vulnerability',
        externalId: 'CVE-2026-0001',
        date: '2026-08-01T10:00:00Z'
      }]}
      authData={{ token: 'token' }}
      onStatusChange={onStatusChange}
      onAlertUpdate={jest.fn()}
    />
  );

  await user.click(screen.getByText('Critical remote execution vulnerability'));
  expect(await screen.findByText('Case Management')).toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText('Current Status'), 'In Progress');

  expect(onStatusChange).toHaveBeenCalledWith('alert-1', 'In Progress');
});

const SUPPRESSIBLE_ALERT = {
  id: 'alert-1',
  source: 'NVD',
  severity: 'Critical',
  priority: 'P1',
  status: 'Open',
  title: 'Critical remote execution vulnerability',
  externalId: 'CVE-2026-0001',
  date: '2026-08-01T10:00:00Z'
};

function AlertListHarness({ initialAlert, onAlertUpdate, authData }) {
  const [alerts, setAlerts] = useState([initialAlert]);
  const handleUpdate = async (id, patch) => {
    const updated = await onAlertUpdate(id, patch);
    if (updated) setAlerts(prev => prev.map(alert => (alert.id === id ? { ...alert, ...updated } : alert)));
    return updated;
  };
  return (
    <AlertList
      alerts={alerts}
      authData={authData || { token: 'token' }}
      onStatusChange={jest.fn()}
      onAlertUpdate={handleUpdate}
    />
  );
}

function mockAlertListFetch() {
  global.fetch = jest.fn((url) => {
    if (url === '/api/users/list/simple') return jsonResponse(['analyst']);
    if (url === '/api/alerts/alert-1/comments') return jsonResponse([]);
    throw new Error(`Unexpected request: ${url}`);
  });
}

test('snoozes an alert with a reason and expiry, then clears the suppression', async () => {
  const user = userEvent.setup();
  mockAlertListFetch();
  const onAlertUpdate = jest.fn(async (id, patch) => {
    if (patch.suppress === false) {
      return { ...SUPPRESSIBLE_ALERT, suppressed_until: null, suppressed_reason: null };
    }
    return { ...SUPPRESSIBLE_ALERT, suppressed_until: patch.suppressed_until, suppressed_reason: patch.suppressed_reason };
  });

  render(<AlertListHarness initialAlert={SUPPRESSIBLE_ALERT} onAlertUpdate={onAlertUpdate} />);
  await user.click(screen.getByText('Critical remote execution vulnerability'));

  await user.type(screen.getByLabelText('Suppression reason'), 'Known noisy feed');
  await user.click(screen.getByRole('button', { name: /Snooze alert/ }));

  await waitFor(() => expect(onAlertUpdate).toHaveBeenCalledTimes(1));
  const [id, patch] = onAlertUpdate.mock.calls[0];
  expect(id).toBe('alert-1');
  expect(patch.suppressed_reason).toBe('Known noisy feed');
  expect(new Date(patch.suppressed_until).getTime()).toBeGreaterThan(Date.now());

  expect(await screen.findByText(/Snoozed until/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Clear suppression' }));
  await waitFor(() => expect(onAlertUpdate).toHaveBeenCalledTimes(2));
  expect(onAlertUpdate.mock.calls[1][1]).toEqual({ suppress: false });
  expect(await screen.findByText(/Not snoozed/)).toBeInTheDocument();
});

test('requires a reason before snoozing an alert', async () => {
  const user = userEvent.setup();
  mockAlertListFetch();
  const onAlertUpdate = jest.fn();

  render(<AlertListHarness initialAlert={SUPPRESSIBLE_ALERT} onAlertUpdate={onAlertUpdate} />);
  await user.click(screen.getByText('Critical remote execution vulnerability'));
  await user.click(screen.getByRole('button', { name: /Snooze alert/ }));

  expect(await screen.findByText('A suppression reason is required.')).toBeInTheDocument();
  expect(onAlertUpdate).not.toHaveBeenCalled();
});

test('shows suppression controls read-only for viewer sessions', async () => {
  const user = userEvent.setup();
  mockAlertListFetch();
  const onAlertUpdate = jest.fn();

  render(
    <AlertListHarness
      initialAlert={SUPPRESSIBLE_ALERT}
      onAlertUpdate={onAlertUpdate}
      authData={{ token: 'token', user: { name: 'Viewer', role: 'viewer', roles: ['viewer'] } }}
    />
  );
  await user.click(screen.getByText('Critical remote execution vulnerability'));

  expect(await screen.findByText('Changing suppression requires an editor role.')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /Snooze alert/ })).not.toBeInTheDocument();
  expect(screen.getByLabelText('Current Status')).toBeDisabled();
  expect(screen.getByText(/editing case fields, comments and suppression requires an editor role/)).toBeInTheDocument();
});
