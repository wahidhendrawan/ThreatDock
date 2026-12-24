/**
 * Unit tests for case-handoff validation, envelope construction and webhook
 * delivery.
 */
const handoff = require('../services/handoff');
const { createFakeDb } = require('../test-helpers/fakeDb');

const NOW = new Date('2026-12-24T12:00:00.000Z');

function sampleAlert(overrides = {}) {
  return {
    id: 1,
    tenant_id: 1,
    source: 'NVD',
    externalId: 'CVE-2026-1111',
    title: 'CVE-2026-1111: remote code execution in Example Gateway',
    severity: 'Critical',
    status: 'Open',
    date: '2026-12-23T00:00:00.000Z',
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1111',
    attack_phase: 'Initial Access',
    assignee: null,
    priority: 'P2',
    sla_due: '2026-12-24T06:00:00.000Z',
    tags: '[]',
    case_summary: null,
    suppressed_until: null,
    suppressed_reason: null,
    updated_at: '2026-12-23T01:00:00.000Z',
    ...overrides
  };
}

describe('validateHandoffRequest', () => {
  test('accepts alert_ids with defaults', () => {
    const result = handoff.validateHandoffRequest({ destination: 'golekthreat', alert_ids: [3, '2', 3] });
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.value).toEqual({
      destination: 'golekthreat',
      case_title: null,
      notes: null,
      alert_ids: [3, 2],
      group_key: null,
      filters: null,
      limit: 100
    });
  });

  test('accepts filters and normalises status/suppressed values', () => {
    const result = handoff.validateHandoffRequest({
      destination: 'FORENSIS',
      case_title: '  Exposure handoff  ',
      notes: '  see ticket  ',
      filters: { severity: 'Critical', status: 'active', suppressed: 'false', search: 'CVE', start: '2026-12-01' },
      limit: 25
    });
    expect(result.valid).toBe(true);
    expect(result.value.destination).toBe('forensis');
    expect(result.value.case_title).toBe('Exposure handoff');
    expect(result.value.notes).toBe('see ticket');
    expect(result.value.filters).toEqual({
      severity: 'Critical',
      status: 'Active',
      suppressed: 'false',
      search: 'CVE',
      start: '2026-12-01'
    });
    expect(result.value.limit).toBe(25);
  });

  test.each([
    [{ destination: 'jira', alert_ids: [1] }, 'destination must be one of'],
    [{ alert_ids: [1], bogus: true }, 'Unknown handoff field: bogus'],
    [{ alert_ids: [] }, 'alert_ids must be a non-empty array'],
    [{ alert_ids: [1, 'x'] }, 'alert_ids must contain positive integers'],
    [{ alert_ids: [0] }, 'alert_ids must contain positive integers'],
    [{ alert_ids: Array.from({ length: 501 }, (_, i) => i + 1) }, 'at most 500 alerts'],
    [{ group_key: 'not a key' }, 'group_key is not a recognised'],
    [{ group_key: 'cve:CVE-2026-1111', alert_ids: [1] }, 'cannot be combined'],
    [{ alert_ids: [1], filters: { severity: 'High' } }, 'filters cannot be combined'],
    [{ filters: { priority: 'P1' } }, 'Unknown filter field: priority'],
    [{ filters: { status: 'Closed' } }, 'filter status must be one of'],
    [{ filters: { suppressed: 'maybe' } }, 'filter suppressed must be true or false'],
    [{ filters: { start: 'not-a-date' } }, 'filter start must be a date'],
    [{ filters: 'Critical' }, 'filters must be an object'],
    [{ destination: 'generic', case_title: 'x'.repeat(201) }, 'case_title must be at most'],
    [{ destination: 'generic', notes: 'x'.repeat(2001) }, 'notes must be at most'],
    [{ destination: 'generic', limit: 0 }, 'limit must be an integer between 1 and 500'],
    [{ destination: 'generic', limit: 501 }, 'limit must be an integer between 1 and 500']
  ])('rejects %j', (body, expectedError) => {
    const result = handoff.validateHandoffRequest(body);
    expect(result.valid).toBe(false);
    expect(result.errors.join(' ')).toContain(expectedError);
  });
});

describe('buildHandoff', () => {
  test('wraps a security-findings bundle in a case handoff envelope', () => {
    const alerts = [
      sampleAlert({ id: 1 }),
      sampleAlert({ id: 2, externalId: 'CVE-2026-2222', title: 'CVE-2026-2222 high issue', severity: 'High', source: 'Red Hat' })
    ];
    const built = handoff.buildHandoff({
      alerts,
      destination: 'golekthreat',
      notes: 'Handoff for hunt session',
      actor: 'analyst@example.com',
      tenantId: 4,
      now: NOW
    });

    expect(built.case_key).toMatch(/^TD-20261224-[0-9A-F]{6}$/);
    expect(built.title).toBe('ThreatDock handoff: 2 alerts');
    expect(built.handoff).toEqual(expect.objectContaining({
      version: '1.0',
      case_key: built.case_key,
      title: built.title,
      destination: 'golekthreat',
      notes: 'Handoff for hunt session',
      severity: 'critical',
      created_at: NOW.toISOString(),
      created_by: 'analyst@example.com',
      alert_count: 2,
      source_alert_ids: [1, 2],
      filters: null
    }));
    expect(built.handoff.summary).toEqual(built.bundle.summary);
    expect(built.bundle.schema_version).toBe('0.1');
    expect(built.bundle.findings).toHaveLength(2);
    expect(built.bundle.attributes.tenant_id).toBe(4);
    expect(built.bundle.attributes.exported_by).toBe('analyst@example.com');
    expect(built.payload).toEqual({
      event: 'threatdock.case.handoff',
      handoff: built.handoff,
      bundle: built.bundle
    });
  });

  test('derives a single-alert title and honours an explicit case title', () => {
    const single = handoff.buildHandoff({ alerts: [sampleAlert({ title: '  Single alert title  ' })], now: NOW });
    expect(single.title).toBe('Single alert title');
    expect(single.handoff.destination).toBe('generic');
    expect(single.handoff.severity).toBe('critical');

    const custom = handoff.buildHandoff({
      alerts: [sampleAlert()],
      caseTitle: '  Custom title  ',
      destination: 'forensis',
      now: NOW
    });
    expect(custom.title).toBe('Custom title');
    expect(custom.handoff.destination).toBe('forensis');
  });

  test('generateCaseKey uses the UTC date and a random suffix', () => {
    const first = handoff.generateCaseKey(new Date('2026-01-02T23:30:00.000Z'));
    const second = handoff.generateCaseKey(new Date('2026-01-02T23:30:00.000Z'));
    expect(first).toMatch(/^TD-20260102-[0-9A-F]{6}$/);
    expect(second).toMatch(/^TD-20260102-[0-9A-F]{6}$/);
    expect(first).not.toBe(second);
  });
});

describe('resolveHandoffConfig / readSetting', () => {
  test('prefers a stored setting over the environment fallback', async () => {
    const db = createFakeDb({ settings: { GOLEKTHREAT_HANDOFF_URL: 'https://settings.example.com/hook', GOLEKTHREAT_HANDOFF_TOKEN: 'settings-token' } });
    const config = await handoff.resolveHandoffConfig(db, 'golekthreat', {
      GOLEKTHREAT_HANDOFF_URL: 'https://env.example.com/hook',
      GOLEKTHREAT_HANDOFF_TOKEN: 'env-token'
    });
    expect(config).toEqual(expect.objectContaining({
      destination: 'golekthreat',
      url: 'https://settings.example.com/hook',
      token: 'settings-token',
      urlKey: 'GOLEKTHREAT_HANDOFF_URL'
    }));
  });

  test('falls back to environment variables when settings are empty', async () => {
    const db = createFakeDb({ settings: {} });
    const config = await handoff.resolveHandoffConfig(db, 'forensis', {
      FORENSIS_HANDOFF_URL: 'https://forensis.example.com/handoff',
      FORENSIS_HANDOFF_TOKEN: 'forensis-token'
    });
    expect(config).toEqual(expect.objectContaining({
      destination: 'forensis',
      url: 'https://forensis.example.com/handoff',
      token: 'forensis-token'
    }));
  });

  test('uses the generic webhook keys for the generic destination', async () => {
    const db = createFakeDb({ settings: {} });
    const config = await handoff.resolveHandoffConfig(db, 'generic', {
      HANDOFF_WEBHOOK_URL: 'https://hooks.example.com/threatdock',
      HANDOFF_WEBHOOK_TOKEN: ''
    });
    expect(config.url).toBe('https://hooks.example.com/threatdock');
    expect(config.token).toBe('');
  });

  test('rejects an unsupported destination', async () => {
    await expect(handoff.resolveHandoffConfig(createFakeDb(), 'unknown', {})).rejects.toThrow('Unsupported handoff destination');
  });
});

describe('deliverHandoff', () => {
  const payload = { event: 'threatdock.case.handoff', handoff: { case_key: 'TD-20261224-ABCDEF' }, bundle: { schema_version: '0.1' } };

  test('records the handoff when no webhook is configured', async () => {
    const db = createFakeDb({ settings: {} });
    const result = await handoff.deliverHandoff({
      db,
      destination: 'golekthreat',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: {},
      httpClient: { post: jest.fn() }
    });
    expect(result).toEqual(expect.objectContaining({
      status: 'recorded',
      delivery_status: 'not_configured',
      attempted: false,
      host: null,
      configKey: 'GOLEKTHREAT_HANDOFF_URL'
    }));
  });

  test('delivers the payload with case headers and optional bearer token', async () => {
    const db = createFakeDb({ settings: {} });
    const httpClient = { post: jest.fn().mockResolvedValue({ status: 202 }) };
    const result = await handoff.deliverHandoff({
      db,
      destination: 'golekthreat',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: {
        GOLEKTHREAT_HANDOFF_URL: 'https://golekthreat.example.com/api/handoffs',
        GOLEKTHREAT_HANDOFF_TOKEN: 'secret-token'
      },
      httpClient
    });
    expect(result).toEqual(expect.objectContaining({
      status: 'delivered',
      delivery_status: 'delivered',
      attempted: true,
      host: 'golekthreat.example.com',
      error: null
    }));
    expect(httpClient.post).toHaveBeenCalledTimes(1);
    const [url, body, options] = httpClient.post.mock.calls[0];
    expect(url).toBe('https://golekthreat.example.com/api/handoffs');
    expect(body).toBe(payload);
    expect(options.timeout).toBe(10000);
    expect(options.maxRedirects).toBe(0);
    expect(options.headers).toEqual({
      'Content-Type': 'application/json',
      'X-ThreatDock-Event': 'case.handoff',
      'X-ThreatDock-Case': 'TD-20261224-ABCDEF',
      Authorization: 'Bearer secret-token'
    });
  });

  test('omits the Authorization header when no token is configured', async () => {
    const db = createFakeDb({ settings: {} });
    const httpClient = { post: jest.fn().mockResolvedValue({ status: 200 }) };
    await handoff.deliverHandoff({
      db,
      destination: 'generic',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: { HANDOFF_WEBHOOK_URL: 'https://hooks.example.com/threatdock' },
      httpClient
    });
    expect(httpClient.post.mock.calls[0][2].headers).not.toHaveProperty('Authorization');
  });

  test('reports HTTP errors without throwing or leaking the URL path', async () => {
    const db = createFakeDb({ settings: {} });
    const httpClient = { post: jest.fn().mockRejectedValue(Object.assign(new Error('Request failed'), { response: { status: 502 } })) };
    const result = await handoff.deliverHandoff({
      db,
      destination: 'forensis',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: { FORENSIS_HANDOFF_URL: 'https://forensis.example.com/private/path' },
      httpClient
    });
    expect(result).toEqual(expect.objectContaining({
      status: 'failed',
      delivery_status: 'failed',
      attempted: true,
      host: 'forensis.example.com',
      error: 'Webhook responded with HTTP 502'
    }));
    expect(JSON.stringify(result)).not.toContain('/private/path');
  });

  test('reports transport failures and an invalid URL', async () => {
    const db = createFakeDb({ settings: {} });
    const failing = { post: jest.fn().mockRejectedValue(new Error('connect ECONNREFUSED')) };
    const transport = await handoff.deliverHandoff({
      db,
      destination: 'generic',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: { HANDOFF_WEBHOOK_URL: 'https://hooks.example.com/threatdock' },
      httpClient: failing
    });
    expect(transport.status).toBe('failed');
    expect(transport.error).toContain('connect ECONNREFUSED');

    const invalid = { post: jest.fn() };
    const badUrl = await handoff.deliverHandoff({
      db,
      destination: 'generic',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: { HANDOFF_WEBHOOK_URL: 'not a url' },
      httpClient: invalid
    });
    expect(badUrl.status).toBe('failed');
    expect(badUrl.error).toBe('Handoff webhook URL is invalid');
    expect(invalid.post).not.toHaveBeenCalled();
  });

  test('treats a non-2xx resolved response as a delivery failure', async () => {
    const db = createFakeDb({ settings: {} });
    const httpClient = { post: jest.fn().mockResolvedValue({ status: 500 }) };
    const result = await handoff.deliverHandoff({
      db,
      destination: 'generic',
      payload,
      caseKey: 'TD-20261224-ABCDEF',
      env: { HANDOFF_WEBHOOK_URL: 'https://hooks.example.com/threatdock' },
      httpClient
    });
    expect(result.status).toBe('failed');
    expect(result.error).toBe('Webhook responded with HTTP 500');
  });
});
