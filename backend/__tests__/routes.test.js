/**
 * Route and config validation tests.
 * Uses fs checks for route files (avoids ESM import issues in deps).
 */
const path = require('path');
const fs = require('fs');

describe('Route files', () => {
  const routeDir = path.resolve(__dirname, '../routes');
  const routeFiles = fs.readdirSync(routeDir).filter(f => f.endsWith('.js'));

  test.each(routeFiles)('%s exists and exports a function pattern', (file) => {
    const content = fs.readFileSync(path.join(routeDir, file), 'utf8');
    expect(content.length).toBeGreaterThan(50);
    // All route modules are factory functions that take 'db'
    expect(content.includes('function')).toBe(true);
  });
});

describe('Middleware files', () => {
  const midDir = path.resolve(__dirname, '../middleware');
  const midFiles = fs.readdirSync(midDir).filter(f => f.endsWith('.js'));

  test.each(midFiles)('%s exists', (file) => {
    const stats = fs.statSync(path.join(midDir, file));
    expect(stats.size).toBeGreaterThan(0);
  });
});

describe('Pure service modules (no ESM deps)', () => {
  test.each([
    '../services/intelligence',
    '../services/triage',
    '../services/handoff',
    '../services/notifications',
    '../services/settingsStore',
    '../services/queue',
    '../services/dnstwist',
    '../services/stix',
    '../services/fuzzyDedupe',
    '../services/retention',
    '../services/handoffPartitioning',
    '../services/handoffMigration',
    '../services/securityGraph',
    '../services/securityGraphStore',
    '../services/securityGraphService'
  ])('%s loads without error', (modulePath) => {
    const mod = require(path.resolve(__dirname, modulePath));
    expect(mod).toBeDefined();
    expect(typeof mod).toBe('object');
  });
});

describe('Middleware: rateLimit', () => {
  test('rateLimit loads as function', () => {
    const mod = require('../middleware/rateLimit');
    expect(typeof mod).toBe('function');
  });
});

describe('Route authorization boundaries', () => {
  const routeDir = path.resolve(__dirname, '../routes');
  const contracts = [
    ['ingestion.js', "router.get('/health', requireRole('viewer')"],
    ['ingestion.js', "router.post('/fetch', requireRole('admin')"],
    ['ingestion.js', "router.post('/circuit-breaker/reset', requireRole('admin')"],
    ['ingestion.js', "router.get('/dlq', requireRole('admin')"],
    ['settings.js', "router.get('/', requireRole('viewer')"],
    ['settings.js', "router.put('/', requireRole('admin')"],
    ['alerts.js', "router.get('/', requireRole('viewer')"],
    ['alerts.js', "router.patch('/:id', requireRole('editor')"],
    ['alerts.js', "router.get('/export', requireRole('viewer')"],
    ['alerts.js', "router.get('/fatigue', requireRole('viewer')"],
    ['alerts.js', "router.get('/groups', requireRole('viewer')"],
    ['alerts.js', "router.post('/triage', requireRole('editor')"],
    ['alerts.js', "router.post('/handoff', requireRole('editor')"],
    ['alerts.js', "router.get('/handoffs', requireRole('viewer')"],
    ['alerts.js', "router.get('/handoffs/:id', requireRole('viewer')"],
    ['alerts.js', "router.post('/handoffs/:id/retry', requireRole('editor')"],
    ['taxii.js', "router.use(requireRole('viewer'))"],
    ['retention.js', "router.get('/status', requireRole('admin')"],
    ['retention.js', "router.post('/run', requireRole('admin')"],
    ['assets.js', "router.post('/', requireRole('editor')"],
    ['assets.js', "router.delete('/:id', requireRole('admin')"],
    ['users.js', "router.get('/', requireRole('admin')"],
    ['users.js', "router.post('/', requireRole('admin')"],
    ['graph.js', "router.post('/ingest', requireRole('editor')"],
    ['graph.js', "router.post('/correlate', requireRole('editor')"],
    ['graph.js', "router.get('/summary', requireRole('viewer')"],
    ['graph.js', "router.get('/clusters', requireRole('viewer')"],
    ['graph.js', "router.get('/clusters/:id', requireRole('viewer')"],
    ['graph.js', "router.get('/entities/:id', requireRole('viewer')"],
    ['graph.js', "router.get('/', requireRole('viewer')"]
  ];

  test.each(contracts)('%s protects endpoint with %s', (file, declaration) => {
    const content = fs.readFileSync(path.join(routeDir, file), 'utf8');
    expect(content).toContain(declaration);
  });
});

describe('Config validation', () => {
  test('package.json has start script', () => {
    const pkg = require('../package.json');
    expect(pkg.scripts.start).toBeDefined();
  });

  test('Dockerfile exists', () => {
    expect(fs.existsSync(path.resolve(__dirname, '../Dockerfile'))).toBe(true);
  });
});
