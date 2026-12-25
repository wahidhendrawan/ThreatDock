/**
 * OpenAPI 3.0 specification for ThreatDock API
 */
const swaggerSpec = {
  openapi: '3.0.0',
  info: {
    title: 'ThreatDock API',
    version: '1.0.0',
    description: 'Centralized Threat Intelligence Platform API — manage alerts, assets, intel operations, and more. Alerts are also exposed through a read-only TAXII 2.1 / STIX 2.1 server at /taxii2/ (see docs/STIX_TAXII.md). The Unified Security Graph correlates security-findings v0.1/v0.2 bundles at /api/graph (see docs/SECURITY_GRAPH.md).'
  },
  servers: [{ url: '/', description: 'ThreatDock API' }],
  components: {
    securitySchemes: {
      bearerAuth: {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT'
      }
    },
    schemas: {
      Alert: {
        type: 'object',
        properties: {
          id: { type: 'integer' },
          source: { type: 'string' },
          externalId: { type: 'string' },
          title: { type: 'string' },
          severity: { type: 'string', enum: ['Critical', 'High', 'Medium', 'Low', 'Unknown'] },
          date: { type: 'string' },
          url: { type: 'string' },
          status: { type: 'string', enum: ['Open', 'In Progress', 'Resolved', 'False Positive', 'Accepted Risk'] },
          attack_phase: { type: 'string' },
          assignee: { type: 'string' },
          priority: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4'] },
          tags: { type: 'string' },
          case_summary: { type: 'string' },
          suppressed_until: { type: 'string', format: 'date-time', nullable: true },
          suppressed_reason: { type: 'string', nullable: true }
        }
      },
      PaginatedResponse: {
        type: 'object',
        properties: {
          data: { type: 'array', items: { type: 'object' } },
          total: { type: 'integer' },
          page: { type: 'integer' },
          limit: { type: 'integer' }
        }
      },
      Error: {
        type: 'object',
        properties: {
          error: { type: 'string' }
        }
      }
    }
  },
  paths: {
    '/': {
      get: {
        summary: 'Health check',
        tags: ['System'],
        responses: { '200': { description: 'Server is running' } }
      }
    },
    '/api/alerts': {
      get: {
        summary: 'List alerts',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'page', in: 'query', schema: { type: 'integer', default: 1 } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 100, maximum: 500 } },
          { name: 'severity', in: 'query', schema: { type: 'string' } },
          { name: 'source', in: 'query', schema: { type: 'string' } },
          { name: 'status', in: 'query', schema: { type: 'string' } },
          { name: 'start', in: 'query', schema: { type: 'string', format: 'date' } },
          { name: 'end', in: 'query', schema: { type: 'string', format: 'date' } },
          { name: 'search', in: 'query', schema: { type: 'string' } },
          { name: 'suppressed', in: 'query', schema: { type: 'string', enum: ['true', 'false'] }, description: 'Filter by an active suppression window' }
        ],
        responses: {
          '200': { description: 'List of alerts (paginated or full)', content: { 'application/json': { schema: { $ref: '#/components/schemas/PaginatedResponse' } } } },
          '401': { description: 'Unauthorized' }
        }
      }
    },
    '/api/alerts/{id}': {
      patch: {
        summary: 'Update alert',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: {
          content: { 'application/json': { schema: { type: 'object', properties: { status: { type: 'string', enum: ['Open', 'In Progress', 'Resolved', 'False Positive', 'Accepted Risk'] }, assignee: { type: 'string', nullable: true }, priority: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4'] }, case_summary: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } }, suppressed_until: { type: 'string', format: 'date-time', nullable: true }, suppressed_reason: { type: 'string', nullable: true }, suppress: { type: 'boolean' } } } } }
        },
        responses: { '200': { description: 'Updated alert' } }
      }
    },
    '/api/alerts/export': {
      get: {
        summary: 'Export alerts (security-findings v0.1 bundle, JSON or CSV)',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'format', in: 'query', schema: { type: 'string', enum: ['security-findings', 'json', 'csv'], default: 'security-findings' } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 1000, maximum: 5000 } },
          { name: 'severity', in: 'query', schema: { type: 'string' } },
          { name: 'source', in: 'query', schema: { type: 'string' } },
          { name: 'status', in: 'query', schema: { type: 'string' } },
          { name: 'search', in: 'query', schema: { type: 'string' } },
          { name: 'start', in: 'query', schema: { type: 'string', format: 'date' } },
          { name: 'end', in: 'query', schema: { type: 'string', format: 'date' } },
          { name: 'suppressed', in: 'query', schema: { type: 'string', enum: ['true', 'false'] } }
        ],
        responses: {
          '200': { description: 'security-findings v0.1 bundle, alert array or CSV export' },
          '400': { description: 'Unsupported export format' },
          '401': { description: 'Unauthorized' }
        }
      }
    },
    '/api/alerts/fatigue': {
      get: {
        summary: 'Alert-fatigue and triage backlog metrics',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer', default: 20000, maximum: 20000 }, description: 'Maximum recent alerts analysed' }],
        responses: { '200': { description: 'Active, actionable, suppressed, aging, SLA and workload counters' } }
      }
    },
    '/api/alerts/groups': {
      get: {
        summary: 'Duplicate / correlation clusters for bulk triage',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'scope', in: 'query', schema: { type: 'string', enum: ['active', 'all'], default: 'active' } },
          { name: 'include_singletons', in: 'query', schema: { type: 'boolean', default: false } },
          { name: 'min_size', in: 'query', schema: { type: 'integer', default: 2 } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 5000, maximum: 5000 } },
          { name: 'mode', in: 'query', schema: { type: 'string', enum: ['deterministic', 'fuzzy'], default: 'deterministic' }, description: 'fuzzy clusters paraphrased title-only alerts and attaches them to a matching CVE/GHSA cluster' },
          { name: 'threshold', in: 'query', schema: { type: 'number', minimum: 0.5, maximum: 0.95, default: 0.78 }, description: 'Fuzzy similarity threshold (only used when mode=fuzzy)' }
        ],
        responses: {
          '200': { description: 'Clusters keyed by CVE, GHSA, normalised title, fuzzy digest or alert id' },
          '400': { description: 'Invalid mode or threshold' }
        }
      }
    },
    '/api/alerts/triage': {
      post: {
        summary: 'Bulk triage, assign, prioritise, suppress or clear suppression',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        requestBody: {
          content: { 'application/json': { schema: { type: 'object', required: [], properties: { alert_ids: { type: 'array', items: { type: 'integer' }, maxItems: 500 }, group_key: { type: 'string' }, status: { type: 'string', enum: ['Open', 'In Progress', 'Resolved', 'False Positive', 'Accepted Risk'] }, assignee: { type: 'string', nullable: true }, priority: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4'] }, sla_due: { type: 'string', format: 'date-time', nullable: true }, tags: { type: 'array', items: { type: 'string' } }, case_summary: { type: 'string', nullable: true }, attack_phase: { type: 'string', nullable: true }, suppressed_until: { type: 'string', format: 'date-time', nullable: true }, suppressed_reason: { type: 'string', nullable: true }, suppress: { type: 'boolean' } } } } }
        },
        responses: {
          '200': { description: 'Updated alerts plus skipped ids' },
          '400': { description: 'Invalid selection or triage fields' },
          '404': { description: 'No matching alerts or group' }
        }
      }
    },
    '/api/alerts/handoff': {
      post: {
        summary: 'Create a case handoff and deliver it to GolekThreat / Forensis / a generic webhook',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        requestBody: {
          content: { 'application/json': { schema: { type: 'object', properties: { destination: { type: 'string', enum: ['golekthreat', 'forensis', 'generic'], default: 'generic' }, case_title: { type: 'string' }, notes: { type: 'string' }, alert_ids: { type: 'array', items: { type: 'integer' }, maxItems: 500 }, group_key: { type: 'string' }, filters: { type: 'object', properties: { severity: { type: 'string' }, source: { type: 'string' }, status: { type: 'string' }, search: { type: 'string' }, start: { type: 'string', format: 'date' }, end: { type: 'string', format: 'date' }, suppressed: { type: 'string', enum: ['true', 'false'] } } }, limit: { type: 'integer', default: 100, maximum: 500 } } } } }
        },
        responses: {
          '201': { description: 'Handoff recorded; includes the security-findings bundle and delivery state' },
          '400': { description: 'Invalid request or selection too large' },
          '404': { description: 'Some alerts or the group were not found' }
        }
      }
    },
    '/api/alerts/handoffs': {
      get: {
        summary: 'List recorded case handoffs',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'status', in: 'query', schema: { type: 'string', enum: ['recorded', 'delivered', 'failed'] } },
          { name: 'destination', in: 'query', schema: { type: 'string', enum: ['golekthreat', 'forensis', 'generic'] } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 50, maximum: 500 } }
        ],
        responses: { '200': { description: 'Handoff metadata (no bundle)' } }
      }
    },
    '/api/alerts/handoffs/{id}': {
      get: {
        summary: 'Get a recorded handoff with its bundle',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: {
          '200': { description: 'Handoff record, envelope and security-findings bundle' },
          '404': { description: 'Handoff not found' }
        }
      }
    },
    '/api/alerts/handoffs/{id}/retry': {
      post: {
        summary: 'Redeliver a recorded or failed handoff',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: {
          '200': { description: 'Retry attempted; delivery state in the response' },
          '400': { description: 'No webhook configured for the destination' },
          '404': { description: 'Handoff not found' },
          '409': { description: 'Handoff already delivered or stored payload incomplete' }
        }
      }
    },
    '/api/assets': {
      get: {
        summary: 'List assets',
        tags: ['Assets'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'page', in: 'query', schema: { type: 'integer', default: 1 } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 100 } }
        ],
        responses: { '200': { description: 'List of assets' } }
      },
      post: {
        summary: 'Create asset',
        tags: ['Assets'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object' } } } },
        responses: { '200': { description: 'Asset created' } }
      }
    },
    '/api/intelligence/indicators': {
      get: {
        summary: 'List indicators',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'page', in: 'query', schema: { type: 'integer' } },
          { name: 'limit', in: 'query', schema: { type: 'integer' } },
          { name: 'type', in: 'query', schema: { type: 'string' } },
          { name: 'source', in: 'query', schema: { type: 'string' } },
          { name: 'search', in: 'query', schema: { type: 'string' } }
        ],
        responses: { '200': { description: 'List of indicators' } }
      }
    },
    '/api/intelligence/correlations': {
      get: {
        summary: 'List correlated findings',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'page', in: 'query', schema: { type: 'integer' } },
          { name: 'limit', in: 'query', schema: { type: 'integer' } }
        ],
        responses: { '200': { description: 'List of correlations' } }
      }
    },
    '/api/intelligence/stats': {
      get: {
        summary: 'Intel statistics',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Indicator and correlation counts' } }
      }
    },
    '/api/intelligence/correlations/rebuild': {
      post: {
        summary: 'Rebuild correlations',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        responses: { '202': { description: 'Rebuild started' } }
      }
    },
    '/api/intelligence/cve-enrichment/refresh': {
      post: {
        summary: 'Refresh CVE enrichment (KEV/EPSS)',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        responses: { '202': { description: 'Refresh started' } }
      }
    },
    '/api/ingestion/health': {
      get: {
        summary: 'Source health status',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Source health metrics' } }
      }
    },
    '/api/ingestion/runs': {
      get: {
        summary: 'Ingestion run history',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer', default: 100 } }],
        responses: { '200': { description: 'List of ingestion runs' } }
      }
    },
    '/api/ingestion/fetch': {
      post: {
        summary: 'Trigger manual source fetch',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Fetch started' } }
      }
    },
    '/auth/local-login': {
      post: {
        summary: 'Local login',
        tags: ['Authentication'],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { username: { type: 'string' }, password: { type: 'string' } } } } } },
        responses: { '200': { description: 'Login result' } }
      }
    },
    '/api/users': {
      get: {
        summary: 'List users',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'List of users' } }
      }
    },
    '/api/settings': {
      get: {
        summary: 'Get settings',
        tags: ['Settings'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Settings object' } }
      },
      put: {
        summary: 'Update settings',
        tags: ['Settings'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Settings updated' } }
      }
    },
    '/api/notify': {
      post: {
        summary: 'Send push notification to WebSocket clients in your tenant (admin)',
        tags: ['System'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { title: { type: 'string' }, body: { type: 'string' }, severity: { type: 'string' } } } } } },
        responses: { '200': { description: 'Notification sent' } }
      }
    },
    '/healthz': {
      get: {
        summary: 'Liveness probe',
        tags: ['System'],
        responses: { '200': { description: 'Service is alive' } }
      }
    },
    '/readyz': {
      get: {
        summary: 'Readiness probe',
        tags: ['System'],
        responses: {
          '200': { description: 'Service is ready to accept traffic' },
          '503': { description: 'Service unavailable (database down or long-running fetch)' }
        }
      }
    },
    '/metrics': {
      get: {
        summary: 'Prometheus metrics',
        tags: ['System'],
        responses: { '200': { description: 'Prometheus-format metrics', content: { 'text/plain': { schema: { type: 'string' } } } } }
      }
    },
    '/api/alerts/{id}/comments': {
      get: {
        summary: 'List comments for an alert',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'List of comments' } }
      },
      post: {
        summary: 'Add comment to an alert',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } } } },
        responses: { '201': { description: 'Comment created' } }
      }
    },
    '/api/alerts/{id}/comments/{commentId}': {
      delete: {
        summary: 'Delete a comment',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'id', in: 'path', required: true, schema: { type: 'integer' } },
          { name: 'commentId', in: 'path', required: true, schema: { type: 'integer' } }
        ],
        responses: { '200': { description: 'Comment deleted' } }
      }
    },
    '/api/alerts/{id}/history': {
      get: {
        summary: 'Get alert change history',
        tags: ['Alerts'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'List of historical changes' } }
      }
    },
    '/api/assets/{id}': {
      patch: {
        summary: 'Update an asset',
        tags: ['Assets'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object' } } } },
        responses: { '200': { description: 'Asset updated' } }
      },
      delete: {
        summary: 'Delete an asset',
        tags: ['Assets'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'Asset deleted' } }
      }
    },
    '/api/assets/scan': {
      post: {
        summary: 'Trigger asset vulnerability scan',
        tags: ['Assets'],
        security: [{ bearerAuth: [] }],
        responses: { '202': { description: 'Scan started' } }
      }
    },
    '/api/vendors': {
      get: {
        summary: 'List vendors',
        tags: ['Vendors'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'List of vendors' } }
      },
      post: {
        summary: 'Create vendor',
        tags: ['Vendors'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { name: { type: 'string' }, contact_email: { type: 'string' }, risk_tier: { type: 'string' } } } } } },
        responses: { '201': { description: 'Vendor created' } }
      }
    },
    '/api/vendors/{id}': {
      patch: {
        summary: 'Update vendor',
        tags: ['Vendors'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object' } } } },
        responses: { '200': { description: 'Vendor updated' } }
      },
      delete: {
        summary: 'Delete vendor',
        tags: ['Vendors'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'Vendor deleted' } }
      }
    },
    '/api/vendors/{id}/assess': {
      post: {
        summary: 'Record vendor risk assessment',
        tags: ['Vendors'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { risk_score: { type: 'number' }, notes: { type: 'string' } } } } } },
        responses: { '200': { description: 'Assessment recorded' } }
      }
    },
    '/api/dns-impersonation/scan': {
      post: {
        summary: 'Scan for DNS impersonation threats',
        tags: ['DNS Impersonation'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { domain: { type: 'string' } }, required: ['domain'] } } } },
        responses: { '200': { description: 'Scan results' } }
      }
    },
    '/api/hunt': {
      get: {
        summary: 'List threat hunting queries',
        tags: ['Threat Hunting'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'List of saved queries' } }
      },
      post: {
        summary: 'Create threat hunting query',
        tags: ['Threat Hunting'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { name: { type: 'string' }, query: { type: 'string' } } } } } },
        responses: { '201': { description: 'Query created' } }
      }
    },
    '/api/hunt/list/simple': {
      get: {
        summary: 'Simple list of threat hunting queries',
        tags: ['Threat Hunting'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Simplified query list' } }
      }
    },
    '/api/osint/findings': {
      get: {
        summary: 'List OSINT findings',
        tags: ['OSINT'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'List of OSINT findings' } }
      }
    },
    '/api/osint/digital-risk/search': {
      post: {
        summary: 'Search for digital risk indicators',
        tags: ['OSINT'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { query: { type: 'string' } } } } } },
        responses: { '200': { description: 'Digital risk search results' } }
      }
    },
    '/api/osint/brand/search': {
      post: {
        summary: 'Search for brand exposure',
        tags: ['OSINT'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { brand: { type: 'string' } } } } } },
        responses: { '200': { description: 'Brand exposure results' } }
      }
    },
    '/api/ingestion/audit': {
      get: {
        summary: 'Ingestion audit log',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Audit log entries' } }
      }
    },
    '/api/ingestion/circuit-breaker': {
      get: {
        summary: 'Circuit breaker status for all sources',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Circuit breaker states' } }
      }
    },
    '/api/ingestion/circuit-breaker/reset': {
      post: {
        summary: 'Reset circuit breaker for a source',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { source: { type: 'string' } } } } } },
        responses: { '200': { description: 'Circuit breaker reset' } }
      }
    },
    '/api/ingestion/dlq': {
      get: {
        summary: 'List dead-letter queue entries',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'DLQ entries' } }
      }
    },
    '/api/ingestion/dlq/stats': {
      get: {
        summary: 'Dead-letter queue statistics',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'DLQ statistics' } }
      }
    },
    '/api/ingestion/dlq/{id}/resolve': {
      post: {
        summary: 'Resolve a dead-letter queue entry',
        tags: ['Ingestion'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'Entry resolved' } }
      }
    },
    '/api/intelligence/indicators/export': {
      get: {
        summary: 'Export indicators (CSV/JSON)',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'format', in: 'query', schema: { type: 'string', enum: ['csv', 'json'] } }],
        responses: { '200': { description: 'Exported indicators' } }
      }
    },
    '/api/intelligence/cve-enrichment': {
      get: {
        summary: 'List CVE enrichment data (KEV/EPSS)',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'CVE enrichment data' } }
      }
    },
    '/api/intelligence/risk-rules': {
      get: {
        summary: 'Get risk scoring rules',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Risk rules configuration' } }
      },
      put: {
        summary: 'Update risk scoring rules',
        tags: ['Intelligence'],
        security: [{ bearerAuth: [] }],
        requestBody: { content: { 'application/json': { schema: { type: 'object' } } } },
        responses: { '200': { description: 'Risk rules updated' } }
      }
    },
    '/api/settings/history': {
      get: {
        summary: 'Get settings change history',
        tags: ['Settings'],
        security: [{ bearerAuth: [] }],
        responses: { '200': { description: 'Settings history' } }
      }
    },
    '/api/users/{id}': {
      patch: {
        summary: 'Update user',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object' } } } },
        responses: { '200': { description: 'User updated' } }
      },
      delete: {
        summary: 'Delete user',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'User deleted' } }
      }
    },
    '/api/users/{id}/role': {
      patch: {
        summary: 'Update user role',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { role: { type: 'string', enum: ['admin', 'editor', 'viewer'] } } } } } },
        responses: { '200': { description: 'Role updated' } }
      }
    },
    '/api/users/{id}/mfa/setup': {
      post: {
        summary: 'Generate MFA setup for user (requires the caller\'s current password and MFA code)',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { password: { type: 'string' }, code: { type: 'string' } } } } } },
        responses: { '200': { description: 'MFA setup data (QR code)' }, '401': { description: 'Re-authentication failed' } }
      }
    },
    '/api/users/{id}/mfa/enable': {
      post: {
        summary: 'Enable MFA after verification',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { token: { type: 'string' } } } } } },
        responses: { '200': { description: 'MFA enabled' } }
      }
    },
    '/api/users/{id}/mfa': {
      delete: {
        summary: 'Disable MFA for user',
        tags: ['Users'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'MFA disabled' } }
      }
    },
    '/api/retention/status': {
      get: {
        summary: 'Retention configuration, table sizes and alert_handoffs partition state',
        tags: ['Retention'],
        security: [{ bearerAuth: [] }],
        responses: {
          '200': { description: 'Retention config, per-table row counts and handoff partition names' },
          '401': { description: 'Unauthorized' },
          '403': { description: 'Requires admin role' }
        }
      }
    },
    '/api/retention/run': {
      post: {
        summary: 'Run retention pruning for alerts, handoffs, audit logs or all datasets',
        tags: ['Retention'],
        security: [{ bearerAuth: [] }],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  target: { type: 'string', enum: ['all', 'handoffs', 'alerts', 'audit'], default: 'all' },
                  days: { type: 'integer', minimum: 1, maximum: 3650, description: 'Override window; only allowed for a single target' }
                }
              }
            }
          }
        },
        responses: {
          '200': { description: 'Per-target deletion counts and configured windows' },
          '400': { description: 'Invalid target, days or unknown field' },
          '401': { description: 'Unauthorized' },
          '403': { description: 'Requires admin role' }
        }
      }
    },
    '/api/graph/ingest': {
      post: {
        summary: 'Ingest security-findings v0.1/v0.2 bundle(s) into the unified graph',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        description: 'Accepts a bundle, an array of bundles, { bundle } or { bundles }. Every bundle is validated (vendored v0.2 JSON Schema + referential/summary/cross-field rules) before anything is stored; the request is atomic. Requires the editor role. Limits: 20 bundles, 2000 findings and 5000 evidence records per bundle, 5000 findings per request, 10000 findings per tenant.',
        requestBody: {
          content: {
            'application/json': {
              schema: { oneOf: [{ type: 'object' }, { type: 'array', items: { type: 'object' } }, { type: 'object', properties: { bundle: { type: 'object' }, bundles: { type: 'array', items: { type: 'object' } } } }] }
            }
          }
        },
        responses: {
          '200': { description: 'Ingest counters, bundle results and cluster summaries' },
          '400': { description: 'Bundle validation failed (details[] lists bundle index, tool, schema version and errors)' },
          '401': { description: 'Unauthorized' },
          '403': { description: 'Requires editor role' },
          '413': { description: 'Payload exceeds configured size limits' }
        }
      }
    },
    '/api/graph/correlate': {
      post: {
        summary: 'Recompute correlation clusters and risk scores for the tenant',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        responses: {
          '200': { description: 'Cluster counters, updated entity count and cluster list' },
          '401': { description: 'Unauthorized' },
          '403': { description: 'Requires editor role' }
        }
      }
    },
    '/api/graph/summary': {
      get: {
        summary: 'Unified Security Graph tenant overview',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        responses: {
          '200': { description: 'Entity/edge/cluster counts, findings by severity/status/category/source/schema version, risk bands, top findings/clusters, recent ingestions' },
          '401': { description: 'Unauthorized' }
        }
      }
    },
    '/api/graph': {
      get: {
        summary: 'Filtered Security Graph subgraph',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'source', in: 'query', schema: { type: 'string' }, description: 'Source tool name (case-insensitive)' },
          { name: 'type', in: 'query', schema: { type: 'string' }, description: 'Comma-separated entity types: finding, asset, identifier, ioc, technique, evidence' },
          { name: 'kind', in: 'query', schema: { type: 'string' }, description: 'Comma-separated node kinds (e.g. cve,ghsa or ip,url)' },
          { name: 'severity', in: 'query', schema: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'] } },
          { name: 'asset', in: 'query', schema: { type: 'string' } },
          { name: 'identifier', in: 'query', schema: { type: 'string' }, description: 'Exact CVE/GHSA/advisory value' },
          { name: 'ioc', in: 'query', schema: { type: 'string' } },
          { name: 'technique', in: 'query', schema: { type: 'string' }, description: 'ATT&CK id prefix' },
          { name: 'cluster', in: 'query', schema: { type: 'string' }, description: 'Cluster id or cluster_key' },
          { name: 'search', in: 'query', schema: { type: 'string' } },
          { name: 'min_risk', in: 'query', schema: { type: 'number', minimum: 0, maximum: 100 } },
          { name: 'include_evidence', in: 'query', schema: { type: 'string', enum: ['true', 'false'], default: 'true' } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 260, maximum: 600 } },
          { name: 'edge_limit', in: 'query', schema: { type: 'integer', default: 1600, maximum: 3000 } }
        ],
        responses: {
          '200': { description: 'Nodes, edges and meta (matched/included findings, truncation, available facets)' },
          '400': { description: 'Invalid graph query' },
          '401': { description: 'Unauthorized' }
        }
      }
    },
    '/api/graph/entities/{id}': {
      get: {
        summary: 'Entity detail with neighbours, finding/evidence and clusters',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': { description: 'Entity view, neighbours, clusters, finding (when applicable), related findings and evidence content' },
          '400': { description: 'Invalid entity id' },
          '401': { description: 'Unauthorized' },
          '404': { description: 'Entity not found in the authenticated tenant' }
        }
      }
    },
    '/api/graph/clusters': {
      get: {
        summary: 'List correlation clusters',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        parameters: [
          { name: 'source', in: 'query', schema: { type: 'string' } },
          { name: 'kind', in: 'query', schema: { type: 'string', enum: ['cross_tool', 'same_tool'] } },
          { name: 'min_sources', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 20, default: 1 } },
          { name: 'min_risk', in: 'query', schema: { type: 'number', minimum: 0, maximum: 100 } },
          { name: 'search', in: 'query', schema: { type: 'string' } },
          { name: 'limit', in: 'query', schema: { type: 'integer', default: 60, maximum: 200 } }
        ],
        responses: {
          '200': { description: 'Cluster summaries with signals, duplicate groups, finding previews and totals' },
          '400': { description: 'Invalid cluster query' },
          '401': { description: 'Unauthorized' }
        }
      }
    },
    '/api/graph/clusters/{id}': {
      get: {
        summary: 'Correlation cluster detail',
        tags: ['Security Graph'],
        security: [{ bearerAuth: [] }],
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': { description: 'Cluster signals, risk breakdown, duplicate candidates, member findings and linked entities' },
          '400': { description: 'Invalid cluster id' },
          '401': { description: 'Unauthorized' },
          '404': { description: 'Cluster not found in the authenticated tenant' }
        }
      }
    },
    '/auth/config': {
      get: {
        summary: 'Get authentication configuration',
        tags: ['Authentication'],
        responses: { '200': { description: 'Auth config (OAuth enabled, providers)' } }
      }
    },
    '/auth/login': {
      get: {
        summary: 'Initiate OAuth login',
        tags: ['Authentication'],
        responses: { '302': { description: 'Redirect to OAuth provider' } }
      }
    },
    '/auth/callback': {
      post: {
        summary: 'OAuth callback handler',
        tags: ['Authentication'],
        responses: { '200': { description: 'OAuth login result' } }
      }
    },
    '/auth/setup-mfa': {
      post: {
        summary: 'Setup MFA during login flow (first enrollment only)',
        tags: ['Authentication'],
        responses: { '200': { description: 'MFA setup data' }, '409': { description: 'MFA is already enrolled' } }
      }
    },
    '/auth/verify-mfa': {
      post: {
        summary: 'Verify MFA token during login',
        tags: ['Authentication'],
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { token: { type: 'string' } } } } } },
        responses: { '200': { description: 'MFA verification result' } }
      }
    },
    '/auth/logout': {
      post: {
        summary: 'Logout and invalidate session',
        tags: ['Authentication'],
        responses: { '200': { description: 'Logout successful' } }
      }
    }
  }
};

module.exports = swaggerSpec;
