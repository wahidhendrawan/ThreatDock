'use strict';

/**
 * Unified Security Graph API.
 *
 *   POST /api/graph/ingest              editor   ingest security-findings v0.1/v0.2 bundle(s)
 *   POST /api/graph/correlate           editor   recompute clusters + risk scores
 *   GET  /api/graph/summary             viewer   tenant graph overview
 *   GET  /api/graph                     viewer   filtered subgraph
 *   GET  /api/graph/entities/:id        viewer   entity detail + neighbours + findings/evidence
 *   GET  /api/graph/clusters            viewer   correlation clusters
 *   GET  /api/graph/clusters/:id        viewer   cluster detail + member findings
 *
 * Every endpoint is tenant-scoped through req.tenant_id (set by the auth
 * middleware) and rate-limited / mounted through mountApi in app.js, so each
 * route is also available under /api/v1/graph. See docs/SECURITY_GRAPH.md.
 */

const express = require('express');
const { requireRole } = require('../services/identity');
const { auditLog } = require('../services/audit');
const engine = require('../services/securityGraph');
const { createSecurityGraphService } = require('../services/securityGraphService');

const MAX_ID_LENGTH = 128;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/;

function isValidId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_ID_LENGTH && ID_PATTERN.test(value);
}

function extractBundles(body) {
  if (Array.isArray(body)) return { bundles: body };
  if (body && typeof body === 'object') {
    if (Array.isArray(body.bundles)) return { bundles: body.bundles };
    if (body.bundle && typeof body.bundle === 'object' && !Array.isArray(body.bundle)) return { bundles: [body.bundle] };
    if (body.schema_version && Array.isArray(body.findings)) return { bundles: [body] };
  }
  return { error: 'Request body must be a security-findings bundle, an array of bundles, or { "bundles": [...] }' };
}

function wrap(handler) {
  return async function wrapped(req, res, next) {
    try {
      await handler(req, res, next);
    } catch (error) {
      console.error('Security graph API error:', error);
      if (res.headersSent) return next(error);
      return res.status(500).json({ error: 'Security graph request failed' });
    }
  };
}

function withoutEnvelope(result) {
  const { ok, status, ...payload } = result || {};
  void ok;
  void status;
  return payload;
}

module.exports = function createGraphRouter(db, options = {}) {
  const router = express.Router();
  const service = options.service || createSecurityGraphService({ db, store: options.store });

  async function resolveQuery(req, res, kind) {
    const result = kind === 'clusters'
      ? await service.getClusters(req.tenant_id, req.query || {})
      : await service.getGraph(req.tenant_id, req.query || {});
    if (result && result.ok === false) {
      res.status(result.status || 400).json({ error: result.error, details: result.details || [] });
      return null;
    }
    return result;
  }

  router.post('/ingest', requireRole('editor'), wrap(async (req, res) => {
    const extracted = extractBundles(req.body);
    if (extracted.error) return res.status(400).json({ error: extracted.error });
    if (!extracted.bundles.length) return res.status(400).json({ error: 'At least one bundle is required' });

    const result = await service.ingestBundles(req.tenant_id, extracted.bundles, { actor: req.user });
    if (!result.ok) {
      return res.status(result.status || 400).json({ error: result.error, details: result.details || [] });
    }

    await auditLog(db, {
      tenant_id: req.tenant_id,
      actor: req.user,
      event_name: 'graph_ingest',
      status: 'success',
      entity_type: 'graph',
      entity_id: result.ingestion_id,
      metadata: {
        sources: result.sources,
        schema_versions: result.schema_versions,
        bundles: result.summary.bundles,
        findings: result.summary.findings,
        clusters: result.summary.clusters.total,
        entities_created: result.summary.entities.created,
        entities_updated: result.summary.entities.updated
      }
    });
    return res.status(200).json(result);
  }));

  router.post('/correlate', requireRole('editor'), wrap(async (req, res) => {
    const result = await service.correlate(req.tenant_id);
    await auditLog(db, {
      tenant_id: req.tenant_id,
      actor: req.user,
      event_name: 'graph_correlate',
      status: 'success',
      entity_type: 'graph',
      metadata: {
        clusters: result.clusters.total,
        cross_tool_clusters: result.clusters.cross_tool,
        entities_updated: result.entities_updated
      }
    });
    return res.status(200).json(result);
  }));

  router.get('/summary', requireRole('viewer'), wrap(async (req, res) => {
    const summary = await service.getSummary(req.tenant_id);
    return res.json(summary);
  }));

  router.get('/clusters', requireRole('viewer'), wrap(async (req, res) => {
    const result = await resolveQuery(req, res, 'clusters');
    if (!result) return undefined;
    return res.json(withoutEnvelope(result));
  }));

  router.get('/clusters/:id', requireRole('viewer'), wrap(async (req, res) => {
    const { id } = req.params;
    if (!isValidId(id)) return res.status(400).json({ error: 'Invalid cluster id' });
    const detail = await service.getCluster(req.tenant_id, id);
    if (!detail) return res.status(404).json({ error: 'Cluster not found' });
    return res.json(detail);
  }));

  router.get('/entities/:id', requireRole('viewer'), wrap(async (req, res) => {
    const { id } = req.params;
    if (!isValidId(id)) return res.status(400).json({ error: 'Invalid entity id' });
    const detail = await service.getEntity(req.tenant_id, id);
    if (!detail) return res.status(404).json({ error: 'Entity not found' });
    return res.json(detail);
  }));

  router.get('/', requireRole('viewer'), wrap(async (req, res) => {
    const result = await resolveQuery(req, res, 'graph');
    if (!result) return undefined;
    return res.json(withoutEnvelope(result));
  }));

  return router;
};

module.exports.isValidId = isValidId;
module.exports.extractBundles = extractBundles;
module.exports.LIMITS = engine.LIMITS;
