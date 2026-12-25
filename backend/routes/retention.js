/**
 * Admin operational endpoints for data retention and handoff partitioning.
 *
 *   GET  /api/retention/status  — retention config, table sizes and partition state
 *   POST /api/retention/run     — run retention for one target or all datasets
 *
 * Retention is global (it spans tenants), so both endpoints require the admin
 * role. Every run writes a `retention_run` audit event.
 */
const express = require('express');
const { requireRole } = require('../services/identity');
const { auditLog } = require('../services/audit');
const retention = require('../services/retention');

const RUN_FIELDS = ['target', 'days'];
const TARGETS = ['all', 'handoffs', 'alerts', 'audit'];

module.exports = function createRetentionRouter(db) {
  const router = express.Router();

  router.get('/status', requireRole('admin'), async (req, res) => {
    try {
      const status = await retention.getRetentionStatus(db, process.env);
      return res.json(status);
    } catch (err) {
      console.error('Retention status failed:', err.message);
      return res.status(500).json({ error: 'Could not read retention status' });
    }
  });

  router.post('/run', requireRole('admin'), async (req, res) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      for (const key of Object.keys(body)) {
        if (!RUN_FIELDS.includes(key)) {
          return res.status(400).json({ error: `Unknown retention field: ${key}` });
        }
      }
      const target = body.target === undefined || body.target === null || body.target === ''
        ? 'all'
        : String(body.target).trim().toLowerCase();
      if (!TARGETS.includes(target)) {
        return res.status(400).json({ error: `target must be one of: ${TARGETS.join(', ')}` });
      }

      let days;
      if (body.days !== undefined && body.days !== null && body.days !== '') {
        if (target === 'all') {
          return res.status(400).json({ error: 'days can only be provided when target is handoffs, alerts or audit' });
        }
        if (typeof body.days !== 'number' && typeof body.days !== 'string') {
          return res.status(400).json({
            error: `days must be an integer between ${retention.MIN_RETENTION_DAYS} and ${retention.MAX_RETENTION_DAYS}`
          });
        }
        days = Number(body.days);
        if (!Number.isInteger(days) || days < retention.MIN_RETENTION_DAYS || days > retention.MAX_RETENTION_DAYS) {
          return res.status(400).json({
            error: `days must be an integer between ${retention.MIN_RETENTION_DAYS} and ${retention.MAX_RETENTION_DAYS}`
          });
        }
      }

      const result = await retention.runRetention(db, { target, days, env: process.env });
      await auditLog(db, {
        tenant_id: req.tenant_id,
        actor: req.user,
        event_name: 'retention_run',
        entity_type: 'retention',
        entity_id: target,
        status: 'success',
        metadata: {
          target,
          days: days ?? null,
          results: result.results
        }
      });
      return res.json(result);
    } catch (err) {
      console.error('Retention run failed:', err.message);
      return res.status(500).json({ error: 'Retention run failed' });
    }
  });

  return router;
};

module.exports.TARGETS = TARGETS;
