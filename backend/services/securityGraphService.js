'use strict';

/**
 * Unified Security Graph service — orchestration layer.
 *
 * Validates and ingests security-findings bundles, merges them into the
 * tenant's stored graph, recomputes correlation clusters and risk scores, and
 * serves the read models used by the graph API and the Security Graph UI.
 *
 * Pure graph logic lives in services/securityGraph.js; SQL lives in
 * services/securityGraphStore.js. This module owns transactions and counters.
 */

const engine = require('./securityGraph');
const defaultStore = require('./securityGraphStore');

function describeValidationError(error) {
  return engine.formatValidationError(error);
}

function cloneGraph(graph) {
  return {
    entities: new Map([...graph.entities].map(([id, entity]) => [id, { ...entity, properties: entity.properties, sources: [...(entity.sources || [])] }])),
    edges: new Map([...graph.edges].map(([id, edge]) => [id, { ...edge, properties: edge.properties, sources: [...(edge.sources || [])] }])),
    clusters: new Map(graph.clusters || [])
  };
}

async function runInTransaction(db, work) {
  if (db && typeof db.transaction === 'function') return db.transaction(work);
  return work(db);
}

function createSecurityGraphService(options = {}) {
  const db = options.db;
  const store = options.store || defaultStore;
  const now = typeof options.now === 'function' ? options.now : () => new Date();

  if (!db) throw new Error('createSecurityGraphService requires a database adapter');

  function sourceVersionSummary(bundles) {
    const tools = [...new Set(bundles.map(bundle => bundle.source?.tool).filter(Boolean))].sort();
    const versions = [...new Set(bundles.map(bundle => bundle.schema_version).filter(Boolean))].sort();
    return {
      tools,
      source_tool: tools.length === 1 ? tools[0] : (tools.length > 1 ? 'multi-source' : 'unknown'),
      schema_version: versions.length === 1 ? versions[0] : (versions.length > 1 ? 'mixed' : null)
    };
  }

  function limitErrors(bundles) {
    const errors = [];
    if (!Array.isArray(bundles) || bundles.length === 0) {
      return [{ path: '$.bundles', message: 'at least one bundle is required' }];
    }
    if (bundles.length > engine.LIMITS.bundlesPerRequest) {
      errors.push({ path: '$.bundles', message: `at most ${engine.LIMITS.bundlesPerRequest} bundles may be ingested per request` });
    }
    let totalFindings = 0;
    let totalEvidence = 0;
    bundles.forEach((bundle, index) => {
      const findings = Array.isArray(bundle?.findings) ? bundle.findings.length : 0;
      const evidence = Array.isArray(bundle?.evidence) ? bundle.evidence.length : 0;
      totalFindings += findings;
      totalEvidence += evidence;
      if (findings > engine.LIMITS.findingsPerBundle) {
        errors.push({ path: `$.bundles[${index}].findings`, message: `bundle has ${findings} findings; the limit is ${engine.LIMITS.findingsPerBundle}` });
      }
      if (evidence > engine.LIMITS.evidencePerBundle) {
        errors.push({ path: `$.bundles[${index}].evidence`, message: `bundle has ${evidence} evidence records; the limit is ${engine.LIMITS.evidencePerBundle}` });
      }
    });
    if (totalFindings > engine.LIMITS.findingsPerIngest) {
      errors.push({ path: '$.bundles', message: `request has ${totalFindings} findings; the limit is ${engine.LIMITS.findingsPerIngest}` });
    }
    return errors;
  }

  /**
   * Validate, normalize and persist one or more bundles for a tenant.
   *
   * `bundles` may contain v0.1 and v0.2 bundles from different tools. The
   * whole request is rejected if any bundle fails schema or contract
   * validation, so a partially valid request never leaves partial graph state.
   */
  async function ingestBundles(tenantId, rawBundles, ingestOptions = {}) {
    const bundles = Array.isArray(rawBundles) ? rawBundles : (rawBundles ? [rawBundles] : []);
    const limit = limitErrors(bundles);
    if (limit.length) {
      return { ok: false, status: 413, error: 'Ingest payload exceeds the configured size limits', details: limit };
    }

    const failures = [];
    const validBundles = [];
    bundles.forEach((bundle, index) => {
      const result = engine.validateBundle(bundle);
      if (!result.valid) {
        failures.push({
          bundle: index,
          source_tool: result.sourceTool,
          schema_version: result.schemaVersion,
          errors: result.errors.map(describeValidationError)
        });
      } else {
        validBundles.push(bundle);
      }
    });
    if (failures.length) {
      return { ok: false, status: 400, error: 'Bundle validation failed', details: failures };
    }

    const incoming = engine.mergeGraphs(validBundles.map(bundle => engine.buildGraphFromBundle(bundle)));
    const totalFindings = validBundles.reduce((sum, bundle) => sum + (bundle.findings?.length || 0), 0);
    const totalEvidence = validBundles.reduce((sum, bundle) => sum + (bundle.evidence?.length || 0), 0);
    const sourceSummary = sourceVersionSummary(validBundles);
    const ingestedAt = now().toISOString();
    const bundleHash = store.hashPayload(validBundles.length === 1 ? validBundles[0] : validBundles);

    const outcome = await runInTransaction(db, async tx => {
      const existing = await store.loadTenantGraph(tx, tenantId);

      const existingFindingIds = [...existing.entities.values()].filter(entity => entity.type === 'finding').map(entity => entity.id);
      const newFindingIds = [...incoming.entities.values()]
        .filter(entity => entity.type === 'finding')
        .map(entity => entity.id)
        .filter(id => !existing.entities.has(id));
      if (existingFindingIds.length + newFindingIds.length > engine.LIMITS.tenantFindings) {
        return {
          ok: false,
          status: 413,
          error: `Tenant finding limit exceeded: ${existingFindingIds.length + newFindingIds.length} > ${engine.LIMITS.tenantFindings}`
        };
      }

      const merged = cloneGraph(existing);

      // Merge entities. `contentTouched` holds entities whose content changed
      // or that are new; unchanged rows are not rewritten (idempotent ingest).
      const contentTouched = new Set();
      const entityCounts = { created: 0, updated: 0, unchanged: 0 };
      const findCounts = { created: 0, updated: 0, unchanged: 0 };
      for (const [id, incomingEntity] of incoming.entities) {
        const prior = existing.entities.get(id);
        const mergedEntity = prior ? engine.mergeEntity(prior, incomingEntity) : incomingEntity;
        mergedEntity.content_hash = engine.entityContentHash(mergedEntity);
        merged.entities.set(id, mergedEntity);
        if (!prior) {
          entityCounts.created += 1;
          contentTouched.add(id);
          if (mergedEntity.type === 'finding') findCounts.created += 1;
        } else if (mergedEntity.content_hash !== prior.content_hash) {
          entityCounts.updated += 1;
          contentTouched.add(id);
          if (mergedEntity.type === 'finding') findCounts.updated += 1;
        } else {
          entityCounts.unchanged += 1;
          if (mergedEntity.type === 'finding') findCounts.unchanged += 1;
        }
      }

      // Merge incoming edges first, then let the engine link evidence records
      // that share a content hash across the existing and newly ingested graph
      // (incremental ingests must produce the same evidence_related edges as a
      // single multi-bundle request).
      const incomingEdgeIds = new Set();
      for (const [id, incomingEdge] of incoming.edges) {
        const prior = existing.edges.get(id);
        const mergedEdge = prior ? engine.mergeEdge(prior, incomingEdge) : incomingEdge;
        merged.edges.set(id, mergedEdge);
        incomingEdgeIds.add(id);
      }
      engine.linkRelatedEvidence({ entities: merged.entities, edges: merged.edges });

      const edgeTouched = new Set();
      const edgeCounts = { created: 0, updated: 0, unchanged: 0 };
      for (const [id, edge] of merged.edges) {
        edge.content_hash = engine.edgeContentHash(edge);
        const prior = existing.edges.get(id);
        if (!incomingEdgeIds.has(id)) {
          // Edge created or enriched by cross-bundle evidence linking.
          if (!prior) {
            edgeCounts.created += 1;
            edgeTouched.add(id);
          } else if (edge.content_hash !== prior.content_hash) {
            edgeCounts.updated += 1;
            edgeTouched.add(id);
          }
          continue;
        }
        if (!prior) {
          edgeCounts.created += 1;
          edgeTouched.add(id);
        } else if (edge.content_hash !== prior.content_hash) {
          edgeCounts.updated += 1;
          edgeTouched.add(id);
        } else {
          edgeCounts.unchanged += 1;
        }
      }

      // Correlate on the merged graph and apply recomputed risk scores.
      const correlation = engine.correlateGraph({ entities: merged.entities, edges: merged.edges }, { now: ingestedAt });
      const riskTouched = new Set();
      for (const update of correlation.entityUpdates) {
        const entity = merged.entities.get(update.id);
        if (!entity) continue;
        const prior = existing.entities.get(update.id);
        const priorBreakdown = prior ? JSON.stringify(prior.risk_breakdown || {}) : null;
        const nextBreakdown = JSON.stringify(update.risk_breakdown || {});
        const changed = !prior || Number(prior.risk_score) !== update.risk_score || priorBreakdown !== nextBreakdown;
        entity.risk_score = update.risk_score;
        entity.risk_breakdown = update.risk_breakdown;
        if (changed) riskTouched.add(update.id);
      }
      merged.clusters = new Map(correlation.clusters.map(cluster => [cluster.id, cluster]));

      const entitiesToWrite = [...new Set([...contentTouched, ...riskTouched])]
        .map(id => merged.entities.get(id))
        .filter(Boolean);
      const riskOnlyUpdated = [...riskTouched].filter(id => existing.entities.has(id) && !contentTouched.has(id)).length;

      await store.upsertEntities(tx, tenantId, entitiesToWrite);
      await store.upsertEdges(tx, tenantId, [...edgeTouched].map(id => merged.edges.get(id)).filter(Boolean));
      await store.replaceClusters(tx, tenantId, correlation.clusters);

      const ingestionId = await store.recordIngestion(tx, tenantId, {
        source_tool: sourceSummary.source_tool,
        source_tools: sourceSummary.tools,
        schema_version: sourceSummary.schema_version,
        bundle_hash: bundleHash,
        bundle_count: validBundles.length,
        findings_count: totalFindings,
        evidence_count: totalEvidence,
        entities_created: entityCounts.created,
        entities_updated: entityCounts.updated,
        entities_unchanged: entityCounts.unchanged,
        edges_created: edgeCounts.created,
        edges_updated: edgeCounts.updated,
        edges_unchanged: edgeCounts.unchanged,
        cluster_count: correlation.clusters.length,
        status: 'completed',
        created_by: ingestOptions.actor?.name || ingestOptions.actor?.email || ingestOptions.actor?.sub || null
      });

      const clusterViews = correlation.clusters.slice(0, engine.LIMITS.clusters).map(cluster => engine.clusterSummaryView(cluster, merged));

      return {
        ok: true,
        status: 200,
        ingestion_id: ingestionId,
        ingested_at: ingestedAt,
        sources: sourceSummary.tools,
        schema_versions: [...new Set(validBundles.map(bundle => bundle.schema_version))].sort(),
        summary: {
          bundles: validBundles.length,
          findings: totalFindings,
          evidence: totalEvidence,
          entities: {
            created: entityCounts.created,
            updated: entityCounts.updated,
            unchanged: entityCounts.unchanged,
            risk_updated: riskOnlyUpdated
          },
          findings_detail: findCounts,
          edges: { created: edgeCounts.created, updated: edgeCounts.updated, unchanged: edgeCounts.unchanged },
          clusters: {
            total: correlation.clusters.length,
            cross_tool: correlation.clusters.filter(cluster => cluster.cross_tool).length,
            same_tool: correlation.clusters.filter(cluster => !cluster.cross_tool).length
          }
        },
        results: validBundles.map((bundle, index) => ({
          index,
          source_tool: bundle.source.tool,
          schema_version: bundle.schema_version,
          findings: bundle.findings.length,
          evidence: bundle.evidence.length
        })),
        clusters: clusterViews
      };
    });

    return outcome;
  }

  /** Recompute correlation clusters and risk scores from stored entities/edges. */
  async function correlate(tenantId) {
    const correlatedAt = now().toISOString();
    return runInTransaction(db, async tx => {
      const existing = await store.loadTenantGraph(tx, tenantId);
      const graph = cloneGraph(existing);
      // Heal missing cross-bundle evidence links (for example a graph ingested
      // before evidence-hash linking existed) before correlating.
      engine.linkRelatedEvidence({ entities: graph.entities, edges: graph.edges });
      const changedEdges = [];
      for (const [id, edge] of graph.edges) {
        edge.content_hash = engine.edgeContentHash(edge);
        const prior = existing.edges.get(id);
        if (!prior || edge.content_hash !== prior.content_hash) changedEdges.push(edge);
      }
      const correlation = engine.correlateGraph({ entities: graph.entities, edges: graph.edges }, { now: correlatedAt });
      const changed = [];
      for (const update of correlation.entityUpdates) {
        const entity = graph.entities.get(update.id);
        if (!entity) continue;
        const prior = existing.entities.get(update.id);
        const priorBreakdown = prior ? JSON.stringify(prior.risk_breakdown || {}) : null;
        const nextBreakdown = JSON.stringify(update.risk_breakdown || {});
        if (!prior || Number(prior.risk_score) !== update.risk_score || priorBreakdown !== nextBreakdown) {
          entity.risk_score = update.risk_score;
          entity.risk_breakdown = update.risk_breakdown;
          changed.push(entity);
        }
      }
      await store.upsertEntities(tx, tenantId, changed);
      await store.upsertEdges(tx, tenantId, changedEdges);
      await store.replaceClusters(tx, tenantId, correlation.clusters);
      graph.clusters = new Map(correlation.clusters.map(cluster => [cluster.id, cluster]));

      return {
        ok: true,
        correlated_at: correlatedAt,
        findings: [...graph.entities.values()].filter(entity => entity.type === 'finding').length,
        entities_updated: changed.length,
        edges_updated: changedEdges.length,
        clusters: {
          total: correlation.clusters.length,
          cross_tool: correlation.clusters.filter(cluster => cluster.cross_tool).length,
          same_tool: correlation.clusters.filter(cluster => !cluster.cross_tool).length
        },
        clusters_list: correlation.clusters.slice(0, engine.LIMITS.clusters).map(cluster => engine.clusterSummaryView(cluster, graph))
      };
    });
  }

  async function getSummary(tenantId) {
    const graph = await store.loadTenantGraph(db, tenantId);
    const summary = engine.summarizeGraph(graph, { now: now().toISOString() });
    const [recent, total] = await Promise.all([
      store.listIngestions(db, tenantId, 10),
      store.countIngestions(db, tenantId)
    ]);
    summary.ingestions = {
      total,
      last: recent[0] || null,
      recent
    };
    summary.generated_at = now().toISOString();
    return summary;
  }

  async function getGraph(tenantId, query = {}) {
    const { filters, errors } = engine.parseGraphQuery(query);
    if (errors.length) {
      return { ok: false, status: 400, error: 'Invalid graph query', details: errors };
    }
    const graph = await store.loadTenantGraph(db, tenantId);
    return { ok: true, ...engine.buildGraphView(graph, filters) };
  }

  async function getEntity(tenantId, entityId) {
    const graph = await store.loadTenantGraph(db, tenantId);
    return engine.buildEntityDetail(graph, entityId);
  }

  async function getClusters(tenantId, query = {}) {
    const { filters, errors } = engine.parseClusterQuery(query);
    if (errors.length) {
      return { ok: false, status: 400, error: 'Invalid cluster query', details: errors };
    }
    const graph = await store.loadTenantGraph(db, tenantId);
    return { ok: true, ...engine.listClusters(graph, filters) };
  }

  async function getCluster(tenantId, clusterId) {
    const graph = await store.loadTenantGraph(db, tenantId);
    const cluster = graph.clusters.get(clusterId);
    if (!cluster) return null;
    return engine.clusterDetailView(cluster, graph);
  }

  return {
    ingestBundles,
    correlate,
    getSummary,
    getGraph,
    getEntity,
    getClusters,
    getCluster
  };
}

module.exports = {
  createSecurityGraphService,
  runInTransaction,
  describeValidationError
};
