import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  FileJson,
  Network,
  RefreshCw,
  Search,
  Upload,
  X
} from 'lucide-react';
import {
  ALL_GRAPH_TYPES,
  DEFAULT_GRAPH_TYPES,
  GRAPH_ENTITY_TYPES,
  RISK_BAND_COLORS,
  RISK_BAND_ORDER,
  SEVERITY_COLORS,
  TYPE_COLORS,
  canIngestGraph,
  correlateGraph,
  describeIngestResult,
  fetchGraph,
  fetchGraphCluster,
  fetchGraphClusters,
  fetchGraphEntity,
  fetchGraphSummary,
  formatCount,
  ingestGraphBundles,
  parseIngestInput,
  riskBadgeTone
} from '../../lib/graphApi';
import { Badge, EmptyState, LoadingState, Notice } from '../triage/TriageUi';
import GraphCanvas from './GraphCanvas';
import GraphDetail from './GraphDetail';
import ClusterPanel from './ClusterPanel';

const CLUSTER_LIMIT = 50;
const BAND_SCORE = { critical: 90, high: 75, medium: 50, low: 10 };

function StatCard({ label, value, hint, accent }) {
  return (
    <div className="card graph-stat-card">
      <div style={{ fontSize: '0.66rem', letterSpacing: '0.07em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>{label}</div>
      <div style={{ fontSize: '1.5rem', fontWeight: 700, lineHeight: 1.2, marginTop: '0.15rem', color: accent || 'var(--text-main)' }}>{value}</div>
      {hint ? <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.1rem' }}>{hint}</div> : null}
    </div>
  );
}

function TypeFilterButton({ active, children, onClick }) {
  return (
    <button
      type="button"
      className={`graph-type-toggle${active ? ' active' : ''}`}
      aria-pressed={active}
      onClick={onClick}
    >
      {children}
    </button>
  );
}

/**
 * Security Graph workspace: summary metrics, source/type filters, an SVG graph,
 * an entity detail panel, correlation clusters and the bundle ingest panel.
 */
export default function SecurityGraphPage({ authData }) {
  const editable = canIngestGraph(authData);

  const [feedback, setFeedback] = useState(null);
  const [refreshKey, setRefreshKey] = useState(0);

  const [summary, setSummary] = useState(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [summaryError, setSummaryError] = useState('');
  const [clusters, setClusters] = useState([]);
  const [clustersLoading, setClustersLoading] = useState(true);
  const [clustersError, setClustersError] = useState('');

  const [source, setSource] = useState('');
  const [types, setTypes] = useState(DEFAULT_GRAPH_TYPES);
  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');
  const [clusterFilter, setClusterFilter] = useState('');

  const [graph, setGraph] = useState({ nodes: [], edges: [], meta: null });
  const [graphLoading, setGraphLoading] = useState(true);
  const [graphError, setGraphError] = useState('');

  const [selectedEntityId, setSelectedEntityId] = useState(null);
  const [entityDetail, setEntityDetail] = useState(null);
  const [entityLoading, setEntityLoading] = useState(false);
  const [entityError, setEntityError] = useState('');

  const [selectedClusterId, setSelectedClusterId] = useState(null);
  const [clusterDetail, setClusterDetail] = useState(null);
  const [clusterDetailLoading, setClusterDetailLoading] = useState(false);
  const [clusterDetailError, setClusterDetailError] = useState('');

  const [showIngest, setShowIngest] = useState(false);
  const [ingestText, setIngestText] = useState('');
  const [ingestError, setIngestError] = useState('');
  const [ingesting, setIngesting] = useState(false);
  const [correlating, setCorrelating] = useState(false);

  const typesKey = types.join(',');
  const defaultTypesKey = DEFAULT_GRAPH_TYPES.join(',');

  const loadSummary = useCallback(async () => {
    setSummaryLoading(true);
    setSummaryError('');
    try {
      setSummary(await fetchGraphSummary(authData));
    } catch (error) {
      setSummaryError(error.message || 'Failed to load the graph summary.');
    } finally {
      setSummaryLoading(false);
    }
  }, [authData]);

  const loadClusters = useCallback(async () => {
    setClustersLoading(true);
    setClustersError('');
    try {
      const data = await fetchGraphClusters(authData, { limit: CLUSTER_LIMIT });
      setClusters(Array.isArray(data?.clusters) ? data.clusters : []);
    } catch (error) {
      setClustersError(error.message || 'Failed to load correlation clusters.');
    } finally {
      setClustersLoading(false);
    }
  }, [authData]);

  const loadGraph = useCallback(async () => {
    setGraphLoading(true);
    setGraphError('');
    try {
      const data = await fetchGraph(authData, {
        source,
        types: typesKey ? typesKey.split(',') : [],
        search: appliedSearch,
        cluster: clusterFilter
      });
      setGraph({
        nodes: Array.isArray(data?.nodes) ? data.nodes : [],
        edges: Array.isArray(data?.edges) ? data.edges : [],
        meta: data?.meta || null
      });
    } catch (error) {
      setGraphError(error.message || 'Failed to load the security graph.');
    } finally {
      setGraphLoading(false);
    }
  }, [authData, source, typesKey, appliedSearch, clusterFilter]);

  useEffect(() => {
    if (!authData) return;
    loadSummary();
    loadClusters();
  }, [authData, refreshKey, loadSummary, loadClusters]);

  useEffect(() => {
    if (!authData) return;
    loadGraph();
  }, [authData, refreshKey, loadGraph]);

  useEffect(() => {
    if (!selectedEntityId || !authData) {
      setEntityDetail(null);
      setEntityError('');
      setEntityLoading(false);
      return undefined;
    }
    let cancelled = false;
    setEntityLoading(true);
    setEntityError('');
    fetchGraphEntity(authData, selectedEntityId)
      .then(data => {
        if (!cancelled) setEntityDetail(data);
      })
      .catch(error => {
        if (!cancelled) {
          setEntityDetail(null);
          setEntityError(error.message || 'Failed to load entity detail.');
        }
      })
      .finally(() => {
        if (!cancelled) setEntityLoading(false);
      });
    return () => { cancelled = true; };
  }, [authData, selectedEntityId, refreshKey]);

  useEffect(() => {
    if (!selectedClusterId || !authData) {
      setClusterDetail(null);
      setClusterDetailError('');
      setClusterDetailLoading(false);
      return undefined;
    }
    let cancelled = false;
    setClusterDetailLoading(true);
    setClusterDetailError('');
    fetchGraphCluster(authData, selectedClusterId)
      .then(data => {
        if (!cancelled) setClusterDetail(data);
      })
      .catch(error => {
        if (!cancelled) {
          setClusterDetail(null);
          setClusterDetailError(error.message || 'Failed to load cluster detail.');
        }
      })
      .finally(() => {
        if (!cancelled) setClusterDetailLoading(false);
      });
    return () => { cancelled = true; };
  }, [authData, selectedClusterId, refreshKey]);

  const hasActiveFilters = Boolean(
    source
    || appliedSearch
    || clusterFilter
    || typesKey !== defaultTypesKey
  );
  const activeCluster = useMemo(
    () => clusters.find(cluster => cluster.id === clusterFilter) || null,
    [clusters, clusterFilter]
  );

  const handleRefresh = () => setRefreshKey(value => value + 1);

  const resetFilters = () => {
    setSource('');
    setTypes(DEFAULT_GRAPH_TYPES);
    setSearchInput('');
    setAppliedSearch('');
    setClusterFilter('');
    setSelectedClusterId(null);
    setClusterDetail(null);
    setClusterDetailError('');
  };

  const handleSourceChange = event => {
    setSource(event.target.value);
    setClusterFilter('');
    setSelectedClusterId(null);
    setClusterDetail(null);
    setClusterDetailError('');
  };

  const toggleType = type => {
    setTypes(previous => {
      if (previous.includes(type)) {
        if (previous.length === 1) return previous;
        return previous.filter(item => item !== type);
      }
      return ALL_GRAPH_TYPES.filter(item => previous.includes(item) || item === type);
    });
  };

  const handleSearchSubmit = event => {
    event.preventDefault();
    setAppliedSearch(searchInput.trim());
    setClusterFilter('');
    setSelectedClusterId(null);
    setClusterDetail(null);
    setClusterDetailError('');
  };

  const handleSelectEntity = id => {
    setSelectedEntityId(id);
  };

  const handleClearEntity = () => {
    setSelectedEntityId(null);
    setEntityDetail(null);
    setEntityError('');
  };

  const handleSelectCluster = cluster => {
    if (!cluster) return;
    setSelectedClusterId(cluster.id);
    setClusterFilter(cluster.id);
    setClusterDetail(null);
    setClusterDetailError('');
  };

  const handleSelectClusterById = id => {
    const cluster = clusters.find(item => item.id === id);
    if (cluster) {
      handleSelectCluster(cluster);
      return;
    }
    setSelectedClusterId(id);
    setClusterFilter(id);
    setClusterDetail(null);
    setClusterDetailError('');
  };

  const handleClearCluster = () => {
    setSelectedClusterId(null);
    setClusterFilter('');
    setClusterDetail(null);
    setClusterDetailError('');
  };

  const handleCorrelate = async () => {
    if (!editable) return;
    setCorrelating(true);
    setFeedback(null);
    try {
      const result = await correlateGraph(authData);
      setFeedback({
        type: 'success',
        message: `Recomputed ${result.clusters?.total ?? 0} cluster(s) (${result.clusters?.cross_tool ?? 0} cross-tool) across ${result.findings ?? 0} findings; ${result.entities_updated ?? 0} risk score(s) updated.`
      });
      setRefreshKey(value => value + 1);
    } catch (error) {
      setFeedback({ type: 'error', message: error.message || 'Failed to recompute correlation clusters.' });
    } finally {
      setCorrelating(false);
    }
  };

  const handleFileChange = async event => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      setIngestText(text);
      setIngestError('');
    } catch {
      setIngestError('Could not read the selected file.');
    }
    event.target.value = '';
  };

  const handleIngest = async event => {
    event.preventDefault();
    if (!editable || ingesting) return;
    setIngestError('');
    let bundles;
    try {
      bundles = parseIngestInput(ingestText);
    } catch (error) {
      setIngestError(error.message || 'Invalid bundle payload.');
      return;
    }
    setIngesting(true);
    try {
      const result = await ingestGraphBundles(authData, bundles);
      setFeedback({ type: 'success', message: describeIngestResult(result) });
      setIngestText('');
      setIngestError('');
      setSelectedEntityId(null);
      setEntityDetail(null);
      setEntityError('');
      setSelectedClusterId(null);
      setClusterDetail(null);
      setClusterDetailError('');
      setClusterFilter('');
      setSource('');
      setSearchInput('');
      setAppliedSearch('');
      setRefreshKey(value => value + 1);
    } catch (error) {
      setIngestError(error.message || 'Failed to ingest the bundle.');
    } finally {
      setIngesting(false);
    }
  };

  const counts = summary?.counts;
  const findingsSummary = summary?.findings;
  const risk = findingsSummary?.risk;
  const bands = risk?.bands || {};
  const sources = summary?.available?.sources || [];
  const schemaVersions = findingsSummary?.by_schema_version || {};

  return (
    <div className="flex flex-col gap-4">
      <div className="page-header">
        <div>
          <h1 className="page-title">Unified Security Graph</h1>
          <p className="page-subtitle">Cross-tool correlation of findings, assets, identifiers, IOCs, ATT&amp;CK techniques and evidence</p>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
          <button type="button" className="btn btn-outline" onClick={handleRefresh} disabled={graphLoading || summaryLoading}>
            <RefreshCw size={15} /> Refresh
          </button>
          {editable ? (
            <>
              <button type="button" className="btn btn-outline" onClick={handleCorrelate} disabled={correlating}>
                {correlating ? 'Recomputing…' : 'Recompute clusters'}
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setShowIngest(value => !value)} aria-expanded={showIngest}>
                <Upload size={15} /> Ingest bundle
              </button>
            </>
          ) : null}
        </div>
      </div>

      {!editable ? (
        <Notice type="info">Read-only session: ingesting bundles and recomputing clusters require the editor role.</Notice>
      ) : null}

      {feedback ? (
        <Notice type={feedback.type} onDismiss={() => setFeedback(null)}>
          {feedback.message}
        </Notice>
      ) : null}

      {showIngest && editable ? (
        <div className="card" data-testid="ingest-panel">
          <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '0.5rem' }}>
            <div>
              <h2 className="section-title" style={{ fontSize: '1rem', margin: 0 }}>Ingest security-findings bundle</h2>
              <p style={{ fontSize: '0.76rem', color: 'var(--text-muted)', margin: '0.3rem 0 0' }}>
                Paste or upload a <code>security-findings</code> v0.1 or v0.2 bundle, an array of bundles, or <code>{'{ "bundles": [...] }'}</code>.
                Up to 20 bundles / 2000 findings per bundle are accepted; every bundle is validated before anything is stored.
              </p>
            </div>
            <button type="button" className="icon-button" onClick={() => setShowIngest(false)} aria-label="Close ingest panel" style={{ padding: '0.15rem', border: 'none' }}>
              <X size={16} />
            </button>
          </div>
          <form onSubmit={handleIngest} style={{ marginTop: '0.7rem' }}>
            <label htmlFor="graph-ingest-input" className="form-label">Bundle JSON</label>
            <textarea
              id="graph-ingest-input"
              aria-label="Bundle JSON"
              className="form-input"
              rows={9}
              value={ingestText}
              onChange={event => setIngestText(event.target.value)}
              placeholder={'{"schema_version": "0.2", "generated_at": "…", "source": {"tool": "…"}, "findings": [], "evidence": [], "summary": {…}}'}
              style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', resize: 'vertical' }}
            />
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center', marginTop: '0.6rem' }}>
              <label className="btn btn-outline" style={{ cursor: 'pointer', margin: 0 }}>
                <FileJson size={15} /> Load JSON file
                <input
                  type="file"
                  accept="application/json,.json"
                  aria-label="Upload bundle file"
                  onChange={handleFileChange}
                  style={{ display: 'none' }}
                />
              </label>
              <button type="submit" className="btn btn-primary" disabled={ingesting}>
                <Upload size={15} /> {ingesting ? 'Ingesting…' : 'Ingest bundles'}
              </button>
              <button
                type="button"
                className="btn btn-outline"
                onClick={() => { setIngestText(''); setIngestError(''); }}
                disabled={ingesting}
              >
                Clear
              </button>
            </div>
          </form>
          {ingestError ? (
            <div style={{ marginTop: '0.6rem' }}>
              <Notice type="error" onDismiss={() => setIngestError('')}>{ingestError}</Notice>
            </div>
          ) : null}
        </div>
      ) : null}

      {summaryError ? <Notice type="error" onDismiss={() => setSummaryError('')}>{summaryError}</Notice> : null}

      {summaryLoading && !summary ? (
        <div className="card"><LoadingState label="Loading graph summary…" /></div>
      ) : summary ? (
        <>
          <div className="graph-stats-grid" aria-label="Graph summary metrics">
            <StatCard
              label="Findings"
              value={formatCount(counts.by_type.finding)}
              hint={`${schemaVersions['0.2'] || 0} v0.2 · ${schemaVersions['0.1'] || 0} v0.1`}
            />
            <StatCard label="Assets" value={formatCount(counts.by_type.asset)} hint={`${formatCount(counts.by_type.identifier)} identifiers`} />
            <StatCard label="Identifiers" value={formatCount(counts.by_type.identifier)} hint={summary.available?.identifier_kinds?.join(', ') || 'CVE / GHSA / advisory'} />
            <StatCard label="IOCs" value={formatCount(counts.by_type.ioc)} hint={summary.available?.ioc_kinds?.join(', ') || 'from source attributes'} />
            <StatCard label="ATT&CK techniques" value={formatCount(counts.by_type.technique)} hint="from TTP attributes & references" />
            <StatCard label="Evidence" value={formatCount(counts.by_type.evidence)} hint={`${formatCount(counts.by_edge_type.evidence_related || 0)} shared-hash link(s)`} />
            <StatCard
              label="Correlation clusters"
              value={formatCount(counts.clusters)}
              hint={`${counts.cross_tool_clusters} cross-tool · ${counts.same_tool_clusters} single-tool`}
            />
            <StatCard
              label="High-risk findings"
              value={formatCount(risk?.high_risk || 0)}
              hint={`avg risk ${risk?.average ?? 0} · max ${risk?.max ?? 0}`}
              accent="#f87171"
            />
          </div>

          <div className="card graph-overview" aria-label="Risk and source overview">
            <div className="graph-overview-row">
              <span className="graph-overview-label">Risk bands</span>
              {RISK_BAND_ORDER.map(band => (
                <Badge key={band} tone={riskBadgeTone(BAND_SCORE[band])}>
                  <span aria-hidden="true" style={{ width: '7px', height: '7px', borderRadius: '50%', background: RISK_BAND_COLORS[band], display: 'inline-block' }} />
                  {band} {bands[band] || 0}
                </Badge>
              ))}
              <span style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>
                {counts.findings_clustered} clustered · {counts.findings_unclustered} unclustered findings
              </span>
            </div>
            <div className="graph-overview-row">
              <span className="graph-overview-label">Sources</span>
              {sources.length === 0 ? <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>No sources ingested yet</span> : null}
              {sources.map(entry => (
                <Badge key={entry.tool} tone="muted" title={`${entry.findings} findings`}>
                  {entry.tool} · {entry.findings}
                </Badge>
              ))}
            </div>
          </div>
        </>
      ) : null}

      <div className="card">
        <div className="graph-filter-row">
          <div className="graph-filter-group">
            <label htmlFor="graph-source-filter" className="form-label">Source</label>
            <select
              id="graph-source-filter"
              className="form-input form-select"
              value={source}
              onChange={handleSourceChange}
              aria-label="Source filter"
              style={{ minWidth: '160px' }}
            >
              <option value="">All sources</option>
              {sources.map(entry => <option key={entry.tool} value={entry.tool}>{entry.tool} ({entry.findings})</option>)}
            </select>
          </div>

          <div className="graph-filter-group" style={{ flex: 1 }}>
            <span className="form-label">Entity types</span>
            <div role="group" aria-label="Entity type filter" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
              <TypeFilterButton active={typesKey === ALL_GRAPH_TYPES.join(',')} onClick={() => setTypes(ALL_GRAPH_TYPES)}>
                All types
              </TypeFilterButton>
              {GRAPH_ENTITY_TYPES.map(type => (
                <TypeFilterButton key={type.id} active={types.includes(type.id)} onClick={() => toggleType(type.id)}>
                  {type.label}
                </TypeFilterButton>
              ))}
            </div>
          </div>

          <form onSubmit={handleSearchSubmit} role="search" className="graph-filter-group" style={{ minWidth: '230px', flex: 1 }}>
            <label htmlFor="graph-search-input" className="form-label">Search</label>
            <div style={{ display: 'flex', gap: '0.35rem' }}>
              <input
                id="graph-search-input"
                className="form-input"
                type="search"
                aria-label="Search graph"
                placeholder="Finding, asset, IOC, technique…"
                value={searchInput}
                onChange={event => setSearchInput(event.target.value)}
                maxLength={160}
              />
              <button type="submit" className="btn btn-outline" aria-label="Apply search" style={{ padding: '0.35rem 0.6rem' }}>
                <Search size={15} />
              </button>
              {appliedSearch ? (
                <button
                  type="button"
                  className="btn btn-outline"
                  aria-label="Clear search"
                  onClick={() => { setSearchInput(''); setAppliedSearch(''); }}
                  style={{ padding: '0.35rem 0.5rem' }}
                >
                  <X size={15} />
                </button>
              ) : null}
            </div>
          </form>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center', marginTop: '0.6rem', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', alignItems: 'center' }}>
            {clusterFilter ? (
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                <Badge tone="primary">cluster: {activeCluster?.title || clusterFilter}</Badge>
                <button type="button" className="icon-button" onClick={handleClearCluster} aria-label="Remove cluster filter" style={{ padding: '0.1rem', border: 'none' }}>
                  <X size={13} />
                </button>
              </span>
            ) : null}
            {appliedSearch ? <Badge tone="muted">search: {appliedSearch}</Badge> : null}
            {source ? <Badge tone="muted">source: {source}</Badge> : null}
            {hasActiveFilters ? (
              <button type="button" className="btn btn-outline" onClick={resetFilters} style={{ padding: '0.22rem 0.55rem', fontSize: '0.7rem' }}>
                Reset filters
              </button>
            ) : null}
          </div>
          <div className="graph-legend" aria-label="Graph legend">
            <span className="graph-overview-label">Findings by severity</span>
            {Object.entries(SEVERITY_COLORS).map(([severity, color]) => (
              <span key={severity} className="graph-legend-item">
                <span aria-hidden="true" style={{ width: '8px', height: '8px', borderRadius: '50%', background: color, display: 'inline-block' }} />
                {severity}
              </span>
            ))}
            <span className="graph-overview-label" style={{ marginLeft: '0.35rem' }}>Entities</span>
            {['asset', 'identifier', 'ioc', 'technique', 'evidence'].map(type => (
              <span key={type} className="graph-legend-item">
                <span aria-hidden="true" style={{ width: '8px', height: '8px', borderRadius: '50%', background: TYPE_COLORS[type], display: 'inline-block' }} />
                {type}
              </span>
            ))}
          </div>
        </div>
      </div>

      <div className="graph-workspace">
        <div className="card">
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', marginBottom: '0.5rem' }}>
            <h2 className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
              <Network size={16} /> Graph
            </h2>
            {graph.meta ? (
              <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                {formatCount(graph.meta.nodes)} nodes · {formatCount(graph.meta.edges)} edges · {formatCount(graph.meta.matched_findings)} matched / {formatCount(graph.meta.included_findings)} included findings
              </span>
            ) : null}
          </div>

          {graphError ? <Notice type="error" onDismiss={() => setGraphError('')}>{graphError}</Notice> : null}
          {graph.meta?.truncated ? (
            <div style={{ marginBottom: '0.5rem' }}>
              <Notice type="warning">
                The subgraph was truncated to {graph.meta.node_limit} nodes / {graph.meta.edge_limit} edges. Narrow the filters or focus a cluster to see the rest.
              </Notice>
            </div>
          ) : null}

          {graphLoading && graph.nodes.length === 0 ? <LoadingState label="Loading security graph…" /> : null}
          {!graphLoading && !graphError && graph.nodes.length === 0 ? (
            <EmptyState icon={Network} title={hasActiveFilters ? 'No entities match these filters' : 'No graph data yet'}>
              {hasActiveFilters
                ? 'Clear or relax the source, type, search or cluster filters to see more of the graph.'
                : 'Ingest one or more security-findings bundles to normalize findings into the graph and start correlating them across tools.'}
            </EmptyState>
          ) : null}
          {graph.nodes.length > 0 ? (
            <GraphCanvas
              nodes={graph.nodes}
              edges={graph.edges}
              selectedId={selectedEntityId}
              activeClusterId={clusterFilter || null}
              onSelect={handleSelectEntity}
            />
          ) : null}
          {graphLoading && graph.nodes.length > 0 ? (
            <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: '0.35rem' }}>Refreshing graph…</div>
          ) : null}
        </div>

        <GraphDetail
          detail={entityDetail}
          loading={entityLoading}
          error={entityError}
          onClose={handleClearEntity}
          onSelectEntity={handleSelectEntity}
          onSelectCluster={handleSelectClusterById}
        />
      </div>

      <ClusterPanel
        clusters={clusters}
        loading={clustersLoading}
        error={clustersError}
        selectedClusterId={selectedClusterId}
        clusterFilter={clusterFilter}
        clusterDetail={clusterDetail}
        clusterDetailLoading={clusterDetailLoading}
        clusterDetailError={clusterDetailError}
        onSelectCluster={handleSelectCluster}
        onClearCluster={handleClearCluster}
        onSelectEntity={handleSelectEntity}
      />
    </div>
  );
}
