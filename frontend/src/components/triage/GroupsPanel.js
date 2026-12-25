import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, Layers, RefreshCw, Send, Search } from 'lucide-react';
import {
  DEFAULT_FUZZY_THRESHOLD,
  FUZZY_THRESHOLD_OPTIONS,
  GROUP_DEDUPE_MODES,
  formatDateShort,
  formatNumber,
  pluralize
} from '../../lib/triageApi';
import { Badge, EmptyState, LoadingState, Notice, severityTone } from './TriageUi';

const GROUP_KIND_LABELS = {
  cve: 'CVE',
  ghsa: 'GHSA',
  title: 'Title',
  fuzzy: 'Fuzzy',
  alert: 'Singleton'
};

function memberStatusTone(status) {
  if (status === 'Resolved') return 'success';
  if (status === 'In Progress') return 'warning';
  if (status === 'Open') return 'danger';
  return 'muted';
}

/**
 * Duplicate / correlation clusters from GET /api/alerts/groups. Each cluster
 * can be triaged or handed off as one unit.
 */
export default function GroupsPanel({
  data,
  loading = false,
  error = '',
  filters = {},
  onFiltersChange,
  onRefresh,
  editable = true,
  onTriageCluster,
  onHandoffCluster
}) {
  const [expanded, setExpanded] = useState(() => new Set());
  const [searchDraft, setSearchDraft] = useState(filters.search || '');

  useEffect(() => {
    setSearchDraft(filters.search || '');
  }, [filters.search]);

  const applyFilters = (patch) => {
    if (onFiltersChange) onFiltersChange({ ...filters, ...patch });
  };

  const toggleExpanded = (key) => {
    setExpanded(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  };

  const groups = data?.groups || [];
  const summary = data?.summary || null;
  const fuzzyMode = filters.mode === 'fuzzy';

  return (
    <section className="card" aria-labelledby="groups-heading">
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap', marginBottom: '0.9rem' }}>
        <div>
          <h2 id="groups-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Layers size={17} style={{ color: 'var(--primary-color)' }} /> Duplicate Clusters
          </h2>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
            {fuzzyMode
              ? 'Fuzzy mode keeps CVE/GHSA clusters exact, clusters paraphrased title-only alerts by similarity and attaches them to a matching advisory cluster.'
              : 'Alerts that share a CVE, GHSA or normalised title are grouped so one action covers every source reporting the issue.'}
          </p>
        </div>
        {onRefresh && (
          <button
            type="button"
            className="btn btn-outline"
            onClick={onRefresh}
            disabled={loading}
            aria-label="Refresh duplicate clusters"
            style={{ padding: '0.35rem 0.7rem', fontSize: '0.75rem' }}
          >
            <RefreshCw size={13} /> {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        )}
      </div>

      <form
        onSubmit={event => { event.preventDefault(); applyFilters({ search: searchDraft.trim() }); }}
        style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'flex-end', marginBottom: '0.9rem' }}
      >
        <div className="form-group" style={{ flex: '1 1 200px', minWidth: '180px' }}>
          <label className="form-label" htmlFor="groups-search">Search</label>
          <input
            id="groups-search"
            className="form-input"
            type="search"
            placeholder="CVE, GHSA or title…"
            value={searchDraft}
            onChange={event => setSearchDraft(event.target.value)}
          />
        </div>
        <div className="form-group" style={{ minWidth: '130px' }}>
          <label className="form-label" htmlFor="groups-scope">Scope</label>
          <select id="groups-scope" className="form-select" value={filters.scope || 'active'} onChange={event => applyFilters({ scope: event.target.value })}>
            <option value="active">Active alerts</option>
            <option value="all">All alerts (incl. terminal)</option>
          </select>
        </div>
        <div className="form-group" style={{ minWidth: '190px' }}>
          <label className="form-label" htmlFor="groups-mode">Dedupe mode</label>
          <select
            id="groups-mode"
            className="form-select"
            value={filters.mode || 'deterministic'}
            onChange={event => applyFilters({
              mode: event.target.value,
              threshold: filters.threshold || DEFAULT_FUZZY_THRESHOLD
            })}
          >
            {GROUP_DEDUPE_MODES.map(mode => <option key={mode.value} value={mode.value}>{mode.label}</option>)}
          </select>
        </div>
        {fuzzyMode && (
          <div className="form-group" style={{ minWidth: '140px' }}>
            <label className="form-label" htmlFor="groups-threshold">Fuzzy threshold</label>
            <select
              id="groups-threshold"
              className="form-select"
              value={Number(filters.threshold) || DEFAULT_FUZZY_THRESHOLD}
              onChange={event => applyFilters({ threshold: Number(event.target.value) })}
            >
              {FUZZY_THRESHOLD_OPTIONS.map(value => (
                <option key={value} value={value}>{value.toFixed(2)} similarity</option>
              ))}
            </select>
          </div>
        )}
        <div className="form-group" style={{ minWidth: '110px' }}>
          <label className="form-label" htmlFor="groups-min-size">Min cluster size</label>
          <select
            id="groups-min-size"
            className="form-select"
            value={filters.min_size || 2}
            disabled={Boolean(filters.include_singletons)}
            onChange={event => applyFilters({ min_size: Number(event.target.value) })}
          >
            {[2, 3, 5, 10, 25].map(size => <option key={size} value={size}>{size}+ alerts</option>)}
          </select>
        </div>
        <div className="form-group" style={{ minWidth: '150px' }}>
          <span className="form-label" aria-hidden="true">&nbsp;</span>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.78rem', color: 'var(--text-muted)', minHeight: '38px' }}>
            <input
              id="groups-include-singletons"
              type="checkbox"
              checked={Boolean(filters.include_singletons)}
              onChange={event => applyFilters({ include_singletons: event.target.checked })}
            />
            Include singletons
          </label>
        </div>
        <button type="submit" className="btn btn-primary" style={{ padding: '0.55rem 0.9rem', fontSize: '0.8rem' }}>
          <Search size={13} /> Search
        </button>
      </form>

      {!editable && (
        <div style={{ marginBottom: '0.75rem' }}>
          <Notice type="info">Your role can inspect duplicate clusters read-only; triage and handoff require an editor role.</Notice>
        </div>
      )}

      {error && (
        <div style={{ marginBottom: '0.75rem' }}>
          <Notice type="error">Could not load duplicate clusters: {error}</Notice>
        </div>
      )}

      {loading && !data && !error && <LoadingState label="Clustering alerts…" />}

      {summary && (
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center', marginBottom: '0.85rem', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
          <Badge tone="neutral">{formatNumber(summary.analyzed)} alerts analysed</Badge>
          <Badge tone="primary">{pluralize(summary.groups, 'cluster')}</Badge>
          <Badge tone="warning">{formatNumber(summary.clustered_alerts)} alerts clustered</Badge>
          <Badge tone="muted">{formatNumber(summary.singleton_alerts)} singletons</Badge>
          <Badge tone="neutral">scope: {summary.scope}</Badge>
          {summary.mode === 'fuzzy' && (
            <Badge tone="primary">fuzzy ≥ {Number(summary.threshold || DEFAULT_FUZZY_THRESHOLD).toFixed(2)}</Badge>
          )}
          {summary.mode === 'fuzzy' && summary.attached_alerts > 0 && (
            <Badge tone="warning">{formatNumber(summary.attached_alerts)} attached to advisory clusters</Badge>
          )}
          {summary.include_singletons && <Badge tone="neutral">singletons included</Badge>}
          {summary.truncated && <Badge tone="danger">analysis truncated — counts are a lower bound</Badge>}
        </div>
      )}

      {!loading && !error && data && groups.length === 0 && (
        <EmptyState icon={Layers} title="No duplicate clusters found.">
          {filters.include_singletons
            ? 'No alerts matched the current filters.'
            : 'Try lowering the minimum cluster size, including singletons, or widening the scope.'}
        </EmptyState>
      )}

      {groups.length > 0 && (
        <div className="flex flex-col gap-2">
          {groups.map(group => {
            const isOpen = expanded.has(group.group_key);
            const members = group.alerts || [];
            return (
              <article
                key={group.group_key}
                aria-label={`Cluster ${group.title}`}
                style={{
                  border: '1px solid var(--border-color)',
                  borderRadius: 'var(--radius-md)',
                  background: 'rgba(0,0,0,0.12)',
                  padding: '0.75rem 0.85rem'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap' }}>
                  <div style={{ minWidth: 0, flex: '1 1 320px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', flexWrap: 'wrap' }}>
                      <Badge tone="primary">{GROUP_KIND_LABELS[group.kind] || group.kind}</Badge>
                      <Badge tone={severityTone(group.severity)}>{group.severity || 'Unknown'}</Badge>
                      {group.priority && <Badge tone="neutral">{group.priority}</Badge>}
                      <Badge tone="neutral">{pluralize(group.size, 'alert')}</Badge>
                      {group.anchor && <Badge tone="muted">anchor: {group.anchor.key}</Badge>}
                      {group.suppressed > 0 && <Badge tone="warning">{group.suppressed} snoozed</Badge>}
                    </div>
                    <div style={{ marginTop: '0.35rem', fontWeight: 700, fontSize: '0.88rem', overflowWrap: 'anywhere' }}>{group.title}</div>
                    <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', marginTop: '0.3rem', fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                      <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary-color)' }}>{group.group_key}</span>
                      <span>Sources: {(group.sources || []).join(', ') || '—'}</span>
                      <span>Assignee: {group.assignee || 'mixed/unassigned'}</span>
                      <span>Oldest: {formatDateShort(group.oldest_date)}</span>
                      <span>Latest: {formatDateShort(group.latest_date)}</span>
                    </div>
                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', marginTop: '0.35rem' }}>
                      {Object.entries(group.statuses || {}).map(([status, count]) => (
                        <Badge key={status} tone={memberStatusTone(status)}>{status}: {count}</Badge>
                      ))}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => onTriageCluster && onTriageCluster(group)}
                      disabled={!editable}
                      title={!editable ? 'Triage requires an editor role' : 'Open the bulk triage form for this cluster'}
                      style={{ padding: '0.35rem 0.7rem', fontSize: '0.74rem' }}
                    >
                      Triage cluster
                    </button>
                    <button
                      type="button"
                      className="btn btn-outline"
                      onClick={() => onHandoffCluster && onHandoffCluster(group)}
                      disabled={!editable}
                      title={!editable ? 'Handoff requires an editor role' : 'Hand off this cluster as a case'}
                      style={{ padding: '0.35rem 0.7rem', fontSize: '0.74rem' }}
                    >
                      <Send size={12} /> Hand off
                    </button>
                    <button
                      type="button"
                      className="btn btn-outline"
                      onClick={() => toggleExpanded(group.group_key)}
                      aria-expanded={isOpen}
                      style={{ padding: '0.35rem 0.6rem', fontSize: '0.74rem' }}
                    >
                      {isOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />} {isOpen ? 'Hide' : 'Show'} alerts
                    </button>
                  </div>
                </div>

                {isOpen && (
                  <div style={{ marginTop: '0.65rem', borderTop: '1px solid var(--border-color)', paddingTop: '0.55rem' }}>
                    <table className="data-table" style={{ fontSize: '0.74rem' }}>
                      <thead>
                        <tr>
                          <th style={{ padding: '0.35rem 0.45rem' }}>ID</th>
                          <th style={{ padding: '0.35rem 0.45rem' }}>Source</th>
                          <th style={{ padding: '0.35rem 0.45rem' }}>Severity</th>
                          <th style={{ padding: '0.35rem 0.45rem' }}>Status</th>
                          <th style={{ padding: '0.35rem 0.45rem' }}>Assignee</th>
                          <th style={{ padding: '0.35rem 0.45rem' }}>Title</th>
                        </tr>
                      </thead>
                      <tbody>
                        {members.map(member => (
                          <tr key={member.id}>
                            <td style={{ padding: '0.35rem 0.45rem', fontFamily: 'var(--font-mono)' }}>{member.id}</td>
                            <td style={{ padding: '0.35rem 0.45rem' }}>{member.source || '—'}</td>
                            <td style={{ padding: '0.35rem 0.45rem' }}><Badge tone={severityTone(member.severity)}>{member.severity || 'Unknown'}</Badge></td>
                            <td style={{ padding: '0.35rem 0.45rem' }}><Badge tone={memberStatusTone(member.status)}>{member.status || 'Open'}</Badge></td>
                            <td style={{ padding: '0.35rem 0.45rem' }}>{member.assignee || '—'}</td>
                            <td style={{ padding: '0.35rem 0.45rem', overflowWrap: 'anywhere' }}>
                              {member.title || 'Untitled alert'}
                              {member.suppressed && <span style={{ marginLeft: '0.35rem' }}><Badge tone="warning">snoozed</Badge></span>}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
