import React from 'react';
import { Crosshair, Layers, X } from 'lucide-react';
import { Badge, EmptyState, LoadingState, Notice, severityTone } from '../triage/TriageUi';
import { formatRisk, formatTimestamp, signalLabel } from '../../lib/graphApi';
import { FindingLinks } from './GraphDetail';
import { RiskBadge, SectionTitle, SourceBadges, TypeBadge } from './GraphUi';

function ClusterCard({ cluster, selected, onSelect }) {
  const signals = (cluster.signals || []).slice(0, 3);
  const extraSignals = (cluster.signals || []).length - signals.length;
  return (
    <button
      type="button"
      data-testid={`cluster-card-${cluster.id}`}
      aria-pressed={selected}
      onClick={() => onSelect(cluster)}
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: '0.35rem',
        textAlign: 'left',
        width: '100%',
        padding: '0.7rem 0.8rem',
        borderRadius: 'var(--radius-md)',
        border: selected ? '1px solid rgba(167,139,250,0.7)' : '1px solid var(--border-color)',
        background: selected ? 'rgba(167,139,250,0.1)' : 'rgba(255,255,255,0.02)',
        color: 'var(--text-main)',
        cursor: 'pointer'
      }}
    >
      <span style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '0.5rem' }}>
        <span style={{ fontSize: '0.84rem', fontWeight: 700, wordBreak: 'break-word' }}>{cluster.title}</span>
        <RiskBadge score={cluster.risk_score} />
      </span>
      <span style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem', alignItems: 'center' }}>
        <Badge tone={cluster.cross_tool ? 'primary' : 'muted'}>{cluster.cross_tool ? 'cross-tool' : 'single-tool'}</Badge>
        {cluster.severity ? <Badge tone={severityTone(cluster.severity)}>{cluster.severity}</Badge> : null}
        <Badge tone="neutral">{cluster.finding_count} finding{cluster.finding_count === 1 ? '' : 's'}</Badge>
        {(cluster.counts?.duplicate_groups || 0) > 0 ? <Badge tone="warning">{cluster.counts.duplicate_groups} duplicate group(s)</Badge> : null}
      </span>
      <SourceBadges sources={cluster.sources || []} max={4} />
      {signals.length > 0 ? (
        <span style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem', marginTop: '0.1rem' }}>
          {signals.map(signal => (
            <Badge key={`${signal.type}:${signal.key}`} tone="muted" title={`${signal.count} finding(s): ${signalLabel(signal)}`}>
              {signal.type}: {signalLabel(signal)}
            </Badge>
          ))}
          {extraSignals > 0 ? <Badge tone="muted">+{extraSignals}</Badge> : null}
        </span>
      ) : null}
      {(cluster.findings_preview || []).length > 0 ? (
        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', lineHeight: 1.4 }}>
          {(cluster.findings_preview || []).slice(0, 2).map(item => item.title).join(' · ')}
        </span>
      ) : null}
    </button>
  );
}

function ClusterDetail({ detail, onSelectEntity }) {
  if (!detail) return null;
  const signals = detail.signals || [];
  const duplicateGroups = detail.duplicate_groups || [];
  const entities = detail.entities || [];
  return (
    <div data-testid="cluster-detail">
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
        <Badge tone={detail.cross_tool ? 'primary' : 'muted'}>{detail.cross_tool ? 'cross-tool' : 'single-tool'}</Badge>
        <RiskBadge score={detail.risk_score} />
        {detail.severity ? <Badge tone={severityTone(detail.severity)}>{detail.severity}</Badge> : null}
        <Badge tone="neutral">{detail.finding_count} findings</Badge>
      </div>
      <h3 style={{ fontSize: '0.95rem', margin: '0.5rem 0 0.2rem', wordBreak: 'break-word' }}>{detail.title}</h3>
      <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', display: 'flex', flexWrap: 'wrap', gap: '0.6rem' }}>
        <span>key <code>{detail.cluster_key || '—'}</code></span>
        <span>first seen {formatTimestamp(detail.first_seen)}</span>
        <span>last seen {formatTimestamp(detail.last_seen)}</span>
      </div>
      <div style={{ marginTop: '0.35rem' }}>
        <SourceBadges sources={detail.sources || []} max={8} />
      </div>
      <div style={{ marginTop: '0.35rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
        Risk {formatRisk(detail.risk_score)} = member max {formatRisk(detail.risk_breakdown?.member_max_risk)} + corroboration{' '}
        {formatRisk(detail.risk_breakdown?.corroboration_bonus)} ({detail.risk_breakdown?.distinct_sources ?? detail.sources?.length ?? 0} sources)
      </div>

      {signals.length > 0 ? (
        <div>
          <SectionTitle>Correlation signals</SectionTitle>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>
            {signals.map(signal => (
              <Badge key={`${signal.type}:${signal.key}`} tone="primary" title={`${signal.count} finding(s), sources: ${(signal.sources || []).join(', ')}`}>
                {signal.type} · {signalLabel(signal)} · {signal.count}
              </Badge>
            ))}
          </div>
        </div>
      ) : null}

      {duplicateGroups.length > 0 ? (
        <div>
          <SectionTitle>Duplicate / dedupe candidates ({duplicateGroups.length})</SectionTitle>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
            {duplicateGroups.map(group => (
              <div
                key={group.key}
                data-testid="duplicate-group"
                style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-sm)', padding: '0.45rem 0.55rem', fontSize: '0.74rem' }}
              >
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem', alignItems: 'center' }}>
                  <Badge tone="warning">{group.kind === 'shared_identifier' ? 'same identifier + asset' : 'same title + asset'}</Badge>
                  <strong>{group.identifier || group.title || group.asset_label}</strong>
                  <Badge tone="muted">{group.finding_count} findings</Badge>
                </div>
                <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.25rem' }}>
                  Sources: {(group.sources || []).join(', ')} · Asset: {group.asset_label || group.asset_id}
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      <div>
        <SectionTitle>Member findings ({detail.findings?.length || 0})</SectionTitle>
        <FindingLinks findings={detail.findings || []} onSelectEntity={onSelectEntity} testPrefix="cluster-finding" />
      </div>

      {entities.length > 0 ? (
        <div>
          <SectionTitle>Linked entities ({entities.length})</SectionTitle>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>
            {entities.slice(0, 18).map(entity => (
              <button
                key={entity.id}
                type="button"
                data-testid={`cluster-entity-${entity.id}`}
                onClick={() => onSelectEntity(entity.id)}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.3rem',
                  padding: '0.2rem 0.45rem',
                  borderRadius: '999px',
                  border: '1px solid var(--border-color)',
                  background: 'rgba(255,255,255,0.03)',
                  color: 'var(--text-main)',
                  fontSize: '0.7rem',
                  cursor: 'pointer',
                  maxWidth: '100%'
                }}
              >
                <TypeBadge type={entity.type} severity={entity.severity} />
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '190px' }}>{entity.label}</span>
              </button>
            ))}
            {entities.length > 18 ? <Badge tone="muted">+{entities.length - 18} more</Badge> : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}

/**
 * Correlation clusters workspace: selectable cluster list plus the selected
 * cluster's signals, duplicate candidates, member findings and linked entities.
 */
export default function ClusterPanel({
  clusters = [],
  loading = false,
  error = '',
  selectedClusterId = null,
  clusterFilter = '',
  clusterDetail = null,
  clusterDetailLoading = false,
  clusterDetailError = '',
  onSelectCluster,
  onClearCluster,
  onSelectEntity
}) {
  return (
    <div className="card" data-testid="cluster-panel">
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '0.5rem', marginBottom: '0.75rem' }}>
        <div>
          <h2 className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <Layers size={16} /> Correlation Clusters
            <Badge tone="neutral">{clusters.length}</Badge>
          </h2>
          <p style={{ fontSize: '0.74rem', color: 'var(--text-muted)', margin: '0.25rem 0 0' }}>
            Findings linked by shared asset, CVE/GHSA/advisory, IOC or ATT&CK technique. Selecting a cluster focuses the graph.
          </p>
        </div>
        {clusterFilter ? (
          <button
            type="button"
            className="btn btn-outline"
            onClick={onClearCluster}
            style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', padding: '0.3rem 0.6rem', fontSize: '0.72rem' }}
          >
            <X size={13} /> Clear cluster filter
          </button>
        ) : null}
      </div>

      {error ? <Notice type="error">{error}</Notice> : null}
      {loading && clusters.length === 0 ? <LoadingState label="Loading correlation clusters…" /> : null}
      {!loading && !error && clusters.length === 0 ? (
        <EmptyState icon={Crosshair} title="No correlation clusters yet">
          Ingest at least two findings that share an asset, vulnerability identifier, IOC or ATT&CK technique to see clusters here.
        </EmptyState>
      ) : null}

      {clusters.length > 0 ? (
        <div className="graph-cluster-grid">
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: '620px', overflowY: 'auto', paddingRight: '0.15rem' }}>
            {clusters.map(cluster => (
              <ClusterCard
                key={cluster.id}
                cluster={cluster}
                selected={selectedClusterId === cluster.id}
                onSelect={onSelectCluster}
              />
            ))}
          </div>
          <div style={{ minWidth: 0 }}>
            {clusterDetailLoading ? <LoadingState label="Loading cluster…" /> : null}
            {clusterDetailError ? <Notice type="error">{clusterDetailError}</Notice> : null}
            {!clusterDetailLoading && !clusterDetailError && clusterDetail ? (
              <ClusterDetail detail={clusterDetail} onSelectEntity={onSelectEntity} />
            ) : null}
            {!clusterDetailLoading && !clusterDetailError && !clusterDetail ? (
              <EmptyState icon={Layers} title="Select a cluster">
                Choose a cluster on the left to inspect its correlation signals, duplicate candidates and member findings.
              </EmptyState>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
