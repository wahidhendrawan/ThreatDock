import React from 'react';
import { Share2, X } from 'lucide-react';
import { Badge, EmptyState, LoadingState, Notice, severityTone } from '../triage/TriageUi';
import {
  formatCount,
  formatRisk,
  formatTimestamp,
  typeSingular
} from '../../lib/graphApi';
import { InfoRow, JsonBlock, RiskBadge, SectionTitle, SourceBadges, TypeBadge, formatValue } from './GraphUi';

function safeReferences(references) {
  if (!Array.isArray(references)) return [];
  return references.filter(item => typeof item === 'string').slice(0, 12);
}

function renderIdentifierChips(identifiers) {
  if (!identifiers || typeof identifiers !== 'object') return null;
  const entries = [];
  for (const [kind, value] of Object.entries(identifiers)) {
    if (Array.isArray(value)) {
      for (const item of value) entries.push([kind, item]);
    } else if (value !== undefined && value !== null && value !== '') {
      entries.push([kind, value]);
    }
  }
  if (!entries.length) return null;
  return (
    <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: '0.3rem' }}>
      {entries.map(([kind, value]) => (
        <Badge key={`${kind}:${value}`} tone="muted" title={`${kind}: ${value}`}>{kind}: {value}</Badge>
      ))}
    </span>
  );
}

export function EvidenceCard({ record }) {
  if (!record) return null;
  return (
    <div
      data-testid="evidence-item"
      style={{
        border: '1px solid var(--border-color)',
        borderRadius: 'var(--radius-sm)',
        padding: '0.65rem 0.75rem',
        marginTop: '0.5rem',
        background: 'rgba(15,18,25,0.35)'
      }}
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
        <Badge tone="muted">{record.kind || 'evidence'}</Badge>
        <strong style={{ fontSize: '0.8rem' }}>{record.summary || record.id}</strong>
      </div>
      <div style={{ marginTop: '0.3rem' }}>
        <InfoRow label="Evidence ID"><code style={{ fontSize: '0.72rem' }}>{record.id || '—'}</code></InfoRow>
        <InfoRow label="Source tool">{formatValue(record.source_tool)}</InfoRow>
        <InfoRow label="Collected">{formatTimestamp(record.collected_at)}</InfoRow>
        {record.reference ? <InfoRow label="Reference"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{record.reference}</code></InfoRow> : null}
        {record.hash ? <InfoRow label="Hash"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{record.hash}</code></InfoRow> : null}
        {record.asset ? <InfoRow label="Asset">{record.asset.type} · {record.asset.id}{record.asset.location ? ` (${record.asset.location})` : ''}</InfoRow> : null}
      </div>
      {typeof record.content === 'string' && record.content ? (
        <div style={{ marginTop: '0.5rem' }}>
          <div style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)', marginBottom: '0.2rem' }}>
            Content
          </div>
          <pre
            data-testid="evidence-content"
            style={{
              margin: 0,
              padding: '0.6rem 0.7rem',
              background: 'rgba(15,18,25,0.65)',
              border: '1px solid var(--border-color)',
              borderRadius: 'var(--radius-sm)',
              fontSize: '0.72rem',
              lineHeight: 1.5,
              fontFamily: 'var(--font-mono)',
              color: 'var(--text-main)',
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
              maxHeight: '200px',
              overflow: 'auto'
            }}
          >
            {record.content}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

export function FindingLinks({ findings, onSelectEntity, testPrefix = 'related-finding' }) {
  if (!findings.length) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', marginTop: '0.4rem' }}>
      {findings.map(finding => (
        <button
          key={finding.entity_id}
          type="button"
          className="cluster-link"
          data-testid={`${testPrefix}-${finding.entity_id}`}
          onClick={() => onSelectEntity(finding.entity_id)}
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '0.2rem',
            alignItems: 'flex-start',
            textAlign: 'left',
            padding: '0.5rem 0.6rem',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--border-color)',
            background: 'rgba(255,255,255,0.02)',
            color: 'var(--text-main)',
            cursor: 'pointer',
            width: '100%'
          }}
        >
          <span style={{ fontSize: '0.78rem', fontWeight: 600, wordBreak: 'break-word' }}>{finding.title || finding.original_id}</span>
          <span style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem', alignItems: 'center' }}>
            <Badge tone={severityTone(finding.severity)}>{finding.severity || 'unknown'}</Badge>
            <RiskBadge score={finding.risk_score} />
            <Badge tone="muted">{finding.source_tool || 'unknown'}</Badge>
            {finding.status ? <Badge tone="neutral">{finding.status}</Badge> : null}
            {finding.original_id ? <code style={{ fontSize: '0.66rem', color: 'var(--text-muted)' }}>{finding.original_id}</code> : null}
          </span>
        </button>
      ))}
    </div>
  );
}

function ClusterLinks({ clusters, onSelectCluster }) {
  if (!clusters || !clusters.length) return null;
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', marginTop: '0.3rem' }}>
      {clusters.map(cluster => (
        <button
          key={cluster.id}
          type="button"
          data-testid={`entity-cluster-${cluster.id}`}
          onClick={() => onSelectCluster(cluster.id)}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '0.35rem',
            padding: '0.25rem 0.5rem',
            borderRadius: '999px',
            border: '1px solid rgba(167,139,250,0.35)',
            background: 'rgba(167,139,250,0.08)',
            color: 'var(--text-main)',
            fontSize: '0.72rem',
            cursor: 'pointer'
          }}
        >
          <span>{cluster.title}</span>
          <Badge tone={cluster.cross_tool ? 'primary' : 'muted'}>{cluster.cross_tool ? 'cross-tool' : 'single-tool'}</Badge>
          <RiskBadge score={cluster.risk_score} label="risk" />
        </button>
      ))}
    </div>
  );
}

function NeighborList({ neighbors, onSelectEntity }) {
  if (!neighbors.length) return null;
  const visible = neighbors.slice(0, 60);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', marginTop: '0.4rem' }}>
      {visible.map(node => (
        <button
          key={`${node.id}:${node.edge?.type || ''}`}
          type="button"
          data-testid={`neighbor-${node.id}`}
          onClick={() => onSelectEntity(node.id)}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.45rem',
            padding: '0.35rem 0.5rem',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--border-color)',
            background: 'rgba(255,255,255,0.02)',
            color: 'var(--text-main)',
            cursor: 'pointer',
            textAlign: 'left',
            fontSize: '0.76rem',
            width: '100%'
          }}
        >
          <TypeBadge type={node.type} severity={node.severity} />
          <span style={{ flex: 1, minWidth: 0, wordBreak: 'break-word' }}>{node.label}</span>
          {node.edge?.label ? <Badge tone="muted">{node.edge.label}</Badge> : null}
          {node.type !== 'evidence' ? <RiskBadge score={node.risk_score} label="" /> : null}
        </button>
      ))}
      {neighbors.length > visible.length && (
        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>+{neighbors.length - visible.length} more neighbours not shown</span>
      )}
    </div>
  );
}

function FindingDetails({ finding, entity }) {
  const references = safeReferences(finding.references);
  const tags = Array.isArray(finding.tags) ? finding.tags : [];
  const asset = finding.asset || {};
  const sources = finding.source || {};
  return (
    <>
      <div style={{ marginTop: '0.6rem' }}>
        <InfoRow label="Finding ID"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{finding.id}</code></InfoRow>
        <InfoRow label="Source">{sources.tool || entity.sources?.[0] || '—'}{sources.version ? ` v${sources.version}` : ''}</InfoRow>
        <InfoRow label="Severity">{finding.severity ? <Badge tone={severityTone(finding.severity)}>{finding.severity}</Badge> : '—'}</InfoRow>
        <InfoRow label="Status">{formatValue(finding.status)}</InfoRow>
        <InfoRow label="Category">{formatValue(finding.category)}</InfoRow>
        <InfoRow label="Priority">{formatValue(finding.priority)}</InfoRow>
        <InfoRow label="Asset">
          {asset.type || asset.id
            ? `${asset.type || 'asset'} · ${asset.id || '—'}${asset.name ? ` (${asset.name})` : ''}${asset.location ? ` @ ${asset.location}` : ''}`
            : '—'}
        </InfoRow>
        <InfoRow label="Created">{formatTimestamp(finding.created_at)}</InfoRow>
        {finding.updated_at ? <InfoRow label="Updated">{formatTimestamp(finding.updated_at)}</InfoRow> : null}
        {finding.assignee ? <InfoRow label="Assignee">{finding.assignee}</InfoRow> : null}
        {finding.due_at ? <InfoRow label="Due">{formatTimestamp(finding.due_at)}</InfoRow> : null}
        {finding.sla?.state ? <InfoRow label="SLA">{finding.sla.state}{finding.sla.policy ? ` · ${finding.sla.policy}` : ''}</InfoRow> : null}
        {finding.cvss ? <InfoRow label="CVSS">{finding.cvss.score} ({finding.cvss.severity || 'unrated'}){finding.cvss.vector ? ` · ${finding.cvss.vector}` : ''}</InfoRow> : null}
        {finding.epss ? <InfoRow label="EPSS">{finding.epss.score}{finding.epss.percentile !== undefined ? ` (percentile ${finding.epss.percentile})` : ''}</InfoRow> : null}
        {finding.kev ? <InfoRow label="KEV">{finding.kev.listed ? 'listed' : 'not listed'}{finding.kev.ransomware ? ' · known ransomware' : ''}{finding.kev.due_at ? ` · due ${formatTimestamp(finding.kev.due_at)}` : ''}</InfoRow> : null}
        {finding.retest_status ? <InfoRow label="Retest">{finding.retest_status}</InfoRow> : null}
      </div>

      {finding.description ? (
        <div style={{ marginTop: '0.6rem' }}>
          <SectionTitle>Description</SectionTitle>
          <p style={{ fontSize: '0.78rem', lineHeight: 1.55, color: 'var(--text-muted)', margin: 0, whiteSpace: 'pre-wrap' }}>{finding.description}</p>
        </div>
      ) : null}
      {finding.impact ? (
        <div>
          <SectionTitle>Impact</SectionTitle>
          <p style={{ fontSize: '0.78rem', lineHeight: 1.55, color: 'var(--text-muted)', margin: 0, whiteSpace: 'pre-wrap' }}>{finding.impact}</p>
        </div>
      ) : null}
      {finding.remediation ? (
        <div>
          <SectionTitle>Remediation</SectionTitle>
          <p style={{ fontSize: '0.78rem', lineHeight: 1.55, color: 'var(--text-muted)', margin: 0, whiteSpace: 'pre-wrap' }}>{finding.remediation}</p>
        </div>
      ) : null}
      {finding.triage_note ? (
        <div>
          <SectionTitle>Triage note</SectionTitle>
          <p style={{ fontSize: '0.78rem', lineHeight: 1.55, color: 'var(--text-muted)', margin: 0, whiteSpace: 'pre-wrap' }}>{finding.triage_note}</p>
        </div>
      ) : null}

      {Object.keys(finding.identifiers || {}).length > 0 ? (
        <div>
          <SectionTitle>Identifiers</SectionTitle>
          {renderIdentifierChips(finding.identifiers)}
        </div>
      ) : null}

      {tags.length > 0 ? (
        <div>
          <SectionTitle>Tags</SectionTitle>
          <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: '0.3rem' }}>
            {tags.map(tag => <Badge key={tag} tone="muted">{tag}</Badge>)}
          </span>
        </div>
      ) : null}

      {references.length > 0 ? (
        <div>
          <SectionTitle>References</SectionTitle>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
            {references.map(reference => (
              /^https?:\/\//i.test(reference)
                ? <a key={reference} href={reference} target="_blank" rel="noopener noreferrer" style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{reference}</a>
                : <code key={reference} style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{reference}</code>
            ))}
          </div>
        </div>
      ) : null}

      {finding.attributes && Object.keys(finding.attributes).length > 0 ? (
        <details style={{ marginTop: '0.8rem' }}>
          <summary style={{ cursor: 'pointer', fontSize: '0.75rem', color: 'var(--text-muted)' }}>Source attributes</summary>
          <JsonBlock value={finding.attributes} maxHeight={240} />
        </details>
      ) : null}
    </>
  );
}

function EntityProperties({ entity }) {
  const properties = entity.properties || {};
  return (
    <div style={{ marginTop: '0.6rem' }}>
      {entity.type === 'asset' ? (
        <>
          <InfoRow label="Asset type">{formatValue(properties.asset_type || entity.kind)}</InfoRow>
          <InfoRow label="Asset ID"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{formatValue(properties.asset_id)}</code></InfoRow>
          <InfoRow label="Name">{formatValue(properties.name)}</InfoRow>
          <InfoRow label="Locations">{Array.isArray(properties.locations) && properties.locations.length ? properties.locations.join(', ') : '—'}</InfoRow>
        </>
      ) : null}
      {entity.type === 'identifier' ? (
        <>
          <InfoRow label="Kind">{formatValue(properties.identifier_kind || entity.kind)}</InfoRow>
          <InfoRow label="Value"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{formatValue(properties.value)}</code></InfoRow>
        </>
      ) : null}
      {entity.type === 'ioc' ? (
        <>
          <InfoRow label="IOC kind">{formatValue(properties.ioc_kind || entity.kind)}</InfoRow>
          <InfoRow label="Value"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{formatValue(properties.value)}</code></InfoRow>
          <InfoRow label="Host">{formatValue(properties.host)}</InfoRow>
          <InfoRow label="Observed forms">{Array.isArray(properties.observed_values) && properties.observed_values.length ? properties.observed_values.join(' · ') : '—'}</InfoRow>
          {properties.role ? <InfoRow label="Role">{properties.role}</InfoRow> : null}
          {Array.isArray(properties.files) && properties.files.length ? <InfoRow label="Files">{properties.files.join(', ')}</InfoRow> : null}
        </>
      ) : null}
      {entity.type === 'technique' ? (
        <>
          <InfoRow label="Technique ID"><code style={{ fontSize: '0.72rem' }}>{formatValue(properties.technique_id)}</code></InfoRow>
          <InfoRow label="Name">{formatValue(properties.name)}</InfoRow>
          <InfoRow label="Tactics">{Array.isArray(properties.tactics) && properties.tactics.length ? properties.tactics.join(', ') : '—'}</InfoRow>
        </>
      ) : null}
      {entity.type === 'evidence' ? (
        <>
          <InfoRow label="Evidence kind">{formatValue(properties.kind || entity.kind)}</InfoRow>
          <InfoRow label="Source tool">{formatValue(properties.source_tool)}</InfoRow>
          <InfoRow label="Reference"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{formatValue(properties.reference)}</code></InfoRow>
          <InfoRow label="Hash"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{formatValue(properties.hash)}</code></InfoRow>
          <InfoRow label="Collected">{formatTimestamp(properties.collected_at)}</InfoRow>
          {properties.finding_id ? <InfoRow label="Finding ID"><code style={{ fontSize: '0.72rem', wordBreak: 'break-all' }}>{properties.finding_id}</code></InfoRow> : null}
        </>
      ) : null}
      <InfoRow label="Sources"><SourceBadges sources={entity.sources || []} max={8} /></InfoRow>
      <InfoRow label="First seen">{formatTimestamp(entity.first_seen)}</InfoRow>
      <InfoRow label="Last seen">{formatTimestamp(entity.last_seen)}</InfoRow>
    </div>
  );
}

/**
 * Right-hand detail panel for the Security Graph: full entity properties,
 * linked evidence content, neighbours, related findings and clusters.
 */
export default function GraphDetail({ detail, loading, error, onClose, onSelectEntity, onSelectCluster }) {
  if (loading) {
    return (
      <div className="card">
        <h2 className="section-title" style={{ fontSize: '1rem', marginBottom: '0.5rem' }}>Entity Detail</h2>
        <LoadingState label="Loading entity…" />
      </div>
    );
  }
  if (error) {
    return (
      <div className="card">
        <h2 className="section-title" style={{ fontSize: '1rem', marginBottom: '0.5rem' }}>Entity Detail</h2>
        <Notice type="error">{error}</Notice>
      </div>
    );
  }
  if (!detail) {
    return (
      <div className="card">
        <h2 className="section-title" style={{ fontSize: '1rem', marginBottom: '0.5rem' }}>Entity Detail</h2>
        <EmptyState icon={Share2} title="Select a node">
          Click a finding, asset, identifier, IOC, ATT&CK technique or evidence node to inspect its properties, evidence and neighbours.
        </EmptyState>
      </div>
    );
  }

  const { entity, finding, findings = [], evidence = [], neighbors = [], clusters = [] } = detail;
  const nonFindingFindings = entity.type === 'finding' ? [] : findings;

  return (
    <div className="card" data-testid="entity-detail">
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '0.5rem' }}>
        <h2 className="section-title" style={{ fontSize: '1rem', margin: 0 }}>Entity Detail</h2>
        <button type="button" className="icon-button" onClick={onClose} aria-label="Clear entity selection" style={{ padding: '0.15rem', border: 'none' }}>
          <X size={16} />
        </button>
      </div>

      <div style={{ marginTop: '0.6rem' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', alignItems: 'center' }}>
          <TypeBadge type={entity.type} severity={entity.severity} />
          {entity.severity ? <Badge tone={severityTone(entity.severity)}>{entity.severity}</Badge> : null}
          <RiskBadge score={entity.risk_score} />
          {entity.schema_version ? <Badge tone="muted">schema v{entity.schema_version}</Badge> : null}
        </div>
        <h3 data-testid="entity-detail-title" style={{ fontSize: '1rem', margin: '0.5rem 0 0.2rem', wordBreak: 'break-word' }}>
          {entity.label}
        </h3>
        <code style={{ fontSize: '0.66rem', color: 'var(--text-muted)', wordBreak: 'break-all' }}>{entity.id}</code>
        <div style={{ marginTop: '0.4rem' }}>
          <SourceBadges sources={entity.sources || []} max={8} />
        </div>
      </div>

      {finding ? <FindingDetails finding={finding} entity={entity} /> : null}
      {!finding ? <EntityProperties entity={entity} /> : null}

      {clusters.length > 0 ? (
        <div>
          <SectionTitle>Correlation clusters</SectionTitle>
          <ClusterLinks clusters={clusters} onSelectCluster={onSelectCluster} />
        </div>
      ) : null}

      {nonFindingFindings.length > 0 ? (
        <div>
          <SectionTitle>Related findings ({nonFindingFindings.length})</SectionTitle>
          <FindingLinks findings={nonFindingFindings} onSelectEntity={onSelectEntity} />
        </div>
      ) : null}

      {evidence.length > 0 ? (
        <div>
          <SectionTitle>Evidence ({evidence.length})</SectionTitle>
          {evidence.map(record => (
            <EvidenceCard key={record.id || `${entity.id}-ev`} record={record} />
          ))}
        </div>
      ) : null}

      {neighbors.length > 0 ? (
        <div>
          <SectionTitle>Neighbours ({neighbors.length})</SectionTitle>
          <NeighborList neighbors={neighbors} onSelectEntity={onSelectEntity} />
        </div>
      ) : null}

      {entity.type !== 'finding' && entity.type !== 'evidence' ? (
        <details style={{ marginTop: '0.8rem' }}>
          <summary style={{ cursor: 'pointer', fontSize: '0.75rem', color: 'var(--text-muted)' }}>Raw entity properties</summary>
          <JsonBlock value={entity.properties || {}} maxHeight={240} />
        </details>
      ) : null}

      <div style={{ marginTop: '0.9rem', fontSize: '0.68rem', color: 'var(--text-muted)' }}>
        Risk {formatRisk(entity.risk_score)} · {formatCount(neighbors.length)} neighbours · {formatCount(nonFindingFindings.length || (finding ? 1 : 0))} finding(s) · {typeSingular(entity.type)}
      </div>
    </div>
  );
}
