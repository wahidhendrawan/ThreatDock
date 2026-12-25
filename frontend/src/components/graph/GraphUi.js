import React from 'react';
import { Badge } from '../triage/TriageUi';
import {
  SEVERITY_COLORS,
  TYPE_COLORS,
  formatRisk,
  riskBadgeTone,
  typeLabel
} from '../../lib/graphApi';

/** Coloured pill showing the entity type; findings also carry their severity colour. */
export function TypeBadge({ type, severity }) {
  const color = type === 'finding'
    ? (SEVERITY_COLORS[severity] || SEVERITY_COLORS.info)
    : (TYPE_COLORS[type] || '#94a3b8');
  return (
    <Badge tone="neutral">
      <span
        aria-hidden="true"
        style={{ width: '8px', height: '8px', borderRadius: '50%', background: color, display: 'inline-block' }}
      />
      {typeLabel(type)}
    </Badge>
  );
}

/** Risk score pill using the documented risk bands. */
export function RiskBadge({ score, label = 'risk' }) {
  return <Badge tone={riskBadgeTone(score)} title={`Risk score ${formatRisk(score)} / 100`}>{label} {formatRisk(score)}</Badge>;
}

/** Compact list of source tools, with an overflow counter. */
export function SourceBadges({ sources = [], max = 4 }) {
  const list = sources.slice(0, max);
  const extra = sources.length - list.length;
  return (
    <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: '0.3rem' }}>
      {list.map(source => <Badge key={source} tone="muted">{source}</Badge>)}
      {extra > 0 && <Badge tone="muted">+{extra}</Badge>}
    </span>
  );
}

/** Pretty-print JSON without rendering untrusted HTML. */
export function JsonBlock({ value, maxHeight = 220 }) {
  let text;
  if (typeof value === 'string') text = value;
  else {
    try {
      text = JSON.stringify(value, null, 2);
    } catch {
      text = String(value);
    }
  }
  return (
    <pre
      style={{
        margin: '0.4rem 0 0',
        padding: '0.65rem 0.75rem',
        background: 'rgba(15,18,25,0.55)',
        border: '1px solid var(--border-color)',
        borderRadius: 'var(--radius-sm)',
        color: 'var(--text-muted)',
        fontSize: '0.72rem',
        lineHeight: 1.5,
        fontFamily: 'var(--font-mono)',
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
        maxHeight: `${maxHeight}px`,
        overflow: 'auto'
      }}
    >
      {text}
    </pre>
  );
}

export function InfoRow({ label, children }) {
  return (
    <div style={{ display: 'flex', gap: '0.6rem', alignItems: 'baseline', fontSize: '0.78rem', padding: '0.22rem 0' }}>
      <span style={{ width: '96px', flexShrink: 0, color: 'var(--text-muted)' }}>{label}</span>
      <span style={{ flex: 1, minWidth: 0, wordBreak: 'break-word' }}>{children}</span>
    </div>
  );
}

export function SectionTitle({ children }) {
  return (
    <h3 style={{ fontSize: '0.78rem', textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)', margin: '1.1rem 0 0.4rem' }}>
      {children}
    </h3>
  );
}

export function formatValue(value) {
  if (value === undefined || value === null || value === '') return '—';
  if (Array.isArray(value)) return value.length ? value.join(', ') : '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
