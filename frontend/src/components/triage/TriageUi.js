import React from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

const NOTICE_STYLES = {
  info: { color: '#60a5fa', border: 'rgba(59, 130, 246, 0.35)', background: 'rgba(59, 130, 246, 0.08)', Icon: Info },
  success: { color: '#34d399', border: 'rgba(16, 185, 129, 0.35)', background: 'rgba(16, 185, 129, 0.08)', Icon: CheckCircle2 },
  warning: { color: '#fbbf24', border: 'rgba(245, 158, 11, 0.35)', background: 'rgba(245, 158, 11, 0.08)', Icon: AlertTriangle },
  error: { color: '#f87171', border: 'rgba(239, 68, 68, 0.35)', background: 'rgba(239, 68, 68, 0.08)', Icon: XCircle }
};

/** Inline feedback banner used for validation errors, API failures and confirmations. */
export function Notice({ type = 'info', children, onDismiss }) {
  const style = NOTICE_STYLES[type] || NOTICE_STYLES.info;
  const Icon = style.Icon;
  return (
    <div
      role={type === 'error' ? 'alert' : 'status'}
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: '0.6rem',
        padding: '0.7rem 0.9rem',
        border: `1px solid ${style.border}`,
        background: style.background,
        borderRadius: 'var(--radius-sm)',
        color: style.color,
        fontSize: '0.82rem',
        lineHeight: 1.45
      }}
    >
      <Icon size={16} style={{ flexShrink: 0, marginTop: '1px' }} />
      <div style={{ flex: 1, minWidth: 0 }}>{children}</div>
      {onDismiss && (
        <button
          type="button"
          className="icon-button"
          onClick={onDismiss}
          aria-label="Dismiss message"
          style={{ padding: '0.1rem', border: 'none', color: 'inherit', opacity: 0.7 }}
        >
          <X size={14} />
        </button>
      )}
    </div>
  );
}

/** Empty-state block shared by the triage panels. */
export function EmptyState({ icon: Icon, title, children }) {
  return (
    <div style={{ textAlign: 'center', padding: '2.5rem 1rem', color: 'var(--text-muted)' }}>
      {Icon && <Icon size={36} style={{ opacity: 0.25, marginBottom: '0.75rem' }} />}
      <p style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-main)' }}>{title}</p>
      {children && <p style={{ fontSize: '0.8rem', marginTop: '0.4rem' }}>{children}</p>}
    </div>
  );
}

/** Small loading indicator for panels that fetch on demand. */
export function LoadingState({ label = 'Loading…' }) {
  return (
    <div role="status" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.6rem', padding: '2rem', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
      <span
        aria-hidden="true"
        style={{
          width: '14px',
          height: '14px',
          borderRadius: '50%',
          border: '2px solid var(--border-color)',
          borderTopColor: 'var(--primary-color)',
          animation: 'triage-spin 0.8s linear infinite',
          display: 'inline-block'
        }}
      />
      {label}
    </div>
  );
}

/** Compact horizontal bar used in the fatigue breakdowns. */
export function MetricBar({ label, value, max, color = 'var(--primary-color)' }) {
  const safeMax = Math.max(1, Number(max) || 0);
  const numeric = Number(value) || 0;
  const width = Math.min(100, Math.round((numeric / safeMax) * 100));
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.75rem' }}>
      <span style={{ width: '86px', flexShrink: 0, color: 'var(--text-muted)' }}>{label}</span>
      <div style={{ flex: 1, height: '6px', borderRadius: '3px', background: 'rgba(255,255,255,0.06)', overflow: 'hidden' }}>
        <div style={{ width: `${width}%`, height: '100%', background: color, borderRadius: '3px' }} />
      </div>
      <span style={{ width: '32px', textAlign: 'right', fontWeight: 700 }}>{numeric}</span>
    </div>
  );
}

const BADGE_TONES = {
  neutral: { color: 'var(--text-muted)', border: 'var(--border-color)', background: 'rgba(255,255,255,0.04)' },
  primary: { color: 'var(--primary-color)', border: 'rgba(59, 130, 246, 0.35)', background: 'rgba(59, 130, 246, 0.1)' },
  success: { color: '#34d399', border: 'rgba(16, 185, 129, 0.35)', background: 'rgba(16, 185, 129, 0.1)' },
  warning: { color: '#fbbf24', border: 'rgba(245, 158, 11, 0.35)', background: 'rgba(245, 158, 11, 0.1)' },
  danger: { color: '#f87171', border: 'rgba(239, 68, 68, 0.35)', background: 'rgba(239, 68, 68, 0.1)' },
  muted: { color: 'var(--text-muted)', border: 'var(--border-color)', background: 'rgba(148, 163, 184, 0.1)' }
};

/** Small pill used for statuses, destinations and suppression state. */
export function Badge({ tone = 'neutral', children, title }) {
  const style = BADGE_TONES[tone] || BADGE_TONES.neutral;
  return (
    <span
      title={title}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '0.3rem',
        padding: '0.12rem 0.5rem',
        borderRadius: '999px',
        border: `1px solid ${style.border}`,
        background: style.background,
        color: style.color,
        fontSize: '0.68rem',
        fontWeight: 700,
        whiteSpace: 'nowrap'
      }}
    >
      {children}
    </span>
  );
}

export function severityTone(severity) {
  switch (String(severity || '').toLowerCase()) {
    case 'critical': return 'danger';
    case 'high': return 'warning';
    case 'medium': return 'warning';
    case 'low': return 'primary';
    default: return 'muted';
  }
}

export function statusTone(status) {
  switch (status) {
    case 'Open': return 'danger';
    case 'In Progress': return 'warning';
    case 'Resolved': return 'success';
    case 'False Positive': return 'muted';
    case 'Accepted Risk': return 'primary';
    default: return 'neutral';
  }
}

export function handoffTone(status) {
  if (status === 'delivered') return 'success';
  if (status === 'failed') return 'danger';
  return 'warning';
}

export const inputStyle = {
  width: '100%'
};
