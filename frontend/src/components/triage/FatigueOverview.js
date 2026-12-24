import React from 'react';
import { Activity, RefreshCw, Users, Timer } from 'lucide-react';
import { describeMetrics, formatDateTime, formatNumber } from '../../lib/triageApi';
import { LoadingState, MetricBar, Notice } from './TriageUi';

const SEVERITY_ROWS = [
  { key: 'critical', label: 'Critical', color: '#ef4444' },
  { key: 'high', label: 'High', color: '#f97316' },
  { key: 'medium', label: 'Medium', color: '#f59e0b' },
  { key: 'low', label: 'Low', color: '#3b82f6' },
  { key: 'unknown', label: 'Unknown', color: '#64748b' }
];

const PRIORITY_ROWS = [
  { key: 'P1', label: 'P1', color: '#ef4444' },
  { key: 'P2', label: 'P2', color: '#f97316' },
  { key: 'P3', label: 'P3', color: '#f59e0b' },
  { key: 'P4', label: 'P4', color: '#3b82f6' },
  { key: 'unset', label: 'Unset', color: '#64748b' }
];

const AGING_ROWS = [
  { key: '0_24h', label: '0–24h', color: '#34d399' },
  { key: '1_7d', label: '1–7d', color: '#60a5fa' },
  { key: '7_30d', label: '7–30d', color: '#fbbf24' },
  { key: '30d_plus', label: '30d+', color: '#f87171' },
  { key: 'unknown', label: 'Unknown', color: '#64748b' }
];

function maxOf(rows, values) {
  return Math.max(1, ...rows.map(row => Number(values?.[row.key]) || 0));
}

function BreakdownCard({ title, icon: Icon, children, hint }) {
  return (
    <div style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-md)', padding: '0.9rem', background: 'rgba(0,0,0,0.12)' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginBottom: '0.7rem' }}>
        {Icon && <Icon size={15} style={{ color: 'var(--primary-color)' }} />}
        <h3 style={{ fontSize: '0.75rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-muted)', margin: 0 }}>
          {title}
        </h3>
      </div>
      {children}
      {hint && <p style={{ marginTop: '0.6rem', fontSize: '0.68rem', color: 'var(--text-dark)' }}>{hint}</p>}
    </div>
  );
}

/**
 * Alert-fatigue summary: KPI strip plus severity/priority/aging/workload
 * breakdowns sourced from GET /api/alerts/fatigue.
 */
export default function FatigueOverview({ metrics, loading, error, onRefresh }) {
  const kpis = describeMetrics(metrics);

  return (
    <section className="card" aria-labelledby="fatigue-heading" style={{ padding: '1.1rem 1.25rem' }}>
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap', marginBottom: '0.9rem' }}>
        <div>
          <h2 id="fatigue-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Activity size={17} style={{ color: 'var(--primary-color)' }} /> Alert Fatigue
          </h2>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
            {metrics?.totals
              ? `${formatNumber(metrics.analyzed)} alerts analysed${metrics.truncated ? ' (most recent window)' : ''}${metrics.generated_at ? ` · updated ${formatDateTime(metrics.generated_at)}` : ''}`
              : 'Actionable backlog, aging and workload for the current tenant'}
          </p>
        </div>
        {onRefresh && (
          <button
            type="button"
            className="btn btn-outline"
            onClick={onRefresh}
            disabled={Boolean(loading)}
            aria-label="Refresh fatigue metrics"
            style={{ padding: '0.35rem 0.7rem', fontSize: '0.75rem' }}
          >
            <RefreshCw size={13} /> {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        )}
      </div>

      {error && (
        <div style={{ marginBottom: '0.8rem' }}>
          <Notice type="error">Could not load fatigue metrics: {error}</Notice>
        </div>
      )}

      {loading && !metrics && !error && <LoadingState label="Loading alert-fatigue metrics…" />}

      {metrics?.totals && (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '0.65rem' }}>
            {kpis.map(item => (
              <div
                key={item.key}
                className="metric-card"
                style={{
                  borderLeftColor: item.tone === 'danger' ? '#ef4444' : item.tone === 'warning' ? '#f59e0b' : item.tone === 'primary' ? 'var(--primary-color)' : '#64748b',
                  border: '1px solid var(--border-color)',
                  borderLeftWidth: '3px',
                  borderRadius: 'var(--radius-sm)',
                  padding: '0.7rem 0.8rem',
                  background: 'rgba(0,0,0,0.12)'
                }}
              >
                <div className="metric-label">{item.label}</div>
                <div className="metric-value" style={{ fontSize: '1.45rem' }}>{typeof item.value === 'number' ? formatNumber(item.value) : item.value}</div>
              </div>
            ))}
          </div>

          {metrics.truncated && (
            <div style={{ marginTop: '0.8rem' }}>
              <Notice type="warning">Only the most recent alerts were analysed, so these counts are a lower bound.</Notice>
            </div>
          )}

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.75rem', marginTop: '0.9rem' }}>
            <BreakdownCard title="Actionable by severity" icon={Activity}>
              <div className="flex flex-col gap-2">
                {SEVERITY_ROWS.map(row => (
                  <MetricBar
                    key={row.key}
                    label={row.label}
                    value={metrics.actionable_by_severity?.[row.key] || 0}
                    max={maxOf(SEVERITY_ROWS, metrics.actionable_by_severity)}
                    color={row.color}
                  />
                ))}
              </div>
            </BreakdownCard>

            <BreakdownCard title="Actionable by priority" icon={Timer}>
              <div className="flex flex-col gap-2">
                {PRIORITY_ROWS.map(row => (
                  <MetricBar
                    key={row.key}
                    label={row.label}
                    value={metrics.actionable_by_priority?.[row.key] || 0}
                    max={maxOf(PRIORITY_ROWS, metrics.actionable_by_priority)}
                    color={row.color}
                  />
                ))}
              </div>
            </BreakdownCard>

            <BreakdownCard title="Aging of actionable alerts" icon={Timer}>
              <div className="flex flex-col gap-2">
                {AGING_ROWS.map(row => (
                  <MetricBar
                    key={row.key}
                    label={row.label}
                    value={metrics.aging?.[row.key] || 0}
                    max={maxOf(AGING_ROWS, metrics.aging)}
                    color={row.color}
                  />
                ))}
              </div>
            </BreakdownCard>

            <BreakdownCard title="Noisiest sources" icon={Activity}>
              {(metrics.top_sources || []).length === 0 ? (
                <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No source activity in the analysed window.</p>
              ) : (
                <table className="data-table" style={{ fontSize: '0.7rem' }}>
                  <thead>
                    <tr>
                      <th style={{ padding: '0.3rem 0.4rem' }}>Source</th>
                      <th style={{ padding: '0.3rem 0.4rem', textAlign: 'right' }}>Active</th>
                      <th style={{ padding: '0.3rem 0.4rem', textAlign: 'right' }}>Actionable</th>
                      <th style={{ padding: '0.3rem 0.4rem', textAlign: 'right' }}>Snoozed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {metrics.top_sources.map(source => (
                      <tr key={source.source}>
                        <td style={{ padding: '0.3rem 0.4rem' }}>{source.source}</td>
                        <td style={{ padding: '0.3rem 0.4rem', textAlign: 'right' }}>{formatNumber(source.active)}</td>
                        <td style={{ padding: '0.3rem 0.4rem', textAlign: 'right' }}>{formatNumber(source.actionable)}</td>
                        <td style={{ padding: '0.3rem 0.4rem', textAlign: 'right' }}>{formatNumber(source.suppressed)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </BreakdownCard>

            <BreakdownCard title="Top assignees" icon={Users}>
              {(metrics.top_assignees || []).length === 0 ? (
                <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>No assigned actionable alerts.</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {metrics.top_assignees.map(assignee => (
                    <div key={assignee.assignee} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', fontSize: '0.75rem' }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', minWidth: 0 }}>
                        <Users size={12} style={{ color: 'var(--text-dark)', flexShrink: 0 }} />
                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{assignee.assignee}</span>
                      </span>
                      <span style={{ fontWeight: 700 }}>{formatNumber(assignee.actionable)}</span>
                    </div>
                  ))}
                </div>
              )}
            </BreakdownCard>

            <BreakdownCard title="Status counters">
              <div className="flex flex-col gap-2" style={{ fontSize: '0.75rem' }}>
                {[
                  { label: 'Open + In Progress (active)', value: metrics.totals.active },
                  { label: 'Resolved', value: metrics.totals.resolved },
                  { label: 'False positive', value: metrics.totals.false_positive },
                  { label: 'Accepted risk', value: metrics.totals.accepted_risk },
                  { label: 'Other status', value: metrics.totals.other_status }
                ].map(item => (
                  <div key={item.label} style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
                    <span style={{ color: 'var(--text-muted)' }}>{item.label}</span>
                    <span style={{ fontWeight: 700 }}>{formatNumber(item.value)}</span>
                  </div>
                ))}
              </div>
            </BreakdownCard>
          </div>
        </>
      )}
    </section>
  );
}
