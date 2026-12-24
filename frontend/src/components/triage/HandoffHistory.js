import React from 'react';
import { Download, History, RefreshCw, RotateCcw, X } from 'lucide-react';
import {
  HANDOFF_DESTINATIONS,
  HANDOFF_STATUSES,
  canRetryHandoff,
  formatDateTime,
  formatNumber,
  handoffStatusLabel,
  saveExportFile
} from '../../lib/triageApi';
import { Badge, EmptyState, LoadingState, Notice, handoffTone } from './TriageUi';

function destinationLabel(value) {
  return (HANDOFF_DESTINATIONS.find(option => option.value === value) || {}).label || value;
}

function downloadBundle(handoff) {
  const bundle = handoff?.bundle;
  if (!bundle) return false;
  return saveExportFile({
    format: 'json',
    data: bundle,
    text: JSON.stringify(bundle),
    filename: `threatdock-handoff-${handoff.case_key || handoff.id || 'bundle'}.json`,
    contentType: 'application/json'
  });
}

function SummaryBars({ summary }) {
  if (!summary) return null;
  const severities = ['critical', 'high', 'medium', 'low', 'info'];
  return (
    <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
      <Badge tone="neutral">total {formatNumber(summary.total)}</Badge>
      {severities.map(key => {
        const count = summary.by_severity?.[key] || 0;
        return count > 0 ? <Badge key={key} tone="neutral">{key}: {count}</Badge> : null;
      })}
      {Object.entries(summary.by_status || {}).map(([key, count]) => (
        count > 0 ? <Badge key={`status-${key}`} tone="neutral">{key}: {count}</Badge> : null
      ))}
    </div>
  );
}

/**
 * Recorded handoff trail with filters, inline detail (envelope + bundle
 * summary) and retry for failed deliveries.
 */
export default function HandoffHistory({
  handoffs = [],
  loading = false,
  error = '',
  filters = {},
  onFiltersChange,
  onRefresh,
  selectedId = null,
  detail = null,
  detailLoading = false,
  detailError = '',
  onInspect,
  onClose,
  onRetry,
  retryingId = null,
  editable = true
}) {
  const applyFilters = (patch) => {
    if (onFiltersChange) onFiltersChange({ ...filters, ...patch });
  };

  return (
    <section className="card" aria-labelledby="history-heading">
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap', marginBottom: '0.9rem' }}>
        <div>
          <h2 id="history-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <History size={17} style={{ color: 'var(--primary-color)' }} /> Handoff History
          </h2>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
            Append-only case trail. Failed or recorded handoffs can be retried with the stored bundle once a destination webhook is configured; delivered handoffs cannot be retried.
          </p>
        </div>
        {onRefresh && (
          <button
            type="button"
            className="btn btn-outline"
            onClick={onRefresh}
            disabled={loading}
            aria-label="Refresh handoff history"
            style={{ padding: '0.35rem 0.7rem', fontSize: '0.75rem' }}
          >
            <RefreshCw size={13} /> {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        )}
      </div>

      <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'flex-end', marginBottom: '0.85rem' }}>
        <div className="form-group" style={{ minWidth: '140px' }}>
          <label className="form-label" htmlFor="history-status">Filter status</label>
          <select id="history-status" className="form-select" value={filters.status || ''} onChange={event => applyFilters({ status: event.target.value })}>
            <option value="">All</option>
            {HANDOFF_STATUSES.map(value => <option key={value} value={value}>{handoffStatusLabel(value)}</option>)}
          </select>
        </div>
        <div className="form-group" style={{ minWidth: '150px' }}>
          <label className="form-label" htmlFor="history-destination">Filter destination</label>
          <select id="history-destination" className="form-select" value={filters.destination || ''} onChange={event => applyFilters({ destination: event.target.value })}>
            <option value="">All</option>
            {HANDOFF_DESTINATIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
        </div>
      </div>

      {error && (
        <div style={{ marginBottom: '0.75rem' }}>
          <Notice type="error">Could not load handoff history: {error}</Notice>
        </div>
      )}

      {loading && handoffs.length === 0 && !error && <LoadingState label="Loading handoff history…" />}

      {!loading && !error && handoffs.length === 0 && (
        <EmptyState icon={History} title="No handoffs recorded yet.">
          Create a handoff above from selected alerts, a duplicate cluster or matching filters.
        </EmptyState>
      )}

      {handoffs.length > 0 && (
        <div className="table-container" style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '140px' }}>Case</th>
                <th>Title</th>
                <th style={{ width: '110px' }}>Destination</th>
                <th style={{ width: '66px' }}>Alerts</th>
                <th style={{ width: '150px' }}>Status</th>
                <th style={{ width: '140px' }}>Created</th>
                <th style={{ width: '170px' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {handoffs.map(handoff => {
                const retryable = canRetryHandoff(handoff);
                const isSelected = selectedId === handoff.id;
                const busy = retryingId === handoff.id;
                return (
                  <tr key={handoff.id} style={{ background: isSelected ? 'rgba(59, 130, 246, 0.06)' : undefined }}>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--primary-color)' }}>{handoff.case_key}</td>
                    <td style={{ fontSize: '0.8rem', overflowWrap: 'anywhere' }}>{handoff.title || '—'}</td>
                    <td style={{ fontSize: '0.78rem' }}>{destinationLabel(handoff.destination)}</td>
                    <td style={{ fontSize: '0.78rem' }}>{Array.isArray(handoff.alert_ids) ? handoff.alert_ids.length : '—'}</td>
                    <td>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem', alignItems: 'flex-start' }}>
                        <Badge tone={handoffTone(handoff.status)}>{handoffStatusLabel(handoff.status, handoff.delivery_status)}</Badge>
                        {handoff.delivery_error && (
                          <span style={{ fontSize: '0.66rem', color: '#f87171', overflowWrap: 'anywhere' }} title={handoff.delivery_error}>
                            {handoff.delivery_error.slice(0, 80)}{handoff.delivery_error.length > 80 ? '…' : ''}
                          </span>
                        )}
                        {handoff.status === 'recorded' && handoff.delivery_status === 'not_configured' && (
                          <span style={{ fontSize: '0.66rem', color: 'var(--text-dark)' }}>
                            Configure a webhook in <a href="/settings" style={{ color: 'var(--primary-color)' }}>Settings</a> to deliver.
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={{ fontSize: '0.72rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(handoff.created_at)}</td>
                    <td>
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn btn-outline"
                          onClick={() => onInspect && onInspect(handoff)}
                          aria-label={`View handoff ${handoff.case_key}`}
                          style={{ padding: '0.25rem 0.55rem', fontSize: '0.7rem' }}
                        >
                          Details
                        </button>
                        {retryable && (
                          <button
                            type="button"
                            className="btn btn-outline"
                            onClick={() => onRetry && onRetry(handoff)}
                            disabled={!editable || busy}
                            aria-label={`Retry handoff ${handoff.case_key}`}
                            title={!editable ? 'Retry requires an editor role' : 'Redeliver the stored handoff payload (configure the destination webhook first if needed)'}
                            style={{ padding: '0.25rem 0.55rem', fontSize: '0.7rem' }}
                          >
                            <RotateCcw size={11} /> {busy ? 'Retrying…' : 'Retry'}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {(detailLoading || detail || detailError) && (
        <div style={{ marginTop: '0.9rem', borderTop: '1px solid var(--border-color)', paddingTop: '0.8rem' }}>
          {detailLoading && <LoadingState label="Loading handoff detail…" />}
          {detailError && <Notice type="error">Could not load handoff detail: {detailError}</Notice>}
          {detail && !detailLoading && (
            <div aria-label={`Handoff detail ${detail.case_key}`}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.55rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <strong style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary-color)' }}>{detail.case_key}</strong>
                  <strong style={{ fontSize: '0.86rem' }}>{detail.title}</strong>
                  <Badge tone={handoffTone(detail.status)}>{handoffStatusLabel(detail.status, detail.delivery_status)}</Badge>
                  <Badge tone="neutral">{destinationLabel(detail.destination)}</Badge>
                  {detail.bundle?.schema_version && <Badge tone="neutral">bundle v{detail.bundle.schema_version}</Badge>}
                </div>
                <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  {canRetryHandoff(detail) && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => onRetry && onRetry(detail)}
                      disabled={!editable || retryingId === detail.id}
                      style={{ padding: '0.3rem 0.65rem', fontSize: '0.74rem' }}
                    >
                      <RotateCcw size={12} /> {retryingId === detail.id ? 'Retrying…' : 'Retry delivery'}
                    </button>
                  )}
                  {detail.bundle && (
                    <button type="button" className="btn btn-outline" onClick={() => downloadBundle(detail)} style={{ padding: '0.3rem 0.65rem', fontSize: '0.74rem' }}>
                      <Download size={12} /> Download bundle
                    </button>
                  )}
                  {onClose && (
                    <button type="button" className="icon-button" onClick={onClose} aria-label="Close handoff detail" style={{ border: 'none' }}>
                      <X size={14} />
                    </button>
                  )}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '0.65rem', fontSize: '0.76rem' }}>
                <div style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-sm)', padding: '0.55rem 0.65rem', background: 'rgba(0,0,0,0.12)' }}>
                  <div style={{ color: 'var(--text-muted)', fontWeight: 700, fontSize: '0.68rem', textTransform: 'uppercase', marginBottom: '0.25rem' }}>Delivery</div>
                  <div>Method: {detail.handoff?.destination ? `${destinationLabel(detail.destination)} webhook` : '—'}</div>
                  <div>Status: {detail.delivery_status || '—'}{detail.webhook_host ? ` · host ${detail.webhook_host}` : ''}</div>
                  {detail.delivery_error && <div style={{ color: '#f87171', overflowWrap: 'anywhere' }}>Error: {detail.delivery_error}</div>}
                  <div>Delivered: {detail.delivered_at ? formatDateTime(detail.delivered_at) : '—'}</div>
                </div>
                <div style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-sm)', padding: '0.55rem 0.65rem', background: 'rgba(0,0,0,0.12)' }}>
                  <div style={{ color: 'var(--text-muted)', fontWeight: 700, fontSize: '0.68rem', textTransform: 'uppercase', marginBottom: '0.25rem' }}>Case envelope</div>
                  <div>Created by: {detail.created_by || '—'}</div>
                  <div>Created at: {formatDateTime(detail.created_at)}</div>
                  <div>Alert IDs: {Array.isArray(detail.alert_ids) ? detail.alert_ids.join(', ') : '—'}</div>
                  {detail.notes && <div style={{ marginTop: '0.2rem' }}>Notes: {detail.notes}</div>}
                  {detail.handoff?.source_alert_ids && (
                    <div>Source alerts: {detail.handoff.source_alert_ids.join(', ')}</div>
                  )}
                </div>
                <div style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-sm)', padding: '0.55rem 0.65rem', background: 'rgba(0,0,0,0.12)' }}>
                  <div style={{ color: 'var(--text-muted)', fontWeight: 700, fontSize: '0.68rem', textTransform: 'uppercase', marginBottom: '0.25rem' }}>Bundle summary</div>
                  <SummaryBars summary={detail.bundle?.summary || detail.handoff?.summary} />
                  <div style={{ marginTop: '0.35rem', color: 'var(--text-dark)' }}>
                    Findings: {detail.bundle?.findings?.length ?? '—'} · Evidence: {detail.bundle?.evidence?.length ?? '—'}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
