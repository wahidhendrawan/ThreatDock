import React, { useState } from 'react';
import { Download, ExternalLink, Send, X } from 'lucide-react';
import {
  ALERT_STATUSES,
  HANDOFF_DESTINATIONS,
  MAX_HANDOFF_ALERTS,
  SEVERITIES,
  buildHandoffRequest,
  formatNumber,
  handoffStatusLabel,
  saveExportFile
} from '../../lib/triageApi';
import { Badge, Notice, handoffTone } from './TriageUi';

const TARGET_MODES = [
  { value: 'ids', label: 'Selected alerts' },
  { value: 'group', label: 'Duplicate cluster' },
  { value: 'filters', label: 'Matching filters' }
];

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

/**
 * Case-handoff builder. Supports handing off selected alerts, a duplicate
 * cluster or a filter selection to GolekThreat, Forensis or a generic webhook.
 */
export default function HandoffPanel({
  target = { mode: 'filters' },
  onTargetModeChange,
  onTargetGroupChange,
  onGoToQueue,
  form,
  onFormChange,
  groups = [],
  editable = true,
  submitting = false,
  error = '',
  result = null,
  onSubmit,
  onViewHandoff,
  onDismissResult
}) {
  const [localError, setLocalError] = useState('');

  const updateForm = (patch) => {
    setLocalError('');
    if (onFormChange) onFormChange(patch);
  };

  const updateFilter = (key, value) => {
    updateForm({ filters: { ...(form.filters || {}), [key]: value } });
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setLocalError('');
    const built = buildHandoffRequest(target, form);
    if (!built.valid) {
      setLocalError(built.errors.join(' '));
      return;
    }
    if (onSubmit) await onSubmit(built.payload);
  };

  if (!editable) {
    return (
      <section className="card" aria-labelledby="handoff-heading">
        <h2 id="handoff-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Send size={17} style={{ color: 'var(--primary-color)' }} /> Create Case Handoff
        </h2>
        <div style={{ marginTop: '0.75rem' }}>
          <Notice type="info">Your role can review handoff history read-only; creating and retrying handoffs requires an editor role.</Notice>
        </div>
      </section>
    );
  }

  const selectedCount = Array.isArray(target.alertIds) ? target.alertIds.length : 0;
  const groupOptions = [...groups];
  if (target.mode === 'group' && target.groupKey && !groupOptions.some(group => group.group_key === target.groupKey)) {
    groupOptions.unshift({ group_key: target.groupKey, title: target.label || target.groupKey, size: 0 });
  }
  const message = localError || error;
  const summary = result?.summary || result?.bundle?.summary || null;
  const delivery = result?.delivery || null;

  return (
    <section className="card" aria-labelledby="handoff-heading">
      <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap', marginBottom: '0.9rem' }}>
        <div>
          <h2 id="handoff-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <Send size={17} style={{ color: 'var(--primary-color)' }} /> Create Case Handoff
          </h2>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
            Package alerts as a security-findings bundle and deliver them to GolekThreat, Forensis or a generic webhook. Handoffs are recorded even when no webhook is configured.
          </p>
        </div>
      </div>

      {message && (
        <div style={{ marginBottom: '0.8rem' }}>
          <Notice type="error" onDismiss={() => setLocalError('')}>{message}</Notice>
        </div>
      )}

      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <fieldset style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-md)', padding: '0.8rem 0.9rem', background: 'rgba(0,0,0,0.12)' }}>
          <legend style={{ fontSize: '0.74rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-muted)', padding: '0 0.35rem' }}>
            Alert selection
          </legend>
          <div role="radiogroup" aria-label="Handoff alert selection" style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
            {TARGET_MODES.map(mode => (
              <label key={mode.value} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                <input
                  type="radio"
                  name="handoff-target-mode"
                  value={mode.value}
                  checked={target.mode === mode.value}
                  onChange={() => onTargetModeChange && onTargetModeChange(mode.value)}
                />
                {mode.label}
                {mode.value === 'ids' && selectedCount > 0 ? ` (${selectedCount})` : ''}
              </label>
            ))}
          </div>

          {target.mode === 'ids' && (
            selectedCount > 0 ? (
              <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', margin: 0 }}>
                Handing off {selectedCount} selected alert{selectedCount === 1 ? '' : 's'} · IDs:{' '}
                <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary-color)' }}>
                  {target.alertIds.slice(0, 20).join(', ')}{selectedCount > 20 ? '…' : ''}
                </span>
              </p>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                <Notice type="warning">No alerts are selected. Select alerts in the Triage Queue or hand off matching filters instead.</Notice>
                {onGoToQueue && (
                  <button type="button" className="btn btn-outline" onClick={onGoToQueue} style={{ padding: '0.3rem 0.65rem', fontSize: '0.75rem' }}>
                    Go to Triage Queue
                  </button>
                )}
              </div>
            )
          )}

          {target.mode === 'group' && (
            <div className="form-group" style={{ maxWidth: '520px' }}>
              <label className="form-label" htmlFor="handoff-group">Duplicate cluster</label>
              <select
                id="handoff-group"
                className="form-select"
                value={target.groupKey || ''}
                onChange={event => onTargetGroupChange && onTargetGroupChange(event.target.value)}
              >
                <option value="">Select a cluster…</option>
                {groupOptions.map(group => (
                  <option key={group.group_key} value={group.group_key}>
                    {group.title} — {group.group_key}{group.size ? ` (${group.size} alerts)` : ''}
                  </option>
                ))}
              </select>
              <span style={{ fontSize: '0.7rem', color: 'var(--text-dark)' }}>
                Clusters come from the active duplicate-group view. Open Duplicate Clusters to inspect members before handing off.
              </span>
            </div>
          )}

          {target.mode === 'filters' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '0.75rem' }}>
                <div className="form-group">
                  <label className="form-label" htmlFor="handoff-filter-severity">Severity</label>
                  <select id="handoff-filter-severity" className="form-select" value={form.filters?.severity || ''} onChange={event => updateFilter('severity', event.target.value)}>
                    <option value="">All</option>
                    {SEVERITIES.map(value => <option key={value} value={value}>{value}</option>)}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="handoff-filter-status">Status</label>
                  <select id="handoff-filter-status" className="form-select" value={form.filters?.status || 'Active'} onChange={event => updateFilter('status', event.target.value)}>
                    <option value="Active">Active (Open + In Progress)</option>
                    {ALERT_STATUSES.map(value => <option key={value} value={value}>{value}</option>)}
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="handoff-filter-source">Source</label>
                  <input id="handoff-filter-source" className="form-input" type="text" placeholder="Any source" value={form.filters?.source || ''} onChange={event => updateFilter('source', event.target.value)} />
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="handoff-filter-search">Search</label>
                  <input id="handoff-filter-search" className="form-input" type="search" placeholder="Title, external ID or source…" value={form.filters?.search || ''} onChange={event => updateFilter('search', event.target.value)} />
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="handoff-filter-suppressed">Snooze state</label>
                  <select id="handoff-filter-suppressed" className="form-select" value={form.filters?.suppressed || ''} onChange={event => updateFilter('suppressed', event.target.value)}>
                    <option value="">Any</option>
                    <option value="true">Snoozed only</option>
                    <option value="false">Not snoozed</option>
                  </select>
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="handoff-limit">Max alerts (1–{MAX_HANDOFF_ALERTS})</label>
                  <input
                    id="handoff-limit"
                    className="form-input"
                    type="number"
                    min="1"
                    max={MAX_HANDOFF_ALERTS}
                    value={form.limit ?? 100}
                    onChange={event => updateForm({ limit: event.target.value })}
                  />
                </div>
              </div>
              <span style={{ display: 'block', fontSize: '0.7rem', color: 'var(--text-dark)', marginTop: '0.5rem' }}>
                The handoff fails instead of truncating when more alerts match than the limit. Narrow the filters or hand off an explicit selection.
              </span>
            </>
          )}
        </fieldset>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '0.85rem' }}>
          <div className="form-group">
            <label className="form-label" htmlFor="handoff-destination">Destination</label>
            <select id="handoff-destination" className="form-select" value={form.destination || 'golekthreat'} onChange={event => updateForm({ destination: event.target.value })}>
              {HANDOFF_DESTINATIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-dark)' }}>
              Configure webhook URLs and tokens in <a href="/settings" style={{ color: 'var(--primary-color)' }}>Settings → Notifications</a>. Destinations must be HTTPS and allowlisted.
            </span>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="handoff-case-title">Case title</label>
            <input
              id="handoff-case-title"
              className="form-input"
              type="text"
              maxLength={200}
              placeholder="Defaults to the alert title or 'ThreatDock handoff: N alerts'"
              value={form.case_title || ''}
              onChange={event => updateForm({ case_title: event.target.value })}
            />
          </div>
        </div>

        <div className="form-group">
          <label className="form-label" htmlFor="handoff-notes">Analyst notes</label>
          <textarea
            id="handoff-notes"
            className="form-input"
            rows="3"
            maxLength={2000}
            style={{ resize: 'vertical' }}
            placeholder="Context for the receiving case or hunt session (max 2000 characters)."
            value={form.notes || ''}
            onChange={event => updateForm({ notes: event.target.value })}
          />
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem', flexWrap: 'wrap' }}>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            <Send size={14} /> {submitting ? 'Creating handoff…' : 'Create handoff'}
          </button>
        </div>
      </form>

      {result && (
        <div
          role="status"
          style={{
            marginTop: '0.9rem',
            border: '1px solid var(--border-color)',
            borderRadius: 'var(--radius-md)',
            background: 'rgba(0,0,0,0.12)',
            padding: '0.8rem 0.9rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              <strong style={{ fontSize: '0.88rem' }}>Case {result.case_key || `#${result.id}`}</strong>
              <Badge tone={handoffTone(result.status)}>{handoffStatusLabel(result.status, delivery?.status)}</Badge>
              <Badge tone="neutral">{destinationLabel(result.destination)}</Badge>
              <Badge tone="neutral">{formatNumber(result.alert_count ?? result.handoff?.alert_count)} alert(s)</Badge>
            </div>
            <div style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
              {result.bundle && (
                <button type="button" className="btn btn-outline" onClick={() => downloadBundle(result)} style={{ padding: '0.3rem 0.6rem', fontSize: '0.72rem' }}>
                  <Download size={12} /> Download bundle
                </button>
              )}
              {onViewHandoff && result.id && (
                <button type="button" className="btn btn-outline" onClick={() => onViewHandoff(result.id)} style={{ padding: '0.3rem 0.6rem', fontSize: '0.72rem' }}>
                  <ExternalLink size={12} /> View detail
                </button>
              )}
              {onDismissResult && (
                <button type="button" className="icon-button" onClick={onDismissResult} aria-label="Dismiss handoff result" style={{ border: 'none' }}>
                  <X size={14} />
                </button>
              )}
            </div>
          </div>
          <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.45rem', lineHeight: 1.5 }}>
            {result.status === 'delivered' && (
              <>Delivered to {destinationLabel(result.destination)}{delivery?.host ? ` via ${delivery.host}` : ''}.</>
            )}
            {result.status === 'recorded' && (
              <>Recorded. No webhook is configured for {destinationLabel(result.destination)} — import the bundle manually or configure a webhook and retry from the history below.</>
            )}
            {result.status === 'failed' && (
              <>Recorded, but delivery failed{delivery?.error ? `: ${delivery.error}` : '.'} Fix the webhook configuration and retry from the history below.</>
            )}
            {result.title ? ` Case title: ${result.title}.` : ''}
          </div>
          {summary && (
            <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', marginTop: '0.45rem' }}>
              <Badge tone="neutral">total {formatNumber(summary.total)}</Badge>
              {Object.entries(summary.by_severity || {}).filter(([, count]) => count > 0).map(([key, count]) => (
                <Badge key={`sev-${key}`} tone="neutral">{key}: {count}</Badge>
              ))}
              {Object.entries(summary.by_status || {}).filter(([, count]) => count > 0).map(([key, count]) => (
                <Badge key={`status-${key}`} tone="neutral">{key}: {count}</Badge>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
