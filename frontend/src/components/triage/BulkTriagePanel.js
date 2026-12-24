import React, { useEffect, useState } from 'react';
import { BellOff, ListChecks, RefreshCw, Send, SlidersHorizontal, X } from 'lucide-react';
import {
  ALERT_PRIORITIES,
  ALERT_STATUSES,
  ATTACK_PHASES,
  EMPTY_TRIAGE_FORM,
  SEVERITIES,
  UNASSIGN_VALUE,
  buildBulkTriageRequest,
  defaultSuppressionInput,
  formatDateShort,
  formatDateTime,
  isAlertSuppressed
} from '../../lib/triageApi';
import { Badge, EmptyState, LoadingState, Notice, severityTone, statusTone } from './TriageUi';

const EMPTY_FILTERS = { severity: '', source: '', status: '', search: '', suppressed: '' };

function asIdSet(selectedIds) {
  if (selectedIds instanceof Set) return selectedIds;
  return new Set(Array.isArray(selectedIds) ? selectedIds : []);
}

function Field({ id, label, children, hint, style }) {
  return (
    <div className="form-group" style={style}>
      <label className="form-label" htmlFor={id}>{label}</label>
      {children}
      {hint && <span style={{ fontSize: '0.7rem', color: 'var(--text-dark)', lineHeight: 1.35 }}>{hint}</span>}
    </div>
  );
}

/**
 * Triage queue with selection plus the bulk triage form that posts to
 * POST /api/alerts/triage with either alert_ids or a group_key.
 */
export default function BulkTriagePanel({
  alerts = [],
  total = 0,
  page = 1,
  limit = 100,
  loading = false,
  error = '',
  filters = EMPTY_FILTERS,
  onFiltersChange,
  onPageChange,
  onRefresh,
  selectedIds,
  onToggleSelect,
  onSelectPage,
  onClearSelection,
  clusterTarget = null,
  onClearClusterTarget,
  users = [],
  editable = true,
  submitting = false,
  onSubmit,
  onHandoffSelected
}) {
  const [form, setForm] = useState({ ...EMPTY_TRIAGE_FORM });
  const [formError, setFormError] = useState('');
  const [searchDraft, setSearchDraft] = useState(filters.search || '');
  const [sourceDraft, setSourceDraft] = useState(filters.source || '');
  const selected = asIdSet(selectedIds);

  useEffect(() => {
    setSearchDraft(filters.search || '');
  }, [filters.search]);

  useEffect(() => {
    setSourceDraft(filters.source || '');
  }, [filters.source]);

  useEffect(() => {
    if (form.suppressionMode === 'set' && !form.suppressed_until) {
      setForm(prev => ({ ...prev, suppressed_until: defaultSuppressionInput(24) }));
    }
  }, [form.suppressionMode, form.suppressed_until]);

  const totalPages = Math.max(1, Math.ceil((Number(total) || 0) / (Number(limit) || 100)));
  const pageIds = alerts.map(alert => alert.id);
  const allOnPageSelected = pageIds.length > 0 && pageIds.every(id => selected.has(id));
  const target = clusterTarget
    ? { groupKey: clusterTarget.group_key }
    : { alertIds: [...selected] };

  const updateForm = (patch) => {
    setForm(prev => ({ ...prev, ...patch }));
    setFormError('');
  };

  const applyFilters = (patch) => {
    if (onFiltersChange) onFiltersChange({ ...filters, ...patch });
  };

  const handleSearchSubmit = (event) => {
    event.preventDefault();
    applyFilters({ search: searchDraft.trim(), source: sourceDraft.trim() });
  };

  const resetFilters = () => {
    setSearchDraft('');
    setSourceDraft('');
    if (onFiltersChange) onFiltersChange({ ...EMPTY_FILTERS });
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setFormError('');
    const built = buildBulkTriageRequest(form, target);
    if (!built.valid) {
      setFormError(built.errors.join(' '));
      return;
    }
    if (!onSubmit) return;
    const outcome = await onSubmit(built.payload);
    if (outcome && outcome.ok) {
      setForm({ ...EMPTY_TRIAGE_FORM });
    } else {
      setFormError((outcome && outcome.error) || 'Bulk triage failed.');
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <section className="card" aria-labelledby="queue-heading">
        <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap', marginBottom: '0.9rem' }}>
          <div>
            <h2 id="queue-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <ListChecks size={17} style={{ color: 'var(--primary-color)' }} /> Triage Queue
            </h2>
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
              Select alerts to triage individually in bulk, or hand them off as a case. {selected.size > 0 ? `${selected.size} selected.` : ''}
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {selected.size > 0 && onClearSelection && (
              <button type="button" className="btn btn-outline" onClick={onClearSelection} style={{ padding: '0.35rem 0.7rem', fontSize: '0.75rem' }}>
                <X size={13} /> Clear selection
              </button>
            )}
            <button
              type="button"
              className="btn btn-outline"
              onClick={onHandoffSelected}
              disabled={!editable || selected.size === 0}
              title={selected.size === 0 ? 'Select at least one alert first' : 'Create a case handoff for the selected alerts'}
              style={{ padding: '0.35rem 0.7rem', fontSize: '0.75rem' }}
            >
              <Send size={13} /> Hand off selected
            </button>
            {onRefresh && (
              <button
                type="button"
                className="btn btn-outline"
                onClick={onRefresh}
                disabled={loading}
                aria-label="Refresh triage queue"
                style={{ padding: '0.35rem 0.7rem', fontSize: '0.75rem' }}
              >
                <RefreshCw size={13} /> Refresh
              </button>
            )}
          </div>
        </div>

        <form onSubmit={handleSearchSubmit} style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'flex-end', marginBottom: '0.9rem' }}>
          <Field id="queue-search" label="Search" style={{ flex: '1 1 220px', minWidth: '180px' }}>
            <input
              id="queue-search"
              className="form-input"
              type="search"
              placeholder="Title, external ID or source…"
              value={searchDraft}
              onChange={event => setSearchDraft(event.target.value)}
            />
          </Field>
          <Field id="queue-severity" label="Severity" style={{ minWidth: '120px' }}>
            <select id="queue-severity" className="form-select" value={filters.severity || ''} onChange={event => applyFilters({ severity: event.target.value })}>
              <option value="">All</option>
              {SEVERITIES.map(value => <option key={value} value={value}>{value}</option>)}
            </select>
          </Field>
          <Field id="queue-status" label="Status" style={{ minWidth: '130px' }}>
            <select id="queue-status" className="form-select" value={filters.status || ''} onChange={event => applyFilters({ status: event.target.value })}>
              <option value="">All</option>
              {ALERT_STATUSES.map(value => <option key={value} value={value}>{value}</option>)}
            </select>
          </Field>
          <Field id="queue-source" label="Source" style={{ minWidth: '120px' }}>
            <input
              id="queue-source"
              className="form-input"
              type="text"
              placeholder="Any source"
              value={sourceDraft}
              onChange={event => setSourceDraft(event.target.value)}
              onBlur={() => { if (sourceDraft.trim() !== (filters.source || '')) applyFilters({ source: sourceDraft.trim() }); }}
            />
          </Field>
          <Field id="queue-suppressed" label="Snooze state" style={{ minWidth: '130px' }}>
            <select id="queue-suppressed" className="form-select" value={filters.suppressed || ''} onChange={event => applyFilters({ suppressed: event.target.value })}>
              <option value="">Any</option>
              <option value="true">Snoozed only</option>
              <option value="false">Not snoozed</option>
            </select>
          </Field>
          <button type="submit" className="btn btn-primary" style={{ padding: '0.55rem 0.9rem', fontSize: '0.8rem' }}>Search</button>
          <button type="button" className="btn btn-outline" onClick={resetFilters} style={{ padding: '0.55rem 0.9rem', fontSize: '0.8rem' }}>
            <SlidersHorizontal size={13} /> Reset
          </button>
        </form>

        {error && (
          <div style={{ marginBottom: '0.75rem' }}>
            <Notice type="error">Could not load the triage queue: {error}</Notice>
          </div>
        )}

        {loading && alerts.length === 0 && !error && <LoadingState label="Loading alerts…" />}

        {!loading && alerts.length === 0 && !error && (
          <EmptyState icon={ListChecks} title="No alerts match the current queue filters.">
            Adjust or reset the filters to bring alerts back into the triage queue.
          </EmptyState>
        )}

        {alerts.length > 0 && (
          <>
            <div className="table-container" style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: '36px' }}>
                      <input
                        type="checkbox"
                        aria-label="Select all alerts on this page"
                        checked={allOnPageSelected}
                        onChange={() => onSelectPage && onSelectPage(pageIds, !allOnPageSelected)}
                      />
                    </th>
                    <th style={{ width: '92px' }}>Severity</th>
                    <th style={{ width: '66px' }}>Priority</th>
                    <th style={{ width: '118px' }}>Status</th>
                    <th style={{ width: '140px' }}>Assignee</th>
                    <th>Alert</th>
                    <th style={{ width: '96px' }}>Snooze</th>
                    <th style={{ width: '96px' }}>Date</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map(alert => {
                    const checked = selected.has(alert.id);
                    const suppressed = isAlertSuppressed(alert);
                    return (
                      <tr key={alert.id} style={{ background: checked ? 'rgba(59, 130, 246, 0.06)' : undefined }}>
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select alert ${alert.title || alert.id}`}
                            checked={checked}
                            onChange={() => onToggleSelect && onToggleSelect(alert.id)}
                          />
                        </td>
                        <td><Badge tone={severityTone(alert.severity)}>{alert.severity || 'Unknown'}</Badge></td>
                        <td>{alert.priority ? <Badge tone="neutral">{alert.priority}</Badge> : <span style={{ color: 'var(--text-dark)' }}>—</span>}</td>
                        <td><Badge tone={statusTone(alert.status || 'Open')}>{alert.status || 'Open'}</Badge></td>
                        <td style={{ fontSize: '0.78rem' }}>{alert.assignee || <span style={{ color: 'var(--text-dark)' }}>Unassigned</span>}</td>
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.15rem', minWidth: 0 }}>
                            <span style={{ fontWeight: 600, fontSize: '0.82rem', overflowWrap: 'anywhere' }}>{alert.title || 'Untitled alert'}</span>
                            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.66rem', color: 'var(--text-dark)' }}>
                              {alert.source || 'Unknown source'}{alert.externalId ? ` · ${alert.externalId}` : ''}
                            </span>
                          </div>
                        </td>
                        <td>
                          {suppressed ? (
                            <Badge tone="warning" title={alert.suppressed_reason ? `Reason: ${alert.suppressed_reason}` : 'Suppressed'}>
                              <BellOff size={11} /> Snoozed
                            </Badge>
                          ) : (
                            <span style={{ color: 'var(--text-dark)', fontSize: '0.75rem' }}>—</span>
                          )}
                        </td>
                        <td style={{ fontSize: '0.75rem', whiteSpace: 'nowrap', color: 'var(--text-muted)' }}>{formatDateShort(alert.date)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap', marginTop: '0.75rem', fontSize: '0.78rem' }}>
              <span style={{ color: 'var(--text-muted)' }}>
                Showing {alerts.length} of {Number(total) || alerts.length} alert{(Number(total) || alerts.length) === 1 ? '' : 's'} · page {page} of {totalPages}
                {selected.size > 0 ? ` · ${selected.size} selected` : ''}
              </span>
              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                <button type="button" className="btn btn-outline" disabled={page <= 1} onClick={() => onPageChange && onPageChange(page - 1)} style={{ padding: '0.3rem 0.65rem', fontSize: '0.75rem' }}>Prev</button>
                <button type="button" className="btn btn-outline" disabled={page >= totalPages} onClick={() => onPageChange && onPageChange(page + 1)} style={{ padding: '0.3rem 0.65rem', fontSize: '0.75rem' }}>Next</button>
              </div>
            </div>
          </>
        )}
      </section>

      <section className="card" aria-labelledby="bulk-heading">
        <div style={{ marginBottom: '0.8rem' }}>
          <h2 id="bulk-heading" className="section-title" style={{ fontSize: '1rem', margin: 0 }}>Bulk Triage</h2>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
            Apply status, priority, assignment, SLA, tags, notes or a suppression window to the target in one request.
          </p>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '0.75rem',
            flexWrap: 'wrap',
            padding: '0.6rem 0.8rem',
            border: '1px dashed var(--border-color)',
            borderRadius: 'var(--radius-sm)',
            background: 'rgba(0,0,0,0.12)',
            marginBottom: '0.9rem',
            fontSize: '0.8rem'
          }}
        >
          <span>
            <strong style={{ color: 'var(--text-main)' }}>Target:</strong>{' '}
            {clusterTarget ? (
              <>
                duplicate cluster <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--primary-color)' }}>{clusterTarget.group_key}</span>
                {' '}— {clusterTarget.title} ({clusterTarget.size} alert{clusterTarget.size === 1 ? '' : 's'})
              </>
            ) : selected.size > 0 ? (
              `${selected.size} selected alert${selected.size === 1 ? '' : 's'}`
            ) : (
              <span style={{ color: 'var(--text-muted)' }}>select alerts above or pick a cluster from Duplicate Clusters</span>
            )}
          </span>
          {clusterTarget && onClearClusterTarget && (
            <button type="button" className="btn btn-outline" onClick={onClearClusterTarget} style={{ padding: '0.28rem 0.6rem', fontSize: '0.72rem' }}>
              Use selected alerts instead
            </button>
          )}
        </div>

        {!editable ? (
          <Notice type="info">
            Your role can view the triage queue but bulk triage, suppression and handoff require an editor role.
          </Notice>
        ) : (
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            {formError && <Notice type="error" onDismiss={() => setFormError('')}>{formError}</Notice>}

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '0.85rem' }}>
              <Field id="bulk-status" label="Set status" hint="Terminal statuses automatically clear any snooze window.">
                <select id="bulk-status" className="form-select" value={form.status} onChange={event => updateForm({ status: event.target.value })}>
                  <option value="">No change</option>
                  {ALERT_STATUSES.map(value => <option key={value} value={value}>{value}</option>)}
                </select>
              </Field>
              <Field id="bulk-priority" label="Set priority">
                <select id="bulk-priority" className="form-select" value={form.priority} onChange={event => updateForm({ priority: event.target.value })}>
                  <option value="">No change</option>
                  {ALERT_PRIORITIES.map(value => <option key={value} value={value}>{value}</option>)}
                </select>
              </Field>
              <Field id="bulk-assignee" label="Assign to">
                <select id="bulk-assignee" className="form-select" value={form.assignee} onChange={event => updateForm({ assignee: event.target.value })}>
                  <option value="">No change</option>
                  <option value={UNASSIGN_VALUE}>Unassign</option>
                  {users.map(username => <option key={username} value={username}>{username}</option>)}
                </select>
              </Field>
              <Field id="bulk-sla-due" label="Set SLA due date">
                <input id="bulk-sla-due" className="form-input" type="date" value={form.sla_due} disabled={form.clearSla} onChange={event => updateForm({ sla_due: event.target.value })} />
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                  <input id="bulk-clear-sla" type="checkbox" checked={form.clearSla} onChange={event => updateForm({ clearSla: event.target.checked })} />
                  Clear SLA date
                </label>
              </Field>
              <Field id="bulk-attack-phase" label="Set attack phase">
                <select id="bulk-attack-phase" className="form-select" value={form.attack_phase} onChange={event => updateForm({ attack_phase: event.target.value })}>
                  <option value="">No change</option>
                  {ATTACK_PHASES.map(value => <option key={value} value={value}>{value}</option>)}
                </select>
              </Field>
              <Field id="bulk-tags" label="Set tags" hint="Comma separated; replaces the alert tag list.">
                <input id="bulk-tags" className="form-input" type="text" placeholder="cve-match, production" value={form.tags} onChange={event => updateForm({ tags: event.target.value })} />
              </Field>
            </div>

            <Field id="bulk-case-summary" label="Case summary / notes" hint="Optional analyst note applied to every selected alert (max 8192 characters).">
              <textarea id="bulk-case-summary" className="form-input" rows="2" style={{ resize: 'vertical' }} value={form.case_summary} onChange={event => updateForm({ case_summary: event.target.value })} />
            </Field>

            <div style={{ border: '1px solid var(--border-color)', borderRadius: 'var(--radius-md)', padding: '0.85rem', background: 'rgba(0,0,0,0.12)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginBottom: '0.65rem' }}>
                <BellOff size={15} style={{ color: 'var(--warning)' }} />
                <h3 style={{ fontSize: '0.78rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-muted)', margin: 0 }}>
                  Snooze / suppression window
                </h3>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: '0.85rem' }}>
                <Field id="bulk-suppression-mode" label="Action">
                  <select
                    id="bulk-suppression-mode"
                    className="form-select"
                    value={form.suppressionMode}
                    onChange={event => updateForm({ suppressionMode: event.target.value, suppressed_until: event.target.value === 'set' ? (form.suppressed_until || defaultSuppressionInput(24)) : form.suppressed_until })}
                  >
                    <option value="unchanged">No change</option>
                    <option value="set">Snooze / suppress until…</option>
                    <option value="clear">Clear suppression</option>
                  </select>
                </Field>
                {form.suppressionMode === 'set' && (
                  <>
                    <Field id="bulk-suppressed-until" label="Expires at">
                      <input
                        id="bulk-suppressed-until"
                        className="form-input"
                        type="datetime-local"
                        value={form.suppressed_until}
                        onChange={event => updateForm({ suppressed_until: event.target.value })}
                      />
                      <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                        {[{ label: '24h', hours: 24 }, { label: '3d', hours: 72 }, { label: '7d', hours: 168 }].map(option => (
                          <button
                            key={option.label}
                            type="button"
                            className="btn btn-outline"
                            onClick={() => updateForm({ suppressed_until: defaultSuppressionInput(option.hours) })}
                            title={`Set expiry to ${option.label} from now`}
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.68rem' }}
                          >
                            {option.label}
                          </button>
                        ))}
                      </div>
                    </Field>
                    <Field id="bulk-suppressed-reason" label="Reason (required)" hint="Visible on the alert and in audit history (max 500 characters).">
                      <input
                        id="bulk-suppressed-reason"
                        className="form-input"
                        type="text"
                        maxLength={500}
                        placeholder="e.g. Known noisy feed during migration"
                        value={form.suppressed_reason}
                        onChange={event => updateForm({ suppressed_reason: event.target.value })}
                      />
                    </Field>
                  </>
                )}
              </div>
              {form.suppressionMode === 'set' && (
                <p style={{ fontSize: '0.7rem', color: 'var(--text-dark)', marginTop: '0.55rem' }}>
                  Expiry preview: {formatDateTime(form.suppressed_until)}.
                </p>
              )}
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.6rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-outline"
                onClick={() => { setForm({ ...EMPTY_TRIAGE_FORM }); setFormError(''); }}
                disabled={submitting}
              >
                Reset form
              </button>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting ? 'Applying…' : 'Apply triage'}
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  );
}
