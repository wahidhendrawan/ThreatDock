import React, { useState, useEffect, useCallback } from 'react';
import { 
  ChevronDown, ChevronUp, MessageSquare, Save, 
  ExternalLink, Clock, User, ShieldAlert, 
  Tag, Info, AlertCircle, Bookmark, Trash2, BellOff
} from 'lucide-react';
import PaginationControls, { usePagination } from './PaginationControls';
import { Notice } from './triage/TriageUi';
import {
  buildSuppressionPatch,
  canEditAlerts,
  defaultSuppressionInput,
  formatDateTime as formatExpiry,
  isAlertSuppressed,
  toDateTimeLocal
} from '../lib/triageApi';

function getAuthHeaders(authData) {
  if (authData?.token) return { Authorization: `Bearer ${authData.token}` };
  return {};
}

function parseTags(tags) {
  if (Array.isArray(tags)) return tags;
  try {
    const parsed = JSON.parse(tags || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return String(tags || '').split(',').map(tag => tag.trim()).filter(Boolean);
  }
}

function AlertList({ alerts, authData, onStatusChange, onAlertUpdate }) {
  const pagination = usePagination(alerts || [], 100);
  const editable = canEditAlerts(authData);
  const [expandedId, setExpandedId] = useState(null);
  const [commentsByAlert, setCommentsByAlert] = useState({});
  const [commentDrafts, setCommentDrafts] = useState({});
  const [localEdits, setLocalEdits] = useState({});
  const [suppressDrafts, setSuppressDrafts] = useState({});
  const [suppressErrors, setSuppressErrors] = useState({});
  const [users, setUsers] = useState([]);

  useEffect(() => {
    const fetchUsers = async () => {
      try {
        const res = await fetch('/api/users/list/simple', { headers: getAuthHeaders(authData) });
        if (res.ok) setUsers(await res.json());
      } catch (e) { console.error(e); }
    };
    fetchUsers();
  }, [authData]);

  const formatDate = (dateStr) => {
    if (!dateStr) return 'N/A';
    const d = new Date(dateStr);
    return isNaN(d.getTime()) ? dateStr : d.toLocaleDateString(undefined, {
      month: 'short',
      day: 'numeric',
      year: 'numeric'
    });
  };

  const formatDateTime = (dateStr) => {
    if (!dateStr) return '-';
    const d = new Date(dateStr);
    return isNaN(d.getTime()) ? dateStr : d.toLocaleString();
  };

  const loadComments = async (alertId) => {
    if (commentsByAlert[alertId]) return;
    try {
      const res = await fetch(`/api/alerts/${alertId}/comments`, { headers: getAuthHeaders(authData) });
      if (res.ok) {
        const rows = await res.json();
        setCommentsByAlert(prev => ({ ...prev, [alertId]: rows }));
      }
    } catch (err) {
      console.error(err);
    }
  };

  const toggleExpanded = (alertId) => {
    const nextId = expandedId === alertId ? null : alertId;
    setExpandedId(nextId);
    if (nextId) {
      loadComments(nextId);
      const target = (alerts || []).find(alert => alert.id === alertId);
      if (target) {
        setSuppressDrafts(prev => {
          if (prev[alertId]) return prev;
          return {
            ...prev,
            [alertId]: {
              until: isAlertSuppressed(target) ? toDateTimeLocal(target.suppressed_until) : defaultSuppressionInput(24),
              reason: target.suppressed_reason || ''
            }
          };
        });
      }
    }
  };

  const updateAlert = (alert, patch) => {
    if (onAlertUpdate) return onAlertUpdate(alert.id, patch);
    return Promise.resolve(undefined);
  };

  const suppressionDraft = (alert) => suppressDrafts[alert.id] || {
    until: isAlertSuppressed(alert) ? toDateTimeLocal(alert.suppressed_until) : defaultSuppressionInput(24),
    reason: alert.suppressed_reason || ''
  };

  const updateSuppressDraft = (alertId, patch) => {
    setSuppressDrafts(prev => {
      const current = prev[alertId] || { until: defaultSuppressionInput(24), reason: '' };
      return { ...prev, [alertId]: { ...current, ...patch } };
    });
    setSuppressErrors(prev => ({ ...prev, [alertId]: '' }));
  };

  const handleSuppress = async (alert) => {
    const draft = suppressionDraft(alert);
    const built = buildSuppressionPatch({ until: draft.until, reason: draft.reason });
    if (!built.valid) {
      setSuppressErrors(prev => ({ ...prev, [alert.id]: built.errors.join(' ') }));
      return;
    }
    let updated = null;
    try {
      updated = await updateAlert(alert, built.payload);
    } catch {
      updated = null;
    }
    if (updated === null) {
      setSuppressErrors(prev => ({ ...prev, [alert.id]: 'Could not update suppression. Check that you have an editor role and try again.' }));
      return;
    }
    setSuppressErrors(prev => ({ ...prev, [alert.id]: '' }));
    if (updated) {
      setSuppressDrafts(prev => ({
        ...prev,
        [alert.id]: {
          until: toDateTimeLocal(updated.suppressed_until) || defaultSuppressionInput(24),
          reason: updated.suppressed_reason || ''
        }
      }));
    }
  };

  const handleClearSuppression = async (alert) => {
    let updated = null;
    try {
      updated = await updateAlert(alert, { suppress: false });
    } catch {
      updated = null;
    }
    if (updated === null) {
      setSuppressErrors(prev => ({ ...prev, [alert.id]: 'Could not clear suppression. Check that you have an editor role and try again.' }));
      return;
    }
    setSuppressErrors(prev => ({ ...prev, [alert.id]: '' }));
    setSuppressDrafts(prev => ({ ...prev, [alert.id]: { until: defaultSuppressionInput(24), reason: '' } }));
  };

  const handleStatus = (alert, status) => {
    if (onStatusChange) onStatusChange(alert.id, status);
  };

  const saveLocalEdit = (alert, field) => {
    const value = localEdits[`${alert.id}:${field}`];
    if (value === undefined) return;
    if (field === 'tags') {
      updateAlert(alert, { tags: value.split(',').map(tag => tag.trim()).filter(Boolean) });
    } else {
      updateAlert(alert, { [field]: value });
    }
  };

  const postComment = async (alert) => {
    const body = String(commentDrafts[alert.id] || '').trim();
    if (!body) return;
    try {
      const res = await fetch(`/api/alerts/${alert.id}/comments`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...getAuthHeaders(authData) },
        body: JSON.stringify({ body })
      });
      if (res.ok) {
        const saved = await res.json();
        setCommentsByAlert(prev => ({ ...prev, [alert.id]: [...(prev[alert.id] || []), saved] }));
        setCommentDrafts(prev => ({ ...prev, [alert.id]: '' }));
      }
    } catch (err) {
      console.error(err);
    }
  };

  const deleteComment = async (alertId, commentId) => {
    if (!window.confirm('Delete this case update?')) return;
    try {
      const res = await fetch(`/api/alerts/${alertId}/comments/${commentId}`, {
        method: 'DELETE',
        headers: getAuthHeaders(authData)
      });
      if (res.ok) {
        setCommentsByAlert(prev => ({
          ...prev,
          [alertId]: prev[alertId].filter(c => c.id !== commentId)
        }));
      }
    } catch (err) {
      console.error(err);
    }
  };

  if (!alerts || alerts.length === 0) {
    return (
      <div className="card" style={{ textAlign: 'center', padding: '4rem', color: 'var(--text-muted)' }}>
        <ShieldAlert size={48} style={{ opacity: 0.2, marginBottom: '1rem' }} />
        <p style={{ fontSize: '1rem', fontWeight: 500 }}>No alerts found matching your criteria.</p>
        <p style={{ fontSize: '0.85rem', marginTop: '0.5rem' }}>Adjust your filters or wait for the next intelligence ingestion cycle.</p>
      </div>
    );
  }

  return (
    <div className="table-container" style={{ border: 'none', background: 'transparent' }}>
      <table className="data-table">
        <thead>
          <tr>
            <th style={{ width: '40px' }}></th>
            <th style={{ width: '120px' }}>Source</th>
            <th style={{ width: '100px' }}>Severity</th>
            <th style={{ width: '80px' }}>Priority</th>
            <th style={{ width: '140px' }}>Status</th>
            <th style={{ width: '150px' }}>Assignee</th>
            <th>Alert Intelligence</th>
            <th style={{ width: '100px' }}>Date</th>
          </tr>
        </thead>
        <tbody>
          {pagination.pagedItems.map(alert => {
            const tags = parseTags(alert.tags);
            const isExpanded = expandedId === alert.id;
            const suppressed = isAlertSuppressed(alert);
            const priorityClass = `priority-${alert.priority || 'P3'}`;
            const statusClass = `status-${(alert.status || 'Open').replace(' ', '-')}`;

            return (
              <React.Fragment key={alert.id || `${alert.source}-${alert.externalId}`}>
                <tr 
                  className={isExpanded ? 'active-row' : ''} 
                  style={{ 
                    cursor: 'pointer',
                    background: isExpanded ? 'rgba(59, 130, 246, 0.04)' : 'var(--bg-card)'
                  }}
                  onClick={() => toggleExpanded(alert.id)}
                >
                  <td>
                    <button className="icon-button" type="button" style={{ border: 'none' }}>
                      {isExpanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                    </button>
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <span style={{ fontWeight: 700, color: 'var(--primary-color)', fontSize: '0.8rem' }}>{alert.source}</span>
                    </div>
                  </td>
                  <td>
                    <span className={`severity-badge severity-${alert.severity || 'Unknown'}`}>
                      {alert.severity || 'Unknown'}
                    </span>
                  </td>
                  <td>
                    <span className={`priority-badge ${priorityClass}`}>{alert.priority || 'P3'}</span>
                  </td>
                  <td>
                    <span className={`status-badge ${statusClass}`}>
                      {alert.status || 'Open'}
                    </span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', color: alert.assignee ? 'var(--text-main)' : 'var(--text-muted)' }}>
                      <User size={12} />
                      <span style={{ fontSize: '0.8rem' }}>{alert.assignee || 'Unassigned'}</span>
                    </div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <span style={{ fontWeight: 600, fontSize: '0.9rem', color: 'var(--text-main)' }}>{alert.title}</span>
                        {alert.url && (
                          <a 
                            href={alert.url} 
                            target="_blank" 
                            rel="noopener noreferrer" 
                            onClick={e => e.stopPropagation()}
                            style={{ color: 'var(--text-muted)' }}
                          >
                            <ExternalLink size={12} />
                          </a>
                        )}
                      </div>
                      <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap', alignItems: 'center' }}>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-dark)' }}>{alert.externalId || 'No Reference ID'}</span>
                        <div style={{ height: '10px', width: '1px', background: 'var(--border-color)' }}></div>
                        <span style={{ fontSize: '0.7rem', color: 'var(--accent)', fontWeight: 600 }}>{alert.attack_phase || 'Initial Analysis'}</span>
                        {tags.map(tag => <span key={tag} className="mini-badge" style={{ fontSize: '0.65rem' }}>{tag}</span>)}
                        {suppressed && (
                          <span
                            className="mini-badge"
                            style={{ fontSize: '0.65rem', color: '#fbbf24', borderColor: 'rgba(245, 158, 11, 0.4)' }}
                            title={`Snoozed until ${formatExpiry(alert.suppressed_until)}${alert.suppressed_reason ? ` — ${alert.suppressed_reason}` : ''}`}
                          >
                            <BellOff size={10} style={{ marginRight: '0.2rem' }} /> Snoozed
                          </span>
                        )}
                      </div>
                    </div>
                  </td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                      <Clock size={12} />
                      {formatDate(alert.date)}
                    </div>
                  </td>
                </tr>
                {isExpanded && (
                  <tr onClick={e => e.stopPropagation()}>
                    <td colSpan="8" style={{ background: 'rgba(59, 130, 246, 0.02)', padding: '0' }}>
                      <div className="case-panel" style={{ padding: '1.5rem 2rem', borderTop: '1px solid var(--border-color)', borderBottom: '1px solid var(--border-color)' }}>
                        {!editable && (
                          <div style={{ gridColumn: '1 / -1' }}>
                            <Notice type="info">
                              Your role can view this alert read-only; editing case fields, comments and suppression requires an editor role.
                            </Notice>
                          </div>
                        )}
                        <div className="card" style={{ gridColumn: 'span 1', background: 'rgba(0,0,0,0.1)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', color: 'var(--primary-color)' }}>
                            <Bookmark size={16} />
                            <h3 style={{ fontSize: '0.85rem', fontWeight: 700, textTransform: 'uppercase' }}>Case Management</h3>
                          </div>
                          
                          <div className="flex flex-col gap-4">
                            <div className="form-group">
                              <label className="form-label">Priority Level</label>
                              <select
                                className="form-select"
                                value={alert.priority || 'P3'}
                                disabled={!editable}
                                onChange={e => updateAlert(alert, { priority: e.target.value })}
                              >
                                <option value="P1">P1 - Critical (Immediate Action)</option>
                                <option value="P2">P2 - High (Action Required)</option>
                                <option value="P3">P3 - Medium (Monitor)</option>
                                <option value="P4">P4 - Low (Informational)</option>
                              </select>
                            </div>

                            <div className="form-group">
                              <label className="form-label" htmlFor={`alert-${alert.id}-status`}>Current Status</label>
                              <select
                                id={`alert-${alert.id}-status`}
                                className="form-select"
                                value={alert.status || 'Open'}
                                disabled={!editable}
                                onChange={e => handleStatus(alert, e.target.value)}
                              >
                                <option value="Open">Open</option>
                                <option value="In Progress">In Progress</option>
                                <option value="Resolved">Resolved / Patched</option>
                                <option value="False Positive">False Positive</option>
                                <option value="Accepted Risk">Accepted Risk</option>
                              </select>
                            </div>

                            <div className="form-group">
                              <label className="form-label">Assignee</label>
                              <select
                                className="form-select"
                                value={alert.assignee || ''}
                                disabled={!editable}
                                onChange={e => updateAlert(alert, { assignee: e.target.value })}
                              >
                                <option value="">Unassigned</option>
                                {users.map(u => (
                                  <option key={u} value={u}>{u}</option>
                                ))}
                              </select>
                            </div>

                            <div className="form-group">
                              <label className="form-label">SLA / Due Date</label>
                              <input
                                className="form-input"
                                type="date"
                                defaultValue={alert.sla_due ? String(alert.sla_due).slice(0, 10) : ''}
                                disabled={!editable}
                                onChange={e => updateAlert(alert, { sla_due: e.target.value })}
                              />
                            </div>
                          </div>
                        </div>

                        <div className="card" style={{ gridColumn: 'span 2', background: 'rgba(0,0,0,0.1)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', color: 'var(--primary-color)' }}>
                            <Info size={16} />
                            <h3 style={{ fontSize: '0.85rem', fontWeight: 700, textTransform: 'uppercase' }}>Investigation Details</h3>
                          </div>

                          <div className="flex flex-col gap-4">
                            <div className="form-group">
                              <label className="form-label">Case Summary & Notes</label>
                              <textarea
                                className="form-input"
                                rows="4"
                                style={{ resize: 'vertical' }}
                                defaultValue={alert.case_summary || ''}
                                disabled={!editable}
                                onChange={e => setLocalEdits(prev => ({ ...prev, [`${alert.id}:case_summary`]: e.target.value }))}
                                onBlur={() => saveLocalEdit(alert, 'case_summary')}
                                placeholder="Describe findings, impact assessment, and remediation steps taken..."
                              />
                            </div>

                            <div className="grid grid-cols-2 gap-4">
                              <div className="form-group">
                                <label className="form-label"><Tag size={12} style={{ marginRight: '0.25rem' }} /> Tags</label>
                                <input
                                  className="form-input"
                                  defaultValue={tags.join(', ')}
                                  disabled={!editable}
                                  onChange={e => setLocalEdits(prev => ({ ...prev, [`${alert.id}:tags`]: e.target.value }))}
                                  onBlur={() => saveLocalEdit(alert, 'tags')}
                                  placeholder="cve-match, production, priority-patch"
                                />
                              </div>
                              <div className="form-group">
                                <label className="form-label"><AlertCircle size={12} style={{ marginRight: '0.25rem' }} /> Attack Phase</label>
                                <select
                                  className="form-select"
                                  value={alert.attack_phase || 'Unknown'}
                                  disabled={!editable}
                                  onChange={e => updateAlert(alert, { attack_phase: e.target.value })}
                                >
                                  <option value="Unknown">Unknown Phase</option>
                                  <option value="Reconnaissance">Reconnaissance</option>
                                  <option value="Initial Access">Initial Access</option>
                                  <option value="Execution">Execution</option>
                                  <option value="Persistence">Persistence</option>
                                  <option value="Privilege Escalation">Privilege Escalation</option>
                                  <option value="Defense Evasion">Defense Evasion</option>
                                  <option value="Credential Access">Credential Access</option>
                                  <option value="Discovery">Discovery</option>
                                  <option value="Lateral Movement">Lateral Movement</option>
                                  <option value="Command and Control">C2</option>
                                  <option value="Exfiltration">Exfiltration</option>
                                  <option value="Impact">Impact</option>
                                </select>
                              </div>
                            </div>
                          </div>
                        </div>

                        <div className="card" style={{ gridColumn: '1 / -1', background: 'rgba(0,0,0,0.1)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', color: 'var(--primary-color)' }}>
                            <MessageSquare size={16} />
                            <h3 style={{ fontSize: '0.85rem', fontWeight: 700, textTransform: 'uppercase' }}>Activity & Comments</h3>
                          </div>
                          
                          <div className="comment-list" style={{ maxHeight: '250px', background: 'transparent', border: 'none', padding: 0 }}>
                            {(commentsByAlert[alert.id] || []).length === 0 ? (
                              <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)', background: 'rgba(255,255,255,0.02)', borderRadius: '8px' }}>
                                <MessageSquare size={24} style={{ opacity: 0.1, marginBottom: '0.5rem' }} />
                                <p style={{ fontSize: '0.8rem' }}>No case activity recorded yet.</p>
                              </div>
                            ) : (
                              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                                {(commentsByAlert[alert.id] || []).map(comment => (
                                  <div key={comment.id} className="comment-item" style={{ border: '1px solid var(--border-color)', position: 'relative' }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                                      <span style={{ fontWeight: 700, fontSize: '0.75rem', color: 'var(--primary-color)' }}>{comment.user || 'Analyst'}</span>
                                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                        <span style={{ color: 'var(--text-dark)', fontSize: '0.7rem' }}>{formatDateTime(comment.created_at)}</span>
                                        <button 
                                          className="icon-button" 
                                          style={{ padding: '0.1rem', color: 'var(--danger)', opacity: 0.4 }}
                                          disabled={!editable}
                                          onClick={() => deleteComment(alert.id, comment.id)}
                                          title="Delete update"
                                        >
                                          <Trash2 size={12} />
                                        </button>
                                      </div>
                                    </div>
                                    <div style={{ fontSize: '0.85rem', lineHeight: 1.4 }}>{comment.body}</div>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                          
                          <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1.25rem' }}>
                            <input
                              className="form-input"
                              style={{ flex: 1 }}
                              value={commentDrafts[alert.id] || ''}
                              disabled={!editable}
                              onChange={e => setCommentDrafts(prev => ({ ...prev, [alert.id]: e.target.value }))}
                              placeholder="Type investigation note or activity update..."
                              onKeyDown={e => e.key === 'Enter' && postComment(alert)}
                            />
                            <button type="button" className="btn btn-primary" onClick={() => postComment(alert)} disabled={!editable}>
                              Add Update
                            </button>
                          </div>
                        </div>

                        <div className="card" style={{ gridColumn: '1 / -1', background: 'rgba(0,0,0,0.1)' }}>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '0.85rem' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--primary-color)' }}>
                              <BellOff size={16} />
                              <h3 style={{ fontSize: '0.85rem', fontWeight: 700, textTransform: 'uppercase' }}>Snooze / Suppression</h3>
                            </div>
                            {suppressed && (
                              <span className="mini-badge" style={{ color: '#fbbf24', borderColor: 'rgba(245, 158, 11, 0.4)' }}>
                                Snoozed until {formatExpiry(alert.suppressed_until)}
                              </span>
                            )}
                          </div>

                          {suppressed ? (
                            <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '0.75rem' }}>
                              Excluded from the actionable backlog, aging and SLA counters until{' '}
                              <strong style={{ color: 'var(--text-main)' }}>{formatExpiry(alert.suppressed_until)}</strong>.
                              {' '}Reason: <span style={{ color: 'var(--text-main)' }}>{alert.suppressed_reason || 'none recorded'}</span>.
                            </p>
                          ) : (
                            <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: '0.75rem' }}>
                              Not snoozed. A suppressed alert stays active but drops out of the actionable backlog, aging and SLA counters.
                            </p>
                          )}

                          {editable ? (
                            <>
                              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '0.75rem' }}>
                                <div className="form-group">
                                  <label className="form-label" htmlFor={`suppress-until-${alert.id}`}>Suppression expires at</label>
                                  <input
                                    id={`suppress-until-${alert.id}`}
                                    className="form-input"
                                    type="datetime-local"
                                    value={suppressionDraft(alert).until}
                                    onChange={e => updateSuppressDraft(alert.id, { until: e.target.value })}
                                  />
                                </div>
                                <div className="form-group">
                                  <label className="form-label" htmlFor={`suppress-reason-${alert.id}`}>Suppression reason</label>
                                  <input
                                    id={`suppress-reason-${alert.id}`}
                                    className="form-input"
                                    type="text"
                                    maxLength={500}
                                    placeholder="Why is this alert being snoozed?"
                                    value={suppressionDraft(alert).reason}
                                    onChange={e => updateSuppressDraft(alert.id, { reason: e.target.value })}
                                  />
                                </div>
                              </div>

                              {suppressErrors[alert.id] && (
                                <div style={{ marginTop: '0.65rem' }}>
                                  <Notice type="error">{suppressErrors[alert.id]}</Notice>
                                </div>
                              )}

                              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.65rem', flexWrap: 'wrap', marginTop: '0.75rem' }}>
                                <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', alignItems: 'center' }}>
                                  <span style={{ fontSize: '0.7rem', color: 'var(--text-dark)' }}>Expire in:</span>
                                  {[{ label: '+24h', hours: 24 }, { label: '+3d', hours: 72 }, { label: '+7d', hours: 168 }].map(option => (
                                    <button
                                      key={option.label}
                                      type="button"
                                      className="btn btn-outline"
                                      onClick={() => updateSuppressDraft(alert.id, { until: defaultSuppressionInput(option.hours) })}
                                      style={{ padding: '0.22rem 0.5rem', fontSize: '0.68rem' }}
                                    >
                                      {option.label}
                                    </button>
                                  ))}
                                </div>
                                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                                  {suppressed && (
                                    <button type="button" className="btn btn-outline" onClick={() => handleClearSuppression(alert)}>
                                      Clear suppression
                                    </button>
                                  )}
                                  <button type="button" className="btn btn-primary" onClick={() => handleSuppress(alert)}>
                                    <BellOff size={14} /> {suppressed ? 'Update suppression' : 'Snooze alert'}
                                  </button>
                                </div>
                              </div>
                              <p style={{ fontSize: '0.68rem', color: 'var(--text-dark)', marginTop: '0.55rem' }}>
                                A reason is required; the expiry must be in the future and within 366 days. Moving the alert to a terminal status clears suppression automatically.
                              </p>
                            </>
                          ) : (
                            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                              Changing suppression requires an editor role.
                            </p>
                          )}
                        </div>

                        <div style={{ gridColumn: '1 / -1', marginTop: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <div style={{ color: 'var(--text-dark)', fontSize: '0.7rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                            <Clock size={12} />
                            Last system update: {formatDateTime(alert.updated_at)}
                          </div>
                          <div style={{ color: 'var(--success)', fontSize: '0.75rem', fontWeight: 600, display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                            <Save size={14} /> Auto-saving active
                          </div>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
      <PaginationControls pagination={pagination} />
    </div>
  );
}

export default AlertList;
