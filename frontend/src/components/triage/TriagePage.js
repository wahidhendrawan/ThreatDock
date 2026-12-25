import React, { useCallback, useEffect, useState } from 'react';
import { Download, Layers, ListChecks, RefreshCw, Send, ShieldAlert } from 'lucide-react';
import {
  canEditAlerts,
  createEmptyHandoffForm,
  createHandoff,
  fetchAlertGroups,
  fetchFatigue,
  fetchHandoff,
  fetchHandoffs,
  fetchSimpleUsers,
  fetchTriageAlerts,
  groupQueryParams,
  handoffStatusLabel,
  DEFAULT_FUZZY_THRESHOLD,
  retryHandoff,
  roleLabel,
  submitBulkTriage,
  summarizeTriageResult
} from '../../lib/triageApi';
import FatigueOverview from './FatigueOverview';
import BulkTriagePanel from './BulkTriagePanel';
import GroupsPanel from './GroupsPanel';
import ExportPanel from './ExportPanel';
import HandoffPanel from './HandoffPanel';
import HandoffHistory from './HandoffHistory';
import { Badge, Notice } from './TriageUi';

const QUEUE_LIMIT = 100;
const EMPTY_QUEUE_FILTERS = { severity: '', source: '', status: '', search: '', suppressed: '' };
const EMPTY_GROUP_FILTERS = {
  scope: 'active',
  include_singletons: false,
  min_size: 2,
  search: '',
  mode: 'deterministic',
  threshold: DEFAULT_FUZZY_THRESHOLD
};
const EMPTY_HANDOFF_FILTERS = { status: '', destination: '' };

const TABS = [
  { id: 'triage', label: 'Triage Queue', icon: ListChecks },
  { id: 'groups', label: 'Duplicate Clusters', icon: Layers },
  { id: 'export', label: 'Export', icon: Download },
  { id: 'handoffs', label: 'Case Handoff', icon: Send }
];

/**
 * Alert triage workspace: fatigue overview, bulk triage queue, duplicate
 * clusters, export builder and case handoff trail.
 */
export default function TriagePage({ authData }) {
  const editable = canEditAlerts(authData);
  const [tab, setTab] = useState('triage');
  const [feedback, setFeedback] = useState(null);

  const [fatigue, setFatigue] = useState(null);
  const [fatigueLoading, setFatigueLoading] = useState(false);
  const [fatigueError, setFatigueError] = useState('');

  const [users, setUsers] = useState([]);

  const [queue, setQueue] = useState({ alerts: [], total: 0 });
  const [queueLoading, setQueueLoading] = useState(false);
  const [queueError, setQueueError] = useState('');
  const [queueFilters, setQueueFilters] = useState({ ...EMPTY_QUEUE_FILTERS });
  const [queuePage, setQueuePage] = useState(1);
  const [selectedIds, setSelectedIds] = useState(() => new Set());
  const [clusterTarget, setClusterTarget] = useState(null);
  const [bulkSubmitting, setBulkSubmitting] = useState(false);

  const [groups, setGroups] = useState(null);
  const [groupsLoading, setGroupsLoading] = useState(false);
  const [groupsError, setGroupsError] = useState('');
  const [groupFilters, setGroupFilters] = useState({ ...EMPTY_GROUP_FILTERS });

  const [handoffTarget, setHandoffTarget] = useState({ mode: 'filters' });
  const [handoffForm, setHandoffForm] = useState(() => createEmptyHandoffForm());
  const [handoffResult, setHandoffResult] = useState(null);
  const [handoffError, setHandoffError] = useState('');
  const [handoffSubmitting, setHandoffSubmitting] = useState(false);

  const [handoffs, setHandoffs] = useState([]);
  const [handoffsLoading, setHandoffsLoading] = useState(false);
  const [handoffsError, setHandoffsError] = useState('');
  const [handoffFilters, setHandoffFilters] = useState({ ...EMPTY_HANDOFF_FILTERS });
  const [handoffDetail, setHandoffDetail] = useState(null);
  const [handoffDetailLoading, setHandoffDetailLoading] = useState(false);
  const [handoffDetailError, setHandoffDetailError] = useState('');
  const [retryingId, setRetryingId] = useState(null);

  const loadFatigue = useCallback(async () => {
    setFatigueLoading(true);
    setFatigueError('');
    try {
      setFatigue(await fetchFatigue(authData));
    } catch (err) {
      setFatigueError(err.message || 'Failed to load fatigue metrics.');
    } finally {
      setFatigueLoading(false);
    }
  }, [authData]);

  const loadQueue = useCallback(async () => {
    setQueueLoading(true);
    setQueueError('');
    try {
      const params = { ...queueFilters, page: queuePage, limit: QUEUE_LIMIT };
      const data = await fetchTriageAlerts(authData, params);
      const rows = Array.isArray(data) ? data : (Array.isArray(data?.data) ? data.data : []);
      const total = Array.isArray(data) ? rows.length : (Number(data?.total) || rows.length);
      setQueue({ alerts: rows, total });
    } catch (err) {
      setQueueError(err.message || 'Failed to load alerts.');
      setQueue({ alerts: [], total: 0 });
    } finally {
      setQueueLoading(false);
    }
  }, [authData, queueFilters, queuePage]);

  const loadGroups = useCallback(async () => {
    setGroupsLoading(true);
    setGroupsError('');
    try {
      const data = await fetchAlertGroups(authData, groupQueryParams(groupFilters));
      setGroups(data);
    } catch (err) {
      setGroupsError(err.message || 'Failed to load duplicate clusters.');
    } finally {
      setGroupsLoading(false);
    }
  }, [authData, groupFilters]);

  const loadHandoffs = useCallback(async () => {
    setHandoffsLoading(true);
    setHandoffsError('');
    try {
      const rows = await fetchHandoffs(authData, { ...handoffFilters, limit: 100 });
      setHandoffs(Array.isArray(rows) ? rows : []);
    } catch (err) {
      setHandoffsError(err.message || 'Failed to load handoff history.');
    } finally {
      setHandoffsLoading(false);
    }
  }, [authData, handoffFilters]);

  useEffect(() => {
    loadFatigue();
  }, [loadFatigue]);

  useEffect(() => {
    loadQueue();
  }, [loadQueue]);

  useEffect(() => {
    let cancelled = false;
    fetchSimpleUsers(authData)
      .then(rows => { if (!cancelled) setUsers(Array.isArray(rows) ? rows : []); })
      .catch(() => { if (!cancelled) setUsers([]); });
    return () => { cancelled = true; };
  }, [authData]);

  useEffect(() => {
    if (tab === 'groups' || tab === 'handoffs') loadGroups();
  }, [tab, loadGroups]);

  useEffect(() => {
    if (tab === 'handoffs') loadHandoffs();
  }, [tab, loadHandoffs]);

  // ── Queue selection & filters ──────────────────────────────────────────
  const handleQueueFiltersChange = (nextFilters) => {
    setQueueFilters({ ...EMPTY_QUEUE_FILTERS, ...nextFilters });
    setQueuePage(1);
    setSelectedIds(new Set());
  };

  const handleToggleSelect = (id) => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const handleSelectPage = (ids, checked) => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      ids.forEach(id => { if (checked) next.add(id); else next.delete(id); });
      return next;
    });
  };

  const handleClearSelection = () => setSelectedIds(new Set());

  // ── Bulk triage ────────────────────────────────────────────────────────
  const handleBulkSubmit = async (payload) => {
    setBulkSubmitting(true);
    setFeedback(null);
    try {
      const result = await submitBulkTriage(authData, payload);
      setFeedback({ type: 'success', text: summarizeTriageResult(result) });
      setSelectedIds(new Set());
      setClusterTarget(null);
      loadFatigue();
      loadQueue();
      if (groups) loadGroups();
      return { ok: true, result };
    } catch (err) {
      return { ok: false, error: err.message || 'Bulk triage failed.' };
    } finally {
      setBulkSubmitting(false);
    }
  };

  // ── Duplicate clusters ─────────────────────────────────────────────────
  const handleTriageCluster = (group) => {
    setClusterTarget({ group_key: group.group_key, title: group.title, size: group.size });
    setFeedback(null);
    setTab('triage');
  };

  const handleHandoffCluster = (group) => {
    setHandoffTarget({ mode: 'group', groupKey: group.group_key, label: group.title });
    setHandoffResult(null);
    setHandoffError('');
    setFeedback(null);
    setTab('handoffs');
  };

  // ── Handoff target & form ──────────────────────────────────────────────
  const handleTargetModeChange = (mode) => {
    setHandoffError('');
    if (mode === 'ids') {
      setHandoffTarget({ mode: 'ids', alertIds: [...selectedIds] });
    } else if (mode === 'group') {
      const first = groups?.groups?.[0];
      setHandoffTarget({ mode: 'group', groupKey: first?.group_key || '', label: first?.title || '' });
    } else {
      setHandoffTarget({ mode: 'filters' });
    }
  };

  const handleTargetGroupChange = (groupKey) => {
    const group = (groups?.groups || []).find(item => item.group_key === groupKey);
    setHandoffError('');
    setHandoffTarget({ mode: 'group', groupKey, label: group?.title || groupKey });
  };

  const handleHandoffSelected = () => {
    if (selectedIds.size === 0) {
      setFeedback({ type: 'warning', text: 'Select at least one alert in the triage queue before creating a handoff.' });
      return;
    }
    setHandoffTarget({ mode: 'ids', alertIds: [...selectedIds] });
    setHandoffResult(null);
    setHandoffError('');
    setFeedback(null);
    setTab('handoffs');
  };

  const handleHandoffFormChange = (patch) => {
    setHandoffError('');
    setHandoffForm(prev => ({ ...prev, ...patch }));
  };

  const handleHandoffSubmit = async (payload) => {
    setHandoffSubmitting(true);
    setHandoffError('');
    setHandoffResult(null);
    setFeedback(null);
    try {
      const result = await createHandoff(authData, payload);
      setHandoffResult(result);
      setFeedback({
        type: 'success',
        text: `Case ${result.case_key || `#${result.id}`} created: ${handoffStatusLabel(result.status, result.delivery?.status)}.`
      });
      loadFatigue();
      loadQueue();
      if (groups) loadGroups();
      loadHandoffs();
      return { ok: true, result };
    } catch (err) {
      setHandoffError(err.message || 'Handoff failed.');
      return { ok: false, error: err.message || 'Handoff failed.' };
    } finally {
      setHandoffSubmitting(false);
    }
  };

  // ── Handoff history ────────────────────────────────────────────────────
  const handleHandoffFiltersChange = (nextFilters) => {
    setHandoffFilters({ ...EMPTY_HANDOFF_FILTERS, ...nextFilters });
  };

  const handleInspectHandoff = async (row) => {
    if (!row) return;
    setHandoffDetail(null);
    setHandoffDetailError('');
    setHandoffDetailLoading(true);
    try {
      setHandoffDetail(await fetchHandoff(authData, row.id));
    } catch (err) {
      setHandoffDetailError(err.message || 'Failed to load handoff detail.');
    } finally {
      setHandoffDetailLoading(false);
    }
  };

  const handleViewHandoffById = async (id) => {
    await handleInspectHandoff({ id });
  };

  const handleRetryHandoff = async (handoff) => {
    if (!handoff) return;
    setRetryingId(handoff.id);
    setFeedback(null);
    try {
      const updated = await retryHandoff(authData, handoff.id);
      setHandoffDetail(updated);
      setFeedback({
        type: updated.status === 'delivered' ? 'success' : 'warning',
        text: `Handoff ${updated.case_key || handoff.case_key} retry result: ${handoffStatusLabel(updated.status, updated.delivery_status || updated.delivery?.status)}.`
      });
    } catch (err) {
      setFeedback({ type: 'error', text: `Retry failed: ${err.message || 'unknown error'}.` });
    } finally {
      setRetryingId(null);
      loadHandoffs();
      loadFatigue();
      loadQueue();
    }
  };

  const handleRefresh = () => {
    loadFatigue();
    if (tab === 'triage') loadQueue();
    if (tab === 'groups' || tab === 'handoffs') loadGroups();
    if (tab === 'handoffs') loadHandoffs();
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="page-title">Alert Triage &amp; Handoff</h1>
          <p className="page-subtitle">
            Snooze noisy alerts, triage duplicate clusters in bulk, export evidence and hand cases off to GolekThreat, Forensis or a webhook.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
          <Badge tone={editable ? 'primary' : 'muted'} title="Role from the current session">
            <ShieldAlert size={12} /> {roleLabel(authData)} {editable ? '· can triage' : '· read-only'}
          </Badge>
          <button
            type="button"
            className="btn btn-outline"
            onClick={handleRefresh}
            style={{ padding: '0.4rem 0.75rem', fontSize: '0.78rem' }}
          >
            <RefreshCw size={13} /> Refresh data
          </button>
        </div>
      </div>

      {!editable && (
        <Notice type="info">
          Your session has the <strong>{roleLabel(authData)}</strong> role. You can view fatigue metrics, clusters, export and handoff history; triage, suppression, handoff creation and retry require an editor role.
        </Notice>
      )}

      {feedback && (
        <Notice type={feedback.type || 'info'} onDismiss={() => setFeedback(null)}>
          {feedback.text}
        </Notice>
      )}

      <FatigueOverview
        metrics={fatigue}
        loading={fatigueLoading}
        error={fatigueError}
        onRefresh={loadFatigue}
      />

      <div role="tablist" aria-label="Triage views" style={{ display: 'flex', gap: '0.45rem', flexWrap: 'wrap' }}>
        {TABS.map(item => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              id={`triage-tab-${item.id}`}
              aria-selected={active}
              aria-controls={`triage-panel-${item.id}`}
              onClick={() => setTab(item.id)}
              className={`btn ${active ? 'btn-primary' : 'btn-outline'}`}
              style={{ padding: '0.5rem 0.85rem', fontSize: '0.8rem' }}
            >
              <Icon size={14} /> {item.label}
            </button>
          );
        })}
      </div>

      <div role="tabpanel" id={`triage-panel-${tab}`} aria-labelledby={`triage-tab-${tab}`}>
        {tab === 'triage' && (
          <BulkTriagePanel
            alerts={queue.alerts}
            total={queue.total}
            page={queuePage}
            limit={QUEUE_LIMIT}
            loading={queueLoading}
            error={queueError}
            filters={queueFilters}
            onFiltersChange={handleQueueFiltersChange}
            onPageChange={setQueuePage}
            onRefresh={loadQueue}
            selectedIds={selectedIds}
            onToggleSelect={handleToggleSelect}
            onSelectPage={handleSelectPage}
            onClearSelection={handleClearSelection}
            clusterTarget={clusterTarget}
            onClearClusterTarget={() => setClusterTarget(null)}
            users={users}
            editable={editable}
            submitting={bulkSubmitting}
            onSubmit={handleBulkSubmit}
            onHandoffSelected={handleHandoffSelected}
          />
        )}

        {tab === 'groups' && (
          <GroupsPanel
            data={groups}
            loading={groupsLoading}
            error={groupsError}
            filters={groupFilters}
            onFiltersChange={setGroupFilters}
            onRefresh={loadGroups}
            editable={editable}
            onTriageCluster={handleTriageCluster}
            onHandoffCluster={handleHandoffCluster}
          />
        )}

        {tab === 'export' && <ExportPanel authData={authData} />}

        {tab === 'handoffs' && (
          <div className="flex flex-col gap-4">
            <HandoffPanel
              target={handoffTarget}
              onTargetModeChange={handleTargetModeChange}
              onTargetGroupChange={handleTargetGroupChange}
              onGoToQueue={() => setTab('triage')}
              form={handoffForm}
              onFormChange={handleHandoffFormChange}
              groups={groups?.groups || []}
              editable={editable}
              submitting={handoffSubmitting}
              error={handoffError}
              result={handoffResult}
              onSubmit={handleHandoffSubmit}
              onViewHandoff={handleViewHandoffById}
              onDismissResult={() => setHandoffResult(null)}
            />
            <HandoffHistory
              handoffs={handoffs}
              loading={handoffsLoading}
              error={handoffsError}
              filters={handoffFilters}
              onFiltersChange={handleHandoffFiltersChange}
              onRefresh={loadHandoffs}
              selectedId={handoffDetail?.id ?? null}
              detail={handoffDetail}
              detailLoading={handoffDetailLoading}
              detailError={handoffDetailError}
              onInspect={handleInspectHandoff}
              onClose={() => { setHandoffDetail(null); setHandoffDetailError(''); }}
              onRetry={handleRetryHandoff}
              retryingId={retryingId}
              editable={editable}
            />
          </div>
        )}
      </div>
    </div>
  );
}
