import React, { useState } from 'react';
import { Download, FileDown, FileJson, FileSpreadsheet } from 'lucide-react';
import {
  ALERT_STATUSES,
  EXPORT_FORMATS,
  MAX_EXPORT_ALERTS,
  SEVERITIES,
  requestExport,
  saveExportFile
} from '../../lib/triageApi';
import { Notice } from './TriageUi';

const FORMAT_ICONS = {
  'security-findings': FileJson,
  json: FileJson,
  csv: FileSpreadsheet
};

const INITIAL_OPTIONS = {
  format: 'security-findings',
  limit: 1000,
  severity: '',
  source: '',
  status: '',
  search: '',
  suppressed: '',
  start: '',
  end: ''
};

function formatLabel(format) {
  return (EXPORT_FORMATS.find(option => option.value === format) || {}).label || format;
}

/**
 * Export builder for GET /api/alerts/export (security-findings v0.1 bundle,
 * raw JSON or CSV). The export downloads straight from the authenticated API
 * and reports the X-ThreatDock-Export-* metadata returned by the server.
 */
export default function ExportPanel({ authData }) {
  const [options, setOptions] = useState({ ...INITIAL_OPTIONS });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const update = (patch) => {
    setOptions(prev => ({ ...prev, ...patch }));
    setError('');
  };

  const download = (exported) => {
    try {
      saveExportFile(exported);
      return true;
    } catch (downloadError) {
      setError(`The export was generated but the browser download failed: ${downloadError.message}`);
      return false;
    }
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setResult(null);
    const limitNumber = Number(options.limit);
    if (!Number.isInteger(limitNumber) || limitNumber < 1 || limitNumber > MAX_EXPORT_ALERTS) {
      setError(`Limit must be an integer between 1 and ${MAX_EXPORT_ALERTS}.`);
      return;
    }
    setLoading(true);
    try {
      const filters = {
        severity: options.severity,
        source: options.source,
        status: options.status,
        search: options.search,
        suppressed: options.suppressed,
        start: options.start,
        end: options.end
      };
      const exported = await requestExport(authData, { format: options.format, filters, limit: limitNumber });
      setResult(exported);
      download(exported);
    } catch (err) {
      setError(err.message || 'Export failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadAgain = () => {
    if (result) download(result);
  };

  return (
    <section className="card" aria-labelledby="export-heading">
      <div style={{ marginBottom: '0.9rem' }}>
        <h2 id="export-heading" className="section-title" style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <FileDown size={17} style={{ color: 'var(--primary-color)' }} /> Export Alerts
        </h2>
        <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '0.2rem' }}>
          Export the current alert set as a security-findings v0.1 bundle, raw JSON or CSV. Exports are read-only and write an audit event.
        </p>
      </div>

      {error && (
        <div style={{ marginBottom: '0.8rem' }}>
          <Notice type="error" onDismiss={() => setError('')}>{error}</Notice>
        </div>
      )}

      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: '0.85rem' }}>
          <div className="form-group">
            <label className="form-label" htmlFor="export-format">Format</label>
            <select id="export-format" className="form-select" value={options.format} onChange={event => update({ format: event.target.value })}>
              {EXPORT_FORMATS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-limit">Limit (max {MAX_EXPORT_ALERTS})</label>
            <input
              id="export-limit"
              className="form-input"
              type="number"
              min="1"
              max={MAX_EXPORT_ALERTS}
              value={options.limit}
              onChange={event => update({ limit: event.target.value })}
            />
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-severity">Severity</label>
            <select id="export-severity" className="form-select" value={options.severity} onChange={event => update({ severity: event.target.value })}>
              <option value="">All</option>
              {SEVERITIES.map(value => <option key={value} value={value}>{value}</option>)}
            </select>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-status">Status</label>
            <select id="export-status" className="form-select" value={options.status} onChange={event => update({ status: event.target.value })}>
              <option value="">All</option>
              {ALERT_STATUSES.map(value => <option key={value} value={value}>{value}</option>)}
            </select>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-source">Source</label>
            <input id="export-source" className="form-input" type="text" placeholder="Any source" value={options.source} onChange={event => update({ source: event.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-suppressed">Snooze state</label>
            <select id="export-suppressed" className="form-select" value={options.suppressed} onChange={event => update({ suppressed: event.target.value })}>
              <option value="">Any</option>
              <option value="true">Snoozed only</option>
              <option value="false">Not snoozed</option>
            </select>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-search">Search</label>
            <input id="export-search" className="form-input" type="search" placeholder="Title, external ID or source…" value={options.search} onChange={event => update({ search: event.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-start">Start date</label>
            <input id="export-start" className="form-input" type="date" value={options.start} onChange={event => update({ start: event.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="export-end">End date</label>
            <input id="export-end" className="form-input" type="date" value={options.end} onChange={event => update({ end: event.target.value })} />
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            <Download size={15} /> {loading ? 'Preparing export…' : 'Export & download'}
          </button>
          {result && (
            <button type="button" className="btn btn-outline" onClick={handleDownloadAgain}>
              <Download size={14} /> Download again
            </button>
          )}
          <span style={{ fontSize: '0.72rem', color: 'var(--text-dark)' }}>
            CSV cells are formula-neutralised; use JSON or security-findings for untouched values.
          </span>
        </div>
      </form>

      {result && (
        <div style={{ marginTop: '0.9rem', border: '1px solid rgba(16, 185, 129, 0.3)', background: 'rgba(16, 185, 129, 0.06)', borderRadius: 'var(--radius-sm)', padding: '0.7rem 0.85rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#34d399', fontWeight: 700, fontSize: '0.82rem' }}>
            {React.createElement(FORMAT_ICONS[result.format] || FileDown, { size: 15 })}
            Export ready: {result.count === null || result.count === undefined ? 'alert count unavailable' : `${result.count} alert${result.count === 1 ? '' : 's'}`} as {formatLabel(result.format)}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.3rem', overflowWrap: 'anywhere' }}>
            File: <span style={{ fontFamily: 'var(--font-mono)' }}>{result.filename}</span>
            {result.truncated
              ? ' · The export hit the limit, so more alerts matched than were included.'
              : ' · The export includes every matching alert.'}
          </div>
        </div>
      )}
    </section>
  );
}
