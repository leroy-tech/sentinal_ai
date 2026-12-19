import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Loader2,
  Lock,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import type { AuditLogEntry } from '../../types/sentinel';
import {
  buildLabelledFeedbackExport,
  computeFeedbackDisagreementStats,
} from './analystFeedback';
import { formatFriendlyApiError, parseApiJson } from '../../utils/apiResponse';

function formatPct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

export function AuditAndFeedbackPanel() {
  const { workspace, notify, setActiveRoute } = useSentinel();

  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [eventFilter, setEventFilter] = useState<string>('all');
  const [alertSearch, setAlertSearch] = useState<string>('');

  const feedbackStats = useMemo(
    () => computeFeedbackDisagreementStats(workspace.cases),
    [workspace.cases],
  );

  const loadAuditLog = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const params = new URLSearchParams();
      params.set('limit', '200');
      if (eventFilter !== 'all') params.set('eventType', eventFilter);
      if (alertSearch.trim()) params.set('alertId', alertSearch.trim());

      const res = await fetch(`/api/audit-log?${params.toString()}`);
      const data = await parseApiJson<{
        ok?: boolean;
        entries?: AuditLogEntry[];
        error?: string;
      }>(res, '/api/audit-log');
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `Audit log fetch failed (${res.status})`);
      }
      setEntries(Array.isArray(data.entries) ? data.entries : []);
    } catch (err) {
      setLoadError(formatFriendlyApiError(err, 'Audit log'));
    } finally {
      setIsLoading(false);
    }
  }, [eventFilter, alertSearch]);

  useEffect(() => {
    void loadAuditLog();
  }, [loadAuditLog]);

  const handleExportAuditJson = async () => {
    try {
      const res = await fetch('/api/audit-log/export');
      const data = await parseApiJson<Record<string, unknown>>(res, '/api/audit-log/export');
      if (!res.ok) {
        throw new Error('Could not export audit log.');
      }
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sentinelai-audit-log-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
      notify('success', 'Exported append-only audit log as JSON (no secrets or raw PII).');
    } catch (err) {
      notify('error', formatFriendlyApiError(err, 'Audit log export'));
    }
  };

  const handleExportLabelledFeedback = () => {
    const bundle = buildLabelledFeedbackExport(workspace.cases);
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `sentinelai-labelled-feedback-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    notify(
      'success',
      `Exported ${bundle.records.length} labelled analyst feedback ${bundle.records.length === 1 ? 'record' : 'records'} as JSON.`,
    );
  };

  return (
    <div className="space-y-6" data-testid="audit-feedback-panel">
      {/* Analyst Feedback & Disagreement Rates */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Analyst Feedback &amp; AI Disagreement Rates</span>
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Tracks human review labels (<span className="text-emerald-300">correct</span>,{' '}
              <span className="text-rose-300">incorrect</span>,{' '}
              <span className="text-amber-300">unsure</span>) recorded per case inside the
              Multi-Agent Investigator.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveRoute('investigator')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <span>Review Cases</span>
            </button>
            <button
              type="button"
              data-testid="export-labelled-feedback-btn"
              onClick={handleExportLabelledFeedback}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-200 bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 rounded-lg transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export Labelled Data (JSON)</span>
            </button>
          </div>
        </div>

        {/* Summary KPI Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800">
            <div className="text-[11px] text-slate-400">Reviewed Cases</div>
            <div
              className="text-xl font-semibold text-slate-100 tabular-nums mt-1"
              data-testid="feedback-reviewed-count"
            >
              {feedbackStats.totalReviewed}
              <span className="text-xs text-slate-500 font-normal ml-1">
                / {feedbackStats.totalCases}
              </span>
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800">
            <div className="text-[11px] text-slate-400">Disagreement Rate</div>
            <div
              className="text-xl font-semibold text-rose-300 tabular-nums mt-1"
              data-testid="feedback-disagreement-rate"
            >
              {feedbackStats.totalReviewed > 0 ? formatPct(feedbackStats.disagreementRate) : '—'}
            </div>
            <div className="text-[11px] text-slate-500 tabular-nums">
              {feedbackStats.incorrectCount} marked incorrect
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800">
            <div className="text-[11px] text-slate-400">Agreement Rate</div>
            <div className="text-xl font-semibold text-emerald-300 tabular-nums mt-1">
              {feedbackStats.totalReviewed > 0 ? formatPct(feedbackStats.agreementRate) : '—'}
            </div>
            <div className="text-[11px] text-slate-500 tabular-nums">
              {feedbackStats.correctCount} marked correct
            </div>
          </div>
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800">
            <div className="text-[11px] text-slate-400">Unsure Rate</div>
            <div className="text-xl font-semibold text-amber-300 tabular-nums mt-1">
              {feedbackStats.totalReviewed > 0 ? formatPct(feedbackStats.unsureRate) : '—'}
            </div>
            <div className="text-[11px] text-slate-500 tabular-nums">
              {feedbackStats.unsureCount} marked unsure
            </div>
          </div>
        </div>

        {/* Breakdown by Verdict & Model */}
        {feedbackStats.totalReviewed === 0 ? (
          <div className="p-4 rounded-lg bg-[#0B1120] border border-slate-800/80 text-xs text-slate-400">
            No analyst verdict feedback recorded yet. Open a case in Multi-Agent Investigator and
            mark the AI verdict as <strong className="text-slate-200">Correct</strong>,{' '}
            <strong className="text-slate-200">Incorrect</strong>, or{' '}
            <strong className="text-slate-200">Unsure</strong> with a reason.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-lg border border-slate-800 bg-[#0B1120] overflow-hidden">
              <div className="px-3.5 py-2 border-b border-slate-800 text-xs font-semibold text-slate-200">
                Disagreement by AI Verdict
              </div>
              <table className="w-full text-xs">
                <thead className="text-[11px] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-3 py-2 font-medium">Verdict</th>
                    <th className="text-right px-3 py-2 font-medium">Total</th>
                    <th className="text-right px-3 py-2 font-medium">Correct</th>
                    <th className="text-right px-3 py-2 font-medium">Incorrect</th>
                    <th className="text-right px-3 py-2 font-medium">Disagree %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 tabular-nums">
                  {feedbackStats.byVerdict.map((row) => (
                    <tr key={row.key}>
                      <td className="px-3 py-2 text-slate-200">{row.key}</td>
                      <td className="px-3 py-2 text-right text-slate-300">{row.total}</td>
                      <td className="px-3 py-2 text-right text-emerald-300">{row.correct}</td>
                      <td className="px-3 py-2 text-right text-rose-300">{row.incorrect}</td>
                      <td className="px-3 py-2 text-right text-slate-200 font-medium">
                        {formatPct(row.disagreementRate)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#0B1120] overflow-hidden">
              <div className="px-3.5 py-2 border-b border-slate-800 text-xs font-semibold text-slate-200">
                Disagreement by Model
              </div>
              <table className="w-full text-xs">
                <thead className="text-[11px] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="text-left px-3 py-2 font-medium">Model</th>
                    <th className="text-right px-3 py-2 font-medium">Total</th>
                    <th className="text-right px-3 py-2 font-medium">Incorrect</th>
                    <th className="text-right px-3 py-2 font-medium">Unsure</th>
                    <th className="text-right px-3 py-2 font-medium">Disagree %</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 tabular-nums">
                  {feedbackStats.byModel.map((row) => (
                    <tr key={row.key}>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-200">{row.key}</td>
                      <td className="px-3 py-2 text-right text-slate-300">{row.total}</td>
                      <td className="px-3 py-2 text-right text-rose-300">{row.incorrect}</td>
                      <td className="px-3 py-2 text-right text-amber-300">{row.unsure}</td>
                      <td className="px-3 py-2 text-right text-slate-200 font-medium">
                        {formatPct(row.disagreementRate)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Append-Only Audit Log Viewer */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              <span>Append-Only Audit Log</span>
            </h3>
            <p className="text-xs text-slate-400 mt-1 flex items-center gap-1.5">
              <Lock className="w-3 h-3 text-slate-400 shrink-0" aria-hidden="true" />
              <span>
                Write-once JSONL history. Secrets and raw PII are scrubbed before storage; token
                mappings never leave the server.
              </span>
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadAuditLog()}
              disabled={isLoading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap disabled:opacity-60"
            >
              {isLoading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>Refresh</span>
            </button>
            <button
              type="button"
              data-testid="export-audit-log-btn"
              onClick={() => void handleExportAuditJson()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-emerald-200 bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 rounded-lg transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export Audit JSON</span>
            </button>
          </div>
        </div>

        {/* Filters */}
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="flex items-center gap-2">
            <span className="text-slate-400">Event:</span>
            <select
              aria-label="Filter audit log by event type"
              value={eventFilter}
              onChange={(e) => setEventFilter(e.target.value)}
              className="bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              <option value="all">All events</option>
              <option value="analyst_feedback">Analyst feedback</option>
              <option value="analyst_decision">Analyst decision</option>
              <option value="investigation">Investigation</option>
              <option value="analysis">Analysis</option>
            </select>
          </label>
          <input
            type="text"
            aria-label="Filter audit log by alert ID"
            value={alertSearch}
            onChange={(e) => setAlertSearch(e.target.value)}
            placeholder="Filter by alert ID..."
            className="bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500 w-48"
          />
          <span className="text-slate-500 font-mono text-[11px] ml-auto tabular-nums">
            {entries.length} {entries.length === 1 ? 'entry' : 'entries'}
          </span>
        </div>

        {loadError && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{loadError}</span>
          </div>
        )}

        <div className="rounded-lg border border-slate-800 bg-[#0B1120] overflow-x-auto">
          <table className="w-full text-xs min-w-[820px]" data-testid="audit-log-table">
            <thead className="text-[11px] text-slate-400 border-b border-slate-800 bg-slate-900/60">
              <tr>
                <th className="text-left px-3 py-2.5 font-medium">Timestamp</th>
                <th className="text-left px-3 py-2.5 font-medium">Alert ID</th>
                <th className="text-left px-3 py-2.5 font-medium">Model</th>
                <th className="text-left px-3 py-2.5 font-medium">Prompt Ver.</th>
                <th className="text-left px-3 py-2.5 font-medium">Tools Called</th>
                <th className="text-left px-3 py-2.5 font-medium">Verdict</th>
                <th className="text-left px-3 py-2.5 font-medium">Routing</th>
                <th className="text-left px-3 py-2.5 font-medium">Analyst Decision</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {entries.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    No audit log entries recorded yet. Analyst decisions, feedback submissions, and
                    live analyses will append here automatically.
                  </td>
                </tr>
              ) : (
                entries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-400 whitespace-nowrap tabular-nums">
                      {new Date(entry.timestamp).toLocaleString()}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-sky-300 whitespace-nowrap">
                      {entry.alertId}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {entry.model}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {entry.promptVersion}
                    </td>
                    <td className="px-3 py-2 text-[11px] text-slate-300 max-w-[180px] truncate" title={entry.toolsCalled.join(', ')}>
                      {entry.toolsCalled.length > 0 ? entry.toolsCalled.join(', ') : '—'}
                    </td>
                    <td className="px-3 py-2 text-slate-200 whitespace-nowrap">{entry.verdict}</td>
                    <td className="px-3 py-2 text-slate-400 whitespace-nowrap">
                      {entry.routingDecision}
                    </td>
                    <td className="px-3 py-2 text-slate-200 whitespace-nowrap">
                      <div>{entry.analystDecision}</div>
                      {entry.reason && (
                        <div className="text-[10px] text-slate-400 max-w-[200px] truncate" title={entry.reason}>
                          {entry.reason}
                        </div>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
