import { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Download,
  FileSearch,
  FolderPlus,
  Inbox,
  Play,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import { GEMINI_MODELS } from '../../config/geminiModels';
import type { AlertType, GroundTruthLabel, SecurityAlert, TriageDisposition } from '../../types/sentinel';
import { ALERT_TEMPLATE_COUNT, generateSampleAlertsWithMeta } from './sampleAlertGenerator';
import { importLabelledAlerts, SAMPLE_CSV_TEMPLATE } from './alertCsvImporter';
import { applyRuleTriageBatch } from './triageEngine';
import { SeverityBadge } from '../../components/common/SeverityBadge';
import { formatFriendlyApiError, parseApiJson } from '../../utils/apiResponse';

const PAGE_SIZE = 20;

const DISPOSITION_LABELS: Record<TriageDisposition, string> = {
  pending: 'Pending',
  auto_closed: 'Auto-Closed',
  escalated: 'Escalated',
  full_investigation: 'Full Investigation',
};

const TYPE_LABELS: Record<AlertType, string> = {
  email: 'Email',
  login_anomaly: 'Login Anomaly',
  malware_detection: 'Malware Detection',
  url_click: 'URL Click',
  data_exfiltration: 'Data Exfiltration',
};

export function AlertQueueView() {
  const {
    isDemoMode,
    workspace,
    setWorkspace,
    metrics,
    openInAnalyzer,
    createCasesFromAlerts,
    setSelectedCaseId,
    setActiveRoute,
    getLiveRequestHeaders,
  } = useSentinel();

  const [sampleCount, setSampleCount] = useState<number>(ALERT_TEMPLATE_COUNT);
  const [allowTemplateReuse, setAllowTemplateReuse] = useState<boolean>(false);
  const [generationNotice, setGenerationNotice] = useState<string | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterDisposition, setFilterDisposition] = useState<TriageDisposition | 'all'>('all');
  const [filterType, setFilterType] = useState<AlertType | 'all'>('all');
  const [filterGroundTruth, setFilterGroundTruth] = useState<GroundTruthLabel | 'all'>('all');
  const [page, setPage] = useState(1);

  const [showImporter, setShowImporter] = useState(false);
  const [importText, setImportText] = useState('');
  const [importError, setImportError] = useState<string | null>(null);

  const [triageLoading, setTriageLoading] = useState(false);
  const [triageProgress, setTriageProgress] = useState<string | null>(null);
  const [triageError, setTriageError] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return workspace.alerts.filter((alert) => {
      if (filterDisposition !== 'all' && alert.triageDisposition !== filterDisposition) return false;
      if (filterType !== 'all' && alert.type !== filterType) return false;
      if (filterGroundTruth !== 'all' && alert.groundTruth !== filterGroundTruth) return false;
      if (q) {
        const hay = `${alert.id} ${alert.title} ${alert.category} ${alert.source} ${alert.entities.senders.join(' ')} ${alert.entities.domains.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [workspace.alerts, filterDisposition, filterType, filterGroundTruth, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredAlerts.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedAlerts = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredAlerts.slice(start, start + PAGE_SIZE);
  }, [filteredAlerts, safePage]);

  const selectedAlert: SecurityAlert | null = useMemo(() => {
    if (!selectedAlertId) return pagedAlerts[0] ?? null;
    return workspace.alerts.find((a) => a.id === selectedAlertId) ?? pagedAlerts[0] ?? null;
  }, [workspace.alerts, selectedAlertId, pagedAlerts]);

  const handleGenerateSamples = () => {
    const result = generateSampleAlertsWithMeta(sampleCount, { allowTemplateReuse });
    setWorkspace((prev) => ({
      ...prev,
      alerts: result.alerts,
    }));
    setSelectedAlertId(result.alerts[0]?.id ?? null);
    setGenerationNotice(
      result.notice ??
        (result.reusedCount > 0
          ? `Generated ${result.alerts.length} alerts (${result.uniqueAvailableCount} unique, ${result.reusedCount} flagged as template reuse).`
          : null),
    );
    setPage(1);
    setTriageError(null);
    setTriageProgress(null);
  };

  const handleRuleOnlyTriage = () => {
    if (workspace.alerts.length === 0) return;
    setTriageError(null);
    const { updatedAlerts, ambiguousAlertIds } = applyRuleTriageBatch(workspace.alerts);
    setWorkspace((prev) => ({
      ...prev,
      alerts: updatedAlerts,
    }));
    setTriageProgress(
      `Rule-based pass completed across ${updatedAlerts.length} alerts (${ambiguousAlertIds.length} ambiguous mid-score alerts identified).`,
    );
  };

  const handleFastTriageWithGemini = async () => {
    if (workspace.alerts.length === 0) return;
    setTriageLoading(true);
    setTriageError(null);

    const { updatedAlerts, ambiguousAlertIds } = applyRuleTriageBatch(workspace.alerts);
    setWorkspace((prev) => ({
      ...prev,
      alerts: updatedAlerts,
    }));

    const ambiguousAlerts = updatedAlerts.filter((a) => ambiguousAlertIds.includes(a.id));
    if (ambiguousAlerts.length === 0) {
      setTriageProgress(
        `Rule pass resolved all ${updatedAlerts.length} alerts cleanly with 0 ambiguous alerts requiring LLM calls.`,
      );
      setTriageLoading(false);
      return;
    }

    if (isDemoMode) {
      const demoDecisions = new Map<
        string,
        {
          disposition: Exclude<TriageDisposition, 'pending'>;
          severity: SecurityAlert['severity'];
          reason: string;
        }
      >();
      for (const a of ambiguousAlerts) {
        const isRisky = (a.triageRuleScore ?? 0) >= 40 || a.groundTruth === 'true_positive';
        demoDecisions.set(a.id, {
          disposition: isRisky ? 'full_investigation' : 'auto_closed',
          severity: isRisky ? 'High' : 'Low',
          reason: isRisky
            ? 'Illustrative sample triage: Subtle BEC / spoofed domain indicators flagged for 5-agent investigation.'
            : 'Illustrative sample triage: Benign notification pattern auto-closed without API spend.',
        });
      }
      setWorkspace((prev) => ({
        ...prev,
        alerts: prev.alerts.map((alert) => {
          const d = demoDecisions.get(alert.id);
          if (!d) return alert;
          return {
            ...alert,
            triageDisposition: d.disposition,
            severity: d.severity,
            triageReason: d.reason,
            triageSource: 'gemini_lite',
            triageModelUsed: `${GEMINI_MODELS.lite} (Illustrative Sample)`,
            isRecordedDemo: false,
            isIllustrativeSample: true,
          };
        }),
      }));
      setTriageProgress(
        `Demo mode: classified ${ambiguousAlerts.length} ambiguous alerts using illustrative sample triage (0 API calls).`,
      );
      setTriageLoading(false);
      return;
    }

    const batchSize = 15;
    const totalBatches = Math.ceil(ambiguousAlerts.length / batchSize);
    const decisionMap = new Map<
      string,
      {
        disposition: Exclude<TriageDisposition, 'pending'>;
        severity: SecurityAlert['severity'];
        reason: string;
        modelUsed?: string;
        usedFallbackModel?: boolean;
        fallbackError?: string;
      }
    >();
    let anyFallbackUsed = false;
    let firstFallbackError: string | undefined;
    let effectiveModelUsed: string = GEMINI_MODELS.lite;

    try {
      for (let b = 0; b < totalBatches; b += 1) {
        setTriageProgress(
          `Classifying ${ambiguousAlerts.length} ambiguous alerts via Gemini Lite (batch ${b + 1}/${totalBatches})...`,
        );
        const slice = ambiguousAlerts.slice(b * batchSize, (b + 1) * batchSize);
        const res = await fetch('/api/alerts/triage', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...getLiveRequestHeaders(),
          },
          body: JSON.stringify({
            model: GEMINI_MODELS.lite,
            alerts: slice.map((a) => ({
              id: a.id,
              title: a.title,
              type: a.type,
              ruleScore: a.triageRuleScore ?? 0,
              rawContent: a.rawContent,
            })),
          }),
        });
        const json = await parseApiJson<{
          ok: boolean;
          decisions?: Array<{
            alertId: string;
            disposition: Exclude<TriageDisposition, 'pending'>;
            severity: SecurityAlert['severity'];
            reason: string;
          }>;
          modelUsed?: string;
          requestedModel?: string;
          usedFallbackModel?: boolean;
          fallbackError?: string;
          error?: string;
        }>(res, '/api/alerts/triage');

        if (!res.ok || !json.ok || !json.decisions) {
          throw new Error(json.error || `Triage API failed (${res.status})`);
        }

        if (json.usedFallbackModel) {
          anyFallbackUsed = true;
          if (!firstFallbackError && json.fallbackError) {
            firstFallbackError = json.fallbackError;
          }
        }
        if (json.modelUsed) {
          effectiveModelUsed = json.modelUsed;
        }

        for (const d of json.decisions) {
          decisionMap.set(d.alertId, {
            ...d,
            modelUsed: json.modelUsed ?? GEMINI_MODELS.lite,
            usedFallbackModel: json.usedFallbackModel,
            fallbackError: json.fallbackError,
          });
        }
      }

      setWorkspace((prev) => ({
        ...prev,
        alerts: prev.alerts.map((alert) => {
          const llmDecision = decisionMap.get(alert.id);
          if (!llmDecision) return alert;
          return {
            ...alert,
            triageDisposition: llmDecision.disposition,
            severity: llmDecision.severity,
            triageReason: `Gemini Lite: ${llmDecision.reason}`,
            triageSource: 'gemini_lite',
            triageModelUsed: llmDecision.modelUsed,
            usedFallbackModel: llmDecision.usedFallbackModel,
            triageFallbackError: llmDecision.fallbackError,
          };
        }),
      }));

      setTriageProgress(
        anyFallbackUsed
          ? `Completed two-stage triage (${effectiveModelUsed} fallback model): ${updatedAlerts.length - ambiguousAlerts.length} rule-triaged, ${decisionMap.size} Gemini-refined. Error: ${firstFallbackError ?? 'fallback triggered'}`
          : `Completed two-stage triage: ${updatedAlerts.length - ambiguousAlerts.length} handled by deterministic rules, ${decisionMap.size} refined by ${effectiveModelUsed}.`,
      );
    } catch (err) {
      const friendly = formatFriendlyApiError(err, 'Alert triage');
      setTriageError(`Rule pass saved, but Gemini Lite triage stopped: ${friendly}`);
    } finally {
      setTriageLoading(false);
    }
  };

  const handleImportSubmit = () => {
    setImportError(null);
    const parsed = importLabelledAlerts(importText, 'auto');
    if (!parsed.ok) {
      setImportError(parsed.error);
      return;
    }
    setWorkspace((prev) => ({
      ...prev,
      alerts: [...parsed.alerts, ...prev.alerts],
    }));
    setSelectedAlertId(parsed.alerts[0]?.id ?? null);
    setImportText('');
    setShowImporter(false);
    setPage(1);
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setImportText(text);
    setShowImporter(true);
    setImportError(null);
    e.target.value = '';
  };

  const handleDownloadCsvTemplate = () => {
    const blob = new Blob([SAMPLE_CSV_TEMPLATE], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinelai-labelled-alerts-template.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const pendingFullInvestigationIds = useMemo(
    () =>
      workspace.alerts
        .filter((a) => a.triageDisposition === 'full_investigation' && !a.caseId)
        .map((a) => a.id),
    [workspace.alerts],
  );

  return (
    <div className="space-y-6">
      {/* Header & Generator Controls */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs font-medium text-sky-400">
              Module 0 · Alert Queue & Fast Triage
            </div>
            <h2 className="text-xl font-semibold text-slate-100">
              High-volume alert ingestion, two-stage triage, and labelled dataset loader
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Generate up to {ALERT_TEMPLATE_COUNT} distinct labelled alert scenarios (phishing,
              spear-phishing, CEO-fraud/BEC, malware, compromised accounts, urgent false-positive
              traps, and malformed/multi-language alerts; optional opt-in template reuse up to 200
              volume alerts) or import your own CSV/JSON dataset. Deterministic rules handle clear
              signals first; ambiguous alerts route to{' '}
              <span className="font-mono text-slate-200">{GEMINI_MODELS.lite}</span>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300 shrink-0">
            {(isDemoMode || workspace.alerts.some((a) => a.isIllustrativeSample || a.isRecordedDemo)) && (
              <span className="inline-flex items-center px-2.5 py-1.5 rounded border border-amber-500/35 bg-amber-500/10 text-amber-200 font-medium">
                Illustrative sample
              </span>
            )}
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800/70">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Real Rule Triage</span>
            </span>
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800/70">
              <Sparkles className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <span>{isDemoMode ? 'Illustrative Sample Triage' : `Ambiguity Pass (${GEMINI_MODELS.lite})`}</span>
            </span>
          </div>
        </div>

        {/* Action Toolbar */}
        <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <label htmlFor="sample-alert-count" className="sr-only">
              Number of sample alerts to generate
            </label>
            <select
              id="sample-alert-count"
              value={sampleCount}
              onChange={(e) => setSampleCount(Number(e.target.value))}
              className="bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              <option value={ALERT_TEMPLATE_COUNT}>{ALERT_TEMPLATE_COUNT} unique scenarios</option>
              <option value={100}>100 alerts (requires reuse)</option>
              <option value={120}>120 alerts (requires reuse)</option>
              <option value={200}>200 alerts (requires reuse)</option>
            </select>

            <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 select-none cursor-pointer">
              <input
                type="checkbox"
                checked={allowTemplateReuse}
                onChange={(e) => setAllowTemplateReuse(e.target.checked)}
                className="rounded border-slate-600 bg-[#0B1120] text-sky-500 focus:ring-sky-500"
              />
              <span>Allow template reuse</span>
            </label>

            <button
              type="button"
              onClick={handleGenerateSamples}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap"
            >
              <Inbox className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Generate Sample Alerts</span>
            </button>

            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,.json,text/csv,application/json"
              onChange={handleImportFile}
              aria-label="Upload CSV or JSON labelled alerts"
              className="hidden"
            />
            <button
              type="button"
              onClick={() => setShowImporter((v) => !v)}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <Upload className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Import CSV / JSON</span>
            </button>
          </div>
          {generationNotice && (
            <div
              role="status"
              className="w-full text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded px-3 py-2"
            >
              {generationNotice}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={handleRuleOnlyTriage}
              disabled={workspace.alerts.length === 0 || triageLoading}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Run Rule-Only Triage</span>
            </button>

            <button
              type="button"
              onClick={handleFastTriageWithGemini}
              disabled={workspace.alerts.length === 0 || triageLoading}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{triageLoading ? 'Running Fast Triage...' : 'Run Fast Triage (Rules + Gemini Lite)'}</span>
            </button>

            {pendingFullInvestigationIds.length > 0 && (
              <button
                type="button"
                onClick={() => createCasesFromAlerts(pendingFullInvestigationIds)}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-amber-200 bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 rounded-lg transition-colors whitespace-nowrap"
              >
                <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Send {pendingFullInvestigationIds.length} Flagged to Cases</span>
              </button>
            )}
          </div>
        </div>

        {(triageProgress || triageError) && (
          <div
            role={triageError ? 'alert' : 'status'}
            className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
              triageError
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                : 'bg-sky-500/10 border-sky-500/30 text-sky-200'
            }`}
          >
            {triageError && <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />}
            <span>{triageError || triageProgress}</span>
          </div>
        )}
      </section>

      {/* Collapsible CSV / JSON Data Loader */}
      {showImporter && (
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Import Labelled Emails / Alerts (CSV or JSON)
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Include columns <span className="font-mono text-slate-300">raw_content</span> (or{' '}
                <span className="font-mono text-slate-300">body</span>) and{' '}
                <span className="font-mono text-slate-300">ground_truth</span> (
                <span className="font-mono">true_positive</span> /{' '}
                <span className="font-mono">false_positive</span> / <span className="font-mono">phishing</span> /{' '}
                <span className="font-mono">legit</span>).
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleDownloadCsvTemplate}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>CSV Template</span>
              </button>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg whitespace-nowrap"
              >
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Choose File</span>
              </button>
              <button
                type="button"
                onClick={() => setShowImporter(false)}
                aria-label="Close importer"
                className="p-1.5 text-slate-400 hover:text-slate-100 rounded-lg hover:bg-slate-800"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <textarea
            rows={7}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            aria-label="Paste CSV or JSON alert dataset"
            placeholder={SAMPLE_CSV_TEMPLATE}
            className="w-full bg-[#0B1120] border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 focus:outline-none focus:ring-2 focus:ring-sky-500"
          />

          {importError && (
            <div role="alert" className="text-xs text-rose-400">
              {importError}
            </div>
          )}

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleImportSubmit}
              className="px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors"
            >
              Import Alerts into Queue
            </button>
            <button
              type="button"
              onClick={() => setImportText(SAMPLE_CSV_TEMPLATE)}
              className="px-3.5 py-2 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors"
            >
              Load Sample CSV
            </button>
          </div>
        </section>
      )}

      {/* Triage Outcome Counters */}
      <section aria-label="Triage Outcomes" className="grid grid-cols-2 sm:grid-cols-5 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Total Queue</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-100">
            {metrics.totalAlerts}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Pending Triage</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-200">
            {metrics.triageBreakdown.pending}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Auto-Closed</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-emerald-400">
            {metrics.triageBreakdown.autoClosed}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Escalated</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-amber-400">
            {metrics.triageBreakdown.escalated}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Full Investigation</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-rose-400">
            {metrics.triageBreakdown.fullInvestigation}
          </div>
        </div>
      </section>

      {/* Queue Table + Selected Alert Inspector */}
      {workspace.alerts.length === 0 ? (
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-12 text-center">
          <Inbox className="w-8 h-8 text-slate-500 mx-auto mb-3" aria-hidden="true" />
          <div className="text-sm font-medium text-slate-200">Alert queue is empty</div>
          <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
            Click <strong className="text-slate-200">Generate Sample Alerts</strong> to load{' '}
            {ALERT_TEMPLATE_COUNT} distinct security scenarios with difficulty and ground-truth
            labels, or import your own CSV/JSON dataset.
          </p>
        </section>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left: Filterable Queue Table */}
          <section className="xl:col-span-7 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              <div>
                <label htmlFor="queue-search" className="sr-only">
                  Search alerts
                </label>
                <input
                  id="queue-search"
                  type="text"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setPage(1);
                  }}
                  placeholder="Search ID, title, sender..."
                  className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
              <div>
                <label htmlFor="filter-disposition" className="sr-only">
                  Filter by triage disposition
                </label>
                <select
                  id="filter-disposition"
                  value={filterDisposition}
                  onChange={(e) => {
                    setFilterDisposition(e.target.value as TriageDisposition | 'all');
                    setPage(1);
                  }}
                  className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="all">All Dispositions</option>
                  <option value="pending">Pending</option>
                  <option value="full_investigation">Full Investigation</option>
                  <option value="escalated">Escalated</option>
                  <option value="auto_closed">Auto-Closed</option>
                </select>
              </div>
              <div>
                <label htmlFor="filter-type" className="sr-only">
                  Filter by alert type
                </label>
                <select
                  id="filter-type"
                  value={filterType}
                  onChange={(e) => {
                    setFilterType(e.target.value as AlertType | 'all');
                    setPage(1);
                  }}
                  className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="all">All Types</option>
                  <option value="email">Email</option>
                  <option value="login_anomaly">Login Anomaly</option>
                  <option value="malware_detection">Malware Detection</option>
                  <option value="url_click">URL Click</option>
                  <option value="data_exfiltration">Data Exfiltration</option>
                </select>
              </div>
              <div>
                <label htmlFor="filter-ground-truth" className="sr-only">
                  Filter by ground truth
                </label>
                <select
                  id="filter-ground-truth"
                  value={filterGroundTruth}
                  onChange={(e) => {
                    setFilterGroundTruth(e.target.value as GroundTruthLabel | 'all');
                    setPage(1);
                  }}
                  className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="all">All Ground Truth</option>
                  <option value="true_positive">True Positive</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 pr-3 font-medium">Alert</th>
                    <th className="py-2 pr-3 font-medium">Severity</th>
                    <th className="py-2 pr-3 font-medium">Triage</th>
                    <th className="py-2 text-right font-medium">Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {pagedAlerts.map((alert) => {
                    const isSelected = selectedAlert?.id === alert.id;
                    return (
                      <tr
                        key={alert.id}
                        className={`transition-colors ${
                          isSelected ? 'bg-sky-500/10' : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-2.5 pr-3">
                          <button
                            type="button"
                            onClick={() => setSelectedAlertId(alert.id)}
                            className="text-left w-full focus:outline-none focus-visible:underline"
                          >
                            <div className="font-medium text-slate-100 truncate max-w-[280px]">
                              {alert.title}
                            </div>
                            <div className="text-slate-400 mt-0.5">
                              <span className="font-mono">{alert.id}</span> · {TYPE_LABELS[alert.type]} ·{' '}
                              {alert.category} · {alert.difficulty}
                            </div>
                          </button>
                        </td>
                        <td className="py-2.5 pr-3 align-top">
                          <SeverityBadge severity={alert.severity} />
                        </td>
                        <td className="py-2.5 pr-3 align-top text-slate-300">
                          <div>{DISPOSITION_LABELS[alert.triageDisposition]}</div>
                          {alert.triageSource && (
                            <div
                              className={`text-[10px] font-mono flex flex-wrap items-center gap-1 ${
                                alert.usedFallbackModel
                                  ? 'text-amber-300'
                                  : alert.triageSource === 'gemini_lite'
                                    ? 'text-emerald-400'
                                    : 'text-slate-400'
                              }`}
                            >
                              <span>
                                {alert.triageSource === 'gemini_lite'
                                  ? `Live (${alert.triageModelUsed ?? GEMINI_MODELS.lite})`
                                  : 'Deterministic Rules'}
                              </span>
                              {alert.usedFallbackModel && <span>· fallback model</span>}
                            </div>
                          )}
                          {alert.caseId && (
                            <div className="font-mono text-[11px] text-sky-400">{alert.caseId}</div>
                          )}
                        </td>
                        <td className="py-2.5 align-top text-right font-mono tabular-nums text-slate-200">
                          {alert.triageRuleScore !== undefined ? `${alert.triageRuleScore}` : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination Footer */}
            <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
              <span className="tabular-nums">
                Showing {(safePage - 1) * PAGE_SIZE + 1}–
                {Math.min(safePage * PAGE_SIZE, filteredAlerts.length)} of {filteredAlerts.length}
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={safePage <= 1}
                  aria-label="Previous page"
                  className="p-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
                >
                  <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
                <span className="font-mono tabular-nums px-2">
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={safePage >= totalPages}
                  aria-label="Next page"
                  className="p-1.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
                >
                  <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </section>

          {/* Right: Selected Alert Inspector */}
          <section className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            {!selectedAlert ? (
              <div className="text-xs text-slate-400 py-8 text-center">
                Select an alert from the queue to inspect entities, raw payload, and triage rationale.
              </div>
            ) : (
              <>
                <div className="flex items-start justify-between gap-3 pb-3 border-b border-slate-800">
                  <div>
                    <div className="text-xs font-mono text-sky-400">
                      {selectedAlert.id} · {TYPE_LABELS[selectedAlert.type]}
                    </div>
                    <h3 className="text-base font-semibold text-slate-100 mt-1">
                      {selectedAlert.title}
                    </h3>
                    <div className="text-xs text-slate-400 mt-1">
                      {selectedAlert.source} · {selectedAlert.category} · Difficulty:{' '}
                      <span className="text-slate-200 capitalize">{selectedAlert.difficulty}</span>
                    </div>
                  </div>
                  <SeverityBadge severity={selectedAlert.severity} />
                </div>

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div>
                    <div className="text-slate-400">Triage Disposition &amp; Engine</div>
                    <div className="mt-0.5 font-medium text-slate-200 flex flex-wrap items-center gap-2">
                      <span>{DISPOSITION_LABELS[selectedAlert.triageDisposition]}</span>
                      {selectedAlert.triageSource && (
                        <span
                          className={`px-1.5 py-0.5 text-[10px] font-mono rounded border ${
                            selectedAlert.usedFallbackModel
                              ? 'border-amber-500/35 bg-amber-500/15 text-amber-300'
                              : selectedAlert.triageSource === 'gemini_lite'
                                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                : 'border-slate-700 bg-slate-800 text-slate-300'
                          }`}
                        >
                          {selectedAlert.triageSource === 'gemini_lite'
                            ? selectedAlert.usedFallbackModel
                              ? `fallback model (${selectedAlert.triageModelUsed ?? 'unknown'})`
                              : `Live Gemini (${selectedAlert.triageModelUsed ?? GEMINI_MODELS.lite})`
                            : 'Deterministic Rules'}
                        </span>
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">Ground Truth (Eval Label)</div>
                    <div
                      className={`mt-0.5 font-medium ${
                        selectedAlert.groundTruth === 'true_positive'
                          ? 'text-rose-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {selectedAlert.groundTruth === 'true_positive'
                        ? 'True Positive (Threat)'
                        : 'False Positive (Benign)'}
                    </div>
                  </div>
                </div>

                {selectedAlert.usedFallbackModel && selectedAlert.triageFallbackError && (
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200">
                    Fallback model active ({selectedAlert.triageModelUsed}):{' '}
                    <span className="font-mono">{selectedAlert.triageFallbackError}</span>
                  </div>
                )}

                {selectedAlert.triageReason && (
                  <div className="p-3 rounded-lg bg-[#0B1120] border border-slate-800 text-xs text-slate-300">
                    <span className="font-medium text-slate-200">Triage Rationale: </span>
                    {selectedAlert.triageReason}
                  </div>
                )}

                <div>
                  <h4 className="text-xs font-semibold text-slate-300 mb-1.5">Raw Alert Content</h4>
                  <pre className="bg-[#0B1120] border border-slate-800 rounded-lg p-3 text-xs font-mono text-slate-200 whitespace-pre-wrap break-words max-h-60 overflow-y-auto">
                    {selectedAlert.rawContent}
                  </pre>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-slate-300 mb-1.5">Extracted Entities</h4>
                  <dl className="grid grid-cols-1 gap-1.5 text-xs">
                    <div className="flex gap-2">
                      <dt className="text-slate-400 w-24 shrink-0">Senders/Users:</dt>
                      <dd className="font-mono text-slate-200 break-all">
                        {[...selectedAlert.entities.senders, ...selectedAlert.entities.users].join(', ') || 'None'}
                      </dd>
                    </div>
                    <div className="flex gap-2">
                      <dt className="text-slate-400 w-24 shrink-0">Domains/IPs:</dt>
                      <dd className="font-mono text-slate-200 break-all">
                        {[...selectedAlert.entities.domains, ...selectedAlert.entities.ips].join(', ') || 'None'}
                      </dd>
                    </div>
                    <div className="flex gap-2">
                      <dt className="text-slate-400 w-24 shrink-0">URLs:</dt>
                      <dd className="font-mono text-slate-200 break-all">
                        {selectedAlert.entities.urls.join(', ') || 'None'}
                      </dd>
                    </div>
                    <div className="flex gap-2">
                      <dt className="text-slate-400 w-24 shrink-0">Files/Hashes:</dt>
                      <dd className="font-mono text-slate-200 break-all">
                        {[...selectedAlert.entities.attachments, ...selectedAlert.entities.fileHashes].join(', ') || 'None'}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() =>
                      openInAnalyzer({
                        title: selectedAlert.title,
                        rawContent: selectedAlert.rawContent,
                        alertId: selectedAlert.id,
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                  >
                    <FileSearch className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Inspect in Analyzer</span>
                  </button>

                  {selectedAlert.caseId ? (
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedCaseId(selectedAlert.caseId ?? null);
                        setActiveRoute('investigator');
                      }}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-sky-300 bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap"
                    >
                      <span>Open Case {selectedAlert.caseId}</span>
                      <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => createCasesFromAlerts([selectedAlert.id])}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap"
                    >
                      <FolderPlus className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Send to Investigator Case</span>
                    </button>
                  )}
                </div>
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
