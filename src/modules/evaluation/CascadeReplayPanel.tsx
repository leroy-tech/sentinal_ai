import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  BookmarkPlus,
  CheckCircle2,
  GitBranch,
  Layers,
  Loader2,
  Play,
  SlidersHorizontal,
} from 'lucide-react';
import type {
  CascadeAlertRoutingRecord,
  CascadeComparisonConfigRow,
  CascadeReplayReport,
  CascadeRoutingConfig,
  EvalRunResult,
  ExecutionTrace,
  SecurityAlert,
} from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';
import type { PricingScenarioId } from '../../config/geminiModels';
import { parseApiJson } from '../../utils/apiResponse';
import {
  formatAccuracyWithCountAndCi,
  getLeakyContextAlertReason,
  PROMPT_VERSION_OPTIONS,
  type PromptVersionId,
} from './evalMetrics';
import {
  CASCADE_PRESET_VARIANTS,
  DEFAULT_CASCADE_ROUTING_CONFIG,
  runCascadeOfflineReplay,
  type NormalizedSavedStageRecord,
} from './cascadeEngine';
import {
  getContextDependentAlerts,
  getUniqueBuiltInAlerts,
} from '../alerts/sampleAlertGenerator';

type CohortOptionId =
  | 'context_23'
  | 'hard_28'
  | 'combined_51'
  | 'standard_64'
  | 'workspace';

const COHORT_OPTIONS: Array<{ id: CohortOptionId; label: string; hint: string }> = [
  {
    id: 'context_23',
    label: '23 Context-Dependent (Saved Exports · Non-Leaky)',
    hint: 'All 3 stages (Plain LLM v2.2, Single Agent v2.2/v2.3, Multi-Agent v2.2) have saved outputs; CTX-2021 excluded.',
  },
  {
    id: 'hard_28',
    label: '28 Hard Alerts (Saved Exports · Standard Hard Tier)',
    hint: 'Plain LLM & Single Agent exist; Multi-Agent was NOT RUN here, so Stage-3 escalations become NOT AVAILABLE.',
  },
  {
    id: 'combined_51',
    label: '51 Hard + Context-Dependent (Saved Exports)',
    hint: 'Combined cohort; any Hard-tier alert escalated to Stage 3 is marked NOT AVAILABLE.',
  },
  {
    id: 'standard_64',
    label: '64 Standard Corpus (Saved Exports · ALT-1001..1064)',
    hint: 'Single Agent covers Hard 28 only; Easy/Medium escalated to Stage 2 or Hard to Stage 3 are marked NOT AVAILABLE.',
  },
  {
    id: 'workspace',
    label: 'Workspace Saved Runs (In-Browser Offline Replay)',
    hint: 'Uses the latest Plain LLM, Single Agent, and Multi-Agent runs currently saved in your Workspace.',
  },
];

function buildWorkspaceReplay(params: {
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
  allAlerts: SecurityAlert[];
  config: CascadeRoutingConfig;
  pricingScenario: PricingScenarioId;
}): CascadeReplayReport | { error: string } {
  const plainRun = params.evalRuns.find((r) => r.config.architecture === 'plain_llm');
  const singleRun = params.evalRuns.find((r) => r.config.architecture === 'single_agent');
  const multiRun = params.evalRuns.find((r) => r.config.architecture === 'multi_agent');

  if (!plainRun) {
    return {
      error:
        'Workspace Replay requires at least a Plain LLM evaluation run in your Workspace. Switch to a Saved Exports cohort or run Plain LLM first.',
    };
  }

  const alertMap = new Map<string, SecurityAlert>();
  for (const a of getUniqueBuiltInAlerts()) alertMap.set(a.id, a);
  for (const a of getContextDependentAlerts()) alertMap.set(a.id, a);
  for (const a of params.allAlerts) alertMap.set(a.id, a);

  const traceByAlertId = new Map<string, ExecutionTrace>();
  if (singleRun) {
    for (const tid of singleRun.traceIds ?? []) {
      const tr = params.traces.find((t) => t.id === tid);
      if (tr?.alertId) traceByAlertId.set(tr.alertId, tr);
    }
  }

  const toMap = (run?: EvalRunResult): Map<string, NormalizedSavedStageRecord> => {
    const map = new Map<string, NormalizedSavedStageRecord>();
    if (!run?.outcomes) return map;
    for (const o of run.outcomes) {
      const alert = alertMap.get(o.alertId);
      if (!alert) continue;
      map.set(o.alertId, {
        alert,
        verdict: o.predictedVerdict,
        explanation: o.explanationPreview ?? '',
        latencyMs: Math.max(1, o.latencyMs),
        finalAttemptLatencyMs: Math.max(1, o.finalAttemptLatencyMs ?? o.latencyMs),
        retryCount: o.retryCount ?? 0,
        retryWaitMs: o.retryWaitMs ?? 0,
        stageRetryCount: o.stageRetryCount ?? 0,
        stageRetryWaitMs: o.stageRetryWaitMs ?? 0,
        extraCalls: o.extraCalls ?? 0,
        totalCalls: o.totalCalls,
        inputTokens: o.inputTokens,
        outputTokens: o.outputTokens,
        modelUsed: o.modelUsed ?? run.modelUsed ?? run.config.model,
        usedFallbackModel: Boolean(o.usedFallbackModel),
        deterministicFallbackUsed: Boolean(o.deterministicFallbackUsed),
        trace: run.config.architecture === 'single_agent' ? traceByAlertId.get(o.alertId) : undefined,
        failureEvents: [],
      });
    }
    return map;
  };

  const stage1Map = toMap(plainRun);
  const stage2Map = toMap(singleRun);
  const stage3Map = toMap(multiRun);

  const cohortAlerts = (plainRun.outcomes ?? [])
    .map((o) => alertMap.get(o.alertId))
    .filter((a): a is SecurityAlert => Boolean(a && !getLeakyContextAlertReason(a)));

  if (cohortAlerts.length === 0) {
    return { error: 'No matching alerts found in the latest Workspace Plain LLM run.' };
  }

  return runCascadeOfflineReplay({
    cohortId: 'workspace_saved',
    cohortLabel: `Workspace Saved Runs (${cohortAlerts.length} alerts)`,
    alerts: cohortAlerts,
    stage1ByAlertId: stage1Map,
    stage2ByAlertId: stage2Map,
    stage3ByAlertId: stage3Map,
    config: params.config,
    singlePromptVersion:
      (singleRun?.config.promptsVersion as PromptVersionId | undefined) ?? 'v2.3-hardened-soc',
    multiPromptVersion:
      (multiRun?.config.promptsVersion as PromptVersionId | undefined) ?? 'v2.2-hardened-soc',
    pricingScenario: params.pricingScenario,
  });
}

export function CascadeReplayPanel() {
  const { workspace, pricingScenario, addEvaluationResults, notify } = useSentinel();

  const [cohortId, setCohortId] = useState<CohortOptionId>('context_23');
  const [singlePromptVersion, setSinglePromptVersion] =
    useState<PromptVersionId>('v2.3-hardened-soc');
  const [presetId, setPresetId] = useState<string>('spec_default');
  const [config, setConfig] = useState<CascadeRoutingConfig>(() => ({
    ...DEFAULT_CASCADE_ROUTING_CONFIG,
    indicatorTypes: { ...DEFAULT_CASCADE_ROUTING_CONFIG.indicatorTypes },
    internalDomains: [...DEFAULT_CASCADE_ROUTING_CONFIG.internalDomains],
  }));

  const [report, setReport] = useState<(CascadeReplayReport & { sourceFiles?: string[] }) | null>(
    null,
  );
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tableScope, setTableScope] = useState<'matched' | 'full_cohort'>('matched');
  const [stageFilter, setStageFilter] = useState<
    'all' | '1' | '2' | '3' | 'not_available'
  >('all');
  const [savedRunId, setSavedRunId] = useState<string | null>(null);

  const runOfflineReplay = useCallback(
    async (override?: {
      cohortId?: CohortOptionId;
      singlePromptVersion?: PromptVersionId;
      config?: CascadeRoutingConfig;
    }) => {
      const targetCohort = override?.cohortId ?? cohortId;
      const targetPrompt = override?.singlePromptVersion ?? singlePromptVersion;
      const targetConfig = override?.config ?? config;

      setError(null);
      setSavedRunId(null);

      if (targetCohort === 'workspace') {
        const res = buildWorkspaceReplay({
          evalRuns: workspace.evalRuns,
          traces: workspace.traces,
          allAlerts: workspace.alerts,
          config: targetConfig,
          pricingScenario,
        });
        if ('error' in res) {
          setError(res.error);
          return;
        }
        setReport(res);
        return;
      }

      setIsLoading(true);
      try {
        const res = await fetch('/api/evaluation/cascade-replay', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            cohortId: targetCohort,
            singlePromptVersion: targetPrompt,
            config: targetConfig,
            pricingScenario,
          }),
        });
        const data = await parseApiJson<{
          ok?: boolean;
          error?: string;
          report?: CascadeReplayReport & { sourceFiles?: string[] };
        }>(res);
        if (!res.ok || !data?.ok || !data.report) {
          throw new Error(data?.error || 'Failed to run offline Cascade replay.');
        }
        setReport(data.report);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Offline replay error.');
      } finally {
        setIsLoading(false);
      }
    },
    [cohortId, singlePromptVersion, config, workspace.evalRuns, workspace.traces, workspace.alerts, pricingScenario],
  );

  // Auto-run initial offline replay on mount (0 live Gemini calls)
  useEffect(() => {
    void runOfflineReplay();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handlePresetChange = (nextPresetId: string) => {
    setPresetId(nextPresetId);
    const found = CASCADE_PRESET_VARIANTS.find((p) => p.id === nextPresetId);
    if (found) {
      const cloned: CascadeRoutingConfig = {
        ...found.config,
        indicatorTypes: { ...found.config.indicatorTypes },
        internalDomains: [...found.config.internalDomains],
      };
      setConfig(cloned);
    }
  };

  const handleSaveToWorkspace = () => {
    if (!report) return;
    addEvaluationResults([report.cascadeEvalRun], []);
    setSavedRunId(report.cascadeEvalRun.id);
    notify(
      'success',
      `Saved Cascade replay (${report.cohortLabel}) to Workspace & Research Notes with zero live calls.`,
    );
  };

  const activeRows: CascadeComparisonConfigRow[] = useMemo(() => {
    if (!report) return [];
    return tableScope === 'matched'
      ? report.comparisonRows
      : report.singleConfigFullAvailabilityRows;
  }, [report, tableScope]);

  const filteredLog: CascadeAlertRoutingRecord[] = useMemo(() => {
    if (!report) return [];
    if (stageFilter === 'all') return report.routingLog;
    return report.routingLog.filter((item) => String(item.finalStage) === stageFilter);
  }, [report, stageFilter]);

  const selectedCohortHint =
    COHORT_OPTIONS.find((c) => c.id === cohortId)?.hint ?? '';

  return (
    <section
      data-testid="cascade-replay-panel"
      className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Layers className="w-4 h-4 text-violet-400 shrink-0" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Cascade Architecture (S1→S2→S3) &amp; Offline Replay Mode
            </h3>
            <span className="px-2 py-0.5 text-[10px] font-mono rounded bg-emerald-500/15 border border-emerald-500/35 text-emerald-300">
              ZERO LIVE GEMINI CALLS
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Stage 1 (Deterministic + Plain LLM) → Stage 2 (Single Agent on concrete indicators,
            Suspicious, or uncertainty) → Stage 3 (Multi-Agent only when Single Agent returns
            Suspicious or tool evidence conflicts with verdict). Missing escalated outputs are marked{' '}
            <code className="font-mono text-amber-300">NOT AVAILABLE</code> and excluded.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {report && (
            <button
              type="button"
              data-testid="cascade-save-workspace-btn"
              disabled={savedRunId === report.cascadeEvalRun.id}
              onClick={handleSaveToWorkspace}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-emerald-200 bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
            >
              {savedRunId === report.cascadeEvalRun.id ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                  <span>Saved to Research Notes</span>
                </>
              ) : (
                <>
                  <BookmarkPlus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Save to Research Notes</span>
                </>
              )}
            </button>
          )}
          <button
            type="button"
            data-testid="cascade-run-replay-btn"
            disabled={isLoading}
            onClick={() => void runOfflineReplay()}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-violet-600 hover:bg-violet-500 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            {isLoading ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>Run Offline Cascade Replay (0 Live Calls)</span>
          </button>
        </div>
      </div>

      {/* Controls: Cohort, Prompt Version, Preset, Generalizable Thresholds */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <div>
          <label htmlFor="cascade-cohort-select" className="block text-[11px] text-slate-400 mb-1">
            Evaluation Cohort
          </label>
          <select
            id="cascade-cohort-select"
            data-testid="cascade-cohort-select"
            value={cohortId}
            onChange={(e) => setCohortId(e.target.value as CohortOptionId)}
            className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
          >
            {COHORT_OPTIONS.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}
              </option>
            ))}
          </select>
          <p className="text-[11px] text-slate-500 mt-1">{selectedCohortHint}</p>
        </div>

        <div>
          <label htmlFor="cascade-prompt-select" className="block text-[11px] text-slate-400 mb-1">
            Stage-2 Single Agent Saved Run Version
          </label>
          <select
            id="cascade-prompt-select"
            data-testid="cascade-prompt-select"
            value={singlePromptVersion}
            disabled={cohortId === 'workspace'}
            onChange={(e) => setSinglePromptVersion(e.target.value as PromptVersionId)}
            className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 disabled:opacity-50"
          >
            {PROMPT_VERSION_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          <p className="text-[11px] text-slate-500 mt-1">
            Stage 1 uses Plain LLM (v2.2); Stage 3 uses Multi-Agent (v2.2).
          </p>
        </div>

        <div>
          <label htmlFor="cascade-preset-select" className="block text-[11px] text-slate-400 mb-1">
            Routing Rule Preset
          </label>
          <select
            id="cascade-preset-select"
            data-testid="cascade-preset-select"
            value={presetId}
            onChange={(e) => handlePresetChange(e.target.value)}
            className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
          >
            {CASCADE_PRESET_VARIANTS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
          <p className="text-[11px] text-slate-500 mt-1">
            General non-leaky rules only (never inspects labels, categories, or difficulty).
          </p>
        </div>
      </div>

      {/* Configurable Non-Leaky Rule Builder */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-lg p-3.5 space-y-3">
        <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
          <SlidersHorizontal className="w-3.5 h-3.5 text-violet-400" aria-hidden="true" />
          <span>Configurable General Routing Thresholds</span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          {/* Stage 1 -> Stage 2 */}
          <div className="space-y-2 border border-slate-800/80 rounded-lg p-3">
            <div className="text-[11px] font-semibold text-sky-300 flex items-center gap-1.5">
              <span>Stage 1</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
              <span>Stage 2 (Plain LLM → Single Agent)</span>
            </div>

            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                data-testid="cascade-toggle-indicators"
                checked={config.escalateOnConcreteIndicators}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    escalateOnConcreteIndicators: e.target.checked,
                  }))
                }
                className="rounded border-slate-600 bg-slate-900 text-violet-500"
              />
              <span>Escalate on concrete indicators</span>
            </label>

            {config.escalateOnConcreteIndicators && (
              <div className="pl-5 flex flex-wrap gap-3 text-[11px] text-slate-300">
                {(
                  [
                    ['senderDomain', 'Sender Domain'],
                    ['url', 'URL'],
                    ['ip', 'IP'],
                    ['fileHash', 'File Hash'],
                  ] as const
                ).map(([key, label]) => (
                  <label key={key} className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={config.indicatorTypes[key]}
                      onChange={(e) =>
                        setConfig((prev) => ({
                          ...prev,
                          indicatorTypes: {
                            ...prev.indicatorTypes,
                            [key]: e.target.checked,
                          },
                        }))
                      }
                    />
                    <span>{label}</span>
                  </label>
                ))}
                <label className="inline-flex items-center gap-1.5 cursor-pointer text-slate-400">
                  <input
                    type="checkbox"
                    checked={config.excludeInternalSenderDomains}
                    onChange={(e) =>
                      setConfig((prev) => ({
                        ...prev,
                        excludeInternalSenderDomains: e.target.checked,
                      }))
                    }
                  />
                  <span>Excl. internal ({config.internalDomains.join(', ')})</span>
                </label>
              </div>
            )}

            <div className="flex flex-wrap gap-4 pt-1">
              <label className="inline-flex items-center gap-2 text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.escalateStage1OnSuspicious}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      escalateStage1OnSuspicious: e.target.checked,
                    }))
                  }
                />
                <span>Stage-1 Verdict = Suspicious</span>
              </label>

              <label className="inline-flex items-center gap-2 text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.escalateStage1OnUncertain}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      escalateStage1OnUncertain: e.target.checked,
                    }))
                  }
                />
                <span>Uncertain / Det-LLM Conflict</span>
              </label>
            </div>

            {config.escalateStage1OnUncertain && (
              <div className="pl-5 flex flex-wrap items-center gap-3 text-[11px] text-slate-400 font-mono">
                <span>Uncertain Det. Score Band:</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.uncertainScoreMin}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      uncertainScoreMin: Number(e.target.value) || 0,
                    }))
                  }
                  aria-label="Uncertain score min"
                  className="w-14 bg-[#111827] border border-slate-700 rounded px-1.5 py-0.5 text-slate-200"
                />
                <span>to</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.uncertainScoreMax}
                  onChange={(e) =>
                    setConfig((prev) => ({
                      ...prev,
                      uncertainScoreMax: Number(e.target.value) || 54,
                    }))
                  }
                  aria-label="Uncertain score max"
                  className="w-14 bg-[#111827] border border-slate-700 rounded px-1.5 py-0.5 text-slate-200"
                />
              </div>
            )}
          </div>

          {/* Stage 2 -> Stage 3 */}
          <div className="space-y-2 border border-slate-800/80 rounded-lg p-3">
            <div className="text-[11px] font-semibold text-emerald-300 flex items-center gap-1.5">
              <span>Stage 2</span>
              <ArrowRight className="w-3 h-3" aria-hidden="true" />
              <span>Stage 3 (Single Agent → Multi-Agent)</span>
            </div>

            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={config.escalateStage2OnSuspicious}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    escalateStage2OnSuspicious: e.target.checked,
                  }))
                }
              />
              <span>Escalate when Single Agent returns Suspicious</span>
            </label>

            <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={config.escalateStage2OnToolConflict}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    escalateStage2OnToolConflict: e.target.checked,
                  }))
                }
              />
              <span>Escalate when Single Agent tool evidence conflicts with verdict</span>
            </label>

            <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={config.escalateStage2OnMixedToolSignals}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    escalateStage2OnMixedToolSignals: e.target.checked,
                  }))
                }
              />
              <span>Include mixed conflicting signals across TI / URL / KB / Allowlist</span>
            </label>
          </div>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="p-3 bg-rose-500/10 border border-rose-500/35 rounded-lg text-xs text-rose-200 flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {report && (
        <div className="space-y-4">
          {/* Mandatory In-Sample / Optimistic Thresholds Disclosure */}
          <div
            role="note"
            data-testid="cascade-optimistic-disclosure"
            className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/40 text-xs text-amber-100 flex items-start gap-2.5"
          >
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-1">
              <div className="font-semibold text-amber-200">
                In-Sample &amp; Optimistic Thresholds Disclosure
              </div>
              <p className="text-[11px] text-amber-100/90">
                {report.optimisticThresholdsDisclosure}
              </p>
              {report.leakExclusionDisclosure && (
                <p className="text-[11px] text-sky-200 font-mono">
                  {report.leakExclusionDisclosure}
                </p>
              )}
            </div>
          </div>

          {/* Stage Share Summary Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="bg-[#0B1120] border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">Stage 1 Handled (Det + Plain LLM)</div>
              <div
                data-testid="cascade-s1-share"
                className="text-lg font-semibold font-mono tabular-nums text-amber-300 mt-1"
              >
                {report.stageSummary.stage1SharePct}%
              </div>
              <div className="text-[11px] text-slate-500 font-mono">
                {report.stageSummary.stage1Count} / {report.stageSummary.evaluatedCount} evaluated
              </div>
            </div>

            <div className="bg-[#0B1120] border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">Stage 2 Handled (Single Agent)</div>
              <div
                data-testid="cascade-s2-share"
                className="text-lg font-semibold font-mono tabular-nums text-sky-300 mt-1"
              >
                {report.stageSummary.stage2SharePct}%
              </div>
              <div className="text-[11px] text-slate-500 font-mono">
                {report.stageSummary.stage2Count} / {report.stageSummary.evaluatedCount} evaluated
              </div>
            </div>

            <div className="bg-[#0B1120] border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">Stage 3 Handled (Multi-Agent)</div>
              <div
                data-testid="cascade-s3-share"
                className="text-lg font-semibold font-mono tabular-nums text-emerald-300 mt-1"
              >
                {report.stageSummary.stage3SharePct}%
              </div>
              <div className="text-[11px] text-slate-500 font-mono">
                {report.stageSummary.stage3Count} / {report.stageSummary.evaluatedCount} evaluated
              </div>
            </div>

            <div className="bg-[#0B1120] border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400">NOT AVAILABLE (Excluded)</div>
              <div
                data-testid="cascade-not-available-count"
                className={`text-lg font-semibold font-mono tabular-nums mt-1 ${
                  report.stageSummary.notAvailableCount > 0 ? 'text-rose-300' : 'text-slate-300'
                }`}
              >
                {report.stageSummary.notAvailableCount}
              </div>
              <div className="text-[11px] text-slate-500 font-mono truncate">
                {report.stageSummary.notAvailableCount > 0
                  ? `${report.stageSummary.evaluatedCount}/${report.stageSummary.totalCohortCount} eligible evaluated`
                  : `All ${report.stageSummary.totalCohortCount} eligible evaluated`}
              </div>
            </div>
          </div>

          {/* Explicit NOT AVAILABLE Excluded IDs Box */}
          {report.stageSummary.notAvailableCount > 0 && (
            <div
              data-testid="cascade-not-available-list"
              className="p-3 rounded-lg bg-rose-950/25 border border-rose-500/35 text-xs text-rose-100 space-y-1"
            >
              <div className="font-semibold text-rose-200">
                Marked NOT AVAILABLE &amp; Excluded ({report.stageSummary.notAvailableCount} alerts — escalated to an unrun stage):
              </div>
              <div className="font-mono text-[11px] text-rose-200/90 break-words">
                {report.stageSummary.excludedNotAvailableAlertIds.join(', ')}
              </div>
            </div>
          )}

          {/* Side-by-Side Comparison Table */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-slate-200">
                Side-by-Side Architecture Comparison ({report.cohortLabel})
              </h4>
              <div className="inline-flex rounded-lg bg-[#0B1120] border border-slate-800 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setTableScope('matched')}
                  className={`px-2.5 py-1 rounded-md transition-colors ${
                    tableScope === 'matched'
                      ? 'bg-violet-500/20 text-violet-200 font-medium'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Matched IDs (n={report.matchedEvaluatedAlertIds.length})
                </button>
                <button
                  type="button"
                  onClick={() => setTableScope('full_cohort')}
                  className={`px-2.5 py-1 rounded-md transition-colors ${
                    tableScope === 'full_cohort'
                      ? 'bg-violet-500/20 text-violet-200 font-medium'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Full Eligible Cohort (n={report.stageSummary.totalCohortCount})
                </button>
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-xs text-left" data-testid="cascade-comparison-table">
                <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-3 py-2.5 font-medium">Configuration</th>
                    <th className="px-3 py-2.5 font-medium text-right">Eval / Cohort</th>
                    <th className="px-3 py-2.5 font-medium text-right">Acc Strict (Susp-) [Wilson 95% CI]</th>
                    <th className="px-3 py-2.5 font-medium text-right">Acc Susp+ [Wilson 95% CI]</th>
                    <th className="px-3 py-2.5 font-medium text-right">F1 (Strict / Susp+)</th>
                    <th className="px-3 py-2.5 font-medium text-right">Avg · p50 · p95 Lat. (Excl.)</th>
                    <th className="px-3 py-2.5 font-medium text-right">Cost / Alert (Verified / Prev)</th>
                    <th className="px-3 py-2.5 font-medium text-right">Stage Share (S1/S2/S3)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                  {activeRows.map((row) => {
                    const isNotRun = row.status === 'not_run' || row.evaluatedCount === 0;
                    return (
                      <tr
                        key={row.configKey + row.label}
                        className={
                          row.configKey === 'cascade' ? 'bg-violet-500/10' : 'hover:bg-slate-900/60'
                        }
                      >
                        <td className="px-3 py-2.5 font-sans font-medium text-slate-100">
                          {row.label}
                          {row.excludedAlertIds.length > 0 && (
                            <div className="text-[10px] font-mono text-rose-300 mt-0.5">
                              Excl ({row.excludedAlertIds.length}):{' '}
                              {row.excludedAlertIds.slice(0, 4).join(', ')}
                              {row.excludedAlertIds.length > 4 ? '…' : ''}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right text-slate-300 whitespace-nowrap">
                          {isNotRun ? (
                            <span className="inline-block px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px] whitespace-nowrap">
                              NOT RUN (0/{row.cohortTotalCount})
                            </span>
                          ) : (
                            `${row.evaluatedCount}/${row.cohortTotalCount}`
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right text-slate-100">
                          {isNotRun || !row.strict
                            ? '—'
                            : formatAccuracyWithCountAndCi(
                                row.strict.correctCount ?? 0,
                                row.evaluatedCount,
                                row.strict.accuracyCi95,
                                row.strict.accuracy,
                              )}
                        </td>
                        <td className="px-3 py-2.5 text-right text-sky-200">
                          {isNotRun || !row.suspiciousAsPositive
                            ? '—'
                            : formatAccuracyWithCountAndCi(
                                row.suspiciousAsPositive.correctCount ?? 0,
                                row.evaluatedCount,
                                row.suspiciousAsPositive.accuracyCi95,
                                row.suspiciousAsPositive.accuracy,
                              )}
                        </td>
                        <td className="px-3 py-2.5 text-right text-slate-200">
                          {isNotRun || !row.strict || !row.suspiciousAsPositive
                            ? '—'
                            : `${(row.strict.f1 * 100).toFixed(1)}% / ${(row.suspiciousAsPositive.f1 * 100).toFixed(1)}%`}
                        </td>
                        <td className="px-3 py-2.5 text-right text-slate-300">
                          {isNotRun
                            ? '—'
                            : `${row.avgLatencyMs} · ${row.p50LatencyMs} · ${row.p95LatencyMs}ms (${row.avgLatencyExclRetriesMs}ms excl)`}
                        </td>
                        <td className="px-3 py-2.5 text-right text-emerald-300">
                          {isNotRun
                            ? '—'
                            : `$${row.costPerAlertVerifiedUsd.toFixed(5)} / $${row.costPerAlertPreviousUsd.toFixed(5)}`}
                        </td>
                        <td className="px-3 py-2.5 text-right text-violet-200 whitespace-nowrap">
                          {isNotRun
                            ? '—'
                            : row.stage1SharePct !== undefined
                              ? `${row.stage1SharePct}% / ${row.stage2SharePct ?? 0}% / ${row.stage3SharePct ?? 0}%`
                              : '100%'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Per-Alert Routing Decision Log */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                <GitBranch className="w-3.5 h-3.5 text-violet-400" aria-hidden="true" />
                <span>Per-Alert Routing Decision Log ({filteredLog.length})</span>
              </div>
              <div className="flex flex-wrap items-center gap-1 text-[11px]">
                {(
                  [
                    ['all', `All (${report.routingLog.length})`],
                    ['1', `Stage 1 (${report.stageSummary.stage1Count})`],
                    ['2', `Stage 2 (${report.stageSummary.stage2Count})`],
                    ['3', `Stage 3 (${report.stageSummary.stage3Count})`],
                    ['not_available', `NOT AVAILABLE (${report.stageSummary.notAvailableCount})`],
                  ] as const
                ).map(([val, lbl]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setStageFilter(val)}
                    className={`px-2 py-1 rounded border transition-colors ${
                      stageFilter === val
                        ? 'bg-violet-500/20 border-violet-500/40 text-violet-200'
                        : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-800 rounded-lg max-h-96 overflow-y-auto">
              <table className="w-full text-[11px] text-left" data-testid="cascade-routing-log-table">
                <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800 sticky top-0">
                  <tr>
                    <th className="px-2.5 py-2 font-medium">Alert ID</th>
                    <th className="px-2.5 py-2 font-medium">Stage Path</th>
                    <th className="px-2.5 py-2 font-medium">S1 → S2 → S3</th>
                    <th className="px-2.5 py-2 font-medium">Truth</th>
                    <th className="px-2.5 py-2 font-medium text-right">Lat / Verified Cost</th>
                    <th className="px-2.5 py-2 font-medium">Logged Routing Reason(s)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                  {filteredLog.map((item) => {
                    const verdictBadge = item.notAvailable
                      ? 'text-rose-300 bg-rose-500/15 border-rose-500/35'
                      : item.correctSuspNeg
                        ? 'text-emerald-300 bg-emerald-500/15 border-emerald-500/35'
                        : item.correctSuspPos
                          ? 'text-amber-300 bg-amber-500/15 border-amber-500/35'
                          : 'text-rose-300 bg-rose-500/15 border-rose-500/35';
                    return (
                      <tr key={item.alertId} className="hover:bg-slate-900/60 align-top">
                        <td className="px-2.5 py-2 text-slate-100 whitespace-nowrap font-semibold">
                          {item.alertId}
                        </td>
                        <td className="px-2.5 py-2 whitespace-nowrap">
                          <span className={`px-1.5 py-0.5 rounded border text-[10px] ${verdictBadge}`}>
                            {item.routingPathLabel}
                          </span>
                        </td>
                        <td className="px-2.5 py-2 text-slate-300 whitespace-nowrap">
                          {item.stage1?.verdict ?? '—'}
                          {item.stage2 ? ` → ${item.stage2.verdict}` : ''}
                          {item.stage3 ? ` → ${item.stage3.verdict}` : ''}
                          {item.notAvailable ? ' → NOT AVAILABLE' : ''}
                        </td>
                        <td className="px-2.5 py-2 text-slate-400 whitespace-nowrap">
                          {item.groundTruth === 'true_positive' ? 'TP' : 'FP'}
                        </td>
                        <td className="px-2.5 py-2 text-right text-slate-300 whitespace-nowrap">
                          {item.cumulativeLatencyMs}ms · ${item.cumulativeCostVerifiedUsd.toFixed(5)}
                        </td>
                        <td className="px-2.5 py-2 font-sans text-slate-300 min-w-[280px]">
                          {item.reasons.join(' · ')}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
