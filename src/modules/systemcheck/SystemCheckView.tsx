import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Gauge,
  Loader2,
  Play,
  SlidersHorizontal,
  XCircle,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import type { KnowledgeDocument } from '../../types/sentinel';
import {
  computePercentOfRemainingBudget,
  DEFAULT_DAILY_QUOTA_BUDGET,
  findBlockingModelExhaustion,
  formatDailyExhaustedMessage,
  formatExhaustedLocalTime,
  formatRetryDelayDisplay,
  getModelsUsedBySelection,
  getSystemCheckModels,
  shouldWarnOver80Percent,
  type Gemini429Details,
} from '../../utils/geminiQuota';
import { GEMINI_MODELS, resolveApiModelId } from '../../config/geminiModels';
import { formatFriendlyApiError } from '../../utils/apiResponse';
import {
  buildSummaryFromItems,
  estimateTotalSuiteLiveCalls,
  runSingleSystemCheck,
  runSystemChecklist,
  SYSTEM_CHECK_QUOTA_META,
  type CachedLivePhishRun,
  type SystemCheckItem,
} from './systemCheckRunner';

function StatusBadge({ status }: { status?: SystemCheckItem['status'] }) {
  if (!status) {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-400 text-[11px] font-mono font-semibold whitespace-nowrap">
        NOT RUN
      </span>
    );
  }
  if (status === 'pass') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-mono font-semibold whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
        PASS
      </span>
    );
  }
  if (status === 'degraded') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-orange-500/15 border border-orange-500/40 text-orange-300 text-[11px] font-mono font-semibold whitespace-nowrap">
        <AlertOctagon className="w-3.5 h-3.5" aria-hidden="true" />
        DEGRADED (quota/fallback)
      </span>
    );
  }
  if (status === 'not_verified') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 text-[11px] font-mono font-semibold whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
        NOT VERIFIED (needs live key)
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 text-[11px] font-mono font-semibold whitespace-nowrap">
      <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
      FAIL
    </span>
  );
}

export function SystemCheckView() {
  const {
    serverHealth,
    geminiProbeResult,
    refreshHealth,
    workspace,
    setSettingsOpen,
    notify,
    dailyBudget,
    callsUsedToday,
    remainingBudget,
    countsByModel,
    limitsByModel,
    quotaDatePt,
    exhaustedModels,
    updateDailyBudget,
    syncUsedCalls,
    reportQuotaError,
    isDemoMode,
    liveModeAvailable,
    liveUnlocked,
    getLiveRequestHeaders,
    switchAppMode,
  } = useSentinel();
  const [runningAll, setRunningAll] = useState(false);
  const [runningCheckNum, setRunningCheckNum] = useState<number | null>(null);
  const [itemsByNumber, setItemsByNumber] = useState<Record<number, SystemCheckItem>>({});
  const [lastRanAt, setLastRanAt] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [cachedIndexedDocs, setCachedIndexedDocs] = useState<KnowledgeDocument[]>([]);
  const [cachedPhishRun, setCachedPhishRun] = useState<CachedLivePhishRun | undefined>(undefined);
  const [syncUsedInput, setSyncUsedInput] = useState<string>(() => String(callsUsedToday));
  const [pausedNotice, setPausedNotice] = useState<string | null>(null);
  const [pendingConfirmation, setPendingConfirmation] = useState<{
    mode: 'all' | 'single';
    checkNumber?: number;
    title: string;
    estimatedCalls: number;
    over80Percent: boolean;
    pctOfRemaining: number;
  } | null>(null);

  const geminiConfigured = Boolean(serverHealth?.geminiConfigured);
  const serverGlobalDailyBudget = serverHealth?.quotaTelemetry?.globalDailyBudget;
  const serverGlobalDailyRemaining = serverHealth?.quotaTelemetry?.globalDailyRemaining;
  const isBusy = runningAll || runningCheckNum !== null;

  useEffect(() => {
    setSyncUsedInput(String(callsUsedToday));
  }, [callsUsedToday]);

  const completedItems = useMemo(
    () =>
      Object.values(itemsByNumber).sort((a, b) => a.number - b.number),
    [itemsByNumber],
  );

  const summary = useMemo(() => {
    if (completedItems.length === 0) return null;
    const built = buildSummaryFromItems(completedItems, geminiConfigured);
    return {
      ...built,
      ranAt: lastRanAt ?? built.ranAt,
    };
  }, [completedItems, geminiConfigured, lastRanAt]);

  const last429Details: Gemini429Details | null = useMemo(() => {
    const item429 = completedItems.find((i) => i.last429)?.last429 ?? null;
    const server429 = serverHealth?.quotaTelemetry?.last429 ?? null;
    const probe429 =
      geminiProbeResult?.generation?.rateLimitDetails ??
      geminiProbeResult?.embedding?.rateLimitDetails ??
      null;

    const candidates = [server429, item429, probe429].filter(
      (c): c is Gemini429Details => Boolean(c),
    );
    if (candidates.length === 0) return null;
    candidates.sort((a, b) => b.occurredAt.localeCompare(a.occurredAt));
    return candidates[0];
  }, [completedItems, serverHealth?.quotaTelemetry?.last429, geminiProbeResult]);

  const totalEstimatedAllCalls = useMemo(() => {
    if (!geminiConfigured) return 0;
    return estimateTotalSuiteLiveCalls(Boolean(cachedPhishRun));
  }, [geminiConfigured, cachedPhishRun]);

  const activeExhaustedList = useMemo(
    () => Object.values(exhaustedModels).sort((a, b) => b.exhaustedUntilMs - a.exhaustedUntilMs),
    [exhaustedModels],
  );

  const pinnedExhausted = useMemo(
    () =>
      findBlockingModelExhaustion(
        getModelsUsedBySelection(workspace.selectedModel),
        exhaustedModels,
      ),
    [workspace.selectedModel, exhaustedModels],
  );

  const runAllBlocking = useMemo(
    () =>
      findBlockingModelExhaustion(
        getSystemCheckModels('all', workspace.selectedModel, Boolean(cachedPhishRun)),
        exhaustedModels,
      ),
    [workspace.selectedModel, cachedPhishRun, exhaustedModels],
  );

  const runAllOver80Percent = useMemo(
    () => shouldWarnOver80Percent(totalEstimatedAllCalls, remainingBudget),
    [totalEstimatedAllCalls, remainingBudget],
  );

  const getCheckEstimatedCalls = useCallback(
    (checkNumber: number): number => {
      if (!geminiConfigured) return 0;
      if (checkNumber === 7 && cachedPhishRun) return 0;
      return (
        SYSTEM_CHECK_QUOTA_META.find((m) => m.number === checkNumber)?.estimatedLiveCalls ?? 0
      );
    },
    [geminiConfigured, cachedPhishRun],
  );

  const trackedModelRows = useMemo(() => {
    const orderedModels = Array.from(
      new Set([
        resolveApiModelId(workspace.selectedModel, GEMINI_MODELS.generation),
        GEMINI_MODELS.generation,
        GEMINI_MODELS.lite,
        GEMINI_MODELS.embedding,
        ...Object.keys(countsByModel),
        ...Object.keys(exhaustedModels),
      ]),
    );
    return orderedModels.map((modelId) => {
      const rec = exhaustedModels[modelId];
      const limit = limitsByModel[modelId] ?? dailyBudget ?? DEFAULT_DAILY_QUOTA_BUDGET;
      const used = Math.max(countsByModel[modelId] ?? 0, rec ? limit : 0);
      return {
        modelId,
        used,
        limit,
        exhausted: Boolean(rec),
        exhaustedUntilMs: rec?.exhaustedUntilMs,
      };
    });
  }, [workspace.selectedModel, countsByModel, limitsByModel, exhaustedModels, dailyBudget]);

  const handleBudgetChange = (nextVal: number) => {
    updateDailyBudget(nextVal);
  };

  const handleSyncUsedSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = Number(syncUsedInput);
    if (!Number.isFinite(parsed) || parsed < 0) {
      notify('error', 'Enter a valid non-negative number of used calls.');
      return;
    }
    const synced = syncUsedCalls(parsed, workspace.selectedModel);
    setSyncUsedInput(String(synced));
    const targetModel = resolveApiModelId(workspace.selectedModel, GEMINI_MODELS.generation);
    notify('success', `Synced ${targetModel} counter to ${synced} used calls.`);
  };

  const executeRunAll = async () => {
    setPendingConfirmation(null);
    setPausedNotice(null);
    setRunningAll(true);
    setItemsByNumber({});
    try {
      const latestHealth = await refreshHealth();
      const liveKeyActive = Boolean(latestHealth?.geminiConfigured ?? geminiConfigured);
      if (liveKeyActive) {
        const latestMap = {
          ...exhaustedModels,
          ...(latestHealth?.quotaTelemetry?.exhaustedModels ?? {}),
        };
        const blockingAfterRefresh = findBlockingModelExhaustion(
          getSystemCheckModels('all', workspace.selectedModel, Boolean(cachedPhishRun)),
          latestMap,
        );
        if (blockingAfterRefresh) {
          const msg = formatDailyExhaustedMessage(blockingAfterRefresh.exhaustedUntilMs);
          setPausedNotice(msg);
          notify('error', msg);
          return;
        }
      }

      const result = await runSystemChecklist({
        geminiConfigured: liveKeyActive,
        liveModeUnlocked: liveUnlocked,
        liveRequestHeaders: getLiveRequestHeaders(),
        selectedModel: workspace.selectedModel,
        workspace,
        onItemComplete: (item) => {
          if (item.last429 || item.errorDetail) {
            reportQuotaError(
              item.last429 ?? item.errorDetail,
              item.failedModel ?? workspace.selectedModel,
            );
          }
          setItemsByNumber((prev) => ({ ...prev, [item.number]: item }));
          if (item.status !== 'pass') {
            setExpandedIds((prev) => ({ ...prev, [item.id]: true }));
          }
        },
      });
      setLastRanAt(result.ranAt);
      await refreshHealth();

      notify(
        result.counts.fail > 0 || result.counts.degraded > 0 ? 'error' : 'success',
        `System Check completed: ${result.counts.pass} pass, ${result.counts.degraded} degraded (quota/fallback), ${result.counts.notVerified} needs live key, ${result.counts.fail} fail.`,
      );
    } catch (err) {
      const msg = formatFriendlyApiError(err, 'System Check');
      reportQuotaError(err, workspace.selectedModel);
      setPausedNotice(msg);
      notify('error', msg);
    } finally {
      setRunningAll(false);
    }
  };

  const executeSingleCheck = async (checkNumber: number) => {
    setPendingConfirmation(null);
    setPausedNotice(null);
    setRunningCheckNum(checkNumber);
    try {
      const latestHealth = await refreshHealth();
      const liveKeyActive = Boolean(latestHealth?.geminiConfigured ?? geminiConfigured);
      if (liveKeyActive) {
        const usedModels = getSystemCheckModels(
          checkNumber,
          workspace.selectedModel,
          Boolean(cachedPhishRun),
        );
        const latestMap = {
          ...exhaustedModels,
          ...(latestHealth?.quotaTelemetry?.exhaustedModels ?? {}),
        };
        const blockingAfterRefresh = findBlockingModelExhaustion(usedModels, latestMap);
        if (blockingAfterRefresh) {
          const msg = formatDailyExhaustedMessage(blockingAfterRefresh.exhaustedUntilMs);
          setPausedNotice(msg);
          notify('error', msg);
          return;
        }
      }

      const res = await runSingleSystemCheck({
        checkNumber,
        geminiConfigured: liveKeyActive,
        liveModeUnlocked: liveUnlocked,
        liveRequestHeaders: getLiveRequestHeaders(),
        selectedModel: workspace.selectedModel,
        workspace,
        cachedIndexedDocs,
        cachedPhishRun,
      });

      if (res.item.last429 || res.item.errorDetail) {
        reportQuotaError(
          res.item.last429 ?? res.item.errorDetail,
          res.item.failedModel ?? workspace.selectedModel,
        );
      }

      if (res.indexedDocs && res.indexedDocs.length > 0) {
        setCachedIndexedDocs(res.indexedDocs);
      }
      if (res.livePhishResult) {
        setCachedPhishRun(res.livePhishResult);
      }

      setItemsByNumber((prev) => ({ ...prev, [checkNumber]: res.item }));
      setLastRanAt(new Date().toISOString());
      if (res.item.status !== 'pass') {
        setExpandedIds((prev) => ({ ...prev, [res.item.id]: true }));
      }
      await refreshHealth();

      notify(
        res.item.status === 'fail' ? 'error' : 'success',
        `Check #${checkNumber} (${res.item.title}): ${res.item.status.toUpperCase()}`,
      );
    } catch (err) {
      const msg = formatFriendlyApiError(err, `Check #${checkNumber}`);
      reportQuotaError(err, workspace.selectedModel);
      setPausedNotice(msg);
      notify('error', msg);
    } finally {
      setRunningCheckNum(null);
    }
  };

  const requestRunAll = () => {
    if (isDemoMode) {
      const msg =
        'Demo mode active: live Gemini checks (#3, #5–#8, #10) are paused so visitors spend 0 quota. Switch to Live mode to run all 10 live diagnostics, or run deterministic checks (#1, #2, #4, #9) individually.';
      setPausedNotice(msg);
      notify('success', msg);
      return;
    }

    if (runAllBlocking && geminiConfigured) {
      const msg = formatDailyExhaustedMessage(runAllBlocking.exhaustedUntilMs);
      setPausedNotice(msg);
      notify('error', msg);
      return;
    }

    setPausedNotice(null);
    const over80Percent = shouldWarnOver80Percent(totalEstimatedAllCalls, remainingBudget);
    const pctOfRemaining = computePercentOfRemainingBudget(totalEstimatedAllCalls, remainingBudget);
    setPendingConfirmation({
      mode: 'all',
      title: 'Run All 10 System Checks',
      estimatedCalls: totalEstimatedAllCalls,
      over80Percent,
      pctOfRemaining,
    });
  };

  const requestRunSingle = (checkNumber: number) => {
    const meta = SYSTEM_CHECK_QUOTA_META.find((m) => m.number === checkNumber);
    const estCalls = getCheckEstimatedCalls(checkNumber);
    const usesLiveGemini = Boolean(meta?.requiresLiveKey);

    if (isDemoMode && usesLiveGemini) {
      const msg = `Demo mode active: Check #${checkNumber} (${meta?.title ?? 'Live probe'}) spends Gemini quota and is paused. Switch to Live mode to execute it.`;
      setPausedNotice(msg);
      notify('success', msg);
      return;
    }

    const usedModels = getSystemCheckModels(
      checkNumber,
      workspace.selectedModel,
      Boolean(cachedPhishRun),
    );
    const blocking =
      usedModels.length > 0 && geminiConfigured
        ? findBlockingModelExhaustion(usedModels, exhaustedModels)
        : null;
    if (blocking) {
      const msg = formatDailyExhaustedMessage(blocking.exhaustedUntilMs);
      setPausedNotice(msg);
      notify('error', msg);
      return;
    }

    setPausedNotice(null);
    const over80Percent = shouldWarnOver80Percent(estCalls, remainingBudget);
    if (over80Percent) {
      setPendingConfirmation({
        mode: 'single',
        checkNumber,
        title: `Check #${checkNumber}: ${meta?.title ?? ''}`,
        estimatedCalls: estCalls,
        over80Percent: true,
        pctOfRemaining: computePercentOfRemainingBudget(estCalls, remainingBudget),
      });
      return;
    }
    void executeSingleCheck(checkNumber);
  };

  const toggleDetails = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <h2 className="text-lg font-semibold text-slate-100">
              End-to-End Platform System Check (10-Point Verification)
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Run all 10 checks or execute individual checks one at a time to conserve free-tier
              quota. Checks hitting 429 rate limits, model fallbacks, or deterministic recovery are
              marked <span className="font-mono text-orange-300">DEGRADED (quota/fallback)</span>{' '}
              — never PASS and never misclassified as a code bug FAIL.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <SlidersHorizontal className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <span>Gemini Settings</span>
            </button>
            <button
              type="button"
              onClick={requestRunAll}
              disabled={isBusy}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
            >
              {runningAll ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                {runningAll
                  ? 'Running Checks…'
                  : `Run All 10 Checks (~${totalEstimatedAllCalls} live calls)`}
              </span>
            </button>
          </div>
        </div>

        {/* Status Banner */}
        {isDemoMode && (
          <div className="mt-4 px-4 py-3 rounded-lg bg-sky-500/10 border border-sky-500/35 text-xs text-sky-200 flex flex-wrap items-center justify-between gap-3">
            <div>
              <strong className="font-semibold text-sky-100">Demo mode active:</strong>{' '}
              Deterministic checks (#1, #2, #4, #9, #10) can run at 0 quota cost. Live Gemini probes
              (#3, #5–#8) are paused so visitors never spend API quota.
            </div>
            {liveModeAvailable ? (
              <button
                type="button"
                onClick={() => switchAppMode('live')}
                className="px-3 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium whitespace-nowrap transition-colors"
              >
                {liveUnlocked ? 'Switch to Live mode' : 'Unlock Live mode in Settings'}
              </button>
            ) : (
              <span className="px-3 py-1.5 rounded-md bg-slate-900 border border-slate-700 text-slate-400 text-xs font-medium whitespace-nowrap">
                Live mode unavailable (SENTINEL_LIVE_PASSCODE unset)
              </span>
            )}
          </div>
        )}

        {!geminiConfigured && (
          <div className="mt-4 px-4 py-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <strong className="font-semibold">Deterministic / Fallback Runtime Active:</strong>{' '}
              <span className="font-mono">GEMINI_API_KEY</span> is not configured in{' '}
              <strong className="text-slate-100">Settings &gt; Secrets</strong>. Deterministic checks
              will execute against live server routes and local engines, while LLM-dependent checks
              (Checks 3, 5, and live portions of 6, 7, 8) will honestly report{' '}
              <span className="font-mono text-amber-300">NOT VERIFIED (needs live key)</span>.
            </div>
          </div>
        )}

        {pausedNotice && (
          <div
            role="alert"
            className="mt-4 px-4 py-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs text-rose-200 flex items-start gap-2.5"
          >
            <AlertOctagon className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <strong className="font-semibold text-rose-100">Live Run Blocked:</strong>{' '}
              <span>{pausedNotice}</span>
            </div>
          </div>
        )}
      </section>

      {/* Quota Planner & Last 429 Details */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Quota Planner */}
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Gauge className="w-4 h-4 text-sky-400 shrink-0" aria-hidden="true" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Quota Planner &amp; Daily Live Call Budget
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400 whitespace-nowrap">
              Pinned: <span className="text-sky-300">{workspace.selectedModel}</span>
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div className="bg-[#0B1120] border border-slate-800 rounded-md p-2.5">
              <div className="text-[11px] text-slate-300 font-medium">
                Used Today{' '}
                <span className="text-[10px] font-normal text-amber-300/90">
                  · estimate (this app only)
                </span>
              </div>
              <div className="mt-0.5 text-lg font-bold font-mono text-slate-100 tabular-nums">
                {callsUsedToday}
              </div>
              <div className="text-[10px] text-slate-400">
                HTTP attempts · resets midnight PT ({quotaDatePt})
              </div>
            </div>

            <div className="bg-[#0B1120] border border-slate-800 rounded-md p-2.5">
              <label htmlFor="daily-quota-budget" className="block text-[11px] text-slate-400">
                Daily Budget
              </label>
              <input
                id="daily-quota-budget"
                type="number"
                min={1}
                max={50000}
                value={dailyBudget}
                onChange={(e) => handleBudgetChange(Number(e.target.value))}
                className="mt-0.5 w-full bg-slate-900 border border-slate-700 rounded px-2 py-0.5 text-sm font-mono font-bold text-slate-100 tabular-nums focus:outline-none focus:border-sky-500"
              />
            </div>

            <div
              className={`bg-[#0B1120] border rounded-md p-2.5 ${
                pinnedExhausted ? 'border-rose-500/50' : 'border-slate-800'
              }`}
            >
              <div className="text-[11px] text-slate-400">
                {pinnedExhausted ? 'Quota Status' : 'Remaining Budget'}
              </div>
              {pinnedExhausted ? (
                <>
                  <div className="mt-0.5 text-lg font-bold font-mono text-rose-400">
                    EXHAUSTED
                  </div>
                  <div className="text-[10px] text-rose-300 font-mono">
                    Remaining: 0 · until ~{formatExhaustedLocalTime(pinnedExhausted.exhaustedUntilMs)}
                  </div>
                </>
              ) : (
                <>
                  <div
                    className={`mt-0.5 text-lg font-bold font-mono tabular-nums ${
                      remainingBudget === 0
                        ? 'text-rose-400'
                        : runAllOver80Percent
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                    }`}
                  >
                    {remainingBudget}
                  </div>
                  <div className="text-[10px] text-slate-500">
                    All 10 est: ~{totalEstimatedAllCalls} calls
                    {runAllOver80Percent && totalEstimatedAllCalls > 0 ? ' (>80% rem.)' : ''}
                  </div>
                </>
              )}
            </div>
          </div>

          <div className="bg-[#0B1120] border border-slate-800/90 rounded-md px-2.5 py-2 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400">
              <span className="font-semibold uppercase tracking-wider text-slate-300">
                Per-Model Attempts Today (PT · estimate (this app only))
              </span>
              <span className="font-mono">{quotaDatePt} (America/Los_Angeles)</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {trackedModelRows.map((row) => (
                <div
                  key={row.modelId}
                  className={`px-2 py-1 rounded border font-mono text-[10px] ${
                    row.exhausted
                      ? 'bg-rose-500/10 border-rose-500/40 text-rose-200'
                      : 'bg-slate-900 border-slate-800 text-slate-300'
                  }`}
                >
                  <span>{row.modelId}: </span>
                  <strong className="text-slate-100">
                    {row.used}/{row.limit}
                  </strong>
                  {row.exhausted && <span className="ml-1 text-rose-300">(EXHAUSTED · 0 rem)</span>}
                </div>
              ))}
            </div>
            {typeof serverGlobalDailyBudget === 'number' &&
              typeof serverGlobalDailyRemaining === 'number' && (
                <div className="pt-1 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-slate-400">
                    Server Global Daily Demo Budget (All Visitors / Models):
                  </span>
                  <span
                    className={
                      serverGlobalDailyRemaining <= 0
                        ? 'text-rose-300 font-semibold'
                        : 'text-emerald-300 font-semibold'
                    }
                  >
                    {serverGlobalDailyRemaining}/{serverGlobalDailyBudget} remaining today
                  </span>
                </div>
              )}
          </div>

          {activeExhaustedList.length > 0 && (
            <div className="p-2.5 rounded-md bg-rose-500/10 border border-rose-500/35 text-[11px] text-rose-200 space-y-1">
              <div className="font-semibold text-rose-100">
                {formatDailyExhaustedMessage(
                  (pinnedExhausted ?? activeExhaustedList[0]).exhaustedUntilMs,
                )}
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-rose-300">
                {activeExhaustedList.map((rec) => (
                  <span key={rec.model}>
                    {rec.model}: reset ~{formatExhaustedLocalTime(rec.exhaustedUntilMs)}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Sync used calls from Google rate-limit page */}
          <form
            onSubmit={handleSyncUsedSubmit}
            className="flex flex-wrap items-end justify-between gap-2 pt-1 border-t border-slate-800/80 text-xs"
          >
            <div className="flex items-center gap-2">
              <label htmlFor="sync-used-calls" className="text-[11px] text-slate-300 whitespace-nowrap">
                Sync used calls
              </label>
              <input
                id="sync-used-calls"
                type="number"
                min={0}
                max={50000}
                value={syncUsedInput}
                onChange={(e) => setSyncUsedInput(e.target.value)}
                aria-label="Sync used calls"
                className="w-24 bg-[#0B1120] border border-slate-700 rounded px-2 py-1 text-xs font-mono text-slate-100 tabular-nums focus:outline-none focus:border-sky-500"
              />
              <button
                type="submit"
                className="px-2.5 py-1 text-[11px] font-medium text-sky-200 bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 rounded transition-colors whitespace-nowrap"
              >
                Sync
              </button>
            </div>
            <span className="text-[10px] text-slate-400">
              Match Google AI Studio rate-limit usage
            </span>
          </form>

          <p className="text-[11px] text-slate-400 leading-relaxed">
            <strong className="text-slate-200">Estimate (this app only):</strong> Counts every
            Gemini HTTP attempt from this server (including retries, health checks,
            judge calls, and failed requests) per model and resets at midnight Pacific time.{' '}
            <strong className="text-slate-200">
              Google&apos;s rate-limit page is the source of truth
            </strong>
            , because other apps or sessions in the same Google project share the quota. Checks #1,
            #2, #4, #9, #10 make 0 live calls; #3 (~14), #5 (~20), #6 (~4), #7 (~7 / 0 cached),
            and #8 (~12) warn if &gt;80% of remaining budget.
          </p>
        </div>

        {/* Last 429 Details Panel */}
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-orange-400" aria-hidden="true" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Last 429 Details
              </h3>
            </div>
            {last429Details && (
              <span className="inline-flex items-center gap-1 text-[11px] font-mono text-orange-300">
                <Clock className="w-3 h-3" aria-hidden="true" />
                {new Date(last429Details.occurredAt).toLocaleTimeString()}
              </span>
            )}
          </div>

          {last429Details ? (
            <div className="bg-[#0B1120] border border-orange-500/30 rounded-md p-3 space-y-2 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">Model</div>
                  <div className="font-mono text-orange-300 font-semibold break-all">
                    {last429Details.model}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Quota Name
                  </div>
                  <div className="font-mono text-slate-200 break-all">
                    {last429Details.quotaName}
                    {last429Details.quotaLimit ? ` (limit ${last429Details.quotaLimit})` : ''}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-400">
                    Retry Delay
                  </div>
                  <div className="font-mono text-amber-300 font-semibold">
                    {formatRetryDelayDisplay(
                      last429Details.retryDelay,
                      last429Details.retryDelaySeconds,
                    )}
                  </div>
                </div>
              </div>
              {last429Details.quotaMetric && (
                <div className="text-[11px] font-mono text-slate-400 break-all">
                  Metric: {last429Details.quotaMetric}
                </div>
              )}
              <div className="text-[11px] text-slate-300 leading-relaxed break-words">
                {last429Details.rawMessage}
              </div>
            </div>
          ) : (
            <div className="bg-[#0B1120] border border-slate-800 rounded-md p-4 text-xs text-slate-400">
              No HTTP 429 quota errors captured in the current session. If Google returns a 429
              during any probe or check, the failing model, quota name, and retry delay appear here
              automatically.
            </div>
          )}
        </div>
      </section>

      {/* Run Confirmation & >80% Budget Warning Banner (in-app, never window.confirm) */}
      {pendingConfirmation && (
        <section
          role="alert"
          className={`border rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
            pendingConfirmation.over80Percent
              ? 'bg-orange-950/40 border-orange-500/50'
              : 'bg-sky-950/40 border-sky-500/50'
          }`}
        >
          <div className="flex items-start gap-2.5 text-xs text-slate-100">
            <AlertTriangle
              className={`w-4 h-4 shrink-0 mt-0.5 ${
                pendingConfirmation.over80Percent ? 'text-orange-400' : 'text-sky-400'
              }`}
              aria-hidden="true"
            />
            <div>
              <strong
                className={`font-semibold ${
                  pendingConfirmation.over80Percent ? 'text-orange-200' : 'text-sky-200'
                }`}
              >
                {pendingConfirmation.over80Percent
                  ? 'Confirm Run (>80% of Remaining Budget):'
                  : 'Confirm System Check Run:'}
              </strong>{' '}
              Running <span className="font-semibold">{pendingConfirmation.title}</span> is
              estimated to use{' '}
              <span className="font-mono font-semibold text-sky-300">
                ~{pendingConfirmation.estimatedCalls}
              </span>{' '}
              live Gemini calls (remaining budget:{' '}
              <span className="font-mono">
                {remainingBudget}/{dailyBudget}
              </span>
              {pendingConfirmation.over80Percent && (
                <span className="text-orange-300 font-semibold">
                  {' '}
                  — ~{pendingConfirmation.pctOfRemaining}% of remaining budget
                </span>
              )}
              ).
              {last429Details && (
                <span className="block mt-1 text-orange-300">
                  Note: Google recently returned 429 for {last429Details.model} (retry delay{' '}
                  {formatRetryDelayDisplay(
                    last429Details.retryDelay,
                    last429Details.retryDelaySeconds,
                  )}
                  ).
                </span>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setPendingConfirmation(null)}
              className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => {
                if (pendingConfirmation.mode === 'all') {
                  void executeRunAll();
                } else if (pendingConfirmation.checkNumber) {
                  void executeSingleCheck(pendingConfirmation.checkNumber);
                }
              }}
              className={`px-3 py-1.5 text-xs font-semibold text-white rounded-md transition-colors ${
                pendingConfirmation.over80Percent
                  ? 'bg-orange-600 hover:bg-orange-500'
                  : 'bg-sky-600 hover:bg-sky-500'
              }`}
            >
              {pendingConfirmation.over80Percent ? 'Confirm & Run Anyway' : 'Confirm & Run'}
            </button>
          </div>
        </section>
      )}

      {/* Summary KPIs */}
      {summary && (
        <section className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Passed</div>
            <div className="mt-1 text-2xl font-bold font-mono text-emerald-400 tabular-nums">
              {summary.counts.pass} / {summary.items.length}
            </div>
          </div>
          <div className="bg-[#111827] border border-orange-500/30 rounded-lg p-4">
            <div className="text-xs text-orange-300">Degraded (Quota/Fallback)</div>
            <div className="mt-1 text-2xl font-bold font-mono text-orange-400 tabular-nums">
              {summary.counts.degraded}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Needs Live Key</div>
            <div className="mt-1 text-2xl font-bold font-mono text-amber-400 tabular-nums">
              {summary.counts.notVerified}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Failed (Code/Logic)</div>
            <div className="mt-1 text-2xl font-bold font-mono text-rose-400 tabular-nums">
              {summary.counts.fail}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Last Updated</div>
            <div className="mt-1 text-xs font-mono text-slate-200 tabular-nums">
              {new Date(summary.ranAt).toLocaleTimeString()}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400">
              Mode: {summary.geminiConfigured ? 'Live Gemini' : 'Fallback Mode'}
            </div>
          </div>
        </section>
      )}

      {/* All 10 Checks List with Per-Check Execution */}
      <section className="space-y-3">
        {SYSTEM_CHECK_QUOTA_META.map((meta) => {
          const item = itemsByNumber[meta.number];
          const isOpen = item ? Boolean(expandedIds[item.id]) : false;
          const isThisRunning = runningCheckNum === meta.number;
          const estCalls = getCheckEstimatedCalls(meta.number);

          return (
            <div
              key={meta.id}
              className={`bg-[#111827] border rounded-lg overflow-hidden ${
                item?.status === 'degraded'
                  ? 'border-orange-500/40'
                  : item?.status === 'fail'
                    ? 'border-rose-500/40'
                    : 'border-slate-800'
              }`}
            >
              <div className="px-5 py-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => {
                    if (item) toggleDetails(item.id);
                  }}
                  disabled={!item}
                  className="flex-1 min-w-0 text-left space-y-1.5 disabled:cursor-default group"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-sky-400 font-semibold">
                      #{meta.number}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">{meta.title}</span>
                    <StatusBadge status={item?.status} />
                    <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-[11px] font-mono text-slate-300 whitespace-nowrap">
                      Est. {estCalls === 0 ? '0 calls' : `~${estCalls} calls`}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {item ? item.summary : meta.description}
                  </p>
                  {meta.standaloneNote && !item && (
                    <p className="text-[11px] text-slate-400 font-mono">{meta.standaloneNote}</p>
                  )}
                </button>

                <div className="flex items-center gap-2.5 shrink-0">
                  {item && (
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {item.durationMs}ms
                    </span>
                  )}

                  <button
                    type="button"
                    onClick={() => requestRunSingle(meta.number)}
                    disabled={isBusy}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-200 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
                  >
                    {isThisRunning ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Play className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{isThisRunning ? 'Running…' : 'Run this check only'}</span>
                  </button>

                  {item && (
                    <button
                      type="button"
                      onClick={() => toggleDetails(item.id)}
                      aria-label={isOpen ? 'Collapse details' : 'Expand details'}
                      className="p-1.5 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
                    >
                      {isOpen ? (
                        <ChevronUp className="w-4 h-4" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="w-4 h-4" aria-hidden="true" />
                      )}
                    </button>
                  )}
                </div>
              </div>

              {item && isOpen && (
                <div className="px-5 py-3.5 border-t border-slate-800 bg-[#0B1120] space-y-2 text-xs">
                  {(item.failedModel || item.errorDetail) && (
                    <div
                      className={`px-3 py-2 rounded border text-[11px] font-mono space-y-1 ${
                        item.status === 'degraded'
                          ? 'bg-orange-500/10 border-orange-500/30 text-orange-200'
                          : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                      }`}
                    >
                      {item.failedModel && (
                        <div>
                          <strong>Failed Model:</strong> {item.failedModel}
                        </div>
                      )}
                      {item.errorDetail && (
                        <div className="break-words">
                          <strong>Exact Error:</strong> {item.errorDetail}
                        </div>
                      )}
                    </div>
                  )}

                  {item.details.map((line, idx) => (
                    <div key={idx} className="font-mono text-[11px] text-slate-300 leading-relaxed">
                      • {line}
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </section>
    </div>
  );
}
