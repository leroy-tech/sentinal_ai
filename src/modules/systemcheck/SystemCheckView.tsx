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
  formatRetryDelayDisplay,
  type Gemini429Details,
} from '../../utils/geminiQuota';
import {
  buildSummaryFromItems,
  estimateTotalSuiteLiveCalls,
  runSingleSystemCheck,
  runSystemChecklist,
  SYSTEM_CHECK_QUOTA_META,
  type CachedLivePhishRun,
  type SystemCheckItem,
} from './systemCheckRunner';

const DAILY_USAGE_KEY = 'sentinelai_daily_quota_usage_v1';
const DAILY_BUDGET_KEY = 'sentinelai_daily_quota_budget_v1';
const SERVER_CURSOR_KEY = 'sentinelai_last_server_calls_v1';
const DEFAULT_DAILY_BUDGET = 500;

function getLocalDateKey(): string {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, '0');
  const d = String(now.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function readDailyUsage(): number {
  try {
    const raw = localStorage.getItem(DAILY_USAGE_KEY);
    if (!raw) return 0;
    const parsed = JSON.parse(raw) as { date?: string; callsUsed?: number };
    if (parsed.date !== getLocalDateKey()) return 0;
    return typeof parsed.callsUsed === 'number' && parsed.callsUsed >= 0 ? parsed.callsUsed : 0;
  } catch {
    return 0;
  }
}

function saveDailyUsage(callsUsed: number): void {
  try {
    localStorage.setItem(
      DAILY_USAGE_KEY,
      JSON.stringify({ date: getLocalDateKey(), callsUsed: Math.max(0, callsUsed) }),
    );
  } catch {
    // Ignore storage quota issues
  }
}

function readDailyBudget(): number {
  try {
    const raw = localStorage.getItem(DAILY_BUDGET_KEY);
    if (!raw) return DEFAULT_DAILY_BUDGET;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 1 ? Math.round(n) : DEFAULT_DAILY_BUDGET;
  } catch {
    return DEFAULT_DAILY_BUDGET;
  }
}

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
  const { serverHealth, geminiProbeResult, refreshHealth, workspace, setSettingsOpen, notify } =
    useSentinel();
  const [runningAll, setRunningAll] = useState(false);
  const [runningCheckNum, setRunningCheckNum] = useState<number | null>(null);
  const [itemsByNumber, setItemsByNumber] = useState<Record<number, SystemCheckItem>>({});
  const [lastRanAt, setLastRanAt] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [cachedIndexedDocs, setCachedIndexedDocs] = useState<KnowledgeDocument[]>([]);
  const [cachedPhishRun, setCachedPhishRun] = useState<CachedLivePhishRun | undefined>(undefined);
  const [dailyBudget, setDailyBudget] = useState<number>(() => readDailyBudget());
  const [callsUsedToday, setCallsUsedToday] = useState<number>(() => readDailyUsage());
  const [pendingBudgetWarning, setPendingBudgetWarning] = useState<{
    mode: 'all' | 'single';
    checkNumber?: number;
    title: string;
    estimatedCalls: number;
  } | null>(null);

  const geminiConfigured = Boolean(serverHealth?.geminiConfigured);
  const isBusy = runningAll || runningCheckNum !== null;

  // Sync live Gemini calls counter with server telemetry delta
  useEffect(() => {
    const serverAttempted = serverHealth?.quotaTelemetry?.liveCallsAttempted;
    if (typeof serverAttempted !== 'number') return;

    try {
      const prevCursorRaw = localStorage.getItem(SERVER_CURSOR_KEY);
      const prevCursor = prevCursorRaw ? Number(prevCursorRaw) : 0;
      const delta =
        serverAttempted >= prevCursor ? serverAttempted - prevCursor : serverAttempted;
      localStorage.setItem(SERVER_CURSOR_KEY, String(serverAttempted));

      if (delta > 0) {
        const nextTotal = readDailyUsage() + delta;
        saveDailyUsage(nextTotal);
        setCallsUsedToday(nextTotal);
      } else {
        setCallsUsedToday(readDailyUsage());
      }
    } catch {
      // Ignore localStorage failure
    }
  }, [serverHealth?.quotaTelemetry?.liveCallsAttempted]);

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

  const remainingBudget = Math.max(0, dailyBudget - callsUsedToday);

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

  const handleBudgetChange = (nextVal: number) => {
    const clamped = Math.max(1, Math.min(50_000, Math.round(nextVal || DEFAULT_DAILY_BUDGET)));
    setDailyBudget(clamped);
    try {
      localStorage.setItem(DAILY_BUDGET_KEY, String(clamped));
    } catch {
      // ignore
    }
  };

  const executeRunAll = async () => {
    setPendingBudgetWarning(null);
    setRunningAll(true);
    setItemsByNumber({});
    try {
      const latestHealth = await refreshHealth();
      const liveKeyActive = Boolean(latestHealth?.geminiConfigured ?? geminiConfigured);
      const result = await runSystemChecklist({
        geminiConfigured: liveKeyActive,
        selectedModel: workspace.selectedModel,
        workspace,
        onItemComplete: (item) => {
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
      notify(
        'error',
        err instanceof Error ? err.message : 'Unable to execute System Check suite.',
      );
    } finally {
      setRunningAll(false);
    }
  };

  const executeSingleCheck = async (checkNumber: number) => {
    setPendingBudgetWarning(null);
    setRunningCheckNum(checkNumber);
    try {
      const latestHealth = await refreshHealth();
      const liveKeyActive = Boolean(latestHealth?.geminiConfigured ?? geminiConfigured);
      const res = await runSingleSystemCheck({
        checkNumber,
        geminiConfigured: liveKeyActive,
        selectedModel: workspace.selectedModel,
        workspace,
        cachedIndexedDocs,
        cachedPhishRun,
      });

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
      notify(
        'error',
        err instanceof Error ? err.message : `Unable to run Check #${checkNumber}.`,
      );
    } finally {
      setRunningCheckNum(null);
    }
  };

  const requestRunAll = () => {
    if (totalEstimatedAllCalls > 0 && callsUsedToday + totalEstimatedAllCalls > dailyBudget) {
      setPendingBudgetWarning({
        mode: 'all',
        title: 'Run All 10 System Checks',
        estimatedCalls: totalEstimatedAllCalls,
      });
      return;
    }
    void executeRunAll();
  };

  const requestRunSingle = (checkNumber: number) => {
    const meta = SYSTEM_CHECK_QUOTA_META.find((m) => m.number === checkNumber);
    const estCalls = getCheckEstimatedCalls(checkNumber);
    if (estCalls > 0 && callsUsedToday + estCalls > dailyBudget) {
      setPendingBudgetWarning({
        mode: 'single',
        checkNumber,
        title: `Check #${checkNumber}: ${meta?.title ?? ''}`,
        estimatedCalls: estCalls,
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
      </section>

      {/* Quota Planner & Last 429 Details */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Quota Planner */}
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Gauge className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Quota Planner &amp; Daily Live Call Budget
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Pinned: <span className="text-sky-300">{workspace.selectedModel}</span>
            </span>
          </div>

          <div className="grid grid-cols-3 gap-3 text-xs">
            <div className="bg-[#0B1120] border border-slate-800 rounded-md p-2.5">
              <div className="text-[11px] text-slate-400">Used Today</div>
              <div className="mt-0.5 text-lg font-bold font-mono text-slate-100 tabular-nums">
                {callsUsedToday}
              </div>
              <div className="text-[10px] text-slate-500">live Gemini calls</div>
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

            <div className="bg-[#0B1120] border border-slate-800 rounded-md p-2.5">
              <div className="text-[11px] text-slate-400">Remaining Budget</div>
              <div
                className={`mt-0.5 text-lg font-bold font-mono tabular-nums ${
                  remainingBudget === 0
                    ? 'text-rose-400'
                    : remainingBudget < 30
                      ? 'text-amber-300'
                      : 'text-emerald-400'
                }`}
              >
                {remainingBudget}
              </div>
              <div className="text-[10px] text-slate-500">
                All 10 est: ~{totalEstimatedAllCalls} calls
              </div>
            </div>
          </div>

          <p className="text-[11px] text-slate-400 leading-relaxed">
            Checks #1, #2, #4, #9 make <strong className="text-slate-200">0</strong> live calls.
            Checks #3 (~14), #5 (~20), #6 (~4), #7 (~7 standalone / 0 cached), #8 (~12), and #10
            (~2) estimate live calls before execution and warn if today&apos;s budget would be
            exceeded.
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

      {/* Budget Exceeded Confirmation Banner (in-app, never window.confirm) */}
      {pendingBudgetWarning && (
        <section
          role="alert"
          className="bg-orange-950/40 border border-orange-500/50 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-start gap-2.5 text-xs text-orange-100">
            <AlertTriangle className="w-4 h-4 text-orange-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <strong className="font-semibold text-orange-200">Daily Quota Budget Warning:</strong>{' '}
              Running <span className="font-semibold">{pendingBudgetWarning.title}</span> is
              estimated to use{' '}
              <span className="font-mono font-semibold text-orange-300">
                ~{pendingBudgetWarning.estimatedCalls}
              </span>{' '}
              live Gemini calls. Today&apos;s counter is{' '}
              <span className="font-mono">
                {callsUsedToday}/{dailyBudget}
              </span>{' '}
              (projected{' '}
              <span className="font-mono">
                {callsUsedToday + pendingBudgetWarning.estimatedCalls}/{dailyBudget}
              </span>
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
              onClick={() => setPendingBudgetWarning(null)}
              className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => {
                if (pendingBudgetWarning.mode === 'all') {
                  void executeRunAll();
                } else if (pendingBudgetWarning.checkNumber) {
                  void executeSingleCheck(pendingBudgetWarning.checkNumber);
                }
              }}
              className="px-3 py-1.5 text-xs font-semibold text-white bg-orange-600 hover:bg-orange-500 rounded-md transition-colors"
            >
              Confirm &amp; Run Anyway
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
