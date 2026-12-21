import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  BookOpen,
  CheckCircle2,
  Clock,
  Download,
  FileText,
  GitBranch,
  Loader2,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  ALLOWED_GENERATION_MODELS,
  FLASH_LITE_PRICING_SCENARIOS,
  FREE_TIER_SPEND_DISCLOSURE,
  GEMINI_MODELS,
  GEMINI_ORCHESTRATION_OPTIONS,
  GEMINI_RATE_LIMITS,
  OUTPUT_TOKEN_RECORDING_AUDIT,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
  getPricingScenarioLabel,
  isHighAccuracyModel,
  type PricingScenarioId,
} from '../../config/geminiModels';
import {
  calculateCostForPricingScenario,
  DEFAULT_GEMINI_FLASH_PRICING,
} from '../../core/tracing';
import type {
  DecidingEvidenceSource,
  EvalArchitecture,
  EvalConfig,
  EvalRunResult,
  EvalSamplePreset,
  ExecutionTrace,
  FailureMode,
  SecurityAlert,
} from '../../types/sentinel';
import type { EvaluationStreamEvent } from '../../../server/evaluationService';
import { AuditAndFeedbackPanel } from '../governance/AuditAndFeedbackPanel';
import {
  aggregateFailureModes,
  ALL_FAILURE_MODES,
  ARCHITECTURE_LABELS,
  auditComparisonFairness,
  buildEvalRunsCsv,
  buildSavedBenchmarkCostAuditSummary,
  computeDatasetComposition,
  computeMatchedCohortComparison,
  computeWilsonCi95,
  deduplicateAlertsByTemplate,
  EVIDENCE_SOURCE_LABELS,
  type EvalAttemptRecord,
  FAILURE_MODE_LABELS,
  finalizeEvalRunFromAttempts,
  formatAccuracyWithCountAndCi,
  formatPctWithCount,
  getExpectedToolsForEvidenceSource,
  getLatestByArchitecture,
  getRunConsistencyEscalations,
  parsePromptVersion,
  PROMPT_VERSION_OPTIONS,
  type PromptVersionId,
  recalculateEvalRunCostReadOnly,
  requirePromptVersion,
  selectEvalSampleByPresetWithMeta,
  SMALL_SUBSET_SIGNIFICANCE_NOTE,
} from './evalMetrics';
import {
  getContextDependentAlerts,
  getUniqueBuiltInAlerts,
} from '../alerts/sampleAlertGenerator';
import { TraceWaterfallPanel } from './TraceWaterfallPanel';
import { ResearchNotesPanel } from './ResearchNotesPanel';
import { OperationalMetricsPanel } from './OperationalMetricsPanel';
import { RagQualityBenchmarkPanel } from '../knowledge/RagQualityBenchmarkPanel';
import {
  assertApiStreamReady,
  formatFriendlyApiError,
  parseApiJson,
} from '../../utils/apiResponse';
import { buildDemoEvalRunForArch } from '../../core/recordedDemoData';
import {
  computePercentOfRemainingBudget,
  estimateEvaluationLiveCalls,
  findBlockingModelExhaustion,
  formatDailyExhaustedMessage,
  formatExhaustedLocalTime,
  getModelsUsedBySelection,
  readPersistedExhaustedModels,
  shouldWarnOver80Percent,
} from '../../utils/geminiQuota';

const EVAL_CHECKPOINT_STORAGE_KEY = 'sentinelai_eval_checkpoint_v1';

interface EvalChunkTask {
  arch: EvalArchitecture;
  rep: number;
  chunkIndex: number;
  alertIds: string[];
}

interface EvalCheckpointState {
  jobId: string;
  startedAt: string;
  architectures: EvalArchitecture[];
  sampleAlerts: SecurityAlert[];
  samplePreset?: EvalSamplePreset;
  evalChunkSize: number;
  model: string;
  promptsVersion: PromptVersionId;
  ragChunkSize: number;
  temperature: number;
  concurrency: number;
  callDelayMs: number;
  freeTierMode: boolean;
  repeatCount: number;
  enableJudge: boolean;
  judgeSampleSize: number;
  pricing: { inputCostPerMillion: number; outputCostPerMillion: number };
  tasks: EvalChunkTask[];
  nextTaskIndex: number;
  runIdsByArch: Partial<Record<EvalArchitecture, string>>;
  wallTimeByArchMs: Partial<Record<EvalArchitecture, number>>;
  judgeByArch: Partial<
    Record<
      EvalArchitecture,
      {
        scores?: { evidenceSupport: number; completeness: number; clarity: number };
        sampleCount?: number;
        judgeModel?: string;
        judgeFallbackError?: string;
        judgeInputTokens?: number;
        judgeOutputTokens?: number;
        judgeCostUsd?: number;
      }
    >
  >;
  attemptsByArch: Partial<Record<EvalArchitecture, EvalAttemptRecord[]>>;
  completedAlertAttempts: number;
  totalAlertAttempts: number;
  totalElapsedMs: number;
  status: 'running' | 'paused';
  lastError?: string;
}

function formatDurationEta(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '< 1s';
  const totalSec = Math.ceil(ms / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}m ${secs}s`;
}

function saveCheckpointToStorage(state: EvalCheckpointState | null) {
  try {
    if (!state) {
      localStorage.removeItem(EVAL_CHECKPOINT_STORAGE_KEY);
      return;
    }
    // Strip verbose non-tool span payloads from persisted checkpoint to fit cleanly inside localStorage limits
    const compactAttempts: Partial<Record<EvalArchitecture, EvalAttemptRecord[]>> = {};
    for (const [arch, list] of Object.entries(state.attemptsByArch) as Array<
      [EvalArchitecture, EvalAttemptRecord[]]
    >) {
      compactAttempts[arch] = list.map((rec) => {
        const compactToolSpans = (rec.trace?.spans ?? [])
          .filter((s) => s.kind === 'tool' && typeof s.toolName === 'string')
          .map((s) => {
            const rawRes =
              typeof s.toolResult === 'object' && s.toolResult !== null
                ? (s.toolResult as Record<string, unknown>)
                : undefined;
            const compactRes = rawRes
              ? {
                  ...(typeof rawRes.verdict === 'string' ? { verdict: rawRes.verdict } : {}),
                  ...(typeof rawRes.reputation === 'string'
                    ? { reputation: rawRes.reputation }
                    : {}),
                  ...(typeof rawRes.matchedCount === 'number'
                    ? { matchedCount: rawRes.matchedCount }
                    : {}),
                }
              : undefined;
            return {
              ...s,
              toolResult: compactRes,
              inputPreview: undefined,
              outputPreview: undefined,
            };
          });
        return {
          ...rec,
          trace: {
            ...rec.trace,
            spans: compactToolSpans,
          },
        };
      });
    }
    localStorage.setItem(
      EVAL_CHECKPOINT_STORAGE_KEY,
      JSON.stringify({
        ...state,
        attemptsByArch: compactAttempts,
      }),
    );
  } catch {
    // Ignore storage quota errors cleanly
  }
}

function loadCheckpointFromStorage(): EvalCheckpointState | null {
  try {
    const raw = localStorage.getItem(EVAL_CHECKPOINT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as EvalCheckpointState;
    if (!parsed || !Array.isArray(parsed.tasks) || !Array.isArray(parsed.sampleAlerts)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

const ARCH_COLORS: Record<EvalArchitecture, { bar: string; text: string; short: string }> = {
  plain_llm: { bar: 'bg-amber-500', text: 'text-amber-300', short: 'Plain LLM' },
  single_agent: { bar: 'bg-sky-500', text: 'text-sky-300', short: 'Single Agent' },
  multi_agent: { bar: 'bg-emerald-500', text: 'text-emerald-300', short: '5-Agent System' },
  cascade: { bar: 'bg-violet-500', text: 'text-violet-300', short: 'Cascade (S1→S2→S3)' },
};

export function EvaluationObservabilityView() {
  const {
    workspace,
    setFreeTierMode,
    addEvaluationResults,
    selectedTraceId,
    setSelectedTraceId,
    evaluationInitialTab,
    setEvaluationInitialTab,
    exhaustedModels,
    getModelQuotaStatus,
    reportQuotaError,
    serverHealth,
    refreshHealth,
    notify,
    isDemoMode,
    getLiveRequestHeaders,
    exportPortfolioResults,
    pricingScenario,
    setPricingScenario,
  } = useSentinel();

  const [activeTab, setActiveTab] = useState<
    'benchmarks' | 'rag_quality' | 'traces' | 'research_notes' | 'audit_feedback'
  >(evaluationInitialTab);

  // Reproducible experiment settings
  const defaultConfiguredModel =
    serverHealth?.models?.defaultGeneration ?? workspace.selectedModel ?? GEMINI_MODELS.generation;
  const userEditedModelRef = useRef(false);
  const [samplePreset, setSamplePreset] = useState<EvalSamplePreset>('standard');
  const [sampleSize, setSampleSize] = useState<number>(10);
  const [evalChunkSize, setEvalChunkSize] = useState<number>(10);
  const [model, setModel] = useState<string>(defaultConfiguredModel);
  useEffect(() => {
    if (!userEditedModelRef.current && serverHealth?.models?.defaultGeneration) {
      setModel(serverHealth.models.defaultGeneration);
    }
  }, [serverHealth?.models?.defaultGeneration]);
  const [recalcTargetModel, setRecalcTargetModel] = useState<string>(GEMINI_MODELS.generation);
  const [promptsVersion, setPromptsVersion] = useState<PromptVersionId | ''>('');
  const [concurrency, setConcurrency] = useState<number>(GEMINI_RATE_LIMITS.defaultConcurrency);
  const [callDelayMs, setCallDelayMs] = useState<number>(
    workspace.freeTierMode
      ? GEMINI_RATE_LIMITS.freeTierCallDelayMs
      : GEMINI_RATE_LIMITS.defaultCallDelayMs,
  );
  const [repeatCount, setRepeatCount] = useState<number>(1);
  const [temperature, setTemperature] = useState<number>(0);
  const [chunkSize, setChunkSize] = useState<number>(800);
  const [enableJudge, setEnableJudge] = useState<boolean>(false);
  const [judgeSampleSize, setJudgeSampleSize] = useState<number>(10);
  const [singleArch, setSingleArch] = useState<EvalArchitecture>('multi_agent');
  const [selectedRunId, setSelectedRunId] = useState<string>('');

  // Streaming & resumable checkpoint state
  const [isRunning, setIsRunning] = useState(false);
  const [isPausing, setIsPausing] = useState(false);
  const [progressText, setProgressText] = useState<string | null>(null);
  const [progressPercent, setProgressPercent] = useState<number>(0);
  const [etaText, setEtaText] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [checkpoint, setCheckpoint] = useState<EvalCheckpointState | null>(() =>
    loadCheckpointFromStorage(),
  );
  const [pendingEvalConfirm, setPendingEvalConfirm] = useState<{
    kind: 'benchmark' | 'resume';
    architectures: EvalArchitecture[];
    overrideConfig?: Partial<EvalConfig> & { alertCount?: number };
    title: string;
    model: string;
    promptsVersion: PromptVersionId;
    estimatedCalls: number;
    pctOfRemaining: number;
    overQuotaThreshold: boolean;
  } | null>(null);
  const pauseRequestedRef = useRef<boolean>(false);

  const uniqueCorpusInfo = useMemo(() => {
    const standardAlerts = workspace.alerts.filter((a) => a.difficulty !== 'context-dependent');
    const uniquePool =
      standardAlerts.length > 0
        ? deduplicateAlertsByTemplate(standardAlerts)
        : getUniqueBuiltInAlerts();
    const composition = computeDatasetComposition(uniquePool);
    const contextAlerts = getContextDependentAlerts();
    const contextComposition = computeDatasetComposition(contextAlerts);
    return { uniquePool, composition, contextAlerts, contextComposition };
  }, [workspace.alerts]);

  const samplePreviewMeta = useMemo(() => {
    const selection = selectEvalSampleByPresetWithMeta(samplePreset, sampleSize, workspace.alerts);
    const cappedByFreeTier =
      !isDemoMode &&
      workspace.freeTierMode &&
      selection.alerts.length > GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts;
    const effectiveAlerts = cappedByFreeTier
      ? selection.alerts.slice(0, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
      : selection.alerts;
    const effectiveComposition = computeDatasetComposition(effectiveAlerts);
    return {
      ...selection,
      effectiveAlerts,
      effectiveComposition,
      cappedByFreeTier,
    };
  }, [workspace.alerts, samplePreset, sampleSize, workspace.freeTierMode, isDemoMode]);

  const effectiveSamplePreview = samplePreviewMeta.effectiveAlerts.length;
  const effectiveRepeatPreview = !isDemoMode && workspace.freeTierMode ? 1 : repeatCount;

  const ablationEstimatedCalls = useMemo(
    () =>
      estimateEvaluationLiveCalls({
        alertCount: effectiveSamplePreview,
        architectures: ['plain_llm', 'single_agent', 'multi_agent'],
        repeatCount: effectiveRepeatPreview,
        enableJudge,
        judgeSampleSize,
      }),
    [effectiveSamplePreview, effectiveRepeatPreview, enableJudge, judgeSampleSize],
  );

  const singleEstimatedCalls = useMemo(
    () =>
      estimateEvaluationLiveCalls({
        alertCount: effectiveSamplePreview,
        architectures: [singleArch],
        repeatCount: effectiveRepeatPreview,
        enableJudge,
        judgeSampleSize,
      }),
    [effectiveSamplePreview, effectiveRepeatPreview, singleArch, enableJudge, judgeSampleSize],
  );

  const resumeEstimatedCalls = useMemo(() => {
    if (!checkpoint) return 0;
    let total = 0;
    const remainingArchs = new Set<EvalArchitecture>();
    for (const task of checkpoint.tasks.slice(checkpoint.nextTaskIndex)) {
      remainingArchs.add(task.arch);
      total += estimateEvaluationLiveCalls({
        alertCount: task.alertIds.length,
        architectures: [task.arch],
        repeatCount: 1,
        enableJudge: false,
      });
    }
    if (checkpoint.enableJudge) {
      for (const arch of remainingArchs) {
        if (!checkpoint.judgeByArch[arch]) {
          total += Math.min(checkpoint.judgeSampleSize ?? 10, checkpoint.sampleAlerts.length);
        }
      }
    }
    return total;
  }, [checkpoint]);

  const evalQuotaStatus = useMemo(
    () => getModelQuotaStatus(model, { includeLiteJudge: enableJudge }),
    [getModelQuotaStatus, model, enableJudge],
  );
  const evalRemainingBudget = evalQuotaStatus.remaining;
  const evalDailyBudget = evalQuotaStatus.limit;

  const evalBlockingExhaustion = useMemo(
    () =>
      findBlockingModelExhaustion(
        getModelsUsedBySelection(model, { includeLiteJudge: enableJudge }),
        exhaustedModels,
      ),
    [model, exhaustedModels, enableJudge],
  );

  const ablationOver80Percent = useMemo(
    () => shouldWarnOver80Percent(ablationEstimatedCalls, evalRemainingBudget),
    [ablationEstimatedCalls, evalRemainingBudget],
  );

  useEffect(() => {
    if (workspace.freeTierMode) {
      setEvalChunkSize((prev) => Math.min(prev, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts));
      setConcurrency((prev) => Math.min(prev, GEMINI_RATE_LIMITS.freeTierConcurrency));
      setCallDelayMs((prev) => Math.max(prev, GEMINI_RATE_LIMITS.freeTierCallDelayMs));
    } else {
      setCallDelayMs((prev) =>
        prev === GEMINI_RATE_LIMITS.freeTierCallDelayMs
          ? GEMINI_RATE_LIMITS.defaultCallDelayMs
          : prev,
      );
    }
  }, [workspace.freeTierMode]);

  useEffect(() => {
    setActiveTab(evaluationInitialTab);
  }, [evaluationInitialTab]);

  useEffect(() => {
    if (workspace.evalRuns.length > 0) {
      if (!selectedRunId || !workspace.evalRuns.some((r) => r.id === selectedRunId)) {
        setSelectedRunId(workspace.evalRuns[0].id);
      }
    }
  }, [workspace.evalRuns, selectedRunId]);

  const switchTab = (
    tab: 'benchmarks' | 'rag_quality' | 'traces' | 'research_notes' | 'audit_feedback',
  ) => {
    setActiveTab(tab);
    setEvaluationInitialTab(tab);
  };

  const latestByArch = useMemo(
    () => getLatestByArchitecture(workspace.evalRuns),
    [workspace.evalRuns],
  );

  const comparisonFairness = useMemo(
    () => auditComparisonFairness(latestByArch),
    [latestByArch],
  );

  const matchedCohort = useMemo(
    () => (latestByArch.length >= 2 ? computeMatchedCohortComparison(latestByArch) : null),
    [latestByArch],
  );

  const anyContextDependentInLatest = useMemo(
    () =>
      latestByArch.some(
        (r) =>
          (r.metrics.contextDependentMetrics?.count ?? 0) > 0 ||
          (r.metrics.leakedContextAlerts?.length ?? 0) > 0 ||
          (r.sampleComposition?.contextDependent ?? 0) > 0,
      ),
    [latestByArch],
  );

  const leakedContextRows = useMemo(
    () =>
      latestByArch.flatMap((run) =>
        (run.metrics.leakedContextAlerts ?? []).map((item) => ({ run, item })),
      ),
    [latestByArch],
  );

  const inspectedRun: EvalRunResult | null = useMemo(() => {
    if (selectedRunId) {
      const hit = workspace.evalRuns.find((r) => r.id === selectedRunId);
      if (hit) return hit;
    }
    return workspace.evalRuns[0] ?? null;
  }, [workspace.evalRuns, selectedRunId]);

  const globalFailureTotals = useMemo(
    () => aggregateFailureModes(workspace.traces),
    [workspace.traces],
  );

  const executeChunkedJob = async (initialState: EvalCheckpointState) => {
    const validatedPromptsVersion = requirePromptVersion(
      initialState.promptsVersion,
      'evaluation run',
    );
    pauseRequestedRef.current = false;
    setIsRunning(true);
    setIsPausing(false);
    setRunError(null);

    let state: EvalCheckpointState = {
      ...initialState,
      promptsVersion: validatedPromptsVersion,
      status: 'running',
      lastError: undefined,
    };
    setCheckpoint(state);
    saveCheckpointToStorage(state);

    const alertMap = new Map(state.sampleAlerts.map((a) => [a.id, a]));

    try {
      for (let taskIdx = state.nextTaskIndex; taskIdx < state.tasks.length; taskIdx += 1) {
        if (pauseRequestedRef.current) {
          state = {
            ...state,
            status: 'paused',
            nextTaskIndex: taskIdx,
          };
          setCheckpoint(state);
          saveCheckpointToStorage(state);
          setProgressText(
            `Paused at ${state.completedAlertAttempts}/${state.totalAlertAttempts} alert attempts. Resume anytime without losing progress.`,
          );
          setEtaText(null);
          setIsRunning(false);
          setIsPausing(false);
          return;
        }

        const chunkBlocking = findBlockingModelExhaustion(
          getModelsUsedBySelection(state.model, { includeLiteJudge: Boolean(state.enableJudge) }),
          readPersistedExhaustedModels(),
        );
        if (chunkBlocking) {
          throw new Error(formatDailyExhaustedMessage(chunkBlocking.exhaustedUntilMs));
        }

        const task = state.tasks[taskIdx];
        const chunkAlerts = task.alertIds
          .map((id) => alertMap.get(id))
          .filter((a): a is SecurityAlert => Boolean(a));
        const hasMoreTasksForArch = state.tasks
          .slice(taskIdx + 1)
          .some((t) => t.arch === task.arch);
        const taskStart = Date.now();

        setProgressText(
          `[Chunk ${taskIdx + 1}/${state.tasks.length}] ${ARCH_COLORS[task.arch].short} (pass ${task.rep}/${state.repeatCount}) · ${chunkAlerts.length} alerts...`,
        );

        const res = await fetch('/api/evaluation/stream', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...getLiveRequestHeaders(),
          },
          body: JSON.stringify({
            alerts: chunkAlerts,
            architectures: [task.arch],
            samplePreset: state.samplePreset ?? 'standard',
            model: state.model,
            promptsVersion: state.promptsVersion,
            chunkSize: state.ragChunkSize,
            temperature: state.temperature,
            concurrency: state.concurrency,
            callDelayMs: state.callDelayMs,
            freeTierMode: state.freeTierMode,
            repeatCount: 1,
            enableJudge: false,
            skipJudge: true,
            caseDatabase: workspace.cases.slice(0, 20),
            knowledgeDocs: workspace.knowledgeDocs,
          }),
        });

        await assertApiStreamReady(res, '/api/evaluation/stream');
        if (!res.body) {
          throw new Error('Backend not reachable (empty stream body from /api/evaluation/stream).');
        }

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        let chunkEvalRun: EvalRunResult | null = null;
        let chunkTraces: ExecutionTrace[] = [];

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() ?? '';

          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            const evt = JSON.parse(trimmed) as EvaluationStreamEvent;
            if (evt.type === 'alert_progress') {
              const overallDone = state.completedAlertAttempts + evt.completed;
              const pct = Math.min(
                98,
                Math.round((overallDone / Math.max(1, state.totalAlertAttempts)) * 100),
              );
              setProgressPercent(pct);
              setProgressText(
                `[Chunk ${taskIdx + 1}/${state.tasks.length}] ${ARCH_COLORS[task.arch].short} pass ${task.rep}/${state.repeatCount}: ${overallDone}/${state.totalAlertAttempts} (${evt.alertId} -> ${evt.verdict}, ${evt.latencyMs}ms)`,
              );
            } else if (evt.type === 'config_complete') {
              chunkEvalRun = evt.evalRun;
              chunkTraces = evt.traces;
            } else if (evt.type === 'error') {
              throw new Error(evt.error);
            }
          }
        }

        if (!chunkEvalRun) {
          throw new Error('Chunk stream closed before emitting evaluation results.');
        }

        const taskWallMs = Math.max(1, Date.now() - taskStart);
        const traceByAlertId = new Map<string, ExecutionTrace>();
        for (const tr of chunkTraces) {
          if (tr.alertId) traceByAlertId.set(tr.alertId, tr);
        }

        const newAttempts: EvalAttemptRecord[] = (chunkEvalRun.outcomes ?? []).map((out, idx) => {
          const alertObj = alertMap.get(out.alertId) ?? chunkAlerts[idx];
          const traceObj = traceByAlertId.get(out.alertId) ?? chunkTraces[idx];
          return {
            alert: alertObj,
            rep: task.rep,
            verdict: out.predictedVerdict,
            predictedPositive: out.predictedPositive,
            explanation: out.explanationPreview ?? '',
            latencyMs: out.latencyMs,
            finalAttemptLatencyMs: out.finalAttemptLatencyMs,
            retryCount: out.retryCount,
            retryWaitMs: out.retryWaitMs,
            stageRetryCount: out.stageRetryCount,
            stageRetryWaitMs: out.stageRetryWaitMs,
            extraCalls: out.extraCalls,
            stageRetryExtraCalls: out.stageRetryExtraCalls,
            totalCalls: out.totalCalls,
            inputTokens: out.inputTokens,
            outputTokens: out.outputTokens,
            trace: traceObj,
            failureEvents: traceObj?.failureEvents ?? [],
            modelUsed: out.modelUsed ?? chunkEvalRun!.modelUsed ?? state.model,
            usedFallbackModel: Boolean(out.usedFallbackModel),
            deterministicFallbackUsed: Boolean(out.deterministicFallbackUsed),
            fallbackError: chunkEvalRun!.fallbackErrors?.[0],
          };
        });

        const updatedArchAttempts = [...(state.attemptsByArch[task.arch] ?? []), ...newAttempts];
        const updatedWallMs = (state.wallTimeByArchMs[task.arch] ?? 0) + taskWallMs;
        const archRunId = state.runIdsByArch[task.arch] ?? `eval_${task.arch}_${state.jobId}`;
        let nextJudge = state.judgeByArch[task.arch];

        // Run opt-in blind LLM-as-Judge once per architecture AFTER all chunks finish, using ONLY CLEAN outcomes across ALL chunks
        if (!hasMoreTasksForArch && state.enableJudge) {
          const groupedPrimary = new Map<string, EvalAttemptRecord[]>();
          for (const rec of updatedArchAttempts) {
            const arr = groupedPrimary.get(rec.alert.id) ?? [];
            arr.push(rec);
            groupedPrimary.set(rec.alert.id, arr);
          }
          const cleanOutcomesPool: Array<{
            alert: SecurityAlert;
            verdict: EvalAttemptRecord['verdict'];
            explanation: string;
          }> = [];
          for (const list of groupedPrimary.values()) {
            const anyContam = list.some(
              (item) => item.usedFallbackModel || item.deterministicFallbackUsed,
            );
            if (!anyContam && list[0]) {
              cleanOutcomesPool.push({
                alert: list[0].alert,
                verdict: list[0].verdict,
                explanation: list[0].explanation,
              });
            }
          }

          if (cleanOutcomesPool.length > 0) {
            setProgressText(
              `Scoring ${Math.min(state.judgeSampleSize ?? 10, cleanOutcomesPool.length)} clean ${ARCH_COLORS[task.arch].short} output(s) across all chunks with LLM-as-Judge...`,
            );
            try {
              const judgeResp = await fetch('/api/evaluation/judge', {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                  ...getLiveRequestHeaders(),
                },
                body: JSON.stringify({
                  model: state.model,
                  outcomes: cleanOutcomesPool,
                  sampleSize: state.judgeSampleSize ?? 10,
                  temperature: state.temperature,
                  callDelayMs: state.callDelayMs,
                  inputCostPerMillion: state.pricing.inputCostPerMillion,
                  outputCostPerMillion: state.pricing.outputCostPerMillion,
                }),
              });
              const judgeJson = await parseApiJson<{
                ok?: boolean;
                error?: string;
                scores?: { evidenceSupport: number; completeness: number; clarity: number };
                sampleCount?: number;
                judgeModel?: string;
                judgeFallbackError?: string;
                judgeInputTokens?: number;
                judgeOutputTokens?: number;
                judgeCostUsd?: number;
              }>(judgeResp, '/api/evaluation/judge');

              if (!judgeResp.ok || !judgeJson.ok) {
                nextJudge = {
                  scores: undefined,
                  sampleCount: 0,
                  judgeModel: state.model,
                  judgeFallbackError: judgeJson.error ?? `HTTP ${judgeResp.status}`,
                  judgeInputTokens: 0,
                  judgeOutputTokens: 0,
                  judgeCostUsd: 0,
                };
              } else {
                nextJudge = {
                  scores: judgeJson.scores,
                  sampleCount: judgeJson.sampleCount ?? 0,
                  judgeModel: judgeJson.judgeModel ?? state.model,
                  judgeFallbackError: judgeJson.judgeFallbackError,
                  judgeInputTokens: judgeJson.judgeInputTokens ?? 0,
                  judgeOutputTokens: judgeJson.judgeOutputTokens ?? 0,
                  judgeCostUsd: judgeJson.judgeCostUsd ?? 0,
                };
              }
            } catch (judgeErr) {
              const jMsg = formatFriendlyApiError(judgeErr, 'LLM-as-Judge');
              reportQuotaError(jMsg, state.model);
              nextJudge = {
                scores: undefined,
                sampleCount: 0,
                judgeModel: state.model,
                judgeFallbackError: jMsg,
                judgeInputTokens: 0,
                judgeOutputTokens: 0,
                judgeCostUsd: 0,
              };
            }
          } else {
            nextJudge = {
              scores: undefined,
              sampleCount: 0,
              judgeModel: state.model,
              judgeFallbackError: 'No clean non-contaminated outcomes available for judge scoring.',
              judgeInputTokens: 0,
              judgeOutputTokens: 0,
              judgeCostUsd: 0,
            };
          }
        }

        const evalConfig: EvalConfig = {
          id: `cfg_${task.arch}_${state.jobId}`,
          name: ARCHITECTURE_LABELS[task.arch],
          architecture: task.arch,
          model: state.model,
          samplePreset: state.samplePreset ?? 'standard',
          promptsVersion: state.promptsVersion,
          chunkSize: state.ragChunkSize,
          temperature: state.temperature,
          concurrency: state.concurrency,
          callDelayMs: state.callDelayMs,
          freeTierMode: state.freeTierMode,
          repeatCount: state.repeatCount,
          enableJudge: state.enableJudge,
          judgeSampleSize: state.judgeSampleSize,
          inputCostPerMillion: state.pricing.inputCostPerMillion,
          outputCostPerMillion: state.pricing.outputCostPerMillion,
        };

        const aggregatedRun = finalizeEvalRunFromAttempts({
          runId: archRunId,
          config: evalConfig,
          requestedModel: state.model,
          startedAt: state.startedAt,
          wallTimeMs: updatedWallMs,
          attemptResults: updatedArchAttempts,
          judgeScores: nextJudge?.scores,
          judgeSampleCount: nextJudge?.sampleCount ?? 0,
          judgeModel: nextJudge?.judgeModel,
          judgeFallbackError: nextJudge?.judgeFallbackError,
          judgeInputTokens: nextJudge?.judgeInputTokens,
          judgeOutputTokens: nextJudge?.judgeOutputTokens,
          judgeCostUsd: nextJudge?.judgeCostUsd,
          sampleComposition: computeDatasetComposition(state.sampleAlerts),
          freeTierMode: state.freeTierMode,
        });

        addEvaluationResults([aggregatedRun], chunkTraces);
        setSelectedRunId(aggregatedRun.id);

        if (chunkEvalRun.fallbackErrors) {
          for (const fbErr of chunkEvalRun.fallbackErrors) {
            reportQuotaError(fbErr, state.model);
          }
        }
        if (nextJudge?.judgeFallbackError) {
          reportQuotaError(nextJudge.judgeFallbackError, nextJudge.judgeModel ?? state.model);
        }

        const nextCompleted = state.completedAlertAttempts + newAttempts.length;
        const nextElapsed = state.totalElapsedMs + taskWallMs;
        const avgPerAttempt = nextElapsed / Math.max(1, nextCompleted);
        const remainingAttempts = Math.max(0, state.totalAlertAttempts - nextCompleted);

        state = {
          ...state,
          nextTaskIndex: taskIdx + 1,
          runIdsByArch: { ...state.runIdsByArch, [task.arch]: archRunId },
          wallTimeByArchMs: { ...state.wallTimeByArchMs, [task.arch]: updatedWallMs },
          judgeByArch: { ...state.judgeByArch, [task.arch]: nextJudge },
          attemptsByArch: { ...state.attemptsByArch, [task.arch]: updatedArchAttempts },
          completedAlertAttempts: nextCompleted,
          totalElapsedMs: nextElapsed,
        };
        setCheckpoint(state);
        saveCheckpointToStorage(state);

        setProgressPercent(
          Math.min(99, Math.round((nextCompleted / Math.max(1, state.totalAlertAttempts)) * 100)),
        );
        setEtaText(
          remainingAttempts > 0
            ? `~${formatDurationEta(avgPerAttempt * remainingAttempts)} remaining`
            : 'Finishing...',
        );
      }

      saveCheckpointToStorage(null);
      setCheckpoint(null);
      setEtaText(null);
      setProgressPercent(100);
      setProgressText(
        `Completed ${state.architectures.length} configuration(s) across ${state.sampleAlerts.length} unique alerts × ${state.repeatCount}x (${state.totalAlertAttempts} attempts).`,
      );
    } catch (err) {
      const msg = formatFriendlyApiError(err, 'Evaluation benchmark');
      reportQuotaError(msg, state.model);
      const pausedState: EvalCheckpointState = {
        ...state,
        status: 'paused',
        lastError: msg,
      };
      setCheckpoint(pausedState);
      saveCheckpointToStorage(pausedState);
      setRunError(
        `${msg} Progress saved (${pausedState.completedAlertAttempts}/${pausedState.totalAlertAttempts} attempts). Click Resume to continue without losing work.`,
      );
      setEtaText(null);
    } finally {
      void refreshHealth();
      setIsRunning(false);
      setIsPausing(false);
    }
  };

  const runBenchmark = async (
    architectures: EvalArchitecture[],
    overrideConfig?: Partial<EvalConfig> & { alertCount?: number },
  ) => {
    const effectivePreset = overrideConfig?.samplePreset ?? samplePreset;
    const count = overrideConfig?.alertCount ?? sampleSize;
    const selectionMeta = selectEvalSampleByPresetWithMeta(effectivePreset, count, workspace.alerts);
    const sampleAlerts = workspace.freeTierMode
      ? selectionMeta.alerts.slice(0, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
      : selectionMeta.alerts;

    const effectiveModel = overrideConfig?.model ?? model;
    const rawConcurrency = overrideConfig?.concurrency ?? concurrency;
    const effectiveConcurrency = workspace.freeTierMode
      ? Math.min(rawConcurrency, GEMINI_RATE_LIMITS.freeTierConcurrency)
      : rawConcurrency;
    const effectiveRepeat = workspace.freeTierMode
      ? 1
      : (overrideConfig?.repeatCount ?? repeatCount);
    const rawDelay = overrideConfig?.callDelayMs ?? callDelayMs;
    const effectiveCallDelay = workspace.freeTierMode
      ? Math.max(rawDelay, GEMINI_RATE_LIMITS.freeTierCallDelayMs)
      : rawDelay;
    const effectiveTemp = overrideConfig?.temperature ?? temperature;
    const effectiveRagChunkSize = overrideConfig?.chunkSize ?? chunkSize;
    const effectiveEnableJudge = overrideConfig?.enableJudge ?? enableJudge;
    const effectiveJudgeSampleSize = overrideConfig?.judgeSampleSize ?? judgeSampleSize;
    const effectiveChunkLen = workspace.freeTierMode
      ? Math.min(evalChunkSize, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
      : evalChunkSize;

    const tasks: EvalChunkTask[] = [];
    for (const arch of architectures) {
      for (let rep = 1; rep <= effectiveRepeat; rep += 1) {
        let chunkIndex = 0;
        for (let i = 0; i < sampleAlerts.length; i += effectiveChunkLen) {
          const slice = sampleAlerts.slice(i, i + effectiveChunkLen);
          tasks.push({
            arch,
            rep,
            chunkIndex,
            alertIds: slice.map((a) => a.id),
          });
          chunkIndex += 1;
        }
      }
    }

    const totalAlertAttempts = sampleAlerts.length * effectiveRepeat * architectures.length;
    setProgressPercent(2);
    setEtaText(null);
    setProgressText(
      `Queued ${tasks.length} resumable chunk(s) (${sampleAlerts.length} unique alerts × ${effectiveRepeat}x across ${architectures.length} config(s))...`,
    );

    const newJob: EvalCheckpointState = {
      jobId: `${Date.now()}`,
      startedAt: new Date().toISOString(),
      architectures,
      sampleAlerts,
      samplePreset: effectivePreset,
      evalChunkSize: effectiveChunkLen,
      model: effectiveModel,
      promptsVersion: requirePromptVersion(
        overrideConfig?.promptsVersion ?? promptsVersion,
        'evaluation checkpoint',
      ),
      ragChunkSize: effectiveRagChunkSize,
      temperature: effectiveTemp,
      concurrency: effectiveConcurrency,
      callDelayMs: effectiveCallDelay,
      freeTierMode: workspace.freeTierMode,
      repeatCount: effectiveRepeat,
      enableJudge: effectiveEnableJudge,
      judgeSampleSize: effectiveJudgeSampleSize,
      pricing: (() => {
        const modelPricing = getModelPricingConfig(effectiveModel, pricingScenario);
        return {
          inputCostPerMillion:
            overrideConfig?.inputCostPerMillion ?? modelPricing.inputCostPerMillion ?? 0,
          outputCostPerMillion:
            overrideConfig?.outputCostPerMillion ?? modelPricing.outputCostPerMillion ?? 0,
        };
      })(),
      tasks,
      nextTaskIndex: 0,
      runIdsByArch: {},
      wallTimeByArchMs: {},
      judgeByArch: {},
      attemptsByArch: {},
      completedAlertAttempts: 0,
      totalAlertAttempts,
      totalElapsedMs: 0,
      status: 'running',
    };

    await executeChunkedJob(newJob);
  };

  const handlePauseBenchmark = () => {
    pauseRequestedRef.current = true;
    setIsPausing(true);
  };

  const handleResumeBenchmark = () => {
    if (!checkpoint || isRunning) return;
    setPendingEvalConfirm(null);
    void executeChunkedJob(checkpoint);
  };

  const requestBenchmark = (
    architectures: EvalArchitecture[],
    overrideConfig?: Partial<EvalConfig> & { alertCount?: number },
  ) => {
    if (isRunning) return;
    const explicitPromptsVersion = parsePromptVersion(
      overrideConfig?.promptsVersion ?? promptsVersion,
    );
    if (!explicitPromptsVersion) {
      const msg =
        'Select an explicit Prompt Version (v2.2-hardened-soc or v2.3-hardened-soc) before starting any evaluation run.';
      setRunError(msg);
      notify('error', msg);
      return;
    }

    const effectivePreset = overrideConfig?.samplePreset ?? samplePreset;
    const rawAlertCount = overrideConfig?.alertCount ?? sampleSize;
    const presetSelection = selectEvalSampleByPresetWithMeta(
      effectivePreset,
      rawAlertCount,
      workspace.alerts,
    );
    const boundedByCorpus = presetSelection.alerts.length;
    const effectiveAlerts =
      !isDemoMode && workspace.freeTierMode
        ? Math.min(boundedByCorpus, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
        : boundedByCorpus;
    const effectiveReps =
      !isDemoMode && workspace.freeTierMode ? 1 : (overrideConfig?.repeatCount ?? repeatCount);
    const effectiveModel = overrideConfig?.model ?? model;
    const effectiveEnableJudge = overrideConfig?.enableJudge ?? enableJudge;
    const effectiveJudgeN = overrideConfig?.judgeSampleSize ?? judgeSampleSize;

    if (isDemoMode) {
      setPendingEvalConfirm(null);
      setRunError(null);
      const generatedRuns: EvalRunResult[] = [];
      const generatedTraces: ExecutionTrace[] = [];
      for (const arch of architectures) {
        const res = buildDemoEvalRunForArch({
          alerts: workspace.alerts,
          arch,
          model: effectiveModel,
          promptsVersion: explicitPromptsVersion,
          samplePreset: effectivePreset,
          sampleSize: boundedByCorpus,
          chunkSize: overrideConfig?.chunkSize ?? chunkSize,
          temperature: overrideConfig?.temperature ?? temperature,
          repeatCount: effectiveReps,
          enableJudge: effectiveEnableJudge,
          judgeSampleSize: effectiveJudgeN,
        });
        generatedRuns.push(res.evalRun);
        generatedTraces.push(...res.traces);
      }
      addEvaluationResults(generatedRuns, generatedTraces);
      if (generatedRuns[0]) {
        setSelectedRunId(generatedRuns[0].id);
      }
      setProgressPercent(100);
      setEtaText(null);
      setProgressText(
        `Demo mode (${explicitPromptsVersion}): evaluated ${architectures.length} configuration(s) on ${boundedByCorpus} unique alerts (${effectivePreset}) with Illustrative sample data (0 API quota used).`,
      );
      notify(
        'success',
        `Demo mode (${explicitPromptsVersion}) generated ${architectures.length} illustrative sample benchmark run(s) (${boundedByCorpus} alerts, 0 API calls).`,
      );
      return;
    }

    const blocking = findBlockingModelExhaustion(
      getModelsUsedBySelection(effectiveModel, { includeLiteJudge: effectiveEnableJudge }),
      exhaustedModels,
    );
    if (blocking) {
      const msg = formatDailyExhaustedMessage(blocking.exhaustedUntilMs);
      setRunError(msg);
      notify('error', msg);
      return;
    }

    const estimatedCalls = estimateEvaluationLiveCalls({
      alertCount: effectiveAlerts,
      architectures,
      repeatCount: effectiveReps,
      enableJudge: effectiveEnableJudge,
      judgeSampleSize: effectiveJudgeN,
    });

    const modelBudgetRem = getModelQuotaStatus(effectiveModel, {
      includeLiteJudge: effectiveEnableJudge,
    }).remaining;
    const overQuotaThreshold = shouldWarnOver80Percent(estimatedCalls, modelBudgetRem);
    const label =
      architectures.length === 3
        ? `3-Way Ablation (${effectiveAlerts} alerts × ${effectiveReps}x)`
        : `${ARCHITECTURE_LABELS[architectures[0]]} (${effectiveAlerts} alerts × ${effectiveReps}x)`;
    setRunError(null);
    setPendingEvalConfirm({
      kind: 'benchmark',
      architectures,
      overrideConfig: {
        ...overrideConfig,
        promptsVersion: explicitPromptsVersion,
      },
      title: label,
      model: effectiveModel,
      promptsVersion: explicitPromptsVersion,
      estimatedCalls,
      pctOfRemaining: computePercentOfRemainingBudget(estimatedCalls, modelBudgetRem),
      overQuotaThreshold,
    });
  };

  const requestResumeBenchmark = () => {
    if (!checkpoint || isRunning) return;
    const checkpointPromptsVersion = parsePromptVersion(checkpoint.promptsVersion);
    if (!checkpointPromptsVersion) {
      const msg =
        'Saved evaluation checkpoint is missing an explicit prompt version. Discard it and select a prompt version before starting a new run.';
      setRunError(msg);
      notify('error', msg);
      return;
    }
    if (isDemoMode) {
      const msg =
        'Saved live evaluation checkpoints require Live mode. Switch to Live mode in the top bar to resume.';
      setRunError(msg);
      notify('success', msg);
      return;
    }
    const blocking = findBlockingModelExhaustion(
      getModelsUsedBySelection(checkpoint.model, { includeLiteJudge: true }),
      exhaustedModels,
    );
    if (blocking) {
      const msg = formatDailyExhaustedMessage(blocking.exhaustedUntilMs);
      setRunError(msg);
      notify('error', msg);
      return;
    }

    const checkpointRem = getModelQuotaStatus(checkpoint.model, { includeLiteJudge: true }).remaining;
    setRunError(null);
    setPendingEvalConfirm({
      kind: 'resume',
      architectures: checkpoint.architectures,
      title: `Resume Evaluation (${checkpoint.completedAlertAttempts}/${checkpoint.totalAlertAttempts})`,
      model: checkpoint.model,
      promptsVersion: checkpointPromptsVersion,
      estimatedCalls: resumeEstimatedCalls,
      pctOfRemaining: computePercentOfRemainingBudget(resumeEstimatedCalls, checkpointRem),
      overQuotaThreshold: shouldWarnOver80Percent(resumeEstimatedCalls, checkpointRem),
    });
  };

  const handleDiscardCheckpoint = () => {
    saveCheckpointToStorage(null);
    setCheckpoint(null);
    setRunError(null);
    setProgressText(null);
    setEtaText(null);
  };

  const handleExportCsv = () => {
    if (workspace.evalRuns.length === 0) return;
    const csv = buildEvalRunsCsv(workspace.evalRuns, pricingScenario);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-eval-runs-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportJson = () => {
    if (workspace.evalRuns.length === 0) return;
    const json = JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        evalRuns: workspace.evalRuns,
        tracesCount: workspace.traces.length,
      },
      null,
      2,
    );
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-eval-runs-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const maxLatencyChartMs = useMemo(() => {
    if (latestByArch.length === 0) return 1000;
    return Math.max(
      1000,
      ...latestByArch.map((r) => Math.max(r.metrics.p95LatencyMs, r.metrics.avgLatencyMs)),
    );
  }, [latestByArch]);

  return (
    <div className="space-y-6">
      {/* Header & Experiment Configuration */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-mono uppercase tracking-wider text-sky-400">
                Module 5 · Evaluation & Observability
              </span>
              {workspace.evalRuns.some((r) => r.isRecordedDemo) && (
                <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/35 text-[10px] font-semibold text-sky-300">
                  Recorded demo data
                </span>
              )}
              {(workspace.evalRuns.some((r) => r.isIllustrativeSample) ||
                (isDemoMode && !workspace.evalRuns.some((r) => r.isRecordedDemo))) && (
                <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-[10px] font-semibold text-amber-200">
                  Illustrative sample
                </span>
              )}
            </div>
            <h2 className="text-lg font-semibold text-slate-100 mt-0.5">
              Baselines, ablations, failure observability, and reproducible research notes
            </h2>
            <p className="text-xs text-slate-400 mt-1 max-w-3xl">
              Compare Plain LLM (no tools), Single Agent (with tools), and the full 5-Agent
              Orchestrator across detection quality, latency percentiles, cost, reliability, and
              span-level traces.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              role="switch"
              aria-checked={workspace.freeTierMode}
              disabled={isRunning}
              onClick={() => setFreeTierMode(!workspace.freeTierMode)}
              title="Free-tier mode caps eval runs to <= 12 alerts, 1x repeat, concurrency <= 2, and >= 450ms pacing"
              className={`inline-flex items-center gap-2 px-3 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap disabled:opacity-50 ${
                workspace.freeTierMode
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : 'bg-[#0B1120] border-slate-700 text-slate-300 hover:text-slate-100'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  workspace.freeTierMode ? 'bg-emerald-400' : 'bg-slate-500'
                }`}
                aria-hidden="true"
              />
              <span>Free-tier Mode: {workspace.freeTierMode ? 'ON' : 'OFF'}</span>
            </button>

            {isRunning ? (
              <button
                type="button"
                disabled={isPausing}
                onClick={handlePauseBenchmark}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-amber-200 bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
              >
                <Pause className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{isPausing ? 'Pausing after chunk...' : 'Pause Run'}</span>
              </button>
            ) : (
              checkpoint && (
                <button
                  type="button"
                  onClick={requestResumeBenchmark}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-emerald-200 bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 rounded-lg transition-colors whitespace-nowrap"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    Resume ({checkpoint.completedAlertAttempts}/{checkpoint.totalAlertAttempts}, ~
                    {resumeEstimatedCalls} calls)
                  </span>
                </button>
              )
            )}

            <button
              type="button"
              disabled={isRunning}
              onClick={() => requestBenchmark(['plain_llm', 'single_agent', 'multi_agent'])}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
            >
              {isRunning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>
                {isRunning
                  ? 'Running Ablation...'
                  : `Run 3-Way Ablation (~${ablationEstimatedCalls} calls)`}
              </span>
            </button>
          </div>
        </div>

        {/* Reproducible Experiment Setup Controls */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-4 border-t border-slate-800">
          <div>
            <label htmlFor="eval-sample-size" className="block text-[11px] text-slate-400 mb-1">
              Dataset Preset &amp; Sample Size
            </label>
            <select
              id="eval-sample-size"
              value={`${samplePreset}:${sampleSize}`}
              disabled={isRunning}
              onChange={(e) => {
                const [presetVal, sizeVal] = e.target.value.split(':');
                setSamplePreset((presetVal as EvalSamplePreset) || 'standard');
                setSampleSize(Number(sizeVal) || 10);
              }}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value="standard:6">6 alerts (Quick Smoke · Standard)</option>
              <option value="standard:10">10 alerts (1 Free-tier Chunk · Standard)</option>
              <option value="standard:20">20 alerts (2 Chunks · Standard)</option>
              <option value="standard:40">40 alerts (4 Chunks · Standard)</option>
              <option value="standard:64">64 alerts (Unique Standard Corpus)</option>
              <option value="standard:100">100 alerts (Tests &gt;64 Corpus Cap)</option>
              <option value="context_dependent:24">
                Context-Dependent Set (24 alerts · Tool-Use Only)
              </option>
              <option value="hard_plus_context:52">
                Hard + Context-Dependent (28 + 24 = 52 alerts)
              </option>
              <option value="held_out:36">
                Held-Out Test Set (36: 28 benign / 8 malicious · held-out)
              </option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-model" className="block text-[11px] text-slate-400 mb-1">
              Pinned Single Model (All 3 Configs)
            </label>
            <select
              id="eval-model"
              value={model}
              disabled={isRunning}
              onChange={(e) => {
                userEditedModelRef.current = true;
                setModel(e.target.value);
              }}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
            >
              {GEMINI_ORCHESTRATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            {isHighAccuracyModel(model) && (
              <p className="text-[10px] text-purple-300 mt-1">
                High-accuracy mode opt-in · pricing unverified · no auto-fallback
              </p>
            )}
          </div>

          <div>
            <label htmlFor="eval-chunk-batch" className="block text-[11px] text-slate-400 mb-1">
              Resumable Chunk Size {workspace.freeTierMode ? `(Max ${GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts})` : ''}
            </label>
            <select
              id="eval-chunk-batch"
              value={evalChunkSize}
              disabled={isRunning}
              onChange={(e) => setEvalChunkSize(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={5}>5 alerts / chunk</option>
              <option value={10}>10 alerts / chunk (Recommended)</option>
              <option value={12}>12 alerts / chunk (Free-tier cap)</option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-repeat" className="block text-[11px] text-slate-400 mb-1">
              Repeat Runs (Reliability & Variance)
            </label>
            <select
              id="eval-repeat"
              value={repeatCount}
              disabled={isRunning}
              onChange={(e) => setRepeatCount(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={1}>1x (Single Pass)</option>
              <option value={2}>2x (Consistency + StdDev)</option>
              <option value={3}>3x (Reliability Audit)</option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-concurrency" className="block text-[11px] text-slate-400 mb-1">
              Concurrency {workspace.freeTierMode ? `(Max ${GEMINI_RATE_LIMITS.freeTierConcurrency})` : ''}
            </label>
            <select
              id="eval-concurrency"
              value={concurrency}
              disabled={isRunning}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={1}>1 worker</option>
              <option value={2}>2 workers (Balanced Default)</option>
              <option value={3} disabled={workspace.freeTierMode}>
                3 workers {workspace.freeTierMode ? '(Free-tier OFF)' : ''}
              </option>
              <option value={4} disabled={workspace.freeTierMode}>
                4 workers {workspace.freeTierMode ? '(Free-tier OFF)' : ''}
              </option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-call-delay" className="block text-[11px] text-slate-400 mb-1">
              Call Delay (Quota Pacing)
            </label>
            <select
              id="eval-call-delay"
              value={callDelayMs}
              disabled={isRunning}
              onChange={(e) => setCallDelayMs(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={0} disabled={workspace.freeTierMode}>
                0ms (No Delay)
              </option>
              <option value={250} disabled={workspace.freeTierMode}>
                250ms (Standard Default)
              </option>
              <option value={450}>450ms (Free-tier Pacing)</option>
              <option value={750}>750ms (Conservative)</option>
              <option value={1000}>1000ms (Ultra-Safe)</option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-prompts-version" className="block text-[11px] text-slate-400 mb-1">
              Prompt Version (Required) &amp; T / KB
            </label>
            <div className="grid grid-cols-3 gap-1.5">
              <select
                id="eval-prompts-version"
                value={promptsVersion}
                disabled={isRunning}
                required
                onChange={(e) => setPromptsVersion(parsePromptVersion(e.target.value) ?? '')}
                aria-label="Prompt version"
                className={`w-full bg-[#0B1120] border rounded-lg px-2 py-1.5 text-xs text-slate-100 font-mono ${
                  promptsVersion ? 'border-slate-700' : 'border-amber-500/70'
                }`}
              >
                <option value="">Select...</option>
                {PROMPT_VERSION_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.shortLabel}
                  </option>
                ))}
              </select>
              <select
                id="eval-temp"
                value={temperature}
                disabled={isRunning}
                onChange={(e) => setTemperature(Number(e.target.value))}
                aria-label="Temperature"
                className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-slate-100 font-mono"
              >
                <option value={0}>T=0.0</option>
                <option value={0.2}>T=0.2</option>
              </select>
              <select
                id="eval-chunk-size"
                value={chunkSize}
                disabled={isRunning}
                onChange={(e) => setChunkSize(Number(e.target.value))}
                aria-label="Knowledge Base chunk size"
                className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2 py-1.5 text-xs text-slate-100 font-mono"
              >
                <option value={400}>KB 400</option>
                <option value={800}>KB 800</option>
                <option value={1200}>KB 1200</option>
              </select>
            </div>
          </div>

          <div className="flex flex-col justify-end">
            <label htmlFor="single-arch-select" className="block text-[11px] text-slate-400 mb-1">
              Single Configuration Benchmark
            </label>
            <div className="flex items-center gap-2">
              <select
                id="single-arch-select"
                value={singleArch}
                disabled={isRunning}
                onChange={(e) => setSingleArch(e.target.value as EvalArchitecture)}
                className="flex-1 min-w-0 bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="plain_llm">Plain LLM (No Tools)</option>
                <option value="single_agent">Single Agent (With Tools)</option>
                <option value="multi_agent">5-Agent System + Consistency</option>
                <option value="cascade">Cascade (S1→S2→S3)</option>
              </select>
              <button
                type="button"
                disabled={isRunning}
                onClick={() => requestBenchmark([singleArch])}
                className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                Run One (~{singleEstimatedCalls})
              </button>
            </div>
          </div>
        </div>

        {/* Opt-in LLM-as-Judge + Pre-Run Corpus & Sample Composition Preview */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-3 border-t border-slate-800/80 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              role="switch"
              aria-checked={enableJudge}
              disabled={isRunning}
              onClick={() => setEnableJudge((prev) => !prev)}
              title="Opt-in blind LLM-as-Judge grading across clean outputs across all chunks"
              className={`inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap disabled:opacity-50 ${
                enableJudge
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-700 text-slate-300 hover:text-slate-100'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
              <span>LLM-as-Judge: {enableJudge ? 'ON' : 'OFF (Opt-in)'}</span>
            </button>

            <div className="inline-flex items-center gap-1.5">
              <label htmlFor="eval-judge-sample" className="text-[11px] text-slate-400">
                Judge Sample (n):
              </label>
              <select
                id="eval-judge-sample"
                value={judgeSampleSize}
                disabled={isRunning || !enableJudge}
                onChange={(e) => setJudgeSampleSize(Number(e.target.value))}
                className="bg-[#0B1120] border border-slate-700 rounded-lg px-2 py-1 text-xs text-slate-100 font-mono disabled:opacity-45"
              >
                <option value={5}>n=5 clean</option>
                <option value={10}>n=10 clean (Default)</option>
                <option value={15}>n=15 clean</option>
                <option value={20}>n=20 clean</option>
                <option value={30}>n=30 clean</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-slate-300">
            <span className="text-slate-400">
              Standard Corpus: {uniqueCorpusInfo.composition.total} ({uniqueCorpusInfo.composition.truePositives} TP / {uniqueCorpusInfo.composition.falsePositives} FP · E={uniqueCorpusInfo.composition.easy}, M={uniqueCorpusInfo.composition.medium}, H={uniqueCorpusInfo.composition.hard})
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-400">
              Context-Dependent Set: {uniqueCorpusInfo.contextComposition.total} ({uniqueCorpusInfo.contextComposition.truePositives} TP / {uniqueCorpusInfo.contextComposition.falsePositives} FP · KB={uniqueCorpusInfo.contextComposition.contextDependentSummary?.knowledgeBase ?? 8}, TI/Hist={uniqueCorpusInfo.contextComposition.contextDependentSummary?.threatIntelOrCaseHistory ?? 8}, Allow={uniqueCorpusInfo.contextComposition.contextDependentSummary?.allowlistContext ?? 8})
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-sky-300">
              Selected ({effectiveSamplePreview}): {samplePreviewMeta.effectiveComposition.truePositives} TP / {samplePreviewMeta.effectiveComposition.falsePositives} FP ·{' '}
              {samplePreviewMeta.effectiveComposition.standardSummary
                ? `Std=${samplePreviewMeta.effectiveComposition.standardSummary.total} (E=${samplePreviewMeta.effectiveComposition.easy}, M=${samplePreviewMeta.effectiveComposition.medium}, H=${samplePreviewMeta.effectiveComposition.hard})`
                : 'Std=0'}
              {samplePreviewMeta.effectiveComposition.contextDependentSummary
                ? ` + Context=${samplePreviewMeta.effectiveComposition.contextDependentSummary.total} (KB=${samplePreviewMeta.effectiveComposition.contextDependentSummary.knowledgeBase}, TI/Hist=${samplePreviewMeta.effectiveComposition.contextDependentSummary.threatIntelOrCaseHistory}, Allow=${samplePreviewMeta.effectiveComposition.contextDependentSummary.allowlistContext})`
                : ''}
            </span>
          </div>
        </div>

        {samplePreset === 'held_out' && (
          <div
            role="note"
            data-testid="held-out-scope-banner"
            className="p-2.5 rounded-lg bg-violet-500/10 border border-violet-500/35 text-xs text-violet-200 flex items-start gap-2"
          >
            <AlertTriangle className="w-4 h-4 text-violet-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              <strong className="font-semibold text-violet-100">held-out Test Set (36 alerts):</strong>{' '}
              Separate evaluation split (<span className="font-mono">HLD-3001–HLD-3036</span>: 28 benign, 8 malicious across email, identity, and endpoint, including Indian/regional and 12 tool-dependent cases). Prompts v2.2 and v2.3 are frozen — never tune prompts against this set. All results are marked{' '}
              <strong className="font-mono text-violet-100">held-out</strong>.
            </span>
          </div>
        )}

        {(samplePreset === 'context_dependent' ||
          samplePreset === 'hard_plus_context' ||
          latestByArch.some((r) => (r.metrics.contextDependentMetrics?.count ?? 0) > 0)) && (
          <div
            role="note"
            className="p-2.5 rounded-lg bg-sky-500/10 border border-sky-500/35 text-xs text-sky-200 flex items-start gap-2"
          >
            <AlertTriangle className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              <strong className="font-semibold text-sky-100">Tool-Use Benchmark Scope:</strong>{' '}
              The Context-Dependent Set (24 alerts: ctx_01–ctx_24) was designed to test tool use
              (Knowledge Base advisories, simulated threat intel/case history, and allowlist
              context) and is <strong>not a general detection benchmark</strong>. Its metrics are
              reported in a separate row group and never mixed into the 64-alert Standard Corpus
              totals.
            </span>
          </div>
        )}

        {(samplePreviewMeta.wasCapped || samplePreviewMeta.cappedByFreeTier) && (
          <div
            role="status"
            className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/35 text-xs text-amber-200 flex items-start gap-2"
          >
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              {samplePreviewMeta.wasCapped && (
                <>
                  Requested <strong>{sampleSize}</strong> alerts exceeds the unique scenario corpus (
                  <strong>{uniqueCorpusInfo.uniquePool.length}</strong> unique alert templates); capped at{' '}
                  <strong>{samplePreviewMeta.alerts.length}</strong> unique alerts with zero template
                  duplication.{' '}
                </>
              )}
              {samplePreviewMeta.cappedByFreeTier && (
                <>
                  Free-tier Mode is ON, further bounding the live run to{' '}
                  <strong>{GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts}</strong> unique alerts.
                </>
              )}
            </span>
          </div>
        )}

        {/* Live Quota Estimate & Exhaustion Status */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-800/80 text-xs">
          <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
            <span className="text-slate-300">
              Est. 3-Way Ablation: <strong className="text-sky-300">~{ablationEstimatedCalls}</strong> calls
            </span>
            <span className="text-slate-500">·</span>
            <span className="text-slate-300">
              Single Config: <strong className="text-sky-300">~{singleEstimatedCalls}</strong> calls
            </span>
            <span className="text-slate-500">·</span>
            {evalBlockingExhaustion ? (
              <span className="text-rose-300 font-semibold">
                EXHAUSTED ({evalBlockingExhaustion.model} until ~
                {formatExhaustedLocalTime(evalBlockingExhaustion.exhaustedUntilMs)})
              </span>
            ) : (
              <span
                className={
                  ablationOver80Percent ? 'text-amber-300 font-semibold' : 'text-emerald-300'
                }
              >
                Remaining ({model}): {evalRemainingBudget}/{evalDailyBudget} (est. this app only)
                {ablationOver80Percent ? ' (>80% of remaining)' : ''}
              </span>
            )}
          </div>
          {evalBlockingExhaustion && (
            <span className="text-[11px] text-rose-300">
              {formatDailyExhaustedMessage(evalBlockingExhaustion.exhaustedUntilMs)}
            </span>
          )}
        </div>

        {/* Navigation Tabs + Export Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => switchTab('benchmarks')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'benchmarks'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <BarChart3 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Benchmarks & Ablations ({workspace.evalRuns.length})</span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('rag_quality')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'rag_quality'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
              <span>RAG Retrieval Quality ({workspace.ragBenchmarkRuns.length})</span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('traces')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'traces'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Trace Waterfall & Compare ({workspace.traces.length})</span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('research_notes')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'research_notes'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Research Notes</span>
            </button>
            <button
              type="button"
              data-testid="tab-audit-feedback"
              onClick={() => switchTab('audit_feedback')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'audit_feedback'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Audit &amp; Feedback</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`font-mono text-[11px] mr-1 ${
                promptsVersion ? 'text-slate-400' : 'text-amber-300'
              }`}
            >
              Prompts: {promptsVersion || 'Required (select above)'} · Dataset:{' '}
              {workspace.alerts.length > 0
                ? `${uniqueCorpusInfo.uniquePool.length} unique scenarios (${workspace.alerts.length} queue alerts)`
                : `Built-in unique corpus (${uniqueCorpusInfo.uniquePool.length} scenarios)`}
            </span>
            <button
              type="button"
              onClick={() => exportPortfolioResults('markdown')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-sky-200 bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 rounded-lg whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export results</span>
            </button>
            <button
              type="button"
              disabled={workspace.evalRuns.length === 0}
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg disabled:opacity-40 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>CSV</span>
            </button>
            <button
              type="button"
              disabled={workspace.evalRuns.length === 0}
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg disabled:opacity-40 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>JSON</span>
            </button>
          </div>
        </div>

        {/* Saved Checkpoint Resume Banner */}
        {!isRunning && checkpoint && checkpoint.nextTaskIndex < checkpoint.tasks.length && (
          <div
            role="status"
            className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs"
          >
            <div className="space-y-0.5">
              <div className="text-emerald-200 font-medium">
                Saved Evaluation Checkpoint Available ({checkpoint.completedAlertAttempts}/
                {checkpoint.totalAlertAttempts} alert attempts · chunk {checkpoint.nextTaskIndex}/
                {checkpoint.tasks.length})
              </div>
              <div className="text-[11px] text-emerald-300/80 font-mono">
                Model: {checkpoint.model} · Prompts: {checkpoint.promptsVersion || 'missing'} ·{' '}
                {checkpoint.sampleAlerts.length} alerts × {checkpoint.repeatCount}x ·{' '}
                {checkpoint.architectures.join(', ')}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={requestResumeBenchmark}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg transition-colors whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Resume Benchmark (~{resumeEstimatedCalls} calls)</span>
              </button>
              <button
                type="button"
                onClick={handleDiscardCheckpoint}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Discard</span>
              </button>
            </div>
          </div>
        )}

        {/* Pre-Live-Phase Confirmation & >80% Remaining Budget Warning Banner */}
        {pendingEvalConfirm && (
          <div
            role="alert"
            data-testid="eval-live-confirm-banner"
            className={`p-3.5 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs border ${
              pendingEvalConfirm.overQuotaThreshold
                ? 'bg-orange-950/40 border-orange-500/50'
                : 'bg-sky-950/35 border-sky-500/45'
            }`}
          >
            <div
              className={`flex items-start gap-2 ${
                pendingEvalConfirm.overQuotaThreshold ? 'text-orange-100' : 'text-sky-100'
              }`}
            >
              <AlertTriangle
                className={`w-4 h-4 shrink-0 mt-0.5 ${
                  pendingEvalConfirm.overQuotaThreshold ? 'text-orange-400' : 'text-sky-400'
                }`}
                aria-hidden="true"
              />
              <div className="space-y-1">
                <div>
                  <strong
                    className={`font-semibold ${
                      pendingEvalConfirm.overQuotaThreshold ? 'text-orange-200' : 'text-sky-200'
                    }`}
                  >
                    {pendingEvalConfirm.overQuotaThreshold
                      ? 'Daily Quota Warning (>80% of Remaining Budget):'
                      : 'Confirm Live Evaluation Phase:'}
                  </strong>{' '}
                  Running <span className="font-semibold">{pendingEvalConfirm.title}</span> is
                  estimated to use{' '}
                  <span className="font-mono font-semibold">
                    ~{pendingEvalConfirm.estimatedCalls}
                  </span>{' '}
                  live Gemini calls out of{' '}
                  <span className="font-mono">
                    {evalRemainingBudget}/{evalDailyBudget}
                  </span>{' '}
                  remaining (~{pendingEvalConfirm.pctOfRemaining}%).
                </div>
                <div
                  data-testid="eval-live-confirm-prompt-version"
                  className="font-mono text-[11px] text-slate-200"
                >
                  Prompt Version: <strong>{pendingEvalConfirm.promptsVersion}</strong> · Pinned
                  Model: {pendingEvalConfirm.model}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setPendingEvalConfirm(null)}
                className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  const pending = pendingEvalConfirm;
                  setPendingEvalConfirm(null);
                  if (pending.kind === 'resume') {
                    handleResumeBenchmark();
                  } else {
                    void runBenchmark(pending.architectures, pending.overrideConfig);
                  }
                }}
                className={`px-3 py-1.5 text-xs font-semibold text-white rounded-md transition-colors ${
                  pendingEvalConfirm.overQuotaThreshold
                    ? 'bg-orange-600 hover:bg-orange-500'
                    : 'bg-sky-600 hover:bg-sky-500'
                }`}
              >
                {pendingEvalConfirm.overQuotaThreshold
                  ? 'Confirm & Run Anyway'
                  : 'Confirm & Start Live Run'}
              </button>
            </div>
          </div>
        )}

        {/* Live Progress, ETA & Errors */}
        {(isRunning || progressText || runError) && (
          <div className="space-y-2 pt-2">
            {progressText && (
              <div
                role="status"
                className="p-3 bg-[#0B1120] border border-sky-500/30 rounded-lg space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="text-sky-200 font-medium">{progressText}</span>
                  <div className="flex items-center gap-3 font-mono tabular-nums">
                    {etaText && (
                      <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                        <Clock className="w-3 h-3" aria-hidden="true" />
                        <span>{etaText}</span>
                      </span>
                    )}
                    <span className="text-sky-400">{progressPercent}%</span>
                  </div>
                </div>
                <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-sky-500 transition-all duration-300"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>
              </div>
            )}
            {runError && (
              <div
                role="alert"
                className="p-3 bg-rose-500/10 border border-rose-500/30 rounded-lg text-xs text-rose-300 flex items-center gap-2"
              >
                <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{runError}</span>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Active Sub-View */}
      {activeTab === 'rag_quality' && <RagQualityBenchmarkPanel embeddedInEvaluation />}

      {activeTab === 'traces' && (
        <TraceWaterfallPanel
          traces={workspace.traces}
          selectedTraceId={selectedTraceId}
          onSelectTrace={setSelectedTraceId}
        />
      )}

      {activeTab === 'research_notes' && (
        <ResearchNotesPanel evalRuns={workspace.evalRuns} traces={workspace.traces} />
      )}

      {activeTab === 'audit_feedback' && <AuditAndFeedbackPanel />}

      {activeTab === 'benchmarks' && (
        <>
          {workspace.evalRuns.length === 0 ? (
            <section className="bg-[#111827] border border-slate-800 rounded-xl p-10 text-center space-y-4">
              <div className="w-10 h-10 mx-auto rounded-lg bg-sky-500/10 border border-sky-500/25 flex items-center justify-center text-sky-400">
                <Activity className="w-5 h-5" aria-hidden="true" />
              </div>
              <div className="space-y-1">
                <h3 className="text-base font-semibold text-slate-100">
                  No evaluation benchmarks run yet
                </h3>
                <p className="text-xs text-slate-400 max-w-lg mx-auto">
                  Click <strong className="text-slate-200">Run 3-Way Ablation</strong> above to
                  benchmark Plain LLM (no tools), Single Agent (with tools), and the 5-Agent
                  System side-by-side on balanced ground-truth alerts using live Gemini inference.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  disabled={isRunning}
                  onClick={() => requestBenchmark(['plain_llm', 'single_agent', 'multi_agent'])}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    Run 3-Way Ablation ({effectiveSamplePreview} alerts, ~{ablationEstimatedCalls}{' '}
                    calls)
                  </span>
                </button>
                {workspace.traces.length > 0 && (
                  <button
                    type="button"
                    onClick={() => switchTab('traces')}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors"
                  >
                    <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Inspect {workspace.traces.length} Existing Traces</span>
                  </button>
                )}
              </div>
            </section>
          ) : (
            <div className="space-y-6">
              {/* 1. Ablation Comparison Table */}
              <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-100">
                        Architecture Ablation Comparison
                      </h3>
                      {latestByArch.some((r) => r.isRecordedDemo) && (
                        <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/35 text-[10px] font-semibold text-sky-300">
                          Recorded demo data
                        </span>
                      )}
                      {latestByArch.some((r) => r.isIllustrativeSample) && (
                        <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-[10px] font-semibold text-amber-200">
                          Illustrative sample
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400">
                      Latest benchmark run per architecture showing detection quality, latency
                      distribution, cost, throughput, and judge scores.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => switchTab('research_notes')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Open Research Notes</span>
                  </button>
                </div>

                {!comparisonFairness.isFair && (
                  <div
                    role="alert"
                    className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/40 text-xs text-amber-100 flex items-start gap-2"
                  >
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                    <div className="space-y-1">
                      <div className="font-semibold text-amber-200">
                        Cross-configuration conclusions blocked — latest architecture runs do not match on pinned model, prompt version, temperature, and exact alert IDs:
                      </div>
                      <ul className="list-disc pl-4 space-y-0.5 text-[11px] text-amber-200/90">
                        {comparisonFairness.reasons.map((reason) => (
                          <li key={reason}>{reason}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}

                {anyContextDependentInLatest && (
                  <div
                    role="note"
                    data-testid="ctx-2021-exclusion-notice"
                    className="p-3 rounded-lg bg-sky-500/10 border border-sky-500/35 text-xs text-sky-100 flex items-start gap-2"
                  >
                    <AlertTriangle className="w-4 h-4 text-sky-300 shrink-0 mt-0.5" aria-hidden="true" />
                    <div className="space-y-0.5">
                      <div className="font-semibold text-sky-200">
                        Context-Dependent Set Scope & Leakage Exclusion
                      </div>
                      <p className="text-[11px] text-sky-100/90">
                        The Context-Dependent Set is designed to test tool use (not a general detection benchmark) and is reported in a separate row group.{' '}
                        <span className="font-mono font-semibold text-amber-200">CTX-2021</span>{' '}
                        is flagged as{' '}
                        <span className="font-mono text-amber-200">
                          &ldquo;text leaks the answer (contains &apos;Simulation&apos;)&rdquo;
                        </span>{' '}
                        and is excluded from headline Context-Dependent metrics and per-evidence-source breakdowns (shown in the separate flagged row below).
                      </p>
                    </div>
                  </div>
                )}

                <div className="overflow-x-auto border border-slate-800 rounded-lg">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-3 py-2.5 font-medium">Configuration & Pinned Model</th>
                        <th className="px-3 py-2.5 font-medium text-right">Std Clean / Att.</th>
                        <th className="px-3 py-2.5 font-medium text-right">Unique Excl.</th>
                        <th className="px-3 py-2.5 font-medium text-right">Acc (c/t) [Wilson 95% CI]</th>
                        <th className="px-3 py-2.5 font-medium text-right">Prec · Rec · F1 (Susp+ / Susp-)</th>
                        <th className="px-3 py-2.5 font-medium text-right">Per-Alert Lat. (Incl./Excl., n)</th>
                        <th className="px-3 py-2.5 font-medium text-right">Per-Alert Tok & Cost (n)</th>
                        <th className="px-3 py-2.5 font-medium text-right">Judge (n)</th>
                        <th className="px-3 py-2.5 font-medium text-right">Re-run</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                      {latestByArch.map((run) => {
                        const m = run.metrics;
                        const stdM = m.standardCorpusMetrics;
                        const isPureContextOnly =
                          stdM !== undefined &&
                          stdM.count === 0 &&
                          ((m.contextDependentMetrics?.count ?? 0) > 0 ||
                            (m.leakedContextAlerts?.length ?? 0) > 0);
                        const stdCm = stdM && stdM.count > 0 ? stdM.confusionMatrix : m.confusionMatrix;
                        const cleanCount = isPureContextOnly
                          ? 0
                          : stdM && stdM.count > 0
                            ? stdM.count
                            : stdCm.tp + stdCm.fp + stdCm.tn + stdCm.fn > 0
                              ? stdCm.tp + stdCm.fp + stdCm.tn + stdCm.fn
                              : (run.cleanCount ?? run.alertCount);
                        const stdCorrect = stdM?.correctCount ?? stdCm.tp + stdCm.tn;
                        const totalAtt =
                          run.sampleComposition?.standardSummary?.total ??
                          (isPureContextOnly ? 0 : (run.totalAttemptedCount ?? run.alertCount));
                        const contamCount = run.contaminatedCount ?? 0;
                        const totalTok = m.totalInputTokens + m.totalOutputTokens;
                        const stdAcc =
                          stdM && stdM.count > 0 ? stdM.accuracy : m.accuracy;
                        const stdAccCi =
                          stdM?.accuracyCi95 ?? computeWilsonCi95(stdCorrect, cleanCount);
                        const stdPrec =
                          stdM && stdM.count > 0 ? stdM.precision : m.precision;
                        const stdRec =
                          stdM && stdM.count > 0 ? stdM.recall : m.recall;
                        const stdF1 =
                          stdM && stdM.count > 0 ? stdM.f1 : (m.metricsSuspiciousAsPositive?.f1 ?? m.f1);
                        const f1Neg = m.metricsSuspiciousAsNegative?.f1 ?? m.f1;
                        const suspCount = m.suspiciousCount ?? 0;
                        const p50Excl = m.p50LatencyExcludingRetriesMs ?? m.p50LatencyMs;
                        const p95Excl = m.p95LatencyExcludingRetriesMs ?? m.p95LatencyMs;
                        const avgExcl = m.avgLatencyExcludingRetriesMs ?? m.avgLatencyMs;
                        const retriedAlerts = m.retriedAlertsCount ?? 0;
                        const cleanPerfN = Math.max(
                          1,
                          run.cleanCount ??
                            (m.confusionMatrix.tp +
                              m.confusionMatrix.fp +
                              m.confusionMatrix.tn +
                              m.confusionMatrix.fn ||
                              run.alertCount),
                        );
                        const cleanInTok = m.cleanInputTokens ?? m.totalInputTokens;
                        const cleanOutTok = m.cleanOutputTokens ?? m.totalOutputTokens;
                        const runScenarioRecalc = recalculateEvalRunCostReadOnly(
                          run,
                          run.modelUsed ?? run.config.model,
                          pricingScenario,
                        );
                        const cleanCost =
                          runScenarioRecalc.recalculatedCleanCostUsd ??
                          m.cleanCostUsd ??
                          m.totalCostUsd;
                        const perAlertInTok =
                          m.cleanInputTokensPerAlert ?? Math.round(cleanInTok / cleanPerfN);
                        const perAlertOutTok =
                          m.cleanOutputTokensPerAlert ?? Math.round(cleanOutTok / cleanPerfN);
                        const perAlertCost =
                          runScenarioRecalc.recalculatedCleanPerAlertUsd ??
                          m.cleanCostPerAlertUsd ??
                          Number((cleanCost / cleanPerfN).toFixed(7));
                        const contamCost =
                          runScenarioRecalc.recalculatedContaminatedCostUsd ??
                          m.contaminatedCostUsd ??
                          0;
                        const judgeCost =
                          runScenarioRecalc.recalculatedJudgeCostUsd ??
                          run.judgeCostUsd ??
                          m.costAssumptions?.judgeCostUsd ??
                          0;
                        const activeScenarioLabel = runScenarioRecalc.scenarioLabel;
                        const judgeAvg = m.judgeScores
                          ? (
                              (m.judgeScores.evidenceSupport +
                                m.judgeScores.completeness +
                                m.judgeScores.clarity) /
                              3
                            ).toFixed(2)
                          : '—';
                        const consistencyEsc = getRunConsistencyEscalations(run);
                        const realFallbacks =
                          run.fallbackCount ??
                          (run.fallbackModelCount ?? 0) + (run.deterministicFallbackCount ?? 0);
                        return (
                          <tr
                            key={run.id}
                            className={`hover:bg-slate-900/60 ${
                              inspectedRun?.id === run.id ? 'bg-sky-500/5' : ''
                            }`}
                          >
                            <td className="px-3 py-2.5 font-sans">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-medium text-slate-100">
                                  {ARCHITECTURE_LABELS[run.config.architecture]}
                                </span>
                                {(run.datasetSplit === 'held-out' ||
                                  run.config.samplePreset === 'held_out') && (
                                  <span
                                    data-testid={`held-out-badge-${run.id}`}
                                    className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-violet-500/15 border-violet-500/40 text-violet-300"
                                  >
                                    held-out
                                  </span>
                                )}
                                {run.isRecordedDemo ? (
                                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-sky-500/15 border-sky-500/35 text-sky-300">
                                    Recorded demo data
                                  </span>
                                ) : run.isIllustrativeSample ||
                                  run.executionOrigin === 'illustrative_sample' ? (
                                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-amber-500/15 border-amber-500/35 text-amber-200">
                                    Illustrative sample
                                  </span>
                                ) : (
                                  run.executionOrigin && (
                                    <span
                                      className={`px-1.5 py-0.5 text-[10px] font-mono rounded border ${
                                        run.executionOrigin === 'live_gemini'
                                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                          : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                      }`}
                                    >
                                      {run.executionOrigin === 'live_gemini'
                                        ? 'Live Gemini'
                                        : contamCount > 0
                                          ? `Mixed Fallback (${contamCount} contam. excl.)`
                                          : `Mixed Fallback (${realFallbacks})`}
                                    </span>
                                  )
                                )}
                                {consistencyEsc > 0 && (
                                  <span
                                    data-testid={`consistency-escalations-badge-${run.id}`}
                                    title="Live multi-agent disagreements escalated by Consistency Checker (not a fallback or contamination)"
                                    className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-sky-500/10 border-sky-500/30 text-sky-300"
                                  >
                                    {consistencyEsc} consistency escalation{consistencyEsc === 1 ? '' : 's'}
                                  </span>
                                )}
                                {run.usedFallbackModel && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-amber-500/15 border-amber-500/35 text-amber-300">
                                    fallback model ({run.modelUsed ?? 'unknown'})
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] font-mono text-slate-400">
                                Recorded: {run.modelUsed ?? run.config.model} · Pinned: {run.config.model} ·{' '}
                                {run.config.promptsVersion ?? 'unspecified'} · T={run.config.temperature ?? 0} ·{' '}
                                {(m.consistencyRate * 100).toFixed(0)}% ({run.config.repeatCount}x) ·{' '}
                                {totalTok.toLocaleString()} tok · Fallbacks: {realFallbacks} · Cons. Esc.: {consistencyEsc}
                              </div>
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              {cleanCount}/{totalAtt}
                            </td>
                            <td className="px-3 py-2.5 text-right whitespace-nowrap">
                              <span
                                className={
                                  contamCount > 0 ? 'text-amber-300 font-semibold' : 'text-slate-400'
                                }
                              >
                                {contamCount} unique
                              </span>
                            </td>
                            <td className="px-3 py-2.5 text-right whitespace-nowrap">
                              {isPureContextOnly ? (
                                <span className="text-slate-500">— (see group below)</span>
                              ) : (
                                <>
                                  <div className="text-slate-100 font-semibold">
                                    {formatPctWithCount(stdCorrect, cleanCount, stdAcc)}
                                  </div>
                                  <div className="text-[10px] text-slate-400">
                                    95% CI [{(stdAccCi.lower * 100).toFixed(1)}%,{' '}
                                    {(stdAccCi.upper * 100).toFixed(1)}%]
                                  </div>
                                </>
                              )}
                            </td>
                            <td className="px-3 py-2.5 text-right whitespace-nowrap">
                              {isPureContextOnly ? (
                                <span className="text-slate-500">—</span>
                              ) : (
                                <>
                                  <div className="text-slate-200">
                                    P {formatPctWithCount(stdCm.tp, stdCm.tp + stdCm.fp, stdPrec)} · R{' '}
                                    {formatPctWithCount(stdCm.tp, stdCm.tp + stdCm.fn, stdRec)}
                                  </div>
                                  <div className="text-[10px] text-emerald-400 font-semibold">
                                    F1 {(stdF1 * 100).toFixed(1)}% (n={cleanCount})
                                    {!(stdM && stdM.count > 0 && (m.contextDependentMetrics?.count ?? 0) > 0)
                                      ? ` / ${(f1Neg * 100).toFixed(1)}%`
                                      : ''}{' '}
                                    · Susp: {suspCount}
                                  </div>
                                </>
                              )}
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              <div>
                                Avg {m.avgLatencyMs} / {avgExcl}ms (n={run.cleanCount ?? cleanPerfN})
                              </div>
                              <div className="text-[10px] text-slate-400">
                                p50/p95 Incl {m.p50LatencyMs}/{m.p95LatencyMs} · Excl {p50Excl}/
                                {p95Excl}ms · {retriedAlerts} retried
                              </div>
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              <div>
                                {runScenarioRecalc.pricingStatus === 'unverified'
                                  ? `unverified (${perAlertInTok}/${perAlertOutTok}t · n=${run.cleanCount ?? cleanPerfN})`
                                  : `$${perAlertCost.toFixed(5)}/alert (${perAlertInTok}/${perAlertOutTok}t · n=${run.cleanCount ?? cleanPerfN})`}
                              </div>
                              <div className="text-[10px] text-slate-400">
                                {runScenarioRecalc.pricingStatus === 'unverified'
                                  ? `No ${runScenarioRecalc.targetPricingModel} rates invented`
                                  : `${activeScenarioLabel} · Batch $${cleanCost.toFixed(4)} clean · $${contamCost.toFixed(4)} contam${judgeCost > 0 ? ` · Judge $${judgeCost.toFixed(5)}` : ''}`}
                              </div>
                              {runScenarioRecalc.pricingStatus !== 'unverified' && (
                                <div className="text-[10px] text-slate-500">
                                  {THINKING_TOKENS_LOWER_BOUND_LABEL} · free-tier $0
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 text-right text-amber-300 whitespace-nowrap">
                              {m.judgeScores
                                ? `${judgeAvg}/5 (n=${run.judgeSampleCount ?? 0})`
                                : run.config.enableJudge
                                  ? `Unavailable (n=${run.judgeSampleCount ?? 0})`
                                  : 'Disabled (OFF)'}
                            </td>
                            <td className="px-3 py-2.5 text-right">
                              <button
                                type="button"
                                disabled={isRunning}
                                onClick={() =>
                                  requestBenchmark([run.config.architecture], {
                                    ...run.config,
                                    samplePreset: run.config.samplePreset ?? 'standard',
                                    alertCount: run.alertCount,
                                  })
                                }
                                title="Repeat this exact benchmark configuration"
                                className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-sans text-slate-300 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded disabled:opacity-40"
                              >
                                <RotateCcw className="w-3 h-3" aria-hidden="true" />
                                <span>Repeat</span>
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                    {latestByArch.some(
                      (r) =>
                        (r.metrics.contextDependentMetrics?.count ?? 0) > 0 ||
                        (r.metrics.leakedContextAlerts?.length ?? 0) > 0,
                    ) && (
                      <tbody
                        data-testid="context-dependent-ablation-group"
                        className="divide-y divide-slate-800/70 bg-sky-950/15 font-mono tabular-nums border-t-2 border-sky-500/40"
                      >
                        <tr className="bg-sky-950/40">
                          <th
                            colSpan={9}
                            className="px-3 py-2 text-left font-sans text-[11px] font-semibold text-sky-200"
                          >
                            Context-Dependent Tool-Use Set (Separate Row Group · Designed to test tool use, NOT a general detection benchmark · CTX-2021 excluded)
                          </th>
                        </tr>
                        {latestByArch.map((run) => {
                          const cd = run.metrics.contextDependentMetrics;
                          if (!cd || cd.count === 0) return null;
                          const cm = cd.confusionMatrix;
                          const correctCount = cd.correctCount ?? cm.tp + cm.tn;
                          const accCi =
                            cd.accuracyCi95 ?? computeWilsonCi95(correctCount, cd.count);
                          const tc = run.metrics.toolComplianceSummary;
                          const rawCtxTotal =
                            run.metrics.contextDependentRawCount ??
                            run.sampleComposition?.contextDependentSummary?.total ??
                            cd.count;
                          const cleanPerfN = Math.max(1, run.cleanCount ?? run.alertCount);
                          const cdRecalc = recalculateEvalRunCostReadOnly(
                            run,
                            run.modelUsed ?? run.config.model,
                            pricingScenario,
                          );
                          const cleanCost =
                            cdRecalc.recalculatedCleanCostUsd ??
                            run.metrics.cleanCostUsd ??
                            run.metrics.totalCostUsd;
                          const perAlertCost =
                            cdRecalc.recalculatedCleanPerAlertUsd ??
                            run.metrics.cleanCostPerAlertUsd ??
                            Number((cleanCost / cleanPerfN).toFixed(7));
                          return (
                            <tr key={`${run.id}_ctx_group`} className="hover:bg-slate-900/60">
                              <td className="px-3 py-2 font-sans text-slate-100">
                                <span className="font-medium">
                                  {ARCHITECTURE_LABELS[run.config.architecture]}
                                </span>
                                <span className="ml-2 px-1.5 py-0.5 text-[10px] font-mono rounded border bg-sky-500/10 border-sky-500/30 text-sky-300">
                                  Context-Dependent Set
                                </span>
                                {(run.metrics.leakedContextAlerts?.length ?? 0) > 0 && (
                                  <span className="ml-1.5 px-1.5 py-0.5 text-[10px] font-mono rounded border bg-amber-500/10 border-amber-500/30 text-amber-300">
                                    CTX-2021 excl.
                                  </span>
                                )}
                                {getRunConsistencyEscalations(run) > 0 && (
                                  <span className="ml-1.5 px-1.5 py-0.5 text-[10px] font-mono rounded border bg-sky-500/10 border-sky-500/30 text-sky-300">
                                    {getRunConsistencyEscalations(run)} cons. esc.
                                  </span>
                                )}
                              </td>
                              <td className="px-3 py-2 text-right text-slate-200 whitespace-nowrap">
                                {cd.count}/{rawCtxTotal}
                              </td>
                              <td className="px-3 py-2 text-right text-slate-400 whitespace-nowrap">
                                TP={cm.tp} FP={cm.fp} TN={cm.tn} FN={cm.fn}
                              </td>
                              <td className="px-3 py-2 text-right whitespace-nowrap">
                                <div className="text-slate-100 font-semibold">
                                  {formatPctWithCount(correctCount, cd.count, cd.accuracy)}
                                </div>
                                <div className="text-[10px] text-slate-400">
                                  95% CI [{(accCi.lower * 100).toFixed(1)}%,{' '}
                                  {(accCi.upper * 100).toFixed(1)}%]
                                </div>
                              </td>
                              <td className="px-3 py-2 text-right whitespace-nowrap">
                                <div className="text-slate-200">
                                  P {formatPctWithCount(cm.tp, cm.tp + cm.fp, cd.precision)} · R{' '}
                                  {formatPctWithCount(cm.tp, cm.tp + cm.fn, cd.recall)}
                                </div>
                                <div className="text-[10px] text-sky-300 font-semibold">
                                  F1 {(cd.f1 * 100).toFixed(1)}% (n={cd.count})
                                </div>
                              </td>
                              <td className="px-3 py-2 text-right text-slate-300 whitespace-nowrap">
                                <div>
                                  avg {run.metrics.avgLatencyMs}ms (n={run.cleanCount ?? cleanPerfN})
                                </div>
                                <div className="text-[10px] text-slate-400">
                                  {tc
                                    ? `Compliance ${formatPctWithCount(tc.called, tc.evaluatedCount, tc.complianceRate)}`
                                    : 'No tool trace'}
                                </div>
                              </td>
                              <td className="px-3 py-2 text-right text-slate-300 whitespace-nowrap">
                                {cdRecalc.pricingStatus === 'unverified' ? (
                                  <span>unverified</span>
                                ) : (
                                  <>
                                    <div>
                                      ${perAlertCost.toFixed(5)}/alert (n={run.cleanCount ?? cleanPerfN})
                                    </div>
                                    <div className="text-[10px] text-slate-400">
                                      {cdRecalc.scenarioLabel}
                                    </div>
                                    <div className="text-[10px] text-slate-500">
                                      {THINKING_TOKENS_LOWER_BOUND_LABEL} · free-tier $0
                                    </div>
                                  </>
                                )}
                              </td>
                              <td className="px-3 py-2 text-right text-slate-400 whitespace-nowrap">
                                {tc ? `Poor ${tc.calledPoorQuery} · Skip ${tc.skipped}` : '—'}
                              </td>
                              <td className="px-3 py-2 text-right text-slate-500 whitespace-nowrap">
                                Separate group
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    )}
                  </table>
                </div>

                <p className="text-[11px] text-slate-400 italic">
                  {SMALL_SUBSET_SIGNIFICANCE_NOTE}
                </p>

                {/* Separate Flagged Row for Excluded Leaky Context Alerts (e.g., CTX-2021) */}
                {leakedContextRows.length > 0 && (
                  <div
                    data-testid="leaked-context-separate-row"
                    className="space-y-2 pt-1"
                  >
                    <h4 className="text-xs font-semibold text-amber-200 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
                      <span>
                        Flagged Context-Dependent Alert Excluded from Headline & Per-Source Metrics (Separate Row)
                      </span>
                    </h4>
                    <div className="overflow-x-auto border border-amber-500/35 rounded-lg bg-amber-950/15">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="px-3 py-2 font-medium">Configuration</th>
                            <th className="px-3 py-2 font-medium">Alert ID</th>
                            <th className="px-3 py-2 font-medium">Flag Reason</th>
                            <th className="px-3 py-2 font-medium">Evidence Source</th>
                            <th className="px-3 py-2 font-medium">Truth → Verdict</th>
                            <th className="px-3 py-2 font-medium">Tool Compliance</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                          {leakedContextRows.map(({ run, item }) => (
                            <tr key={`${run.id}_${item.alertId}`} className="hover:bg-slate-900/50">
                              <td className="px-3 py-2 font-sans text-slate-200">
                                {ARCHITECTURE_LABELS[run.config.architecture]}
                              </td>
                              <td className="px-3 py-2 text-amber-200 font-semibold whitespace-nowrap">
                                {item.alertId}
                                {item.templateId ? ` (${item.templateId})` : ''}
                              </td>
                              <td className="px-3 py-2 font-sans text-amber-200">
                                {item.reason}
                              </td>
                              <td className="px-3 py-2 font-sans text-slate-300">
                                {item.decidingEvidenceSource
                                  ? EVIDENCE_SOURCE_LABELS[item.decidingEvidenceSource]
                                  : '—'}
                              </td>
                              <td className="px-3 py-2 text-slate-200 whitespace-nowrap">
                                {item.groundTruth} → {item.predictedVerdict}{' '}
                                <span className="text-slate-400">
                                  ({item.correct ? '1/1' : '0/1'})
                                </span>
                              </td>
                              <td className="px-3 py-2 text-slate-300 whitespace-nowrap">
                                {item.toolComplianceStatus ?? '—'}
                                {item.expectedTools?.length
                                  ? ` (expected: ${item.expectedTools.join(' / ')})`
                                  : ''}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Matched Alert-ID Cross-Configuration Comparison */}
                {matchedCohort && (
                  <div
                    data-testid="matched-cohort-comparison"
                    className="space-y-2 pt-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-xs font-semibold text-slate-200">
                        Matched Alert-ID Cross-Configuration Comparison (Identical Alert IDs Only)
                      </h4>
                      <span className="text-[11px] font-mono text-slate-400">
                        {matchedCohort.hasOutcomesForAllRuns
                          ? `Shared clean non-leaked alerts: n=${matchedCohort.matchedAlertIds.length} (Std n=${matchedCohort.matchedStandardIds.length}, Ctx n=${matchedCohort.matchedContextIds.length})`
                          : 'Per-alert outcomes missing for one or more runs'}
                      </span>
                    </div>

                    {matchedCohort.hasOutcomesForAllRuns &&
                    matchedCohort.matchedAlertIds.length > 0 ? (
                      <>
                        <div className="overflow-x-auto border border-slate-800 rounded-lg">
                          <table className="w-full text-xs text-left">
                            <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                              <tr>
                                <th className="px-3 py-2 font-medium">Configuration</th>
                                <th className="px-3 py-2 font-medium text-right">Matched (n)</th>
                                <th className="px-3 py-2 font-medium text-right">
                                  Overall Acc (c/t) [95% CI]
                                </th>
                                <th className="px-3 py-2 font-medium text-right">Overall F1</th>
                                {matchedCohort.matchedStandardIds.length > 0 && (
                                  <th className="px-3 py-2 font-medium text-right">
                                    Std Acc (c/t) [95% CI]
                                  </th>
                                )}
                                {matchedCohort.matchedContextIds.length > 0 && (
                                  <th className="px-3 py-2 font-medium text-right">
                                    Ctx Acc (c/t) [95% CI]
                                  </th>
                                )}
                                <th className="px-3 py-2 font-medium text-right">
                                  Per-Alert Lat. Incl./Excl. (n)
                                </th>
                                <th className="px-3 py-2 font-medium text-right">
                                  Per-Alert Tok & Cost (n)
                                </th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                              {matchedCohort.rows.map((row) => (
                                <tr key={`matched_${row.runId}`} className="hover:bg-slate-900/50">
                                  <td className="px-3 py-2 font-sans text-slate-200">
                                    {ARCHITECTURE_LABELS[row.architecture]}
                                    <span className="block text-[10px] font-mono text-slate-400">
                                      {row.model}
                                    </span>
                                  </td>
                                  <td className="px-3 py-2 text-right text-slate-300">
                                    {row.matchedTotalCount}
                                  </td>
                                  <td className="px-3 py-2 text-right text-slate-100 whitespace-nowrap">
                                    {formatAccuracyWithCountAndCi(
                                      row.correctCount,
                                      row.matchedTotalCount,
                                      row.accuracyCi95,
                                      row.accuracy,
                                    )}
                                  </td>
                                  <td className="px-3 py-2 text-right text-emerald-400 font-semibold whitespace-nowrap">
                                    {(row.f1 * 100).toFixed(1)}% (n={row.matchedTotalCount})
                                  </td>
                                  {matchedCohort.matchedStandardIds.length > 0 && (
                                    <td className="px-3 py-2 text-right text-slate-200 whitespace-nowrap">
                                      {formatAccuracyWithCountAndCi(
                                        row.standardCorrectCount,
                                        row.matchedStandardCount,
                                        row.standardAccuracyCi95,
                                        row.standardAccuracy,
                                      )}
                                    </td>
                                  )}
                                  {matchedCohort.matchedContextIds.length > 0 && (
                                    <td className="px-3 py-2 text-right text-sky-300 whitespace-nowrap">
                                      {formatAccuracyWithCountAndCi(
                                        row.contextCorrectCount,
                                        row.matchedContextCount,
                                        row.contextAccuracyCi95,
                                        row.contextAccuracy,
                                      )}
                                    </td>
                                  )}
                                  <td className="px-3 py-2 text-right text-slate-300 whitespace-nowrap">
                                    {row.avgLatencyMs} / {row.avgLatencyExcludingRetriesMs}ms (n=
                                    {row.matchedTotalCount})
                                  </td>
                                  <td className="px-3 py-2 text-right text-slate-300 whitespace-nowrap">
                                    {(() => {
                                      const matchedCfg = getModelPricingConfig(row.model, pricingScenario);
                                      const scenarioPerAlert = calculateCostForPricingScenario(
                                        row.cleanInputTokensPerAlert,
                                        row.cleanOutputTokensPerAlert,
                                        row.model,
                                        pricingScenario,
                                      );
                                      return scenarioPerAlert !== null ? (
                                        <>
                                          <div>
                                            {row.cleanInputTokensPerAlert}/{row.cleanOutputTokensPerAlert}t · $
                                            {scenarioPerAlert.toFixed(5)} (n={row.matchedTotalCount})
                                          </div>
                                          <div className="text-[10px] text-slate-400">
                                            {matchedCfg.scenarioLabel} · {THINKING_TOKENS_LOWER_BOUND_LABEL}
                                          </div>
                                        </>
                                      ) : (
                                        <span>
                                          {row.cleanInputTokensPerAlert}/{row.cleanOutputTokensPerAlert}t · unverified
                                        </span>
                                      );
                                    })()}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                        <p className="text-[11px] text-slate-400 italic">
                          {SMALL_SUBSET_SIGNIFICANCE_NOTE}
                        </p>
                      </>
                    ) : (
                      <p className="text-[11px] text-amber-300/90 bg-amber-500/5 border border-amber-500/25 rounded-lg px-3 py-2">
                        {matchedCohort.hasOutcomesForAllRuns
                          ? '0 shared clean non-leaked alert IDs overlap across all compared runs; run configurations on the same preset to compare identical alerts.'
                          : 'One or more legacy runs lack per-alert outcome IDs; re-run to enable matched-ID cohort comparisons.'}
                      </p>
                    )}
                  </div>
                )}

                {/* Context-Dependent Breakdown by Evidence Source & Tool-Use Compliance */}
                {latestByArch.some(
                  (r) =>
                    r.metrics.contextByEvidenceSource &&
                    Object.keys(r.metrics.contextByEvidenceSource).length > 0,
                ) && (
                  <div
                    data-testid="context-source-compliance-table"
                    className="space-y-2 pt-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-xs font-semibold text-slate-200">
                        Context-Dependent Breakdown by Evidence Source & Tool-Use Compliance (CTX-2021 Excluded)
                      </h4>
                      <span className="text-[11px] text-slate-400">
                        Expected tool derived from evidence source (kept out of prompts)
                      </span>
                    </div>
                    <div className="overflow-x-auto border border-slate-800 rounded-lg">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="px-3 py-2 font-medium">Configuration</th>
                            <th className="px-3 py-2 font-medium">Evidence Source</th>
                            <th className="px-3 py-2 font-medium text-right">Clean (n)</th>
                            <th className="px-3 py-2 font-medium text-right">
                              Acc (c/t) [Wilson 95% CI]
                            </th>
                            <th className="px-3 py-2 font-medium text-right">Prec · Rec · F1</th>
                            <th className="px-3 py-2 font-medium">Expected Tool(s)</th>
                            <th className="px-3 py-2 font-medium text-right">Called (c/t)</th>
                            <th className="px-3 py-2 font-medium text-right">Poor Query</th>
                            <th className="px-3 py-2 font-medium text-right">Skipped</th>
                            <th className="px-3 py-2 font-medium text-right">Compliance Rate</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                          {latestByArch.flatMap((run) => {
                            const bySource = run.metrics.contextByEvidenceSource;
                            if (!bySource) return [];
                            const orderedSources: DecidingEvidenceSource[] = [
                              'knowledge_base',
                              'threat_intel_or_case_history',
                              'allowlist_context',
                            ];
                            return orderedSources.map((source) => {
                              const sm = bySource[source];
                              if (!sm || sm.count === 0) return null;
                              const cm = sm.confusionMatrix;
                              const correctCount = sm.correctCount ?? cm.tp + cm.tn;
                              const tc = sm.toolCompliance;
                              const expectedTools = getExpectedToolsForEvidenceSource(source);
                              return (
                                <tr
                                  key={`${run.id}_${source}`}
                                  className="hover:bg-slate-900/50"
                                >
                                  <td className="px-3 py-1.5 font-sans text-slate-200">
                                    {ARCHITECTURE_LABELS[run.config.architecture]}
                                  </td>
                                  <td className="px-3 py-1.5 font-sans text-sky-200">
                                    {EVIDENCE_SOURCE_LABELS[source]}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-300">
                                    {sm.count}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-100 whitespace-nowrap">
                                    {formatAccuracyWithCountAndCi(
                                      correctCount,
                                      sm.count,
                                      sm.accuracyCi95,
                                      sm.accuracy,
                                    )}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    P {formatPctWithCount(cm.tp, cm.tp + cm.fp, sm.precision)} · R{' '}
                                    {formatPctWithCount(cm.tp, cm.tp + cm.fn, sm.recall)} · F1{' '}
                                    {(sm.f1 * 100).toFixed(1)}%
                                  </td>
                                  <td className="px-3 py-1.5 text-[11px] text-slate-400">
                                    {expectedTools.join(' / ')}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-emerald-300">
                                    {tc ? `${tc.called}/${tc.evaluatedCount}` : '—'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-amber-300">
                                    {tc ? `${tc.calledPoorQuery}/${tc.evaluatedCount}` : '—'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-rose-300">
                                    {tc ? `${tc.skipped}/${tc.evaluatedCount}` : '—'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right font-semibold text-sky-300 whitespace-nowrap">
                                    {tc
                                      ? formatPctWithCount(
                                          tc.called,
                                          tc.evaluatedCount,
                                          tc.complianceRate,
                                        )
                                      : '—'}
                                  </td>
                                </tr>
                              );
                            });
                          })}
                        </tbody>
                      </table>
                    </div>
                    <p className="text-[11px] text-slate-400 italic">
                      {SMALL_SUBSET_SIGNIFICANCE_NOTE}
                    </p>
                  </div>
                )}

                {(() => {
                  const refCost = latestByArch[0]?.metrics.costAssumptions;
                  const refModel = refCost?.pricingModel ?? latestByArch[0]?.config.model ?? GEMINI_MODELS.generation;
                  const refCfg = getModelPricingConfig(refModel, pricingScenario);
                  const isUnverified = refCfg.status === 'unverified';
                  const inPrice = refCfg.inputCostPerMillion ?? DEFAULT_GEMINI_FLASH_PRICING.inputCostPerMillion;
                  const outPrice = refCfg.outputCostPerMillion ?? DEFAULT_GEMINI_FLASH_PRICING.outputCostPerMillion;
                  const lastVer = refCfg.lastVerified;
                  return (
                    <p className="text-[11px] font-mono text-slate-400">
                      {isUnverified
                        ? `Pricing (${refModel}): unverified (lastVerified: ${lastVer}, no rates invented)`
                        : `Active pricing scenario (${refModel}): ${refCfg.scenarioLabel} — $${Number(inPrice).toFixed(2)}/1M input, $${Number(outPrice).toFixed(2)}/1M output (${refCfg.tierNote}; lastVerified: ${lastVer}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}). ${FREE_TIER_SPEND_DISCLOSURE}`}
                      {' · '}clean vs. contaminated execution tracked separately; failed retry HTTP calls (no SDK usage returned), Judge calls (separate column), and RAG embeddings excluded.
                    </p>
                  );
                })()}

                {/* Performance Breakdown by Difficulty (Clean Non-Contaminated Runs) */}
                {latestByArch.some((r) => Boolean(r.metrics.byDifficulty)) && (
                  <div className="space-y-2 pt-2">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-semibold text-slate-200">
                        Performance by Difficulty Tier (Clean Non-Contaminated Outcomes)
                      </h4>
                      <span className="text-[11px] text-slate-400">
                        Standard Corpus (Easy / Medium / Hard) + Separate Context-Dependent Row Group (CTX-2021 Excluded)
                      </span>
                    </div>
                    <div className="overflow-x-auto border border-slate-800 rounded-lg">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="px-3 py-2 font-medium">Configuration</th>
                            <th className="px-3 py-2 font-medium">Difficulty</th>
                            <th className="px-3 py-2 font-medium text-right">Clean (n)</th>
                            <th className="px-3 py-2 font-medium text-right">
                              Acc (c/t) [Wilson 95% CI]
                            </th>
                            <th className="px-3 py-2 font-medium text-right">Precision (tp/pred+)</th>
                            <th className="px-3 py-2 font-medium text-right">Recall (tp/actual+)</th>
                            <th className="px-3 py-2 font-medium text-right">F1</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                          {latestByArch.flatMap((run) => {
                            const byDiff = run.metrics.byDifficulty;
                            if (!byDiff) return [];
                            return (['easy', 'medium', 'hard'] as const).map((tier) => {
                              const d = byDiff[tier];
                              const cm = d.confusionMatrix;
                              const correctCount = d.correctCount ?? cm.tp + cm.tn;
                              return (
                                <tr key={`${run.id}_${tier}`} className="hover:bg-slate-900/50">
                                  <td className="px-3 py-1.5 font-sans text-slate-200">
                                    {ARCHITECTURE_LABELS[run.config.architecture]}
                                  </td>
                                  <td className="px-3 py-1.5">
                                    <span
                                      className={`px-1.5 py-0.5 text-[10px] rounded border uppercase ${
                                        tier === 'hard'
                                          ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                                          : tier === 'medium'
                                            ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                            : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                      }`}
                                    >
                                      {tier}
                                    </span>
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-300">{d.count}</td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    {d.count > 0
                                      ? formatAccuracyWithCountAndCi(
                                          correctCount,
                                          d.count,
                                          d.accuracyCi95,
                                          d.accuracy,
                                        )
                                      : '— (0/0)'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    {d.count > 0
                                      ? formatPctWithCount(cm.tp, cm.tp + cm.fp, d.precision)
                                      : '— (0/0)'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    {d.count > 0
                                      ? formatPctWithCount(cm.tp, cm.tp + cm.fn, d.recall)
                                      : '— (0/0)'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-emerald-400 font-semibold whitespace-nowrap">
                                    {d.count > 0 ? `${(d.f1 * 100).toFixed(1)}% (n=${d.count})` : '—'}
                                  </td>
                                </tr>
                              );
                            });
                          })}
                        </tbody>
                        {latestByArch.some(
                          (r) => (r.metrics.byDifficulty?.['context-dependent']?.count ?? 0) > 0,
                        ) && (
                          <tbody
                            data-testid="context-dependent-difficulty-group"
                            className="divide-y divide-slate-800/70 bg-sky-950/15 font-mono tabular-nums border-t-2 border-sky-500/40"
                          >
                            <tr className="bg-sky-950/40">
                              <th
                                colSpan={7}
                                className="px-3 py-2 text-left font-sans text-[11px] font-semibold text-sky-200"
                              >
                                Context-Dependent Set Row Group (Designed to test tool use — not a general detection benchmark · CTX-2021 excluded)
                              </th>
                            </tr>
                            {latestByArch.map((run) => {
                              const d = run.metrics.byDifficulty?.['context-dependent'];
                              if (!d || d.count === 0) return null;
                              const cm = d.confusionMatrix;
                              const correctCount = d.correctCount ?? cm.tp + cm.tn;
                              return (
                                <tr
                                  key={`${run.id}_context_dependent`}
                                  className="hover:bg-slate-900/50"
                                >
                                  <td className="px-3 py-1.5 font-sans text-slate-200">
                                    {ARCHITECTURE_LABELS[run.config.architecture]}
                                  </td>
                                  <td className="px-3 py-1.5">
                                    <span className="px-1.5 py-0.5 text-[10px] rounded border uppercase bg-sky-500/15 border-sky-500/35 text-sky-300">
                                      context-dependent
                                    </span>
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-300">{d.count}</td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    {formatAccuracyWithCountAndCi(
                                      correctCount,
                                      d.count,
                                      d.accuracyCi95,
                                      d.accuracy,
                                    )}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    {formatPctWithCount(cm.tp, cm.tp + cm.fp, d.precision)}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200 whitespace-nowrap">
                                    {formatPctWithCount(cm.tp, cm.tp + cm.fn, d.recall)}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-sky-300 font-semibold whitespace-nowrap">
                                    {(d.f1 * 100).toFixed(1)}% (n={d.count})
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        )}
                      </table>
                    </div>
                    <p className="text-[11px] text-slate-400 italic">
                      {SMALL_SUBSET_SIGNIFICANCE_NOTE}
                    </p>
                  </div>
                )}
              </section>

              {/* 2. Side-by-Side Visual Charts */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Quality Chart */}
                <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Detection Quality Comparison (%)
                    </h3>
                    <span className="text-[11px] text-slate-400">
                      Accuracy · Precision · Recall · F1
                    </span>
                  </div>
                  <div className="space-y-4">
                    {latestByArch.map((run) => {
                      const style = ARCH_COLORS[run.config.architecture];
                      const bars = [
                        { label: 'Accuracy', val: run.metrics.accuracy },
                        { label: 'Precision', val: run.metrics.precision },
                        { label: 'Recall', val: run.metrics.recall },
                        { label: 'F1 Score', val: run.metrics.f1 },
                      ];
                      return (
                        <div
                          key={run.id}
                          className="p-3 bg-[#0B1120] border border-slate-800 rounded-lg space-y-2"
                        >
                          <div className="flex items-center justify-between text-xs">
                            <span className={`font-semibold ${style.text}`}>
                              {ARCHITECTURE_LABELS[run.config.architecture]}
                            </span>
                            <span className="font-mono tabular-nums text-slate-300">
                              F1 {(run.metrics.f1 * 100).toFixed(1)}%
                            </span>
                          </div>
                          <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
                            {bars.map((b) => (
                              <div key={b.label} className="space-y-0.5">
                                <div className="flex justify-between text-[11px] text-slate-400 font-mono tabular-nums">
                                  <span className="font-sans">{b.label}</span>
                                  <span className="text-slate-200">{(b.val * 100).toFixed(0)}%</span>
                                </div>
                                <div className="h-1.5 bg-slate-800 rounded overflow-hidden">
                                  <div
                                    className={`h-full ${style.bar}`}
                                    style={{ width: `${Math.round(b.val * 100)}%` }}
                                  />
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>

                {/* Latency, Throughput & Cost Chart */}
                <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Latency & Cost Trade-off
                    </h3>
                    <span className="text-[11px] text-slate-400">
                      Avg / p95 ms · Batch USD · Throughput
                    </span>
                  </div>
                  <div className="space-y-4">
                    {latestByArch.map((run) => {
                      const style = ARCH_COLORS[run.config.architecture];
                      const avgPct = Math.max(
                        4,
                        Math.round((run.metrics.avgLatencyMs / maxLatencyChartMs) * 100),
                      );
                      const p95Pct = Math.max(
                        4,
                        Math.round((run.metrics.p95LatencyMs / maxLatencyChartMs) * 100),
                      );
                      return (
                        <div
                          key={run.id}
                          className="p-3 bg-[#0B1120] border border-slate-800 rounded-lg space-y-2.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span className={`font-semibold ${style.text}`}>
                              {ARCHITECTURE_LABELS[run.config.architecture]}
                            </span>
                            <span className="font-mono tabular-nums text-slate-300">
                              {(() => {
                                const chartRecalc = recalculateEvalRunCostReadOnly(
                                  run,
                                  run.modelUsed ?? run.config.model,
                                  pricingScenario,
                                );
                                return chartRecalc.recalculatedTotalCostUsd !== null
                                  ? `$${chartRecalc.recalculatedTotalCostUsd.toFixed(4)} (${chartRecalc.scenarioLabel} · ${THINKING_TOKENS_LOWER_BOUND_LABEL})`
                                  : 'unverified';
                              })()}{' '}
                              · {run.metrics.throughputPerMin}/min
                            </span>
                          </div>

                          <div className="space-y-1.5 text-[11px] font-mono tabular-nums">
                            <div className="flex items-center gap-2">
                              <span className="w-12 text-slate-400">Avg</span>
                              <div className="flex-1 h-2 bg-slate-800 rounded overflow-hidden">
                                <div className={`h-full ${style.bar}`} style={{ width: `${avgPct}%` }} />
                              </div>
                              <span className="w-16 text-right text-slate-200">
                                {run.metrics.avgLatencyMs}ms
                              </span>
                            </div>
                            <div className="flex items-center gap-2">
                              <span className="w-12 text-slate-400">p95</span>
                              <div className="flex-1 h-2 bg-slate-800 rounded overflow-hidden">
                                <div
                                  className={`h-full ${style.bar} opacity-60`}
                                  style={{ width: `${p95Pct}%` }}
                                />
                              </div>
                              <span className="w-16 text-right text-slate-300">
                                {run.metrics.p95LatencyMs}ms
                              </span>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              </div>

              {/* 3. Selected Run Detailed Diagnostics: Confusion Matrix, Judge Scores, Failure Modes */}
              {inspectedRun && (
                <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        Run Diagnostics, Confusion Matrix & Failure Modes
                      </h3>
                      <p className="text-xs text-slate-400">
                        Inspect classification errors, LLM-as-judge report quality, and categorized
                        failure rates.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-2 py-0.5 rounded border border-slate-700 bg-[#0B1120] text-slate-200 text-[11px] font-mono">
                        Model: {inspectedRun.modelUsed ?? inspectedRun.config.model}
                      </span>
                      {inspectedRun.usedFallbackModel && (
                        <span className="px-2 py-0.5 rounded border bg-amber-500/15 border-amber-500/35 text-amber-300 text-[11px] font-mono">
                          fallback model ({inspectedRun.modelUsed ?? 'unknown'})
                        </span>
                      )}
                      <label htmlFor="inspect-run-select" className="text-xs text-slate-400">
                        Run:
                      </label>
                      <select
                        id="inspect-run-select"
                        value={inspectedRun.id}
                        onChange={(e) => setSelectedRunId(e.target.value)}
                        className="bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 max-w-xs"
                      >
                        {workspace.evalRuns.map((r) => (
                          <option key={r.id} value={r.id}>
                            {ARCHITECTURE_LABELS[r.config.architecture]} · F1{' '}
                            {(r.metrics.f1 * 100).toFixed(0)}% ({r.alertCount} alerts)
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {inspectedRun.usedFallbackModel &&
                    inspectedRun.fallbackErrors &&
                    inspectedRun.fallbackErrors.length > 0 && (
                      <div
                        role="status"
                        className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2"
                      >
                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>
                          Fallback model active ({inspectedRun.requestedModel} →{' '}
                          <span className="font-mono">{inspectedRun.modelUsed}</span>):{' '}
                          <span className="font-mono">{inspectedRun.fallbackErrors[0]}</span>
                        </span>
                      </div>
                    )}

                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                    {/* Confusion Matrix */}
                    <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-3">
                      <h4 className="text-xs font-semibold text-slate-200">
                        Clean Confusion Matrix ({inspectedRun.cleanCount ?? inspectedRun.alertCount}/
                        {inspectedRun.totalAttemptedCount ?? inspectedRun.alertCount} Clean)
                      </h4>
                      <div className="grid grid-cols-2 gap-2 text-center font-mono tabular-nums">
                        <div className="p-3 bg-emerald-500/10 border border-emerald-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-emerald-300">True Positive</div>
                          <div className="text-xl font-semibold text-emerald-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.tp}
                          </div>
                        </div>
                        <div className="p-3 bg-amber-500/10 border border-amber-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-amber-300">False Positive</div>
                          <div className="text-xl font-semibold text-amber-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.fp}
                          </div>
                        </div>
                        <div className="p-3 bg-rose-500/10 border border-rose-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-rose-300">False Negative</div>
                          <div className="text-xl font-semibold text-rose-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.fn}
                          </div>
                        </div>
                        <div className="p-3 bg-sky-500/10 border border-sky-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-sky-300">True Negative</div>
                          <div className="text-xl font-semibold text-sky-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.tn}
                          </div>
                        </div>
                      </div>
                      <div className="text-[11px] text-slate-400 space-y-1">
                        <div>
                          FP IDs:{' '}
                          <span className="font-mono text-amber-300">
                            {inspectedRun.falsePositives.length > 0
                              ? inspectedRun.falsePositives.join(', ')
                              : 'None'}
                          </span>
                        </div>
                        <div>
                          FN IDs:{' '}
                          <span className="font-mono text-rose-300">
                            {inspectedRun.falseNegatives.length > 0
                              ? inspectedRun.falseNegatives.join(', ')
                              : 'None'}
                          </span>
                        </div>
                        <div>
                          Excluded (Unique Contaminated):{' '}
                          <span className="font-mono text-amber-300">
                            {(inspectedRun.excludedAlertIds?.length ?? 0) > 0
                              ? inspectedRun.excludedAlertIds!.join(', ')
                              : '0'}
                          </span>
                        </div>
                        <div>
                          Origin &amp; Escalations:{' '}
                          <span className="font-mono text-slate-300">
                            {inspectedRun.executionOrigin ?? 'live_gemini'} · Real Fallbacks{' '}
                            {inspectedRun.fallbackCount ??
                              (inspectedRun.fallbackModelCount ?? 0) +
                                (inspectedRun.deterministicFallbackCount ?? 0)}{' '}
                            · Consistency Escalations{' '}
                            <span
                              data-testid="inspected-consistency-escalations"
                              className="text-sky-300 font-semibold"
                            >
                              {getRunConsistencyEscalations(inspectedRun)}
                            </span>
                          </span>
                        </div>
                        {inspectedRun.sampleComposition && (
                          <div>
                            Sample Composition:{' '}
                            <span className="font-mono text-slate-300">
                              {inspectedRun.sampleComposition.standardSummary
                                ? `Std=${inspectedRun.sampleComposition.standardSummary.total} (${inspectedRun.sampleComposition.standardSummary.truePositives} TP/${inspectedRun.sampleComposition.standardSummary.falsePositives} FP · E=${inspectedRun.sampleComposition.easy}, M=${inspectedRun.sampleComposition.medium}, H=${inspectedRun.sampleComposition.hard})`
                                : 'Std=0'}
                              {inspectedRun.sampleComposition.contextDependentSummary
                                ? ` + Context-Dependent=${inspectedRun.sampleComposition.contextDependentSummary.total} (${inspectedRun.sampleComposition.contextDependentSummary.truePositives} TP/${inspectedRun.sampleComposition.contextDependentSummary.falsePositives} FP · KB=${inspectedRun.sampleComposition.contextDependentSummary.knowledgeBase}, TI/Hist=${inspectedRun.sampleComposition.contextDependentSummary.threatIntelOrCaseHistory}, Allow=${inspectedRun.sampleComposition.contextDependentSummary.allowlistContext})`
                                : ''}
                            </span>
                          </div>
                        )}
                        <div>
                          Suspicious Verdicts ({inspectedRun.metrics.suspiciousCount ?? 0}):{' '}
                          <span className="font-mono text-slate-300">
                            F1 {((inspectedRun.metrics.metricsSuspiciousAsPositive?.f1 ?? inspectedRun.metrics.f1) * 100).toFixed(1)}% (as Pos) ·{' '}
                            {((inspectedRun.metrics.metricsSuspiciousAsNegative?.f1 ?? inspectedRun.metrics.f1) * 100).toFixed(1)}% (as Neg)
                          </span>
                        </div>
                        <div>
                          Latency Incl. Retries:{' '}
                          <span className="font-mono text-slate-300">
                            p50 {inspectedRun.metrics.p50LatencyMs}ms / p95 {inspectedRun.metrics.p95LatencyMs}ms (σ={inspectedRun.metrics.latencyStdDevMs ?? 0}ms)
                          </span>
                        </div>
                        <div>
                          Latency Excl. Retries:{' '}
                          <span className="font-mono text-slate-300">
                            p50 {inspectedRun.metrics.p50LatencyExcludingRetriesMs ?? inspectedRun.metrics.p50LatencyMs}ms / p95{' '}
                            {inspectedRun.metrics.p95LatencyExcludingRetriesMs ?? inspectedRun.metrics.p95LatencyMs}ms ·{' '}
                            {inspectedRun.metrics.retriedAlertsCount ?? 0} retried ({inspectedRun.metrics.totalRetryWaitMs ?? 0}ms wait
                            {(inspectedRun.metrics.stageRetryCount ?? 0) > 0
                              ? ` · ${inspectedRun.metrics.stageRetryCount} stage retries, ${inspectedRun.metrics.totalExtraCalls ?? 0} extra calls`
                              : ''}
                            )
                          </span>
                        </div>
                        {(() => {
                          const inspectedRecalc = recalculateEvalRunCostReadOnly(
                            inspectedRun,
                            inspectedRun.modelUsed ?? inspectedRun.config.model,
                            pricingScenario,
                          );
                          return (
                            <div>
                              Clean vs. Contam. Cost ({inspectedRecalc.targetPricingModel} ·{' '}
                              {inspectedRecalc.scenarioLabel} · {THINKING_TOKENS_LOWER_BOUND_LABEL} · free-tier spend $0):{' '}
                              <span className="font-mono text-slate-300">
                                {inspectedRecalc.pricingStatus === 'unverified'
                                  ? 'Pricing unverified (no rates invented)'
                                  : `Clean $${(inspectedRecalc.recalculatedCleanCostUsd ?? inspectedRun.metrics.cleanCostUsd ?? inspectedRun.metrics.totalCostUsd).toFixed(4)}`}
                                {' ('}
                                {(
                                  (inspectedRun.metrics.cleanInputTokens ?? inspectedRun.metrics.totalInputTokens) +
                                  (inspectedRun.metrics.cleanOutputTokens ?? inspectedRun.metrics.totalOutputTokens)
                                ).toLocaleString()}{' '}
                                tok) ·{' '}
                                {inspectedRecalc.pricingStatus === 'unverified'
                                  ? 'Contam unverified'
                                  : `Contam $${(inspectedRecalc.recalculatedContaminatedCostUsd ?? inspectedRun.metrics.contaminatedCostUsd ?? 0).toFixed(4)}`}{' '}
                                (
                                {(
                                  (inspectedRun.metrics.contaminatedInputTokens ?? 0) +
                                  (inspectedRun.metrics.contaminatedOutputTokens ?? 0)
                                ).toLocaleString()}{' '}
                                tok)
                              </span>
                            </div>
                          );
                        })()}
                      </div>
                    </div>

                    {/* LLM-as-Judge Quality Scorecard */}
                    <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-3">
                      <div className="flex items-center gap-2">
                        <Sparkles className="w-4 h-4 text-sky-400" aria-hidden="true" />
                        <h4 className="text-xs font-semibold text-slate-200">
                          LLM-as-Judge Report Quality (1–5)
                        </h4>
                      </div>
                      {inspectedRun.metrics.judgeScores ? (
                        <div className="space-y-3 pt-1">
                          {[
                            {
                              label: 'Evidence Support',
                              val: inspectedRun.metrics.judgeScores.evidenceSupport,
                            },
                            {
                              label: 'Completeness',
                              val: inspectedRun.metrics.judgeScores.completeness,
                            },
                            {
                              label: 'Analyst Clarity',
                              val: inspectedRun.metrics.judgeScores.clarity,
                            },
                          ].map((metric) => (
                            <div key={metric.label} className="space-y-1">
                              <div className="flex justify-between text-xs font-mono tabular-nums">
                                <span className="font-sans text-slate-300">{metric.label}</span>
                                <span className="text-sky-300 font-semibold">
                                  {metric.val.toFixed(2)} / 5.0
                                </span>
                              </div>
                              <div className="h-2 bg-slate-800 rounded overflow-hidden">
                                <div
                                  className="h-full bg-sky-500"
                                  style={{ width: `${Math.round((metric.val / 5) * 100)}%` }}
                                />
                              </div>
                            </div>
                          ))}
                          <p className="text-[11px] text-slate-400 pt-1">
                            Graded blindly via {inspectedRun.judgeModel ?? GEMINI_MODELS.lite} on n=
                            {inspectedRun.judgeSampleCount ?? 0} clean outputs sampled across all chunks
                            {(() => {
                              const jIn =
                                inspectedRun.judgeInputTokens ??
                                inspectedRun.metrics.costAssumptions?.judgeInputTokens ??
                                0;
                              const jOut =
                                inspectedRun.judgeOutputTokens ??
                                inspectedRun.metrics.costAssumptions?.judgeOutputTokens ??
                                0;
                              const jModel = inspectedRun.judgeModel ?? GEMINI_MODELS.lite;
                              const jScenarioCost = calculateCostForPricingScenario(
                                jIn,
                                jOut,
                                jModel,
                                pricingScenario,
                              );
                              const jRaw =
                                jScenarioCost ??
                                inspectedRun.judgeCostUsd ??
                                inspectedRun.metrics.costAssumptions?.judgeCostUsd ??
                                0;
                              return typeof jRaw === 'number' && jRaw > 0
                                ? ` ($${jRaw.toFixed(5)} judge cost [${getPricingScenarioLabel(pricingScenario)} · ${THINKING_TOKENS_LOWER_BOUND_LABEL}] tracked separately).`
                                : '.';
                            })()}
                          </p>
                        </div>
                      ) : (
                        <p className="text-xs text-slate-400">
                          {inspectedRun.config.enableJudge
                            ? 'Judge enabled, but no clean outputs were available to score.'
                            : 'Disabled (opt-in toggle is OFF by default to conserve quota).'}
                        </p>
                      )}
                    </div>

                    {/* Failure Mode Register */}
                    <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-3">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <ShieldCheck className="w-4 h-4 text-amber-400" aria-hidden="true" />
                          <h4 className="text-xs font-semibold text-slate-200">
                            Failure Categories (Run / Total Traces)
                          </h4>
                        </div>
                      </div>
                      <div className="space-y-2 text-xs">
                        {ALL_FAILURE_MODES.map((mode: FailureMode) => {
                          const runCount = inspectedRun.metrics.failuresByMode[mode] ?? 0;
                          const totalCount = globalFailureTotals[mode] ?? 0;
                          return (
                            <div
                              key={mode}
                              className="flex items-center justify-between py-1 border-b border-slate-800/70 last:border-0"
                            >
                              <span className="text-slate-300">{FAILURE_MODE_LABELS[mode]}</span>
                              <span
                                className={`font-mono tabular-nums ${
                                  runCount > 0 || totalCount > 0
                                    ? 'text-amber-300 font-semibold'
                                    : 'text-slate-500'
                                }`}
                              >
                                {runCount} / {totalCount}
                              </span>
                            </div>
                          );
                        })}
                      <div className="flex items-center justify-between pt-2 border-t border-slate-800/70 text-xs">
                        <span className="text-sky-300">
                          Consistency-Checker Escalations (non-fallback)
                        </span>
                        <span className="font-mono tabular-nums text-sky-300 font-semibold">
                          {getRunConsistencyEscalations(inspectedRun)} /{' '}
                          {globalFailureTotals.contradictory_agents ?? 0}
                        </span>
                      </div>
                      </div>
                    </div>
                  </div>

                  {/* Per-Alert Outcome Breakdown */}
                  {inspectedRun.outcomes && inspectedRun.outcomes.length > 0 && (
                    <div className="space-y-2 pt-2">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-semibold text-slate-200">
                          Per-Alert Evaluation Breakdown ({inspectedRun.outcomes.length})
                        </h4>
                        {inspectedRun.traceIds && inspectedRun.traceIds[0] && (
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedTraceId(inspectedRun.traceIds![0]);
                              switchTab('traces');
                            }}
                            className="text-xs text-sky-400 hover:text-sky-300"
                          >
                            Open First Run Trace in Waterfall
                          </button>
                        )}
                      </div>
                      <div className="overflow-x-auto border border-slate-800 rounded-lg">
                        <table className="w-full text-xs text-left">
                          <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                            <tr>
                              <th className="px-3 py-2 font-medium">Alert</th>
                              <th className="px-3 py-2 font-medium">Category / Diff</th>
                              <th className="px-3 py-2 font-medium">Truth</th>
                              <th className="px-3 py-2 font-medium">Predicted</th>
                              <th className="px-3 py-2 font-medium">Tool Compliance / Flag</th>
                              <th className="px-3 py-2 font-medium text-right">Latency</th>
                              <th className="px-3 py-2 font-medium text-right">Result</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40">
                            {inspectedRun.outcomes.map((out, idx) => (
                              <tr key={`${out.alertId}_${idx}`} className="hover:bg-slate-900/60">
                                <td className="px-3 py-2 font-mono text-slate-200 whitespace-nowrap">
                                  {out.alertId}
                                </td>
                                <td className="px-3 py-2 text-slate-300">
                                  <div>{out.title}</div>
                                  <div className="text-[11px] text-slate-400">
                                    {out.category} · {out.difficulty}
                                    {out.decidingEvidenceSource ? ` (${out.decidingEvidenceSource})` : ''}
                                  </div>
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                                  {out.groundTruth}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-200 whitespace-nowrap">
                                  {out.predictedVerdict}
                                </td>
                                <td className="px-3 py-2 text-[11px]">
                                  {out.flaggedExclusionReason ? (
                                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border bg-amber-500/15 border-amber-500/40 text-amber-200 font-medium">
                                      <AlertTriangle className="w-3 h-3" aria-hidden="true" />
                                      <span>Flagged: {out.flaggedExclusionReason}</span>
                                    </span>
                                  ) : out.toolComplianceStatus ? (
                                    <div
                                      title={out.toolComplianceDetail ?? ''}
                                      className="space-y-0.5"
                                    >
                                      <span
                                        className={`inline-flex items-center px-1.5 py-0.5 rounded border font-mono text-[10px] ${
                                          out.toolComplianceStatus === 'called'
                                            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                            : out.toolComplianceStatus === 'called_poor_query'
                                              ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                              : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                                        }`}
                                      >
                                        {out.toolComplianceStatus}
                                      </span>
                                      {out.expectedTools && out.expectedTools.length > 0 && (
                                        <div className="text-[10px] font-mono text-slate-400">
                                          exp: {out.expectedTools.join(' / ')}
                                        </div>
                                      )}
                                    </div>
                                  ) : (
                                    <span className="text-slate-500">—</span>
                                  )}
                                </td>
                                <td className="px-3 py-2 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                                  {out.latencyMs}ms
                                  {typeof out.retryCount === 'number' && out.retryCount > 0 ? (
                                    <span className="block text-[10px] text-amber-300">
                                      final {out.finalAttemptLatencyMs ?? out.latencyMs}ms ·{' '}
                                      {out.retryCount}r ({out.retryWaitMs ?? 0}ms wait
                                      {typeof out.stageRetryCount === 'number' && out.stageRetryCount > 0
                                        ? ` · ${out.stageRetryCount} stage / +${out.extraCalls ?? 0} calls`
                                        : ''}
                                      )
                                    </span>
                                  ) : null}
                                </td>
                                <td className="px-3 py-2 text-right whitespace-nowrap">
                                  {out.flaggedExclusionReason ? (
                                    <span
                                      title={out.flaggedExclusionReason}
                                      className="inline-flex items-center gap-1 text-[11px] text-amber-300 font-medium"
                                    >
                                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                                      <span>Flagged / Excl.</span>
                                    </span>
                                  ) : out.contaminated ? (
                                    <span
                                      title={out.contaminationReason ?? 'Fallback used'}
                                      className="inline-flex items-center gap-1 text-[11px] text-amber-300 font-medium"
                                    >
                                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                                      <span>Excluded ({out.contaminationReason ?? 'fallback'})</span>
                                    </span>
                                  ) : out.correct ? (
                                    <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400 font-medium">
                                      <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                                      <span>Match</span>
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center gap-1 text-[11px] text-rose-400 font-medium">
                                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                                      <span>Miss</span>
                                    </span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </section>
              )}

              {/* 4. Read-Only Cost Recalculation from Saved Token Totals */}
              {workspace.evalRuns.length > 0 && (
                <section
                  data-testid="readonly-cost-recalc-section"
                  className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4"
                >
                  <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-semibold text-slate-100">
                          Read-Only Dual-Scenario Cost Recalculation (From Saved Token Totals)
                        </h3>
                        <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-sky-500/35 bg-sky-500/15 text-sky-300">
                          Non-mutating · {THINKING_TOKENS_LOWER_BOUND_LABEL}
                        </span>
                        <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-emerald-500/35 bg-emerald-500/15 text-emerald-300">
                          Actual free-tier spend: $0
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 mt-1">
                        Recomputes hypothetical paid-tier USD spend purely from saved{' '}
                        <code className="text-slate-300">usageMetadata.candidatesTokenCount</code>{' '}
                        totals without altering saved runs, recorded models, or token counts.
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 shrink-0">
                      <div className="inline-flex rounded-lg border border-slate-700 bg-[#0B1120] p-0.5">
                        {(['verified', 'previous_assumption'] as PricingScenarioId[]).map((scId) => {
                          const scRates = FLASH_LITE_PRICING_SCENARIOS[scId];
                          const isSelected = pricingScenario === scId;
                          return (
                            <button
                              key={scId}
                              type="button"
                              data-testid={`eval-pricing-scenario-btn-${scId}`}
                              onClick={() => setPricingScenario(scId)}
                              className={`px-2.5 py-1 text-[11px] rounded-md transition-colors whitespace-nowrap ${
                                isSelected
                                  ? 'bg-sky-500/20 text-sky-200 font-semibold border border-sky-500/40'
                                  : 'text-slate-400 hover:text-slate-200'
                              }`}
                            >
                              {scRates.scenarioLabel} (${scRates.inputCostPerMillion.toFixed(2)}/$
                              {scRates.outputCostPerMillion.toFixed(2)})
                            </button>
                          );
                        })}
                      </div>

                      <div className="flex items-center gap-2">
                        <label htmlFor="recalc-pricing-model" className="text-xs text-slate-400">
                          Pricing Model:
                        </label>
                        <select
                          id="recalc-pricing-model"
                          value={recalcTargetModel}
                          onChange={(e) => setRecalcTargetModel(e.target.value)}
                          className="bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100"
                        >
                          {ALLOWED_GENERATION_MODELS.map((mId) => {
                            const cfg = getModelPricingConfig(mId, pricingScenario);
                            return (
                              <option key={mId} value={mId}>
                                {mId}{' '}
                                {cfg.status !== 'unverified'
                                  ? `($${cfg.inputCostPerMillion?.toFixed(2)}/$${cfg.outputCostPerMillion?.toFixed(2)} · ${cfg.scenarioLabel} · verified ${cfg.lastVerified})`
                                  : `(unverified · no invented rates)`}
                              </option>
                            );
                          })}
                        </select>
                      </div>
                    </div>
                  </div>

                  {(() => {
                    const targetCfg = getModelPricingConfig(recalcTargetModel, pricingScenario);
                    return (
                      <div className="px-3 py-2 rounded-lg bg-[#0B1120] border border-slate-800 text-[11px] font-mono text-slate-300 space-y-1">
                        <div>{targetCfg.note}</div>
                        <div className="text-[10px] text-amber-300/90">
                          {OUTPUT_TOKEN_RECORDING_AUDIT.summary}
                        </div>
                      </div>
                    );
                  })()}

                  <div className="overflow-x-auto border border-slate-800 rounded-lg">
                    <table className="w-full text-[11px] text-left">
                      <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="px-2.5 py-2 font-medium">Run / Config</th>
                          <th className="px-2.5 py-2 font-medium">Recorded Model</th>
                          <th className="px-2.5 py-2 font-medium text-right">Tokens (In / Out)</th>
                          <th className="px-2.5 py-2 font-medium text-right">
                            Previous Assumption ($0.15/$0.60)
                          </th>
                          <th className="px-2.5 py-2 font-medium text-right">
                            Verified From Google&apos;s Pricing Page ($0.30/$2.50)
                          </th>
                          <th className="px-2.5 py-2 font-medium text-right">
                            Active ({getPricingScenarioLabel(pricingScenario)}) / Δ
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                        {workspace.evalRuns.map((run) => {
                          const rec = recalculateEvalRunCostReadOnly(
                            run,
                            recalcTargetModel,
                            pricingScenario,
                          );
                          const prevSc = rec.scenarios?.previousAssumption;
                          const verSc = rec.scenarios?.verified;
                          return (
                            <tr key={`recalc_${run.id}`} className="hover:bg-slate-900/50">
                              <td className="px-2.5 py-2 font-sans text-slate-200">
                                <div className="font-medium">
                                  {ARCHITECTURE_LABELS[run.config.architecture]}
                                </div>
                                <div className="text-[10px] font-mono text-slate-400">
                                  {run.config.promptsVersion ?? 'unspecified'} · n={rec.cleanAlertCount}{' '}
                                  clean
                                </div>
                              </td>
                              <td className="px-2.5 py-2 text-slate-300">
                                <div>{rec.originalRecordedModel}</div>
                                <div className="text-[10px] text-slate-500">
                                  orig. recorded: ${rec.originalCleanCostUsd.toFixed(5)} clean
                                </div>
                              </td>
                              <td className="px-2.5 py-2 text-right text-slate-300 whitespace-nowrap">
                                <div>
                                  {rec.cleanInputTokens.toLocaleString()} /{' '}
                                  {rec.cleanOutputTokens.toLocaleString()} clean
                                </div>
                                {(rec.contaminatedInputTokens > 0 ||
                                  rec.contaminatedOutputTokens > 0 ||
                                  rec.judgeInputTokens > 0) && (
                                  <div className="text-[10px] text-slate-500">
                                    Total {rec.totalInputTokens.toLocaleString()}/
                                    {rec.totalOutputTokens.toLocaleString()}
                                    {rec.judgeInputTokens > 0
                                      ? ` · Judge ${rec.judgeInputTokens}/${rec.judgeOutputTokens}`
                                      : ''}
                                  </div>
                                )}
                              </td>
                              <td className="px-2.5 py-2 text-right whitespace-nowrap">
                                {prevSc ? (
                                  <>
                                    <div
                                      className={
                                        pricingScenario === 'previous_assumption'
                                          ? 'text-sky-300 font-semibold'
                                          : 'text-slate-300'
                                      }
                                    >
                                      ${prevSc.cleanPerAlertUsd.toFixed(5)}/alert
                                    </div>
                                    <div className="text-[10px] text-slate-400">
                                      Batch ${prevSc.cleanCostUsd.toFixed(5)} (previous assumption)
                                    </div>
                                  </>
                                ) : (
                                  <span className="text-amber-300">unverified</span>
                                )}
                              </td>
                              <td className="px-2.5 py-2 text-right whitespace-nowrap">
                                {verSc ? (
                                  <>
                                    <div
                                      className={
                                        pricingScenario === 'verified'
                                          ? 'text-emerald-300 font-semibold'
                                          : 'text-slate-300'
                                      }
                                    >
                                      ${verSc.cleanPerAlertUsd.toFixed(5)}/alert
                                    </div>
                                    <div className="text-[10px] text-slate-400">
                                      Batch ${verSc.cleanCostUsd.toFixed(5)} (verified from
                                      Google&apos;s pricing page)
                                    </div>
                                  </>
                                ) : (
                                  <span className="text-amber-300">unverified (no rates invented)</span>
                                )}
                              </td>
                              <td className="px-2.5 py-2 text-right whitespace-nowrap">
                                {rec.recalculatedTotalCostUsd !== null &&
                                rec.diffTotalCostUsd !== null ? (
                                  <>
                                    <div className="text-slate-100">
                                      ${rec.recalculatedTotalCostUsd.toFixed(5)}
                                    </div>
                                    <div className="text-[10px] text-slate-400">
                                      Δ vs orig: {rec.diffTotalCostUsd >= 0 ? '+' : ''}
                                      ${rec.diffTotalCostUsd.toFixed(5)}
                                    </div>
                                    <div className="text-[10px] text-slate-500">
                                      {THINKING_TOKENS_LOWER_BOUND_LABEL}
                                    </div>
                                  </>
                                ) : (
                                  <span className="text-amber-300">—</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {/* Output & Thinking Token Recording Audit + Saved Benchmark Runs (eval_exports/) */}
                  {(() => {
                    const savedAudit = buildSavedBenchmarkCostAuditSummary();
                    return (
                      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 pt-2">
                        <div className="border border-slate-800 rounded-lg bg-[#0B1120]/60 p-3.5 space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <h4 className="text-xs font-semibold text-slate-200">
                              Output &amp; Thinking Token Recording Audit
                            </h4>
                            <span className="text-[10px] font-mono text-amber-300">
                              {THINKING_TOKENS_LOWER_BOUND_LABEL}
                            </span>
                          </div>
                          <div className="overflow-x-auto border border-slate-800 rounded">
                            <table className="w-full text-[11px] text-left">
                              <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                                <tr>
                                  <th className="px-2.5 py-1.5 font-medium">Pipeline</th>
                                  <th className="px-2.5 py-1.5 font-medium">Recorded Tokens</th>
                                  <th className="px-2.5 py-1.5 font-medium">Thinking Status</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-800/70">
                                {OUTPUT_TOKEN_RECORDING_AUDIT.byArchitecture.map((item) => (
                                  <tr key={item.path}>
                                    <td className="px-2.5 py-1.5 text-slate-200 font-medium">
                                      {item.path}
                                    </td>
                                    <td className="px-2.5 py-1.5 font-mono text-[10px] text-slate-300">
                                      {item.recordedOutputTokens}
                                    </td>
                                    <td className="px-2.5 py-1.5 text-[10px] text-slate-400">
                                      {item.thinkingConfigSent}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>

                        <div className="border border-slate-800 rounded-lg bg-[#0B1120]/60 p-3.5 space-y-2.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <h4 className="text-xs font-semibold text-slate-200">
                              Saved Cohort Cost Ratios (23 Context-Dependent &amp; 28 Hard)
                            </h4>
                            <span className="text-[10px] font-mono text-emerald-300">
                              {FREE_TIER_SPEND_DISCLOSURE}
                            </span>
                          </div>
                          <div className="overflow-x-auto border border-slate-800 rounded">
                            <table className="w-full text-[11px] text-left">
                              <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                                <tr>
                                  <th className="px-2.5 py-1.5 font-medium">Cohort</th>
                                  <th className="px-2.5 py-1.5 font-medium">Comparison</th>
                                  <th className="px-2.5 py-1.5 font-medium text-right">
                                    Prev. Assump.
                                  </th>
                                  <th className="px-2.5 py-1.5 font-medium text-right">
                                    Verified Pricing
                                  </th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                                {savedAudit.ratios.map((r) => (
                                  <tr key={`${r.cohort}_${r.comparison}`}>
                                    <td className="px-2.5 py-1.5 font-sans text-slate-300">
                                      {r.cohort}
                                    </td>
                                    <td className="px-2.5 py-1.5 font-sans text-slate-200">
                                      {r.comparison}
                                    </td>
                                    <td className="px-2.5 py-1.5 text-right text-slate-300">
                                      {r.previousRatio.toFixed(2)}x
                                    </td>
                                    <td className="px-2.5 py-1.5 text-right text-emerald-300 font-semibold">
                                      {r.verifiedRatio.toFixed(2)}x
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </div>
                    );
                  })()}
                </section>
              )}
            </div>
          )}

          {/* 5. Operational Metrics (Saved Per-Alert Outcomes · 23 Context-Dependent & 28 Hard Separately) */}
          <OperationalMetricsPanel />

          {/* RAG Retrieval Quality Comparison Table (Chunk Size x Reranking) */}
          <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  RAG Retrieval Quality Comparison (400 / 800 / 1200 chars × Reranking)
                </h3>
                <p className="text-xs text-slate-400">
                  Hit Rate@K and Mean Reciprocal Rank (MRR) across chunk sizes with and without
                  reranking.
                </p>
              </div>
              <button
                type="button"
                onClick={() => switchTab('rag_quality')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap"
              >
                <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {workspace.ragBenchmarkRuns.length > 0
                    ? 'Open Full RAG Matrix & Drilldown'
                    : 'Run RAG Retrieval Benchmark'}
                </span>
              </button>
            </div>

            {workspace.ragBenchmarkRuns.length > 0 ? (
              <div className="overflow-x-auto border border-slate-800 rounded-lg">
                <table className="w-full text-xs text-left">
                  <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="px-3 py-2.5 font-medium">Chunk Size</th>
                      <th className="px-3 py-2.5 font-medium">Reranking</th>
                      <th className="px-3 py-2.5 font-medium text-right">Chunks</th>
                      <th className="px-3 py-2.5 font-medium text-right">Hit@1</th>
                      <th className="px-3 py-2.5 font-medium text-right">Hit@3</th>
                      <th className="px-3 py-2.5 font-medium text-right">Hit@5</th>
                      <th className="px-3 py-2.5 font-medium text-right">MRR</th>
                      <th className="px-3 py-2.5 font-medium text-right">Avg Latency</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                    {workspace.ragBenchmarkRuns[0].results.map((row) => (
                      <tr key={row.id} className="hover:bg-slate-900/60">
                        <td className="px-3 py-2 text-slate-200 whitespace-nowrap">
                          {row.chunkSize} chars
                        </td>
                        <td className="px-3 py-2 font-sans whitespace-nowrap">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[11px] font-medium ${
                              row.reranked
                                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                : 'bg-slate-800 border-slate-700 text-slate-300'
                            }`}
                          >
                            {row.rerankMode === 'none'
                              ? 'Off (Cosine)'
                              : row.rerankMode === 'llm_gemini'
                                ? 'On (Gemini LLM)'
                                : 'On (Score Hybrid)'}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right text-slate-400">{row.totalChunks}</td>
                        <td className="px-3 py-2 text-right text-slate-200">
                          {Math.round(row.hitRateAt1 * 100)}%
                        </td>
                        <td className="px-3 py-2 text-right text-emerald-300 font-semibold">
                          {Math.round(row.hitRateAt3 * 100)}%
                        </td>
                        <td className="px-3 py-2 text-right text-slate-200">
                          {Math.round(row.hitRateAt5 * 100)}%
                        </td>
                        <td className="px-3 py-2 text-right text-sky-300 font-semibold">
                          {row.mrr.toFixed(3)}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-400">
                          {row.avgLatencyMs.toFixed(1)}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-4 rounded-lg border border-dashed border-slate-800 bg-[#0B1120]/40 text-xs text-slate-400 flex flex-wrap items-center justify-between gap-3">
                <span>
                  No RAG retrieval benchmark recorded yet. Run the 400 / 800 / 1200-char chunk size
                  and reranking comparison to populate Hit@K and MRR metrics here.
                </span>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
