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
  GEMINI_MODELS,
  GEMINI_ORCHESTRATION_OPTIONS,
  GEMINI_RATE_LIMITS,
} from '../../config/geminiModels';
import { DEFAULT_GEMINI_FLASH_PRICING } from '../../core/tracing';
import type {
  EvalArchitecture,
  EvalConfig,
  EvalRunResult,
  ExecutionTrace,
  FailureMode,
  SecurityAlert,
} from '../../types/sentinel';
import type { EvaluationStreamEvent } from '../../../server/evaluationService';
import {
  aggregateFailureModes,
  ALL_FAILURE_MODES,
  ARCHITECTURE_LABELS,
  buildEvalRunsCsv,
  type EvalAttemptRecord,
  FAILURE_MODE_LABELS,
  finalizeEvalRunFromAttempts,
  getLatestByArchitecture,
  selectBalancedEvalSample,
  SENTINEL_PROMPTS_VERSION,
} from './evalMetrics';
import { TraceWaterfallPanel } from './TraceWaterfallPanel';
import { ResearchNotesPanel } from './ResearchNotesPanel';
import { RagQualityBenchmarkPanel } from '../knowledge/RagQualityBenchmarkPanel';
import { assertApiStreamReady, formatFriendlyApiError } from '../../utils/apiResponse';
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
  evalChunkSize: number;
  model: string;
  promptsVersion: string;
  ragChunkSize: number;
  temperature: number;
  concurrency: number;
  callDelayMs: number;
  freeTierMode: boolean;
  repeatCount: number;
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
    // Strip verbose span payloads from persisted checkpoint to fit cleanly inside localStorage limits
    const compactAttempts: Partial<Record<EvalArchitecture, EvalAttemptRecord[]>> = {};
    for (const [arch, list] of Object.entries(state.attemptsByArch) as Array<
      [EvalArchitecture, EvalAttemptRecord[]]
    >) {
      compactAttempts[arch] = list.map((rec) => ({
        ...rec,
        trace: {
          ...rec.trace,
          spans: [],
        },
      }));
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
    refreshHealth,
    notify,
    isDemoMode,
    exportPortfolioResults,
  } = useSentinel();

  const [activeTab, setActiveTab] = useState<
    'benchmarks' | 'rag_quality' | 'traces' | 'research_notes'
  >(evaluationInitialTab);

  // Reproducible experiment settings
  const [sampleSize, setSampleSize] = useState<number>(10);
  const [evalChunkSize, setEvalChunkSize] = useState<number>(10);
  const [model, setModel] = useState<string>(GEMINI_MODELS.lite);
  const [concurrency, setConcurrency] = useState<number>(GEMINI_RATE_LIMITS.defaultConcurrency);
  const [callDelayMs, setCallDelayMs] = useState<number>(
    workspace.freeTierMode
      ? GEMINI_RATE_LIMITS.freeTierCallDelayMs
      : GEMINI_RATE_LIMITS.defaultCallDelayMs,
  );
  const [repeatCount, setRepeatCount] = useState<number>(1);
  const [temperature, setTemperature] = useState<number>(0);
  const [chunkSize, setChunkSize] = useState<number>(800);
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
    estimatedCalls: number;
    pctOfRemaining: number;
  } | null>(null);
  const pauseRequestedRef = useRef<boolean>(false);

  const effectiveSamplePreview = workspace.freeTierMode
    ? Math.min(sampleSize, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
    : sampleSize;
  const effectiveRepeatPreview = workspace.freeTierMode ? 1 : repeatCount;

  const ablationEstimatedCalls = useMemo(
    () =>
      estimateEvaluationLiveCalls({
        alertCount: effectiveSamplePreview,
        architectures: ['plain_llm', 'single_agent', 'multi_agent'],
        repeatCount: effectiveRepeatPreview,
      }),
    [effectiveSamplePreview, effectiveRepeatPreview],
  );

  const singleEstimatedCalls = useMemo(
    () =>
      estimateEvaluationLiveCalls({
        alertCount: effectiveSamplePreview,
        architectures: [singleArch],
        repeatCount: effectiveRepeatPreview,
      }),
    [effectiveSamplePreview, effectiveRepeatPreview, singleArch],
  );

  const resumeEstimatedCalls = useMemo(() => {
    if (!checkpoint) return 0;
    let total = 0;
    for (const task of checkpoint.tasks.slice(checkpoint.nextTaskIndex)) {
      total += estimateEvaluationLiveCalls({
        alertCount: task.alertIds.length,
        architectures: [task.arch],
        repeatCount: 1,
        skipJudge: !(task.rep === 1 && task.chunkIndex === 0),
      });
    }
    return total;
  }, [checkpoint]);

  const evalQuotaStatus = useMemo(
    () => getModelQuotaStatus(model, { includeLiteJudge: true }),
    [getModelQuotaStatus, model],
  );
  const evalRemainingBudget = evalQuotaStatus.remaining;
  const evalDailyBudget = evalQuotaStatus.limit;

  const evalBlockingExhaustion = useMemo(
    () =>
      findBlockingModelExhaustion(
        getModelsUsedBySelection(model, { includeLiteJudge: true }),
        exhaustedModels,
      ),
    [model, exhaustedModels],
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

  const switchTab = (tab: 'benchmarks' | 'rag_quality' | 'traces' | 'research_notes') => {
    setActiveTab(tab);
    setEvaluationInitialTab(tab);
  };

  const latestByArch = useMemo(
    () => getLatestByArchitecture(workspace.evalRuns),
    [workspace.evalRuns],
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
    pauseRequestedRef.current = false;
    setIsRunning(true);
    setIsPausing(false);
    setRunError(null);

    let state: EvalCheckpointState = {
      ...initialState,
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
          getModelsUsedBySelection(state.model, { includeLiteJudge: true }),
          readPersistedExhaustedModels(),
        );
        if (chunkBlocking) {
          throw new Error(formatDailyExhaustedMessage(chunkBlocking.exhaustedUntilMs));
        }

        const task = state.tasks[taskIdx];
        const chunkAlerts = task.alertIds
          .map((id) => alertMap.get(id))
          .filter((a): a is SecurityAlert => Boolean(a));
        const shouldRunJudge = task.rep === 1 && task.chunkIndex === 0;
        const taskStart = Date.now();

        setProgressText(
          `[Chunk ${taskIdx + 1}/${state.tasks.length}] ${ARCH_COLORS[task.arch].short} (pass ${task.rep}/${state.repeatCount}) · ${chunkAlerts.length} alerts...`,
        );

        const res = await fetch('/api/evaluation/stream', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            alerts: chunkAlerts,
            architectures: [task.arch],
            model: state.model,
            promptsVersion: state.promptsVersion,
            chunkSize: state.ragChunkSize,
            temperature: state.temperature,
            concurrency: state.concurrency,
            callDelayMs: state.callDelayMs,
            freeTierMode: state.freeTierMode,
            repeatCount: 1,
            skipJudge: !shouldRunJudge,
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
        const existingJudge = state.judgeByArch[task.arch];
        const nextJudge =
          shouldRunJudge && chunkEvalRun.metrics.judgeScores
            ? {
                scores: chunkEvalRun.metrics.judgeScores,
                sampleCount: chunkEvalRun.judgeSampleCount,
                judgeModel: chunkEvalRun.judgeModel,
              }
            : existingJudge;

        const evalConfig: EvalConfig = {
          id: `cfg_${task.arch}_${state.jobId}`,
          name: ARCHITECTURE_LABELS[task.arch],
          architecture: task.arch,
          model: state.model,
          promptsVersion: state.promptsVersion,
          chunkSize: state.ragChunkSize,
          temperature: state.temperature,
          concurrency: state.concurrency,
          callDelayMs: state.callDelayMs,
          freeTierMode: state.freeTierMode,
          repeatCount: state.repeatCount,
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
          judgeSampleCount: nextJudge?.sampleCount,
          judgeModel: nextJudge?.judgeModel,
          freeTierMode: state.freeTierMode,
        });

        addEvaluationResults([aggregatedRun], chunkTraces);
        setSelectedRunId(aggregatedRun.id);

        if (chunkEvalRun.fallbackErrors) {
          for (const fbErr of chunkEvalRun.fallbackErrors) {
            reportQuotaError(fbErr, state.model);
          }
        }
        if (chunkEvalRun.judgeFallbackError) {
          reportQuotaError(chunkEvalRun.judgeFallbackError, GEMINI_MODELS.lite);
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
        `Completed ${state.architectures.length} configuration(s) across ${state.sampleAlerts.length} alerts × ${state.repeatCount}x (${state.totalAlertAttempts} attempts).`,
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
    const count = overrideConfig?.alertCount ?? sampleSize;
    const sampleAlerts = selectBalancedEvalSample(workspace.alerts, count);

    const effectiveModel = overrideConfig?.model ?? model;
    const rawConcurrency = overrideConfig?.concurrency ?? concurrency;
    const effectiveConcurrency = workspace.freeTierMode
      ? Math.min(rawConcurrency, GEMINI_RATE_LIMITS.freeTierConcurrency)
      : rawConcurrency;
    const effectiveRepeat = overrideConfig?.repeatCount ?? repeatCount;
    const rawDelay = overrideConfig?.callDelayMs ?? callDelayMs;
    const effectiveCallDelay = workspace.freeTierMode
      ? Math.max(rawDelay, GEMINI_RATE_LIMITS.freeTierCallDelayMs)
      : rawDelay;
    const effectiveTemp = overrideConfig?.temperature ?? temperature;
    const effectiveRagChunkSize = overrideConfig?.chunkSize ?? chunkSize;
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
      `Queued ${tasks.length} resumable chunk(s) (${sampleAlerts.length} alerts × ${effectiveRepeat}x across ${architectures.length} config(s))...`,
    );

    const newJob: EvalCheckpointState = {
      jobId: `${Date.now()}`,
      startedAt: new Date().toISOString(),
      architectures,
      sampleAlerts,
      evalChunkSize: effectiveChunkLen,
      model: effectiveModel,
      promptsVersion: overrideConfig?.promptsVersion ?? SENTINEL_PROMPTS_VERSION,
      ragChunkSize: effectiveRagChunkSize,
      temperature: effectiveTemp,
      concurrency: effectiveConcurrency,
      callDelayMs: effectiveCallDelay,
      freeTierMode: workspace.freeTierMode,
      repeatCount: effectiveRepeat,
      pricing: {
        inputCostPerMillion:
          overrideConfig?.inputCostPerMillion ?? DEFAULT_GEMINI_FLASH_PRICING.inputCostPerMillion,
        outputCostPerMillion:
          overrideConfig?.outputCostPerMillion ?? DEFAULT_GEMINI_FLASH_PRICING.outputCostPerMillion,
      },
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
    const rawAlertCount = overrideConfig?.alertCount ?? sampleSize;
    const effectiveAlerts = workspace.freeTierMode
      ? Math.min(rawAlertCount, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
      : rawAlertCount;
    const effectiveReps = workspace.freeTierMode
      ? 1
      : (overrideConfig?.repeatCount ?? repeatCount);
    const effectiveModel = overrideConfig?.model ?? model;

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
          chunkSize: overrideConfig?.chunkSize ?? chunkSize,
          temperature: overrideConfig?.temperature ?? temperature,
          repeatCount: effectiveReps,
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
        `Demo mode: evaluated ${architectures.length} configuration(s) with Recorded demo data (0 API quota used).`,
      );
      notify(
        'success',
        `Demo mode updated ${architectures.length} recorded benchmark run(s) (0 API calls).`,
      );
      return;
    }

    const blocking = findBlockingModelExhaustion(
      getModelsUsedBySelection(effectiveModel, { includeLiteJudge: true }),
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
    });

    const modelBudgetRem = getModelQuotaStatus(effectiveModel, { includeLiteJudge: true }).remaining;
    if (shouldWarnOver80Percent(estimatedCalls, modelBudgetRem)) {
      const label =
        architectures.length === 3
          ? `3-Way Ablation (${effectiveAlerts} alerts × ${effectiveReps}x)`
          : `${ARCHITECTURE_LABELS[architectures[0]]} (${effectiveAlerts} alerts × ${effectiveReps}x)`;
      setPendingEvalConfirm({
        kind: 'benchmark',
        architectures,
        overrideConfig,
        title: label,
        estimatedCalls,
        pctOfRemaining: computePercentOfRemainingBudget(estimatedCalls, modelBudgetRem),
      });
      return;
    }

    setPendingEvalConfirm(null);
    void runBenchmark(architectures, overrideConfig);
  };

  const requestResumeBenchmark = () => {
    if (!checkpoint || isRunning) return;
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
    if (shouldWarnOver80Percent(resumeEstimatedCalls, checkpointRem)) {
      setPendingEvalConfirm({
        kind: 'resume',
        architectures: checkpoint.architectures,
        title: `Resume Evaluation (${checkpoint.completedAlertAttempts}/${checkpoint.totalAlertAttempts})`,
        estimatedCalls: resumeEstimatedCalls,
        pctOfRemaining: computePercentOfRemainingBudget(resumeEstimatedCalls, checkpointRem),
      });
      return;
    }

    handleResumeBenchmark();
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
    const csv = buildEvalRunsCsv(workspace.evalRuns);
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
              {(isDemoMode || workspace.evalRuns.some((r) => r.isRecordedDemo)) && (
                <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/35 text-[10px] font-semibold text-sky-300">
                  Recorded demo data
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
              Balanced Sample (Stratified Easy / Med / Hard)
            </label>
            <select
              id="eval-sample-size"
              value={sampleSize}
              disabled={isRunning}
              onChange={(e) => setSampleSize(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value={6}>6 alerts (Quick Smoke)</option>
              <option value={10}>10 alerts (1 Free-tier Chunk)</option>
              <option value={20}>20 alerts (2 Chunks)</option>
              <option value={40}>40 alerts (4 Chunks)</option>
              <option value={64}>64 alerts (Full Hardened Corpus)</option>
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
              onChange={(e) => setModel(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
            >
              {GEMINI_ORCHESTRATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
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
            <label htmlFor="eval-temp" className="block text-[11px] text-slate-400 mb-1">
              Temperature & KB Chunk
            </label>
            <div className="grid grid-cols-2 gap-1.5">
              <select
                id="eval-temp"
                value={temperature}
                disabled={isRunning}
                onChange={(e) => setTemperature(Number(e.target.value))}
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
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono text-[11px] text-slate-400 mr-1">
              Prompts: {SENTINEL_PROMPTS_VERSION} · Dataset:{' '}
              {workspace.alerts.length > 0
                ? `${workspace.alerts.length} queue alerts (64 scenarios)`
                : 'Built-in 64-scenario suite'}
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
                Model: {checkpoint.model} · {checkpoint.sampleAlerts.length} alerts ×{' '}
                {checkpoint.repeatCount}x · {checkpoint.architectures.join(', ')}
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

        {/* >80% Remaining Budget Confirmation Banner */}
        {pendingEvalConfirm && (
          <div
            role="alert"
            className="p-3.5 bg-orange-950/40 border border-orange-500/50 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
          >
            <div className="flex items-start gap-2 text-orange-100">
              <AlertTriangle className="w-4 h-4 text-orange-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <strong className="font-semibold text-orange-200">
                  Daily Quota Warning (&gt;80% of Remaining Budget):
                </strong>{' '}
                Running <span className="font-semibold">{pendingEvalConfirm.title}</span> is
                estimated to use{' '}
                <span className="font-mono font-semibold text-orange-300">
                  ~{pendingEvalConfirm.estimatedCalls}
                </span>{' '}
                live Gemini calls out of{' '}
                <span className="font-mono">
                  {evalRemainingBudget}/{evalDailyBudget}
                </span>{' '}
                remaining (~{pendingEvalConfirm.pctOfRemaining}%).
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
                className="px-3 py-1.5 text-xs font-semibold text-white bg-orange-600 hover:bg-orange-500 rounded-md transition-colors"
              >
                Confirm &amp; Run Anyway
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

                <div className="overflow-x-auto border border-slate-800 rounded-lg">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-3 py-2.5 font-medium">Configuration & Pinned Model</th>
                        <th className="px-3 py-2.5 font-medium text-right">Clean / Att.</th>
                        <th className="px-3 py-2.5 font-medium text-right">Fallbacks</th>
                        <th className="px-3 py-2.5 font-medium text-right">Acc / Prec / Rec</th>
                        <th className="px-3 py-2.5 font-medium text-right">F1</th>
                        <th className="px-3 py-2.5 font-medium text-right">Repeat</th>
                        <th className="px-3 py-2.5 font-medium text-right">Avg ± SD / p95</th>
                        <th className="px-3 py-2.5 font-medium text-right">Cost (SD)</th>
                        <th className="px-3 py-2.5 font-medium text-right">Judge</th>
                        <th className="px-3 py-2.5 font-medium text-right">Re-run</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                      {latestByArch.map((run) => {
                        const m = run.metrics;
                        const cleanCount = run.cleanCount ?? run.alertCount;
                        const totalAtt = run.totalAttemptedCount ?? run.alertCount;
                        const contamCount = run.contaminatedCount ?? 0;
                        const modelFb = run.fallbackModelCount ?? 0;
                        const detFb = run.deterministicFallbackCount ?? 0;
                        const totalFb = modelFb + detFb || (run.fallbackCount ?? 0);
                        const totalTok = m.totalInputTokens + m.totalOutputTokens;
                        const judgeAvg = m.judgeScores
                          ? (
                              (m.judgeScores.evidenceSupport +
                                m.judgeScores.completeness +
                                m.judgeScores.clarity) /
                              3
                            ).toFixed(2)
                          : '—';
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
                                {run.isRecordedDemo ? (
                                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-sky-500/15 border-sky-500/35 text-sky-300">
                                    Recorded demo data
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
                                        : `Contaminated (${contamCount} excl.)`}
                                    </span>
                                  )
                                )}
                                {run.usedFallbackModel && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-amber-500/15 border-amber-500/35 text-amber-300">
                                    fallback model ({run.modelUsed ?? GEMINI_MODELS.fallbackGeneration})
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] font-mono text-slate-400">
                                Pinned: {run.config.model} · T={run.config.temperature ?? 0} ·{' '}
                                {run.config.promptsVersion ?? SENTINEL_PROMPTS_VERSION} ·{' '}
                                {totalTok.toLocaleString()} tok
                              </div>
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              {cleanCount}/{totalAtt}
                            </td>
                            <td className="px-3 py-2.5 text-right whitespace-nowrap">
                              <span
                                className={
                                  totalFb > 0 || contamCount > 0
                                    ? 'text-amber-300 font-semibold'
                                    : 'text-slate-400'
                                }
                              >
                                {totalFb} ({contamCount} excl.)
                              </span>
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              {(m.accuracy * 100).toFixed(1)}% · {(m.precision * 100).toFixed(1)}% ·{' '}
                              {(m.recall * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-emerald-400 font-semibold">
                              {(m.f1 * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-sky-300 whitespace-nowrap">
                              {(m.consistencyRate * 100).toFixed(0)}% ({run.config.repeatCount}x)
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              {m.avgLatencyMs}±{m.latencyStdDevMs ?? 0} / {m.p95LatencyMs}ms
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              ${m.totalCostUsd.toFixed(4)}
                              {typeof m.costStdDevUsd === 'number' && m.costStdDevUsd > 0 ? (
                                <span className="block text-[10px] text-slate-400">
                                  ±${m.costStdDevUsd.toFixed(5)}
                                </span>
                              ) : null}
                            </td>
                            <td className="px-3 py-2.5 text-right text-amber-300 whitespace-nowrap">
                              {m.judgeScores
                                ? `${judgeAvg}/5${run.judgeSampleCount ? ` (n=${run.judgeSampleCount})` : ''}`
                                : 'Unavailable'}
                            </td>
                            <td className="px-3 py-2.5 text-right">
                              <button
                                type="button"
                                disabled={isRunning}
                                onClick={() =>
                                  requestBenchmark([run.config.architecture], {
                                    ...run.config,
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
                  </table>
                </div>

                {/* Performance Breakdown by Difficulty (Clean Non-Contaminated Runs) */}
                {latestByArch.some((r) => Boolean(r.metrics.byDifficulty)) && (
                  <div className="space-y-2 pt-2">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-semibold text-slate-200">
                        Performance by Difficulty Tier (Clean Non-Contaminated Outcomes)
                      </h4>
                      <span className="text-[11px] text-slate-400">
                        Easy vs. Medium vs. Hard (BEC, Spear-Phish, FP Traps, Compromised, MIME)
                      </span>
                    </div>
                    <div className="overflow-x-auto border border-slate-800 rounded-lg">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="px-3 py-2 font-medium">Configuration</th>
                            <th className="px-3 py-2 font-medium">Difficulty</th>
                            <th className="px-3 py-2 font-medium text-right">Clean Count</th>
                            <th className="px-3 py-2 font-medium text-right">Accuracy</th>
                            <th className="px-3 py-2 font-medium text-right">Precision</th>
                            <th className="px-3 py-2 font-medium text-right">Recall</th>
                            <th className="px-3 py-2 font-medium text-right">F1</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                          {latestByArch.flatMap((run) => {
                            const byDiff = run.metrics.byDifficulty;
                            if (!byDiff) return [];
                            return (['easy', 'medium', 'hard'] as const).map((tier) => {
                              const d = byDiff[tier];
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
                                  <td className="px-3 py-1.5 text-right text-slate-200">
                                    {d.count > 0 ? `${(d.accuracy * 100).toFixed(1)}%` : '—'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200">
                                    {d.count > 0 ? `${(d.precision * 100).toFixed(1)}%` : '—'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-slate-200">
                                    {d.count > 0 ? `${(d.recall * 100).toFixed(1)}%` : '—'}
                                  </td>
                                  <td className="px-3 py-1.5 text-right text-emerald-400 font-semibold">
                                    {d.count > 0 ? `${(d.f1 * 100).toFixed(1)}%` : '—'}
                                  </td>
                                </tr>
                              );
                            });
                          })}
                        </tbody>
                      </table>
                    </div>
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
                              ${run.metrics.totalCostUsd.toFixed(4)} · {run.metrics.throughputPerMin}/min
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
                      {inspectedRun.usedFallbackModel && (
                        <span className="px-2 py-0.5 rounded border bg-amber-500/15 border-amber-500/35 text-amber-300 text-[11px] font-mono">
                          fallback model ({inspectedRun.modelUsed ?? GEMINI_MODELS.fallbackGeneration})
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
                          Excluded (Contaminated):{' '}
                          <span className="font-mono text-amber-300">
                            {(inspectedRun.excludedAlertIds?.length ?? 0) > 0
                              ? inspectedRun.excludedAlertIds!.join(', ')
                              : '0'}
                          </span>
                        </div>
                        <div>
                          Latency Var: <span className="font-mono text-slate-300">{inspectedRun.metrics.latencyVarianceMs2 ?? 0}ms² (σ={inspectedRun.metrics.latencyStdDevMs ?? 0}ms)</span>
                        </div>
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
                            Graded blindly via {inspectedRun.judgeModel ?? GEMINI_MODELS.lite} on a bounded sample of{' '}
                            {inspectedRun.judgeSampleCount ?? 'up to 4'} clean alerts per run.
                          </p>
                        </div>
                      ) : (
                        <p className="text-xs text-slate-400">No judge scores recorded.</p>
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
                                  </div>
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                                  {out.groundTruth}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-200 whitespace-nowrap">
                                  {out.predictedVerdict}
                                </td>
                                <td className="px-3 py-2 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                                  {out.latencyMs}ms
                                </td>
                                <td className="px-3 py-2 text-right whitespace-nowrap">
                                  {out.contaminated ? (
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
            </div>
          )}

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
