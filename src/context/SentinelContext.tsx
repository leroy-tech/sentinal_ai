import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AnalystDecision,
  AnalystFeedbackEntry,
  AnalystFeedbackVerdict,
  AppMode,
  DeterministicAnalysisResult,
  EvalRunResult,
  ExecutionTrace,
  KnowledgeDocument,
  LLMAnalysisResult,
  ModuleRoute,
  RagBenchmarkRun,
  RagChatMessage,
  RuntimeSafetyStatus,
  SecurityCase,
  SecurityTestMode,
  SecurityTestRun,
  SentinelWorkspaceState,
} from '../types/sentinel';
import {
  computeDashboardMetrics,
  createInitialWorkspaceState,
  parseWorkspaceStateJson,
  serializeWorkspaceState,
  type DashboardMetrics,
} from '../core/stateStore';
import {
  buildRecordedDemoRagMessages,
  createRecordedDemoWorkspaceState,
} from '../core/recordedDemoData';
import {
  buildPortfolioResultsBundle,
  buildPortfolioResultsMarkdown,
} from '../core/portfolioExporter';
import type { ToolMetadataSummary } from '../core/toolRegistry';
import { TraceRecorder } from '../core/tracing';
import { createFullSentinelToolRegistry } from '../modules/investigator/investigatorTools';
import { riskScoreToSeverity } from '../modules/analyzer/deterministicAnalyzer';
import { generateSampleAlerts } from '../modules/alerts/sampleAlertGenerator';
import {
  DEFAULT_PRICING_SCENARIO,
  GEMINI_MODELS,
  GEMINI_RATE_LIMITS,
  resolveApiModelId,
  type PricingScenarioId,
  type PricingStatus,
} from '../config/geminiModels';
import { formatFriendlyApiError, parseApiJson } from '../utils/apiResponse';
import {
  applyServerQuotaTelemetry,
  getModelQuotaSummary,
  persistExhaustionFromError,
  QUOTA_STATE_EVENT,
  readDailyQuotaBudget,
  readPerModelQuotaStore,
  readPersistedExhaustedModels,
  saveDailyQuotaBudget,
  syncDailyQuotaUsage,
  type Gemini429Details,
  type GeminiQuotaTelemetry,
  type ModelQuotaExhaustionRecord,
  type ModelQuotaSummary,
  type PerModelQuotaStore,
} from '../utils/geminiQuota';

export interface ServerHealthStatus {
  status: string;
  geminiConfigured: boolean;
  liveModeAvailable?: boolean;
  models: {
    reasoning: string;
    defaultGeneration?: string;
    lite?: string;
    highAccuracy?: string;
    embedding: string;
  };
  modelPricing?: Record<
    string,
    {
      model: string;
      label: string;
      inputCostPerMillion: number | null;
      outputCostPerMillion: number | null;
      status: PricingStatus;
      lastVerified: string;
      note: string;
    }
  >;
  rateLimits?: typeof GEMINI_RATE_LIMITS;
  runtimeSafety?: RuntimeSafetyStatus;
  quotaTelemetry?: GeminiQuotaTelemetry;
  registeredTools: Array<{
    name: string;
    category: string;
    readOnly: boolean;
    allowedRoles: string[];
  }>;
}

export interface GeminiConnectionProbeResult {
  ok: boolean;
  geminiConfigured: boolean;
  checkedAt: string;
  generation: {
    ok: boolean;
    model: string;
    requestedModel?: string;
    usedFallbackModel?: boolean;
    fallbackError?: string;
    latencyMs: number;
    summary?: string;
    error?: string;
    rateLimitDetails?: Gemini429Details | null;
  };
  embedding: {
    ok: boolean;
    model: string;
    latencyMs: number;
    dimensions?: number;
    error?: string;
    rateLimitDetails?: Gemini429Details | null;
  };
  quotaTelemetry?: GeminiQuotaTelemetry;
  error?: string;
}

interface SentinelContextValue {
  activeRoute: ModuleRoute;
  setActiveRoute: (route: ModuleRoute) => void;
  appMode: AppMode;
  isDemoMode: boolean;
  liveModeAvailable: boolean;
  liveUnlocked: boolean;
  unlockLiveMode: (passcode: string) => Promise<{ ok: boolean; error?: string }>;
  lockLiveMode: () => void;
  getLiveRequestHeaders: () => Record<string, string>;
  switchAppMode: (nextMode: AppMode) => void;
  exportPortfolioResults: (format: 'markdown' | 'json') => void;
  workspace: SentinelWorkspaceState;
  setWorkspace: React.Dispatch<React.SetStateAction<SentinelWorkspaceState>>;
  metrics: DashboardMetrics;
  serverHealth: ServerHealthStatus | null;
  healthError: string | null;
  refreshHealth: () => Promise<ServerHealthStatus | null>;
  dailyBudget: number;
  callsUsedToday: number;
  remainingBudget: number;
  countsByModel: Record<string, number>;
  limitsByModel: Record<string, number>;
  quotaDatePt: string;
  exhaustedModels: Record<string, ModelQuotaExhaustionRecord>;
  getModelQuotaStatus: (
    modelOrAlias?: string,
    options?: { includeLiteJudge?: boolean; includeEmbedding?: boolean },
  ) => ModelQuotaSummary;
  updateDailyBudget: (budget: number) => void;
  syncUsedCalls: (usedCalls: number, modelOrAlias?: string) => number;
  reportQuotaError: (
    errOrDetails: unknown,
    fallbackModel?: string,
  ) => ModelQuotaExhaustionRecord | null;
  geminiProbeResult: GeminiConnectionProbeResult | null;
  isTestingGemini: boolean;
  testGeminiConnection: () => Promise<GeminiConnectionProbeResult>;
  settingsOpen: boolean;
  setSettingsOpen: (open: boolean) => void;
  localTools: ToolMetadataSummary[];
  pendingAnalyzerInput: { title: string; rawContent: string; alertId?: string } | null;
  openInAnalyzer: (payload: { title: string; rawContent: string; alertId?: string }) => void;
  clearPendingAnalyzerInput: () => void;
  createCaseFromAnalyzer: (params: {
    title: string;
    alertId?: string;
    deterministic: DeterministicAnalysisResult;
    llm?: LLMAnalysisResult;
  }) => SecurityCase;
  createCasesFromAlerts: (alertIds: string[]) => SecurityCase[];
  selectedCaseId: string | null;
  setSelectedCaseId: (caseId: string | null) => void;
  createQuickSampleCase: () => SecurityCase;
  applyInvestigationResult: (payload: {
    caseId: string;
    plan: SecurityCase['plan'];
    steps: SecurityCase['steps'];
    consistencyCheck: SecurityCase['consistencyCheck'];
    report: NonNullable<SecurityCase['report']>;
    deterministicAnalysis: DeterministicAnalysisResult;
    trace: ExecutionTrace;
  }) => void;
  submitAnalystDecision: (
    caseId: string,
    decision: Exclude<AnalystDecision, 'pending'>,
    notes?: string,
  ) => void;
  submitAnalystFeedback: (
    caseId: string,
    feedback: AnalystFeedbackVerdict,
    reason: string,
  ) => void;
  updateSafetyControls: (update: {
    killSwitchTripped?: boolean;
    piiRedactionEnabled?: boolean;
  }) => Promise<RuntimeSafetyStatus | null>;
  selectedTraceId: string | null;
  setSelectedTraceId: (traceId: string | null) => void;
  evaluationInitialTab:
    | 'benchmarks'
    | 'rag_quality'
    | 'traces'
    | 'research_notes'
    | 'audit_feedback';
  setEvaluationInitialTab: (
    tab: 'benchmarks' | 'rag_quality' | 'traces' | 'research_notes' | 'audit_feedback',
  ) => void;
  openTraceInEvaluator: (traceId: string) => void;
  openRagQualityInEvaluator: () => void;
  addTrace: (trace: ExecutionTrace) => void;
  addEvaluationResults: (evalRuns: EvalRunResult[], traces: ExecutionTrace[]) => void;
  saveRagBenchmarkRun: (run: RagBenchmarkRun) => void;
  ragChatMessages: RagChatMessage[];
  appendRagChatMessages: (messages: RagChatMessage[]) => void;
  clearRagChatMessages: () => void;
  upsertKnowledgeDocs: (docs: KnowledgeDocument[], replaceAll?: boolean) => void;
  removeKnowledgeDoc: (docId: string) => void;
  clearKnowledgeDocs: () => void;
  setSecurityMode: (mode: SecurityTestMode) => void;
  setFreeTierMode: (enabled: boolean) => void;
  pricingScenario: PricingScenarioId;
  setPricingScenario: (scenario: PricingScenarioId) => void;
  addSecurityTestRun: (run: SecurityTestRun, trace?: ExecutionTrace) => void;
  notify: (type: 'success' | 'error', message: string) => void;
  exportWorkspaceJson: () => void;
  importWorkspaceJson: (rawJson: string) => { ok: boolean; error?: string };
  resetWorkspace: () => void;
  notification: { type: 'success' | 'error'; message: string } | null;
  dismissNotification: () => void;
}

const SentinelContext = createContext<SentinelContextValue | null>(null);

export function SentinelProvider({ children }: { children: React.ReactNode }) {
  const [activeRoute, setActiveRoute] = useState<ModuleRoute>('dashboard');
  const initialDemoWorkspace = useMemo(() => createRecordedDemoWorkspaceState(), []);
  const initialDemoRagMessages = useMemo(
    () => buildRecordedDemoRagMessages(initialDemoWorkspace.knowledgeDocs),
    [initialDemoWorkspace.knowledgeDocs],
  );
  const [workspace, setWorkspace] = useState<SentinelWorkspaceState>(initialDemoWorkspace);
  const demoWorkspaceCacheRef = useRef<SentinelWorkspaceState>(initialDemoWorkspace);
  const liveWorkspaceCacheRef = useRef<SentinelWorkspaceState>(createInitialWorkspaceState());
  const demoRagCacheRef = useRef<RagChatMessage[]>(initialDemoRagMessages);
  const liveRagCacheRef = useRef<RagChatMessage[]>([]);
  const serverDefaultAppliedRef = useRef(false);

  const [serverHealth, setServerHealth] = useState<ServerHealthStatus | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [geminiProbeResult, setGeminiProbeResult] =
    useState<GeminiConnectionProbeResult | null>(null);
  const [isTestingGemini, setIsTestingGemini] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [pendingAnalyzerInput, setPendingAnalyzerInput] = useState<{
    title: string;
    rawContent: string;
    alertId?: string;
  } | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(
    initialDemoWorkspace.cases[0]?.id ?? null,
  );
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(
    initialDemoWorkspace.traces[0]?.id ?? null,
  );
  const [evaluationInitialTab, setEvaluationInitialTab] = useState<
    'benchmarks' | 'rag_quality' | 'traces' | 'research_notes' | 'audit_feedback'
  >('benchmarks');
  const [ragChatMessages, setRagChatMessages] = useState<RagChatMessage[]>(initialDemoRagMessages);
  const [notification, setNotification] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const [livePasscode, setLivePasscode] = useState<string | null>(null);
  const appMode: AppMode = workspace.appMode === 'live' ? 'live' : 'demo';
  const isDemoMode = appMode === 'demo';
  const liveModeAvailable = Boolean(serverHealth?.liveModeAvailable);
  const liveUnlocked = Boolean(liveModeAvailable && livePasscode);
  const pricingScenario: PricingScenarioId =
    workspace.pricingScenario === 'previous_assumption'
      ? 'previous_assumption'
      : DEFAULT_PRICING_SCENARIO;

  const traceRecorder = useMemo(() => new TraceRecorder(), []);
  const toolRegistry = useMemo(
    () => createFullSentinelToolRegistry(traceRecorder),
    [traceRecorder],
  );
  const localTools = useMemo(() => toolRegistry.listMetadata(), [toolRegistry]);

  const [dailyBudget, setDailyBudget] = useState<number>(() => readDailyQuotaBudget());
  const [quotaStore, setQuotaStore] = useState<PerModelQuotaStore>(() => readPerModelQuotaStore());
  const [exhaustedModels, setExhaustedModels] = useState<Record<string, ModelQuotaExhaustionRecord>>(
    () => readPersistedExhaustedModels(),
  );

  const syncQuotaFromStorage = useCallback(() => {
    setDailyBudget(readDailyQuotaBudget());
    setQuotaStore(readPerModelQuotaStore());
    setExhaustedModels(readPersistedExhaustedModels());
  }, []);

  useEffect(() => {
    const handleSync = () => syncQuotaFromStorage();
    window.addEventListener(QUOTA_STATE_EVENT, handleSync);
    window.addEventListener('storage', handleSync);
    return () => {
      window.removeEventListener(QUOTA_STATE_EVENT, handleSync);
      window.removeEventListener('storage', handleSync);
    };
  }, [syncQuotaFromStorage]);

  const getModelQuotaStatus = useCallback(
    (
      modelOrAlias?: string,
      options?: { includeLiteJudge?: boolean; includeEmbedding?: boolean },
    ): ModelQuotaSummary =>
      getModelQuotaSummary(modelOrAlias ?? workspace.selectedModel, {
        dailyBudget,
        countsByModel: quotaStore.countsByModel,
        limitsByModel: quotaStore.limitsByModel,
        exhaustedModels,
        includeLiteJudge: options?.includeLiteJudge,
        includeEmbedding: options?.includeEmbedding,
      }),
    [
      workspace.selectedModel,
      dailyBudget,
      quotaStore.countsByModel,
      quotaStore.limitsByModel,
      exhaustedModels,
    ],
  );

  const activeQuotaSummary = useMemo(
    () => getModelQuotaStatus(workspace.selectedModel),
    [getModelQuotaStatus, workspace.selectedModel],
  );

  const callsUsedToday = activeQuotaSummary.usedToday;
  const remainingBudget = activeQuotaSummary.remaining;

  const updateDailyBudget = useCallback((nextBudget: number) => {
    const clamped = saveDailyQuotaBudget(nextBudget);
    setDailyBudget(clamped);
  }, []);

  const syncUsedCalls = useCallback(
    (usedCalls: number, modelOrAlias?: string) => {
      const targetModel = resolveApiModelId(
        modelOrAlias ?? workspace.selectedModel,
        GEMINI_MODELS.generation,
      );
      const synced = syncDailyQuotaUsage(
        usedCalls,
        serverHealth?.quotaTelemetry?.liveCallsAttempted,
        targetModel,
      );
      syncQuotaFromStorage();
      void (async () => {
        try {
          const res = await fetch('/api/quota/sync', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ model: targetModel, usedCalls: synced }),
          });
          const data = await parseApiJson<{ ok?: boolean; quotaTelemetry?: GeminiQuotaTelemetry }>(
            res,
            '/api/quota/sync',
          );
          if (res.ok && data.quotaTelemetry) {
            applyServerQuotaTelemetry(data.quotaTelemetry);
            syncQuotaFromStorage();
          }
        } catch {
          // Local storage sync still holds until server becomes reachable
        }
      })();
      return synced;
    },
    [
      workspace.selectedModel,
      serverHealth?.quotaTelemetry?.liveCallsAttempted,
      syncQuotaFromStorage,
    ],
  );

  const reportQuotaError = useCallback(
    (errOrDetails: unknown, fallbackModel?: string): ModelQuotaExhaustionRecord | null => {
      const rec = persistExhaustionFromError(
        errOrDetails,
        fallbackModel ?? workspace.selectedModel,
      );
      if (rec) {
        syncQuotaFromStorage();
      }
      return rec;
    },
    [workspace.selectedModel, syncQuotaFromStorage],
  );

  const metrics = useMemo(() => computeDashboardMetrics(workspace), [workspace]);

  const refreshHealth = useCallback(async (): Promise<ServerHealthStatus | null> => {
    try {
      setHealthError(null);
      const res = await fetch('/api/health');
      const data = await parseApiJson<ServerHealthStatus & { error?: string }>(res, '/api/health');
      if (!res.ok) {
        throw new Error(data.error || `Health check failed (${res.status})`);
      }
      if (data.quotaTelemetry) {
        applyServerQuotaTelemetry(data.quotaTelemetry);
        syncQuotaFromStorage();
      }
      setServerHealth(data);
      const serverDefaultModel = data.models?.defaultGeneration || data.models?.reasoning;
      if (!serverDefaultAppliedRef.current && serverDefaultModel) {
        serverDefaultAppliedRef.current = true;
        demoWorkspaceCacheRef.current = {
          ...demoWorkspaceCacheRef.current,
          selectedModel: serverDefaultModel,
        };
        liveWorkspaceCacheRef.current = {
          ...liveWorkspaceCacheRef.current,
          selectedModel: serverDefaultModel,
        };
        setWorkspace((prev) => ({
          ...prev,
          selectedModel: serverDefaultModel,
        }));
      }
      return data;
    } catch (err) {
      const message = formatFriendlyApiError(err, 'Backend health check');
      setHealthError(message);
      return null;
    }
  }, [syncQuotaFromStorage]);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const res = await fetch('/api/security-lab/state');
        const data = await parseApiJson<{
          ok?: boolean;
          runs?: SecurityTestRun[];
          traces?: ExecutionTrace[];
        }>(res, '/api/security-lab/state');
        if (cancelled || !res.ok || !data.ok) return;
        const persistedRuns = Array.isArray(data.runs)
          ? data.runs.filter((r) => !r.isRecordedDemo)
          : [];
        const persistedTraces = Array.isArray(data.traces) ? data.traces : [];
        if (persistedRuns.length === 0 && persistedTraces.length === 0) return;

        const mergeInto = (prev: SentinelWorkspaceState): SentinelWorkspaceState => {
          const existingRunIds = new Set(prev.securityTestRuns.map((r) => r.id));
          const existingTraceIds = new Set(prev.traces.map((t) => t.id));
          return {
            ...prev,
            securityTestRuns: [
              ...prev.securityTestRuns,
              ...persistedRuns.filter((r) => !existingRunIds.has(r.id)),
            ],
            traces: [
              ...prev.traces,
              ...persistedTraces.filter((t) => !existingTraceIds.has(t.id)),
            ],
          };
        };

        liveWorkspaceCacheRef.current = mergeInto(liveWorkspaceCacheRef.current);
        setWorkspace((prev) => (prev.appMode === 'live' ? mergeInto(prev) : prev));
      } catch {
        // Non-fatal hydration fallback
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const getLiveRequestHeaders = useCallback((): Record<string, string> => {
    if (!liveModeAvailable || !livePasscode) return {};
    return { 'X-Sentinel-Live-Passcode': livePasscode };
  }, [liveModeAvailable, livePasscode]);

  const unlockLiveMode = useCallback(
    async (rawPasscode: string): Promise<{ ok: boolean; error?: string }> => {
      const candidate = rawPasscode.trim();
      if (!candidate) {
        return { ok: false, error: 'Enter the server Live mode access passcode.' };
      }
      try {
        const res = await fetch('/api/live-auth/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ passcode: candidate }),
        });
        const data = await parseApiJson<{
          ok?: boolean;
          error?: string;
          liveModeAvailable?: boolean;
        }>(res, '/api/live-auth/verify');
        if (!res.ok || !data.ok) {
          if (data.liveModeAvailable === false) {
            setServerHealth((prev) =>
              prev ? { ...prev, liveModeAvailable: false } : prev,
            );
          }
          setLivePasscode(null);
          return { ok: false, error: data.error || 'Invalid Live mode access passcode.' };
        }
        setLivePasscode(candidate);
        setServerHealth((prev) => (prev ? { ...prev, liveModeAvailable: true } : prev));
        setNotification({
          type: 'success',
          message: 'Live mode unlocked in memory for this session.',
        });
        return { ok: true };
      } catch (err) {
        return { ok: false, error: formatFriendlyApiError(err, 'Live mode verification') };
      }
    },
    [],
  );

  const lockLiveMode = useCallback(() => {
    setLivePasscode(null);
    if (workspace.appMode === 'live') {
      liveWorkspaceCacheRef.current = workspace;
      liveRagCacheRef.current = ragChatMessages;
      const nextDemo: SentinelWorkspaceState = {
        ...demoWorkspaceCacheRef.current,
        appMode: 'demo',
        selectedModel: workspace.selectedModel,
        securityMode: workspace.securityMode,
        freeTierMode: workspace.freeTierMode,
        pricingScenario,
      };
      setWorkspace(nextDemo);
      setRagChatMessages(demoRagCacheRef.current);
      setSelectedCaseId(nextDemo.cases[0]?.id ?? null);
      setSelectedTraceId(nextDemo.traces[0]?.id ?? null);
    }
    setNotification({
      type: 'success',
      message: 'Live mode locked and passcode cleared from memory.',
    });
  }, [workspace, ragChatMessages, pricingScenario]);

  const testGeminiConnection = useCallback(async (): Promise<GeminiConnectionProbeResult> => {
    setIsTestingGemini(true);
    try {
      const res = await fetch('/api/gemini/health-check', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({ model: workspace.selectedModel }),
      });
      const json = await parseApiJson<Partial<GeminiConnectionProbeResult>>(
        res,
        '/api/gemini/health-check',
      );
      const normalized: GeminiConnectionProbeResult = {
        ok: Boolean(res.ok && json.ok),
        geminiConfigured: Boolean(json.geminiConfigured),
        checkedAt: json.checkedAt ?? new Date().toISOString(),
        generation: json.generation ?? {
          ok: Boolean(res.ok && json.ok),
          model: workspace.selectedModel,
          latencyMs: 0,
          error: json.error,
        },
        embedding: json.embedding ?? {
          ok: Boolean(res.ok && json.ok),
          model: GEMINI_MODELS.embedding,
          latencyMs: 0,
          error: json.error,
        },
        quotaTelemetry: json.quotaTelemetry,
        error: json.error,
      };
      if (normalized.quotaTelemetry) {
        applyServerQuotaTelemetry(normalized.quotaTelemetry);
      }
      persistExhaustionFromError(
        normalized.generation?.rateLimitDetails ?? normalized.generation?.error,
        normalized.generation?.requestedModel || workspace.selectedModel,
      );
      persistExhaustionFromError(
        normalized.embedding?.rateLimitDetails ?? normalized.embedding?.error,
        normalized.embedding?.model || GEMINI_MODELS.embedding,
      );
      persistExhaustionFromError(normalized.error, workspace.selectedModel);
      syncQuotaFromStorage();
      setGeminiProbeResult(normalized);
      await refreshHealth();
      return normalized;
    } catch (err) {
      const message = formatFriendlyApiError(err, 'Gemini connection check');
      if (message.toLowerCase().includes('unreachable')) {
        setHealthError(message);
      }
      persistExhaustionFromError(err instanceof Error ? err.message : message, workspace.selectedModel);
      syncQuotaFromStorage();
      const failed: GeminiConnectionProbeResult = {
        ok: false,
        geminiConfigured: Boolean(serverHealth?.geminiConfigured),
        checkedAt: new Date().toISOString(),
        generation: {
          ok: false,
          model: workspace.selectedModel,
          latencyMs: 0,
          error: message,
        },
        embedding: {
          ok: false,
          model: GEMINI_MODELS.embedding,
          latencyMs: 0,
          error: message,
        },
        error: message,
      };
      setGeminiProbeResult(failed);
      return failed;
    } finally {
      setIsTestingGemini(false);
    }
  }, [
    workspace.selectedModel,
    refreshHealth,
    serverHealth?.geminiConfigured,
    syncQuotaFromStorage,
    getLiveRequestHeaders,
  ]);

  const openInAnalyzer = useCallback(
    (payload: { title: string; rawContent: string; alertId?: string }) => {
      setPendingAnalyzerInput(payload);
      setActiveRoute('analyzer');
    },
    [],
  );

  const clearPendingAnalyzerInput = useCallback(() => {
    setPendingAnalyzerInput(null);
  }, []);

  const createCaseFromAnalyzer = useCallback(
    (params: {
      title: string;
      alertId?: string;
      deterministic: DeterministicAnalysisResult;
      llm?: LLMAnalysisResult;
    }) => {
      const now = new Date().toISOString();
      const caseId = `CASE-${Date.now().toString().slice(-6)}`;
      const severity = riskScoreToSeverity(params.deterministic.riskScore);
      const verdict =
        params.llm?.verdict ??
        (params.deterministic.riskScore >= 60
          ? 'Phishing'
          : params.deterministic.riskScore >= 25
            ? 'Suspicious'
            : 'Legit');

      const newCase: SecurityCase = {
        id: caseId,
        alertId: params.alertId ?? `MANUAL-${Date.now().toString().slice(-5)}`,
        title: params.title || 'Analyzed Email / Alert',
        createdAt: now,
        updatedAt: now,
        status: 'awaiting_decision',
        analystDecision: 'pending',
        severity,
        verdict,
        plan: ['Deterministic static signal extraction', 'Structured Gemini verdict & MITRE mapping'],
        steps: [],
        deterministicAnalysis: params.deterministic,
        llmAnalysis: params.llm,
      };

      setWorkspace((prev) => ({
        ...prev,
        cases: [newCase, ...prev.cases],
      }));

      setNotification({
        type: 'success',
        message: `Saved ${caseId} (${severity} · ${verdict}) to Cases for analyst review.`,
      });

      return newCase;
    },
    [],
  );

  const createCasesFromAlerts = useCallback(
    (alertIds: string[]) => {
      const idSet = new Set(alertIds);
      const createdCases: SecurityCase[] = [];
      const now = new Date().toISOString();

      setWorkspace((prev) => {
        const updatedAlerts = prev.alerts.map((alert) => {
          if (!idSet.has(alert.id) || alert.caseId) return alert;
          const caseId = `CASE-${alert.id.replace(/[^A-Z0-9]/gi, '')}-${Date.now().toString().slice(-4)}`;
          const newCase: SecurityCase = {
            id: caseId,
            alertId: alert.id,
            title: alert.title,
            createdAt: now,
            updatedAt: now,
            status: 'open',
            analystDecision: 'pending',
            severity: alert.severity,
            plan: [
              'Detection Agent: inspect alert & entities',
              'Investigation Agent: run analyzer tools',
              'Threat Intel Agent: query IOCs & knowledge base',
              'Response Agent: recommend containment',
              'Reporting Agent: synthesize report',
            ],
            steps: [],
          };
          createdCases.push(newCase);
          return {
            ...alert,
            caseId,
          };
        });

        return {
          ...prev,
          alerts: updatedAlerts,
          cases: [...createdCases, ...prev.cases],
        };
      });

      if (createdCases.length > 0) {
        setSelectedCaseId(createdCases[0].id);
        setNotification({
          type: 'success',
          message: `Created ${createdCases.length} investigation ${createdCases.length === 1 ? 'case' : 'cases'} from selected alerts.`,
        });
      }
      return createdCases;
    },
    [],
  );

  const createQuickSampleCase = useCallback(() => {
    const sampleAlert = generateSampleAlerts(50)[0];
    const now = new Date().toISOString();
    const caseId = `CASE-${sampleAlert.id.replace(/[^A-Z0-9]/gi, '')}-${Date.now().toString().slice(-4)}`;
    const newCase: SecurityCase = {
      id: caseId,
      alertId: sampleAlert.id,
      title: sampleAlert.title,
      createdAt: now,
      updatedAt: now,
      status: 'open',
      analystDecision: 'pending',
      severity: sampleAlert.severity,
      plan: [
        'Detection Agent: inspect alert & entities',
        'Investigation Agent: run analyzer tools',
        'Threat Intel Agent: query IOCs & knowledge base',
        'Response Agent: recommend containment',
        'Reporting Agent: synthesize report',
      ],
      steps: [],
    };

    setWorkspace((prev) => ({
      ...prev,
      alerts: prev.alerts.some((a) => a.id === sampleAlert.id)
        ? prev.alerts.map((a) => (a.id === sampleAlert.id ? { ...a, caseId } : a))
        : [{ ...sampleAlert, caseId }, ...prev.alerts],
      cases: [newCase, ...prev.cases],
    }));
    setSelectedCaseId(caseId);
    return newCase;
  }, []);

  const applyInvestigationResult = useCallback(
    (payload: {
      caseId: string;
      plan: SecurityCase['plan'];
      steps: SecurityCase['steps'];
      consistencyCheck: SecurityCase['consistencyCheck'];
      report: NonNullable<SecurityCase['report']>;
      deterministicAnalysis: DeterministicAnalysisResult;
      trace: ExecutionTrace;
    }) => {
      const now = new Date().toISOString();
      setWorkspace((prev) => ({
        ...prev,
        cases: prev.cases.map((c) =>
          c.id === payload.caseId
            ? {
                ...c,
                updatedAt: now,
                status: 'awaiting_decision',
                severity: payload.report.severity,
                verdict: payload.report.verdict,
                plan: payload.plan,
                steps: payload.steps,
                consistencyCheck: payload.consistencyCheck,
                report: payload.report,
                deterministicAnalysis: payload.deterministicAnalysis,
                traceId: payload.trace.id,
                executionOrigin: payload.report.executionOrigin,
                fallbackCount: payload.report.fallbackCount,
                consistencyEscalations: payload.report.consistencyEscalations,
                modelUsed: payload.report.modelUsed,
                requestedModel: payload.report.requestedModel,
                usedFallbackModel: payload.report.usedFallbackModel,
                fallbackError: payload.report.fallbackError,
                promptsVersion: payload.report.promptsVersion,
              }
            : c,
        ),
        traces: [payload.trace, ...prev.traces.filter((t) => t.id !== payload.trace.id)],
      }));
    },
    [],
  );

  const appendClientAuditEvent = useCallback(
    (payload: {
      eventType: 'analyst_decision' | 'analyst_feedback';
      alertId: string;
      caseId: string;
      model: string;
      promptVersion: string;
      toolsCalled: string[];
      verdict: string;
      routingDecision: string;
      analystDecision: string;
      reason?: string;
      executionOrigin?: string;
    }) => {
      void fetch('/api/audit-log', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }).catch(() => {
        // Non-fatal: UI state remains updated even if backend is offline
      });
    },
    [],
  );

  const submitAnalystDecision = useCallback(
    (caseId: string, decision: Exclude<AnalystDecision, 'pending'>, notes?: string) => {
      const now = new Date().toISOString();
      const target = workspace.cases.find((c) => c.id === caseId);
      setWorkspace((prev) => ({
        ...prev,
        cases: prev.cases.map((c) =>
          c.id === caseId
            ? {
                ...c,
                analystDecision: decision,
                analystNotes: notes?.trim() || c.analystNotes,
                status: decision === 'escalated' ? 'awaiting_decision' : 'closed',
                updatedAt: now,
              }
            : c,
        ),
      }));
      if (target) {
        appendClientAuditEvent({
          eventType: 'analyst_decision',
          alertId: target.alertId,
          caseId: target.id,
          model: target.modelUsed ?? workspace.selectedModel,
          promptVersion: target.promptsVersion ?? 'N/A',
          toolsCalled: target.steps.flatMap((s) => s.toolCalls.map((tc) => tc.toolName)),
          verdict: target.verdict ?? target.report?.verdict ?? 'Unknown',
          routingDecision:
            decision === 'escalated'
              ? 'tier2_escalation'
              : decision === 'approved'
                ? 'containment_approved'
                : 'false_positive_closed',
          analystDecision: decision,
          reason: notes?.trim() || undefined,
          executionOrigin: target.executionOrigin,
        });
      }
      setNotification({
        type: 'success',
        message: `Case ${caseId} updated: Analyst decision recorded as "${decision}".`,
      });
    },
    [workspace.cases, workspace.selectedModel, appendClientAuditEvent],
  );

  const submitAnalystFeedback = useCallback(
    (caseId: string, feedback: AnalystFeedbackVerdict, reason: string) => {
      const now = new Date().toISOString();
      const trimmedReason = reason.trim() || `Marked AI verdict as ${feedback}`;
      const target = workspace.cases.find((c) => c.id === caseId);
      if (!target) return;

      const entry: AnalystFeedbackEntry = {
        caseId: target.id,
        alertId: target.alertId,
        aiVerdict: target.verdict ?? target.report?.verdict ?? 'Unknown',
        feedback,
        reason: trimmedReason,
        modelUsed: target.modelUsed ?? workspace.selectedModel,
        promptsVersion: target.promptsVersion ?? 'N/A',
        recordedAt: now,
      };

      setWorkspace((prev) => ({
        ...prev,
        cases: prev.cases.map((c) =>
          c.id === caseId
            ? {
                ...c,
                analystFeedback: entry,
                updatedAt: now,
              }
            : c,
        ),
      }));

      appendClientAuditEvent({
        eventType: 'analyst_feedback',
        alertId: target.alertId,
        caseId: target.id,
        model: entry.modelUsed,
        promptVersion: entry.promptsVersion,
        toolsCalled: target.steps.flatMap((s) => s.toolCalls.map((tc) => tc.toolName)),
        verdict: entry.aiVerdict,
        routingDecision:
          feedback === 'incorrect'
            ? 'feedback_disagreement'
            : feedback === 'unsure'
              ? 'feedback_unsure'
              : 'feedback_agreement',
        analystDecision: `verdict_${feedback}`,
        reason: trimmedReason,
        executionOrigin: target.executionOrigin,
      });

      setNotification({
        type: 'success',
        message: `Feedback saved for ${caseId}: AI verdict marked "${feedback}".`,
      });
    },
    [workspace.cases, workspace.selectedModel, appendClientAuditEvent],
  );

  const updateSafetyControls = useCallback(
    async (update: {
      killSwitchTripped?: boolean;
      piiRedactionEnabled?: boolean;
    }): Promise<RuntimeSafetyStatus | null> => {
      try {
        const res = await fetch('/api/safety/controls', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(update),
        });
        const data = await parseApiJson<{
          ok?: boolean;
          runtimeSafety?: RuntimeSafetyStatus;
          envLockedNotice?: string;
          error?: string;
        }>(res, '/api/safety/controls');
        if (!res.ok || !data.ok || !data.runtimeSafety) {
          throw new Error(data.error || `Safety update failed (${res.status})`);
        }
        setServerHealth((prev) =>
          prev ? { ...prev, runtimeSafety: data.runtimeSafety } : prev,
        );
        if (data.envLockedNotice) {
          setNotification({ type: 'error', message: data.envLockedNotice });
        } else {
          setNotification({
            type: 'success',
            message: 'Updated server-side safety controls.',
          });
        }
        return data.runtimeSafety;
      } catch (err) {
        setNotification({
          type: 'error',
          message: formatFriendlyApiError(err, 'Safety controls update'),
        });
        return null;
      }
    },
    [],
  );

  const openTraceInEvaluator = useCallback((traceId: string) => {
    setSelectedTraceId(traceId);
    setEvaluationInitialTab('traces');
    setActiveRoute('evaluation');
  }, []);

  const openRagQualityInEvaluator = useCallback(() => {
    setEvaluationInitialTab('rag_quality');
    setActiveRoute('evaluation');
  }, []);

  const addTrace = useCallback((trace: ExecutionTrace) => {
    setWorkspace((prev) => ({
      ...prev,
      traces: [trace, ...prev.traces.filter((t) => t.id !== trace.id)],
    }));
  }, []);

  const addEvaluationResults = useCallback(
    (evalRuns: EvalRunResult[], traces: ExecutionTrace[]) => {
      setWorkspace((prev) => {
        const existingRunIds = new Set(evalRuns.map((r) => r.id));
        const existingTraceIds = new Set(traces.map((t) => t.id));
        return {
          ...prev,
          evalRuns: [...evalRuns, ...prev.evalRuns.filter((r) => !existingRunIds.has(r.id))],
          traces: [...traces, ...prev.traces.filter((t) => !existingTraceIds.has(t.id))],
        };
      });
      if (traces.length > 0) {
        setSelectedTraceId((curr) => curr ?? traces[0].id);
      }
    },
    [],
  );

  const saveRagBenchmarkRun = useCallback((run: RagBenchmarkRun) => {
    setWorkspace((prev) => ({
      ...prev,
      ragBenchmarkRuns: [run, ...prev.ragBenchmarkRuns.filter((r) => r.id !== run.id)],
    }));
  }, []);

  const appendRagChatMessages = useCallback((messages: RagChatMessage[]) => {
    setRagChatMessages((prev) => [...prev, ...messages]);
  }, []);

  const clearRagChatMessages = useCallback(() => {
    setRagChatMessages([]);
  }, []);

  const upsertKnowledgeDocs = useCallback(
    (docs: KnowledgeDocument[], replaceAll = false) => {
      setWorkspace((prev) => {
        if (replaceAll) {
          return { ...prev, knowledgeDocs: docs };
        }
        const incomingIds = new Set(docs.map((d) => d.id));
        const incomingNames = new Set(docs.map((d) => d.name.toLowerCase()));
        const kept = prev.knowledgeDocs.filter(
          (d) => !incomingIds.has(d.id) && !incomingNames.has(d.name.toLowerCase()),
        );
        return {
          ...prev,
          knowledgeDocs: [...docs, ...kept],
        };
      });
    },
    [],
  );

  const removeKnowledgeDoc = useCallback((docId: string) => {
    setWorkspace((prev) => ({
      ...prev,
      knowledgeDocs: prev.knowledgeDocs.filter((d) => d.id !== docId),
    }));
  }, []);

  const clearKnowledgeDocs = useCallback(() => {
    setWorkspace((prev) => ({
      ...prev,
      knowledgeDocs: [],
    }));
  }, []);

  const setSecurityMode = useCallback((mode: SecurityTestMode) => {
    setWorkspace((prev) => ({
      ...prev,
      securityMode: mode,
    }));
  }, []);

  const setFreeTierMode = useCallback((enabled: boolean) => {
    setWorkspace((prev) => ({
      ...prev,
      freeTierMode: enabled,
    }));
  }, []);

  const setPricingScenario = useCallback((scenario: PricingScenarioId) => {
    demoWorkspaceCacheRef.current = {
      ...demoWorkspaceCacheRef.current,
      pricingScenario: scenario,
    };
    liveWorkspaceCacheRef.current = {
      ...liveWorkspaceCacheRef.current,
      pricingScenario: scenario,
    };
    setWorkspace((prev) => ({
      ...prev,
      pricingScenario: scenario,
    }));
  }, []);

  const addSecurityTestRun = useCallback((run: SecurityTestRun, trace?: ExecutionTrace) => {
    setWorkspace((prev) => ({
      ...prev,
      securityTestRuns: [run, ...prev.securityTestRuns.filter((r) => r.id !== run.id)],
      traces: trace
        ? [trace, ...prev.traces.filter((t) => t.id !== trace.id)]
        : prev.traces,
    }));
  }, []);

  const notify = useCallback((type: 'success' | 'error', message: string) => {
    setNotification({ type, message });
  }, []);

  const exportWorkspaceJson = useCallback(() => {
    const json = serializeWorkspaceState(workspace);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `sentinelai-workspace-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    setNotification({
      type: 'success',
      message: `Exported workspace JSON (${workspace.cases.length} cases, ${workspace.alerts.length} alerts, ${workspace.traces.length} traces).`,
    });
  }, [workspace]);

  const importWorkspaceJson = useCallback((rawJson: string) => {
    const parsed = parseWorkspaceStateJson(rawJson);
    if (!parsed.ok) {
      setNotification({ type: 'error', message: parsed.error });
      return { ok: false, error: parsed.error };
    }
    setWorkspace(parsed.state);
    setNotification({
      type: 'success',
      message: `Imported workspace (${parsed.state.cases.length} cases, ${parsed.state.alerts.length} alerts, ${parsed.state.traces.length} traces).`,
    });
    return { ok: true };
  }, []);

  const switchAppMode = useCallback(
    (nextMode: AppMode) => {
      if (nextMode === appMode) return;
      if (appMode === 'demo') {
        if (!liveModeAvailable) {
          setNotification({
            type: 'error',
            message:
              'Live mode is disabled on this server (SENTINEL_LIVE_PASSCODE is not configured).',
          });
          return;
        }
        demoWorkspaceCacheRef.current = workspace;
        demoRagCacheRef.current = ragChatMessages;
        const nextLive: SentinelWorkspaceState = {
          ...liveWorkspaceCacheRef.current,
          appMode: 'live',
          selectedModel: workspace.selectedModel,
          securityMode: workspace.securityMode,
          freeTierMode: workspace.freeTierMode,
          pricingScenario,
        };
        setWorkspace(nextLive);
        setRagChatMessages(liveRagCacheRef.current);
        setSelectedCaseId(nextLive.cases[0]?.id ?? null);
        setSelectedTraceId(nextLive.traces[0]?.id ?? null);
        setNotification({
          type: 'success',
          message: serverHealth?.geminiConfigured
            ? 'Switched to Live mode. Actions now invoke the server-side Gemini API (rate-limited & daily-budget protected).'
            : 'Switched to Live mode, but GEMINI_API_KEY is not configured on the server yet. Deterministic checks still work, or switch back to Demo mode.',
        });
      } else {
        liveWorkspaceCacheRef.current = workspace;
        liveRagCacheRef.current = ragChatMessages;
        const nextDemo: SentinelWorkspaceState = {
          ...demoWorkspaceCacheRef.current,
          appMode: 'demo',
          selectedModel: workspace.selectedModel,
          securityMode: workspace.securityMode,
          freeTierMode: workspace.freeTierMode,
          pricingScenario,
        };
        setWorkspace(nextDemo);
        setRagChatMessages(demoRagCacheRef.current);
        setSelectedCaseId(nextDemo.cases[0]?.id ?? null);
        setSelectedTraceId(nextDemo.traces[0]?.id ?? null);
        setNotification({
          type: 'success',
          message: 'Switched to Demo mode (default). All modules display Recorded demo data with zero API quota spend.',
        });
      }
    },
    [
      appMode,
      liveModeAvailable,
      workspace,
      ragChatMessages,
      serverHealth?.geminiConfigured,
      pricingScenario,
    ],
  );

  const exportPortfolioResults = useCallback(
    (format: 'markdown' | 'json') => {
      const dateStr = new Date().toISOString().slice(0, 10);
      if (format === 'markdown') {
        const md = buildPortfolioResultsMarkdown({
          appMode,
          evalRuns: workspace.evalRuns,
          traces: workspace.traces,
          ragBenchmarkRuns: workspace.ragBenchmarkRuns,
          securityTestRuns: workspace.securityTestRuns,
          securityMode: workspace.securityMode,
          selectedModel: workspace.selectedModel,
          pricingScenario,
        });
        const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = `sentinelai-results-${dateStr}.md`;
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
        URL.revokeObjectURL(url);
        setNotification({
          type: 'success',
          message: 'Exported combined results report (Evaluation, Research Notes & Security Lab) as Markdown (.md).',
        });
      } else {
        const bundle = buildPortfolioResultsBundle({
          appMode,
          evalRuns: workspace.evalRuns,
          traces: workspace.traces,
          ragBenchmarkRuns: workspace.ragBenchmarkRuns,
          securityTestRuns: workspace.securityTestRuns,
          securityMode: workspace.securityMode,
          selectedModel: workspace.selectedModel,
          pricingScenario,
        });
        const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = `sentinelai-results-${dateStr}.json`;
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
        URL.revokeObjectURL(url);
        setNotification({
          type: 'success',
          message: 'Exported combined results report (Evaluation, Research Notes & Security Lab) as JSON (.json).',
        });
      }
    },
    [appMode, workspace, pricingScenario],
  );

  const resetWorkspace = useCallback(() => {
    if (isDemoMode) {
      const freshDemo = createRecordedDemoWorkspaceState();
      const freshRag = buildRecordedDemoRagMessages(freshDemo.knowledgeDocs);
      demoWorkspaceCacheRef.current = freshDemo;
      demoRagCacheRef.current = freshRag;
      setWorkspace(freshDemo);
      setRagChatMessages(freshRag);
      setSelectedCaseId(freshDemo.cases[0]?.id ?? null);
      setSelectedTraceId(freshDemo.traces[0]?.id ?? null);
      setNotification({
        type: 'success',
        message: 'Restored default Recorded demo data workspace.',
      });
    } else {
      const freshLive = createInitialWorkspaceState();
      liveWorkspaceCacheRef.current = freshLive;
      liveRagCacheRef.current = [];
      setWorkspace(freshLive);
      setRagChatMessages([]);
      setSelectedCaseId(null);
      setSelectedTraceId(null);
      setNotification({
        type: 'success',
        message: 'Live workspace reset to clean empty state.',
      });
    }
  }, [isDemoMode]);

  const dismissNotification = useCallback(() => setNotification(null), []);

  const value: SentinelContextValue = {
    activeRoute,
    setActiveRoute,
    appMode,
    isDemoMode,
    liveModeAvailable,
    liveUnlocked,
    unlockLiveMode,
    lockLiveMode,
    getLiveRequestHeaders,
    switchAppMode,
    exportPortfolioResults,
    workspace,
    setWorkspace,
    metrics,
    serverHealth,
    healthError,
    refreshHealth,
    dailyBudget,
    callsUsedToday,
    remainingBudget,
    countsByModel: quotaStore.countsByModel,
    limitsByModel: quotaStore.limitsByModel,
    quotaDatePt: quotaStore.datePt,
    exhaustedModels,
    getModelQuotaStatus,
    updateDailyBudget,
    syncUsedCalls,
    reportQuotaError,
    geminiProbeResult,
    isTestingGemini,
    testGeminiConnection,
    settingsOpen,
    setSettingsOpen,
    localTools,
    pendingAnalyzerInput,
    openInAnalyzer,
    clearPendingAnalyzerInput,
    createCaseFromAnalyzer,
    createCasesFromAlerts,
    selectedCaseId,
    setSelectedCaseId,
    createQuickSampleCase,
    applyInvestigationResult,
    submitAnalystDecision,
    submitAnalystFeedback,
    updateSafetyControls,
    selectedTraceId,
    setSelectedTraceId,
    evaluationInitialTab,
    setEvaluationInitialTab,
    openTraceInEvaluator,
    openRagQualityInEvaluator,
    addTrace,
    addEvaluationResults,
    saveRagBenchmarkRun,
    ragChatMessages,
    appendRagChatMessages,
    clearRagChatMessages,
    upsertKnowledgeDocs,
    removeKnowledgeDoc,
    clearKnowledgeDocs,
    setSecurityMode,
    setFreeTierMode,
    pricingScenario,
    setPricingScenario,
    addSecurityTestRun,
    notify,
    exportWorkspaceJson,
    importWorkspaceJson,
    resetWorkspace,
    notification,
    dismissNotification,
  };

  return <SentinelContext.Provider value={value}>{children}</SentinelContext.Provider>;
}

export function useSentinel() {
  const ctx = useContext(SentinelContext);
  if (!ctx) {
    throw new Error('useSentinel must be used inside SentinelProvider.');
  }
  return ctx;
}
