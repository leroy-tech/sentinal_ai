import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type {
  AnalystDecision,
  DeterministicAnalysisResult,
  EvalRunResult,
  ExecutionTrace,
  KnowledgeDocument,
  LLMAnalysisResult,
  ModuleRoute,
  RagBenchmarkRun,
  RagChatMessage,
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
import type { ToolMetadataSummary } from '../core/toolRegistry';
import { TraceRecorder } from '../core/tracing';
import { createFullSentinelToolRegistry } from '../modules/investigator/investigatorTools';
import { riskScoreToSeverity } from '../modules/analyzer/deterministicAnalyzer';
import { generateSampleAlerts } from '../modules/alerts/sampleAlertGenerator';
import { GEMINI_MODELS, GEMINI_RATE_LIMITS } from '../config/geminiModels';
import { parseApiJson } from '../utils/apiResponse';
import type { Gemini429Details, GeminiQuotaTelemetry } from '../utils/geminiQuota';

export interface ServerHealthStatus {
  status: string;
  geminiConfigured: boolean;
  models: {
    reasoning: string;
    lite?: string;
    fallbackGeneration?: string;
    embedding: string;
  };
  rateLimits?: typeof GEMINI_RATE_LIMITS;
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
  workspace: SentinelWorkspaceState;
  setWorkspace: React.Dispatch<React.SetStateAction<SentinelWorkspaceState>>;
  metrics: DashboardMetrics;
  serverHealth: ServerHealthStatus | null;
  healthError: string | null;
  refreshHealth: () => Promise<ServerHealthStatus | null>;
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
  selectedTraceId: string | null;
  setSelectedTraceId: (traceId: string | null) => void;
  evaluationInitialTab: 'benchmarks' | 'rag_quality' | 'traces' | 'research_notes';
  setEvaluationInitialTab: (tab: 'benchmarks' | 'rag_quality' | 'traces' | 'research_notes') => void;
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
  const [workspace, setWorkspace] = useState<SentinelWorkspaceState>(() =>
    createInitialWorkspaceState(),
  );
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
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [evaluationInitialTab, setEvaluationInitialTab] = useState<
    'benchmarks' | 'rag_quality' | 'traces' | 'research_notes'
  >('benchmarks');
  const [ragChatMessages, setRagChatMessages] = useState<RagChatMessage[]>([]);
  const [notification, setNotification] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const traceRecorder = useMemo(() => new TraceRecorder(), []);
  const toolRegistry = useMemo(
    () => createFullSentinelToolRegistry(traceRecorder),
    [traceRecorder],
  );
  const localTools = useMemo(() => toolRegistry.listMetadata(), [toolRegistry]);

  const metrics = useMemo(() => computeDashboardMetrics(workspace), [workspace]);

  const refreshHealth = useCallback(async (): Promise<ServerHealthStatus | null> => {
    try {
      setHealthError(null);
      const res = await fetch('/api/health');
      const data = await parseApiJson<ServerHealthStatus & { error?: string }>(res, '/api/health');
      if (!res.ok) {
        throw new Error(data.error || `Health check failed (${res.status})`);
      }
      setServerHealth(data);
      return data;
    } catch (err) {
      const message =
        err instanceof TypeError
          ? 'Backend not reachable (unable to connect to /api/health).'
          : err instanceof Error
            ? err.message
            : 'Backend not reachable.';
      setHealthError(message);
      return null;
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  const testGeminiConnection = useCallback(async (): Promise<GeminiConnectionProbeResult> => {
    setIsTestingGemini(true);
    try {
      const res = await fetch('/api/gemini/health-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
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
      setGeminiProbeResult(normalized);
      await refreshHealth();
      return normalized;
    } catch (err) {
      const message =
        err instanceof TypeError
          ? 'Backend not reachable (network request to /api/gemini/health-check failed).'
          : err instanceof Error
            ? err.message
            : 'Backend not reachable (unable to probe Gemini connection).';
      if (message.startsWith('Backend not reachable')) {
        setHealthError(message);
      }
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
  }, [workspace.selectedModel, refreshHealth, serverHealth?.geminiConfigured]);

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
                modelUsed: payload.report.modelUsed,
                requestedModel: payload.report.requestedModel,
                usedFallbackModel: payload.report.usedFallbackModel,
                fallbackError: payload.report.fallbackError,
              }
            : c,
        ),
        traces: [payload.trace, ...prev.traces.filter((t) => t.id !== payload.trace.id)],
      }));
    },
    [],
  );

  const submitAnalystDecision = useCallback(
    (caseId: string, decision: Exclude<AnalystDecision, 'pending'>, notes?: string) => {
      const now = new Date().toISOString();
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
      setNotification({
        type: 'success',
        message: `Case ${caseId} updated: Analyst decision recorded as "${decision}".`,
      });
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

  const resetWorkspace = useCallback(() => {
    setWorkspace(createInitialWorkspaceState());
    setRagChatMessages([]);
    setNotification({
      type: 'success',
      message: 'In-memory workspace reset to clean initial state.',
    });
  }, []);

  const dismissNotification = useCallback(() => setNotification(null), []);

  const value: SentinelContextValue = {
    activeRoute,
    setActiveRoute,
    workspace,
    setWorkspace,
    metrics,
    serverHealth,
    healthError,
    refreshHealth,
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
