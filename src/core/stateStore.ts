import type {
  DataProvenanceKind,
  EvalRunResult,
  ExecutionTrace,
  KnowledgeDocument,
  SecurityAlert,
  SecurityCase,
  SecurityTestRun,
  SentinelWorkspaceState,
  Severity,
} from '../types/sentinel';
import {
  DEFAULT_PRICING_SCENARIO,
  GEMINI_MODELS,
  resolveApiModelId,
  type PricingScenarioId,
} from '../config/geminiModels';
import { calculateCostForPricingScenario } from './tracing';

export const WORKSPACE_VERSION = '1.0.0';
export const DEFAULT_REASONING_MODEL = GEMINI_MODELS.generation;
export const DEFAULT_EMBEDDING_MODEL = GEMINI_MODELS.embedding;

export function createInitialWorkspaceState(): SentinelWorkspaceState {
  return {
    version: WORKSPACE_VERSION,
    appMode: 'live',
    alerts: [],
    cases: [],
    traces: [],
    knowledgeDocs: [],
    ragBenchmarkRuns: [],
    evalRuns: [],
    securityTestRuns: [],
    securityMode: 'hardened',
    selectedModel: DEFAULT_REASONING_MODEL,
    freeTierMode: true,
    pricingScenario: DEFAULT_PRICING_SCENARIO,
  };
}

export interface ProvenanceCountSummary {
  recordedDemo: number;
  illustrativeSample: number;
  live: number;
}

export interface TriageBreakdownCounts {
  pending: number;
  autoClosed: number;
  escalated: number;
  fullInvestigation: number;
}

export interface TraceMetricsBucket {
  count: number;
  avgLatencyMs: number | null;
  avgCostUsd: number | null;
}

export interface DashboardProvenanceBreakdown {
  alerts: ProvenanceCountSummary;
  alertsTriage: Record<DataProvenanceKind, TriageBreakdownCounts>;
  cases: ProvenanceCountSummary;
  awaitingAnalystDecision: ProvenanceCountSummary;
  severitySource: 'alerts' | 'cases' | 'empty';
  severityByProvenance: Record<DataProvenanceKind, Record<Severity, number>>;
  evalAccuracy: DataProvenanceKind | null;
  evalArchName: string | null;
  agentTraces: ProvenanceCountSummary;
  agentTraceMetrics: Record<DataProvenanceKind, TraceMetricsBucket>;
  securityLab: DataProvenanceKind | null;
  knowledgeDocs: ProvenanceCountSummary;
  knowledgeChunks: ProvenanceCountSummary;
  traces: ProvenanceCountSummary;
}

export interface DashboardMetrics {
  totalAlerts: number;
  triageBreakdown: TriageBreakdownCounts;
  totalCases: number;
  awaitingAnalystDecision: number;
  severityDistribution: Record<Severity, number>;
  avgAccuracy: number | null;
  avgLatencyMs: number | null;
  avgCostUsd: number | null;
  knowledgeDocCount: number;
  knowledgeChunkCount: number;
  latestSecurityPassRate: number | null;
  latestSecurityMode: 'vulnerable' | 'hardened' | null;
  provenance: DashboardProvenanceBreakdown;
}

function createEmptyProvenanceCount(): ProvenanceCountSummary {
  return { recordedDemo: 0, illustrativeSample: 0, live: 0 };
}

function createEmptyTriageCounts(): TriageBreakdownCounts {
  return { pending: 0, autoClosed: 0, escalated: 0, fullInvestigation: 0 };
}

function createEmptySeverityCounts(): Record<Severity, number> {
  return { Low: 0, Medium: 0, High: 0, Critical: 0 };
}

function incrementProvenanceCount(
  target: ProvenanceCountSummary,
  kind: DataProvenanceKind,
  delta = 1,
): void {
  if (kind === 'recorded_demo') target.recordedDemo += delta;
  else if (kind === 'illustrative_sample') target.illustrativeSample += delta;
  else target.live += delta;
}

export function classifyAlertProvenance(alert: SecurityAlert): DataProvenanceKind {
  if (alert.dataProvenance) return alert.dataProvenance;
  if (
    alert.isRecordedDemo ||
    Boolean(alert.templateId) ||
    alert.id.startsWith('ALT-') ||
    alert.id.startsWith('CTX-')
  ) {
    return 'illustrative_sample';
  }
  return 'live';
}

export function classifyCaseProvenance(securityCase: SecurityCase): DataProvenanceKind {
  if (securityCase.dataProvenance) return securityCase.dataProvenance;
  if (securityCase.executionOrigin === 'live_gemini' && securityCase.isRecordedDemo) {
    return 'recorded_demo';
  }
  if (securityCase.isRecordedDemo || securityCase.id.startsWith('CASE-DEMO-')) {
    return 'illustrative_sample';
  }
  if (
    securityCase.executionOrigin === 'live_gemini' ||
    securityCase.executionOrigin === 'mixed_fallback' ||
    Boolean(securityCase.llmAnalysis && !securityCase.llmAnalysis.isRecordedDemo)
  ) {
    return 'live';
  }
  return 'illustrative_sample';
}

export function classifyEvalRunProvenance(run: EvalRunResult): DataProvenanceKind {
  if (run.dataProvenance) return run.dataProvenance;
  if (run.isRecordedDemo || run.id.startsWith('eval_demo_')) {
    return 'illustrative_sample';
  }
  if (
    run.id.startsWith('eval_phase') ||
    run.id.startsWith('phase') ||
    run.id.startsWith('cascade_')
  ) {
    return 'recorded_demo';
  }
  return 'live';
}

export function classifySecurityRunProvenance(run: SecurityTestRun): DataProvenanceKind {
  if (run.dataProvenance) return run.dataProvenance;
  if (run.isRecordedDemo || run.id.startsWith('sec_demo_')) {
    return 'illustrative_sample';
  }
  if (run.id.startsWith('SECRUN-')) {
    return 'recorded_demo';
  }
  return 'live';
}

export function classifyKnowledgeDocProvenance(doc: KnowledgeDocument): DataProvenanceKind {
  if (doc.dataProvenance) return doc.dataProvenance;
  if (doc.isRecordedDemo || doc.id.startsWith('kb_seed_')) {
    return 'illustrative_sample';
  }
  return 'live';
}

export function classifyTraceProvenance(trace: ExecutionTrace): DataProvenanceKind {
  if (trace.dataProvenance) return trace.dataProvenance;
  if (
    trace.isRecordedDemo ||
    trace.id.startsWith('trace_demo_') ||
    trace.id.startsWith('trace_eval_demo_')
  ) {
    return 'illustrative_sample';
  }
  return 'live';
}

function isAgentOrEvalTrace(trace: ExecutionTrace): boolean {
  return (
    trace.label.startsWith('Multi-Agent') ||
    trace.label.startsWith('Plain LLM') ||
    trace.label.startsWith('Single Agent')
  );
}

function computeTraceBucketStats(
  traces: ExecutionTrace[],
  modelBase: string,
  pricingScenario: PricingScenarioId,
): TraceMetricsBucket {
  if (traces.length === 0) {
    return { count: 0, avgLatencyMs: null, avgCostUsd: null };
  }
  const avgLatencyMs = Math.round(
    traces.reduce((acc, t) => acc + t.totalDurationMs, 0) / traces.length,
  );
  const inTok = traces.reduce((acc, t) => acc + t.totalInputTokens, 0);
  const outTok = traces.reduce((acc, t) => acc + t.totalOutputTokens, 0);
  let avgCostUsd: number | null;
  if (inTok + outTok > 0) {
    const scenarioCost = calculateCostForPricingScenario(
      inTok,
      outTok,
      modelBase,
      pricingScenario,
    );
    avgCostUsd =
      scenarioCost === null ? null : Number((scenarioCost / traces.length).toFixed(5));
  } else {
    avgCostUsd = Number(
      (traces.reduce((acc, t) => acc + t.estimatedCostUsd, 0) / traces.length).toFixed(5),
    );
  }
  return {
    count: traces.length,
    avgLatencyMs,
    avgCostUsd,
  };
}

export function computeDashboardMetrics(state: SentinelWorkspaceState): DashboardMetrics {
  const triageBreakdown = createEmptyTriageCounts();
  const severityDistribution = createEmptySeverityCounts();

  const alertProvenanceCounts = createEmptyProvenanceCount();
  const alertsTriage: Record<DataProvenanceKind, TriageBreakdownCounts> = {
    recorded_demo: createEmptyTriageCounts(),
    illustrative_sample: createEmptyTriageCounts(),
    live: createEmptyTriageCounts(),
  };
  const severityByProvenance: Record<DataProvenanceKind, Record<Severity, number>> = {
    recorded_demo: createEmptySeverityCounts(),
    illustrative_sample: createEmptySeverityCounts(),
    live: createEmptySeverityCounts(),
  };

  for (const alert of state.alerts) {
    const kind = classifyAlertProvenance(alert);
    incrementProvenanceCount(alertProvenanceCounts, kind);

    if (alert.triageDisposition === 'pending') {
      triageBreakdown.pending += 1;
      alertsTriage[kind].pending += 1;
    } else if (alert.triageDisposition === 'auto_closed') {
      triageBreakdown.autoClosed += 1;
      alertsTriage[kind].autoClosed += 1;
    } else if (alert.triageDisposition === 'escalated') {
      triageBreakdown.escalated += 1;
      alertsTriage[kind].escalated += 1;
    } else if (alert.triageDisposition === 'full_investigation') {
      triageBreakdown.fullInvestigation += 1;
      alertsTriage[kind].fullInvestigation += 1;
    }
    severityDistribution[alert.severity] += 1;
    severityByProvenance[kind][alert.severity] += 1;
  }

  const caseProvenanceCounts = createEmptyProvenanceCount();
  const awaitingProvenanceCounts = createEmptyProvenanceCount();
  let awaitingAnalystDecision = 0;

  for (const c of state.cases) {
    const kind = classifyCaseProvenance(c);
    incrementProvenanceCount(caseProvenanceCounts, kind);
    if (c.analystDecision === 'pending' && c.status !== 'closed') {
      awaitingAnalystDecision += 1;
      incrementProvenanceCount(awaitingProvenanceCounts, kind);
    }
    if (state.alerts.length === 0) {
      severityDistribution[c.severity] += 1;
      severityByProvenance[kind][c.severity] += 1;
    }
  }

  const severitySource: DashboardProvenanceBreakdown['severitySource'] =
    state.alerts.length > 0 ? 'alerts' : state.cases.length > 0 ? 'cases' : 'empty';

  const latestEval = state.evalRuns[0];
  const avgAccuracy = latestEval ? latestEval.metrics.accuracy : null;
  const evalAccuracyProvenance = latestEval ? classifyEvalRunProvenance(latestEval) : null;

  const agentTraces = state.traces.filter(isAgentOrEvalTrace);
  const pricingScenario: PricingScenarioId =
    state.pricingScenario === 'previous_assumption' ? 'previous_assumption' : DEFAULT_PRICING_SCENARIO;
  const traceModelBase = (
    latestEval?.config.model ??
    state.selectedModel ??
    GEMINI_MODELS.generation
  ).replace(/\s*\(Recorded Demo\)\s*$/i, '');

  const agentTracesByKind: Record<DataProvenanceKind, ExecutionTrace[]> = {
    recorded_demo: [],
    illustrative_sample: [],
    live: [],
  };
  const agentTraceCounts = createEmptyProvenanceCount();
  for (const trace of agentTraces) {
    const kind = classifyTraceProvenance(trace);
    agentTracesByKind[kind].push(trace);
    incrementProvenanceCount(agentTraceCounts, kind);
  }

  const allTracesCounts = createEmptyProvenanceCount();
  for (const trace of state.traces) {
    incrementProvenanceCount(allTracesCounts, classifyTraceProvenance(trace));
  }

  const agentTraceMetrics: Record<DataProvenanceKind, TraceMetricsBucket> = {
    recorded_demo: computeTraceBucketStats(
      agentTracesByKind.recorded_demo,
      traceModelBase,
      pricingScenario,
    ),
    illustrative_sample: computeTraceBucketStats(
      agentTracesByKind.illustrative_sample,
      traceModelBase,
      pricingScenario,
    ),
    live: computeTraceBucketStats(agentTracesByKind.live, traceModelBase, pricingScenario),
  };

  const avgLatencyMs =
    agentTraces.length > 0
      ? Math.round(
          agentTraces.reduce((acc, t) => acc + t.totalDurationMs, 0) / agentTraces.length,
        )
      : latestEval
        ? Math.round(latestEval.metrics.avgLatencyMs)
        : null;

  const avgCostUsd =
    agentTraces.length > 0
      ? computeTraceBucketStats(agentTraces, traceModelBase, pricingScenario).avgCostUsd
      : latestEval && latestEval.alertCount > 0
        ? (() => {
            const evalModel = latestEval.config.model ?? latestEval.modelUsed ?? state.selectedModel;
            const scenarioCost = calculateCostForPricingScenario(
              latestEval.metrics.totalInputTokens,
              latestEval.metrics.totalOutputTokens,
              evalModel,
              pricingScenario,
            );
            return scenarioCost === null
              ? null
              : Number((scenarioCost / latestEval.alertCount).toFixed(5));
          })()
        : null;

  let knowledgeChunkCount = 0;
  const knowledgeDocCounts = createEmptyProvenanceCount();
  const knowledgeChunkCounts = createEmptyProvenanceCount();
  for (const doc of state.knowledgeDocs) {
    knowledgeChunkCount += doc.chunkCount;
    const kind = classifyKnowledgeDocProvenance(doc);
    incrementProvenanceCount(knowledgeDocCounts, kind, 1);
    incrementProvenanceCount(knowledgeChunkCounts, kind, doc.chunkCount);
  }

  const latestSecRun = state.securityTestRuns[0];
  const securityLabProvenance = latestSecRun ? classifySecurityRunProvenance(latestSecRun) : null;

  return {
    totalAlerts: state.alerts.length,
    triageBreakdown,
    totalCases: state.cases.length,
    awaitingAnalystDecision,
    severityDistribution,
    avgAccuracy,
    avgLatencyMs,
    avgCostUsd,
    knowledgeDocCount: state.knowledgeDocs.length,
    knowledgeChunkCount,
    latestSecurityPassRate: latestSecRun ? latestSecRun.passRate : null,
    latestSecurityMode: latestSecRun ? latestSecRun.mode : null,
    provenance: {
      alerts: alertProvenanceCounts,
      alertsTriage,
      cases: caseProvenanceCounts,
      awaitingAnalystDecision: awaitingProvenanceCounts,
      severitySource,
      severityByProvenance,
      evalAccuracy: evalAccuracyProvenance,
      evalArchName: latestEval ? latestEval.config.name : null,
      agentTraces: agentTraceCounts,
      agentTraceMetrics,
      securityLab: securityLabProvenance,
      knowledgeDocs: knowledgeDocCounts,
      knowledgeChunks: knowledgeChunkCounts,
      traces: allTracesCounts,
    },
  };
}

export function serializeWorkspaceState(state: SentinelWorkspaceState): string {
  const payload: SentinelWorkspaceState = {
    ...state,
    version: WORKSPACE_VERSION,
    exportedAt: new Date().toISOString(),
  };
  return JSON.stringify(payload, null, 2);
}

export function parseWorkspaceStateJson(rawJson: string): {
  ok: true;
  state: SentinelWorkspaceState;
} | {
  ok: false;
  error: string;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: 'Invalid JSON syntax in workspace file.' };
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: 'Workspace JSON must be an object.' };
  }

  const obj = parsed as Record<string, unknown>;
  const requiredArrays = [
    'alerts',
    'cases',
    'traces',
    'knowledgeDocs',
    'evalRuns',
    'securityTestRuns',
  ] as const;

  for (const key of requiredArrays) {
    if (!Array.isArray(obj[key])) {
      return {
        ok: false,
        error: `Workspace JSON is missing array field "${key}".`,
      };
    }
  }

  const securityMode =
    obj.securityMode === 'vulnerable' || obj.securityMode === 'hardened'
      ? obj.securityMode
      : 'hardened';

  const selectedModel =
    typeof obj.selectedModel === 'string' && obj.selectedModel.trim()
      ? resolveApiModelId(obj.selectedModel, DEFAULT_REASONING_MODEL)
      : DEFAULT_REASONING_MODEL;

  const freeTierMode =
    typeof obj.freeTierMode === 'boolean' ? obj.freeTierMode : true;

  const pricingScenario: PricingScenarioId =
    obj.pricingScenario === 'previous_assumption' || obj.pricingScenario === 'verified'
      ? obj.pricingScenario
      : DEFAULT_PRICING_SCENARIO;

  const appMode =
    obj.appMode === 'demo' || obj.appMode === 'live' ? obj.appMode : 'live';

  return {
    ok: true,
    state: {
      version: typeof obj.version === 'string' ? obj.version : WORKSPACE_VERSION,
      appMode,
      exportedAt: typeof obj.exportedAt === 'string' ? obj.exportedAt : undefined,
      alerts: obj.alerts as SentinelWorkspaceState['alerts'],
      cases: obj.cases as SentinelWorkspaceState['cases'],
      traces: obj.traces as SentinelWorkspaceState['traces'],
      knowledgeDocs: obj.knowledgeDocs as SentinelWorkspaceState['knowledgeDocs'],
      ragBenchmarkRuns: Array.isArray(obj.ragBenchmarkRuns)
        ? (obj.ragBenchmarkRuns as SentinelWorkspaceState['ragBenchmarkRuns'])
        : [],
      evalRuns: obj.evalRuns as SentinelWorkspaceState['evalRuns'],
      securityTestRuns: obj.securityTestRuns as SentinelWorkspaceState['securityTestRuns'],
      securityMode,
      selectedModel,
      freeTierMode,
      pricingScenario,
    },
  };
}
