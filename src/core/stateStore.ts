import type { SentinelWorkspaceState, Severity } from '../types/sentinel';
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

export interface DashboardMetrics {
  totalAlerts: number;
  triageBreakdown: {
    pending: number;
    autoClosed: number;
    escalated: number;
    fullInvestigation: number;
  };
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
}

export function computeDashboardMetrics(state: SentinelWorkspaceState): DashboardMetrics {
  const triageBreakdown = {
    pending: 0,
    autoClosed: 0,
    escalated: 0,
    fullInvestigation: 0,
  };

  const severityDistribution: Record<Severity, number> = {
    Low: 0,
    Medium: 0,
    High: 0,
    Critical: 0,
  };

  for (const alert of state.alerts) {
    if (alert.triageDisposition === 'pending') triageBreakdown.pending += 1;
    else if (alert.triageDisposition === 'auto_closed') triageBreakdown.autoClosed += 1;
    else if (alert.triageDisposition === 'escalated') triageBreakdown.escalated += 1;
    else if (alert.triageDisposition === 'full_investigation') {
      triageBreakdown.fullInvestigation += 1;
    }
    severityDistribution[alert.severity] += 1;
  }

  for (const c of state.cases) {
    if (state.alerts.length === 0) {
      severityDistribution[c.severity] += 1;
    }
  }

  const awaitingAnalystDecision = state.cases.filter(
    (c) => c.analystDecision === 'pending' && c.status !== 'closed',
  ).length;

  const latestEval = state.evalRuns[0];
  const avgAccuracy = latestEval ? latestEval.metrics.accuracy : null;

  const agentTraces = state.traces.filter(
    (t) =>
      t.label.startsWith('Multi-Agent') ||
      t.label.startsWith('Plain LLM') ||
      t.label.startsWith('Single Agent'),
  );

  const avgLatencyMs =
    agentTraces.length > 0
      ? Math.round(
          agentTraces.reduce((acc, t) => acc + t.totalDurationMs, 0) / agentTraces.length,
        )
      : latestEval
        ? Math.round(latestEval.metrics.avgLatencyMs)
        : null;

  const pricingScenario: PricingScenarioId =
    state.pricingScenario === 'previous_assumption' ? 'previous_assumption' : DEFAULT_PRICING_SCENARIO;

  const avgCostUsd =
    agentTraces.length > 0
      ? (() => {
          const traceModelBase = (
            latestEval?.config.model ??
            state.selectedModel ??
            GEMINI_MODELS.generation
          ).replace(/\s*\(Recorded Demo\)\s*$/i, '');
          const inTok = agentTraces.reduce((acc, t) => acc + t.totalInputTokens, 0);
          const outTok = agentTraces.reduce((acc, t) => acc + t.totalOutputTokens, 0);
          if (inTok + outTok > 0) {
            const scenarioCost = calculateCostForPricingScenario(
              inTok,
              outTok,
              traceModelBase,
              pricingScenario,
            );
            return scenarioCost === null
              ? null
              : Number((scenarioCost / agentTraces.length).toFixed(5));
          }
          return Number(
            (
              agentTraces.reduce((acc, t) => acc + t.estimatedCostUsd, 0) / agentTraces.length
            ).toFixed(5),
          );
        })()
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

  const knowledgeChunkCount = state.knowledgeDocs.reduce(
    (acc, doc) => acc + doc.chunkCount,
    0,
  );

  const latestSecRun = state.securityTestRuns[0];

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
