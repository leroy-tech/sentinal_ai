import fs from 'node:fs';
import path from 'node:path';
import type {
  CascadeReplayReport,
  CascadeRoutingConfig,
  EvalAlertOutcome,
  ExecutionTrace,
  FailureEvent,
  SecurityAlert,
  Verdict,
} from '../src/types/sentinel.ts';
import type { PricingScenarioId } from '../src/config/geminiModels.ts';
import {
  PROMPT_VERSIONS,
  getLeakyContextAlertReason,
  type PromptVersionId,
} from '../src/modules/evaluation/evalMetrics.ts';
import {
  getContextDependentAlerts,
  getUniqueBuiltInAlerts,
} from '../src/modules/alerts/sampleAlertGenerator.ts';
import {
  DEFAULT_CASCADE_ROUTING_CONFIG,
  runCascadeOfflineReplay,
  type NormalizedSavedStageRecord,
} from '../src/modules/evaluation/cascadeEngine.ts';

export type CascadeSavedCohortId =
  | 'context_23'
  | 'hard_28'
  | 'combined_51'
  | 'standard_64';

export interface CascadeCohortDescriptor {
  id: CascadeSavedCohortId;
  label: string;
  description: string;
  totalAlerts: number;
  availabilityNote: string;
}

export const SAVED_CASCADE_COHORTS: CascadeCohortDescriptor[] = [
  {
    id: 'context_23',
    label: '23 Context-Dependent (Non-Leaky)',
    description: '23 clean Context-Dependent alerts (CTX-2001..CTX-2024 excluding leaky CTX-2021).',
    totalAlerts: 23,
    availabilityNote: 'Saved outputs available for Plain LLM (v2.2), Single Agent (v2.2 & v2.3), and Multi-Agent (v2.2).',
  },
  {
    id: 'hard_28',
    label: '28 Hard Alerts (Standard Hard Tier)',
    description: '28 adversarial Hard alerts (ALT-1037..ALT-1064) from the Standard Corpus.',
    totalAlerts: 28,
    availabilityNote: 'Saved outputs exist for Plain LLM & Single Agent (v2.2/v2.3). Multi-Agent was NOT RUN here, so alerts escalated to Stage 3 are marked NOT AVAILABLE and excluded.',
  },
  {
    id: 'combined_51',
    label: '51 Hard + Context-Dependent Combined',
    description: '28 Hard + 23 non-leaky Context-Dependent alerts (excludes CTX-2021).',
    totalAlerts: 51,
    availabilityNote: 'Multi-Agent saved outputs cover the 23 Context-Dependent alerts only; Stage-3 escalations from Hard 28 are marked NOT AVAILABLE and excluded.',
  },
  {
    id: 'standard_64',
    label: '64 Standard Corpus (ALT-1001..ALT-1064)',
    description: 'Full 64-alert Standard Corpus (16 Easy, 20 Medium, 28 Hard).',
    totalAlerts: 64,
    availabilityNote: 'Single Agent covers only Hard 28; Multi-Agent was NOT RUN. Any Easy/Medium escalated to Stage 2 or Hard escalated to Stage 3 is marked NOT AVAILABLE.',
  },
];

interface RawSavedAttempt {
  alert?: SecurityAlert;
  verdict?: Verdict;
  explanation?: string;
  latencyMs?: number;
  finalAttemptLatencyMs?: number;
  retryCount?: number;
  retryWaitMs?: number;
  stageRetryCount?: number;
  stageRetryWaitMs?: number;
  extraCalls?: number;
  totalCalls?: number;
  inputTokens?: number;
  outputTokens?: number;
  trace?: ExecutionTrace;
  failureEvents?: FailureEvent[];
  modelUsed?: string;
  usedFallbackModel?: boolean;
  deterministicFallbackUsed?: boolean;
}

interface RawEvalCheckpoint {
  phases?: {
    phase1?: { attempts?: RawSavedAttempt[]; config?: { model?: string } };
    phase2?: { attempts?: RawSavedAttempt[]; config?: { model?: string } };
    phase3?: { attempts?: RawSavedAttempt[]; config?: { model?: string } };
  };
}

interface RawSingleV23Checkpoint {
  config?: { model?: string };
  attempts?: RawSavedAttempt[];
  traces?: ExecutionTrace[];
}

interface RawMultiV22Checkpoint {
  config?: { model?: string };
  evalRun?: {
    modelUsed?: string;
    config?: { model?: string };
    outcomes?: EvalAlertOutcome[];
  };
  perAlertDetails?: Array<{
    alertId: string;
    verdict?: Verdict;
    modelUsed?: string;
    usedFallbackModel?: boolean;
    deterministicFallbackUsed?: boolean;
    latencyMs?: number;
    finalAttemptLatencyMs?: number;
    retrySummary?: {
      retryCount?: number;
      retryWaitMs?: number;
      stageRetryCount?: number;
      stageRetryWaitMs?: number;
      extraCalls?: number;
      totalCalls?: number;
    };
  }>;
}

function resolveExportPath(fileName: string): string {
  return path.resolve(process.cwd(), 'eval_exports', fileName);
}

function readJsonIfExists<T>(filePath: string): T | null {
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw) as T;
}

function normalizeAttemptRecord(
  attempt: RawSavedAttempt,
  alertLookup: Map<string, SecurityAlert>,
  fallbackModel: string,
  traceByAlertId?: Map<string, ExecutionTrace>,
): NormalizedSavedStageRecord | null {
  const alertId = attempt.alert?.id;
  if (!alertId) return null;
  const alert = alertLookup.get(alertId) ?? attempt.alert;
  if (!alert || !attempt.verdict) return null;

  const latencyMs = Math.max(1, Number(attempt.latencyMs) || 1);
  const finalAttemptLatencyMs = Math.max(
    1,
    Number(attempt.finalAttemptLatencyMs) || Math.max(1, latencyMs - (Number(attempt.retryWaitMs) || 0)),
  );

  return {
    alert,
    verdict: attempt.verdict,
    explanation: attempt.explanation ?? '',
    latencyMs,
    finalAttemptLatencyMs,
    retryCount: Number(attempt.retryCount) || 0,
    retryWaitMs: Number(attempt.retryWaitMs) || 0,
    stageRetryCount: Number(attempt.stageRetryCount) || 0,
    stageRetryWaitMs: Number(attempt.stageRetryWaitMs) || 0,
    extraCalls: Number(attempt.extraCalls) || 0,
    totalCalls: attempt.totalCalls,
    inputTokens: Number(attempt.inputTokens) || 0,
    outputTokens: Number(attempt.outputTokens) || 0,
    modelUsed: attempt.modelUsed ?? fallbackModel,
    usedFallbackModel: Boolean(attempt.usedFallbackModel),
    deterministicFallbackUsed: Boolean(attempt.deterministicFallbackUsed),
    trace: attempt.trace ?? traceByAlertId?.get(alertId),
    failureEvents: Array.isArray(attempt.failureEvents) ? attempt.failureEvents : [],
  };
}

export function buildAllBuiltInAlertLookup(): Map<string, SecurityAlert> {
  const map = new Map<string, SecurityAlert>();
  for (const a of getUniqueBuiltInAlerts()) {
    map.set(a.id, a);
  }
  for (const a of getContextDependentAlerts()) {
    map.set(a.id, a);
  }
  return map;
}

export function getCohortAlerts(cohortId: CascadeSavedCohortId): SecurityAlert[] {
  const std64 = getUniqueBuiltInAlerts();
  const ctxAll = getContextDependentAlerts();
  const hard28 = std64.filter((a) => a.difficulty === 'hard');

  switch (cohortId) {
    case 'context_23':
      return ctxAll;
    case 'hard_28':
      return hard28;
    case 'combined_51':
      return [...hard28, ...ctxAll];
    case 'standard_64':
      return std64;
  }
}

export function loadSavedStageMaps(singlePromptVersion: PromptVersionId): {
  stage1ByAlertId: Map<string, NormalizedSavedStageRecord>;
  stage2ByAlertId: Map<string, NormalizedSavedStageRecord>;
  stage3ByAlertId: Map<string, NormalizedSavedStageRecord>;
  sourceFiles: string[];
} {
  const alertLookup = buildAllBuiltInAlertLookup();
  const evalCheckpointPath = resolveExportPath('eval_checkpoint.json');
  const singleV23Path = resolveExportPath('phase3_single_v23_checkpoint.json');
  const multiV22Path = resolveExportPath('phase1_multi_v22_checkpoint.json');

  const sourceFiles: string[] = [];
  const evalCkpt = readJsonIfExists<RawEvalCheckpoint>(evalCheckpointPath);
  if (evalCkpt) sourceFiles.push('eval_exports/eval_checkpoint.json');

  const stage1ByAlertId = new Map<string, NormalizedSavedStageRecord>();
  const stage2ByAlertId = new Map<string, NormalizedSavedStageRecord>();
  const stage3ByAlertId = new Map<string, NormalizedSavedStageRecord>();

  // Stage 1 (Plain LLM v2.2) from phase1 (Std 64) + phase2 (Ctx 24)
  if (evalCkpt?.phases?.phase1?.attempts) {
    const fallbackModel = evalCkpt.phases.phase1.config?.model ?? 'gemini-3.5-flash-lite';
    for (const att of evalCkpt.phases.phase1.attempts) {
      const norm = normalizeAttemptRecord(att, alertLookup, fallbackModel);
      if (norm) stage1ByAlertId.set(norm.alert.id, norm);
    }
  }
  if (evalCkpt?.phases?.phase2?.attempts) {
    const fallbackModel = evalCkpt.phases.phase2.config?.model ?? 'gemini-3.5-flash-lite';
    for (const att of evalCkpt.phases.phase2.attempts) {
      const norm = normalizeAttemptRecord(att, alertLookup, fallbackModel);
      if (norm) stage1ByAlertId.set(norm.alert.id, norm);
    }
  }

  // Stage 2 (Single Agent v2.2 or v2.3)
  if (singlePromptVersion === PROMPT_VERSIONS.v2_2) {
    if (evalCkpt?.phases?.phase3?.attempts) {
      const fallbackModel = evalCkpt.phases.phase3.config?.model ?? 'gemini-3.5-flash-lite';
      for (const att of evalCkpt.phases.phase3.attempts) {
        const norm = normalizeAttemptRecord(att, alertLookup, fallbackModel);
        if (norm) stage2ByAlertId.set(norm.alert.id, norm);
      }
    }
  } else {
    const v23Ckpt = readJsonIfExists<RawSingleV23Checkpoint>(singleV23Path);
    if (v23Ckpt) {
      sourceFiles.push('eval_exports/phase3_single_v23_checkpoint.json');
      const traceByAlertId = new Map<string, ExecutionTrace>();
      for (const t of v23Ckpt.traces ?? []) {
        if (t?.alertId) traceByAlertId.set(t.alertId, t);
      }
      const fallbackModel = v23Ckpt.config?.model ?? 'gemini-3.5-flash-lite';
      for (const att of v23Ckpt.attempts ?? []) {
        const norm = normalizeAttemptRecord(att, alertLookup, fallbackModel, traceByAlertId);
        if (norm) stage2ByAlertId.set(norm.alert.id, norm);
      }
    }
  }

  // Stage 3 (Multi-Agent v2.2) from phase1_multi_v22_checkpoint.json
  const multiCkpt = readJsonIfExists<RawMultiV22Checkpoint>(multiV22Path);
  if (multiCkpt?.evalRun?.outcomes) {
    sourceFiles.push('eval_exports/phase1_multi_v22_checkpoint.json');
    const detailMap = new Map(
      (multiCkpt.perAlertDetails ?? []).map((d) => [d.alertId, d]),
    );
    const defaultModel =
      multiCkpt.evalRun.modelUsed ??
      multiCkpt.evalRun.config?.model ??
      multiCkpt.config?.model ??
      'gemini-3.5-flash-lite';

    for (const o of multiCkpt.evalRun.outcomes) {
      const alert = alertLookup.get(o.alertId);
      if (!alert) continue;
      const detail = detailMap.get(o.alertId);
      const retryCount = o.retryCount ?? detail?.retrySummary?.retryCount ?? 0;
      const retryWaitMs = o.retryWaitMs ?? detail?.retrySummary?.retryWaitMs ?? 0;
      const stageRetryCount =
        o.stageRetryCount ?? detail?.retrySummary?.stageRetryCount ?? 0;
      const stageRetryWaitMs =
        o.stageRetryWaitMs ?? detail?.retrySummary?.stageRetryWaitMs ?? 0;
      const latencyMs = Math.max(1, Number(o.latencyMs ?? detail?.latencyMs) || 1);
      const finalAttemptLatencyMs = Math.max(
        1,
        Number(o.finalAttemptLatencyMs ?? detail?.finalAttemptLatencyMs) ||
          Math.max(1, latencyMs - retryWaitMs),
      );
      stage3ByAlertId.set(o.alertId, {
        alert,
        verdict: o.predictedVerdict,
        explanation: o.explanationPreview ?? '',
        latencyMs,
        finalAttemptLatencyMs,
        retryCount,
        retryWaitMs,
        stageRetryCount,
        stageRetryWaitMs,
        extraCalls: o.extraCalls ?? detail?.retrySummary?.extraCalls ?? 0,
        totalCalls: o.totalCalls ?? detail?.retrySummary?.totalCalls,
        inputTokens: Number(o.inputTokens) || 0,
        outputTokens: Number(o.outputTokens) || 0,
        modelUsed: o.modelUsed ?? detail?.modelUsed ?? defaultModel,
        usedFallbackModel: Boolean(o.usedFallbackModel ?? detail?.usedFallbackModel),
        deterministicFallbackUsed: Boolean(
          o.deterministicFallbackUsed ?? detail?.deterministicFallbackUsed,
        ),
        failureEvents: [],
      });
    }
  }

  return {
    stage1ByAlertId,
    stage2ByAlertId,
    stage3ByAlertId,
    sourceFiles,
  };
}

export function runSavedExportsCascadeReplay(params: {
  cohortId: CascadeSavedCohortId;
  singlePromptVersion?: PromptVersionId;
  config?: Partial<CascadeRoutingConfig>;
  pricingScenario?: PricingScenarioId;
}): CascadeReplayReport & { sourceFiles: string[] } {
  const singlePromptVersion = params.singlePromptVersion ?? PROMPT_VERSIONS.v2_3;
  const cohortMeta =
    SAVED_CASCADE_COHORTS.find((c) => c.id === params.cohortId) ?? SAVED_CASCADE_COHORTS[0];
  const cohortAlerts = getCohortAlerts(params.cohortId);

  const mergedConfig: CascadeRoutingConfig = {
    ...DEFAULT_CASCADE_ROUTING_CONFIG,
    ...params.config,
    indicatorTypes: {
      ...DEFAULT_CASCADE_ROUTING_CONFIG.indicatorTypes,
      ...params.config?.indicatorTypes,
    },
    internalDomains:
      params.config?.internalDomains ?? DEFAULT_CASCADE_ROUTING_CONFIG.internalDomains,
  };

  const { stage1ByAlertId, stage2ByAlertId, stage3ByAlertId, sourceFiles } =
    loadSavedStageMaps(singlePromptVersion);

  const report = runCascadeOfflineReplay({
    cohortId: cohortMeta.id,
    cohortLabel: cohortMeta.label,
    alerts: cohortAlerts,
    stage1ByAlertId,
    stage2ByAlertId,
    stage3ByAlertId,
    config: mergedConfig,
    singlePromptVersion,
    multiPromptVersion: PROMPT_VERSIONS.v2_2,
    pricingScenario: params.pricingScenario,
  });

  return {
    ...report,
    sourceFiles,
  };
}
