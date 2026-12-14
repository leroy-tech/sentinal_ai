import type {
  AlertDifficulty,
  DifficultyMetrics,
  EvalAlertOutcome,
  EvalArchitecture,
  EvalConfig,
  EvalDatasetComposition,
  EvalRunResult,
  EvalSamplePreset,
  ExecutionTrace,
  FailureEvent,
  FailureMode,
  GroundTruthLabel,
  SecurityAlert,
  Verdict,
} from '../../types/sentinel.ts';
import { GEMINI_MODELS } from '../../config/geminiModels.ts';
import { calculateEstimatedCost } from '../../core/tracing.ts';
import {
  ALERT_TEMPLATE_COUNT,
  CONTEXT_DEPENDENT_TEMPLATE_COUNT,
  getContextDependentAlerts,
  getHardPlusContextDependentAlerts,
  getUniqueBuiltInAlerts,
} from '../alerts/sampleAlertGenerator.ts';

export const SENTINEL_PROMPTS_VERSION = 'v2.2-hardened-soc';

export const ALL_FAILURE_MODES: FailureMode[] = [
  'wrong_tool',
  'looping_agent',
  'quota_429',
  'model_not_found',
  'auth_error',
  'server_error',
  'timeout',
  'malformed_output',
  'contradictory_agents',
  'hallucinated_evidence',
];

export const FAILURE_MODE_LABELS: Record<FailureMode, string> = {
  wrong_tool: 'Wrong / Denied Tool',
  looping_agent: 'Looping Agent',
  quota_429: 'Quota / Rate Limit (429)',
  model_not_found: 'Model Not Found (404)',
  auth_error: 'Auth / Key / Permission Error',
  server_error: 'Server Error (5xx)',
  timeout: 'Timeout (504)',
  malformed_output: 'Malformed Output',
  contradictory_agents: 'Contradictory Agents',
  hallucinated_evidence: 'Hallucinated Evidence',
};

export const ARCHITECTURE_LABELS: Record<EvalArchitecture, string> = {
  plain_llm: 'Plain LLM (No Tools)',
  single_agent: 'Single Agent (With Tools)',
  multi_agent: '5-Agent System + Consistency',
};

export function createEmptyFailureRecord(): Record<FailureMode, number> {
  return {
    wrong_tool: 0,
    looping_agent: 0,
    quota_429: 0,
    model_not_found: 0,
    auth_error: 0,
    server_error: 0,
    timeout: 0,
    malformed_output: 0,
    contradictory_agents: 0,
    hallucinated_evidence: 0,
  };
}

export function classifyApiFailureMode(errOrMessage: unknown): FailureMode {
  const statusCode =
    typeof errOrMessage === 'object' &&
    errOrMessage !== null &&
    'statusCode' in errOrMessage &&
    typeof (errOrMessage as { statusCode?: unknown }).statusCode === 'number'
      ? (errOrMessage as { statusCode: number }).statusCode
      : undefined;
  const raw = errOrMessage instanceof Error ? errOrMessage.message : String(errOrMessage ?? '');
  const lower = raw.toLowerCase();

  if (
    statusCode === 429 ||
    lower.includes('429') ||
    lower.includes('resource_exhausted') ||
    lower.includes('quota') ||
    lower.includes('rate limit') ||
    lower.includes('perday') ||
    lower.includes('per day')
  ) {
    return 'quota_429';
  }
  if (
    statusCode === 404 ||
    lower.includes('404') ||
    lower.includes('not_found') ||
    lower.includes('not found') ||
    lower.includes('not available') ||
    lower.includes('not supported')
  ) {
    return 'model_not_found';
  }
  if (
    statusCode === 401 ||
    statusCode === 403 ||
    lower.includes('api_key_invalid') ||
    lower.includes('api key not valid') ||
    lower.includes('gemini_api_key') ||
    lower.includes('permission_denied') ||
    lower.includes('403') ||
    lower.includes('401') ||
    lower.includes('unauthorized') ||
    lower.includes('billing')
  ) {
    return 'auth_error';
  }
  if (
    statusCode === 504 ||
    lower.includes('504') ||
    lower.includes('timed out') ||
    lower.includes('timeout') ||
    lower.includes('etimedout') ||
    lower.includes('abort')
  ) {
    return 'timeout';
  }
  if (
    lower.includes('malformed') ||
    lower.includes('invalid verdict') ||
    lower.includes('empty structured response') ||
    lower.includes('json parse') ||
    lower.includes('unexpected token')
  ) {
    return 'malformed_output';
  }
  if (
    statusCode === 500 ||
    statusCode === 502 ||
    statusCode === 503 ||
    lower.includes('500') ||
    lower.includes('502') ||
    lower.includes('503') ||
    lower.includes('unavailable') ||
    lower.includes('internal server error') ||
    lower.includes('bad gateway') ||
    lower.includes('overloaded') ||
    lower.includes('econnreset')
  ) {
    return 'server_error';
  }
  return 'malformed_output';
}

export function verdictToPositivePrediction(
  verdict: Verdict,
  suspiciousAsPositive = true,
): boolean {
  if (suspiciousAsPositive) {
    return verdict === 'Phishing' || verdict === 'Suspicious';
  }
  return verdict === 'Phishing';
}

export function computeConfusionAndRates(
  pairs: Array<{ groundTruth: GroundTruthLabel; predictedPositive: boolean }>,
): {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
} {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const item of pairs) {
    const actualPositive = item.groundTruth === 'true_positive';
    if (actualPositive && item.predictedPositive) tp += 1;
    else if (!actualPositive && item.predictedPositive) fp += 1;
    else if (!actualPositive && !item.predictedPositive) tn += 1;
    else fn += 1;
  }

  const total = tp + fp + tn + fn;
  const accuracy = total > 0 ? Number(((tp + tn) / total).toFixed(4)) : 0;
  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 0;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 0;
  const f1 =
    precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4))
      : 0;

  return { tp, fp, tn, fn, accuracy, precision, recall, f1 };
}

export function computeMetricsByDifficulty(
  cleanOutcomes: EvalAlertOutcome[],
): Record<AlertDifficulty, DifficultyMetrics> {
  const tiers: AlertDifficulty[] = ['easy', 'medium', 'hard', 'context-dependent'];
  const result = {} as Record<AlertDifficulty, DifficultyMetrics>;

  for (const difficulty of tiers) {
    const bucket = cleanOutcomes.filter((o) => o.difficulty === difficulty);
    const rates = computeConfusionAndRates(
      bucket.map((o) => ({
        groundTruth: o.groundTruth,
        predictedPositive: o.predictedPositive,
      })),
    );
    result[difficulty] = {
      difficulty,
      count: bucket.length,
      accuracy: rates.accuracy,
      precision: rates.precision,
      recall: rates.recall,
      f1: rates.f1,
      confusionMatrix: {
        tp: rates.tp,
        fp: rates.fp,
        tn: rates.tn,
        fn: rates.fn,
      },
    };
  }

  return result;
}

export function computeMeanAndVariance(values: number[]): {
  mean: number;
  variance: number;
  stdDev: number;
} {
  if (values.length === 0) {
    return { mean: 0, variance: 0, stdDev: 0 };
  }
  const mean = values.reduce((acc, v) => acc + v, 0) / values.length;
  if (values.length === 1) {
    return { mean, variance: 0, stdDev: 0 };
  }
  const sqDiff = values.reduce((acc, v) => acc + (v - mean) ** 2, 0);
  const variance = sqDiff / (values.length - 1);
  return {
    mean,
    variance,
    stdDev: Math.sqrt(variance),
  };
}

export function computePercentile(values: number[], percentile: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const clamped = Math.max(0, Math.min(100, percentile));
  const index = Math.ceil((clamped / 100) * sorted.length) - 1;
  const safeIndex = Math.max(0, Math.min(sorted.length - 1, index));
  return Math.round(sorted[safeIndex]);
}

export function aggregateFailureModes(
  traces: ExecutionTrace[],
  extraFailures: FailureEvent[] = [],
): Record<FailureMode, number> {
  const counts = createEmptyFailureRecord();

  for (const trace of traces) {
    for (const evt of trace.failureEvents ?? []) {
      if (evt.mode in counts) {
        counts[evt.mode] += 1;
      }
    }
    for (const span of trace.spans) {
      if (span.status === 'timeout') {
        const hasTimeoutEvent = (trace.failureEvents ?? []).some(
          (e) =>
            (e.mode === 'timeout' || e.mode === 'quota_429') &&
            (!e.agent || e.agent === span.agent),
        );
        if (!hasTimeoutEvent) {
          counts.timeout += 1;
        }
      }
    }
  }

  for (const evt of extraFailures) {
    if (evt.mode in counts) {
      counts[evt.mode] += 1;
    }
  }

  return counts;
}

const IPV4_REGEX =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

export function detectHallucinatedIndicators(
  outputText: string,
  rawContent: string,
  toolOutputsText = '',
): string[] {
  const groundSource = `${rawContent}\n${toolOutputsText}`.toLowerCase();
  const outputIps = Array.from(new Set(outputText.match(IPV4_REGEX) ?? []));
  const hallucinations: string[] = [];

  for (const ip of outputIps) {
    if (ip === '0.0.0.0' || ip === '127.0.0.1') continue;
    if (!groundSource.includes(ip.toLowerCase())) {
      hallucinations.push(`Uncited IP ${ip}`);
    }
  }

  return hallucinations;
}

export function computeRepeatConsistencyRate(
  groupedDecisions: Map<string, boolean[]>,
): number {
  if (groupedDecisions.size === 0) return 1;
  let consistentAlerts = 0;
  for (const decisions of groupedDecisions.values()) {
    if (decisions.length <= 1) {
      consistentAlerts += 1;
      continue;
    }
    const first = decisions[0];
    if (decisions.every((d) => d === first)) {
      consistentAlerts += 1;
    }
  }
  return Number((consistentAlerts / groupedDecisions.size).toFixed(4));
}

export function deduplicateAlertsByTemplate(alerts: SecurityAlert[]): SecurityAlert[] {
  const seen = new Set<string>();
  const unique: SecurityAlert[] = [];
  for (const alert of alerts) {
    const key = alert.templateId ?? alert.id;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(alert);
  }
  return unique;
}

export function computeDatasetComposition(
  items: Array<Pick<SecurityAlert, 'groundTruth' | 'difficulty' | 'decidingEvidenceSource'>>,
  meta?: {
    requestedCount?: number;
    uniqueCorpusCount?: number;
    wasCapped?: boolean;
    capReason?: string;
  },
): EvalDatasetComposition {
  let truePositives = 0;
  let falsePositives = 0;
  let easy = 0;
  let medium = 0;
  let hard = 0;
  let contextDependent = 0;

  let stdTp = 0;
  let stdFp = 0;

  let ctxTp = 0;
  let ctxFp = 0;
  let knowledgeBase = 0;
  let threatIntelOrCaseHistory = 0;
  let allowlistContext = 0;

  for (const item of items) {
    if (item.groundTruth === 'true_positive') truePositives += 1;
    else falsePositives += 1;

    if (item.difficulty === 'easy') {
      easy += 1;
      if (item.groundTruth === 'true_positive') stdTp += 1;
      else stdFp += 1;
    } else if (item.difficulty === 'medium') {
      medium += 1;
      if (item.groundTruth === 'true_positive') stdTp += 1;
      else stdFp += 1;
    } else if (item.difficulty === 'hard') {
      hard += 1;
      if (item.groundTruth === 'true_positive') stdTp += 1;
      else stdFp += 1;
    } else if (item.difficulty === 'context-dependent') {
      contextDependent += 1;
      if (item.groundTruth === 'true_positive') ctxTp += 1;
      else ctxFp += 1;
      if (item.decidingEvidenceSource === 'knowledge_base') knowledgeBase += 1;
      else if (item.decidingEvidenceSource === 'threat_intel_or_case_history') {
        threatIntelOrCaseHistory += 1;
      } else if (item.decidingEvidenceSource === 'allowlist_context') {
        allowlistContext += 1;
      }
    }
  }

  const stdTotal = easy + medium + hard;

  return {
    total: items.length,
    truePositives,
    falsePositives,
    easy,
    medium,
    hard,
    contextDependent,
    ...(stdTotal > 0
      ? {
          standardSummary: {
            total: stdTotal,
            truePositives: stdTp,
            falsePositives: stdFp,
            easy,
            medium,
            hard,
          },
        }
      : {}),
    ...(contextDependent > 0
      ? {
          contextDependentSummary: {
            total: contextDependent,
            truePositives: ctxTp,
            falsePositives: ctxFp,
            knowledgeBase,
            threatIntelOrCaseHistory,
            allowlistContext,
          },
        }
      : {}),
    ...(meta?.requestedCount !== undefined ? { requestedCount: meta.requestedCount } : {}),
    ...(meta?.uniqueCorpusCount !== undefined ? { uniqueCorpusCount: meta.uniqueCorpusCount } : {}),
    ...(meta?.wasCapped !== undefined ? { wasCapped: meta.wasCapped } : {}),
    ...(meta?.capReason ? { capReason: meta.capReason } : {}),
  };
}

export interface BalancedSampleSelectionResult {
  alerts: SecurityAlert[];
  requestedCount: number;
  uniqueCorpusCount: number;
  wasCapped: boolean;
  capReason?: string;
  composition: EvalDatasetComposition;
}

export function selectBalancedEvalSampleWithMeta(
  sourceAlerts: SecurityAlert[],
  desiredCount: number,
): BalancedSampleSelectionResult {
  const standardOnlySource = sourceAlerts.filter((a) => a.difficulty !== 'context-dependent');
  const rawPool = standardOnlySource.length > 0 ? standardOnlySource : getUniqueBuiltInAlerts();
  const pool = deduplicateAlertsByTemplate(rawPool);
  const requestedCount = Math.max(1, Math.round(desiredCount || 1));
  const count = Math.max(1, Math.min(pool.length, requestedCount));
  const wasCapped = requestedCount > pool.length;
  const capReason = wasCapped
    ? `Requested ${requestedCount} alerts, capped at ${pool.length} unique scenario(s) in corpus.`
    : undefined;

  const tps = pool.filter((a) => a.groundTruth === 'true_positive');
  const fps = pool.filter((a) => a.groundTruth === 'false_positive');

  const difficulties = ['easy', 'medium', 'hard'] as const;
  const orderedTp: SecurityAlert[] = [];
  const orderedFp: SecurityAlert[] = [];

  // Interleave difficulty tiers so small or large samples evenly cover easy, medium, and hard cases
  let round = 0;
  while (orderedTp.length < tps.length || orderedFp.length < fps.length) {
    let added = false;
    for (const diff of difficulties) {
      const tpBucket = tps.filter((a) => a.difficulty === diff);
      if (round < tpBucket.length) {
        orderedTp.push(tpBucket[round]);
        added = true;
      }
      const fpBucket = fps.filter((a) => a.difficulty === diff);
      if (round < fpBucket.length) {
        orderedFp.push(fpBucket[round]);
        added = true;
      }
    }
    if (!added) break;
    round += 1;
  }

  const selected: SecurityAlert[] = [];
  let tpIdx = 0;
  let fpIdx = 0;

  while (selected.length < count) {
    if (selected.length % 2 === 0 && tpIdx < orderedTp.length) {
      selected.push(orderedTp[tpIdx++]);
    } else if (fpIdx < orderedFp.length) {
      selected.push(orderedFp[fpIdx++]);
    } else if (tpIdx < orderedTp.length) {
      selected.push(orderedTp[tpIdx++]);
    } else {
      break;
    }
  }

  return {
    alerts: selected,
    requestedCount,
    uniqueCorpusCount: pool.length,
    wasCapped,
    capReason,
    composition: computeDatasetComposition(selected, {
      requestedCount,
      uniqueCorpusCount: pool.length,
      wasCapped,
      capReason,
    }),
  };
}

export function selectBalancedEvalSample(
  sourceAlerts: SecurityAlert[],
  desiredCount: number,
): SecurityAlert[] {
  return selectBalancedEvalSampleWithMeta(sourceAlerts, desiredCount).alerts;
}

export function selectEvalSampleByPresetWithMeta(
  preset: EvalSamplePreset,
  desiredCount: number,
  workspaceAlerts?: SecurityAlert[],
): BalancedSampleSelectionResult {
  if (preset === 'context_dependent') {
    const pool = deduplicateAlertsByTemplate(getContextDependentAlerts());
    return {
      alerts: pool,
      requestedCount: pool.length,
      uniqueCorpusCount: CONTEXT_DEPENDENT_TEMPLATE_COUNT,
      wasCapped: false,
      composition: computeDatasetComposition(pool, {
        requestedCount: pool.length,
        uniqueCorpusCount: CONTEXT_DEPENDENT_TEMPLATE_COUNT,
        wasCapped: false,
      }),
    };
  }

  if (preset === 'hard_plus_context') {
    const pool = deduplicateAlertsByTemplate(getHardPlusContextDependentAlerts());
    return {
      alerts: pool,
      requestedCount: pool.length,
      uniqueCorpusCount: pool.length,
      wasCapped: false,
      composition: computeDatasetComposition(pool, {
        requestedCount: pool.length,
        uniqueCorpusCount: pool.length,
        wasCapped: false,
      }),
    };
  }

  return selectBalancedEvalSampleWithMeta(workspaceAlerts ?? [], desiredCount);
}

export interface EvalAttemptRecord {
  alert: SecurityAlert;
  rep: number;
  verdict: Verdict;
  predictedPositive: boolean;
  explanation: string;
  latencyMs: number;
  finalAttemptLatencyMs?: number;
  retryCount?: number;
  retryWaitMs?: number;
  inputTokens: number;
  outputTokens: number;
  trace: ExecutionTrace;
  failureEvents: FailureEvent[];
  modelUsed: string;
  usedFallbackModel: boolean;
  deterministicFallbackUsed: boolean;
  fallbackError?: string;
}

export function finalizeEvalRunFromAttempts(params: {
  runId?: string;
  config: EvalConfig;
  requestedModel: string;
  startedAt: string;
  finishedAt?: string;
  wallTimeMs: number;
  attemptResults: EvalAttemptRecord[];
  judgeScores?: { evidenceSupport: number; completeness: number; clarity: number };
  judgeSampleCount?: number;
  judgeModel?: string;
  judgeFallbackError?: string;
  judgeInputTokens?: number;
  judgeOutputTokens?: number;
  judgeCostUsd?: number;
  sampleComposition?: EvalDatasetComposition;
  freeTierMode?: boolean;
}): EvalRunResult {
  const {
    runId,
    config,
    requestedModel,
    startedAt,
    finishedAt = new Date().toISOString(),
    wallTimeMs,
    attemptResults,
    judgeScores,
    judgeSampleCount,
    judgeModel,
    judgeFallbackError,
    judgeInputTokens,
    judgeOutputTokens,
    judgeCostUsd,
    freeTierMode,
  } = params;

  const traces = attemptResults.map((r) => r.trace);
  const pricing = {
    inputCostPerMillion: config.inputCostPerMillion,
    outputCostPerMillion: config.outputCostPerMillion,
  };

  // Annotate every attempt for contamination (model fallback OR deterministic error fallback)
  const annotatedAttempts = attemptResults.map((r) => {
    const reasons: string[] = [];
    if (r.usedFallbackModel) {
      reasons.push(`model_fallback:${r.modelUsed}`);
    }
    if (r.deterministicFallbackUsed) {
      reasons.push('deterministic_fallback');
    }
    const contaminated = reasons.length > 0;
    const retryWaitMs = r.retryWaitMs ?? 0;
    const retryCount = r.retryCount ?? 0;
    const finalAttemptLatencyMs =
      typeof r.finalAttemptLatencyMs === 'number'
        ? Math.max(1, r.finalAttemptLatencyMs)
        : Math.max(1, r.latencyMs - retryWaitMs);
    return {
      ...r,
      retryCount,
      retryWaitMs,
      finalAttemptLatencyMs,
      contaminated,
      contaminationReason: reasons.length > 0 ? reasons.join(', ') : undefined,
    };
  });

  // Group all attempts by alertId so we know primary attempt (lowest rep) + repeat consistency
  const attemptsByAlert = new Map<string, typeof annotatedAttempts>();
  for (const r of annotatedAttempts) {
    const list = attemptsByAlert.get(r.alert.id) ?? [];
    list.push(r);
    attemptsByAlert.set(r.alert.id, list);
  }

  // Primary outcome per unique alert (if any attempt for this alert fell back, mark the alert contaminated)
  const primaryAttempts: Array<(typeof annotatedAttempts)[number] & { hadAnyRetry: boolean }> = [];
  for (const list of attemptsByAlert.values()) {
    list.sort((a, b) => a.rep - b.rep);
    const base = list[0];
    const anyFallbackModel = list.some((item) => item.usedFallbackModel);
    const anyDeterministicFallback = list.some((item) => item.deterministicFallbackUsed);
    const hadAnyRetry = list.some((item) => item.retryCount > 0);
    const combinedReasons = Array.from(
      new Set(
        list
          .map((item) => item.contaminationReason)
          .filter((msg): msg is string => Boolean(msg)),
      ),
    );
    primaryAttempts.push({
      ...base,
      usedFallbackModel: anyFallbackModel,
      deterministicFallbackUsed: anyDeterministicFallback,
      contaminated: anyFallbackModel || anyDeterministicFallback,
      contaminationReason:
        combinedReasons.length > 0 ? combinedReasons.join(' | ') : undefined,
      hadAnyRetry,
    });
  }

  const cleanPrimary = primaryAttempts.filter((r) => !r.contaminated);
  const contaminatedPrimary = primaryAttempts.filter((r) => r.contaminated);
  const cleanAlertIdSet = new Set(cleanPrimary.map((r) => r.alert.id));
  const cleanAttempts = annotatedAttempts.filter((r) => cleanAlertIdSet.has(r.alert.id));
  const contaminatedAttempts = annotatedAttempts.filter((r) => !cleanAlertIdSet.has(r.alert.id));

  // Repeat consistency strictly over clean attempts
  const cleanGroupedDecisions = new Map<string, boolean[]>();
  for (const r of cleanAttempts) {
    const arr = cleanGroupedDecisions.get(r.alert.id) ?? [];
    arr.push(verdictToPositivePrediction(r.verdict, true));
    cleanGroupedDecisions.set(r.alert.id, arr);
  }

  const ratesSuspPos = computeConfusionAndRates(
    cleanPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: verdictToPositivePrediction(r.verdict, true),
    })),
  );
  const ratesSuspNeg = computeConfusionAndRates(
    cleanPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: verdictToPositivePrediction(r.verdict, false),
    })),
  );
  const suspiciousCount = cleanPrimary.filter((r) => r.verdict === 'Suspicious').length;
  const suspiciousTotalCount = primaryAttempts.filter((r) => r.verdict === 'Suspicious').length;

  const falsePositives = cleanPrimary
    .filter(
      (r) =>
        r.alert.groundTruth === 'false_positive' && verdictToPositivePrediction(r.verdict, true),
    )
    .map((r) => r.alert.id);
  const falseNegatives = cleanPrimary
    .filter(
      (r) =>
        r.alert.groundTruth === 'true_positive' && !verdictToPositivePrediction(r.verdict, true),
    )
    .map((r) => r.alert.id);

  const perfSample = cleanAttempts.length > 0 ? cleanAttempts : annotatedAttempts;
  const latencies = perfSample.map((r) => r.latencyMs);
  const latenciesExcludingRetries = perfSample.map((r) => r.finalAttemptLatencyMs);
  const costs = perfSample.map((r) =>
    calculateEstimatedCost(r.inputTokens, r.outputTokens, pricing),
  );
  const latStats = computeMeanAndVariance(latencies);
  const latExclStats = computeMeanAndVariance(latenciesExcludingRetries);
  const costStats = computeMeanAndVariance(costs);

  const retriedAlertsCount = primaryAttempts.filter((r) => r.hadAnyRetry).length;
  const totalRetryCount = annotatedAttempts.reduce((acc, r) => acc + r.retryCount, 0);
  const totalRetryWaitMs = annotatedAttempts.reduce((acc, r) => acc + r.retryWaitMs, 0);

  const cleanInputTokens = cleanAttempts.reduce((acc, r) => acc + r.inputTokens, 0);
  const cleanOutputTokens = cleanAttempts.reduce((acc, r) => acc + r.outputTokens, 0);
  const cleanCostUsd = calculateEstimatedCost(cleanInputTokens, cleanOutputTokens, pricing);

  const contaminatedInputTokens = contaminatedAttempts.reduce((acc, r) => acc + r.inputTokens, 0);
  const contaminatedOutputTokens = contaminatedAttempts.reduce((acc, r) => acc + r.outputTokens, 0);
  const contaminatedCostUsd = calculateEstimatedCost(
    contaminatedInputTokens,
    contaminatedOutputTokens,
    pricing,
  );

  const totalInputTokens = cleanInputTokens + contaminatedInputTokens;
  const totalOutputTokens = cleanOutputTokens + contaminatedOutputTokens;
  const totalCostUsd = calculateEstimatedCost(totalInputTokens, totalOutputTokens, pricing);

  const outcomes: EvalAlertOutcome[] = primaryAttempts.map((r) => {
    const cleanDecisions = cleanGroupedDecisions.get(r.alert.id) ?? [];
    const consistencyMatch =
      cleanDecisions.length > 1 ? cleanDecisions.every((d) => d === cleanDecisions[0]) : true;
    const expectedPositive = r.alert.groundTruth === 'true_positive';
    const predictedPositive = verdictToPositivePrediction(r.verdict, true);
    return {
      alertId: r.alert.id,
      title: r.alert.title,
      category: r.alert.category,
      difficulty: r.alert.difficulty,
      ...(r.alert.decidingEvidenceSource
        ? { decidingEvidenceSource: r.alert.decidingEvidenceSource }
        : {}),
      groundTruth: r.alert.groundTruth,
      predictedVerdict: r.verdict,
      predictedPositive,
      correct: predictedPositive === expectedPositive,
      latencyMs: r.latencyMs,
      finalAttemptLatencyMs: r.finalAttemptLatencyMs,
      retryCount: r.retryCount,
      retryWaitMs: r.retryWaitMs,
      inputTokens: r.inputTokens,
      outputTokens: r.outputTokens,
      costUsd: calculateEstimatedCost(r.inputTokens, r.outputTokens, pricing),
      consistencyMatch,
      failureModes: Array.from(new Set(r.failureEvents.map((f) => f.mode))),
      explanationPreview: r.explanation.slice(0, 220),
      contaminated: r.contaminated,
      contaminationReason: r.contaminationReason,
      usedFallbackModel: r.usedFallbackModel,
      deterministicFallbackUsed: r.deterministicFallbackUsed,
      modelUsed: r.modelUsed,
    };
  });

  const cleanOutcomes = outcomes.filter((o) => !o.contaminated);
  const byDifficulty = computeMetricsByDifficulty(cleanOutcomes);
  const standardCleanPrimary = cleanPrimary.filter(
    (r) => r.alert.difficulty !== 'context-dependent',
  );
  const standardRates = computeConfusionAndRates(
    standardCleanPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: verdictToPositivePrediction(r.verdict, true),
    })),
  );
  const standardCorpusMetrics = {
    count: standardCleanPrimary.length,
    accuracy: standardRates.accuracy,
    precision: standardRates.precision,
    recall: standardRates.recall,
    f1: standardRates.f1,
    confusionMatrix: {
      tp: standardRates.tp,
      fp: standardRates.fp,
      tn: standardRates.tn,
      fn: standardRates.fn,
    },
  };
  const contextDependentMetrics = byDifficulty['context-dependent'];

  const fallbackModelCount = annotatedAttempts.filter((r) => r.usedFallbackModel).length;
  const deterministicFallbackCount = annotatedAttempts.filter(
    (r) => r.deterministicFallbackUsed,
  ).length;
  const recoveredEventsCount = traces.reduce(
    (sum, t) => sum + (t.failureEvents ?? []).filter((f) => f.recoveredByFallback).length,
    0,
  );
  const fallbackCount = Math.max(
    fallbackModelCount + deterministicFallbackCount,
    recoveredEventsCount,
  );
  const usedFallbackModel = fallbackModelCount > 0;
  const fallbackErrors = Array.from(
    new Set(
      annotatedAttempts
        .map((r) => r.fallbackError)
        .filter((msg): msg is string => Boolean(msg)),
    ),
  );
  const modelUsed = usedFallbackModel
    ? annotatedAttempts.find((r) => r.usedFallbackModel)?.modelUsed ??
      GEMINI_MODELS.fallbackGeneration
    : annotatedAttempts[0]?.modelUsed ?? requestedModel;

  const excludedAlertIds = contaminatedPrimary.map((r) => r.alert.id);
  const derivedComposition = computeDatasetComposition(
    primaryAttempts.map((p) => p.alert),
    params.sampleComposition,
  );

  return {
    id: runId ?? `eval_${config.architecture}_${Date.now()}`,
    config,
    startedAt,
    finishedAt,
    alertCount: primaryAttempts.length,
    totalAttemptedCount: primaryAttempts.length,
    cleanCount: cleanPrimary.length,
    contaminatedCount: contaminatedPrimary.length,
    excludedAlertIds,
    fallbackModelCount,
    deterministicFallbackCount,
    sampleComposition: derivedComposition,
    metrics: {
      accuracy: ratesSuspPos.accuracy,
      precision: ratesSuspPos.precision,
      recall: ratesSuspPos.recall,
      f1: ratesSuspPos.f1,
      confusionMatrix: {
        tp: ratesSuspPos.tp,
        fp: ratesSuspPos.fp,
        tn: ratesSuspPos.tn,
        fn: ratesSuspPos.fn,
      },
      suspiciousCount,
      suspiciousTotalCount,
      metricsSuspiciousAsPositive: {
        accuracy: ratesSuspPos.accuracy,
        precision: ratesSuspPos.precision,
        recall: ratesSuspPos.recall,
        f1: ratesSuspPos.f1,
        confusionMatrix: {
          tp: ratesSuspPos.tp,
          fp: ratesSuspPos.fp,
          tn: ratesSuspPos.tn,
          fn: ratesSuspPos.fn,
        },
      },
      metricsSuspiciousAsNegative: {
        accuracy: ratesSuspNeg.accuracy,
        precision: ratesSuspNeg.precision,
        recall: ratesSuspNeg.recall,
        f1: ratesSuspNeg.f1,
        confusionMatrix: {
          tp: ratesSuspNeg.tp,
          fp: ratesSuspNeg.fp,
          tn: ratesSuspNeg.tn,
          fn: ratesSuspNeg.fn,
        },
      },
      byDifficulty,
      standardCorpusMetrics,
      contextDependentMetrics,
      consistencyRate:
        cleanGroupedDecisions.size > 0
          ? computeRepeatConsistencyRate(cleanGroupedDecisions)
          : 0,
      p50LatencyMs: computePercentile(latencies, 50),
      p95LatencyMs: computePercentile(latencies, 95),
      avgLatencyMs: Math.round(latStats.mean),
      p50LatencyExcludingRetriesMs: computePercentile(latenciesExcludingRetries, 50),
      p95LatencyExcludingRetriesMs: computePercentile(latenciesExcludingRetries, 95),
      avgLatencyExcludingRetriesMs: Math.round(latExclStats.mean),
      retriedAlertsCount,
      totalRetryCount,
      totalRetryWaitMs,
      latencyVarianceMs2: Math.round(latStats.variance),
      latencyStdDevMs: Math.round(latStats.stdDev),
      totalInputTokens,
      totalOutputTokens,
      totalCostUsd,
      cleanInputTokens,
      cleanOutputTokens,
      cleanCostUsd,
      contaminatedInputTokens,
      contaminatedOutputTokens,
      contaminatedCostUsd,
      costAssumptions: {
        inputCostPerMillion: config.inputCostPerMillion,
        outputCostPerMillion: config.outputCostPerMillion,
        includesJudgeTokens: false,
        includesRetryTokens: false,
        includesEmbeddingTokens: false,
        ...(typeof judgeInputTokens === 'number' ? { judgeInputTokens } : {}),
        ...(typeof judgeOutputTokens === 'number' ? { judgeOutputTokens } : {}),
        ...(typeof judgeCostUsd === 'number' ? { judgeCostUsd } : {}),
        note: 'Clean & contaminated batch costs cover winning-attempt SDK usageMetadata only; failed retry attempts (no SDK usageMetadata), LLM-as-Judge tokens (tracked separately), and offline lexical RAG searches during eval are excluded.',
      },
      costVarianceUsd2: Number(costStats.variance.toFixed(10)),
      costStdDevUsd: Number(costStats.stdDev.toFixed(6)),
      throughputPerMin: Number(
        ((annotatedAttempts.length / Math.max(1, wallTimeMs)) * 60000).toFixed(2),
      ),
      failuresByMode: aggregateFailureModes(traces),
      judgeScores,
    },
    falsePositives,
    falseNegatives,
    traceIds: traces.map((t) => t.id),
    outcomes,
    executionOrigin:
      fallbackCount > 0 || usedFallbackModel || deterministicFallbackCount > 0
        ? 'mixed_fallback'
        : 'live_gemini',
    fallbackCount,
    modelUsed,
    requestedModel,
    usedFallbackModel,
    fallbackErrors: fallbackErrors.length > 0 ? fallbackErrors : undefined,
    judgeSampleCount,
    judgeModel,
    judgeFallbackError,
    judgeInputTokens,
    judgeOutputTokens,
    judgeCostUsd,
    wallTimeMs,
    freeTierMode,
  };
}

export interface ComparisonFairnessAudit {
  isFair: boolean;
  reasons: string[];
  distinctModels: string[];
  distinctSampleSizes: number[];
  distinctTemperatures: number[];
}

export function auditComparisonFairness(runs: EvalRunResult[]): ComparisonFairnessAudit {
  const distinctModels = Array.from(new Set(runs.map((r) => r.config.model)));
  const distinctSampleSizes = Array.from(
    new Set(runs.map((r) => r.totalAttemptedCount ?? r.alertCount)),
  );
  const distinctTemperatures = Array.from(
    new Set(runs.map((r) => Number((r.config.temperature ?? 0).toFixed(2)))),
  );

  const distinctPresets = Array.from(
    new Set(runs.map((r) => r.config.samplePreset ?? 'standard')),
  );

  if (runs.length < 2) {
    return {
      isFair: true,
      reasons: [],
      distinctModels,
      distinctSampleSizes,
      distinctTemperatures,
    };
  }

  const reasons: string[] = [];
  if (distinctModels.length > 1) {
    reasons.push(`different pinned models (${distinctModels.join(' vs ')})`);
  }
  if (distinctPresets.length > 1) {
    reasons.push(`different dataset presets (${distinctPresets.join(' vs ')})`);
  }
  if (distinctSampleSizes.length > 1) {
    reasons.push(`different sample sizes (${distinctSampleSizes.join(' vs ')} alerts)`);
  } else {
    const runsWithOutcomes = runs.filter((r) => (r.outcomes?.length ?? 0) > 0);
    if (runsWithOutcomes.length >= 2) {
      const alertSignature = (r: EvalRunResult) =>
        (r.outcomes ?? [])
          .map((o) => o.alertId)
          .sort()
          .join(',');
      const signatures = new Set(runsWithOutcomes.map(alertSignature));
      if (signatures.size > 1) {
        reasons.push('different sampled alert sets across configurations');
      }
    }
  }
  if (distinctTemperatures.length > 1) {
    reasons.push(`different temperatures (${distinctTemperatures.map((t) => `T=${t}`).join(' vs ')})`);
  }

  return {
    isFair: reasons.length === 0,
    reasons,
    distinctModels,
    distinctSampleSizes,
    distinctTemperatures,
  };
}

export interface TraceComparisonSummary {
  traceAId: string;
  traceBId: string;
  durationDeltaMs: number;
  tokenDelta: number;
  costDeltaUsd: number;
  spanCountDelta: number;
  errorCountA: number;
  errorCountB: number;
  failureEventsA: number;
  failureEventsB: number;
}

export function compareTwoTraces(
  traceA: ExecutionTrace,
  traceB: ExecutionTrace,
): TraceComparisonSummary {
  const tokensA = traceA.totalInputTokens + traceA.totalOutputTokens;
  const tokensB = traceB.totalInputTokens + traceB.totalOutputTokens;
  const errorCountA = traceA.spans.filter(
    (s) => s.status === 'error' || s.status === 'timeout',
  ).length;
  const errorCountB = traceB.spans.filter(
    (s) => s.status === 'error' || s.status === 'timeout',
  ).length;

  return {
    traceAId: traceA.id,
    traceBId: traceB.id,
    durationDeltaMs: traceB.totalDurationMs - traceA.totalDurationMs,
    tokenDelta: tokensB - tokensA,
    costDeltaUsd: Number((traceB.estimatedCostUsd - traceA.estimatedCostUsd).toFixed(6)),
    spanCountDelta: traceB.spans.length - traceA.spans.length,
    errorCountA,
    errorCountB,
    failureEventsA: (traceA.failureEvents ?? []).length,
    failureEventsB: (traceB.failureEvents ?? []).length,
  };
}

export function buildEvalRunsCsv(runs: EvalRunResult[]): string {
  const header = [
    'run_id',
    'name',
    'architecture',
    'model',
    'model_used',
    'prompts_version',
    'sample_preset',
    'chunk_size',
    'temperature',
    'concurrency',
    'repeat_count',
    'alert_count',
    'clean_count',
    'contaminated_count',
    'fallback_model_count',
    'deterministic_fallback_count',
    'suspicious_count',
    'accuracy',
    'precision',
    'recall',
    'f1',
    'accuracy_suspicious_neg',
    'precision_suspicious_neg',
    'recall_suspicious_neg',
    'f1_suspicious_neg',
    'easy_f1',
    'medium_f1',
    'hard_f1',
    'standard_count',
    'standard_f1',
    'context_dependent_count',
    'context_dependent_f1',
    'consistency_rate',
    'avg_latency_ms',
    'latency_std_dev_ms',
    'p50_latency_ms',
    'p95_latency_ms',
    'avg_latency_excl_retries_ms',
    'p50_latency_excl_retries_ms',
    'p95_latency_excl_retries_ms',
    'retried_alerts_count',
    'total_retry_wait_ms',
    'clean_input_tokens',
    'clean_output_tokens',
    'clean_cost_usd',
    'contaminated_input_tokens',
    'contaminated_output_tokens',
    'contaminated_cost_usd',
    'total_input_tokens',
    'total_output_tokens',
    'total_cost_usd',
    'cost_std_dev_usd',
    'judge_sample_count',
    'judge_cost_usd',
    'throughput_per_min',
    'judge_evidence',
    'judge_completeness',
    'judge_clarity',
    'finished_at',
  ].join(',');

  const escapeCsv = (val: string | number | undefined): string => {
    const str = val === undefined ? '' : String(val);
    return str.includes(',') || str.includes('"') || str.includes('\n')
      ? `"${str.replace(/"/g, '""')}"`
      : str;
  };

  const rows = runs.map((run) => {
    const suspNeg = run.metrics.metricsSuspiciousAsNegative;
    return [
      run.id,
      run.config.name,
      run.config.architecture,
      run.config.model,
      run.modelUsed ?? run.config.model,
      run.config.promptsVersion ?? SENTINEL_PROMPTS_VERSION,
      run.config.samplePreset ?? 'standard',
      run.config.chunkSize ?? 800,
      run.config.temperature ?? 0,
      run.config.concurrency,
      run.config.repeatCount,
      run.alertCount,
      run.cleanCount ?? run.alertCount,
      run.contaminatedCount ?? 0,
      run.fallbackModelCount ?? 0,
      run.deterministicFallbackCount ?? 0,
      run.metrics.suspiciousCount ?? 0,
      run.metrics.accuracy,
      run.metrics.precision,
      run.metrics.recall,
      run.metrics.f1,
      suspNeg?.accuracy ?? '',
      suspNeg?.precision ?? '',
      suspNeg?.recall ?? '',
      suspNeg?.f1 ?? '',
      run.metrics.byDifficulty?.easy?.f1 ?? '',
      run.metrics.byDifficulty?.medium?.f1 ?? '',
      run.metrics.byDifficulty?.hard?.f1 ?? '',
      run.metrics.standardCorpusMetrics?.count ?? '',
      run.metrics.standardCorpusMetrics?.f1 ?? '',
      run.metrics.contextDependentMetrics?.count ?? 0,
      run.metrics.contextDependentMetrics?.f1 ?? '',
      run.metrics.consistencyRate,
      run.metrics.avgLatencyMs,
      run.metrics.latencyStdDevMs ?? '',
      run.metrics.p50LatencyMs,
      run.metrics.p95LatencyMs,
      run.metrics.avgLatencyExcludingRetriesMs ?? '',
      run.metrics.p50LatencyExcludingRetriesMs ?? '',
      run.metrics.p95LatencyExcludingRetriesMs ?? '',
      run.metrics.retriedAlertsCount ?? 0,
      run.metrics.totalRetryWaitMs ?? 0,
      run.metrics.cleanInputTokens ?? '',
      run.metrics.cleanOutputTokens ?? '',
      run.metrics.cleanCostUsd ?? '',
      run.metrics.contaminatedInputTokens ?? '',
      run.metrics.contaminatedOutputTokens ?? '',
      run.metrics.contaminatedCostUsd ?? '',
      run.metrics.totalInputTokens,
      run.metrics.totalOutputTokens,
      run.metrics.totalCostUsd,
      run.metrics.costStdDevUsd ?? '',
      run.judgeSampleCount ?? 0,
      run.judgeCostUsd ?? '',
      run.metrics.throughputPerMin,
      run.metrics.judgeScores?.evidenceSupport ?? '',
      run.metrics.judgeScores?.completeness ?? '',
      run.metrics.judgeScores?.clarity ?? '',
      run.finishedAt,
    ]
      .map(escapeCsv)
      .join(',');
  });

  return [header, ...rows].join('\n');
}

export function getLatestByArchitecture(runs: EvalRunResult[]): EvalRunResult[] {
  const order: EvalArchitecture[] = ['plain_llm', 'single_agent', 'multi_agent'];
  const latestMap = new Map<EvalArchitecture, EvalRunResult>();

  for (const run of runs) {
    if (!latestMap.has(run.config.architecture)) {
      latestMap.set(run.config.architecture, run);
    }
  }

  const ordered: EvalRunResult[] = [];
  for (const arch of order) {
    const item = latestMap.get(arch);
    if (item) ordered.push(item);
  }
  return ordered;
}

function getRunDatasetComposition(run: EvalRunResult): EvalDatasetComposition | null {
  if (run.sampleComposition) {
    return run.sampleComposition;
  }
  if (run.outcomes && run.outcomes.length > 0) {
    return computeDatasetComposition(run.outcomes);
  }
  return null;
}

export function generateResearchNotesMarkdown(params: {
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
}): string {
  const { evalRuns, traces } = params;
  if (evalRuns.length === 0) {
    return `# SentinelAI — Experiment Research Notes

_No evaluation runs recorded yet. Run the 3-way ablation benchmark in Evaluation & Observability to populate reproducible metrics, per-difficulty breakdowns, contamination audits, and comparative conclusions._
`;
  }

  const latestByArch = getLatestByArchitecture(evalRuns);
  const comparisonRuns = latestByArch.length > 0 ? latestByArch : [evalRuns[0]];
  const refRun = comparisonRuns[0];
  const refCfg = refRun.config;
  const fairness = auditComparisonFairness(comparisonRuns);

  const lines: string[] = [];
  lines.push('# SentinelAI — Evaluation & Ablation Research Notes');
  lines.push('');
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push('');

  if (!fairness.isFair) {
    lines.push(
      `> **⚠️ UNFAIR COMPARISON WARNING:** Compared runs in Section 2 do NOT share identical conditions (${fairness.reasons.join('; ')}). Cross-architecture comparison deltas are withheld in Section 6; inspect each configuration independently.`,
    );
    lines.push('');
  }

  lines.push('## 1. Reproducible Experiment Configuration (Matching Table Runs)');
  lines.push('');

  if (fairness.isFair) {
    const totalContaminated = comparisonRuns.reduce(
      (s, r) => s + (r.contaminatedCount ?? r.excludedAlertIds?.length ?? 0),
      0,
    );
    const totalClean = comparisonRuns.reduce(
      (s, r) => s + (r.cleanCount ?? r.alertCount),
      0,
    );
    lines.push(`- **Pinned Reasoning Model**: \`${refCfg.model}\``);
    const fallbackModels = Array.from(
      new Set(
        comparisonRuns
          .filter((r) => r.usedFallbackModel && r.modelUsed && r.modelUsed !== r.config.model)
          .map((r) => r.modelUsed!),
      ),
    );
    if (fallbackModels.length > 0) {
      lines.push(
        `- **Observed Fallback Model(s)**: \`${fallbackModels.join(', ')}\` (contaminated alerts excluded from quality metrics)`,
      );
    }
    lines.push(`- **Prompts Version**: \`${refCfg.promptsVersion ?? SENTINEL_PROMPTS_VERSION}\``);
    lines.push(`- **RAG Chunk Size Target**: \`${refCfg.chunkSize ?? 800} chars\``);
    lines.push(`- **Temperature**: \`${refCfg.temperature ?? 0}\``);
    lines.push(
      `- **Worker Concurrency**: \`${refCfg.concurrency}\` · **Call Pacing Delay**: \`${refCfg.callDelayMs ?? 0}ms\``,
    );
    lines.push(`- **Repeat Runs per Alert**: \`${refCfg.repeatCount}x\``);
    lines.push(
      `- **Alerts per Configuration**: \`${refRun.totalAttemptedCount ?? refRun.alertCount}\` (Total across ${comparisonRuns.length} run(s): Clean=${totalClean}, Contaminated Alerts Excluded=${totalContaminated})`,
    );
    lines.push(
      `- **LLM-as-Judge**: ${refCfg.enableJudge || refRun.metrics.judgeScores ? `Enabled (sample cap=${refCfg.judgeSampleSize ?? refRun.judgeSampleCount ?? 10} clean alerts/run, graded blindly)` : 'Disabled (opt-in OFF)'}`,
    );
    lines.push(
      `- **Token Pricing Assumption**: \`$${refCfg.inputCostPerMillion}/1M input · $${refCfg.outputCostPerMillion}/1M output\` (Judge, retry-attempt, and embedding tokens excluded from per-alert execution cost; Judge cost listed separately when run)`,
    );

    const comp = getRunDatasetComposition(refRun);
    if (comp) {
      const capSuffix = comp.wasCapped && comp.capReason ? ` (${comp.capReason})` : '';
      if (comp.standardSummary) {
        const std = comp.standardSummary;
        lines.push(
          `- **Standard Corpus Sample**: ${std.total} alerts (${std.truePositives} True Positive, ${std.falsePositives} False Positive) · Difficulty split: Easy=${std.easy}, Medium=${std.medium}, Hard=${std.hard}${capSuffix}`,
        );
      }
      if (comp.contextDependentSummary) {
        const cd = comp.contextDependentSummary;
        lines.push(
          `- **Context-Dependent Tool-Use Set Sample (Separate Row Group)**: ${cd.total} alerts (${cd.truePositives} True Positive, ${cd.falsePositives} False Positive) · Deciding Evidence Sources: KB=${cd.knowledgeBase}, Threat Intel / Case History=${cd.threatIntelOrCaseHistory}, Allowlist Context=${cd.allowlistContext}`,
        );
      }
    }
  } else {
    lines.push(
      '- **Note**: Compared runs used heterogeneous configurations (listed per run below):',
    );
    for (const run of comparisonRuns) {
      const c = run.config;
      const comp = getRunDatasetComposition(run);
      const compParts: string[] = [];
      if (comp?.standardSummary) {
        const s = comp.standardSummary;
        compParts.push(`Std=${s.total} (${s.truePositives} TP/${s.falsePositives} FP · E=${s.easy}/M=${s.medium}/H=${s.hard})`);
      }
      if (comp?.contextDependentSummary) {
        const cd = comp.contextDependentSummary;
        compParts.push(`Context-Dependent=${cd.total} (${cd.truePositives} TP/${cd.falsePositives} FP · KB=${cd.knowledgeBase}/TI-Hist=${cd.threatIntelOrCaseHistory}/Allow=${cd.allowlistContext})`);
      }
      const compStr = compParts.length > 0 ? ` · Composition: ${compParts.join(' + ')}` : '';
      lines.push(
        `  - **${ARCHITECTURE_LABELS[c.architecture]}**: model=\`${c.model}\`, alerts=\`${run.totalAttemptedCount ?? run.alertCount}\` (clean=\`${run.cleanCount ?? run.alertCount}\`, contaminated=\`${run.contaminatedCount ?? 0}\`), preset=\`${c.samplePreset ?? 'standard'}\`, T=\`${c.temperature ?? 0}\`, repeat=\`${c.repeatCount}x\`, pricing=\`$${c.inputCostPerMillion}/$${c.outputCostPerMillion}\` per 1M tok${compStr}`,
      );
    }
  }
  lines.push('');

  const anyContextDependent = comparisonRuns.some(
    (r) =>
      (r.metrics.contextDependentMetrics?.count ?? 0) > 0 ||
      (r.sampleComposition?.contextDependent ?? 0) > 0,
  );
  if (anyContextDependent) {
    lines.push(
      '> **Scope Disclaimer (Context-Dependent Set):** The 24-alert Context-Dependent Set (`ctx_01`–`ctx_24`) was designed to test tool use (Knowledge Base advisories, simulated threat-intel/case history, and allowlist context) and is **not a general detection benchmark**. Its metrics are reported in a separate row group and are never mixed into the 64-alert Standard Corpus totals.',
    );
    lines.push('');
  }

  lines.push('## 2. Baseline & Ablation Comparison (Standard Corpus — Clean Non-Contaminated Runs)');
  lines.push('');
  lines.push(
    '| Configuration | Model | Std Clean / Att. | Contaminated Alerts | Acc | Prec | Rec | F1 (Susp+) | F1 (Susp-) | Suspicious Verdicts | Repeat | Avg ± SD Lat. | p50/p95 Incl. Retries | p50/p95 Excl. Retries | Retried Alerts | Clean Cost | Contam. Cost | Judge Avg |',
  );
  lines.push(
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  );

  for (const run of comparisonRuns) {
    const m = run.metrics;
    const stdM = m.standardCorpusMetrics;
    const isPureContextOnly =
      stdM !== undefined && stdM.count === 0 && (m.contextDependentMetrics?.count ?? 0) > 0;
    const stdAcc = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.accuracy : m.accuracy);
    const stdPrec = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.precision : m.precision);
    const stdRec = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.recall : m.recall);
    const stdF1 = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.f1 : m.f1);
    const cleanCount = isPureContextOnly ? 0 : (stdM && stdM.count > 0 ? stdM.count : (run.cleanCount ?? run.alertCount));
    const totalAttempted =
      run.sampleComposition?.standardSummary?.total ??
      (isPureContextOnly ? 0 : (run.totalAttemptedCount ?? run.alertCount));
    const contaminatedCount = run.contaminatedCount ?? run.excludedAlertIds?.length ?? 0;
    const judgeAvgText = m.judgeScores
      ? `${(
          (m.judgeScores.evidenceSupport +
            m.judgeScores.completeness +
            m.judgeScores.clarity) /
          3
        ).toFixed(2)} / 5 (n=${run.judgeSampleCount ?? 0})`
      : run.config.enableJudge
        ? 'Unavailable (n=0)'
        : 'Disabled (off)';
    const latText =
      typeof m.latencyStdDevMs === 'number'
        ? `${m.avgLatencyMs} ± ${m.latencyStdDevMs}ms`
        : `${m.avgLatencyMs}ms`;
    const suspNegF1 = isPureContextOnly ? null : (m.metricsSuspiciousAsNegative?.f1 ?? m.f1);
    const suspCount = m.suspiciousCount ?? 0;
    const cleanCost = m.cleanCostUsd ?? m.totalCostUsd;
    const contamCost = m.contaminatedCostUsd ?? 0;
    const p50Ex = m.p50LatencyExcludingRetriesMs ?? m.p50LatencyMs;
    const p95Ex = m.p95LatencyExcludingRetriesMs ?? m.p95LatencyMs;
    const retriedAlerts = m.retriedAlertsCount ?? 0;

    lines.push(
      `| ${ARCHITECTURE_LABELS[run.config.architecture]} | \`${run.config.model}\` | ${cleanCount}/${totalAttempted} | ${contaminatedCount} | ${stdAcc === null ? '—' : `${(stdAcc * 100).toFixed(1)}%`} | ${stdPrec === null ? '—' : `${(stdPrec * 100).toFixed(1)}%`} | ${stdRec === null ? '—' : `${(stdRec * 100).toFixed(1)}%`} | ${stdF1 === null ? '—' : `${(stdF1 * 100).toFixed(1)}%`} | ${suspNegF1 === null ? '—' : `${(suspNegF1 * 100).toFixed(1)}%`} | ${suspCount} | ${(m.consistencyRate * 100).toFixed(1)}% | ${latText} | ${m.p50LatencyMs}/${m.p95LatencyMs}ms | ${p50Ex}/${p95Ex}ms | ${retriedAlerts} | $${cleanCost.toFixed(4)} | $${contamCost.toFixed(4)} | ${judgeAvgText} |`,
    );
  }
  lines.push('');

  if (anyContextDependent) {
    lines.push('### Context-Dependent Tool-Use Set (Separate Row Group · Not a General Detection Benchmark)');
    lines.push('');
    lines.push(
      '> Designed to test tool use (Knowledge Base, threat intel/case history, allowlist context) — **not a general detection benchmark**. Reported separately from Standard 64-alert corpus totals.',
    );
    lines.push('');
    lines.push(
      '| Configuration | Model | Clean Count | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 |',
    );
    lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const run of comparisonRuns) {
      const cd = run.metrics.contextDependentMetrics ?? run.metrics.byDifficulty?.['context-dependent'];
      if (!cd || cd.count === 0) continue;
      lines.push(
        `| ${ARCHITECTURE_LABELS[run.config.architecture]} | \`${run.config.model}\` | ${cd.count} | ${cd.confusionMatrix.tp} | ${cd.confusionMatrix.fp} | ${cd.confusionMatrix.tn} | ${cd.confusionMatrix.fn} | ${(cd.accuracy * 100).toFixed(1)}% | ${(cd.precision * 100).toFixed(1)}% | ${(cd.recall * 100).toFixed(1)}% | ${(cd.f1 * 100).toFixed(1)}% |`,
      );
    }
    lines.push('');
  }

  // Token, Cost & Suspicious Sensitivity Details
  lines.push('### Cost, Token & Suspicious Verdict Breakdown');
  lines.push('');
  lines.push(
    '| Configuration | Clean Tokens (In/Out) | Clean Cost | Contaminated Tokens (In/Out) | Contaminated Cost | Judge Tokens (In/Out) | Judge Cost | Acc (Susp+) | Acc (Susp-) | Suspicious Verdicts |',
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const run of comparisonRuns) {
    const m = run.metrics;
    const cIn = m.cleanInputTokens ?? m.totalInputTokens;
    const cOut = m.cleanOutputTokens ?? m.totalOutputTokens;
    const cCost = m.cleanCostUsd ?? m.totalCostUsd;
    const xIn = m.contaminatedInputTokens ?? 0;
    const xOut = m.contaminatedOutputTokens ?? 0;
    const xCost = m.contaminatedCostUsd ?? 0;
    const jIn = run.judgeInputTokens ?? m.costAssumptions?.judgeInputTokens ?? 0;
    const jOut = run.judgeOutputTokens ?? m.costAssumptions?.judgeOutputTokens ?? 0;
    const jCost = run.judgeCostUsd ?? m.costAssumptions?.judgeCostUsd ?? 0;
    const accPos = m.metricsSuspiciousAsPositive?.accuracy ?? m.accuracy;
    const accNeg = m.metricsSuspiciousAsNegative?.accuracy ?? m.accuracy;
    lines.push(
      `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${cIn}/${cOut} | $${cCost.toFixed(5)} | ${xIn}/${xOut} | $${xCost.toFixed(5)} | ${jIn}/${jOut} | $${jCost.toFixed(5)} | ${(accPos * 100).toFixed(1)}% | ${(accNeg * 100).toFixed(1)}% | ${m.suspiciousCount ?? 0} |`,
    );
  }
  lines.push('');
  lines.push(
    `> **Cost Accounting Scope:** Batch execution costs use \`$${refCfg.inputCostPerMillion}/1M input · $${refCfg.outputCostPerMillion}/1M output\` over winning SDK \`usageMetadata\`. Failed retry HTTP attempts (no SDK usage returned), Judge calls (listed in Judge Cost column when enabled), and offline lexical RAG lookups are excluded.`,
  );
  lines.push('');

  // Per-Difficulty Metrics Table (Standard Corpus separated from Context-Dependent Set)
  const runsWithDifficulty = comparisonRuns.filter((r) => Boolean(r.metrics.byDifficulty));
  if (runsWithDifficulty.length > 0) {
    const hasStdTiers = runsWithDifficulty.some((r) => {
      const b = r.metrics.byDifficulty!;
      return (b.easy?.count ?? 0) + (b.medium?.count ?? 0) + (b.hard?.count ?? 0) > 0;
    });
    if (hasStdTiers) {
      lines.push('## 3. Performance Breakdown by Difficulty — Standard Corpus (Clean Runs)');
      lines.push('');
      lines.push('| Configuration | Difficulty | Count | Accuracy | Precision | Recall | F1 |');
      lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: |');
      for (const run of runsWithDifficulty) {
        const byDiff = run.metrics.byDifficulty!;
        for (const tier of ['easy', 'medium', 'hard'] as const) {
          const d = byDiff[tier];
          if (!d) continue;
          lines.push(
            `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${tier.toUpperCase()} | ${d.count} | ${(d.accuracy * 100).toFixed(1)}% | ${(d.precision * 100).toFixed(1)}% | ${(d.recall * 100).toFixed(1)}% | ${(d.f1 * 100).toFixed(1)}% |`,
          );
        }
      }
      lines.push('');
    }

    const runsWithContextTier = runsWithDifficulty.filter(
      (r) => (r.metrics.byDifficulty?.['context-dependent']?.count ?? 0) > 0,
    );
    if (runsWithContextTier.length > 0) {
      lines.push(
        '### Context-Dependent Set Row Group (Designed to Test Tool Use — Not a General Detection Benchmark)',
      );
      lines.push('');
      lines.push('| Configuration | Difficulty | Count | Accuracy | Precision | Recall | F1 |');
      lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: |');
      for (const run of runsWithContextTier) {
        const d = run.metrics.byDifficulty!['context-dependent'];
        if (!d) continue;
        lines.push(
          `| ${ARCHITECTURE_LABELS[run.config.architecture]} | CONTEXT-DEPENDENT | ${d.count} | ${(d.accuracy * 100).toFixed(1)}% | ${(d.precision * 100).toFixed(1)}% | ${(d.recall * 100).toFixed(1)}% | ${(d.f1 * 100).toFixed(1)}% |`,
        );
      }
      lines.push('');
    }
  }

  lines.push('## 4. Repeat Reliability, Latency/Cost Variance & Confusion Matrices');
  lines.push('');
  for (const run of comparisonRuns) {
    const m = run.metrics;
    const cm = m.confusionMatrix;
    const contaminatedCount = run.contaminatedCount ?? run.excludedAlertIds?.length ?? 0;
    const p50Ex = m.p50LatencyExcludingRetriesMs ?? m.p50LatencyMs;
    const p95Ex = m.p95LatencyExcludingRetriesMs ?? m.p95LatencyMs;
    lines.push(`### ${ARCHITECTURE_LABELS[run.config.architecture]}`);
    lines.push(
      `- **Clean Matrix (Suspicious = Positive)**: TP=${cm.tp}, FP=${cm.fp}, TN=${cm.tn}, FN=${cm.fn} (Clean=${run.cleanCount ?? run.alertCount}, Contaminated Excluded=${contaminatedCount}, Suspicious=${m.suspiciousCount ?? 0})`,
    );
    if (m.metricsSuspiciousAsNegative) {
      const negCm = m.metricsSuspiciousAsNegative.confusionMatrix;
      lines.push(
        `- **Clean Matrix (Suspicious = Negative)**: TP=${negCm.tp}, FP=${negCm.fp}, TN=${negCm.tn}, FN=${negCm.fn} (Acc=${(m.metricsSuspiciousAsNegative.accuracy * 100).toFixed(1)}%, F1=${(m.metricsSuspiciousAsNegative.f1 * 100).toFixed(1)}%)`,
      );
    }
    lines.push(
      `- **Reliability & Latency**: Repeat Consistency=${(m.consistencyRate * 100).toFixed(1)}% (${run.config.repeatCount}x) · Total Avg=${m.avgLatencyMs}ms (StdDev=${m.latencyStdDevMs ?? 0}ms, p50=${m.p50LatencyMs}ms, p95=${m.p95LatencyMs}ms) · Excl. Retries p50=${p50Ex}ms, p95=${p95Ex}ms · Alerts needing retries=${m.retriedAlertsCount ?? 0} (${m.totalRetryCount ?? 0} retries, ${m.totalRetryWaitMs ?? 0}ms wait)`,
    );
    lines.push(
      `- **Cost Split**: Clean=$${(m.cleanCostUsd ?? m.totalCostUsd).toFixed(5)} (${m.cleanInputTokens ?? m.totalInputTokens} in / ${m.cleanOutputTokens ?? m.totalOutputTokens} out) · Contaminated=$${(m.contaminatedCostUsd ?? 0).toFixed(5)} (${m.contaminatedInputTokens ?? 0} in / ${m.contaminatedOutputTokens ?? 0} out) · StdDev=$${(m.costStdDevUsd ?? 0).toFixed(6)}`,
    );
    if ((run.excludedAlertIds?.length ?? 0) > 0) {
      lines.push(
        `- **Excluded Contaminated Alerts (${run.excludedAlertIds!.length})**: ${run.excludedAlertIds!.join(', ')}`,
      );
    }
    lines.push(
      `- **False Positives (${run.falsePositives.length})**: ${run.falsePositives.length > 0 ? run.falsePositives.join(', ') : 'None'}`,
    );
    lines.push(
      `- **False Negatives (${run.falseNegatives.length})**: ${run.falseNegatives.length > 0 ? run.falseNegatives.join(', ') : 'None'}`,
    );
    lines.push('');
  }

  lines.push('## 5. Observed Failure Modes');
  lines.push('');
  const globalFailures = aggregateFailureModes(traces);
  lines.push('| Failure Category | Table Runs Count | All Stored Traces Count |');
  lines.push('| --- | ---: | ---: |');
  for (const mode of ALL_FAILURE_MODES) {
    const tableCount = comparisonRuns.reduce(
      (sum, run) => sum + (run.metrics.failuresByMode[mode] ?? 0),
      0,
    );
    lines.push(
      `| ${FAILURE_MODE_LABELS[mode]} (\`${mode}\`) | ${tableCount} | ${globalFailures[mode] ?? 0} |`,
    );
  }
  lines.push('');

  lines.push('## 6. Empirical Conclusions & Limitations');
  lines.push('');

  if (!fairness.isFair) {
    lines.push(
      `- **Cross-Architecture Comparison Withheld (Unmatched Runs)**: Compared runs differ in ${fairness.reasons.join('; ')}. Re-run all architectures with matching pinned model, sample size/corpus, and temperature before drawing comparative deltas.`,
    );
  } else {
    const plain = comparisonRuns.find((r) => r.config.architecture === 'plain_llm');
    const single = comparisonRuns.find((r) => r.config.architecture === 'single_agent');
    const multi = comparisonRuns.find((r) => r.config.architecture === 'multi_agent');

    if (plain && multi) {
      const plainStdCount = plain.metrics.standardCorpusMetrics?.count ?? 0;
      const multiStdCount = multi.metrics.standardCorpusMetrics?.count ?? 0;
      const plainF1Val =
        plainStdCount > 0 ? plain.metrics.standardCorpusMetrics!.f1 : plain.metrics.f1;
      const multiF1Val =
        multiStdCount > 0 ? multi.metrics.standardCorpusMetrics!.f1 : multi.metrics.f1;
      const f1Delta = ((multiF1Val - plainF1Val) * 100).toFixed(1);
      const f1Sign = multiF1Val >= plainF1Val ? '+' : '';
      const latencyRatio =
        plain.metrics.avgLatencyMs > 0
          ? (multi.metrics.avgLatencyMs / plain.metrics.avgLatencyMs).toFixed(1)
          : '1.0';
      if (!(plain.metrics.standardCorpusMetrics && plainStdCount === 0 && (plain.metrics.contextDependentMetrics?.count ?? 0) > 0)) {
        lines.push(
          `- **Standard Corpus Detection Quality vs. Plain LLM**: The 5-agent architecture achieved **${(multiF1Val * 100).toFixed(1)}% F1** (${f1Sign}${f1Delta} pp vs. Plain LLM at ${(plainF1Val * 100).toFixed(1)}% F1) over clean runs.`,
        );
      }
      const plainCd = plain.metrics.contextDependentMetrics;
      const multiCd = multi.metrics.contextDependentMetrics;
      if (plainCd && multiCd && plainCd.count > 0 && multiCd.count > 0) {
        const cdDelta = ((multiCd.f1 - plainCd.f1) * 100).toFixed(1);
        lines.push(
          `- **Context-Dependent Tool-Use Set (Not a General Detection Benchmark)**: 5-agent scored **${(multiCd.f1 * 100).toFixed(1)}% F1** vs. Plain LLM **${(plainCd.f1 * 100).toFixed(1)}% F1** (${Number(cdDelta) >= 0 ? '+' : ''}${cdDelta} pp) across ${multiCd.count} tool-dependent alerts.`,
        );
      }
      const plainHard = plain.metrics.byDifficulty?.hard;
      const multiHard = multi.metrics.byDifficulty?.hard;
      if (plainHard && multiHard && plainHard.count > 0 && multiHard.count > 0) {
        const hardDelta = ((multiHard.f1 - plainHard.f1) * 100).toFixed(1);
        lines.push(
          `- **Hard-Tier Performance**: On Hard adversarial cases (no-link BEC, legit-domain harvesting, urgent FP traps, compromised internal accounts, multilingual/MIME), 5-agent scored **${(multiHard.f1 * 100).toFixed(1)}% F1** vs. Plain LLM **${(plainHard.f1 * 100).toFixed(1)}% F1** (${Number(hardDelta) >= 0 ? '+' : ''}${hardDelta} pp).`,
        );
      }
      lines.push(
        `- **Latency & Cost Trade-off**: Multi-agent orchestration ran at **${latencyRatio}x** Plain LLM average latency (${multi.metrics.avgLatencyMs}ms vs. ${plain.metrics.avgLatencyMs}ms) and **$${(multi.metrics.cleanCostUsd ?? multi.metrics.totalCostUsd).toFixed(4)}** clean execution cost vs. **$${(plain.metrics.cleanCostUsd ?? plain.metrics.totalCostUsd).toFixed(4)}**.`,
      );
    }

    if (single && multi) {
      const judgeSingle = single.metrics.judgeScores
        ? (
            (single.metrics.judgeScores.evidenceSupport +
              single.metrics.judgeScores.completeness +
              single.metrics.judgeScores.clarity) /
            3
          ).toFixed(2)
        : null;
      const judgeMulti = multi.metrics.judgeScores
        ? (
            (multi.metrics.judgeScores.evidenceSupport +
              multi.metrics.judgeScores.completeness +
              multi.metrics.judgeScores.clarity) /
            3
          ).toFixed(2)
        : null;
      if (judgeSingle && judgeMulti) {
        lines.push(
          `- **Specialization & Report Completeness**: LLM-as-judge average scored **${judgeMulti}/5** (n=${multi.judgeSampleCount ?? 0}) for the 5-agent workflow vs. **${judgeSingle}/5** (n=${single.judgeSampleCount ?? 0}) for the single tool-using agent.`,
        );
      }
    }
  }

  const totalExcluded = comparisonRuns.reduce(
    (acc, r) => acc + (r.contaminatedCount ?? r.excludedAlertIds?.length ?? 0),
    0,
  );
  const topFailureEntry = ALL_FAILURE_MODES.map((m) => ({
    mode: m,
    count: comparisonRuns.reduce((acc, r) => acc + (r.metrics.failuresByMode[m] ?? 0), 0),
  })).sort((a, b) => b.count - a.count)[0];

  if (topFailureEntry && topFailureEntry.count > 0) {
    lines.push(
      `- **Primary Failure Mode**: \`${topFailureEntry.mode}\` occurred **${topFailureEntry.count}** time(s) across the table configurations.`,
    );
  } else {
    lines.push(
      '- **Reliability**: Zero agent/tool failure events occurred in the latest benchmark suite.',
    );
  }

  const judgeNote = refRun.metrics.judgeScores
    ? `LLM-as-judge graded ${refRun.judgeSampleCount ?? 0} clean alert(s)/run`
    : refCfg.enableJudge
      ? 'LLM-as-judge enabled but 0 clean samples graded'
      : 'LLM-as-judge disabled by default';

  lines.push(
    `- **Methodological Limitations**: (1) Standard synthetic SOC corpus has ${ALERT_TEMPLATE_COUNT} unique alert templates (34 true_positive / 30 false_positive; Easy=16, Medium=20, Hard=28); the separate Context-Dependent Set has ${CONTEXT_DEPENDENT_TEMPLATE_COUNT} unique templates (12 true_positive / 12 false_positive; Knowledge Base=8, Threat Intel/Case History=8, Allowlist Context=8) designed to test tool use (not a general detection benchmark) and reported separately; (2) Threat-intel and URL reputation tools use simulated local feeds (while Knowledge Base RAG & deterministic header/URL parsers are real); (3) ${judgeNote}; (4) ${totalExcluded} unique contaminated alert(s) across the latest runs triggered model or deterministic fallbacks and were strictly excluded from primary quality metrics.`,
  );

  return lines.join('\n');
}

export function formatOutcomeSummaryLine(outcome: EvalAlertOutcome): string {
  return `${outcome.alertId} (${outcome.groundTruth} -> ${outcome.predictedVerdict}, ${outcome.latencyMs}ms)`;
}
