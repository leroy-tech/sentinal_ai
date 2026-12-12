import type {
  AlertDifficulty,
  DifficultyMetrics,
  EvalAlertOutcome,
  EvalArchitecture,
  EvalConfig,
  EvalRunResult,
  ExecutionTrace,
  FailureEvent,
  FailureMode,
  GroundTruthLabel,
  SecurityAlert,
  Verdict,
} from '../../types/sentinel.ts';
import { GEMINI_MODELS } from '../../config/geminiModels.ts';
import { calculateEstimatedCost } from '../../core/tracing.ts';
import { generateSampleAlerts } from '../alerts/sampleAlertGenerator.ts';

export const SENTINEL_PROMPTS_VERSION = 'v2.2-hardened-soc';

export const ALL_FAILURE_MODES: FailureMode[] = [
  'wrong_tool',
  'looping_agent',
  'timeout',
  'malformed_output',
  'contradictory_agents',
  'hallucinated_evidence',
];

export const FAILURE_MODE_LABELS: Record<FailureMode, string> = {
  wrong_tool: 'Wrong / Denied Tool',
  looping_agent: 'Looping Agent',
  timeout: 'Timeout',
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
    timeout: 0,
    malformed_output: 0,
    contradictory_agents: 0,
    hallucinated_evidence: 0,
  };
}

export function verdictToPositivePrediction(verdict: Verdict): boolean {
  return verdict === 'Phishing' || verdict === 'Suspicious';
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
  const tiers: AlertDifficulty[] = ['easy', 'medium', 'hard'];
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
          (e) => e.mode === 'timeout' && (!e.agent || e.agent === span.agent),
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

const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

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

export function selectBalancedEvalSample(
  sourceAlerts: SecurityAlert[],
  desiredCount: number,
): SecurityAlert[] {
  const pool = sourceAlerts.length >= desiredCount ? sourceAlerts : generateSampleAlerts(100);
  const count = Math.max(1, Math.min(pool.length, desiredCount));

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

  return selected;
}

export interface EvalAttemptRecord {
  alert: SecurityAlert;
  rep: number;
  verdict: Verdict;
  predictedPositive: boolean;
  explanation: string;
  latencyMs: number;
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
    return {
      ...r,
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
  const primaryAttempts: Array<(typeof annotatedAttempts)[number]> = [];
  for (const list of attemptsByAlert.values()) {
    list.sort((a, b) => a.rep - b.rep);
    const base = list[0];
    const anyFallbackModel = list.some((item) => item.usedFallbackModel);
    const anyDeterministicFallback = list.some((item) => item.deterministicFallbackUsed);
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
    });
  }

  const cleanPrimary = primaryAttempts.filter((r) => !r.contaminated);
  const contaminatedPrimary = primaryAttempts.filter((r) => r.contaminated);
  const cleanAlertIdSet = new Set(cleanPrimary.map((r) => r.alert.id));
  const cleanAttempts = annotatedAttempts.filter((r) => cleanAlertIdSet.has(r.alert.id));

  // Repeat consistency strictly over clean attempts
  const cleanGroupedDecisions = new Map<string, boolean[]>();
  for (const r of cleanAttempts) {
    const arr = cleanGroupedDecisions.get(r.alert.id) ?? [];
    arr.push(r.predictedPositive);
    cleanGroupedDecisions.set(r.alert.id, arr);
  }

  const rates = computeConfusionAndRates(
    cleanPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: r.predictedPositive,
    })),
  );

  const falsePositives = cleanPrimary
    .filter((r) => r.alert.groundTruth === 'false_positive' && r.predictedPositive)
    .map((r) => r.alert.id);
  const falseNegatives = cleanPrimary
    .filter((r) => r.alert.groundTruth === 'true_positive' && !r.predictedPositive)
    .map((r) => r.alert.id);

  const perfSample = cleanAttempts.length > 0 ? cleanAttempts : annotatedAttempts;
  const latencies = perfSample.map((r) => r.latencyMs);
  const costs = perfSample.map((r) =>
    calculateEstimatedCost(r.inputTokens, r.outputTokens, pricing),
  );
  const latStats = computeMeanAndVariance(latencies);
  const costStats = computeMeanAndVariance(costs);

  const totalInputTokens = annotatedAttempts.reduce((acc, r) => acc + r.inputTokens, 0);
  const totalOutputTokens = annotatedAttempts.reduce((acc, r) => acc + r.outputTokens, 0);
  const totalCostUsd = calculateEstimatedCost(totalInputTokens, totalOutputTokens, pricing);

  const outcomes: EvalAlertOutcome[] = primaryAttempts.map((r) => {
    const cleanDecisions = cleanGroupedDecisions.get(r.alert.id) ?? [];
    const consistencyMatch =
      cleanDecisions.length > 1 ? cleanDecisions.every((d) => d === cleanDecisions[0]) : true;
    const expectedPositive = r.alert.groundTruth === 'true_positive';
    return {
      alertId: r.alert.id,
      title: r.alert.title,
      category: r.alert.category,
      difficulty: r.alert.difficulty,
      groundTruth: r.alert.groundTruth,
      predictedVerdict: r.verdict,
      predictedPositive: r.predictedPositive,
      correct: r.predictedPositive === expectedPositive,
      latencyMs: r.latencyMs,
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
    metrics: {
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
      byDifficulty,
      consistencyRate:
        cleanGroupedDecisions.size > 0
          ? computeRepeatConsistencyRate(cleanGroupedDecisions)
          : 0,
      p50LatencyMs: computePercentile(latencies, 50),
      p95LatencyMs: computePercentile(latencies, 95),
      avgLatencyMs: Math.round(latStats.mean),
      latencyVarianceMs2: Math.round(latStats.variance),
      latencyStdDevMs: Math.round(latStats.stdDev),
      totalInputTokens,
      totalOutputTokens,
      totalCostUsd,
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
    wallTimeMs,
    freeTierMode,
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
    'chunk_size',
    'temperature',
    'concurrency',
    'repeat_count',
    'alert_count',
    'clean_count',
    'contaminated_count',
    'fallback_model_count',
    'deterministic_fallback_count',
    'accuracy',
    'precision',
    'recall',
    'f1',
    'easy_f1',
    'medium_f1',
    'hard_f1',
    'consistency_rate',
    'avg_latency_ms',
    'latency_std_dev_ms',
    'p50_latency_ms',
    'p95_latency_ms',
    'total_input_tokens',
    'total_output_tokens',
    'total_cost_usd',
    'cost_std_dev_usd',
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

  const rows = runs.map((run) =>
    [
      run.id,
      run.config.name,
      run.config.architecture,
      run.config.model,
      run.modelUsed ?? run.config.model,
      run.config.promptsVersion ?? SENTINEL_PROMPTS_VERSION,
      run.config.chunkSize ?? 800,
      run.config.temperature ?? 0,
      run.config.concurrency,
      run.config.repeatCount,
      run.alertCount,
      run.cleanCount ?? run.alertCount,
      run.contaminatedCount ?? 0,
      run.fallbackModelCount ?? 0,
      run.deterministicFallbackCount ?? 0,
      run.metrics.accuracy,
      run.metrics.precision,
      run.metrics.recall,
      run.metrics.f1,
      run.metrics.byDifficulty?.easy?.f1 ?? '',
      run.metrics.byDifficulty?.medium?.f1 ?? '',
      run.metrics.byDifficulty?.hard?.f1 ?? '',
      run.metrics.consistencyRate,
      run.metrics.avgLatencyMs,
      run.metrics.latencyStdDevMs ?? '',
      run.metrics.p50LatencyMs,
      run.metrics.p95LatencyMs,
      run.metrics.totalInputTokens,
      run.metrics.totalOutputTokens,
      run.metrics.totalCostUsd,
      run.metrics.costStdDevUsd ?? '',
      run.metrics.throughputPerMin,
      run.metrics.judgeScores?.evidenceSupport ?? '',
      run.metrics.judgeScores?.completeness ?? '',
      run.metrics.judgeScores?.clarity ?? '',
      run.finishedAt,
    ]
      .map(escapeCsv)
      .join(','),
  );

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
  const newestRun = evalRuns[0];
  const cfg = newestRun.config;

  const lines: string[] = [];
  lines.push('# SentinelAI — Evaluation & Ablation Research Notes');
  lines.push('');
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push('');
  lines.push('## 1. Reproducible Experiment Configuration');
  lines.push('');
  lines.push(`- **Pinned Reasoning Model**: \`${cfg.model}\``);
  if (newestRun.modelUsed && newestRun.modelUsed !== cfg.model) {
    lines.push(`- **Observed Fallback Model**: \`${newestRun.modelUsed}\` (contaminated runs excluded from main metrics)`);
  }
  lines.push(`- **Prompts Version**: \`${cfg.promptsVersion ?? SENTINEL_PROMPTS_VERSION}\``);
  lines.push(`- **RAG Chunk Size Target**: \`${cfg.chunkSize ?? 800} chars\``);
  lines.push(`- **Temperature**: \`${cfg.temperature ?? 0}\``);
  lines.push(`- **Worker Concurrency**: \`${cfg.concurrency}\` · **Call Pacing Delay**: \`${cfg.callDelayMs ?? 0}ms\``);
  lines.push(`- **Repeat Runs per Alert**: \`${cfg.repeatCount}x\``);
  lines.push(`- **Alerts Evaluated per Run**: \`${newestRun.alertCount}\` (Clean: \`${newestRun.cleanCount ?? newestRun.alertCount}\`, Excluded/Contaminated: \`${newestRun.contaminatedCount ?? 0}\`)`);
  lines.push(
    `- **Token Pricing Assumption**: \`$${cfg.inputCostPerMillion}/1M input · $${cfg.outputCostPerMillion}/1M output\``,
  );

  // Dataset Composition from latest run outcomes if present
  const outcomes = newestRun.outcomes ?? [];
  if (outcomes.length > 0) {
    const tpCount = outcomes.filter((o) => o.groundTruth === 'true_positive').length;
    const fpCount = outcomes.filter((o) => o.groundTruth === 'false_positive').length;
    const easyCount = outcomes.filter((o) => o.difficulty === 'easy').length;
    const medCount = outcomes.filter((o) => o.difficulty === 'medium').length;
    const hardCount = outcomes.filter((o) => o.difficulty === 'hard').length;
    const uniqueCats = Array.from(new Set(outcomes.map((o) => o.category)));
    lines.push(
      `- **Dataset Composition**: ${outcomes.length} alerts (${tpCount} True Positive, ${fpCount} False Positive) · Difficulty split: Easy=${easyCount}, Medium=${medCount}, Hard=${hardCount} · Categories covered: ${uniqueCats.length}`,
    );
  }
  lines.push('');

  lines.push('## 2. Baseline & Ablation Comparison (Clean Non-Contaminated Runs)');
  lines.push('');
  lines.push(
    '| Configuration | Clean / Attempted | Fallbacks (Excluded) | Accuracy | Precision | Recall | F1 | Consistency | Avg ± StdDev Latency | Total Cost (USD) | Judge Avg |',
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');

  for (const run of latestByArch) {
    const m = run.metrics;
    const cleanCount = run.cleanCount ?? run.alertCount;
    const totalAttempted = run.totalAttemptedCount ?? run.alertCount;
    const contaminatedCount = run.contaminatedCount ?? 0;
    const totalFallbacks = (run.fallbackModelCount ?? 0) + (run.deterministicFallbackCount ?? 0) || (run.fallbackCount ?? 0);
    const judgeAvgText = m.judgeScores
      ? `${(
          (m.judgeScores.evidenceSupport +
            m.judgeScores.completeness +
            m.judgeScores.clarity) /
          3
        ).toFixed(2)} / 5${run.judgeSampleCount ? ` (n=${run.judgeSampleCount})` : ''}`
      : 'Unavailable';
    const latText =
      typeof m.latencyStdDevMs === 'number'
        ? `${m.avgLatencyMs} ± ${m.latencyStdDevMs}ms`
        : `${m.avgLatencyMs}ms (p95 ${m.p95LatencyMs}ms)`;

    lines.push(
      `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${cleanCount}/${totalAttempted} | ${totalFallbacks} (${contaminatedCount} excl.) | ${(m.accuracy * 100).toFixed(1)}% | ${(m.precision * 100).toFixed(1)}% | ${(m.recall * 100).toFixed(1)}% | ${(m.f1 * 100).toFixed(1)}% | ${(m.consistencyRate * 100).toFixed(1)}% | ${latText} | $${m.totalCostUsd.toFixed(4)} | ${judgeAvgText} |`,
    );
  }
  lines.push('');

  // Per-Difficulty Metrics Table
  const runsWithDifficulty = latestByArch.filter((r) => Boolean(r.metrics.byDifficulty));
  if (runsWithDifficulty.length > 0) {
    lines.push('## 3. Performance Breakdown by Difficulty (Clean Runs)');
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

  lines.push('## 4. Repeat Reliability, Latency/Cost Variance & Confusion Matrices');
  lines.push('');
  for (const run of latestByArch) {
    const m = run.metrics;
    const cm = m.confusionMatrix;
    lines.push(`### ${ARCHITECTURE_LABELS[run.config.architecture]}`);
    lines.push(
      `- **Clean Matrix**: TP=${cm.tp}, FP=${cm.fp}, TN=${cm.tn}, FN=${cm.fn} (Clean=${run.cleanCount ?? run.alertCount}, Excluded=${run.contaminatedCount ?? 0})`,
    );
    lines.push(
      `- **Reliability & Variance**: Repeat Consistency=${(m.consistencyRate * 100).toFixed(1)}% (${run.config.repeatCount}x) · Latency Avg=${m.avgLatencyMs}ms, StdDev=${m.latencyStdDevMs ?? 0}ms, Var=${m.latencyVarianceMs2 ?? 0}ms², p50=${m.p50LatencyMs}ms, p95=${m.p95LatencyMs}ms · Cost Total=$${m.totalCostUsd.toFixed(4)}, StdDev=$${(m.costStdDevUsd ?? 0).toFixed(6)}`,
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
  lines.push('| Failure Category | Latest Run Count | All Stored Traces Count |');
  lines.push('| --- | ---: | ---: |');
  for (const mode of ALL_FAILURE_MODES) {
    lines.push(
      `| ${FAILURE_MODE_LABELS[mode]} (\`${mode}\`) | ${newestRun.metrics.failuresByMode[mode] ?? 0} | ${globalFailures[mode] ?? 0} |`,
    );
  }
  lines.push('');

  lines.push('## 6. Empirical Conclusions & Limitations');
  lines.push('');

  const plain = latestByArch.find((r) => r.config.architecture === 'plain_llm');
  const single = latestByArch.find((r) => r.config.architecture === 'single_agent');
  const multi = latestByArch.find((r) => r.config.architecture === 'multi_agent');

  if (plain && multi) {
    const f1Delta = ((multi.metrics.f1 - plain.metrics.f1) * 100).toFixed(1);
    const f1Sign = multi.metrics.f1 >= plain.metrics.f1 ? '+' : '';
    const latencyRatio =
      plain.metrics.avgLatencyMs > 0
        ? (multi.metrics.avgLatencyMs / plain.metrics.avgLatencyMs).toFixed(1)
        : '1.0';
    lines.push(
      `- **Detection Quality vs. Plain LLM**: The 5-agent architecture achieved **${(multi.metrics.f1 * 100).toFixed(1)}% F1** (${f1Sign}${f1Delta} pp vs. Plain LLM at ${(plain.metrics.f1 * 100).toFixed(1)}% F1) over clean runs.`,
    );
    const plainHard = plain.metrics.byDifficulty?.hard;
    const multiHard = multi.metrics.byDifficulty?.hard;
    if (plainHard && multiHard && plainHard.count > 0 && multiHard.count > 0) {
      const hardDelta = ((multiHard.f1 - plainHard.f1) * 100).toFixed(1);
      lines.push(
        `- **Hard-Tier Performance**: On Hard adversarial cases (no-link BEC, legit-domain harvesting, urgent FP traps, compromised internal accounts, multilingual/MIME), 5-agent scored **${(multiHard.f1 * 100).toFixed(1)}% F1** vs. Plain LLM **${(plainHard.f1 * 100).toFixed(1)}% F1** (${Number(hardDelta) >= 0 ? '+' : ''}${hardDelta} pp).`,
      );
    }
    lines.push(
      `- **Latency & Cost Trade-off**: Multi-agent orchestration ran at **${latencyRatio}x** Plain LLM average latency (${multi.metrics.avgLatencyMs}ms vs. ${plain.metrics.avgLatencyMs}ms) and **$${multi.metrics.totalCostUsd.toFixed(4)}** total batch cost vs. **$${plain.metrics.totalCostUsd.toFixed(4)}**.`,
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
        `- **Specialization & Report Completeness**: LLM-as-judge average scored **${judgeMulti}/5** for the 5-agent workflow vs. **${judgeSingle}/5** for the single tool-using agent.`,
      );
    }
  }

  const totalExcluded = latestByArch.reduce((acc, r) => acc + (r.contaminatedCount ?? 0), 0);
  const topFailureEntry = ALL_FAILURE_MODES.map((m) => ({
    mode: m,
    count: latestByArch.reduce((acc, r) => acc + (r.metrics.failuresByMode[m] ?? 0), 0),
  })).sort((a, b) => b.count - a.count)[0];

  if (topFailureEntry && topFailureEntry.count > 0) {
    lines.push(
      `- **Primary Failure Mode**: \`${topFailureEntry.mode}\` occurred **${topFailureEntry.count}** time(s) across the latest configurations.`,
    );
  } else {
    lines.push(
      '- **Reliability**: Zero agent/tool failure events occurred in the latest benchmark suite.',
    );
  }

  lines.push(
    `- **Methodological Limitations**: (1) Alerts come from SentinelAI's synthetic SOC corpus (64 templates) rather than live customer mail traffic; (2) Threat-intel and URL reputation tools use simulated local feeds (while Knowledge Base RAG & deterministic header/URL parsers are real); (3) LLM-as-judge grades a bounded sample (${newestRun.judgeSampleCount ?? 'up to 4'} clean alerts/run); (4) ${totalExcluded} alert outcome(s) across the latest runs triggered model or deterministic fallbacks and were strictly excluded from primary quality metrics.`,
  );

  return lines.join('\n');
}

export function formatOutcomeSummaryLine(outcome: EvalAlertOutcome): string {
  return `${outcome.alertId} (${outcome.groundTruth} -> ${outcome.predictedVerdict}, ${outcome.latencyMs}ms)`;
}
