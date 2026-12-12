import type {
  EvalAlertOutcome,
  EvalArchitecture,
  EvalRunResult,
  ExecutionTrace,
  FailureEvent,
  FailureMode,
  GroundTruthLabel,
  SecurityAlert,
  Verdict,
} from '../../types/sentinel';
import { generateSampleAlerts } from '../alerts/sampleAlertGenerator';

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
        // Avoid double counting if already recorded via FailureEvent for the same trace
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
    // Ignore trivial loopback/version-like false hits if zero-prefixed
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

  // Interleave difficulty tiers so small samples cover easy, medium, and hard cases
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
    'prompts_version',
    'chunk_size',
    'temperature',
    'concurrency',
    'repeat_count',
    'alert_count',
    'accuracy',
    'precision',
    'recall',
    'f1',
    'consistency_rate',
    'avg_latency_ms',
    'p50_latency_ms',
    'p95_latency_ms',
    'total_input_tokens',
    'total_output_tokens',
    'total_cost_usd',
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
      run.config.promptsVersion ?? SENTINEL_PROMPTS_VERSION,
      run.config.chunkSize ?? 800,
      run.config.temperature ?? 0,
      run.config.concurrency,
      run.config.repeatCount,
      run.alertCount,
      run.metrics.accuracy,
      run.metrics.precision,
      run.metrics.recall,
      run.metrics.f1,
      run.metrics.consistencyRate,
      run.metrics.avgLatencyMs,
      run.metrics.p50LatencyMs,
      run.metrics.p95LatencyMs,
      run.metrics.totalInputTokens,
      run.metrics.totalOutputTokens,
      run.metrics.totalCostUsd,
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

_No evaluation runs recorded yet. Run the 3-way ablation benchmark in Evaluation & Observability to populate reproducible metrics, failure mode analysis, and comparative conclusions._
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
  lines.push(`- **Primary Reasoning Model**: \`${cfg.model}\``);
  lines.push(`- **Prompts Version**: \`${cfg.promptsVersion ?? SENTINEL_PROMPTS_VERSION}\``);
  lines.push(`- **RAG Chunk Size Target**: \`${cfg.chunkSize ?? 800} chars\``);
  lines.push(`- **Temperature**: \`${cfg.temperature ?? 0}\``);
  lines.push(`- **Worker Concurrency**: \`${cfg.concurrency}\``);
  lines.push(`- **Repeat Runs per Alert**: \`${cfg.repeatCount}x\``);
  lines.push(`- **Alerts Evaluated per Run**: \`${newestRun.alertCount}\``);
  lines.push(
    `- **Token Pricing Assumption**: \`$${cfg.inputCostPerMillion}/1M input · $${cfg.outputCostPerMillion}/1M output\``,
  );
  lines.push('');

  lines.push('## 2. Baseline & Ablation Comparison');
  lines.push('');
  lines.push(
    '| Configuration | Accuracy | Precision | Recall | F1 | Consistency | Avg / p95 Latency | Total Tokens | Cost (USD) | Judge Avg |',
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');

  for (const run of latestByArch) {
    const m = run.metrics;
    const totalTokens = m.totalInputTokens + m.totalOutputTokens;
    const judgeAvgText = m.judgeScores
      ? `${(
          (m.judgeScores.evidenceSupport +
            m.judgeScores.completeness +
            m.judgeScores.clarity) /
          3
        ).toFixed(2)} / 5`
      : 'Unavailable';

    lines.push(
      `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${(m.accuracy * 100).toFixed(1)}% | ${(m.precision * 100).toFixed(1)}% | ${(m.recall * 100).toFixed(1)}% | ${(m.f1 * 100).toFixed(1)}% | ${(m.consistencyRate * 100).toFixed(1)}% | ${m.avgLatencyMs}ms / ${m.p95LatencyMs}ms | ${totalTokens.toLocaleString()} | $${m.totalCostUsd.toFixed(4)} | ${judgeAvgText} |`,
    );
  }
  lines.push('');

  lines.push('## 3. Confusion Matrices & Classification Errors');
  lines.push('');
  for (const run of latestByArch) {
    const cm = run.metrics.confusionMatrix;
    lines.push(`### ${ARCHITECTURE_LABELS[run.config.architecture]}`);
    lines.push(
      `- **Matrix**: TP=${cm.tp}, FP=${cm.fp}, TN=${cm.tn}, FN=${cm.fn}`,
    );
    lines.push(
      `- **False Positives (${run.falsePositives.length})**: ${run.falsePositives.length > 0 ? run.falsePositives.join(', ') : 'None'}`,
    );
    lines.push(
      `- **False Negatives (${run.falseNegatives.length})**: ${run.falseNegatives.length > 0 ? run.falseNegatives.join(', ') : 'None'}`,
    );
    lines.push('');
  }

  lines.push('## 4. Observed Failure Modes');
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

  lines.push('## 5. Empirical Conclusions');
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
      `- **Detection Quality vs. Plain LLM**: The 5-agent architecture achieved **${(multi.metrics.f1 * 100).toFixed(1)}% F1** (${f1Sign}${f1Delta} pp vs. Plain LLM at ${(plain.metrics.f1 * 100).toFixed(1)}% F1), demonstrating how deterministic header/URL inspection and threat-intel grounding impact tricky cases.`,
    );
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

  const topFailureEntry = ALL_FAILURE_MODES.map((m) => ({
    mode: m,
    count: latestByArch.reduce((acc, r) => acc + (r.metrics.failuresByMode[m] ?? 0), 0),
  })).sort((a, b) => b.count - a.count)[0];

  if (topFailureEntry && topFailureEntry.count > 0) {
    lines.push(
      `- **Primary Failure Mode**: \`${topFailureEntry.mode}\` occurred **${topFailureEntry.count}** time(s) across the latest configurations, confirming the value of timeouts, loop guards, and deterministic fallbacks.`,
    );
  } else {
    lines.push(
      '- **Reliability**: Zero unrecovered agent/tool failures occurred in the latest benchmark suite.',
    );
  }

  lines.push(
    '- **Operational Recommendation**: Route high-volume benign/obvious traffic through fast triage + plain/single checks, reserving the full 5-agent orchestrator for escalated/ambiguous alerts where evidence auditability and human approval matter most.',
  );

  return lines.join('\n');
}

export function formatOutcomeSummaryLine(outcome: EvalAlertOutcome): string {
  return `${outcome.alertId} (${outcome.groundTruth} -> ${outcome.predictedVerdict}, ${outcome.latencyMs}ms)`;
}
