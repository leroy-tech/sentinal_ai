import type {
  AlertDifficulty,
  ContextSourceMetrics,
  DecidingEvidenceSource,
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
  LeakedContextAlertRecord,
  SecurityAlert,
  ToolComplianceBreakdown,
  ToolComplianceStatus,
  Verdict,
  WilsonInterval,
} from '../../types/sentinel.ts';
import {
  DEFAULT_PRICING_SCENARIO,
  FLASH_LITE_PRICING_SCENARIOS,
  FREE_TIER_SPEND_DISCLOSURE,
  GEMINI_MODELS,
  GEMINI_MODEL_PRICING,
  OUTPUT_TOKEN_RECORDING_AUDIT,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
  getPricingScenarioLabel,
  type PricingScenarioId,
  type PricingStatus,
} from '../../config/geminiModels.ts';
import { calculateEstimatedCost } from '../../core/tracing.ts';
import {
  ALERT_TEMPLATE_COUNT,
  CONTEXT_DEPENDENT_TEMPLATE_COUNT,
  getContextDependentAlerts,
  getHardPlusContextDependentAlerts,
  getUniqueBuiltInAlerts,
} from '../alerts/sampleAlertGenerator.ts';
import {
  HELD_OUT_TEMPLATE_COUNT,
  getHeldOutAlerts,
} from '../alerts/heldOutAlerts.ts';
import {
  SAVED_CONTEXT_DEPENDENT_23_OUTCOMES,
  SAVED_HARD_28_OUTCOMES,
  unpackSavedOutcomeTuples,
  type SavedConfigOutcomeSpec,
  type SavedOutcomeRecord,
} from './savedOperationalOutcomes.ts';

export const PROMPT_VERSIONS = {
  v2_2: 'v2.2-hardened-soc',
  v2_3: 'v2.3-hardened-soc',
} as const;

export type PromptVersionId = (typeof PROMPT_VERSIONS)[keyof typeof PROMPT_VERSIONS];

export const PROMPT_VERSION_OPTIONS: Array<{
  value: PromptVersionId;
  label: string;
  shortLabel: string;
}> = [
  {
    value: PROMPT_VERSIONS.v2_3,
    label: 'v2.3-hardened-soc (Latest · Exact Indicators + KB)',
    shortLabel: 'v2.3',
  },
  {
    value: PROMPT_VERSIONS.v2_2,
    label: 'v2.2-hardened-soc (Baseline)',
    shortLabel: 'v2.2',
  },
];

export const SENTINEL_PROMPTS_VERSION: PromptVersionId = PROMPT_VERSIONS.v2_3;

export function parsePromptVersion(version?: string | null): PromptVersionId | null {
  const trimmed = version?.trim().toLowerCase();
  if (trimmed === 'v2.2' || trimmed === PROMPT_VERSIONS.v2_2) {
    return PROMPT_VERSIONS.v2_2;
  }
  if (trimmed === 'v2.3' || trimmed === PROMPT_VERSIONS.v2_3) {
    return PROMPT_VERSIONS.v2_3;
  }
  return null;
}

export function requirePromptVersion(
  version?: string | null,
  context = 'this run',
): PromptVersionId {
  const parsed = parsePromptVersion(version);
  if (!parsed) {
    const received = version && version.trim() ? JSON.stringify(version.trim()) : 'none';
    throw new Error(
      `Explicit prompt version selection is required for ${context} (choose "${PROMPT_VERSIONS.v2_2}" or "${PROMPT_VERSIONS.v2_3}"; received ${received}).`,
    );
  }
  return parsed;
}

export function resolvePromptVersion(version?: string | null): PromptVersionId {
  return requirePromptVersion(version, 'this run');
}

export function isPromptVersionV23(version?: string | null): boolean {
  return requirePromptVersion(version, 'prompt version check') === PROMPT_VERSIONS.v2_3;
}

export const FLAGGED_LEAKY_CONTEXT_ALERTS: Record<
  string,
  { templateId: string; reason: string }
> = {
  'CTX-2021': {
    templateId: 'ctx_21',
    reason: "text leaks the answer (contains 'Simulation')",
  },
};

export const EVIDENCE_SOURCE_LABELS: Record<DecidingEvidenceSource, string> = {
  knowledge_base: 'Knowledge Base Advisories',
  threat_intel_or_case_history: 'Threat Intel / Case History',
  allowlist_context: 'Allowlist Context Traps',
};

export const SMALL_SUBSET_SIGNIFICANCE_NOTE =
  'Note: Small differences on small subsets are not statistically significant; inspect Wilson 95% CIs before drawing conclusions.';

export function getLeakyContextAlertReason(
  alert: Pick<SecurityAlert, 'id' | 'templateId'>,
): string | null {
  if (alert.id && FLAGGED_LEAKY_CONTEXT_ALERTS[alert.id]) {
    return FLAGGED_LEAKY_CONTEXT_ALERTS[alert.id].reason;
  }
  if (alert.templateId && alert.templateId === 'ctx_21') {
    return FLAGGED_LEAKY_CONTEXT_ALERTS['CTX-2021'].reason;
  }
  return null;
}

export function computeWilsonCi95(correct: number, total: number): WilsonInterval {
  if (total <= 0) {
    return { lower: 0, upper: 0 };
  }
  const k = Math.max(0, Math.min(total, correct));
  const z = 1.96;
  const z2 = z * z;
  const p = k / total;
  const denom = 1 + z2 / total;
  const center = (p + z2 / (2 * total)) / denom;
  const halfWidth =
    (z * Math.sqrt((p * (1 - p)) / total + z2 / (4 * total * total))) / denom;
  return {
    lower: Number(Math.max(0, center - halfWidth).toFixed(4)),
    upper: Number(Math.min(1, center + halfWidth).toFixed(4)),
  };
}

export function formatPctWithCount(num: number, den: number, rate?: number): string {
  const effectiveRate = rate ?? (den > 0 ? num / den : 0);
  if (den <= 0) {
    return '0.0% (0/0)';
  }
  return `${(effectiveRate * 100).toFixed(1)}% (${num}/${den})`;
}

export function formatWilsonCiPct(ci?: WilsonInterval, total = 1): string {
  if (!ci || total <= 0) {
    return '[0.0%, 0.0%]';
  }
  return `[${(ci.lower * 100).toFixed(1)}%, ${(ci.upper * 100).toFixed(1)}%]`;
}

export function formatAccuracyWithCountAndCi(
  correct: number,
  total: number,
  ci?: WilsonInterval,
  rate?: number,
): string {
  if (total <= 0) {
    return '0.0% (0/0) [0.0%, 0.0%]';
  }
  const resolvedCi = ci ?? computeWilsonCi95(correct, total);
  return `${formatPctWithCount(correct, total, rate)} ${formatWilsonCiPct(resolvedCi, total)}`;
}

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
  cascade: 'Cascade (S1→S2→S3)',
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

export function isConsistencyEscalationEvent(
  evt: Pick<FailureEvent, 'mode' | 'agent'>,
): boolean {
  return evt.mode === 'contradictory_agents' || evt.agent === 'consistency_checker';
}

export function getRunConsistencyEscalations(run: EvalRunResult): number {
  return (
    run.consistencyEscalations ??
    run.metrics.consistencyEscalations ??
    run.metrics.failuresByMode?.contradictory_agents ??
    0
  );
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
    const bucket = cleanOutcomes.filter(
      (o) =>
        o.difficulty === difficulty &&
        !o.contaminated &&
        !o.flaggedExclusionReason &&
        !getLeakyContextAlertReason({ id: o.alertId, templateId: o.templateId }),
    );
    const rates = computeConfusionAndRates(
      bucket.map((o) => ({
        groundTruth: o.groundTruth,
        predictedPositive: o.predictedPositive,
      })),
    );
    const correctCount = rates.tp + rates.tn;
    result[difficulty] = {
      difficulty,
      count: bucket.length,
      correctCount,
      accuracy: rates.accuracy,
      accuracyCi95: computeWilsonCi95(correctCount, bucket.length),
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

export function getExpectedToolsForEvidenceSource(
  source?: DecidingEvidenceSource,
): string[] {
  if (source === 'knowledge_base') {
    return ['search_knowledge_base'];
  }
  if (source === 'threat_intel_or_case_history') {
    return ['lookup_threat_intel', 'check_url_reputation', 'query_case_history'];
  }
  if (source === 'allowlist_context') {
    return ['search_knowledge_base', 'lookup_threat_intel', 'check_url_reputation'];
  }
  return [];
}

const EMAIL_INDICATOR_REGEX = /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi;
const DOMAIN_INDICATOR_REGEX =
  /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|top|xyz|co|info|biz|ru|cn|uk|de|fr)\b/gi;
const HASH_INDICATOR_REGEX = /\b[a-f0-9]{16,64}\b/gi;
const FILE_INDICATOR_REGEX =
  /\b[a-z0-9._-]+\.(?:dll|exe|ps1|sh|bat|vbs|js|msi|pdf|docm|xlsm|zip|tar\.gz|enc)\b/gi;
const URL_INDICATOR_REGEX = /\bhttps?:\/\/[^\s<>)"']+/gi;

export function extractAlertComparisonIndicators(
  alert: Pick<SecurityAlert, 'rawContent' | 'entities'>,
): string[] {
  const raw = alert.rawContent ?? '';
  const indicators = new Set<string>();

  for (const ip of raw.match(IPV4_REGEX) ?? []) {
    if (ip !== '0.0.0.0' && ip !== '127.0.0.1') {
      indicators.add(ip.toLowerCase());
    }
  }
  for (const ip of alert.entities?.ips ?? []) {
    if (ip && ip !== '0.0.0.0' && ip !== '127.0.0.1') {
      indicators.add(ip.toLowerCase());
    }
  }

  for (const h of raw.match(HASH_INDICATOR_REGEX) ?? []) {
    const lower = h.toLowerCase();
    indicators.add(lower);
    if (lower.length >= 16) {
      indicators.add(lower.slice(0, 8));
    }
  }
  for (const h of alert.entities?.fileHashes ?? []) {
    if (h) {
      const lower = h.toLowerCase();
      indicators.add(lower);
      if (lower.length >= 16) {
        indicators.add(lower.slice(0, 8));
      }
    }
  }

  for (const f of raw.match(FILE_INDICATOR_REGEX) ?? []) {
    indicators.add(f.toLowerCase());
  }
  for (const att of alert.entities?.attachments ?? []) {
    if (att) indicators.add(att.toLowerCase());
  }

  for (const u of raw.match(URL_INDICATOR_REGEX) ?? []) {
    indicators.add(u.toLowerCase());
  }

  for (const d of raw.match(DOMAIN_INDICATOR_REGEX) ?? []) {
    const lower = d.toLowerCase();
    if (lower !== 'sentinelcorp.com' && !lower.endsWith('.exe') && !lower.endsWith('.dll')) {
      indicators.add(lower);
    }
  }
  for (const d of alert.entities?.domains ?? []) {
    const lower = d.toLowerCase();
    if (lower && lower !== 'sentinelcorp.com') {
      indicators.add(lower);
    }
  }

  for (const email of raw.match(EMAIL_INDICATOR_REGEX) ?? []) {
    const lower = email.toLowerCase();
    const isServiceAcct = /^(?:svc-|service-|helpdesk-|admin-)/i.test(lower);
    if (!lower.endsWith('@sentinelcorp.com') || isServiceAcct) {
      indicators.add(lower);
      if (isServiceAcct) {
        indicators.add(lower.split('@')[0]);
      }
    }
  }

  return Array.from(indicators);
}

export function evaluateAlertToolCompliance(params: {
  alert: Pick<
    SecurityAlert,
    'id' | 'difficulty' | 'decidingEvidenceSource' | 'rawContent' | 'entities'
  >;
  trace?: ExecutionTrace;
  architecture?: EvalArchitecture;
}): {
  expectedTools: string[];
  toolsCalled: string[];
  status?: ToolComplianceStatus;
  detail?: string;
} {
  const { alert, trace, architecture } = params;
  if (alert.difficulty !== 'context-dependent' || !alert.decidingEvidenceSource) {
    return { expectedTools: [], toolsCalled: [] };
  }

  const expectedTools = getExpectedToolsForEvidenceSource(alert.decidingEvidenceSource);
  const toolSpans = (trace?.spans ?? []).filter(
    (s) => s.kind === 'tool' && typeof s.toolName === 'string' && s.toolName.length > 0,
  );
  const toolsCalled = Array.from(new Set(toolSpans.map((s) => s.toolName!)));

  if (architecture === 'plain_llm') {
    return {
      expectedTools,
      toolsCalled,
      status: 'skipped',
      detail: 'Plain LLM has no external tools',
    };
  }

  const matchingSpans = toolSpans.filter((s) => expectedTools.includes(s.toolName!));
  if (matchingSpans.length === 0) {
    return {
      expectedTools,
      toolsCalled,
      status: 'skipped',
      detail: `Skipped expected tool(s): ${expectedTools.join(', ')}`,
    };
  }

  const indicators = extractAlertComparisonIndicators(alert);
  for (const span of matchingSpans) {
    const args = (span.toolArgs ?? {}) as Record<string, unknown>;
    const queryRaw =
      typeof args.query === 'string'
        ? args.query
        : typeof args.indicator === 'string'
          ? args.indicator
          : typeof args.url === 'string'
            ? args.url
            : JSON.stringify(args);
    const queryLower = queryRaw.trim().toLowerCase();

    const matchedIndicator = indicators.find((ind) => queryLower.includes(ind));
    if (matchedIndicator) {
      return {
        expectedTools,
        toolsCalled,
        status: 'called',
        detail: `Called ${span.toolName} with alert indicator (${matchedIndicator})`,
      };
    }

    const res =
      typeof span.toolResult === 'object' && span.toolResult !== null
        ? (span.toolResult as Record<string, unknown>)
        : undefined;
    if (
      span.toolName !== 'search_knowledge_base' &&
      res &&
      (res.verdict === 'malicious' ||
        res.verdict === 'benign' ||
        res.reputation === 'malicious' ||
        res.reputation === 'clean' ||
        (typeof res.matchedCount === 'number' && res.matchedCount > 0))
    ) {
      return {
        expectedTools,
        toolsCalled,
        status: 'called',
        detail: `Called ${span.toolName} with decisive lookup result`,
      };
    }

    if (indicators.length === 0 && queryLower.length >= 3) {
      return {
        expectedTools,
        toolsCalled,
        status: 'called',
        detail: `Called ${span.toolName}`,
      };
    }
  }

  const firstCalled = matchingSpans[0]?.toolName ?? expectedTools[0];
  const sampleExpectedIoc = indicators[0];
  return {
    expectedTools,
    toolsCalled,
    status: 'called_poor_query',
    detail: sampleExpectedIoc
      ? `Called ${firstCalled} with generic query missing alert IOC (${sampleExpectedIoc})`
      : `Called ${firstCalled} with overly generic query`,
  };
}

export function summarizeToolCompliance(
  items: Array<{ toolComplianceStatus?: ToolComplianceStatus }>,
): ToolComplianceBreakdown {
  let called = 0;
  let calledPoorQuery = 0;
  let skipped = 0;
  for (const item of items) {
    if (item.toolComplianceStatus === 'called') called += 1;
    else if (item.toolComplianceStatus === 'called_poor_query') calledPoorQuery += 1;
    else if (item.toolComplianceStatus === 'skipped') skipped += 1;
  }
  const evaluatedCount = called + calledPoorQuery + skipped;
  return {
    evaluatedCount,
    called,
    calledPoorQuery,
    skipped,
    complianceRate: evaluatedCount > 0 ? Number((called / evaluatedCount).toFixed(4)) : 0,
    attemptedRate:
      evaluatedCount > 0
        ? Number(((called + calledPoorQuery) / evaluatedCount).toFixed(4))
        : 0,
  };
}

export function computeContextByEvidenceSource(
  outcomes: EvalAlertOutcome[],
): Partial<Record<DecidingEvidenceSource, ContextSourceMetrics>> {
  const sources: DecidingEvidenceSource[] = [
    'knowledge_base',
    'threat_intel_or_case_history',
    'allowlist_context',
  ];
  const result: Partial<Record<DecidingEvidenceSource, ContextSourceMetrics>> = {};
  const cleanNonLeaked = outcomes.filter(
    (o) =>
      o.difficulty === 'context-dependent' &&
      !o.contaminated &&
      !o.flaggedExclusionReason &&
      !getLeakyContextAlertReason({ id: o.alertId, templateId: o.templateId }),
  );

  for (const source of sources) {
    const bucket = cleanNonLeaked.filter((o) => o.decidingEvidenceSource === source);
    if (bucket.length === 0) continue;
    const rates = computeConfusionAndRates(
      bucket.map((o) => ({
        groundTruth: o.groundTruth,
        predictedPositive: o.predictedPositive,
      })),
    );
    const correctCount = rates.tp + rates.tn;
    const toolCompliance = bucket.some((o) => o.toolComplianceStatus)
      ? summarizeToolCompliance(bucket)
      : undefined;
    result[source] = {
      source,
      count: bucket.length,
      correctCount,
      accuracy: rates.accuracy,
      accuracyCi95: computeWilsonCi95(correctCount, bucket.length),
      precision: rates.precision,
      recall: rates.recall,
      f1: rates.f1,
      confusionMatrix: {
        tp: rates.tp,
        fp: rates.fp,
        tn: rates.tn,
        fn: rates.fn,
      },
      ...(toolCompliance ? { toolCompliance } : {}),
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
  const standardOnlySource = sourceAlerts.filter(
    (a) => a.difficulty !== 'context-dependent' && !a.isTemplateReuse,
  );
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

  if (preset === 'held_out') {
    const pool = deduplicateAlertsByTemplate(getHeldOutAlerts());
    return {
      alerts: pool,
      requestedCount: pool.length,
      uniqueCorpusCount: HELD_OUT_TEMPLATE_COUNT,
      wasCapped: false,
      composition: computeDatasetComposition(pool, {
        requestedCount: pool.length,
        uniqueCorpusCount: HELD_OUT_TEMPLATE_COUNT,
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
  stageRetryCount?: number;
  stageRetryWaitMs?: number;
  extraCalls?: number;
  stageRetryExtraCalls?: number;
  totalCalls?: number;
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
    const stageRetryCount = r.stageRetryCount ?? 0;
    const stageRetryWaitMs = r.stageRetryWaitMs ?? 0;
    const extraCalls = r.extraCalls ?? retryCount;
    const stageRetryExtraCalls = r.stageRetryExtraCalls ?? 0;
    const finalAttemptLatencyMs =
      typeof r.finalAttemptLatencyMs === 'number'
        ? Math.max(1, r.finalAttemptLatencyMs)
        : Math.max(1, r.latencyMs - retryWaitMs);
    return {
      ...r,
      retryCount,
      retryWaitMs,
      stageRetryCount,
      stageRetryWaitMs,
      extraCalls,
      stageRetryExtraCalls,
      hasStageRetryTelemetry: typeof r.stageRetryCount === 'number',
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

  const rawPrimaryAttempts = Array.from(attemptsByAlert.values()).map((group) => {
    const sorted = [...group].sort((a, b) => a.rep - b.rep);
    const chosen = sorted.find((g) => !g.contaminated) ?? sorted[0];
    return {
      ...chosen,
      hadAnyRetry: group.some((g) => g.retryCount > 0 || g.stageRetryCount > 0),
    };
  });

  const primaryAttempts = rawPrimaryAttempts.map((r) => {
    const flaggedExclusionReason = getLeakyContextAlertReason(r.alert) ?? undefined;
    const compliance = evaluateAlertToolCompliance({
      alert: r.alert,
      trace: r.trace,
      architecture: config.architecture,
    });
    return {
      ...r,
      flaggedExclusionReason,
      expectedTools: compliance.expectedTools,
      toolsCalled: compliance.toolsCalled,
      toolComplianceStatus: compliance.status,
      toolComplianceDetail: compliance.detail,
    };
  });

  const cleanPrimary = primaryAttempts.filter((r) => !r.contaminated);
  const cleanNonLeakedPrimary = cleanPrimary.filter((r) => !r.flaggedExclusionReason);
  const leakedContextAlerts: LeakedContextAlertRecord[] = cleanPrimary
    .filter((r) => Boolean(r.flaggedExclusionReason))
    .map((r) => {
      const predictedPositive = verdictToPositivePrediction(r.verdict, true);
      const groundTruthPositive = r.alert.groundTruth === 'true_positive';
      return {
        alertId: r.alert.id,
        templateId: r.alert.templateId,
        reason: r.flaggedExclusionReason!,
        groundTruth: r.alert.groundTruth,
        predictedVerdict: r.verdict,
        predictedPositive,
        correct: predictedPositive === groundTruthPositive,
        decidingEvidenceSource: r.alert.decidingEvidenceSource,
        expectedTools: r.expectedTools,
        toolsCalled: r.toolsCalled,
        toolComplianceStatus: r.toolComplianceStatus,
        toolComplianceDetail: r.toolComplianceDetail,
      };
    });

  const contaminatedPrimary = primaryAttempts.filter((r) => r.contaminated);
  const cleanAlertIdSet = new Set(cleanPrimary.map((r) => r.alert.id));
  const cleanAttempts = annotatedAttempts.filter((r) => cleanAlertIdSet.has(r.alert.id));
  const contaminatedAttempts = annotatedAttempts.filter((r) => !cleanAlertIdSet.has(r.alert.id));

  // Repeat consistency strictly over clean non-leaked attempts
  const cleanNonLeakedIdSet = new Set(cleanNonLeakedPrimary.map((r) => r.alert.id));
  const cleanGroupedDecisions = new Map<string, boolean[]>();
  for (const r of cleanAttempts) {
    if (!cleanNonLeakedIdSet.has(r.alert.id)) continue;
    const arr = cleanGroupedDecisions.get(r.alert.id) ?? [];
    arr.push(verdictToPositivePrediction(r.verdict, true));
    cleanGroupedDecisions.set(r.alert.id, arr);
  }

  const ratesSuspPos = computeConfusionAndRates(
    cleanNonLeakedPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: verdictToPositivePrediction(r.verdict, true),
    })),
  );
  const ratesSuspNeg = computeConfusionAndRates(
    cleanNonLeakedPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: verdictToPositivePrediction(r.verdict, false),
    })),
  );
  const suspiciousCount = cleanNonLeakedPrimary.filter((r) => r.verdict === 'Suspicious').length;
  const suspiciousTotalCount = primaryAttempts.filter((r) => r.verdict === 'Suspicious').length;

  const falsePositives = cleanNonLeakedPrimary
    .filter(
      (r) =>
        r.alert.groundTruth === 'false_positive' && verdictToPositivePrediction(r.verdict, true),
    )
    .map((r) => r.alert.id);
  const falseNegatives = cleanNonLeakedPrimary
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
  const stageRetryCount = annotatedAttempts.reduce((acc, r) => acc + r.stageRetryCount, 0);
  const stageRetryWaitMs = annotatedAttempts.reduce((acc, r) => acc + r.stageRetryWaitMs, 0);
  const stageRetryExtraCalls = annotatedAttempts.reduce((acc, r) => acc + r.stageRetryExtraCalls, 0);
  const totalExtraCalls = annotatedAttempts.reduce((acc, r) => acc + r.extraCalls, 0);
  const hasTotalCalls = annotatedAttempts.some((r) => typeof r.totalCalls === 'number');
  const totalCalls = hasTotalCalls
    ? annotatedAttempts.reduce((acc, r) => acc + (r.totalCalls ?? 0), 0)
    : undefined;

  const cleanInputTokens = cleanAttempts.reduce((acc, r) => acc + r.inputTokens, 0);
  const cleanOutputTokens = cleanAttempts.reduce((acc, r) => acc + r.outputTokens, 0);
  const cleanCostUsd = calculateEstimatedCost(cleanInputTokens, cleanOutputTokens, pricing);
  const cleanAttemptDenom = Math.max(1, cleanAttempts.length);
  const cleanInputTokensPerAlert =
    cleanAttempts.length > 0 ? Math.round(cleanInputTokens / cleanAttemptDenom) : 0;
  const cleanOutputTokensPerAlert =
    cleanAttempts.length > 0 ? Math.round(cleanOutputTokens / cleanAttemptDenom) : 0;
  const cleanCostPerAlertUsd =
    cleanAttempts.length > 0 ? Number((cleanCostUsd / cleanAttemptDenom).toFixed(7)) : 0;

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
      ...(r.alert.templateId ? { templateId: r.alert.templateId } : {}),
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
      ...(r.hasStageRetryTelemetry || r.stageRetryCount > 0
        ? {
            stageRetryCount: r.stageRetryCount,
            stageRetryWaitMs: r.stageRetryWaitMs,
            extraCalls: r.extraCalls,
            stageRetryExtraCalls: r.stageRetryExtraCalls,
          }
        : r.extraCalls > 0
          ? { extraCalls: r.extraCalls }
          : {}),
      ...(typeof r.totalCalls === 'number' ? { totalCalls: r.totalCalls } : {}),
      inputTokens: r.inputTokens,
      outputTokens: r.outputTokens,
      costUsd: calculateEstimatedCost(r.inputTokens, r.outputTokens, pricing),
      consistencyMatch,
      failureModes: Array.from(new Set(r.failureEvents.map((f) => f.mode))),
      explanationPreview: r.explanation.slice(0, 220),
      contaminated: r.contaminated,
      contaminationReason: r.contaminationReason,
      ...(r.flaggedExclusionReason ? { flaggedExclusionReason: r.flaggedExclusionReason } : {}),
      ...(r.expectedTools.length > 0 ? { expectedTools: r.expectedTools } : {}),
      ...(r.toolsCalled.length > 0 ? { toolsCalled: r.toolsCalled } : {}),
      ...(r.toolComplianceStatus ? { toolComplianceStatus: r.toolComplianceStatus } : {}),
      ...(r.toolComplianceDetail ? { toolComplianceDetail: r.toolComplianceDetail } : {}),
      usedFallbackModel: r.usedFallbackModel,
      deterministicFallbackUsed: r.deterministicFallbackUsed,
      modelUsed: r.modelUsed,
    };
  });

  const cleanNonLeakedOutcomes = outcomes.filter(
    (o) => !o.contaminated && !o.flaggedExclusionReason,
  );
  const byDifficulty = computeMetricsByDifficulty(cleanNonLeakedOutcomes);
  const standardCleanPrimary = cleanNonLeakedPrimary.filter(
    (r) => r.alert.difficulty !== 'context-dependent',
  );
  const standardRates = computeConfusionAndRates(
    standardCleanPrimary.map((r) => ({
      groundTruth: r.alert.groundTruth,
      predictedPositive: verdictToPositivePrediction(r.verdict, true),
    })),
  );
  const standardCorrectCount = standardRates.tp + standardRates.tn;
  const standardCorpusMetrics = {
    count: standardCleanPrimary.length,
    correctCount: standardCorrectCount,
    accuracy: standardRates.accuracy,
    accuracyCi95: computeWilsonCi95(standardCorrectCount, standardCleanPrimary.length),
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
  const contextDependentRawCount = cleanPrimary.filter(
    (r) => r.alert.difficulty === 'context-dependent',
  ).length;
  const contextByEvidenceSource = computeContextByEvidenceSource(cleanNonLeakedOutcomes);
  const cleanNonLeakedContextOutcomes = cleanNonLeakedOutcomes.filter(
    (o) => o.difficulty === 'context-dependent' && o.toolComplianceStatus,
  );
  const toolComplianceSummary =
    cleanNonLeakedContextOutcomes.length > 0
      ? summarizeToolCompliance(cleanNonLeakedContextOutcomes)
      : undefined;

  const fallbackModelCount = annotatedAttempts.filter((r) => r.usedFallbackModel).length;
  const deterministicFallbackCount = annotatedAttempts.filter(
    (r) => r.deterministicFallbackUsed,
  ).length;
  const consistencyEscalations = traces.reduce(
    (sum, t) =>
      sum + (t.failureEvents ?? []).filter((f) => isConsistencyEscalationEvent(f)).length,
    0,
  );
  // Real fallbacks only: model switches or deterministic recoveries (never consistency-checker escalations)
  const recoveredEventsCount = traces.reduce(
    (sum, t) =>
      sum +
      (t.failureEvents ?? []).filter(
        (f) => f.recoveredByFallback && !isConsistencyEscalationEvent(f),
      ).length,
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
      GEMINI_MODELS.generation
    : annotatedAttempts[0]?.modelUsed ?? requestedModel;

  const pricingModel = modelUsed || requestedModel || config.model;
  const modelPricingCfg = getModelPricingConfig(pricingModel);
  const hasExplicitRates =
    modelPricingCfg.status !== 'unverified'
      ? config.inputCostPerMillion !== modelPricingCfg.inputCostPerMillion ||
        config.outputCostPerMillion !== modelPricingCfg.outputCostPerMillion
      : config.inputCostPerMillion > 0 || config.outputCostPerMillion > 0;
  const pricingStatus: PricingStatus =
    modelPricingCfg.status === 'unverified' && !hasExplicitRates
      ? 'unverified'
      : hasExplicitRates
        ? 'previous assumption'
        : modelPricingCfg.status;
  const pricingScenarioId: PricingScenarioId | undefined =
    pricingStatus === 'unverified'
      ? undefined
      : hasExplicitRates
        ? 'previous_assumption'
        : modelPricingCfg.scenarioId;
  const pricingScenarioLabel =
    pricingStatus === 'unverified'
      ? 'unverified'
      : hasExplicitRates
        ? 'previous assumption'
        : modelPricingCfg.scenarioLabel;

  const excludedAlertIds = contaminatedPrimary.map((r) => r.alert.id);
  const derivedComposition = computeDatasetComposition(
    primaryAttempts.map((p) => p.alert),
    params.sampleComposition,
  );

  const overallCorrectCount = ratesSuspPos.tp + ratesSuspPos.tn;
  const overallNegCorrectCount = ratesSuspNeg.tp + ratesSuspNeg.tn;

  return {
    id: runId ?? `eval_${config.architecture}_${Date.now()}`,
    config,
    ...(config.samplePreset === 'held_out' ||
    (primaryAttempts.length > 0 && primaryAttempts.every((p) => p.alert.datasetSplit === 'held-out'))
      ? { datasetSplit: 'held-out' as const }
      : {}),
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
      accuracyCi95: computeWilsonCi95(overallCorrectCount, cleanNonLeakedPrimary.length),
      precision: ratesSuspPos.precision,
      recall: ratesSuspPos.recall,
      f1: ratesSuspPos.f1,
      confusionMatrix: {
        tp: ratesSuspPos.tp,
        fp: ratesSuspPos.fp,
        tn: ratesSuspPos.tn,
        fn: ratesSuspPos.fn,
      },
      evaluatedCleanCount: cleanNonLeakedPrimary.length,
      suspiciousCount,
      suspiciousTotalCount,
      metricsSuspiciousAsPositive: {
        count: cleanNonLeakedPrimary.length,
        correctCount: overallCorrectCount,
        accuracy: ratesSuspPos.accuracy,
        accuracyCi95: computeWilsonCi95(overallCorrectCount, cleanNonLeakedPrimary.length),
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
        count: cleanNonLeakedPrimary.length,
        correctCount: overallNegCorrectCount,
        accuracy: ratesSuspNeg.accuracy,
        accuracyCi95: computeWilsonCi95(overallNegCorrectCount, cleanNonLeakedPrimary.length),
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
      contextDependentRawCount,
      ...(leakedContextAlerts.length > 0 ? { leakedContextAlerts } : {}),
      ...(Object.keys(contextByEvidenceSource).length > 0
        ? { contextByEvidenceSource }
        : {}),
      ...(toolComplianceSummary ? { toolComplianceSummary } : {}),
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
      stageRetryCount,
      stageRetryWaitMs,
      stageRetryExtraCalls,
      totalExtraCalls,
      ...(typeof totalCalls === 'number' ? { totalCalls } : {}),
      latencyVarianceMs2: Math.round(latStats.variance),
      latencyStdDevMs: Math.round(latStats.stdDev),
      totalInputTokens,
      totalOutputTokens,
      totalCostUsd,
      cleanInputTokens,
      cleanOutputTokens,
      cleanCostUsd,
      cleanInputTokensPerAlert,
      cleanOutputTokensPerAlert,
      cleanCostPerAlertUsd,
      contaminatedInputTokens,
      contaminatedOutputTokens,
      contaminatedCostUsd,
      costAssumptions: {
        pricingModel,
        pricingStatus,
        ...(pricingScenarioId ? { pricingScenarioId } : {}),
        pricingScenarioLabel,
        lastVerified: modelPricingCfg.lastVerified,
        inputCostPerMillion:
          pricingStatus === 'unverified' ? null : config.inputCostPerMillion,
        outputCostPerMillion:
          pricingStatus === 'unverified' ? null : config.outputCostPerMillion,
        includesJudgeTokens: false,
        includesRetryTokens: false,
        includesEmbeddingTokens: false,
        ...(typeof judgeInputTokens === 'number' ? { judgeInputTokens } : {}),
        ...(typeof judgeOutputTokens === 'number' ? { judgeOutputTokens } : {}),
        ...(typeof judgeCostUsd === 'number' ? { judgeCostUsd } : {}),
        note:
          pricingStatus === 'unverified'
            ? `Pricing for ${pricingModel} is unverified (lastVerified: ${modelPricingCfg.lastVerified}); no token rates were invented.`
            : `${pricingScenarioLabel} for ${pricingModel} ($${config.inputCostPerMillion}/1M input · $${config.outputCostPerMillion}/1M output, last verified ${modelPricingCfg.lastVerified}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}). Clean & contaminated batch costs cover winning-attempt SDK usageMetadata.candidatesTokenCount only; failed retry HTTP attempts, LLM-as-Judge tokens (tracked separately), and offline lexical RAG searches are excluded. ${FREE_TIER_SPEND_DISCLOSURE}`,
      },
      costVarianceUsd2: Number(costStats.variance.toFixed(10)),
      costStdDevUsd: Number(costStats.stdDev.toFixed(6)),
      throughputPerMin: Number(
        ((annotatedAttempts.length / Math.max(1, wallTimeMs)) * 60000).toFixed(2),
      ),
      consistencyEscalations,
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
    consistencyEscalations,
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
    ...(config.toolsVersion ? { toolsVersion: config.toolsVersion } : {}),
  };
}

export interface ComparisonFairnessAudit {
  isFair: boolean;
  reasons: string[];
  distinctModels: string[];
  distinctPromptsVersions: string[];
  distinctSampleSizes: number[];
  distinctTemperatures: number[];
  alertIdsMatch: boolean;
}

export function auditComparisonFairness(runs: EvalRunResult[]): ComparisonFairnessAudit {
  const distinctModels = Array.from(new Set(runs.map((r) => r.config.model)));
  const distinctPromptsVersions = Array.from(
    new Set(runs.map((r) => r.config.promptsVersion?.trim() || 'unspecified')),
  );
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
      distinctPromptsVersions,
      distinctSampleSizes,
      distinctTemperatures,
      alertIdsMatch: true,
    };
  }

  const reasons: string[] = [];
  if (distinctModels.length > 1) {
    reasons.push(`different pinned models (${distinctModels.join(' vs ')})`);
  }
  if (distinctPromptsVersions.includes('unspecified')) {
    reasons.push('missing prompt version on one or more runs');
  } else if (distinctPromptsVersions.length > 1) {
    reasons.push(`different prompt versions (${distinctPromptsVersions.join(' vs ')})`);
  }
  if (distinctTemperatures.length > 1) {
    reasons.push(
      `different temperatures (${distinctTemperatures.map((t) => `T=${t}`).join(' vs ')})`,
    );
  }
  if (distinctPresets.length > 1) {
    reasons.push(`different dataset presets (${distinctPresets.join(' vs ')})`);
  }

  let alertIdsMatch = false;
  const runsWithoutOutcomes = runs.filter((r) => !r.outcomes || r.outcomes.length === 0);
  if (runsWithoutOutcomes.length > 0) {
    reasons.push(
      'missing per-alert outcome IDs across one or more runs (cannot verify matching alert IDs)',
    );
  } else {
    const alertSignature = (r: EvalRunResult) =>
      Array.from(new Set((r.outcomes ?? []).map((o) => o.alertId)))
        .sort()
        .join(',');
    const signatures = new Set(runs.map(alertSignature));
    if (signatures.size > 1) {
      reasons.push(
        distinctSampleSizes.length > 1
          ? `alert IDs do not match (${distinctSampleSizes.join(' vs ')} alerts)`
          : 'alert IDs do not match across configurations',
      );
    } else {
      alertIdsMatch = true;
    }
  }

  return {
    isFair: reasons.length === 0,
    reasons,
    distinctModels,
    distinctPromptsVersions,
    distinctSampleSizes,
    distinctTemperatures,
    alertIdsMatch,
  };
}

export interface MatchedCohortConfigRow {
  runId: string;
  architecture: EvalArchitecture;
  model: string;
  matchedTotalCount: number;
  matchedStandardCount: number;
  matchedContextCount: number;
  correctCount: number;
  accuracy: number;
  accuracyCi95: WilsonInterval;
  precision: number;
  recall: number;
  f1: number;
  confusionMatrix: { tp: number; fp: number; tn: number; fn: number };
  standardCorrectCount: number;
  standardAccuracy: number;
  standardAccuracyCi95: WilsonInterval;
  standardPrecision: number;
  standardRecall: number;
  standardF1: number;
  standardConfusionMatrix: { tp: number; fp: number; tn: number; fn: number };
  contextCorrectCount: number;
  contextAccuracy: number;
  contextAccuracyCi95: WilsonInterval;
  contextPrecision: number;
  contextRecall: number;
  contextF1: number;
  contextConfusionMatrix: { tp: number; fp: number; tn: number; fn: number };
  contextToolCompliance?: ToolComplianceBreakdown;
  avgLatencyMs: number;
  avgLatencyExcludingRetriesMs: number;
  cleanInputTokensPerAlert: number;
  cleanOutputTokensPerAlert: number;
  cleanCostPerAlertUsd: number;
}

export interface MatchedCohortComparison {
  hasOutcomesForAllRuns: boolean;
  matchedAlertIds: string[];
  matchedStandardIds: string[];
  matchedContextIds: string[];
  excludedLeakyIds: string[];
  rows: MatchedCohortConfigRow[];
}

export function computeMatchedCohortComparison(
  runs: EvalRunResult[],
): MatchedCohortComparison {
  if (runs.length === 0) {
    return {
      hasOutcomesForAllRuns: false,
      matchedAlertIds: [],
      matchedStandardIds: [],
      matchedContextIds: [],
      excludedLeakyIds: [],
      rows: [],
    };
  }

  const hasOutcomesForAllRuns = runs.every((r) => (r.outcomes?.length ?? 0) > 0);
  if (!hasOutcomesForAllRuns) {
    return {
      hasOutcomesForAllRuns: false,
      matchedAlertIds: [],
      matchedStandardIds: [],
      matchedContextIds: [],
      excludedLeakyIds: [],
      rows: [],
    };
  }

  const excludedLeakySet = new Set<string>();
  const eligibleMapPerRun = runs.map((run) => {
    const map = new Map<string, EvalAlertOutcome>();
    for (const o of run.outcomes ?? []) {
      const leakReason =
        o.flaggedExclusionReason ??
        getLeakyContextAlertReason({ id: o.alertId, templateId: o.templateId });
      if (leakReason) {
        excludedLeakySet.add(o.alertId);
        continue;
      }
      if (o.contaminated) continue;
      map.set(o.alertId, o);
    }
    return map;
  });

  const firstKeys = Array.from(eligibleMapPerRun[0].keys());
  const matchedAlertIds = firstKeys
    .filter((id) => eligibleMapPerRun.every((m) => m.has(id)))
    .sort();

  if (matchedAlertIds.length === 0) {
    return {
      hasOutcomesForAllRuns: true,
      matchedAlertIds: [],
      matchedStandardIds: [],
      matchedContextIds: [],
      excludedLeakyIds: Array.from(excludedLeakySet).sort(),
      rows: [],
    };
  }

  const matchedStandardIds = matchedAlertIds.filter(
    (id) => eligibleMapPerRun[0].get(id)!.difficulty !== 'context-dependent',
  );
  const matchedContextIds = matchedAlertIds.filter(
    (id) => eligibleMapPerRun[0].get(id)!.difficulty === 'context-dependent',
  );

  const rows: MatchedCohortConfigRow[] = runs.map((run, idx) => {
    const map = eligibleMapPerRun[idx];
    const items = matchedAlertIds.map((id) => map.get(id)!);
    const stdItems = matchedStandardIds.map((id) => map.get(id)!);
    const ctxItems = matchedContextIds.map((id) => map.get(id)!);

    const allRates = computeConfusionAndRates(
      items.map((o) => ({ groundTruth: o.groundTruth, predictedPositive: o.predictedPositive })),
    );
    const stdRates = computeConfusionAndRates(
      stdItems.map((o) => ({ groundTruth: o.groundTruth, predictedPositive: o.predictedPositive })),
    );
    const ctxRates = computeConfusionAndRates(
      ctxItems.map((o) => ({ groundTruth: o.groundTruth, predictedPositive: o.predictedPositive })),
    );

    const allCorrect = allRates.tp + allRates.tn;
    const stdCorrect = stdRates.tp + stdRates.tn;
    const ctxCorrect = ctxRates.tp + ctxRates.tn;

    const totalLat = items.reduce((s, o) => s + o.latencyMs, 0);
    const totalLatExcl = items.reduce(
      (s, o) => s + (o.finalAttemptLatencyMs ?? Math.max(1, o.latencyMs - (o.retryWaitMs ?? 0))),
      0,
    );
    const totalIn = items.reduce((s, o) => s + o.inputTokens, 0);
    const totalOut = items.reduce((s, o) => s + o.outputTokens, 0);
    const totalCost = items.reduce((s, o) => s + o.costUsd, 0);
    const n = items.length;

    const contextToolCompliance = ctxItems.some((o) => o.toolComplianceStatus)
      ? summarizeToolCompliance(ctxItems)
      : undefined;

    return {
      runId: run.id,
      architecture: run.config.architecture,
      model: run.config.model,
      matchedTotalCount: n,
      matchedStandardCount: stdItems.length,
      matchedContextCount: ctxItems.length,
      correctCount: allCorrect,
      accuracy: allRates.accuracy,
      accuracyCi95: computeWilsonCi95(allCorrect, n),
      precision: allRates.precision,
      recall: allRates.recall,
      f1: allRates.f1,
      confusionMatrix: { tp: allRates.tp, fp: allRates.fp, tn: allRates.tn, fn: allRates.fn },
      standardCorrectCount: stdCorrect,
      standardAccuracy: stdRates.accuracy,
      standardAccuracyCi95: computeWilsonCi95(stdCorrect, stdItems.length),
      standardPrecision: stdRates.precision,
      standardRecall: stdRates.recall,
      standardF1: stdRates.f1,
      standardConfusionMatrix: {
        tp: stdRates.tp,
        fp: stdRates.fp,
        tn: stdRates.tn,
        fn: stdRates.fn,
      },
      contextCorrectCount: ctxCorrect,
      contextAccuracy: ctxRates.accuracy,
      contextAccuracyCi95: computeWilsonCi95(ctxCorrect, ctxItems.length),
      contextPrecision: ctxRates.precision,
      contextRecall: ctxRates.recall,
      contextF1: ctxRates.f1,
      contextConfusionMatrix: {
        tp: ctxRates.tp,
        fp: ctxRates.fp,
        tn: ctxRates.tn,
        fn: ctxRates.fn,
      },
      ...(contextToolCompliance ? { contextToolCompliance } : {}),
      avgLatencyMs: Math.round(totalLat / n),
      avgLatencyExcludingRetriesMs: Math.round(totalLatExcl / n),
      cleanInputTokensPerAlert: Math.round(totalIn / n),
      cleanOutputTokensPerAlert: Math.round(totalOut / n),
      cleanCostPerAlertUsd: Number((totalCost / n).toFixed(7)),
    };
  });

  return {
    hasOutcomesForAllRuns: true,
    matchedAlertIds,
    matchedStandardIds,
    matchedContextIds,
    excludedLeakyIds: Array.from(excludedLeakySet).sort(),
    rows,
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

export interface ScenarioCostBreakdown {
  scenarioId: PricingScenarioId;
  scenarioLabel: string;
  inputCostPerMillion: number;
  outputCostPerMillion: number;
  lastVerified: string;
  tierNote: string;
  cleanCostUsd: number;
  cleanPerAlertUsd: number;
  contaminatedCostUsd: number;
  totalCostUsd: number;
  judgeCostUsd: number;
  diffTotalCostUsd: number;
}

export interface ReadOnlyCostRecalculation {
  runId: string;
  architecture: EvalArchitecture;
  originalRecordedModel: string;
  originalAssumedPricingModel: string;
  targetPricingModel: string;
  pricingStatus: PricingStatus;
  scenarioId: PricingScenarioId;
  scenarioLabel: string;
  lowerBoundLabel: string;
  freeTierDisclosure: string;
  lastVerified: string;
  inputCostPerMillion: number | null;
  outputCostPerMillion: number | null;
  cleanAlertCount: number;
  cleanInputTokens: number;
  cleanOutputTokens: number;
  contaminatedInputTokens: number;
  contaminatedOutputTokens: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  judgeInputTokens: number;
  judgeOutputTokens: number;
  originalCleanCostUsd: number;
  originalTotalCostUsd: number;
  originalJudgeCostUsd: number;
  recalculatedCleanCostUsd: number | null;
  recalculatedCleanPerAlertUsd: number | null;
  recalculatedContaminatedCostUsd: number | null;
  recalculatedTotalCostUsd: number | null;
  recalculatedJudgeCostUsd: number | null;
  diffTotalCostUsd: number | null;
  scenarios?: {
    verified: ScenarioCostBreakdown;
    previousAssumption: ScenarioCostBreakdown;
  };
  disclosure: string;
}

/**
 * Pure read-only cost recalculation from saved run token totals.
 * Never mutates the original run record, recorded model label, original cost numbers, or token counts.
 */
export function recalculateEvalRunCostReadOnly(
  run: EvalRunResult,
  targetPricingModel: string = GEMINI_MODELS.generation,
  scenario: PricingScenarioId = DEFAULT_PRICING_SCENARIO,
): ReadOnlyCostRecalculation {
  const m = run.metrics;
  const pricingCfg = getModelPricingConfig(targetPricingModel, scenario);
  const cleanAlertCount = Math.max(1, getRunCleanAlertCount(run));
  const cleanInputTokens = m.cleanInputTokens ?? m.totalInputTokens;
  const cleanOutputTokens = m.cleanOutputTokens ?? m.totalOutputTokens;
  const contaminatedInputTokens = m.contaminatedInputTokens ?? 0;
  const contaminatedOutputTokens = m.contaminatedOutputTokens ?? 0;
  const totalInputTokens = m.totalInputTokens;
  const totalOutputTokens = m.totalOutputTokens;
  const judgeInputTokens = run.judgeInputTokens ?? m.costAssumptions?.judgeInputTokens ?? 0;
  const judgeOutputTokens = run.judgeOutputTokens ?? m.costAssumptions?.judgeOutputTokens ?? 0;

  const originalRecordedModel = run.modelUsed ?? run.config.model;
  const originalAssumedPricingModel = m.costAssumptions?.pricingModel ?? run.config.model;
  const originalCleanCostUsd = m.cleanCostUsd ?? m.totalCostUsd;
  const originalTotalCostUsd = m.totalCostUsd;
  const originalJudgeCostUsd = run.judgeCostUsd ?? m.costAssumptions?.judgeCostUsd ?? 0;

  if (
    pricingCfg.status === 'unverified' ||
    pricingCfg.inputCostPerMillion === null ||
    pricingCfg.outputCostPerMillion === null
  ) {
    return {
      runId: run.id,
      architecture: run.config.architecture,
      originalRecordedModel,
      originalAssumedPricingModel,
      targetPricingModel: pricingCfg.model,
      pricingStatus: 'unverified',
      scenarioId: scenario,
      scenarioLabel: 'unverified',
      lowerBoundLabel: THINKING_TOKENS_LOWER_BOUND_LABEL,
      freeTierDisclosure: FREE_TIER_SPEND_DISCLOSURE,
      lastVerified: pricingCfg.lastVerified,
      inputCostPerMillion: null,
      outputCostPerMillion: null,
      cleanAlertCount,
      cleanInputTokens,
      cleanOutputTokens,
      contaminatedInputTokens,
      contaminatedOutputTokens,
      totalInputTokens,
      totalOutputTokens,
      judgeInputTokens,
      judgeOutputTokens,
      originalCleanCostUsd,
      originalTotalCostUsd,
      originalJudgeCostUsd,
      recalculatedCleanCostUsd: null,
      recalculatedCleanPerAlertUsd: null,
      recalculatedContaminatedCostUsd: null,
      recalculatedTotalCostUsd: null,
      recalculatedJudgeCostUsd: null,
      diffTotalCostUsd: null,
      disclosure: `Pricing for ${pricingCfg.model} is unverified (lastVerified: ${pricingCfg.lastVerified}); no rates invented.`,
    };
  }

  const computeBreakdown = (scId: PricingScenarioId): ScenarioCostBreakdown => {
    const cfg = getModelPricingConfig(targetPricingModel, scId);
    const inRate = cfg.inputCostPerMillion ?? 0;
    const outRate = cfg.outputCostPerMillion ?? 0;
    const rates = { inputCostPerMillion: inRate, outputCostPerMillion: outRate };
    const cleanCostUsd = calculateEstimatedCost(cleanInputTokens, cleanOutputTokens, rates);
    const cleanPerAlertUsd = Number((cleanCostUsd / cleanAlertCount).toFixed(7));
    const contaminatedCostUsd = calculateEstimatedCost(
      contaminatedInputTokens,
      contaminatedOutputTokens,
      rates,
    );
    const totalCostUsd = calculateEstimatedCost(totalInputTokens, totalOutputTokens, rates);
    const judgeCostUsd = calculateEstimatedCost(judgeInputTokens, judgeOutputTokens, rates);
    const diffTotalCostUsd = Number((totalCostUsd - originalTotalCostUsd).toFixed(6));
    return {
      scenarioId: scId,
      scenarioLabel: cfg.scenarioLabel,
      inputCostPerMillion: inRate,
      outputCostPerMillion: outRate,
      lastVerified: cfg.lastVerified,
      tierNote: cfg.tierNote,
      cleanCostUsd,
      cleanPerAlertUsd,
      contaminatedCostUsd,
      totalCostUsd,
      judgeCostUsd,
      diffTotalCostUsd,
    };
  };

  const verifiedBreakdown = computeBreakdown('verified');
  const prevBreakdown = computeBreakdown('previous_assumption');
  const active = scenario === 'previous_assumption' ? prevBreakdown : verifiedBreakdown;

  return {
    runId: run.id,
    architecture: run.config.architecture,
    originalRecordedModel,
    originalAssumedPricingModel,
    targetPricingModel: pricingCfg.model,
    pricingStatus: pricingCfg.status,
    scenarioId: active.scenarioId,
    scenarioLabel: active.scenarioLabel,
    lowerBoundLabel: THINKING_TOKENS_LOWER_BOUND_LABEL,
    freeTierDisclosure: FREE_TIER_SPEND_DISCLOSURE,
    lastVerified: active.lastVerified,
    inputCostPerMillion: active.inputCostPerMillion,
    outputCostPerMillion: active.outputCostPerMillion,
    cleanAlertCount,
    cleanInputTokens,
    cleanOutputTokens,
    contaminatedInputTokens,
    contaminatedOutputTokens,
    totalInputTokens,
    totalOutputTokens,
    judgeInputTokens,
    judgeOutputTokens,
    originalCleanCostUsd,
    originalTotalCostUsd,
    originalJudgeCostUsd,
    recalculatedCleanCostUsd: active.cleanCostUsd,
    recalculatedCleanPerAlertUsd: active.cleanPerAlertUsd,
    recalculatedContaminatedCostUsd: active.contaminatedCostUsd,
    recalculatedTotalCostUsd: active.totalCostUsd,
    recalculatedJudgeCostUsd: active.judgeCostUsd,
    diffTotalCostUsd: active.diffTotalCostUsd,
    scenarios: {
      verified: verifiedBreakdown,
      previousAssumption: prevBreakdown,
    },
    disclosure: `${active.scenarioLabel} for ${pricingCfg.model} ($${active.inputCostPerMillion.toFixed(2)}/1M in · $${active.outputCostPerMillion.toFixed(2)}/1M out; last verified ${active.lastVerified}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}). ${FREE_TIER_SPEND_DISCLOSURE}`,
  };
}

export interface SavedRunTokenRecord {
  id: string;
  label: string;
  cohort: 'standard_64' | 'context_24_raw' | 'context_23' | 'hard_28' | 'combined_52_raw' | 'combined_51' | 'smoke_3';
  cohortLabel: string;
  promptsVersion: string;
  model: string;
  alertCount: number;
  inputTokens: number;
  outputTokens: number;
  sourceFile: string;
}

export const SAVED_BENCHMARK_TOKEN_RECORDS: readonly SavedRunTokenRecord[] = [
  {
    id: 'plain_llm_v22_std64',
    label: 'Plain LLM (v2.2) — Standard 64',
    cohort: 'standard_64',
    cohortLabel: 'Standard Corpus (n=64)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 64,
    inputTokens: 18015,
    outputTokens: 5220,
    sourceFile: 'eval_exports/phase1_summary.json',
  },
  {
    id: 'plain_llm_v22_hard28',
    label: 'Plain LLM (v2.2) — Hard 28',
    cohort: 'hard_28',
    cohortLabel: 'Hard Subset (n=28)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 28,
    inputTokens: 8226,
    outputTokens: 2272,
    sourceFile: 'eval_exports/sentinelai_eval_results.json',
  },
  {
    id: 'plain_llm_v22_ctx23',
    label: 'Plain LLM (v2.2) — Context-Dependent 23',
    cohort: 'context_23',
    cohortLabel: 'Context-Dependent 23 (excl. CTX-2021)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 23,
    inputTokens: 6052,
    outputTokens: 1828,
    sourceFile: 'eval_exports/phase2_summary.json',
  },
  {
    id: 'plain_llm_v22_ctx24_raw',
    label: 'Plain LLM (v2.2) — Context-Dependent 24 (raw)',
    cohort: 'context_24_raw',
    cohortLabel: 'Context-Dependent 24 (raw incl. CTX-2021)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 24,
    inputTokens: 6304,
    outputTokens: 1888,
    sourceFile: 'eval_exports/phase2_summary.json',
  },
  {
    id: 'single_agent_v22_ctx23',
    label: 'Single Agent (v2.2) — Context-Dependent 23',
    cohort: 'context_23',
    cohortLabel: 'Context-Dependent 23 (excl. CTX-2021)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 23,
    inputTokens: 83412,
    outputTokens: 6801,
    sourceFile: 'eval_exports/phase3_summary.json',
  },
  {
    id: 'single_agent_v22_hard28',
    label: 'Single Agent (v2.2) — Hard 28',
    cohort: 'hard_28',
    cohortLabel: 'Hard Subset (n=28)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 28,
    inputTokens: 106079,
    outputTokens: 10522,
    sourceFile: 'eval_exports/phase3_summary.json',
  },
  {
    id: 'single_agent_v22_all52',
    label: 'Single Agent (v2.2) — Combined 52 (incl. CTX-2021)',
    cohort: 'combined_52_raw',
    cohortLabel: 'Hard 28 + Raw CD 24 (n=52)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 52,
    inputTokens: 193594,
    outputTokens: 17478,
    sourceFile: 'eval_exports/phase3_summary.json',
  },
  {
    id: 'single_agent_v23_ctx23',
    label: 'Single Agent (v2.3) — Context-Dependent 23',
    cohort: 'context_23',
    cohortLabel: 'Context-Dependent 23 (excl. CTX-2021)',
    promptsVersion: 'v2.3-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 23,
    inputTokens: 115696,
    outputTokens: 9064,
    sourceFile: 'eval_exports/phase3_single_v23_summary.json',
  },
  {
    id: 'single_agent_v23_hard28',
    label: 'Single Agent (v2.3) — Hard 28',
    cohort: 'hard_28',
    cohortLabel: 'Hard Subset (n=28)',
    promptsVersion: 'v2.3-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 28,
    inputTokens: 170766,
    outputTokens: 15289,
    sourceFile: 'eval_exports/phase3_single_v23_summary.json',
  },
  {
    id: 'single_agent_v23_all51',
    label: 'Single Agent (v2.3) — Combined 51 (clean non-leaked)',
    cohort: 'combined_51',
    cohortLabel: 'Hard 28 + CD 23 (n=51)',
    promptsVersion: 'v2.3-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 51,
    inputTokens: 286462,
    outputTokens: 24353,
    sourceFile: 'eval_exports/phase3_single_v23_summary.json',
  },
  {
    id: 'multi_agent_smoke_v22_cd3',
    label: 'Multi-Agent Smoke (v2.2) — CTX-2001..2003 (n=3)',
    cohort: 'smoke_3',
    cohortLabel: 'Context-Dependent Smoke Pilot (n=3)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 3,
    inputTokens: 63463,
    outputTokens: 13456,
    sourceFile: 'eval_exports/multi_agent_smoke_v22_summary.json',
  },
  {
    id: 'multi_agent_v22_ctx23',
    label: 'Multi-Agent (v2.2) — Context-Dependent 23',
    cohort: 'context_23',
    cohortLabel: 'Context-Dependent 23 (excl. CTX-2021)',
    promptsVersion: 'v2.2-hardened-soc',
    model: 'gemini-3.5-flash-lite',
    alertCount: 23,
    inputTokens: 550921,
    outputTokens: 99618,
    sourceFile: 'eval_exports/phase1_multi_v22_summary.json',
  },
];

export interface SavedRunRecalculatedRow extends SavedRunTokenRecord {
  verifiedTotalUsd: number;
  verifiedPerAlertUsd: number;
  previousTotalUsd: number;
  previousPerAlertUsd: number;
}

export interface CohortRatioRow {
  cohort: string;
  comparison: string;
  previousRatio: number;
  verifiedRatio: number;
}

export interface SavedBenchmarkCostAuditSummary {
  rows: SavedRunRecalculatedRow[];
  ratios: CohortRatioRow[];
}

export function buildSavedBenchmarkCostAuditSummary(): SavedBenchmarkCostAuditSummary {
  const prevRates = FLASH_LITE_PRICING_SCENARIOS.previous_assumption;
  const verRates = FLASH_LITE_PRICING_SCENARIOS.verified;

  const rows: SavedRunRecalculatedRow[] = SAVED_BENCHMARK_TOKEN_RECORDS.map((rec) => {
    const previousTotalUsd = calculateEstimatedCost(rec.inputTokens, rec.outputTokens, {
      inputCostPerMillion: prevRates.inputCostPerMillion,
      outputCostPerMillion: prevRates.outputCostPerMillion,
    });
    const verifiedTotalUsd = calculateEstimatedCost(rec.inputTokens, rec.outputTokens, {
      inputCostPerMillion: verRates.inputCostPerMillion,
      outputCostPerMillion: verRates.outputCostPerMillion,
    });
    return {
      ...rec,
      previousTotalUsd,
      previousPerAlertUsd: Number((previousTotalUsd / Math.max(1, rec.alertCount)).toFixed(7)),
      verifiedTotalUsd,
      verifiedPerAlertUsd: Number((verifiedTotalUsd / Math.max(1, rec.alertCount)).toFixed(7)),
    };
  });

  const byId = new Map(rows.map((r) => [r.id, r]));
  const ratioPair = (
    cohort: string,
    comparison: string,
    numId: string,
    denId: string,
  ): CohortRatioRow => {
    const num = byId.get(numId)!;
    const den = byId.get(denId)!;
    return {
      cohort,
      comparison,
      previousRatio: Number((num.previousPerAlertUsd / den.previousPerAlertUsd).toFixed(2)),
      verifiedRatio: Number((num.verifiedPerAlertUsd / den.verifiedPerAlertUsd).toFixed(2)),
    };
  };

  const ratios: CohortRatioRow[] = [
    ratioPair('23 Context-Dependent', 'Single Agent v2.2 vs Plain LLM v2.2', 'single_agent_v22_ctx23', 'plain_llm_v22_ctx23'),
    ratioPair('23 Context-Dependent', 'Single Agent v2.3 vs Plain LLM v2.2', 'single_agent_v23_ctx23', 'plain_llm_v22_ctx23'),
    ratioPair('23 Context-Dependent', 'Multi-Agent v2.2 vs Single Agent v2.2', 'multi_agent_v22_ctx23', 'single_agent_v22_ctx23'),
    ratioPair('23 Context-Dependent', 'Multi-Agent v2.2 vs Single Agent v2.3', 'multi_agent_v22_ctx23', 'single_agent_v23_ctx23'),
    ratioPair('23 Context-Dependent', 'Multi-Agent v2.2 vs Plain LLM v2.2', 'multi_agent_v22_ctx23', 'plain_llm_v22_ctx23'),
    ratioPair('28 Hard', 'Single Agent v2.2 vs Plain LLM v2.2', 'single_agent_v22_hard28', 'plain_llm_v22_hard28'),
    ratioPair('28 Hard', 'Single Agent v2.3 vs Plain LLM v2.2', 'single_agent_v23_hard28', 'plain_llm_v22_hard28'),
    ratioPair('28 Hard', 'Single Agent v2.3 vs Single Agent v2.2', 'single_agent_v23_hard28', 'single_agent_v22_hard28'),
  ];

  return { rows, ratios };
}

export const DEFAULT_OPERATIONAL_PREVALENCES = [0.01, 0.05, 0.1, 0.5] as const;

export const OPERATIONAL_METRICS_WARNING =
  'Sample sizes are small (n=23 Context-Dependent, n=28 Hard), Wilson 95% confidence intervals are wide, and the data is synthetic with a near 50/50 label balance (12 TP / 11 FP = 52.2% on Context-Dependent 23; 16 TP / 12 FP = 57.1% on Hard 28).';

export const OPERATIONAL_SUSPICIOUS_REVIEW_NOTE =
  'Verdicts of "Phishing" and "Suspicious" are both treated as positive flags requiring analyst review.';

export interface OperationalPrevalenceProjection {
  prevalence: number;
  prevalencePctLabel: string;
  expectedPrecision: number;
  expectedTruePositivesPer1000: number;
  expectedMissedThreatsPer1000: number;
  expectedFalseAlarmsPer1000: number;
  expectedReviewLoadPer1000: number;
}

export interface OperationalConfigMetrics {
  configId: string;
  label: string;
  architecture: EvalArchitecture;
  promptsVersion: string;
  model: string;
  sourceFile: string;
  n: number;
  actualPositiveCount: number;
  actualNegativeCount: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  suspiciousCount: number;
  suspiciousTpCount: number;
  suspiciousFpCount: number;
  sensitivity: number;
  sensitivityCi95: WilsonInterval;
  specificity: number;
  specificityCi95: WilsonInterval;
  falsePositiveRate: number;
  avgLatencyMs: number;
  avgLatencyExclRetriesMs: number;
  inputTokens: number;
  outputTokens: number;
  costPer1000AlertsPreviousUsd: number;
  costPer1000AlertsVerifiedUsd: number;
  projections: OperationalPrevalenceProjection[];
}

export interface OperationalCohortReport {
  cohortId: 'context_dependent_23' | 'hard_28';
  cohortLabel: string;
  description: string;
  alertCount: number;
  actualPositiveCount: number;
  actualNegativeCount: number;
  samplePositiveRate: number;
  matchedAlertIdsCount: number;
  alertIdsMatchAcrossConfigs: boolean;
  excludedNote?: string;
  missingConfigNote?: string;
  configs: OperationalConfigMetrics[];
}

export interface OperationalMetricsReport {
  warning: string;
  suspiciousRuleNote: string;
  lowerBoundCostLabel: string;
  freeTierSpendDisclosure: string;
  prevalences: number[];
  cohorts: OperationalCohortReport[];
}

export function formatPrevalencePct(prevalence: number): string {
  const pct = prevalence * 100;
  if (Number.isInteger(Number(pct.toFixed(4)))) {
    return `${Math.round(pct)}%`;
  }
  return `${Number(pct.toFixed(2))}%`;
}

export function normalizeOperationalPrevalences(prevalences?: readonly number[]): number[] {
  const raw =
    prevalences && prevalences.length > 0 ? prevalences : DEFAULT_OPERATIONAL_PREVALENCES;
  const cleaned = Array.from(
    new Set(
      raw
        .filter((p) => typeof p === 'number' && Number.isFinite(p) && p > 0 && p < 1)
        .map((p) => Number(p.toFixed(4))),
    ),
  ).sort((a, b) => a - b);
  return cleaned.length > 0 ? cleaned : [...DEFAULT_OPERATIONAL_PREVALENCES];
}

export function computePrevalenceProjection(params: {
  prevalence: number;
  sensitivity: number;
  specificity: number;
}): OperationalPrevalenceProjection {
  const p = Math.max(0.0001, Math.min(0.9999, params.prevalence));
  const sens = Math.max(0, Math.min(1, params.sensitivity));
  const spec = Math.max(0, Math.min(1, params.specificity));
  const fpr = Math.max(0, Math.min(1, 1 - spec));

  const tpRate = p * sens;
  const fpRateWeighted = (1 - p) * fpr;
  const reviewProb = tpRate + fpRateWeighted;
  const expectedPrecision = reviewProb > 0 ? tpRate / reviewProb : 0;

  return {
    prevalence: p,
    prevalencePctLabel: formatPrevalencePct(p),
    expectedPrecision: Number(expectedPrecision.toFixed(4)),
    expectedTruePositivesPer1000: Number((1000 * tpRate).toFixed(2)),
    expectedMissedThreatsPer1000: Number((1000 * p * (1 - sens)).toFixed(2)),
    expectedFalseAlarmsPer1000: Number((1000 * fpRateWeighted).toFixed(2)),
    expectedReviewLoadPer1000: Number((1000 * reviewProb).toFixed(2)),
  };
}

export function computeConfigOperationalMetrics(params: {
  configId: string;
  label: string;
  architecture: EvalArchitecture;
  promptsVersion: string;
  model: string;
  sourceFile?: string;
  outcomes: readonly SavedOutcomeRecord[];
  prevalences?: readonly number[];
}): OperationalConfigMetrics {
  const {
    configId,
    label,
    architecture,
    promptsVersion,
    model,
    sourceFile = 'saved_outcomes',
    outcomes,
    prevalences,
  } = params;
  const normalizedPrevalences = normalizeOperationalPrevalences(prevalences);

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let suspiciousCount = 0;
  let suspiciousTpCount = 0;
  let suspiciousFpCount = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  let totalLatencyMs = 0;
  let totalLatencyExclMs = 0;

  for (const item of outcomes) {
    const actualPositive = item.groundTruth === 'true_positive';
    const predictedPositive = verdictToPositivePrediction(item.predictedVerdict, true);
    if (item.predictedVerdict === 'Suspicious') {
      suspiciousCount += 1;
      if (actualPositive) suspiciousTpCount += 1;
      else suspiciousFpCount += 1;
    }
    if (actualPositive && predictedPositive) tp += 1;
    else if (!actualPositive && predictedPositive) fp += 1;
    else if (!actualPositive && !predictedPositive) tn += 1;
    else fn += 1;

    inputTokens += item.inputTokens;
    outputTokens += item.outputTokens;
    totalLatencyMs += item.latencyMs;
    totalLatencyExclMs += item.finalAttemptLatencyMs;
  }

  const n = outcomes.length;
  const actualPositiveCount = tp + fn;
  const actualNegativeCount = tn + fp;
  const sensitivityRaw = actualPositiveCount > 0 ? tp / actualPositiveCount : 0;
  const specificityRaw = actualNegativeCount > 0 ? tn / actualNegativeCount : 0;
  const fprRaw = actualNegativeCount > 0 ? fp / actualNegativeCount : 0;

  const prevRates = FLASH_LITE_PRICING_SCENARIOS.previous_assumption;
  const verRates = FLASH_LITE_PRICING_SCENARIOS.verified;
  const batchPrevUsd = calculateEstimatedCost(inputTokens, outputTokens, {
    inputCostPerMillion: prevRates.inputCostPerMillion,
    outputCostPerMillion: prevRates.outputCostPerMillion,
  });
  const batchVerUsd = calculateEstimatedCost(inputTokens, outputTokens, {
    inputCostPerMillion: verRates.inputCostPerMillion,
    outputCostPerMillion: verRates.outputCostPerMillion,
  });
  const denom = Math.max(1, n);

  return {
    configId,
    label,
    architecture,
    promptsVersion,
    model,
    sourceFile,
    n,
    actualPositiveCount,
    actualNegativeCount,
    tp,
    fp,
    tn,
    fn,
    suspiciousCount,
    suspiciousTpCount,
    suspiciousFpCount,
    sensitivity: Number(sensitivityRaw.toFixed(4)),
    sensitivityCi95: computeWilsonCi95(tp, actualPositiveCount),
    specificity: Number(specificityRaw.toFixed(4)),
    specificityCi95: computeWilsonCi95(tn, actualNegativeCount),
    falsePositiveRate: Number(fprRaw.toFixed(4)),
    avgLatencyMs: n > 0 ? Math.round(totalLatencyMs / n) : 0,
    avgLatencyExclRetriesMs: n > 0 ? Math.round(totalLatencyExclMs / n) : 0,
    inputTokens,
    outputTokens,
    costPer1000AlertsPreviousUsd: Number(((batchPrevUsd / denom) * 1000).toFixed(4)),
    costPer1000AlertsVerifiedUsd: Number(((batchVerUsd / denom) * 1000).toFixed(4)),
    projections: normalizedPrevalences.map((prevalence) =>
      computePrevalenceProjection({
        prevalence,
        sensitivity: sensitivityRaw,
        specificity: specificityRaw,
      }),
    ),
  };
}

function buildCohortOperationalReport(params: {
  cohortId: OperationalCohortReport['cohortId'];
  cohortLabel: string;
  description: string;
  specs: readonly SavedConfigOutcomeSpec[];
  excludedNote?: string;
  missingConfigNote?: string;
  prevalences: readonly number[];
}): OperationalCohortReport {
  const unpacked = params.specs.map((spec) => ({
    spec,
    outcomes: unpackSavedOutcomeTuples(spec.tuples),
  }));

  const idSignatures = new Set(
    unpacked.map((entry) =>
      entry.outcomes
        .map((o) => o.alertId)
        .sort()
        .join(','),
    ),
  );
  const firstIds = unpacked[0]?.outcomes.map((o) => o.alertId) ?? [];
  const matchedIdsCount = firstIds.filter((id) =>
    unpacked.every((entry) => entry.outcomes.some((o) => o.alertId === id)),
  ).length;

  const configs = unpacked.map(({ spec, outcomes }) =>
    computeConfigOperationalMetrics({
      configId: spec.configId,
      label: spec.label,
      architecture: spec.architecture,
      promptsVersion: spec.promptsVersion,
      model: spec.model,
      sourceFile: spec.sourceFile,
      outcomes,
      prevalences: params.prevalences,
    }),
  );

  const firstCfg = configs[0];
  const alertCount = firstCfg?.n ?? 0;
  const actualPositiveCount = firstCfg?.actualPositiveCount ?? 0;
  const actualNegativeCount = firstCfg?.actualNegativeCount ?? 0;

  return {
    cohortId: params.cohortId,
    cohortLabel: params.cohortLabel,
    description: params.description,
    alertCount,
    actualPositiveCount,
    actualNegativeCount,
    samplePositiveRate:
      alertCount > 0 ? Number((actualPositiveCount / alertCount).toFixed(4)) : 0,
    matchedAlertIdsCount: matchedIdsCount,
    alertIdsMatchAcrossConfigs: idSignatures.size === 1 && matchedIdsCount === alertCount,
    ...(params.excludedNote ? { excludedNote: params.excludedNote } : {}),
    ...(params.missingConfigNote ? { missingConfigNote: params.missingConfigNote } : {}),
    configs,
  };
}

export function buildSavedOperationalMetricsReport(
  customPrevalences?: readonly number[],
): OperationalMetricsReport {
  const prevalences = normalizeOperationalPrevalences(customPrevalences);
  return {
    warning: OPERATIONAL_METRICS_WARNING,
    suspiciousRuleNote: OPERATIONAL_SUSPICIOUS_REVIEW_NOTE,
    lowerBoundCostLabel: THINKING_TOKENS_LOWER_BOUND_LABEL,
    freeTierSpendDisclosure: FREE_TIER_SPEND_DISCLOSURE,
    prevalences,
    cohorts: [
      buildCohortOperationalReport({
        cohortId: 'context_dependent_23',
        cohortLabel: '23 Context-Dependent Alerts (Matched IDs)',
        description:
          'Tool-use evaluation cohort requiring Knowledge Base, threat-intel/case history, or allowlist context.',
        specs: SAVED_CONTEXT_DEPENDENT_23_OUTCOMES,
        excludedNote:
          'CTX-2021 (ctx_21) excluded identically across all 4 configurations due to text leakage; matched alert IDs CTX-2001..CTX-2020, CTX-2022..CTX-2024.',
        prevalences,
      }),
      buildCohortOperationalReport({
        cohortId: 'hard_28',
        cohortLabel: '28 Hard Alerts (Matched IDs)',
        description:
          'Hard adversarial cohort (no-link BEC, lookalike/legit-domain harvesting, urgent FP traps, compromised internal accounts, multilingual/MIME).',
        specs: SAVED_HARD_28_OUTCOMES,
        missingConfigNote:
          'Multi-Agent v2.2 was not run on the 28 Hard cohort (multi-agent runs focused on Context-Dependent 23). Matched alert IDs ALT-1037..ALT-1064.',
        prevalences,
      }),
    ],
  };
}

export function buildEvalRunsCsv(
  runs: EvalRunResult[],
  scenario: PricingScenarioId = DEFAULT_PRICING_SCENARIO,
): string {
  const header = [
    'run_id',
    'name',
    'architecture',
    'model',
    'model_used',
    'pricing_model',
    'pricing_status',
    'pricing_scenario',
    'pricing_last_verified',
    'recalculated_pricing_model',
    'recalculated_clean_cost_usd',
    'recalculated_clean_cost_per_alert_usd',
    'recalculated_total_cost_usd',
    'recalculated_judge_cost_usd',
    'recalculated_verified_clean_cost_usd',
    'recalculated_verified_per_alert_usd',
    'recalculated_prev_assumption_clean_cost_usd',
    'recalculated_prev_assumption_per_alert_usd',
    'cost_accounting_label',
    'cost_lower_bound_note',
    'actual_free_tier_spend_usd',
    'prompts_version',
    'sample_preset',
    'dataset_split',
    'chunk_size',
    'temperature',
    'concurrency',
    'repeat_count',
    'alert_count',
    'clean_count',
    'evaluated_clean_count',
    'contaminated_count',
    'fallback_model_count',
    'deterministic_fallback_count',
    'fallback_count',
    'consistency_escalations',
    'execution_origin',
    'suspicious_count',
    'accuracy',
    'accuracy_ci95_low',
    'accuracy_ci95_high',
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
    'context_dependent_raw_count',
    'leaked_context_excluded_count',
    'context_dependent_f1',
    'tool_compliance_called',
    'tool_compliance_poor_query',
    'tool_compliance_skipped',
    'tool_compliance_rate',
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
    'stage_retry_count',
    'stage_retry_wait_ms',
    'total_extra_calls',
    'clean_input_tokens',
    'clean_output_tokens',
    'clean_cost_usd',
    'clean_input_tokens_per_alert',
    'clean_output_tokens_per_alert',
    'clean_cost_per_alert_usd',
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
    'cascade_s1_pct',
    'cascade_s2_pct',
    'cascade_s3_pct',
    'cascade_not_available_ids',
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
    const cm = run.metrics.confusionMatrix;
    const cleanEvalCount =
      run.metrics.evaluatedCleanCount ?? cm.tp + cm.fp + cm.tn + cm.fn;
    const accCi =
      run.metrics.accuracyCi95 ?? computeWilsonCi95(cm.tp + cm.tn, cleanEvalCount);
    const tc = run.metrics.toolComplianceSummary;
    const cleanPerfCount = Math.max(1, run.cleanCount ?? run.alertCount);
    const cIn = run.metrics.cleanInputTokens ?? run.metrics.totalInputTokens;
    const cOut = run.metrics.cleanOutputTokens ?? run.metrics.totalOutputTokens;
    const cCost = run.metrics.cleanCostUsd ?? run.metrics.totalCostUsd;
    const consistencyEscalations = getRunConsistencyEscalations(run);
    const realFallbackCount =
      run.fallbackCount ?? (run.fallbackModelCount ?? 0) + (run.deterministicFallbackCount ?? 0);
    const executionOriginVal =
      run.executionOrigin ??
      (realFallbackCount > 0 ||
      Boolean(run.usedFallbackModel) ||
      (run.deterministicFallbackCount ?? 0) > 0
        ? 'mixed_fallback'
        : 'live_gemini');
    const recalc = recalculateEvalRunCostReadOnly(run, GEMINI_MODELS.generation, scenario);
    const pricingModelUsed =
      run.metrics.costAssumptions?.pricingModel ?? run.modelUsed ?? run.config.model;
    const pricingCfg = getModelPricingConfig(pricingModelUsed, scenario);
    const pricingStatus = run.metrics.costAssumptions?.pricingStatus ?? pricingCfg.status;
    const pricingLastVerified =
      run.metrics.costAssumptions?.lastVerified ?? pricingCfg.lastVerified;
    return [
      run.id,
      run.config.name,
      run.config.architecture,
      run.config.model,
      run.modelUsed ?? run.config.model,
      pricingModelUsed,
      pricingStatus,
      recalc.scenarioLabel,
      pricingLastVerified,
      recalc.targetPricingModel,
      recalc.recalculatedCleanCostUsd ?? '',
      recalc.recalculatedCleanPerAlertUsd ?? '',
      recalc.recalculatedTotalCostUsd ?? '',
      recalc.recalculatedJudgeCostUsd ?? '',
      recalc.scenarios?.verified.cleanCostUsd ?? '',
      recalc.scenarios?.verified.cleanPerAlertUsd ?? '',
      recalc.scenarios?.previousAssumption.cleanCostUsd ?? '',
      recalc.scenarios?.previousAssumption.cleanPerAlertUsd ?? '',
      pricingStatus === 'unverified'
        ? 'pricing unverified'
        : `${recalc.scenarioLabel} (${pricingModelUsed})`,
      THINKING_TOKENS_LOWER_BOUND_LABEL,
      0,
      run.config.promptsVersion ?? 'unspecified',
      run.config.samplePreset ?? 'standard',
      run.datasetSplit ?? (run.config.samplePreset === 'held_out' ? 'held-out' : ''),
      run.config.chunkSize ?? 800,
      run.config.temperature ?? 0,
      run.config.concurrency,
      run.config.repeatCount,
      run.alertCount,
      run.cleanCount ?? run.alertCount,
      cleanEvalCount,
      run.contaminatedCount ?? 0,
      run.fallbackModelCount ?? 0,
      run.deterministicFallbackCount ?? 0,
      realFallbackCount,
      consistencyEscalations,
      executionOriginVal,
      run.metrics.suspiciousCount ?? 0,
      run.metrics.accuracy,
      accCi.lower,
      accCi.upper,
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
      run.metrics.contextDependentRawCount ?? run.metrics.contextDependentMetrics?.count ?? 0,
      run.metrics.leakedContextAlerts?.length ?? 0,
      run.metrics.contextDependentMetrics?.f1 ?? '',
      tc?.called ?? '',
      tc?.calledPoorQuery ?? '',
      tc?.skipped ?? '',
      tc?.complianceRate ?? '',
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
      run.metrics.stageRetryCount ?? 0,
      run.metrics.stageRetryWaitMs ?? 0,
      run.metrics.totalExtraCalls ?? run.metrics.totalRetryCount ?? 0,
      cIn,
      cOut,
      cCost,
      run.metrics.cleanInputTokensPerAlert ?? Math.round(cIn / cleanPerfCount),
      run.metrics.cleanOutputTokensPerAlert ?? Math.round(cOut / cleanPerfCount),
      run.metrics.cleanCostPerAlertUsd ?? Number((cCost / cleanPerfCount).toFixed(7)),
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
      run.cascadeSummary ? run.cascadeSummary.stage1SharePct : '',
      run.cascadeSummary ? run.cascadeSummary.stage2SharePct : '',
      run.cascadeSummary ? run.cascadeSummary.stage3SharePct : '',
      run.cascadeSummary ? run.cascadeSummary.excludedNotAvailableAlertIds.join('; ') : '',
      run.finishedAt,
    ]
      .map(escapeCsv)
      .join(',');
  });

  return [header, ...rows].join('\n');
}

export function getLatestByArchitecture(runs: EvalRunResult[]): EvalRunResult[] {
  const order: EvalArchitecture[] = ['plain_llm', 'single_agent', 'multi_agent', 'cascade'];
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

function getRunCleanAlertCount(run: EvalRunResult): number {
  const m = run.metrics;
  const cm = m.confusionMatrix;
  const cmSum = cm.tp + cm.fp + cm.tn + cm.fn;
  return run.cleanCount ?? (cmSum > 0 ? cmSum : run.alertCount);
}

function getRunPerAlertMetrics(run: EvalRunResult): {
  n: number;
  avgLatencyMs: number;
  avgLatencyExclMs: number;
  inTokensPerAlert: number;
  outTokensPerAlert: number;
  costPerAlertUsd: number;
} {
  const m = run.metrics;
  const n = Math.max(1, getRunCleanAlertCount(run));
  const cIn = m.cleanInputTokens ?? m.totalInputTokens;
  const cOut = m.cleanOutputTokens ?? m.totalOutputTokens;
  const cCost = m.cleanCostUsd ?? m.totalCostUsd;
  return {
    n: getRunCleanAlertCount(run),
    avgLatencyMs: m.avgLatencyMs,
    avgLatencyExclMs: m.avgLatencyExcludingRetriesMs ?? m.avgLatencyMs,
    inTokensPerAlert: m.cleanInputTokensPerAlert ?? Math.round(cIn / n),
    outTokensPerAlert: m.cleanOutputTokensPerAlert ?? Math.round(cOut / n),
    costPerAlertUsd: m.cleanCostPerAlertUsd ?? Number((cCost / n).toFixed(7)),
  };
}

export function generateResearchNotesMarkdown(params: {
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
  activeDefaultModel?: string;
  pricingScenario?: PricingScenarioId;
}): string {
  const {
    evalRuns,
    traces,
    activeDefaultModel = GEMINI_MODELS.generation,
    pricingScenario = DEFAULT_PRICING_SCENARIO,
  } = params;
  const activeScenarioCfg = getModelPricingConfig(GEMINI_MODELS.generation, pricingScenario);
  const activeScenarioLabel = getPricingScenarioLabel(pricingScenario);

  if (evalRuns.length === 0) {
    return `# SentinelAI — Experiment Research Notes

- **Active Default Generation Model**: \`${activeDefaultModel}\` (Embedding: \`${GEMINI_MODELS.embedding}\` · High-Accuracy Opt-In: \`${GEMINI_MODELS.highAccuracy}\`)
- **Active Pricing Scenario**: **${activeScenarioLabel}** (\`$${activeScenarioCfg.inputCostPerMillion?.toFixed(2)}/1M input · $${activeScenarioCfg.outputCostPerMillion?.toFixed(2)}/1M output\`, ${activeScenarioCfg.tierNote}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}; ${FREE_TIER_SPEND_DISCLOSURE})

_No evaluation runs recorded yet. Run the 3-way ablation benchmark in Evaluation & Observability to populate reproducible metrics, per-difficulty breakdowns, contamination audits, and comparative conclusions._
`;
  }

  const latestByArch = getLatestByArchitecture(evalRuns);
  const comparisonRuns = latestByArch.length > 0 ? latestByArch : [evalRuns[0]];
  const refRun = comparisonRuns[0];
  const refCfg = refRun.config;
  const fairness = auditComparisonFairness(comparisonRuns);
  const matchedCohort =
    comparisonRuns.length >= 2 ? computeMatchedCohortComparison(comparisonRuns) : null;

  const lines: string[] = [];
  lines.push('# SentinelAI — Evaluation & Ablation Research Notes');
  lines.push('');
  lines.push(`Generated: ${new Date().toISOString()}`);
  lines.push(`Active App Default Generation Model: \`${activeDefaultModel}\` (Embedding: \`${GEMINI_MODELS.embedding}\`; Opt-in High-Accuracy Mode: \`${GEMINI_MODELS.highAccuracy}\`, never selected automatically)`);
  lines.push(`Active Pricing Scenario: **${activeScenarioLabel}** (\`$${activeScenarioCfg.inputCostPerMillion?.toFixed(2)}/1M input · $${activeScenarioCfg.outputCostPerMillion?.toFixed(2)}/1M output\`; ${activeScenarioCfg.tierNote}; **${THINKING_TOKENS_LOWER_BOUND_LABEL}**; ${FREE_TIER_SPEND_DISCLOSURE})`);
  lines.push('');

  if (!fairness.isFair) {
    lines.push(
      `> **⚠️ UNFAIR COMPARISON WARNING:** Compared runs in Section 2 do NOT share identical conditions (${fairness.reasons.join('; ')}). Cross-architecture comparison deltas are withheld in Section 6 unless model, prompt version, temperature, and exact alert IDs all match.`,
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
    const leakedCount = refRun.metrics.leakedContextAlerts?.length ?? 0;
    const refPricingModel =
      refRun.metrics.costAssumptions?.pricingModel ?? refRun.modelUsed ?? refCfg.model;
    const refPricingCfg = getModelPricingConfig(refPricingModel, pricingScenario);
    const refPricingStatus =
      refRun.metrics.costAssumptions?.pricingStatus ?? refPricingCfg.status;
    lines.push(`- **Active App Default Model**: \`${activeDefaultModel}\` (saved runs below keep the model they were actually executed with)`);
    lines.push(`- **Pinned Reasoning Model (Run Record)**: \`${refCfg.model}\` (actual \`modelUsed\`: \`${refRun.modelUsed ?? refCfg.model}\`)`);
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
    lines.push(`- **Prompts Version**: \`${refCfg.promptsVersion ?? 'unspecified'}\``);
    lines.push(`- **RAG Chunk Size Target**: \`${refCfg.chunkSize ?? 800} chars\``);
    lines.push(`- **Temperature**: \`${refCfg.temperature ?? 0}\``);
    lines.push(
      `- **Worker Concurrency**: \`${refCfg.concurrency}\` · **Call Pacing Delay**: \`${refCfg.callDelayMs ?? 0}ms\``,
    );
    lines.push(`- **Repeat Runs per Alert**: \`${refCfg.repeatCount}x\``);
    const totalRealFallbacks = comparisonRuns.reduce(
      (s, r) => s + (r.fallbackCount ?? (r.fallbackModelCount ?? 0) + (r.deterministicFallbackCount ?? 0)),
      0,
    );
    const totalConsistencyEscalations = comparisonRuns.reduce(
      (s, r) => s + getRunConsistencyEscalations(r),
      0,
    );
    lines.push(
      `- **Alerts per Configuration**: \`${refRun.totalAttemptedCount ?? refRun.alertCount}\` · **Alert IDs Match Across Configs**: \`${fairness.alertIdsMatch ? 'Yes' : 'No'}\` (Total across ${comparisonRuns.length} run(s): Clean=${totalClean}, Contaminated Alerts Excluded=${totalContaminated}, Real Fallbacks=${totalRealFallbacks}, Consistency-Checker Escalations=${totalConsistencyEscalations}${leakedCount > 0 ? `, Flagged Leaky Context Alerts Excluded=${leakedCount}/run` : ''})`,
    );
    lines.push(
      `- **LLM-as-Judge**: ${refCfg.enableJudge || refRun.metrics.judgeScores ? `Enabled (sample cap=${refCfg.judgeSampleSize ?? refRun.judgeSampleCount ?? 10} clean alerts/run, graded blindly)` : 'Disabled (opt-in OFF)'}`,
    );
    lines.push(
      refPricingStatus === 'unverified'
        ? `- **Token Pricing (\`${refPricingModel}\`)**: \`unverified\` (last verified: \`${refPricingCfg.lastVerified}\`) — no token rates are invented; costs below are not estimated from unverified rates`
        : `- **Active Token Pricing Scenario (\`${refPricingModel}\`)**: **${activeScenarioLabel}** (\`$${activeScenarioCfg.inputCostPerMillion?.toFixed(2)}/1M input · $${activeScenarioCfg.outputCostPerMillion?.toFixed(2)}/1M output\`; ${activeScenarioCfg.tierNote}; last verified \`${activeScenarioCfg.lastVerified}\`; **${THINKING_TOKENS_LOWER_BOUND_LABEL}**; recorded at run time: \`$${refCfg.inputCostPerMillion}/$${refCfg.outputCostPerMillion}\`; ${FREE_TIER_SPEND_DISCLOSURE})`,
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
          `- **Context-Dependent Tool-Use Set Sample (Separate Row Group)**: ${cd.total} raw alerts (${cd.truePositives} TP, ${cd.falsePositives} FP · KB=${cd.knowledgeBase}, TI/Hist=${cd.threatIntelOrCaseHistory}, Allow=${cd.allowlistContext}); \`CTX-2021\` (\`ctx_21\`) excluded from headline & per-source metrics because text leaks the answer (contains 'Simulation')`,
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
      const consEsc = getRunConsistencyEscalations(run);
      const realFb =
        run.fallbackCount ?? (run.fallbackModelCount ?? 0) + (run.deterministicFallbackCount ?? 0);
      const recScenarioLabel =
        run.metrics.costAssumptions?.pricingScenarioLabel ??
        run.metrics.costAssumptions?.pricingStatus ??
        'previous assumption';
      const isHeldOut =
        run.datasetSplit === 'held-out' || c.samplePreset === 'held_out';
      const splitTag = isHeldOut ? ', split=`held-out`' : '';
      lines.push(
        `  - **${ARCHITECTURE_LABELS[c.architecture]}${isHeldOut ? ' [held-out]' : ''}**: pinnedModel=\`${c.model}\`, modelUsed=\`${run.modelUsed ?? c.model}\`, origin=\`${run.executionOrigin ?? 'live_gemini'}\`, prompts=\`${c.promptsVersion ?? 'unspecified'}\`, alerts=\`${run.totalAttemptedCount ?? run.alertCount}\` (clean=\`${run.cleanCount ?? run.alertCount}\`, contaminated=\`${run.contaminatedCount ?? 0}\`, fallbacks=\`${realFb}\`, consistencyEscalations=\`${consEsc}\`), preset=\`${c.samplePreset ?? 'standard'}\`${splitTag}, T=\`${c.temperature ?? 0}\`, repeat=\`${c.repeatCount}x\`, recordedPricing=\`$${c.inputCostPerMillion}/$${c.outputCostPerMillion}\` per 1M tok (\`${recScenarioLabel}\`; ${THINKING_TOKENS_LOWER_BOUND_LABEL})${compStr}`,
      );
    }
  }
  lines.push('');
  const verRates = FLASH_LITE_PRICING_SCENARIOS.verified;
  const prevRates = FLASH_LITE_PRICING_SCENARIOS.previous_assumption;
  lines.push(
    `**Model Pricing Registry (Single Source of Truth):** \`${GEMINI_MODELS.generation}\` verified scenario (**${verRates.scenarioLabel}**): \`$${verRates.inputCostPerMillion.toFixed(2)}/1M input · $${verRates.outputCostPerMillion.toFixed(2)}/1M output\` (${verRates.tierNote}, last verified: \`${verRates.lastVerified}\`); comparison scenario (**${prevRates.scenarioLabel}**): \`$${prevRates.inputCostPerMillion.toFixed(2)}/1M input · $${prevRates.outputCostPerMillion.toFixed(2)}/1M output\`; \`${GEMINI_MODELS.highAccuracy}\` = \`${GEMINI_MODEL_PRICING[GEMINI_MODELS.highAccuracy].status}\` (last verified: \`${GEMINI_MODEL_PRICING[GEMINI_MODELS.highAccuracy].lastVerified}\`, opt-in only). Every cost figure is a **${THINKING_TOKENS_LOWER_BOUND_LABEL}**. ${FREE_TIER_SPEND_DISCLOSURE}`,
  );
  lines.push('');

  const anyContextDependent = comparisonRuns.some(
    (r) =>
      (r.metrics.contextDependentMetrics?.count ?? 0) > 0 ||
      (r.metrics.leakedContextAlerts?.length ?? 0) > 0 ||
      (r.sampleComposition?.contextDependent ?? 0) > 0,
  );
  const allLeakedRows = comparisonRuns.flatMap((run) =>
    (run.metrics.leakedContextAlerts ?? []).map((item) => ({ run, item })),
  );
  if (anyContextDependent) {
    lines.push(
      `> **Scope & Leakage Exclusion Disclaimer (Context-Dependent Set):** The 24-alert Context-Dependent Set (\`ctx_01\`–\`ctx_24\`) was designed to test tool use (Knowledge Base advisories, simulated threat-intel/case history, and allowlist context) and is **not a general detection benchmark**. Its metrics are reported in a separate row group and are never mixed into Standard Corpus totals. Furthermore, **\`CTX-2021\` (\`ctx_21\`) is flagged as \`"text leaks the answer (contains 'Simulation')"\` and is excluded from headline Context-Dependent metrics and per-evidence-source breakdowns** (shown in a separate flagged row below).`,
    );
    lines.push('');
  }
  const anyHeldOut = comparisonRuns.some(
    (r) => r.datasetSplit === 'held-out' || r.config.samplePreset === 'held_out',
  );
  if (anyHeldOut) {
    lines.push(
      `> **Held-Out Evaluation Notice (\`held-out\`):** Results tagged **\`held-out\`** were run on the separate 36-alert held-out test set (\`HLD-3001\`–\`HLD-3036\`: 28 benign, 8 malicious across email, identity, and endpoint, including Indian/regional and tool-dependent cases). Prompts v2.2 and v2.3 are frozen; do not tune prompts against this set.`,
    );
    lines.push('');
  }

  lines.push('## 2. Baseline & Ablation Comparison (Standard Corpus — Clean Non-Contaminated Runs)');
  lines.push('');
  lines.push(
    '| Configuration | Model | Origin | Std Clean / Att. | Contaminated | Cons. Esc. | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 (Susp+ / Susp-) | Consistency (c/t) | Avg ± SD Lat. (n) | Per-Alert Lat. Incl./Excl. (n) | Per-Alert In/Out Tok (n) | Per-Alert Clean Cost (n) | Batch Clean / Contam. Cost | Judge Avg |',
  );
  lines.push(
    '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  );

  for (const run of comparisonRuns) {
    const m = run.metrics;
    const stdM = m.standardCorpusMetrics;
    const isPureContextOnly =
      stdM !== undefined &&
      stdM.count === 0 &&
      ((m.contextDependentMetrics?.count ?? 0) > 0 || (m.leakedContextAlerts?.length ?? 0) > 0);
    const stdCm = stdM && stdM.count > 0 ? stdM.confusionMatrix : m.confusionMatrix;
    const stdCount = isPureContextOnly
      ? 0
      : stdM && stdM.count > 0
        ? stdM.count
        : stdCm.tp + stdCm.fp + stdCm.tn + stdCm.fn > 0
          ? stdCm.tp + stdCm.fp + stdCm.tn + stdCm.fn
          : (run.cleanCount ?? run.alertCount);
    const stdCorrect = stdM?.correctCount ?? stdCm.tp + stdCm.tn;
    const stdAcc = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.accuracy : m.accuracy);
    const stdAccCi = isPureContextOnly
      ? undefined
      : (stdM?.accuracyCi95 ?? computeWilsonCi95(stdCorrect, stdCount));
    const stdPrec = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.precision : m.precision);
    const stdRec = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.recall : m.recall);
    const stdF1 = isPureContextOnly ? null : (stdM && stdM.count > 0 ? stdM.f1 : m.f1);
    const totalAttempted =
      run.sampleComposition?.standardSummary?.total ??
      (isPureContextOnly ? 0 : (run.totalAttemptedCount ?? run.alertCount));
    const contaminatedCount = run.contaminatedCount ?? run.excludedAlertIds?.length ?? 0;
    const consEsc = getRunConsistencyEscalations(run);
    const originVal = run.executionOrigin ?? 'live_gemini';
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
    const perAlert = getRunPerAlertMetrics(run);
    const latText =
      typeof m.latencyStdDevMs === 'number'
        ? `${m.avgLatencyMs} ± ${m.latencyStdDevMs}ms (n=${perAlert.n})`
        : `${m.avgLatencyMs}ms (n=${perAlert.n})`;
    const suspNegF1 = isPureContextOnly ? null : (m.metricsSuspiciousAsNegative?.f1 ?? m.f1);
    const cleanCost = m.cleanCostUsd ?? m.totalCostUsd;
    const contamCost = m.contaminatedCostUsd ?? 0;
    const consTotal = Math.max(
      0,
      m.evaluatedCleanCount ?? getRunCleanAlertCount(run),
    );
    const consCorrect = Math.round(m.consistencyRate * consTotal);
    const consStr =
      consTotal > 0
        ? formatPctWithCount(consCorrect, consTotal, m.consistencyRate)
        : `${(m.consistencyRate * 100).toFixed(1)}%`;

    const accStr =
      stdAcc === null
        ? '—'
        : formatAccuracyWithCountAndCi(stdCorrect, stdCount, stdAccCi, stdAcc);
    const precStr =
      stdPrec === null ? '—' : formatPctWithCount(stdCm.tp, stdCm.tp + stdCm.fp, stdPrec);
    const recStr =
      stdRec === null ? '—' : formatPctWithCount(stdCm.tp, stdCm.tp + stdCm.fn, stdRec);
    const f1Str =
      stdF1 === null
        ? '—'
        : `${(stdF1 * 100).toFixed(1)}% (n=${stdCount})${
            suspNegF1 !== null && !(stdM && stdM.count > 0 && (m.contextDependentMetrics?.count ?? 0) > 0)
              ? ` / ${(suspNegF1 * 100).toFixed(1)}%`
              : ''
          }`;

    const recalcRun = recalculateEvalRunCostReadOnly(run, GEMINI_MODELS.generation, pricingScenario);
    const dispPerAlertCost = recalcRun.recalculatedCleanPerAlertUsd ?? perAlert.costPerAlertUsd;
    const dispCleanCost = recalcRun.recalculatedCleanCostUsd ?? cleanCost;
    const dispContamCost = recalcRun.recalculatedContaminatedCostUsd ?? contamCost;
    const isHeldOutRow =
      run.datasetSplit === 'held-out' || run.config.samplePreset === 'held_out';
    const rowLabel = `${ARCHITECTURE_LABELS[run.config.architecture]}${isHeldOutRow ? ' **[held-out]**' : ''}`;
    lines.push(
      `| ${rowLabel} | \`${run.config.model}\` | \`${originVal}\` | ${stdCount}/${totalAttempted} | ${contaminatedCount} | ${consEsc} | ${accStr} | ${precStr} | ${recStr} | ${f1Str} | ${consStr} | ${latText} | ${perAlert.avgLatencyMs} / ${perAlert.avgLatencyExclMs}ms (n=${perAlert.n}) | ${perAlert.inTokensPerAlert} / ${perAlert.outTokensPerAlert} (n=${perAlert.n}) | $${dispPerAlertCost.toFixed(5)} (${activeScenarioLabel}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}; n=${perAlert.n}) | $${dispCleanCost.toFixed(4)} / $${dispContamCost.toFixed(4)} (${activeScenarioLabel}) | ${judgeAvgText} |`,
    );
  }
  lines.push('');
  lines.push(`_${SMALL_SUBSET_SIGNIFICANCE_NOTE}_`);
  lines.push('');

  if (evalRuns.length > comparisonRuns.length) {
    lines.push('### All Saved Evaluation Runs (Recorded Ablation History & Subsets)');
    lines.push('');
    lines.push(
      '| Run ID | Architecture | Prompts | Model | Preset / Scope | Clean / Att. | Acc (c/t) | Prec | Rec | F1 | Cons. Esc. | Avg Lat. | Clean Cost | Judge |',
    );
    lines.push('| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |');
    for (const run of evalRuns) {
      const m = run.metrics;
      const cm = m.confusionMatrix;
      const cleanN = cm.tp + cm.fp + cm.tn + cm.fn || (run.cleanCount ?? run.alertCount);
      const correctN = cm.tp + cm.tn;
      const totalAtt = run.totalAttemptedCount ?? run.alertCount;
      const consEsc = getRunConsistencyEscalations(run);
      const judgeTxt = m.judgeScores
        ? `${((m.judgeScores.evidenceSupport + m.judgeScores.completeness + m.judgeScores.clarity) / 3).toFixed(2)}/5`
        : run.config.enableJudge
          ? 'Unavailable'
          : 'Disabled (off)';
      const presetStr = run.config.samplePreset ?? 'standard';
      lines.push(
        `| \`${run.id}\` | ${ARCHITECTURE_LABELS[run.config.architecture]} | \`${run.config.promptsVersion ?? '—'}\` | \`${run.modelUsed ?? run.config.model}\` | \`${presetStr}\` | ${cleanN}/${totalAtt} | ${(m.accuracy * 100).toFixed(2)}% (${correctN}/${cleanN}) | ${(m.precision * 100).toFixed(2)}% | ${(m.recall * 100).toFixed(2)}% | ${(m.f1 * 100).toFixed(2)}% | ${consEsc} | ${m.avgLatencyMs}ms | $${(m.cleanCostUsd ?? m.totalCostUsd).toFixed(6)} | ${judgeTxt} |`,
      );
    }
    lines.push('');
  }

  const multiWithAgreement = evalRuns.find((r) => r.agreementCounts);
  if (multiWithAgreement?.agreementCounts) {
    const ag = multiWithAgreement.agreementCounts;
    lines.push(
      `> **Multi-Agent Consistency Checker Breakdown (\`${multiWithAgreement.id}\`, n=${multiWithAgreement.cleanCount ?? multiWithAgreement.alertCount}):** \`agreed\`=${ag.agreed}, \`reconciled\`=${ag.reconciled}, \`escalated_disagreement\`=${ag.escalated_disagreement}${typeof ag.minor_variance === 'number' ? `, \`minor_variance\`=${ag.minor_variance}` : ''}${typeof ag.unknown === 'number' ? `, \`unknown\`=${ag.unknown}` : ''}.`,
    );
    lines.push('');
  }

  if (matchedCohort) {
    lines.push('### Matched Alert-ID Cross-Configuration Comparison (Shared Alert IDs Only)');
    lines.push('');
    if (!matchedCohort.hasOutcomesForAllRuns) {
      lines.push(
        '_Per-alert outcome records are missing for one or more runs, so an identical-alert-ID intersection cannot be computed._',
      );
      lines.push('');
    } else if (matchedCohort.matchedAlertIds.length === 0) {
      lines.push(
        '_0 clean, non-leaked alert IDs overlap across all compared runs — cross-configuration deltas cannot be formed on shared alerts._',
      );
      lines.push('');
    } else {
      lines.push(
        `Evaluated strictly over the **exact same n=${matchedCohort.matchedAlertIds.length} clean non-leaked alert IDs** present in every compared run (Standard n=${matchedCohort.matchedStandardIds.length}, Context-Dependent n=${matchedCohort.matchedContextIds.length}${matchedCohort.excludedLeakyIds.length > 0 ? `; excluded leaky IDs: ${matchedCohort.excludedLeakyIds.join(', ')}` : ''}).`,
      );
      lines.push('');
      const hasMatchedStd = matchedCohort.matchedStandardIds.length > 0;
      const hasMatchedCtx = matchedCohort.matchedContextIds.length > 0;
      const headers = [
        'Configuration',
        'Model',
        'Matched Alerts (n)',
        'Overall Acc (c/t) [Wilson 95% CI]',
        'Overall F1',
        ...(hasMatchedStd ? ['Std Acc (c/t) [Wilson 95% CI]', 'Std F1'] : []),
        ...(hasMatchedCtx ? ['Ctx Acc (c/t) [Wilson 95% CI]', 'Ctx F1'] : []),
        'Per-Alert Lat. Incl./Excl. (n)',
        'Per-Alert In/Out Tok (n)',
        'Per-Alert Cost (n)',
      ];
      lines.push(`| ${headers.join(' | ')} |`);
      lines.push(
        `| --- | --- | ${headers.slice(2).map(() => '---:').join(' | ')} |`,
      );
      for (const row of matchedCohort.rows) {
        const cells = [
          ARCHITECTURE_LABELS[row.architecture],
          `\`${row.model}\``,
          String(row.matchedTotalCount),
          formatAccuracyWithCountAndCi(
            row.correctCount,
            row.matchedTotalCount,
            row.accuracyCi95,
            row.accuracy,
          ),
          `${(row.f1 * 100).toFixed(1)}% (n=${row.matchedTotalCount})`,
          ...(hasMatchedStd
            ? [
                formatAccuracyWithCountAndCi(
                  row.standardCorrectCount,
                  row.matchedStandardCount,
                  row.standardAccuracyCi95,
                  row.standardAccuracy,
                ),
                `${(row.standardF1 * 100).toFixed(1)}% (n=${row.matchedStandardCount})`,
              ]
            : []),
          ...(hasMatchedCtx
            ? [
                formatAccuracyWithCountAndCi(
                  row.contextCorrectCount,
                  row.matchedContextCount,
                  row.contextAccuracyCi95,
                  row.contextAccuracy,
                ),
                `${(row.contextF1 * 100).toFixed(1)}% (n=${row.matchedContextCount})`,
              ]
            : []),
          `${row.avgLatencyMs} / ${row.avgLatencyExcludingRetriesMs}ms (n=${row.matchedTotalCount})`,
          `${row.cleanInputTokensPerAlert} / ${row.cleanOutputTokensPerAlert} (n=${row.matchedTotalCount})`,
          `$${row.cleanCostPerAlertUsd.toFixed(5)} (n=${row.matchedTotalCount})`,
        ];
        lines.push(`| ${cells.join(' | ')} |`);
      }
      lines.push('');
      lines.push(`_${SMALL_SUBSET_SIGNIFICANCE_NOTE}_`);
      lines.push('');
    }
  }

  if (anyContextDependent) {
    lines.push('### Context-Dependent Tool-Use Set (Separate Row Group · CTX-2021 Excluded)');
    lines.push('');
    lines.push(
      `> Designed to test tool use (Knowledge Base, threat intel/case history, allowlist context) — **not a general detection benchmark**. Reported separately from Standard 64-alert corpus totals. \`CTX-2021\` (\`ctx_21\`) is excluded because text leaks the answer (contains 'Simulation').`,
    );
    lines.push('');
    lines.push(
      '| Configuration | Model | Clean Non-Leaked (n) | TP/FP/TN/FN | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 | Tool Compliance (called/total) | Per-Alert Avg Lat. (n) | Per-Alert Cost (n) |',
    );
    lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const run of comparisonRuns) {
      const cd = run.metrics.contextDependentMetrics ?? run.metrics.byDifficulty?.['context-dependent'];
      if (!cd || cd.count === 0) continue;
      const cm = cd.confusionMatrix;
      const correctCount = cd.correctCount ?? cm.tp + cm.tn;
      const tc = run.metrics.toolComplianceSummary;
      const tcStr = tc
        ? `${formatPctWithCount(tc.called, tc.evaluatedCount, tc.complianceRate)} · Poor=${tc.calledPoorQuery}, Skip=${tc.skipped}`
        : '—';
      const perAlert = getRunPerAlertMetrics(run);
      lines.push(
        `| ${ARCHITECTURE_LABELS[run.config.architecture]} | \`${run.config.model}\` | ${cd.count} | ${cm.tp}/${cm.fp}/${cm.tn}/${cm.fn} | ${formatAccuracyWithCountAndCi(correctCount, cd.count, cd.accuracyCi95, cd.accuracy)} | ${formatPctWithCount(cm.tp, cm.tp + cm.fp, cd.precision)} | ${formatPctWithCount(cm.tp, cm.tp + cm.fn, cd.recall)} | ${(cd.f1 * 100).toFixed(1)}% (n=${cd.count}) | ${tcStr} | ${perAlert.avgLatencyMs}ms (n=${perAlert.n}) | $${perAlert.costPerAlertUsd.toFixed(5)} (n=${perAlert.n}) |`,
      );
    }
    lines.push('');
    lines.push(`_${SMALL_SUBSET_SIGNIFICANCE_NOTE}_`);
    lines.push('');

    if (allLeakedRows.length > 0) {
      lines.push('#### Flagged Context-Dependent Alerts Excluded from Headline & Per-Source Metrics (Separate Row)');
      lines.push('');
      lines.push(
        '| Configuration | Alert ID | Flag Reason | Evidence Source | Ground Truth | Verdict | Correct | Tool Compliance |',
      );
      lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
      for (const { run, item } of allLeakedRows) {
        const expectedStr = item.expectedTools?.length ? item.expectedTools.join(' / ') : '—';
        const statusStr = item.toolComplianceStatus
          ? `${item.toolComplianceStatus} (expected: ${expectedStr})`
          : '—';
        lines.push(
          `| ${ARCHITECTURE_LABELS[run.config.architecture]} | \`${item.alertId}\`${item.templateId ? ` (\`${item.templateId}\`)` : ''} | ${item.reason} | ${item.decidingEvidenceSource ? EVIDENCE_SOURCE_LABELS[item.decidingEvidenceSource] : '—'} | ${item.groundTruth} | ${item.predictedVerdict} | ${item.correct ? 'Yes (1/1)' : 'No (0/1)'} | ${statusStr} |`,
        );
      }
      lines.push('');
    }

    const runsWithSourceMetrics = comparisonRuns.filter(
      (r) => r.metrics.contextByEvidenceSource && Object.keys(r.metrics.contextByEvidenceSource).length > 0,
    );
    if (runsWithSourceMetrics.length > 0) {
      lines.push('### Context-Dependent Breakdown by Evidence Source & Tool-Use Compliance (CTX-2021 Excluded)');
      lines.push('');
      lines.push(
        '| Configuration | Evidence Source | Clean (n) | Acc (c/t) [Wilson 95% CI] | Prec (c/t) | Rec (c/t) | F1 | Expected Tool(s) | Called (c/t) | Poor Query (c/t) | Skipped (c/t) | Compliance Rate |',
      );
      lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |');
      const orderedSources: DecidingEvidenceSource[] = [
        'knowledge_base',
        'threat_intel_or_case_history',
        'allowlist_context',
      ];
      for (const run of runsWithSourceMetrics) {
        const bySource = run.metrics.contextByEvidenceSource!;
        for (const source of orderedSources) {
          const sm = bySource[source];
          if (!sm || sm.count === 0) continue;
          const cm = sm.confusionMatrix;
          const correctCount = sm.correctCount ?? cm.tp + cm.tn;
          const expectedTools = getExpectedToolsForEvidenceSource(source).join(' / ');
          const tc = sm.toolCompliance;
          lines.push(
            `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${EVIDENCE_SOURCE_LABELS[source]} | ${sm.count} | ${formatAccuracyWithCountAndCi(correctCount, sm.count, sm.accuracyCi95, sm.accuracy)} | ${formatPctWithCount(cm.tp, cm.tp + cm.fp, sm.precision)} | ${formatPctWithCount(cm.tp, cm.tp + cm.fn, sm.recall)} | ${(sm.f1 * 100).toFixed(1)}% (n=${sm.count}) | \`${expectedTools}\` | ${tc ? `${tc.called}/${tc.evaluatedCount}` : '—'} | ${tc ? `${tc.calledPoorQuery}/${tc.evaluatedCount}` : '—'} | ${tc ? `${tc.skipped}/${tc.evaluatedCount}` : '—'} | ${tc ? formatPctWithCount(tc.called, tc.evaluatedCount, tc.complianceRate) : '—'} |`,
          );
        }
      }
      lines.push('');
      lines.push(`_${SMALL_SUBSET_SIGNIFICANCE_NOTE}_`);
      lines.push('');
    }
  }

  // Token, Cost & Suspicious Sensitivity Details
  lines.push('### Cost, Token & Suspicious Verdict Breakdown');
  lines.push('');
  lines.push(
    '| Configuration | Clean Tokens Total (In/Out) | Per-Alert In/Out (n) | Clean Cost Total / Per-Alert (n) | Contaminated Tokens (In/Out) | Contaminated Cost | Judge Tokens (In/Out) | Judge Cost | Acc (Susp+) (c/t) [Wilson 95% CI] | Acc (Susp-) (c/t) [Wilson 95% CI] | Suspicious Verdicts |',
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const run of comparisonRuns) {
    const m = run.metrics;
    const cIn = m.cleanInputTokens ?? m.totalInputTokens;
    const cOut = m.cleanOutputTokens ?? m.totalOutputTokens;
    const cCost = m.cleanCostUsd ?? m.totalCostUsd;
    const perAlert = getRunPerAlertMetrics(run);
    const xIn = m.contaminatedInputTokens ?? 0;
    const xOut = m.contaminatedOutputTokens ?? 0;
    const xCost = m.contaminatedCostUsd ?? 0;
    const jIn = run.judgeInputTokens ?? m.costAssumptions?.judgeInputTokens ?? 0;
    const jOut = run.judgeOutputTokens ?? m.costAssumptions?.judgeOutputTokens ?? 0;
    const jCost = run.judgeCostUsd ?? m.costAssumptions?.judgeCostUsd ?? 0;

    const posSum = m.metricsSuspiciousAsPositive;
    const posCm = posSum?.confusionMatrix ?? m.confusionMatrix;
    const posTotal = posSum?.count ?? posCm.tp + posCm.fp + posCm.tn + posCm.fn;
    const posCorrect = posSum?.correctCount ?? posCm.tp + posCm.tn;
    const accPos = posSum?.accuracy ?? m.accuracy;

    const negSum = m.metricsSuspiciousAsNegative;
    const negCm = negSum?.confusionMatrix ?? m.confusionMatrix;
    const negTotal = negSum?.count ?? negCm.tp + negCm.fp + negCm.tn + negCm.fn;
    const negCorrect = negSum?.correctCount ?? negCm.tp + negCm.tn;
    const accNeg = negSum?.accuracy ?? m.accuracy;

    const recalcRow = recalculateEvalRunCostReadOnly(run, GEMINI_MODELS.generation, pricingScenario);
    const rowCleanCost = recalcRow.recalculatedCleanCostUsd ?? cCost;
    const rowPerAlertCost = recalcRow.recalculatedCleanPerAlertUsd ?? perAlert.costPerAlertUsd;
    const rowContamCost = recalcRow.recalculatedContaminatedCostUsd ?? xCost;
    const rowJudgeCost = recalcRow.recalculatedJudgeCostUsd ?? jCost;
    lines.push(
      `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${cIn}/${cOut} | ${perAlert.inTokensPerAlert}/${perAlert.outTokensPerAlert} (n=${perAlert.n}) | $${rowCleanCost.toFixed(5)} / $${rowPerAlertCost.toFixed(5)} (${activeScenarioLabel}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}; n=${perAlert.n}) | ${xIn}/${xOut} | $${rowContamCost.toFixed(5)} (${activeScenarioLabel}) | ${jIn}/${jOut} | $${rowJudgeCost.toFixed(5)} (${activeScenarioLabel}) | ${formatAccuracyWithCountAndCi(posCorrect, posTotal, posSum?.accuracyCi95, accPos)} | ${formatAccuracyWithCountAndCi(negCorrect, negTotal, negSum?.accuracyCi95, accNeg)} | ${m.suspiciousCount ?? 0} |`,
    );
  }
  lines.push('');
  lines.push(
    `> **Cost Accounting & Output-Token Scope (${activeScenarioLabel}):** Every recalculated cost above is tagged **${THINKING_TOKENS_LOWER_BOUND_LABEL}**. ${OUTPUT_TOKEN_RECORDING_AUDIT.summary} ${FREE_TIER_SPEND_DISCLOSURE}`,
  );
  lines.push('');
  lines.push('### Output & Thinking Token Recording Audit');
  lines.push('');
  lines.push('| Pipeline / Path | SDK Call Helper | Recorded Output Token Field | Thinking Token Handling |');
  lines.push('| --- | --- | --- | --- |');
  for (const row of OUTPUT_TOKEN_RECORDING_AUDIT.byArchitecture) {
    lines.push(
      `| ${row.path} | \`${row.callHelper}\` | ${row.recordedOutputTokens} | ${row.thinkingConfigSent} |`,
    );
  }
  lines.push('');
  lines.push(
    `### Read-Only Dual-Scenario Cost Recalculation From Saved Token Totals (\`${GEMINI_MODELS.generation}\`)`,
  );
  lines.push('');
  lines.push(
    `_Computed read-only from saved \`cleanInputTokens\`, \`cleanOutputTokens\`, \`totalInputTokens\`, \`totalOutputTokens\`, and Judge tokens without mutating any saved run, recorded model, or token count. Active UI scenario: **${activeScenarioLabel}**. Every cost figure is a **${THINKING_TOKENS_LOWER_BOUND_LABEL}**. ${FREE_TIER_SPEND_DISCLOSURE}_`,
  );
  lines.push('');
  lines.push(
    '| Configuration | Recorded Model | Tokens (In / Out) | Recorded Cost (previous assumption) | Previous Assumption Clean / Per-Alert ($0.15 / $0.60) | Verified From Google\'s Pricing Page Clean / Per-Alert ($0.30 / $2.50) | Accounting Note |',
  );
  lines.push('| --- | --- | ---: | ---: | ---: | ---: | --- |');
  for (const run of comparisonRuns) {
    const recalc = recalculateEvalRunCostReadOnly(run, GEMINI_MODELS.generation, pricingScenario);
    const prev = recalc.scenarios?.previousAssumption;
    const ver = recalc.scenarios?.verified;
    lines.push(
      `| ${ARCHITECTURE_LABELS[run.config.architecture]} | \`${recalc.originalRecordedModel}\` | ${recalc.cleanInputTokens.toLocaleString()} / ${recalc.cleanOutputTokens.toLocaleString()} | $${recalc.originalCleanCostUsd.toFixed(5)} (previous assumption) | ${prev ? `$${prev.cleanCostUsd.toFixed(5)} / $${prev.cleanPerAlertUsd.toFixed(5)} (previous assumption)` : '—'} | ${ver ? `$${ver.cleanCostUsd.toFixed(5)} / $${ver.cleanPerAlertUsd.toFixed(5)} (verified from Google's pricing page)` : '—'} | ${THINKING_TOKENS_LOWER_BOUND_LABEL} |`,
    );
  }
  lines.push('');

  const savedAudit = buildSavedBenchmarkCostAuditSummary();
  lines.push('### Saved Benchmark Runs & Cohort Cost Ratios (`eval_exports/`) — Both Scenarios');
  lines.push('');
  lines.push(
    `_Read-only recalculation over all saved ` +
      `eval_exports/` +
      ` runs under **previous assumption** ($0.15/1M in · $0.60/1M out) and **verified from Google's pricing page** ($0.30/1M in · $2.50/1M out; paid tier, standard, text; output price includes thinking tokens; last verified 2026-12-16). Every figure is **${THINKING_TOKENS_LOWER_BOUND_LABEL}**. ${FREE_TIER_SPEND_DISCLOSURE}_`,
  );
  lines.push('');
  lines.push(
    '| Saved Run / Cohort | Alerts (n) | Saved Tokens (In / Out) | Previous Assumption Total / Per-Alert | Verified From Google\'s Pricing Page Total / Per-Alert | Note |',
  );
  lines.push('| --- | ---: | ---: | ---: | ---: | --- |');
  for (const row of savedAudit.rows) {
    lines.push(
      `| ${row.label} | ${row.alertCount} | ${row.inputTokens.toLocaleString()} / ${row.outputTokens.toLocaleString()} | $${row.previousTotalUsd.toFixed(6)} / $${row.previousPerAlertUsd.toFixed(7)} (previous assumption) | $${row.verifiedTotalUsd.toFixed(6)} / $${row.verifiedPerAlertUsd.toFixed(7)} (verified from Google's pricing page) | ${THINKING_TOKENS_LOWER_BOUND_LABEL} |`,
    );
  }
  lines.push('');
  lines.push('| Cohort | Comparison | Ratio (previous assumption) | Ratio (verified from Google\'s pricing page) |');
  lines.push('| --- | --- | ---: | ---: |');
  for (const ratio of savedAudit.ratios) {
    lines.push(
      `| ${ratio.cohort} | ${ratio.comparison} | ${ratio.previousRatio.toFixed(2)}x (previous assumption) | ${ratio.verifiedRatio.toFixed(2)}x (verified from Google's pricing page) |`,
    );
  }
  lines.push('');

  const operationalReport = buildSavedOperationalMetricsReport();
  lines.push('### Operational Metrics (Saved Per-Alert Outcomes · Matched Alert IDs)');
  lines.push('');
  lines.push(
    `> **⚠️ Operational Metrics Warning:** ${operationalReport.warning} ${operationalReport.suspiciousRuleNote} All costs per 1,000 alerts are **${operationalReport.lowerBoundCostLabel}**. ${operationalReport.freeTierSpendDisclosure}`,
  );
  lines.push('');
  for (const cohort of operationalReport.cohorts) {
    lines.push(
      `#### ${cohort.cohortLabel} — ${cohort.actualPositiveCount} TP / ${cohort.actualNegativeCount} FP (${(cohort.samplePositiveRate * 100).toFixed(1)}% synthetic positive balance)`,
    );
    lines.push('');
    if (cohort.excludedNote) {
      lines.push(`- **Cohort Scope**: ${cohort.excludedNote}`);
    }
    if (cohort.missingConfigNote) {
      lines.push(`- **Coverage Note**: ${cohort.missingConfigNote}`);
    }
    lines.push('');
    lines.push(
      '| Configuration | Model | Matched n | TP/FP/TN/FN | Suspicious Reviews | Sensitivity (tp/actual+) [Wilson 95% CI] | Specificity (tn/actual-) [Wilson 95% CI] | FPR (fp/actual-) | Cost / 1k (previous assumption) | Cost / 1k (verified from Google\'s pricing page) | Avg Latency (Incl. / Excl. Retries) |',
    );
    lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const cfg of cohort.configs) {
      lines.push(
        `| ${cfg.label} | \`${cfg.model}\` | ${cfg.n} | ${cfg.tp}/${cfg.fp}/${cfg.tn}/${cfg.fn} | ${cfg.suspiciousCount} (${cfg.suspiciousTpCount} TP / ${cfg.suspiciousFpCount} FP) | ${formatAccuracyWithCountAndCi(cfg.tp, cfg.actualPositiveCount, cfg.sensitivityCi95, cfg.sensitivity)} | ${formatAccuracyWithCountAndCi(cfg.tn, cfg.actualNegativeCount, cfg.specificityCi95, cfg.specificity)} | ${formatPctWithCount(cfg.fp, cfg.actualNegativeCount, cfg.falsePositiveRate)} | $${cfg.costPer1000AlertsPreviousUsd.toFixed(2)} (previous assumption · ${THINKING_TOKENS_LOWER_BOUND_LABEL}) | $${cfg.costPer1000AlertsVerifiedUsd.toFixed(2)} (verified from Google's pricing page · ${THINKING_TOKENS_LOWER_BOUND_LABEL}) | ${cfg.avgLatencyMs.toLocaleString()} / ${cfg.avgLatencyExclRetriesMs.toLocaleString()}ms |`,
      );
    }
    lines.push('');
    lines.push(
      `| Configuration | Assumed Prevalence | Expected Precision | Expected Missed Threats / 1,000 | Expected False Alarms / 1,000 | Expected Analyst-Review Load / 1,000 ("Suspicious" = review) |`,
    );
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: |');
    for (const cfg of cohort.configs) {
      for (const proj of cfg.projections) {
        lines.push(
          `| ${cfg.label} | ${proj.prevalencePctLabel} | ${(proj.expectedPrecision * 100).toFixed(1)}% | ${proj.expectedMissedThreatsPer1000.toFixed(1)} | ${proj.expectedFalseAlarmsPer1000.toFixed(1)} | ${proj.expectedReviewLoadPer1000.toFixed(1)} |`,
        );
      }
    }
    lines.push('');
  }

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
      lines.push(
        '| Configuration | Difficulty | Clean (n) | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 |',
      );
      lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: |');
      for (const run of runsWithDifficulty) {
        const byDiff = run.metrics.byDifficulty!;
        for (const tier of ['easy', 'medium', 'hard'] as const) {
          const d = byDiff[tier];
          if (!d) continue;
          const cm = d.confusionMatrix;
          const correctCount = d.correctCount ?? cm.tp + cm.tn;
          lines.push(
            `| ${ARCHITECTURE_LABELS[run.config.architecture]} | ${tier.toUpperCase()} | ${d.count} | ${d.count > 0 ? formatAccuracyWithCountAndCi(correctCount, d.count, d.accuracyCi95, d.accuracy) : '— (0/0)'} | ${d.count > 0 ? formatPctWithCount(cm.tp, cm.tp + cm.fp, d.precision) : '— (0/0)'} | ${d.count > 0 ? formatPctWithCount(cm.tp, cm.tp + cm.fn, d.recall) : '— (0/0)'} | ${d.count > 0 ? `${(d.f1 * 100).toFixed(1)}% (n=${d.count})` : '—'} |`,
          );
        }
      }
      lines.push('');
      lines.push(`_${SMALL_SUBSET_SIGNIFICANCE_NOTE}_`);
      lines.push('');
    }

    const runsWithContextTier = runsWithDifficulty.filter(
      (r) => (r.metrics.byDifficulty?.['context-dependent']?.count ?? 0) > 0,
    );
    if (runsWithContextTier.length > 0) {
      lines.push(
        '### Context-Dependent Set Row Group (Designed to Test Tool Use — Not a General Detection Benchmark · CTX-2021 Excluded)',
      );
      lines.push('');
      lines.push(
        '| Configuration | Difficulty | Clean Non-Leaked (n) | Acc (c/t) [Wilson 95% CI] | Prec (tp/pred+) | Rec (tp/actual+) | F1 |',
      );
      lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: |');
      for (const run of runsWithContextTier) {
        const d = run.metrics.byDifficulty!['context-dependent'];
        if (!d) continue;
        const cm = d.confusionMatrix;
        const correctCount = d.correctCount ?? cm.tp + cm.tn;
        lines.push(
          `| ${ARCHITECTURE_LABELS[run.config.architecture]} | CONTEXT-DEPENDENT | ${d.count} | ${formatAccuracyWithCountAndCi(correctCount, d.count, d.accuracyCi95, d.accuracy)} | ${formatPctWithCount(cm.tp, cm.tp + cm.fp, d.precision)} | ${formatPctWithCount(cm.tp, cm.tp + cm.fn, d.recall)} | ${(d.f1 * 100).toFixed(1)}% (n=${d.count}) |`,
        );
      }
      lines.push('');
      lines.push(`_${SMALL_SUBSET_SIGNIFICANCE_NOTE}_`);
      lines.push('');
    }
  }

  const cascadeRuns = comparisonRuns.filter(
    (r) => r.config.architecture === 'cascade' && Boolean(r.cascadeSummary),
  );
  if (cascadeRuns.length > 0) {
    lines.push('### Cascade Stage Escalation & Offline Replay Breakdown');
    lines.push('');
    for (const cr of cascadeRuns) {
      const cs = cr.cascadeSummary!;
      const disclosure =
        cr.cascadeOptimisticDisclosure ??
        'In-Sample / Optimistic Thresholds Disclosure: Cascade routing rules and thresholds were chosen after inspecting these evaluation results and are therefore in-sample and optimistic. Reported offline-replay metrics do not constitute out-of-sample validation.';
      lines.push(`> **${disclosure}**`);
      lines.push('');
      lines.push(
        `- **Stage Share (${cs.evaluatedCount}/${cs.totalCohortCount} evaluated · offline_replay · 0 live calls)**: Stage 1 (Det. + Plain LLM)=${cs.stage1Count}/${cs.evaluatedCount} (${cs.stage1SharePct}%) · Stage 2 (+ Single Agent)=${cs.stage2Count}/${cs.evaluatedCount} (${cs.stage2SharePct}%) · Stage 3 (+ Multi-Agent)=${cs.stage3Count}/${cs.evaluatedCount} (${cs.stage3SharePct}%)`,
      );
      if (cs.notAvailableCount > 0) {
        lines.push(
          `- **NOT AVAILABLE Excluded (${cs.notAvailableCount})**: ${cs.excludedNotAvailableAlertIds.join(', ')}`,
        );
      } else {
        lines.push('- **NOT AVAILABLE Excluded (0)**: All escalated stages had saved outputs.');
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
    const perAlert = getRunPerAlertMetrics(run);
    const leakedRun = m.leakedContextAlerts ?? [];
    const consEsc = getRunConsistencyEscalations(run);
    const realFallbacks =
      run.fallbackCount ?? (run.fallbackModelCount ?? 0) + (run.deterministicFallbackCount ?? 0);
    lines.push(`### ${ARCHITECTURE_LABELS[run.config.architecture]}`);
    const originDisplay = run.cascadeSummary
      ? 'offline_replay (0 live calls)'
      : (run.executionOrigin ?? 'live_gemini');
    const exclLabel = run.cascadeSummary ? 'NOT AVAILABLE Excluded' : 'Contaminated Excluded';
    lines.push(
      `- **Clean Non-Leaked Matrix (Suspicious = Positive)**: TP=${cm.tp}, FP=${cm.fp}, TN=${cm.tn}, FN=${cm.fn} (Clean=${run.cleanCount ?? run.alertCount}, ${exclLabel}=${contaminatedCount}, Flagged Leaky Excluded=${leakedRun.length}, Suspicious=${m.suspiciousCount ?? 0})`,
    );
    lines.push(
      `- **Execution Origin & Escalations**: Origin=\`${originDisplay}\` · Real Fallbacks=${realFallbacks} (model=${run.fallbackModelCount ?? 0}, deterministic=${run.deterministicFallbackCount ?? 0}) · Consistency-Checker Escalations (\`consistencyEscalations\`)=${consEsc}`,
    );
    if (m.metricsSuspiciousAsNegative) {
      const negCm = m.metricsSuspiciousAsNegative.confusionMatrix;
      const negTotal = negCm.tp + negCm.fp + negCm.tn + negCm.fn;
      lines.push(
        `- **Clean Non-Leaked Matrix (Suspicious = Negative)**: TP=${negCm.tp}, FP=${negCm.fp}, TN=${negCm.tn}, FN=${negCm.fn} (Acc=${formatAccuracyWithCountAndCi(negCm.tp + negCm.tn, negTotal, m.metricsSuspiciousAsNegative.accuracyCi95, m.metricsSuspiciousAsNegative.accuracy)}, F1=${(m.metricsSuspiciousAsNegative.f1 * 100).toFixed(1)}%)`,
      );
    }
    lines.push(
      `- **Reliability & Latency (n=${perAlert.n} clean alerts)**: Repeat Consistency=${(m.consistencyRate * 100).toFixed(1)}% (${run.config.repeatCount}x) · Total Avg=${m.avgLatencyMs}ms (StdDev=${m.latencyStdDevMs ?? 0}ms, p50=${m.p50LatencyMs}ms, p95=${m.p95LatencyMs}ms) · Excl. Retries Avg=${perAlert.avgLatencyExclMs}ms, p50=${p50Ex}ms, p95=${p95Ex}ms · Alerts needing retries=${m.retriedAlertsCount ?? 0} (${m.totalRetryCount ?? 0} retries, ${m.totalRetryWaitMs ?? 0}ms wait${(m.stageRetryCount ?? 0) > 0 || (m.totalExtraCalls ?? 0) > 0 ? `; stage retries=${m.stageRetryCount ?? 0}, stage retry wait=${m.stageRetryWaitMs ?? 0}ms, extra calls=${m.totalExtraCalls ?? 0}` : ''})`,
    );
    lines.push(
      `- **Cost Split (n=${perAlert.n} clean alerts)**: Clean=$${(m.cleanCostUsd ?? m.totalCostUsd).toFixed(5)} ($${perAlert.costPerAlertUsd.toFixed(5)}/alert · ${perAlert.inTokensPerAlert} in / ${perAlert.outTokensPerAlert} out per alert) · Contaminated=$${(m.contaminatedCostUsd ?? 0).toFixed(5)} (${m.contaminatedInputTokens ?? 0} in / ${m.contaminatedOutputTokens ?? 0} out) · StdDev=$${(m.costStdDevUsd ?? 0).toFixed(6)}`,
    );
    if (m.toolComplianceSummary) {
      const tc = m.toolComplianceSummary;
      lines.push(
        `- **Context-Dependent Tool Compliance (CTX-2021 excluded, n=${tc.evaluatedCount})**: Called=${formatPctWithCount(tc.called, tc.evaluatedCount, tc.complianceRate)} · Poor Query=${formatPctWithCount(tc.calledPoorQuery, tc.evaluatedCount)} · Skipped=${formatPctWithCount(tc.skipped, tc.evaluatedCount)}`,
      );
    }
    if (leakedRun.length > 0) {
      lines.push(
        `- **Flagged Excluded Alerts (Separate Row)**: ${leakedRun.map((l) => `${l.alertId} (${l.reason})`).join('; ')}`,
      );
    }
    if ((run.excludedAlertIds?.length ?? 0) > 0) {
      lines.push(
        `- **${run.cascadeSummary ? 'Excluded NOT AVAILABLE Alerts' : 'Excluded Contaminated Alerts'} (${run.excludedAlertIds!.length})**: ${run.excludedAlertIds!.join(', ')}`,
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

  lines.push('## 5. Observed Failure Modes & Consistency-Checker Escalations');
  lines.push('');
  const tableConsistencyEscalations = comparisonRuns.reduce(
    (sum, run) => sum + getRunConsistencyEscalations(run),
    0,
  );
  const globalFailures = aggregateFailureModes(traces);
  lines.push('| Failure / Escalation Category | Table Runs Count | All Stored Traces Count |');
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
  lines.push(
    `| **Consistency-Checker Escalations** (\`consistencyEscalations\`, non-fallback live disagreements) | ${tableConsistencyEscalations} | ${globalFailures.contradictory_agents ?? 0} |`,
  );
  lines.push('');
  lines.push(
    '> **Distinction:** `contradictory_agents` (\`consistencyEscalations\`) records live multi-agent verdict disagreements escalated for human review. It is **not** a model switch or deterministic fallback recovery (\`recoveredByFallback=false\`), does **not** trigger \`executionOrigin="mixed_fallback"\`, and does **not** contaminate clean metrics.',
  );
  lines.push('');

  lines.push('## 6. Empirical Conclusions & Limitations');
  lines.push('');

  if (!fairness.isFair) {
    lines.push(
      `- **Cross-Architecture Comparison Withheld (Unmatched Runs)**: Cross-configuration conclusions are blocked because compared runs differ in ${fairness.reasons.join('; ')}. Re-run all configurations with matching pinned model, prompt version, temperature, and exact alert IDs before drawing comparative deltas.`,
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
        const plainPer = getRunPerAlertMetrics(plain);
        const multiPer = getRunPerAlertMetrics(multi);
        lines.push(
          `- **Standard Corpus Detection Quality vs. Plain LLM (n=${multiStdCount || multiPer.n} matched alerts)**: The 5-agent architecture achieved **${(multiF1Val * 100).toFixed(1)}% F1** (${f1Sign}${f1Delta} pp vs. Plain LLM at ${(plainF1Val * 100).toFixed(1)}% F1) over clean runs.`,
        );
      }
      const plainCd = plain.metrics.contextDependentMetrics;
      const multiCd = multi.metrics.contextDependentMetrics;
      if (plainCd && multiCd && plainCd.count > 0 && multiCd.count > 0) {
        const cdDelta = ((multiCd.f1 - plainCd.f1) * 100).toFixed(1);
        lines.push(
          `- **Context-Dependent Tool-Use Set (Not a General Detection Benchmark · n=${multiCd.count} clean non-leaked alerts, CTX-2021 excluded)**: 5-agent scored **${(multiCd.f1 * 100).toFixed(1)}% F1** vs. Plain LLM **${(plainCd.f1 * 100).toFixed(1)}% F1** (${Number(cdDelta) >= 0 ? '+' : ''}${cdDelta} pp).`,
        );
      }
      const plainHard = plain.metrics.byDifficulty?.hard;
      const multiHard = multi.metrics.byDifficulty?.hard;
      if (plainHard && multiHard && plainHard.count > 0 && multiHard.count > 0) {
        const hardDelta = ((multiHard.f1 - plainHard.f1) * 100).toFixed(1);
        lines.push(
          `- **Hard-Tier Performance (n=${multiHard.count})**: On Hard adversarial cases (no-link BEC, legit-domain harvesting, urgent FP traps, compromised internal accounts, multilingual/MIME), 5-agent scored **${(multiHard.f1 * 100).toFixed(1)}% F1** vs. Plain LLM **${(plainHard.f1 * 100).toFixed(1)}% F1** (${Number(hardDelta) >= 0 ? '+' : ''}${hardDelta} pp).`,
        );
      }
      const plainPer = getRunPerAlertMetrics(plain);
      const multiPer = getRunPerAlertMetrics(multi);
      lines.push(
        `- **Latency & Cost Trade-off (n=${multiPer.n})**: Multi-agent orchestration ran at **${latencyRatio}x** Plain LLM average latency (${multi.metrics.avgLatencyMs}ms vs. ${plain.metrics.avgLatencyMs}ms) and **$${multiPer.costPerAlertUsd.toFixed(5)}/alert** clean cost ($${(multi.metrics.cleanCostUsd ?? multi.metrics.totalCostUsd).toFixed(4)} total) vs. **$${plainPer.costPerAlertUsd.toFixed(5)}/alert** ($${(plain.metrics.cleanCostUsd ?? plain.metrics.totalCostUsd).toFixed(4)} total).`,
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
    `- **Methodological Limitations**: (1) Standard synthetic SOC corpus has ${ALERT_TEMPLATE_COUNT} unique alert templates (34 true_positive / 30 false_positive; Easy=16, Medium=20, Hard=28); the separate Context-Dependent Set has ${CONTEXT_DEPENDENT_TEMPLATE_COUNT} unique templates (12 true_positive / 12 false_positive; Knowledge Base=8, Threat Intel/Case History=8, Allowlist Context=8) designed to test tool use (not a general detection benchmark) and reported separately, with \`CTX-2021\` (\`ctx_21\`) flagged as "text leaks the answer (contains 'Simulation')" and excluded from headline & per-source metrics; (2) Threat-intel and URL reputation tools use simulated local feeds (while Knowledge Base RAG & deterministic header/URL parsers are real); (3) ${judgeNote}; (4) ${totalExcluded} unique contaminated alert(s) across the latest runs triggered model or deterministic fallbacks and were strictly excluded from primary quality metrics; (5) ${SMALL_SUBSET_SIGNIFICANCE_NOTE}`,
  );

  return lines.join('\n');
}

export function formatOutcomeSummaryLine(outcome: EvalAlertOutcome): string {
  return `${outcome.alertId} (${outcome.groundTruth} -> ${outcome.predictedVerdict}, ${outcome.latencyMs}ms)`;
}
