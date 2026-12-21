import {
  DEFAULT_PRICING_SCENARIO,
  FLASH_LITE_PRICING_SCENARIOS,
  FREE_TIER_SPEND_DISCLOSURE,
  GEMINI_MODELS,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
  type PricingScenarioId,
} from '../../config/geminiModels.ts';
import { calculateEstimatedCost } from '../../core/tracing.ts';
import type {
  CascadeAlertRoutingRecord,
  CascadeComparisonConfigRow,
  CascadeIndicatorMatches,
  CascadeReplayReport,
  CascadeRoutingConfig,
  CascadeStage1Decision,
  CascadeStage2Decision,
  CascadeStageMetricRow,
  CascadeStageSummary,
  ClassificationRateSummary,
  DeterministicAnalysisResult,
  EvalAlertOutcome,
  EvalArchitecture,
  EvalConfig,
  EvalRunResult,
  ExecutionTrace,
  FailureEvent,
  GroundTruthLabel,
  SecurityAlert,
  Verdict,
} from '../../types/sentinel.ts';
import { scoreRisk } from '../analyzer/deterministicAnalyzer.ts';
import {
  ARCHITECTURE_LABELS,
  aggregateFailureModes,
  computeConfusionAndRates,
  computeMeanAndVariance,
  computeMetricsByDifficulty,
  computePercentile,
  computeWilsonCi95,
  getLeakyContextAlertReason,
  verdictToPositivePrediction,
} from './evalMetrics.ts';

export const CASCADE_OPTIMISTIC_DISCLOSURE =
  'In-Sample Optimization Bias Disclosure: Cascade routing rules and escalation thresholds were chosen after inspecting these benchmark results and are therefore in-sample and optimistic. Performance on unseen production alerts or new cohorts may differ significantly.';

export const DEFAULT_CASCADE_ROUTING_CONFIG: CascadeRoutingConfig = {
  escalateOnConcreteIndicators: true,
  indicatorTypes: {
    senderDomain: true,
    url: true,
    ip: true,
    fileHash: true,
  },
  excludeInternalSenderDomains: true,
  internalDomains: ['sentinelcorp.com'],
  escalateStage1OnSuspicious: true,
  escalateStage1OnUncertain: true,
  uncertainScoreMin: 20,
  uncertainScoreMax: 54,
  detHighRiskThreshold: 55,
  detLowRiskThreshold: 20,
  stage1MinConfidence: 0.75,
  escalateOnDeterministicLlmConflict: true,
  escalateOnUncertainLanguage: true,
  escalateStage2OnSuspicious: true,
  escalateStage2OnToolConflict: true,
  escalateStage2OnMixedToolSignals: true,
  kbConflictMinScore: 0.5,
};

export const CASCADE_PRESET_VARIANTS: Array<{
  id: string;
  label: string;
  description: string;
  config: CascadeRoutingConfig;
}> = [
  {
    id: 'spec_default',
    label: 'Spec Default (Concrete Indicators + Suspicious / Uncertain)',
    description:
      'Escalate Stage 1 -> 2 on external sender domain, URL, IP, hash, Suspicious verdict, or Stage-1 uncertainty; Stage 2 -> 3 only on Suspicious verdict or tool-vs-verdict conflict.',
    config: DEFAULT_CASCADE_ROUTING_CONFIG,
  },
  {
    id: 'fast_path_uncertainty_only',
    label: 'Stage-1 Fast Path (Suspicious / Uncertain / Conflict Only)',
    description:
      'Skip concrete-indicator escalation at Stage 1 so clear Stage-1 Phishing/Legit alerts stop at Stage 1; escalate only when Stage 1 is Suspicious or uncertain.',
    config: {
      ...DEFAULT_CASCADE_ROUTING_CONFIG,
      escalateOnConcreteIndicators: false,
    },
  },
];

export interface NormalizedSavedStageRecord {
  alert: SecurityAlert;
  verdict: Verdict;
  explanation: string;
  confidence?: number;
  latencyMs: number;
  finalAttemptLatencyMs: number;
  retryCount: number;
  retryWaitMs: number;
  stageRetryCount?: number;
  stageRetryWaitMs?: number;
  extraCalls?: number;
  totalCalls?: number;
  inputTokens: number;
  outputTokens: number;
  modelUsed: string;
  usedFallbackModel: boolean;
  deterministicFallbackUsed: boolean;
  trace?: ExecutionTrace;
  failureEvents: FailureEvent[];
}

function getEmailDomain(email: string): string | null {
  const idx = email.lastIndexOf('@');
  if (idx < 0) return null;
  const dom = email.slice(idx + 1).trim().toLowerCase();
  return dom || null;
}

function isInternalDomain(domain: string, internalDomains: string[]): boolean {
  const lower = domain.toLowerCase();
  return internalDomains.some((internal) => {
    const clean = internal.trim().toLowerCase();
    return Boolean(clean) && (lower === clean || lower.endsWith(`.${clean}`));
  });
}

/**
 * Pure non-leaky indicator extraction solely from alert raw text / deterministic entities.
 * Never reads groundTruth, difficulty, category, or benchmark metadata.
 */
export function extractConcreteIndicators(
  rawContent: string,
  config: CascadeRoutingConfig = DEFAULT_CASCADE_ROUTING_CONFIG,
  detAnalysis?: DeterministicAnalysisResult,
): CascadeIndicatorMatches {
  const det = detAnalysis ?? scoreRisk(rawContent);
  const rawSenderDomains = det.entities.senders
    .map((s) => getEmailDomain(s))
    .filter((d): d is string => Boolean(d));

  const uniqueSenderDomains = Array.from(new Set(rawSenderDomains)).filter((d) =>
    config.excludeInternalSenderDomains ? !isInternalDomain(d, config.internalDomains) : true,
  );

  const urls = Array.from(new Set(det.entities.urls));
  const ips = Array.from(
    new Set(det.entities.ips.filter((ip) => ip !== '0.0.0.0' && ip !== '127.0.0.1')),
  );
  const fileHashes = Array.from(new Set(det.entities.fileHashes));

  const matched: string[] = [];
  if (config.indicatorTypes.senderDomain) matched.push(...uniqueSenderDomains);
  if (config.indicatorTypes.url) matched.push(...urls);
  if (config.indicatorTypes.ip) matched.push(...ips);
  if (config.indicatorTypes.fileHash) matched.push(...fileHashes);

  return {
    senderDomains: uniqueSenderDomains,
    urls,
    ips,
    fileHashes,
    allConcreteIndicators: Array.from(new Set(matched)),
  };
}

const UNCERTAIN_EXPLANATION_REGEX =
  /\b(?:uncertain|ambiguous|unclear|insufficient context|cannot verify|unverified|inconclusive|borderline|impossible to determine)\b/i;

/**
 * Stage 1 general routing decision using ONLY deterministic analyzer output and Plain LLM output.
 * Never inspects groundTruth, category, difficulty, decidingEvidenceSource, or alert IDs.
 */
export function decideStage1Escalation(params: {
  rawContent: string;
  detAnalysis?: DeterministicAnalysisResult;
  plainVerdict: Verdict;
  plainExplanation?: string;
  plainConfidence?: number;
  config?: CascadeRoutingConfig;
}): CascadeStage1Decision {
  const config = params.config ?? DEFAULT_CASCADE_ROUTING_CONFIG;
  const det = params.detAnalysis ?? scoreRisk(params.rawContent);
  const indicators = extractConcreteIndicators(params.rawContent, config, det);
  const triggeredRules: string[] = [];
  const reasons: string[] = [];

  if (config.escalateOnConcreteIndicators) {
    const presentKinds: string[] = [];
    if (config.indicatorTypes.senderDomain && indicators.senderDomains.length > 0) {
      presentKinds.push(`senderDomain(${indicators.senderDomains.slice(0, 2).join(',')})`);
    }
    if (config.indicatorTypes.url && indicators.urls.length > 0) {
      presentKinds.push(`url(${indicators.urls.length})`);
    }
    if (config.indicatorTypes.ip && indicators.ips.length > 0) {
      presentKinds.push(`ip(${indicators.ips.slice(0, 2).join(',')})`);
    }
    if (config.indicatorTypes.fileHash && indicators.fileHashes.length > 0) {
      presentKinds.push(`fileHash(${indicators.fileHashes.length})`);
    }
    if (presentKinds.length > 0) {
      triggeredRules.push('stage1_concrete_indicators');
      reasons.push(`Concrete indicators present: ${presentKinds.join(', ')}`);
    }
  }

  if (config.escalateStage1OnSuspicious && params.plainVerdict === 'Suspicious') {
    triggeredRules.push('stage1_verdict_suspicious');
    reasons.push('Stage-1 Plain LLM verdict is Suspicious');
  }

  if (config.escalateStage1OnUncertain) {
    if (
      det.riskScore >= config.uncertainScoreMin &&
      det.riskScore <= config.uncertainScoreMax
    ) {
      triggeredRules.push('stage1_det_uncertain_band');
      reasons.push(
        `Deterministic risk score (${det.riskScore}) in uncertain band [${config.uncertainScoreMin}, ${config.uncertainScoreMax}]`,
      );
    }

    if (config.escalateOnDeterministicLlmConflict) {
      const detHighVsLlmLegit =
        det.riskScore >= config.detHighRiskThreshold && params.plainVerdict === 'Legit';
      const detLowVsLlmPhish =
        det.riskScore < config.detLowRiskThreshold && params.plainVerdict === 'Phishing';
      if (detHighVsLlmLegit || detLowVsLlmPhish) {
        triggeredRules.push('stage1_det_llm_conflict');
        reasons.push(
          detHighVsLlmLegit
            ? `Deterministic analyzer score (${det.riskScore} >= ${config.detHighRiskThreshold}) conflicts with Plain LLM verdict "Legit"`
            : `Deterministic analyzer score (${det.riskScore} < ${config.detLowRiskThreshold}) conflicts with Plain LLM verdict "Phishing"`,
        );
      }
    }

    if (
      typeof params.plainConfidence === 'number' &&
      Number.isFinite(params.plainConfidence) &&
      params.plainConfidence < config.stage1MinConfidence
    ) {
      triggeredRules.push('stage1_low_confidence');
      reasons.push(
        `Plain LLM confidence (${params.plainConfidence.toFixed(2)}) < threshold (${config.stage1MinConfidence.toFixed(2)})`,
      );
    }

    if (
      config.escalateOnUncertainLanguage &&
      params.plainExplanation &&
      UNCERTAIN_EXPLANATION_REGEX.test(params.plainExplanation)
    ) {
      triggeredRules.push('stage1_explanation_uncertain');
      reasons.push('Stage-1 explanation signals uncertainty or missing context');
    }
  }

  if (reasons.length === 0) {
    reasons.push(
      `Stage-1 clear verdict (${params.plainVerdict}, detScore=${det.riskScore}) with no escalation rule triggered`,
    );
  }

  return {
    escalate: triggeredRules.length > 0,
    triggeredRules,
    reasons,
    detRiskScore: det.riskScore,
    detSignalsCount: det.signals.length,
    plainVerdict: params.plainVerdict,
    indicators,
  };
}

function parseSpanResult(raw: unknown): Record<string, unknown> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw) as unknown;
      return typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : {};
}

const ALLOWLIST_KB_REGEX =
  /\b(?:authorized|allowlist|approved vendor|expected traffic|false[- ]positive guidance|audit exception|sanctioned)\b/i;
const ADVISORY_KB_REGEX =
  /\b(?:threat advisory|confirmed malicious|phishing|campaign|spearphishing|credential harvest|c2|exfiltration|loader|ioc)\b/i;

/**
 * Stage 2 general escalation rule:
 * Escalate ONLY when Single Agent returns Suspicious OR its tool evidence conflicts with its verdict.
 * Never accesses groundTruth, difficulty, category, or alert IDs.
 */
export function decideStage2Escalation(params: {
  singleVerdict: Verdict;
  singleTrace?: ExecutionTrace;
  config?: CascadeRoutingConfig;
}): CascadeStage2Decision {
  const config = params.config ?? DEFAULT_CASCADE_ROUTING_CONFIG;
  const triggeredRules: string[] = [];
  const reasons: string[] = [];

  if (config.escalateStage2OnSuspicious && params.singleVerdict === 'Suspicious') {
    triggeredRules.push('stage2_verdict_suspicious');
    reasons.push('Single Agent returned Suspicious');
  }

  const tiMalicious: string[] = [];
  const tiBenign: string[] = [];
  const urlMalicious: string[] = [];
  const urlClean: string[] = [];
  let historyMalicious = 0;
  let historyBenign = 0;
  const kbStrongAdvisory: string[] = [];
  const kbStrongAllowlist: string[] = [];
  let detHighRisk = false;
  let authFailed = false;

  const toolSpans = (params.singleTrace?.spans ?? []).filter(
    (s) => s.kind === 'tool' && typeof s.toolName === 'string',
  );

  for (const span of toolSpans) {
    const res = parseSpanResult(span.toolResult);
    if (span.toolName === 'lookup_threat_intel') {
      const ind = typeof res.indicator === 'string' ? res.indicator : 'indicator';
      if (res.verdict === 'malicious') tiMalicious.push(ind);
      else if (res.verdict === 'benign') tiBenign.push(ind);
    } else if (span.toolName === 'check_url_reputation') {
      const host = typeof res.hostname === 'string' ? res.hostname : 'url';
      if (res.reputation === 'malicious') urlMalicious.push(host);
      else if (res.reputation === 'clean') urlClean.push(host);
    } else if (span.toolName === 'query_case_history' && Array.isArray(res.matches)) {
      for (const m of res.matches) {
        const matchObj = parseSpanResult(m);
        const v = String(matchObj.verdict ?? '').toLowerCase();
        if (v === 'phishing' || v === 'malicious') historyMalicious += 1;
        else if (v === 'legit' || v === 'benign') historyBenign += 1;
      }
    } else if (span.toolName === 'search_knowledge_base' && Array.isArray(res.hits)) {
      for (const h of res.hits) {
        const hitObj = parseSpanResult(h);
        const score = Math.max(
          typeof hitObj.rerankScore === 'number' ? hitObj.rerankScore : 0,
          typeof hitObj.similarity === 'number' ? hitObj.similarity : 0,
        );
        if (score < config.kbConflictMinScore) continue;
        const docName = String(hitObj.documentName ?? 'KB doc');
        const text = `${docName}\n${String(hitObj.text ?? '')}`;
        if (ALLOWLIST_KB_REGEX.test(text)) {
          kbStrongAllowlist.push(docName);
        } else if (ADVISORY_KB_REGEX.test(text)) {
          kbStrongAdvisory.push(docName);
        }
      }
    } else if (
      span.toolName === 'score_risk' &&
      typeof res.riskScore === 'number' &&
      res.riskScore >= config.detHighRiskThreshold
    ) {
      detHighRisk = true;
    } else if (span.toolName === 'analyze_email_headers' && res.emailAuth) {
      const ea = parseSpanResult(res.emailAuth);
      if (
        (ea.spf === 'fail' && ea.dmarc === 'fail') ||
        ea.fromReplyToMismatch === true
      ) {
        authFailed = true;
      }
    }
  }

  let toolConflictDetected = false;
  if (config.escalateStage2OnToolConflict) {
    const hasMaliciousEvidence =
      tiMalicious.length > 0 || urlMalicious.length > 0 || historyMalicious > 0;
    const hasBenignEvidence =
      tiBenign.length > 0 || urlClean.length > 0 || historyBenign > 0;

    if (params.singleVerdict === 'Legit') {
      if (tiMalicious.length > 0 || urlMalicious.length > 0) {
        toolConflictDetected = true;
        triggeredRules.push('stage2_conflict_ti_url_malicious_vs_legit');
        reasons.push(
          `Tool conflict: TI/URL reputation flagged malicious (${[...tiMalicious, ...urlMalicious].slice(0, 2).join(', ')}) while Single Agent returned Legit`,
        );
      } else if (historyMalicious > 0) {
        toolConflictDetected = true;
        triggeredRules.push('stage2_conflict_history_malicious_vs_legit');
        reasons.push(
          `Tool conflict: Case history matched ${historyMalicious} Phishing case(s) while Single Agent returned Legit`,
        );
      } else if (
        kbStrongAdvisory.length > 0 &&
        !hasBenignEvidence &&
        kbStrongAllowlist.length === 0
      ) {
        toolConflictDetected = true;
        triggeredRules.push('stage2_conflict_kb_advisory_vs_legit');
        reasons.push(
          `Tool conflict: High-relevance threat advisory KB hit (${kbStrongAdvisory[0]}) while Single Agent returned Legit`,
        );
      } else if ((detHighRisk || authFailed) && !hasBenignEvidence) {
        toolConflictDetected = true;
        triggeredRules.push('stage2_conflict_det_high_risk_vs_legit');
        reasons.push(
          'Tool conflict: High deterministic risk or SPF+DMARC/Reply-To failure while Single Agent returned Legit',
        );
      }
    } else if (params.singleVerdict === 'Phishing') {
      if (
        (hasBenignEvidence || kbStrongAllowlist.length > 0) &&
        !hasMaliciousEvidence &&
        kbStrongAdvisory.length === 0
      ) {
        toolConflictDetected = true;
        triggeredRules.push('stage2_conflict_benign_tools_vs_phishing');
        reasons.push(
          'Tool conflict: Tools reported benign/clean/authorized allowlist with zero malicious hits while Single Agent returned Phishing',
        );
      }
    }

    if (
      config.escalateStage2OnMixedToolSignals &&
      hasMaliciousEvidence &&
      hasBenignEvidence
    ) {
      toolConflictDetected = true;
      triggeredRules.push('stage2_conflict_mixed_tool_evidence');
      reasons.push('Tool conflict: External TI/URL/history tools returned contradictory malicious & benign signals');
    }
  }

  if (reasons.length === 0) {
    reasons.push(
      `Stage-2 verdict (${params.singleVerdict}) consistent with tool evidence (${toolSpans.length} tool call(s) inspected)`,
    );
  }

  return {
    escalate: triggeredRules.length > 0,
    triggeredRules,
    reasons,
    singleVerdict: params.singleVerdict,
    toolConflictDetected,
    toolEvidenceSummary: {
      tiMalicious: Array.from(new Set(tiMalicious)),
      tiBenign: Array.from(new Set(tiBenign)),
      urlMalicious: Array.from(new Set(urlMalicious)),
      urlClean: Array.from(new Set(urlClean)),
      historyMalicious,
      historyBenign,
      kbStrongAdvisory: Array.from(new Set(kbStrongAdvisory)),
      kbStrongAllowlist: Array.from(new Set(kbStrongAllowlist)),
      detHighRisk,
      authFailed,
    },
  };
}

function buildClassificationSummary(
  pairs: Array<{ groundTruth: GroundTruthLabel; verdict: Verdict }>,
  suspiciousAsPositive: boolean,
): ClassificationRateSummary {
  const rates = computeConfusionAndRates(
    pairs.map((p) => ({
      groundTruth: p.groundTruth,
      predictedPositive: verdictToPositivePrediction(p.verdict, suspiciousAsPositive),
    })),
  );
  const correctCount = rates.tp + rates.tn;
  return {
    count: pairs.length,
    correctCount,
    accuracy: rates.accuracy,
    accuracyCi95: computeWilsonCi95(correctCount, pairs.length),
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

function buildComparisonRowFromItems(params: {
  configKey: EvalArchitecture;
  label: string;
  cohortTotalCount: number;
  items: Array<{
    alertId: string;
    groundTruth: GroundTruthLabel;
    verdict: Verdict;
    latencyMs: number;
    finalAttemptLatencyMs: number;
    inputTokens: number;
    outputTokens: number;
  }>;
  excludedAlertIds: string[];
  stageShares?: { s1: number; s2: number; s3: number };
}): CascadeComparisonConfigRow {
  const { configKey, label, cohortTotalCount, items, excludedAlertIds, stageShares } = params;
  const n = items.length;
  const verRates = FLASH_LITE_PRICING_SCENARIOS.verified;
  const prevRates = FLASH_LITE_PRICING_SCENARIOS.previous_assumption;

  if (n === 0) {
    const emptySummary = buildClassificationSummary([], false);
    return {
      configKey,
      label,
      status: 'not_run',
      evaluatedCount: 0,
      cohortTotalCount,
      notAvailableCount: cohortTotalCount,
      excludedAlertIds,
      suspiciousCount: 0,
      strict: emptySummary,
      suspiciousAsPositive: emptySummary,
      avgLatencyMs: 0,
      p50LatencyMs: 0,
      p95LatencyMs: 0,
      avgLatencyExclRetriesMs: 0,
      p50LatencyExclRetriesMs: 0,
      p95LatencyExclRetriesMs: 0,
      avgInputTokens: 0,
      avgOutputTokens: 0,
      costPerAlertVerifiedUsd: 0,
      costPerAlertPreviousUsd: 0,
    };
  }

  const pairs = items.map((i) => ({ groundTruth: i.groundTruth, verdict: i.verdict }));
  const strict = buildClassificationSummary(pairs, false);
  const suspiciousAsPositive = buildClassificationSummary(pairs, true);
  const suspiciousCount = items.filter((i) => i.verdict === 'Suspicious').length;

  const lats = items.map((i) => i.latencyMs);
  const latsExcl = items.map((i) => i.finalAttemptLatencyMs);
  const totalIn = items.reduce((s, i) => s + i.inputTokens, 0);
  const totalOut = items.reduce((s, i) => s + i.outputTokens, 0);

  const totalCostVer = calculateEstimatedCost(totalIn, totalOut, {
    inputCostPerMillion: verRates.inputCostPerMillion,
    outputCostPerMillion: verRates.outputCostPerMillion,
  });
  const totalCostPrev = calculateEstimatedCost(totalIn, totalOut, {
    inputCostPerMillion: prevRates.inputCostPerMillion,
    outputCostPerMillion: prevRates.outputCostPerMillion,
  });

  const status: CascadeComparisonConfigRow['status'] =
    excludedAlertIds.length > 0 ? 'partial' : 'evaluated';

  return {
    configKey,
    label,
    status,
    evaluatedCount: n,
    cohortTotalCount,
    notAvailableCount: excludedAlertIds.length,
    excludedAlertIds,
    suspiciousCount,
    strict,
    suspiciousAsPositive,
    avgLatencyMs: Math.round(computeMeanAndVariance(lats).mean),
    p50LatencyMs: computePercentile(lats, 50),
    p95LatencyMs: computePercentile(lats, 95),
    avgLatencyExclRetriesMs: Math.round(computeMeanAndVariance(latsExcl).mean),
    p50LatencyExclRetriesMs: computePercentile(latsExcl, 50),
    p95LatencyExclRetriesMs: computePercentile(latsExcl, 95),
    avgInputTokens: Math.round(totalIn / n),
    avgOutputTokens: Math.round(totalOut / n),
    costPerAlertVerifiedUsd: Number((totalCostVer / n).toFixed(7)),
    costPerAlertPreviousUsd: Number((totalCostPrev / n).toFixed(7)),
    ...(stageShares
      ? {
          stage1SharePct: stageShares.s1,
          stage2SharePct: stageShares.s2,
          stage3SharePct: stageShares.s3,
        }
      : {}),
  };
}

/**
 * Computes offline Cascade replay results from already-saved per-alert stage records
 * (zero live Gemini calls).
 */
export function runCascadeOfflineReplay(params: {
  cohortId: string;
  cohortLabel: string;
  singlePromptVersion: string;
  multiPromptVersion: string;
  alerts: SecurityAlert[];
  stage1ByAlertId: Map<string, NormalizedSavedStageRecord>;
  stage2ByAlertId: Map<string, NormalizedSavedStageRecord>;
  stage3ByAlertId: Map<string, NormalizedSavedStageRecord>;
  config?: CascadeRoutingConfig;
  pricingScenario?: PricingScenarioId;
  nowIso?: string;
}): CascadeReplayReport {
  const config = params.config ?? DEFAULT_CASCADE_ROUTING_CONFIG;
  const pricingScenario = params.pricingScenario ?? DEFAULT_PRICING_SCENARIO;
  const verRates = FLASH_LITE_PRICING_SCENARIOS.verified;
  const prevRates = FLASH_LITE_PRICING_SCENARIOS.previous_assumption;
  const activeRates =
    pricingScenario === 'previous_assumption' ? prevRates : verRates;

  // Exclude flagged leaky alerts cleanly before cohort evaluation
  const leakyAlerts: string[] = [];
  const cohortAlerts = params.alerts.filter((a) => {
    const leak = getLeakyContextAlertReason(a);
    if (leak) {
      leakyAlerts.push(`${a.id} (${leak})`);
      return false;
    }
    return true;
  });

  const toStageMetric = (rec: NormalizedSavedStageRecord): CascadeStageMetricRow => ({
    latencyMs: rec.latencyMs,
    finalAttemptLatencyMs: rec.finalAttemptLatencyMs,
    inputTokens: rec.inputTokens,
    outputTokens: rec.outputTokens,
    costUsd: calculateEstimatedCost(rec.inputTokens, rec.outputTokens, {
      inputCostPerMillion: activeRates.inputCostPerMillion,
      outputCostPerMillion: activeRates.outputCostPerMillion,
    }),
    verdict: rec.verdict,
    modelUsed: rec.modelUsed,
  });

  const routingLog: CascadeAlertRoutingRecord[] = [];
  const excludedNotAvailableAlertIds: string[] = [];

  for (const alert of cohortAlerts) {
    const s1 = params.stage1ByAlertId.get(alert.id);
    if (!s1 || s1.usedFallbackModel || s1.deterministicFallbackUsed) {
      const reason = !s1
        ? `NOT AVAILABLE: Stage 1 (Plain LLM) saved output missing for ${alert.id}`
        : `NOT AVAILABLE: Stage 1 (Plain LLM) was contaminated (${s1.usedFallbackModel ? 'model fallback' : 'deterministic fallback'})`;
      excludedNotAvailableAlertIds.push(alert.id);
      routingLog.push({
        alertId: alert.id,
        templateId: alert.templateId,
        title: alert.title,
        groundTruth: alert.groundTruth,
        finalStage: 'not_available',
        notAvailable: true,
        notAvailableStage: 1,
        notAvailableReason: reason,
        cumulativeLatencyMs: 0,
        cumulativeLatencyExclRetriesMs: 0,
        cumulativeInputTokens: 0,
        cumulativeOutputTokens: 0,
        cumulativeCostVerifiedUsd: 0,
        cumulativeCostPreviousUsd: 0,
        routingPathLabel: 'Stage 1 -> NOT AVAILABLE',
        reasons: [reason],
      });
      continue;
    }

    const det = scoreRisk(alert.rawContent);
    const stage1Decision = decideStage1Escalation({
      rawContent: alert.rawContent,
      detAnalysis: det,
      plainVerdict: s1.verdict,
      plainExplanation: s1.explanation,
      plainConfidence: s1.confidence,
      config,
    });
    const s1Metric = toStageMetric(s1);

    if (!stage1Decision.escalate) {
      const cVer = calculateEstimatedCost(s1.inputTokens, s1.outputTokens, verRates);
      const cPrev = calculateEstimatedCost(s1.inputTokens, s1.outputTokens, prevRates);
      const truthPos = alert.groundTruth === 'true_positive';
      routingLog.push({
        alertId: alert.id,
        templateId: alert.templateId,
        title: alert.title,
        groundTruth: alert.groundTruth,
        finalStage: 1,
        notAvailable: false,
        finalVerdict: s1.verdict,
        correctSuspPos: verdictToPositivePrediction(s1.verdict, true) === truthPos,
        correctSuspNeg: verdictToPositivePrediction(s1.verdict, false) === truthPos,
        stage1: s1Metric,
        stage1Decision,
        cumulativeLatencyMs: s1.latencyMs,
        cumulativeLatencyExclRetriesMs: s1.finalAttemptLatencyMs,
        cumulativeInputTokens: s1.inputTokens,
        cumulativeOutputTokens: s1.outputTokens,
        cumulativeCostVerifiedUsd: cVer,
        cumulativeCostPreviousUsd: cPrev,
        routingPathLabel: 'Stage 1 (Handled)',
        reasons: [...stage1Decision.reasons],
      });
      continue;
    }

    // Escalate Stage 1 -> Stage 2
    const s2 = params.stage2ByAlertId.get(alert.id);
    if (!s2 || s2.usedFallbackModel || s2.deterministicFallbackUsed) {
      const reason = !s2
        ? `NOT AVAILABLE: Escalated from Stage 1, but Stage 2 (Single Agent) saved output missing for ${alert.id}`
        : `NOT AVAILABLE: Escalated from Stage 1, but Stage 2 (Single Agent) was contaminated`;
      excludedNotAvailableAlertIds.push(alert.id);
      routingLog.push({
        alertId: alert.id,
        templateId: alert.templateId,
        title: alert.title,
        groundTruth: alert.groundTruth,
        finalStage: 'not_available',
        notAvailable: true,
        notAvailableStage: 2,
        notAvailableReason: reason,
        stage1: s1Metric,
        stage1Decision,
        cumulativeLatencyMs: s1.latencyMs,
        cumulativeLatencyExclRetriesMs: s1.finalAttemptLatencyMs,
        cumulativeInputTokens: s1.inputTokens,
        cumulativeOutputTokens: s1.outputTokens,
        cumulativeCostVerifiedUsd: calculateEstimatedCost(s1.inputTokens, s1.outputTokens, verRates),
        cumulativeCostPreviousUsd: calculateEstimatedCost(s1.inputTokens, s1.outputTokens, prevRates),
        routingPathLabel: 'Stage 1 -> Stage 2 (NOT AVAILABLE)',
        reasons: [...stage1Decision.reasons, reason],
      });
      continue;
    }

    const stage2Decision = decideStage2Escalation({
      singleVerdict: s2.verdict,
      singleTrace: s2.trace,
      config,
    });
    const s2Metric = toStageMetric(s2);

    if (!stage2Decision.escalate) {
      const sumIn = s1.inputTokens + s2.inputTokens;
      const sumOut = s1.outputTokens + s2.outputTokens;
      const cVer = calculateEstimatedCost(sumIn, sumOut, verRates);
      const cPrev = calculateEstimatedCost(sumIn, sumOut, prevRates);
      const truthPos = alert.groundTruth === 'true_positive';
      routingLog.push({
        alertId: alert.id,
        templateId: alert.templateId,
        title: alert.title,
        groundTruth: alert.groundTruth,
        finalStage: 2,
        notAvailable: false,
        finalVerdict: s2.verdict,
        correctSuspPos: verdictToPositivePrediction(s2.verdict, true) === truthPos,
        correctSuspNeg: verdictToPositivePrediction(s2.verdict, false) === truthPos,
        stage1: s1Metric,
        stage1Decision,
        stage2: s2Metric,
        stage2Decision,
        cumulativeLatencyMs: s1.latencyMs + s2.latencyMs,
        cumulativeLatencyExclRetriesMs: s1.finalAttemptLatencyMs + s2.finalAttemptLatencyMs,
        cumulativeInputTokens: sumIn,
        cumulativeOutputTokens: sumOut,
        cumulativeCostVerifiedUsd: cVer,
        cumulativeCostPreviousUsd: cPrev,
        routingPathLabel: 'Stage 1 -> Stage 2 (Handled)',
        reasons: [...stage1Decision.reasons, ...stage2Decision.reasons],
      });
      continue;
    }

    // Escalate Stage 2 -> Stage 3 (Multi-Agent)
    const s3 = params.stage3ByAlertId.get(alert.id);
    if (!s3 || s3.usedFallbackModel || s3.deterministicFallbackUsed) {
      const reason = !s3
        ? `NOT AVAILABLE: Escalated from Stage 2, but Stage 3 (Multi-Agent) saved output missing for ${alert.id}`
        : `NOT AVAILABLE: Escalated from Stage 2, but Stage 3 (Multi-Agent) was contaminated`;
      excludedNotAvailableAlertIds.push(alert.id);
      const partialIn = s1.inputTokens + s2.inputTokens;
      const partialOut = s1.outputTokens + s2.outputTokens;
      routingLog.push({
        alertId: alert.id,
        templateId: alert.templateId,
        title: alert.title,
        groundTruth: alert.groundTruth,
        finalStage: 'not_available',
        notAvailable: true,
        notAvailableStage: 3,
        notAvailableReason: reason,
        stage1: s1Metric,
        stage1Decision,
        stage2: s2Metric,
        stage2Decision,
        cumulativeLatencyMs: s1.latencyMs + s2.latencyMs,
        cumulativeLatencyExclRetriesMs: s1.finalAttemptLatencyMs + s2.finalAttemptLatencyMs,
        cumulativeInputTokens: partialIn,
        cumulativeOutputTokens: partialOut,
        cumulativeCostVerifiedUsd: calculateEstimatedCost(partialIn, partialOut, verRates),
        cumulativeCostPreviousUsd: calculateEstimatedCost(partialIn, partialOut, prevRates),
        routingPathLabel: 'Stage 1 -> Stage 2 -> Stage 3 (NOT AVAILABLE)',
        reasons: [...stage1Decision.reasons, ...stage2Decision.reasons, reason],
      });
      continue;
    }

    const s3Metric = toStageMetric(s3);
    const sumIn = s1.inputTokens + s2.inputTokens + s3.inputTokens;
    const sumOut = s1.outputTokens + s2.outputTokens + s3.outputTokens;
    const cVer = calculateEstimatedCost(sumIn, sumOut, verRates);
    const cPrev = calculateEstimatedCost(sumIn, sumOut, prevRates);
    const truthPos = alert.groundTruth === 'true_positive';

    routingLog.push({
      alertId: alert.id,
      templateId: alert.templateId,
      title: alert.title,
      groundTruth: alert.groundTruth,
      finalStage: 3,
      notAvailable: false,
      finalVerdict: s3.verdict,
      correctSuspPos: verdictToPositivePrediction(s3.verdict, true) === truthPos,
      correctSuspNeg: verdictToPositivePrediction(s3.verdict, false) === truthPos,
      stage1: s1Metric,
      stage1Decision,
      stage2: s2Metric,
      stage2Decision,
      stage3: s3Metric,
      cumulativeLatencyMs: s1.latencyMs + s2.latencyMs + s3.latencyMs,
      cumulativeLatencyExclRetriesMs:
        s1.finalAttemptLatencyMs + s2.finalAttemptLatencyMs + s3.finalAttemptLatencyMs,
      cumulativeInputTokens: sumIn,
      cumulativeOutputTokens: sumOut,
      cumulativeCostVerifiedUsd: cVer,
      cumulativeCostPreviousUsd: cPrev,
      routingPathLabel: 'Stage 1 -> Stage 2 -> Stage 3 (Handled)',
      reasons: [
        ...stage1Decision.reasons,
        ...stage2Decision.reasons,
        `Stage-3 Multi-Agent resolved with verdict ${s3.verdict}`,
      ],
    });
  }

  const evaluatedRecords = routingLog.filter((r) => !r.notAvailable && r.finalVerdict);
  const matchedEvaluatedAlertIds = evaluatedRecords.map((r) => r.alertId);
  const evalDenom = Math.max(1, evaluatedRecords.length);

  const stage1Count = evaluatedRecords.filter((r) => r.finalStage === 1).length;
  const stage2Count = evaluatedRecords.filter((r) => r.finalStage === 2).length;
  const stage3Count = evaluatedRecords.filter((r) => r.finalStage === 3).length;

  const stageSummary: CascadeStageSummary = {
    totalCohortCount: cohortAlerts.length,
    evaluatedCount: evaluatedRecords.length,
    notAvailableCount: excludedNotAvailableAlertIds.length,
    excludedNotAvailableAlertIds,
    stage1Count,
    stage1SharePct:
      evaluatedRecords.length > 0
        ? Number(((stage1Count / evalDenom) * 100).toFixed(1))
        : 0,
    stage2Count,
    stage2SharePct:
      evaluatedRecords.length > 0
        ? Number(((stage2Count / evalDenom) * 100).toFixed(1))
        : 0,
    stage3Count,
    stage3SharePct:
      evaluatedRecords.length > 0
        ? Number(((stage3Count / evalDenom) * 100).toFixed(1))
        : 0,
  };

  // Matched comparison over exact evaluated alert IDs
  const cascadeMatchedRow = buildComparisonRowFromItems({
    configKey: 'cascade',
    label: `${ARCHITECTURE_LABELS.cascade} (${params.singlePromptVersion.startsWith('v2.3') ? 'v2.3' : 'v2.2'} S2)`,
    cohortTotalCount: cohortAlerts.length,
    items: evaluatedRecords.map((r) => ({
      alertId: r.alertId,
      groundTruth: r.groundTruth,
      verdict: r.finalVerdict!,
      latencyMs: r.cumulativeLatencyMs,
      finalAttemptLatencyMs: r.cumulativeLatencyExclRetriesMs,
      inputTokens: r.cumulativeInputTokens,
      outputTokens: r.cumulativeOutputTokens,
    })),
    excludedAlertIds: excludedNotAvailableAlertIds,
    stageShares: {
      s1: stageSummary.stage1SharePct,
      s2: stageSummary.stage2SharePct,
      s3: stageSummary.stage3SharePct,
    },
  });

  const buildMatchedSingleConfigRow = (
    configKey: Exclude<EvalArchitecture, 'cascade'>,
    label: string,
    map: Map<string, NormalizedSavedStageRecord>,
    targetAlerts: SecurityAlert[],
  ): CascadeComparisonConfigRow => {
    const items: Array<{
      alertId: string;
      groundTruth: GroundTruthLabel;
      verdict: Verdict;
      latencyMs: number;
      finalAttemptLatencyMs: number;
      inputTokens: number;
      outputTokens: number;
    }> = [];
    const missingIds: string[] = [];
    for (const a of targetAlerts) {
      const rec = map.get(a.id);
      if (!rec || rec.usedFallbackModel || rec.deterministicFallbackUsed) {
        missingIds.push(a.id);
        continue;
      }
      items.push({
        alertId: a.id,
        groundTruth: a.groundTruth,
        verdict: rec.verdict,
        latencyMs: rec.latencyMs,
        finalAttemptLatencyMs: rec.finalAttemptLatencyMs,
        inputTokens: rec.inputTokens,
        outputTokens: rec.outputTokens,
      });
    }
    return buildComparisonRowFromItems({
      configKey,
      label,
      cohortTotalCount: targetAlerts.length,
      items,
      excludedAlertIds: missingIds,
    });
  };

  const evaluatedAlertsSlice = cohortAlerts.filter((a) =>
    matchedEvaluatedAlertIds.includes(a.id),
  );

  const comparisonRows: CascadeComparisonConfigRow[] = [
    cascadeMatchedRow,
    buildMatchedSingleConfigRow(
      'plain_llm',
      'Plain LLM (v2.2)',
      params.stage1ByAlertId,
      evaluatedAlertsSlice,
    ),
    buildMatchedSingleConfigRow(
      'single_agent',
      `Single Agent (${params.singlePromptVersion.startsWith('v2.3') ? 'v2.3' : 'v2.2'})`,
      params.stage2ByAlertId,
      evaluatedAlertsSlice,
    ),
    buildMatchedSingleConfigRow(
      'multi_agent',
      `Multi-Agent (${params.multiPromptVersion.startsWith('v2.3') ? 'v2.3' : 'v2.2'})`,
      params.stage3ByAlertId,
      evaluatedAlertsSlice,
    ),
  ];

  const singleConfigFullAvailabilityRows: CascadeComparisonConfigRow[] = [
    cascadeMatchedRow,
    buildMatchedSingleConfigRow(
      'plain_llm',
      'Plain LLM (v2.2 · Full Cohort)',
      params.stage1ByAlertId,
      cohortAlerts,
    ),
    buildMatchedSingleConfigRow(
      'single_agent',
      `Single Agent (${params.singlePromptVersion.startsWith('v2.3') ? 'v2.3' : 'v2.2'} · Full Cohort)`,
      params.stage2ByAlertId,
      cohortAlerts,
    ),
    buildMatchedSingleConfigRow(
      'multi_agent',
      `Multi-Agent (${params.multiPromptVersion.startsWith('v2.3') ? 'v2.3' : 'v2.2'} · Full Cohort)`,
      params.stage3ByAlertId,
      cohortAlerts,
    ),
  ];

  // Synthesize a first-class EvalRunResult for Workspace / Research Notes / CSV integration
  const nowIso = params.nowIso ?? new Date().toISOString();
  const evalConfig: EvalConfig = {
    id: `cfg_cascade_replay_${params.cohortId}_${params.singlePromptVersion}`,
    name: `${ARCHITECTURE_LABELS.cascade} (${params.cohortLabel})`,
    architecture: 'cascade',
    model: GEMINI_MODELS.generation,
    samplePreset:
      params.cohortId === 'context_23'
        ? 'context_dependent'
        : params.cohortId === 'combined_51'
          ? 'hard_plus_context'
          : 'standard',
    promptsVersion: params.singlePromptVersion,
    chunkSize: 800,
    temperature: 0,
    concurrency: 1,
    callDelayMs: 0,
    freeTierMode: true,
    repeatCount: 1,
    enableJudge: false,
    judgeSampleSize: 0,
    inputCostPerMillion: activeRates.inputCostPerMillion,
    outputCostPerMillion: activeRates.outputCostPerMillion,
  };

  const outcomes: EvalAlertOutcome[] = [];
  const traces: ExecutionTrace[] = [];
  const alertMap = new Map(cohortAlerts.map((a) => [a.id, a]));

  for (const r of evaluatedRecords) {
    const alert = alertMap.get(r.alertId)!;
    const s1 = params.stage1ByAlertId.get(r.alertId);
    const s2 =
      typeof r.finalStage === 'number' && r.finalStage >= 2
        ? params.stage2ByAlertId.get(r.alertId)
        : undefined;
    const s3 = r.finalStage === 3 ? params.stage3ByAlertId.get(r.alertId) : undefined;

    const totalCostUsd = calculateEstimatedCost(
      r.cumulativeInputTokens,
      r.cumulativeOutputTokens,
      activeRates,
    );
    const predictedPositive = verdictToPositivePrediction(r.finalVerdict!, true);
    const expectedPositive = alert.groundTruth === 'true_positive';
    const failures = [
      ...(s1?.failureEvents ?? []),
      ...(s2?.failureEvents ?? []),
      ...(s3?.failureEvents ?? []),
    ];

    outcomes.push({
      alertId: alert.id,
      ...(alert.templateId ? { templateId: alert.templateId } : {}),
      title: alert.title,
      category: alert.category,
      difficulty: alert.difficulty,
      ...(alert.decidingEvidenceSource
        ? { decidingEvidenceSource: alert.decidingEvidenceSource }
        : {}),
      groundTruth: alert.groundTruth,
      predictedVerdict: r.finalVerdict!,
      predictedPositive,
      correct: predictedPositive === expectedPositive,
      latencyMs: r.cumulativeLatencyMs,
      finalAttemptLatencyMs: r.cumulativeLatencyExclRetriesMs,
      retryCount:
        (s1?.retryCount ?? 0) + (s2?.retryCount ?? 0) + (s3?.retryCount ?? 0),
      retryWaitMs:
        (s1?.retryWaitMs ?? 0) + (s2?.retryWaitMs ?? 0) + (s3?.retryWaitMs ?? 0),
      inputTokens: r.cumulativeInputTokens,
      outputTokens: r.cumulativeOutputTokens,
      costUsd: totalCostUsd,
      consistencyMatch: true,
      failureModes: Array.from(new Set(failures.map((f) => f.mode))),
      explanationPreview: `[${r.routingPathLabel}] ${r.reasons.join(' | ')}`.slice(0, 220),
      contaminated: false,
      usedFallbackModel: false,
      deterministicFallbackUsed: false,
      modelUsed: GEMINI_MODELS.generation,
      cascadeStage: r.finalStage,
      cascadeRoutingReasons: r.reasons,
    });

    if (s1?.trace) traces.push(s1.trace);
  }

  const lats = outcomes.map((o) => o.latencyMs);
  const latsExcl = outcomes.map((o) => o.finalAttemptLatencyMs ?? o.latencyMs);
  const latStats = computeMeanAndVariance(lats);
  const costStats = computeMeanAndVariance(outcomes.map((o) => o.costUsd));
  const cleanIn = outcomes.reduce((s, o) => s + o.inputTokens, 0);
  const cleanOut = outcomes.reduce((s, o) => s + o.outputTokens, 0);
  const cleanCost = calculateEstimatedCost(cleanIn, cleanOut, activeRates);
  const wallMs = Math.max(
    1,
    lats.reduce((s, v) => s + v, 0),
  );

  const byDifficulty = computeMetricsByDifficulty(outcomes);
  const stdOutcomes = outcomes.filter((o) => o.difficulty !== 'context-dependent');
  const stdRates = computeConfusionAndRates(
    stdOutcomes.map((o) => ({
      groundTruth: o.groundTruth,
      predictedPositive: o.predictedPositive,
    })),
  );
  const stdCorrect = stdRates.tp + stdRates.tn;
  const pricingCfg = getModelPricingConfig(GEMINI_MODELS.generation, pricingScenario);

  const cascadeEvalRun: EvalRunResult = {
    id: `eval_cascade_replay_${params.cohortId}_${params.singlePromptVersion}_${Date.now().toString(36)}`,
    config: evalConfig,
    startedAt: nowIso,
    finishedAt: nowIso,
    alertCount: cohortAlerts.length,
    totalAttemptedCount: cohortAlerts.length,
    cleanCount: outcomes.length,
    contaminatedCount: excludedNotAvailableAlertIds.length,
    excludedAlertIds: excludedNotAvailableAlertIds,
    fallbackModelCount: 0,
    deterministicFallbackCount: 0,
    metrics: {
      accuracy: cascadeMatchedRow.suspiciousAsPositive.accuracy,
      accuracyCi95: cascadeMatchedRow.suspiciousAsPositive.accuracyCi95,
      precision: cascadeMatchedRow.suspiciousAsPositive.precision,
      recall: cascadeMatchedRow.suspiciousAsPositive.recall,
      f1: cascadeMatchedRow.suspiciousAsPositive.f1,
      confusionMatrix: cascadeMatchedRow.suspiciousAsPositive.confusionMatrix,
      evaluatedCleanCount: outcomes.length,
      suspiciousCount: cascadeMatchedRow.suspiciousCount,
      suspiciousTotalCount: cascadeMatchedRow.suspiciousCount,
      metricsSuspiciousAsPositive: cascadeMatchedRow.suspiciousAsPositive,
      metricsSuspiciousAsNegative: cascadeMatchedRow.strict,
      byDifficulty,
      standardCorpusMetrics: {
        count: stdOutcomes.length,
        correctCount: stdCorrect,
        accuracy: stdRates.accuracy,
        accuracyCi95: computeWilsonCi95(stdCorrect, stdOutcomes.length),
        precision: stdRates.precision,
        recall: stdRates.recall,
        f1: stdRates.f1,
        confusionMatrix: {
          tp: stdRates.tp,
          fp: stdRates.fp,
          tn: stdRates.tn,
          fn: stdRates.fn,
        },
      },
      contextDependentMetrics: byDifficulty['context-dependent'],
      contextDependentRawCount: cohortAlerts.filter(
        (a) => a.difficulty === 'context-dependent',
      ).length,
      consistencyRate: 1,
      p50LatencyMs: cascadeMatchedRow.p50LatencyMs,
      p95LatencyMs: cascadeMatchedRow.p95LatencyMs,
      avgLatencyMs: cascadeMatchedRow.avgLatencyMs,
      p50LatencyExcludingRetriesMs: cascadeMatchedRow.p50LatencyExclRetriesMs,
      p95LatencyExcludingRetriesMs: cascadeMatchedRow.p95LatencyExclRetriesMs,
      avgLatencyExcludingRetriesMs: cascadeMatchedRow.avgLatencyExclRetriesMs,
      latencyVarianceMs2: Math.round(latStats.variance),
      latencyStdDevMs: Math.round(latStats.stdDev),
      totalInputTokens: cleanIn,
      totalOutputTokens: cleanOut,
      totalCostUsd: cleanCost,
      cleanInputTokens: cleanIn,
      cleanOutputTokens: cleanOut,
      cleanCostUsd: cleanCost,
      cleanInputTokensPerAlert: cascadeMatchedRow.avgInputTokens,
      cleanOutputTokensPerAlert: cascadeMatchedRow.avgOutputTokens,
      cleanCostPerAlertUsd: Number((cleanCost / evalDenom).toFixed(7)),
      costAssumptions: {
        pricingModel: GEMINI_MODELS.generation,
        pricingStatus: pricingCfg.status,
        pricingScenarioId: pricingCfg.scenarioId,
        pricingScenarioLabel: pricingCfg.scenarioLabel,
        lastVerified: pricingCfg.lastVerified,
        inputCostPerMillion: activeRates.inputCostPerMillion,
        outputCostPerMillion: activeRates.outputCostPerMillion,
        includesJudgeTokens: false,
        includesRetryTokens: false,
        includesEmbeddingTokens: false,
        note: `Offline Cascade Replay (${pricingCfg.scenarioLabel}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}). Zero live Gemini calls; summed from saved stage outputs. ${FREE_TIER_SPEND_DISCLOSURE}`,
      },
      costVarianceUsd2: Number(costStats.variance.toFixed(10)),
      costStdDevUsd: Number(costStats.stdDev.toFixed(6)),
      throughputPerMin: Number(((outcomes.length / wallMs) * 60000).toFixed(2)),
      failuresByMode: aggregateFailureModes(traces),
    },
    falsePositives: outcomes
      .filter((o) => o.groundTruth === 'false_positive' && o.predictedPositive)
      .map((o) => o.alertId),
    falseNegatives: outcomes
      .filter((o) => o.groundTruth === 'true_positive' && !o.predictedPositive)
      .map((o) => o.alertId),
    traceIds: traces.map((t) => t.id),
    outcomes,
    executionOrigin: 'live_gemini',
    fallbackCount: 0,
    modelUsed: GEMINI_MODELS.generation,
    requestedModel: GEMINI_MODELS.generation,
    usedFallbackModel: false,
    wallTimeMs: wallMs,
    freeTierMode: true,
    cascadeSummary: stageSummary,
    cascadeConfig: config,
    cascadeOptimisticDisclosure: CASCADE_OPTIMISTIC_DISCLOSURE,
  };

  return {
    cohortId: params.cohortId,
    cohortLabel: params.cohortLabel,
    singlePromptVersion: params.singlePromptVersion,
    multiPromptVersion: params.multiPromptVersion,
    generatedAt: nowIso,
    liveGeminiCalls: 0,
    optimisticThresholdsDisclosure: CASCADE_OPTIMISTIC_DISCLOSURE,
    ...(leakyAlerts.length > 0
      ? {
          leakExclusionDisclosure: `Flagged leaky alert(s) excluded prior to Cascade evaluation: ${leakyAlerts.join(', ')}.`,
        }
      : {}),
    config,
    stageSummary,
    matchedEvaluatedAlertIds,
    comparisonRows,
    singleConfigFullAvailabilityRows,
    routingLog,
    cascadeEvalRun,
  };
}
