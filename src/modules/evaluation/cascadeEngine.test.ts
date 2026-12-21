import test from 'node:test';
import assert from 'node:assert/strict';
import type {
  ExecutionTrace,
  SecurityAlert,
  Verdict,
} from '../../types/sentinel.ts';
import {
  CASCADE_OPTIMISTIC_DISCLOSURE,
  DEFAULT_CASCADE_ROUTING_CONFIG,
  decideStage1Escalation,
  decideStage2Escalation,
  extractConcreteIndicators,
  runCascadeOfflineReplay,
  type NormalizedSavedStageRecord,
} from './cascadeEngine.ts';
import { generateResearchNotesMarkdown } from './evalMetrics.ts';
import { runSavedExportsCascadeReplay } from '../../../server/cascadeReplayLoader.ts';

function makeTraceWithTools(
  alertId: string,
  tools: Array<{ toolName: string; toolArgs?: Record<string, unknown>; toolResult: unknown }>,
): ExecutionTrace {
  return {
    id: `trace_${alertId}`,
    alertId,
    label: `Single Agent Eval (${alertId})`,
    startedAt: '2026-12-16T10:00:00.000Z',
    finishedAt: '2026-12-16T10:00:02.000Z',
    totalDurationMs: 1200,
    totalInputTokens: 900,
    totalOutputTokens: 200,
    estimatedCostUsd: 0.00077,
    status: 'ok',
    failureEvents: [],
    spans: tools.map((t, idx) => ({
      id: `sp_${alertId}_${idx}`,
      traceId: `trace_${alertId}`,
      kind: 'tool',
      name: t.toolName,
      toolName: t.toolName,
      toolArgs: t.toolArgs ?? {},
      toolResult: t.toolResult,
      startTimeMs: idx * 50,
      endTimeMs: idx * 50 + 40,
      durationMs: 40,
      inputTokens: 0,
      outputTokens: 0,
      status: 'ok',
    })),
  };
}

function makeAlert(overrides: Partial<SecurityAlert>): SecurityAlert {
  return {
    id: 'TEST-001',
    title: 'Sample Security Alert',
    type: 'email',
    category: 'phishing_email',
    difficulty: 'hard',
    source: 'Proofpoint TAP',
    timestamp: '2026-12-16T10:00:00.000Z',
    severity: 'Medium',
    groundTruth: 'true_positive',
    triageDisposition: 'pending',
    entities: {
      senders: [],
      replyTo: [],
      urls: [],
      domains: [],
      ips: [],
      users: [],
      fileHashes: [],
      attachments: [],
    },
    rawContent:
      'From: Security Notice <notice@sentinelcorp.com>\nSubject: Weekly digest summary\n\nRoutine weekly summary of closed tickets.',
    ...overrides,
  };
}

function makeStageRec(
  alert: SecurityAlert,
  verdict: Verdict,
  overrides: Partial<NormalizedSavedStageRecord> = {},
): NormalizedSavedStageRecord {
  return {
    alert,
    verdict,
    explanation: `Predicted ${verdict} cleanly.`,
    latencyMs: 600,
    finalAttemptLatencyMs: 600,
    retryCount: 0,
    retryWaitMs: 0,
    inputTokens: 400,
    outputTokens: 100,
    modelUsed: 'gemini-3.5-flash-lite',
    usedFallbackModel: false,
    deterministicFallbackUsed: false,
    failureEvents: [],
    ...overrides,
  };
}

test('Cascade routing non-leakage canary: changing groundTruth, category, difficulty, or metadata never alters decisions', () => {
  const rawInternalText =
    'From: it-helpdesk@sentinelcorp.com\nSubject: Routine maintenance window\n\nScheduled maintenance tonight at 22:00 UTC.';

  const dA = decideStage1Escalation({
    rawContent: rawInternalText,
    plainVerdict: 'Legit',
    plainExplanation: 'Routine internal maintenance notice.',
  });

  // Same raw content & Stage 1 output, even under completely different benchmark metadata
  const alertFlipped = makeAlert({
    id: 'CTX-9999',
    category: 'ransomware_beacon',
    difficulty: 'context-dependent',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    rawContent: rawInternalText,
  });

  const dB = decideStage1Escalation({
    rawContent: alertFlipped.rawContent,
    plainVerdict: 'Legit',
    plainExplanation: 'Routine internal maintenance notice.',
  });

  assert.equal(dA.escalate, dB.escalate);
  assert.deepEqual(dA.reasons, dB.reasons);
  assert.deepEqual(dA.triggeredRules, dB.triggeredRules);
});

test('extractConcreteIndicators identifies external domains, URLs, IPs, and hashes while excluding internal sender domains', () => {
  const internalOnly = extractConcreteIndicators(
    'From: ops@sentinelcorp.com\nSubject: Reminder\n\nInternal ticket update.',
  );
  assert.equal(internalOnly.senderDomains.length, 0);
  assert.equal(internalOnly.allConcreteIndicators.length, 0);

  const mixed = extractConcreteIndicators(
    'From: billing@evil-vendor.xyz\nSubject: Invoice\nSee https://evil-vendor.xyz/pay from 203.0.113.55 hash d41d8cd98f00b204e9800998ecf8427e',
  );
  assert.deepEqual(mixed.senderDomains, ['evil-vendor.xyz']);
  assert.ok(mixed.urls.some((u) => u.includes('evil-vendor.xyz')));
  assert.deepEqual(mixed.ips, ['203.0.113.55']);
  assert.deepEqual(mixed.fileHashes, ['d41d8cd98f00b204e9800998ecf8427e']);
  assert.equal(mixed.allConcreteIndicators.length, 4);
});

test('Stage 1 escalates on Suspicious verdict, uncertain band, det-vs-LLM conflict, or uncertain phrasing even when concrete indicator toggle is off', () => {
  const noIndicatorCfg = {
    ...DEFAULT_CASCADE_ROUTING_CONFIG,
    escalateOnConcreteIndicators: false,
  };

  // Suspicious verdict triggers Stage 2
  const susp = decideStage1Escalation({
    rawContent: 'From: it@sentinelcorp.com\n\nPlease review access.',
    plainVerdict: 'Suspicious',
    config: noIndicatorCfg,
  });
  assert.equal(susp.escalate, true);
  assert.ok(susp.triggeredRules.includes('stage1_verdict_suspicious'));

  // Uncertain phrasing triggers Stage 2
  const phr = decideStage1Escalation({
    rawContent: 'From: it@sentinelcorp.com\n\nPlease review access.',
    plainVerdict: 'Legit',
    plainExplanation: 'Insufficient context; cannot verify sender intent cleanly.',
    config: noIndicatorCfg,
  });
  assert.equal(phr.escalate, true);
  assert.ok(phr.triggeredRules.includes('stage1_explanation_uncertain'));

  // Clear Legit internal message stays at Stage 1
  const cleanS1 = decideStage1Escalation({
    rawContent: 'From: it@sentinelcorp.com\n\nQuarterly all-hands calendar invite confirmed.',
    plainVerdict: 'Legit',
    plainExplanation: 'Benign internal calendar notice with no anomalies.',
    config: noIndicatorCfg,
  });
  assert.equal(cleanS1.escalate, false);
});

test('Stage 2 escalates only on Suspicious verdict or conflicting tool evidence', () => {
  // 1. Single Agent Suspicious -> Escalates
  const s2Susp = decideStage2Escalation({
    singleVerdict: 'Suspicious',
    singleTrace: makeTraceWithTools('A1', [
      { toolName: 'check_url_reputation', toolResult: { verdict: 'unknown' } },
    ]),
  });
  assert.equal(s2Susp.escalate, true);
  assert.ok(s2Susp.triggeredRules.includes('stage2_verdict_suspicious'));

  // 2. Single Agent Legit vs Malicious TI -> Conflict Escalates
  const s2ConflictMal = decideStage2Escalation({
    singleVerdict: 'Legit',
    singleTrace: makeTraceWithTools('A2', [
      { toolName: 'lookup_threat_intel', toolResult: { verdict: 'malicious', hit: true } },
    ]),
  });
  assert.equal(s2ConflictMal.escalate, true);
  assert.ok(s2ConflictMal.triggeredRules.includes('stage2_conflict_ti_url_malicious_vs_legit'));

  // 3. Single Agent Phishing vs Clean/Allowlisted tools + KB hits -> Conflict Escalates
  const s2ConflictBenign = decideStage2Escalation({
    singleVerdict: 'Phishing',
    singleTrace: makeTraceWithTools('A3', [
      { toolName: 'check_url_reputation', toolResult: { verdict: 'benign', reputation: 'clean' } },
      {
        toolName: 'search_knowledge_base',
        toolResult: {
          hits: [
            {
              documentName: 'Allowlist.md',
              text: 'Approved vendor allowlist exception expected traffic',
              rerankScore: 0.72,
            },
          ],
        },
      },
    ]),
  });
  assert.equal(s2ConflictBenign.escalate, true);
  assert.ok(s2ConflictBenign.triggeredRules.includes('stage2_conflict_benign_tools_vs_phishing'));

  // 4. Clean agreement: Single Agent Legit + Benign tools -> Stops at Stage 2
  const s2Clean = decideStage2Escalation({
    singleVerdict: 'Legit',
    singleTrace: makeTraceWithTools('A4', [
      { toolName: 'lookup_threat_intel', toolResult: { verdict: 'benign', hit: false } },
      { toolName: 'check_url_reputation', toolResult: { reputation: 'clean' } },
    ]),
  });
  assert.equal(s2Clean.escalate, false);
  assert.equal(s2Clean.toolConflictDetected, false);
});

test('runCascadeOfflineReplay computes cumulative cost/latency, marks missing required stages NOT AVAILABLE, and includes disclosure', () => {
  const aS1 = makeAlert({
    id: 'CAS-1',
    groundTruth: 'false_positive',
    rawContent: 'From: ops@sentinelcorp.com\n\nAll-hands agenda approved.',
  });
  const aS2 = makeAlert({
    id: 'CAS-2',
    groundTruth: 'true_positive',
    rawContent: 'From: alert@phish-domain.example\nVisit https://phish-domain.example/login',
  });
  const aS3 = makeAlert({
    id: 'CAS-3',
    groundTruth: 'true_positive',
    rawContent: 'From: ext@partner.example\nCheck https://partner.example/auth',
  });
  const aMissing = makeAlert({
    id: 'CAS-4',
    groundTruth: 'false_positive',
    rawContent: 'From: hr@external-hr.example\nOpen https://external-hr.example/doc',
  });

  const fastPathCfg = {
    ...DEFAULT_CASCADE_ROUTING_CONFIG,
    escalateOnConcreteIndicators: false,
  };

  // CAS-1 stays S1 (Legit, clean internal)
  // CAS-2 goes S1(Suspicious) -> S2(Phishing with malicious TI) -> stops at S2
  // CAS-3 goes S1(Suspicious) -> S2(Suspicious) -> S3(Phishing)
  // CAS-4 goes S1(Suspicious) -> S2(Suspicious) -> Stage 3 MISSING -> NOT AVAILABLE
  const s1Map = new Map<string, NormalizedSavedStageRecord>([
    ['CAS-1', makeStageRec(aS1, 'Legit', { latencyMs: 500, finalAttemptLatencyMs: 500, inputTokens: 300, outputTokens: 80 })],
    ['CAS-2', makeStageRec(aS2, 'Suspicious', { latencyMs: 500, finalAttemptLatencyMs: 500, inputTokens: 300, outputTokens: 80 })],
    ['CAS-3', makeStageRec(aS3, 'Suspicious', { latencyMs: 500, finalAttemptLatencyMs: 500, inputTokens: 300, outputTokens: 80 })],
    ['CAS-4', makeStageRec(aMissing, 'Suspicious', { latencyMs: 500, finalAttemptLatencyMs: 500, inputTokens: 300, outputTokens: 80 })],
  ]);

  const s2Map = new Map<string, NormalizedSavedStageRecord>([
    ['CAS-1', makeStageRec(aS1, 'Legit', { latencyMs: 1100, finalAttemptLatencyMs: 1100, inputTokens: 900, outputTokens: 200 })],
    [
      'CAS-2',
      makeStageRec(aS2, 'Phishing', {
        latencyMs: 1200,
        finalAttemptLatencyMs: 1200,
        inputTokens: 1000,
        outputTokens: 200,
        trace: makeTraceWithTools('CAS-2', [
          { toolName: 'lookup_threat_intel', toolResult: { verdict: 'malicious' } },
        ]),
      }),
    ],
    ['CAS-3', makeStageRec(aS3, 'Suspicious', { latencyMs: 1200, finalAttemptLatencyMs: 1200, inputTokens: 1000, outputTokens: 200 })],
    ['CAS-4', makeStageRec(aMissing, 'Suspicious', { latencyMs: 1200, finalAttemptLatencyMs: 1200, inputTokens: 1000, outputTokens: 200 })],
  ]);

  const s3Map = new Map<string, NormalizedSavedStageRecord>([
    ['CAS-3', makeStageRec(aS3, 'Phishing', { latencyMs: 3000, finalAttemptLatencyMs: 2500, inputTokens: 3000, outputTokens: 500 })],
    // CAS-4 omitted intentionally -> must trigger NOT AVAILABLE
  ]);

  const report = runCascadeOfflineReplay({
    cohortId: 'synthetic_unit',
    cohortLabel: 'Synthetic Unit Cohort',
    alerts: [aS1, aS2, aS3, aMissing],
    stage1ByAlertId: s1Map,
    stage2ByAlertId: s2Map,
    stage3ByAlertId: s3Map,
    config: fastPathCfg,
    singlePromptVersion: 'v2.3-hardened-soc',
    multiPromptVersion: 'v2.2-hardened-soc',
    pricingScenario: 'verified',
  });

  assert.equal(report.liveGeminiCalls, 0);
  assert.equal(report.optimisticThresholdsDisclosure, CASCADE_OPTIMISTIC_DISCLOSURE);
  assert.equal(report.stageSummary.evaluatedCount, 3);
  assert.equal(report.stageSummary.notAvailableCount, 1);
  assert.deepEqual(report.stageSummary.excludedNotAvailableAlertIds, ['CAS-4']);
  assert.equal(report.stageSummary.stage1Count, 1);
  assert.equal(report.stageSummary.stage2Count, 1);
  assert.equal(report.stageSummary.stage3Count, 1);

  // Verify cumulative latency for CAS-3 (S1 500 + S2 1200 + S3 3000 = 4700ms; excl 500+1200+2500=4200ms)
  const logCas3 = report.routingLog.find((r) => r.alertId === 'CAS-3');
  assert.ok(logCas3);
  assert.equal(logCas3.cumulativeLatencyMs, 4700);
  assert.equal(logCas3.cumulativeLatencyExclRetriesMs, 4200);
  assert.equal(logCas3.cumulativeInputTokens, 4300);
  assert.equal(logCas3.cumulativeOutputTokens, 780);

  // Verify Cascade comparison row accuracy (3/3 = 100%)
  const casRow = report.comparisonRows.find((r) => r.configKey === 'cascade');
  assert.ok(casRow);
  assert.equal(casRow.evaluatedCount, 3);
  assert.equal(casRow.strict?.correctCount, 3);
  assert.equal(casRow.suspiciousAsPositive?.correctCount, 3);

  // Verify Research Notes Markdown includes Cascade disclosure, stage share, and excluded ID
  const notes = generateResearchNotesMarkdown({
    evalRuns: [report.cascadeEvalRun],
    traces: [],
    pricingScenario: 'verified',
  });
  assert.ok(notes.includes('Cascade Stage Escalation'));
  assert.ok(notes.includes('CAS-4'));
  assert.ok(notes.includes('in-sample and optimistic'));
});

test('Offline replay against real saved eval_exports checkpoints works with zero live calls on context_23 and hard_28', () => {
  const ctxReport = runSavedExportsCascadeReplay({
    cohortId: 'context_23',
    singlePromptVersion: 'v2.3-hardened-soc',
    config: DEFAULT_CASCADE_ROUTING_CONFIG,
    pricingScenario: 'verified',
  });

  assert.equal(ctxReport.liveGeminiCalls, 0);
  assert.equal(ctxReport.stageSummary.totalCohortCount, 23);
  assert.equal(ctxReport.stageSummary.evaluatedCount, 23);
  assert.equal(ctxReport.stageSummary.notAvailableCount, 0);
  assert.ok(ctxReport.leakExclusionDisclosure?.includes('CTX-2021'));
  assert.equal(
    Math.round(
      ctxReport.stageSummary.stage1SharePct +
        ctxReport.stageSummary.stage2SharePct +
        ctxReport.stageSummary.stage3SharePct,
    ),
    100,
  );

  // Hard 28: Single Agent v2.3 returned Suspicious on 3 alerts, so Escalating S2->S3 produces NOT AVAILABLE for those IDs!
  const hardReport = runSavedExportsCascadeReplay({
    cohortId: 'hard_28',
    singlePromptVersion: 'v2.3-hardened-soc',
    config: DEFAULT_CASCADE_ROUTING_CONFIG,
    pricingScenario: 'verified',
  });

  assert.equal(hardReport.liveGeminiCalls, 0);
  assert.equal(hardReport.stageSummary.totalCohortCount, 28);
  assert.ok(hardReport.stageSummary.notAvailableCount >= 3);
  assert.ok(hardReport.stageSummary.excludedNotAvailableAlertIds.includes('ALT-1039'));
  assert.ok(hardReport.stageSummary.excludedNotAvailableAlertIds.includes('ALT-1041'));
  assert.ok(hardReport.stageSummary.excludedNotAvailableAlertIds.includes('ALT-1043'));
  assert.equal(
    hardReport.stageSummary.evaluatedCount + hardReport.stageSummary.notAvailableCount,
    28,
  );

  // Multi-Agent row must indicate 0/not_run on Hard 28
  const multiRow = hardReport.comparisonRows.find((r) => r.configKey === 'multi_agent');
  assert.ok(multiRow);
  assert.equal(multiRow.status, 'not_run');
});
