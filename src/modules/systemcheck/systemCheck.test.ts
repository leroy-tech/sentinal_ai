import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { GoogleGenAI } from '@google/genai';
import {
  assertServerModelNotExhausted,
  classifyGeminiErrorMessage,
  clearServerQuotaExhaustionForTests,
  embedTexts,
  executeWithModelFallback,
  generateFunctionCallingTurn,
  generateStructuredJson,
  getGeminiQuotaTelemetry,
  getServerExhaustedModels,
  isFallbackEligibleModelError,
  isRetryableError,
  markServerModelExhaustedIfDaily429,
  reloadServerQuotaStateFromDisk,
  setGeminiClientForTests,
  syncServerModelUsedCalls,
  Type,
  withRetry,
} from '../../../server/geminiClient';
import { applyFreeTierEvalBounds, scoreOutputsWithJudge } from '../../../server/evaluationService';
import {
  ALLOWED_GENERATION_MODELS,
  DEFAULT_GENERATION_MODEL,
  DEFAULT_PRICING_SCENARIO,
  FLASH_LITE_PRICING_SCENARIOS,
  GEMINI_MODEL_PRICING,
  GEMINI_MODELS,
  GEMINI_RATE_LIMITS,
  HIGH_ACCURACY_GENERATION_MODEL,
  OUTPUT_TOKEN_RECORDING_AUDIT,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getFallbackModelFor,
  getModelPricingConfig,
  isAllowedGenerationModel,
  isHighAccuracyModel,
  resolveApiModelId,
  validateEnvGenerationModel,
} from '../../config/geminiModels';
import { computeDashboardMetrics, createInitialWorkspaceState } from '../../core/stateStore';
import { TraceRecorder } from '../../core/tracing';
import { generateSampleAlerts } from '../alerts/sampleAlertGenerator';
import { applyRuleTriageBatch } from '../alerts/triageEngine';
import { scoreRisk } from '../analyzer/deterministicAnalyzer';
import { SAMPLE_EMAIL_PRESETS } from '../analyzer/sampleEmails';
import {
  computeRemainingBudget,
  createModelExhaustionRecord,
  estimateEvaluationLiveCalls,
  estimateSecurityLabLiveCalls,
  extractGemini429Details,
  findBlockingModelExhaustion,
  formatDailyExhaustedMessage,
  formatRetryDelayDisplay,
  getModelQuotaSummary,
  getPacificDateKey,
  isDailyQuota429,
  shouldWarnOver80Percent,
} from '../../utils/geminiQuota';
import {
  auditEvaluationCheckResult,
  diagnoseAgentsRagCheck,
  estimateTotalSuiteLiveCalls,
  SYSTEM_CHECK_QUOTA_META,
} from './systemCheckRunner';
import { createEmptyFailureRecord } from '../evaluation/evalMetrics';
import type { EvalRunResult, ExecutionTrace } from '../../types/sentinel';

const TEST_QUOTA_FILE = path.join(os.tmpdir(), `sentinelai-quota-test-${process.pid}.json`);
process.env.SENTINEL_QUOTA_STATE_FILE = TEST_QUOTA_FILE;

test.after(() => {
  setGeminiClientForTests(null);
  try {
    if (fs.existsSync(TEST_QUOTA_FILE)) {
      fs.unlinkSync(TEST_QUOTA_FILE);
    }
  } catch {
    // Ignore temp file cleanup errors
  }
});

test('Analyzer flags paypa1.com lookalike, scores phishing high, and keeps benign newsletter low', () => {
  const phish = scoreRisk(SAMPLE_EMAIL_PRESETS[0].rawContent);
  const newsletter = scoreRisk(SAMPLE_EMAIL_PRESETS[4].rawContent);
  const lookalike = scoreRisk(`From: Support <billing@paypa1.com>
Subject: Immediate Verification
Login at https://paypa1.com/verify`);

  assert.ok(phish.riskScore >= 60, `Expected high score for phishing, got ${phish.riskScore}`);
  assert.ok(phish.signals.length >= 3);
  assert.ok(newsletter.riskScore < 25, `Expected low score for newsletter, got ${newsletter.riskScore}`);
  assert.ok(
    lookalike.signals.some(
      (s) =>
        s.category === 'domain_lookalike' ||
        s.label.toLowerCase().includes('lookalike') ||
        s.evidence.toLowerCase().includes('paypa1'),
    ),
    'Expected lookalike domain signal for paypa1.com',
  );
});

test('Alert Queue sample generator and rule triage split into all 3 dispositions', () => {
  const sample = generateSampleAlerts(100);
  const triaged = applyRuleTriageBatch(sample);
  const autoClosed = triaged.updatedAlerts.filter((a) => a.triageDisposition === 'auto_closed').length;
  const escalated = triaged.updatedAlerts.filter((a) => a.triageDisposition === 'escalated').length;
  const fullInv = triaged.updatedAlerts.filter((a) => a.triageDisposition === 'full_investigation').length;

  assert.equal(sample.length, 100);
  assert.ok(autoClosed > 0);
  assert.ok(escalated > 0);
  assert.ok(fullInv > 0);
});

test('Dashboard metrics compute avgLatencyMs exclusively from agent/eval traces', () => {
  const ws = createInitialWorkspaceState();
  const recorder = new TraceRecorder();

  const ragTrace = recorder.createTrace({ label: 'RAG Query: micros0ft' });
  const ragSpan = recorder.startSpan({
    traceId: ragTrace.id,
    kind: 'tool',
    name: 'search_knowledge_base',
  });
  recorder.finishSpan(ragSpan.id, { status: 'ok' });
  const finishedRag = recorder.finishTrace(ragTrace.id, 'ok');
  finishedRag.totalDurationMs = 1;

  const agentTrace = recorder.createTrace({ label: 'Multi-Agent Investigation: CASE-1' });
  const agentSpan = recorder.startSpan({
    traceId: agentTrace.id,
    kind: 'agent',
    agent: 'detection',
    name: 'Detection',
  });
  recorder.finishSpan(agentSpan.id, { status: 'ok', inputTokens: 1000, outputTokens: 500 });
  const finishedAgent = recorder.finishTrace(agentTrace.id, 'ok');
  finishedAgent.totalDurationMs = 4200;

  ws.traces = [finishedRag, finishedAgent];
  const metrics = computeDashboardMetrics(ws);
  assert.equal(metrics.avgLatencyMs, 4200);
});

test('classifyGeminiErrorMessage handles missing key, auth error, and 429 rate-limit cleanly', () => {
  const missing = classifyGeminiErrorMessage(
    new Error('GEMINI_API_KEY is not configured in server environment secrets.'),
  );
  assert.equal(missing.kind, 'missing_key');
  assert.ok(missing.userMessage.includes('Settings > Secrets'));

  const invalid = classifyGeminiErrorMessage(new Error('403 PERMISSION_DENIED: API_KEY_INVALID'));
  assert.equal(invalid.kind, 'auth_invalid');

  const rateLimit = classifyGeminiErrorMessage(
    new Error(
      '429 RESOURCE_EXHAUSTED: You exceeded your current quota, please check your plan and billing details. retryDelay: "35s"',
    ),
  );
  assert.equal(rateLimit.kind, 'rate_limit');
  assert.ok(rateLimit.userMessage.toLowerCase().includes('rate limit'));
});

test('Evaluation judge prompt is blind to groundTruth and avoids fabricated 3.5 fallback', () => {
  const evalServicePath = path.resolve(process.cwd(), 'server/evaluationService.ts');
  const content = fs.readFileSync(evalServicePath, 'utf-8');
  const judgeStart = content.indexOf('async function scoreOutputsWithJudge');
  assert.ok(judgeStart !== -1, 'scoreOutputsWithJudge function must exist');
  const judgeSection = content.slice(judgeStart, judgeStart + 2500);

  assert.equal(judgeSection.includes('item.alert.groundTruth'), false);
  assert.equal(judgeSection.includes('evidenceSupport: 3.5'), false);
});

test('Central Gemini config defaults to gemini-3.5-flash-lite, strict allowlist validation, and zero auto-fallback', () => {
  assert.equal(DEFAULT_GENERATION_MODEL, 'gemini-3.5-flash-lite');
  assert.equal(HIGH_ACCURACY_GENERATION_MODEL, 'gemini-4-hydrogen');
  assert.equal(GEMINI_MODELS.generation, 'gemini-3.5-flash-lite');
  assert.equal(GEMINI_MODELS.lite, 'gemini-3.5-flash-lite');
  assert.equal(GEMINI_MODELS.highAccuracy, 'gemini-4-hydrogen');
  assert.equal(GEMINI_MODELS.embedding, 'gemini-embedding-2');
  assert.deepEqual(ALLOWED_GENERATION_MODELS, ['gemini-3.5-flash-lite', 'gemini-4-hydrogen']);
  assert.equal(isAllowedGenerationModel('gemini-3.5-flash-lite'), true);
  assert.equal(isAllowedGenerationModel('gemini-4-hydrogen'), true);
  assert.equal(isAllowedGenerationModel('gemini-nonexistent'), false);
  assert.equal(isHighAccuracyModel('gemini-4-hydrogen'), true);
  assert.equal(isHighAccuracyModel('gemini-3.5-flash-lite'), false);

  assert.equal(validateEnvGenerationModel(undefined), 'gemini-3.5-flash-lite');
  assert.equal(validateEnvGenerationModel('  '), 'gemini-3.5-flash-lite');
  assert.equal(validateEnvGenerationModel('gemini-3.5-flash-lite'), 'gemini-3.5-flash-lite');
  assert.equal(validateEnvGenerationModel('gemini-4-hydrogen'), 'gemini-4-hydrogen');
  assert.throws(() => validateEnvGenerationModel('gemini-2.5-pro'), /Invalid GEMINI_MODEL/);

  assert.equal(DEFAULT_PRICING_SCENARIO, 'verified');
  assert.equal(
    GEMINI_MODEL_PRICING['gemini-3.5-flash-lite'].status,
    "verified from Google's pricing page",
  );
  assert.equal(GEMINI_MODEL_PRICING['gemini-3.5-flash-lite'].inputCostPerMillion, 0.30);
  assert.equal(GEMINI_MODEL_PRICING['gemini-3.5-flash-lite'].outputCostPerMillion, 2.50);
  assert.equal(GEMINI_MODEL_PRICING['gemini-3.5-flash-lite'].lastVerified, '2026-12-16');
  assert.equal(FLASH_LITE_PRICING_SCENARIOS.previous_assumption.inputCostPerMillion, 0.15);
  assert.equal(FLASH_LITE_PRICING_SCENARIOS.previous_assumption.outputCostPerMillion, 0.60);
  assert.equal(
    FLASH_LITE_PRICING_SCENARIOS.previous_assumption.scenarioLabel,
    'previous assumption',
  );
  assert.equal(
    getModelPricingConfig('gemini-3.5-flash-lite', 'previous_assumption').outputCostPerMillion,
    0.60,
  );
  assert.equal(
    getModelPricingConfig('gemini-3.5-flash-lite (Recorded Demo)').status,
    "verified from Google's pricing page",
  );
  assert.equal(
    getModelPricingConfig('gemini-3.5-flash-lite (Recorded Demo)', 'previous_assumption').outputCostPerMillion,
    0.60,
  );
  assert.equal(OUTPUT_TOKEN_RECORDING_AUDIT.thinkingTokensRecorded, false);
  assert.equal(
    OUTPUT_TOKEN_RECORDING_AUDIT.lowerBoundLabel,
    THINKING_TOKENS_LOWER_BOUND_LABEL,
  );
  assert.equal(GEMINI_MODEL_PRICING['gemini-4-hydrogen'].status, 'unverified');
  assert.equal(GEMINI_MODEL_PRICING['gemini-4-hydrogen'].lastVerified, 'unverified');

  assert.equal(GEMINI_RATE_LIMITS.defaultConcurrency, 2);
  assert.ok(GEMINI_RATE_LIMITS.defaultCallDelayMs >= 200);
  assert.ok(
    GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts >= 10 &&
      GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts <= 20,
  );
  assert.equal(resolveApiModelId('hybrid-flash-lite'), GEMINI_MODELS.generation);
  assert.equal(getFallbackModelFor(GEMINI_MODELS.generation), null);
  assert.equal(getFallbackModelFor(GEMINI_MODELS.highAccuracy), null);
});

test('withRetry applies exponential backoff on 429 rate-limit errors and skips retry on 403 permission errors', async () => {
  const delays: number[] = [];
  let attempts = 0;

  const res = await withRetry(
    async () => {
      attempts += 1;
      if (attempts < 3) {
        throw new Error(
          '429 RESOURCE_EXHAUSTED: You exceeded your current quota, please check your plan and billing details.',
        );
      }
      return 'ok';
    },
    3,
    100,
    async (ms) => {
      delays.push(ms);
    },
  );

  assert.equal(res, 'ok');
  assert.equal(attempts, 3);
  assert.equal(delays.length, 2);
  assert.ok(delays[0] >= 100, `Expected first backoff >= 100ms, got ${delays[0]}`);
  assert.ok(delays[1] >= 200, `Expected exponential second backoff >= 200ms, got ${delays[1]}`);

  let permAttempts = 0;
  await assert.rejects(
    () =>
      withRetry(
        async () => {
          permAttempts += 1;
          throw new Error('403 PERMISSION_DENIED: Billing required for requested model');
        },
        3,
        100,
        async () => {},
      ),
    /PERMISSION_DENIED/,
  );
  assert.equal(permAttempts, 1);
});

test('executeWithModelFallback never switches to or from gemini-4-hydrogen automatically', async () => {
  const seenModels: string[] = [];
  await assert.rejects(
    () =>
      executeWithModelFallback({
        requestedModel: GEMINI_MODELS.highAccuracy,
        run: async (activeModel) => {
          seenModels.push(activeModel);
          throw new Error('403 PERMISSION_DENIED: Model requires billing enabled');
        },
      }),
    /PERMISSION_DENIED/,
  );

  assert.deepEqual(seenModels, [GEMINI_MODELS.highAccuracy]);

  const seenDefault: string[] = [];
  const okOutcome = await executeWithModelFallback({
    requestedModel: GEMINI_MODELS.generation,
    run: async (activeModel) => {
      seenDefault.push(activeModel);
      return { verdict: 'Phishing' };
    },
  });
  assert.deepEqual(seenDefault, [GEMINI_MODELS.generation]);
  assert.equal(okOutcome.requestedModel, GEMINI_MODELS.generation);
  assert.equal(okOutcome.actualModel, GEMINI_MODELS.generation);
  assert.equal(okOutcome.usedFallbackModel, false);
  assert.deepEqual(okOutcome.result, { verdict: 'Phishing' });
});

test('applyFreeTierEvalBounds clamps alerts, repeats, concurrency, and enforces call pacing delay', () => {
  const sampleAlerts = generateSampleAlerts(40);
  const bounded = applyFreeTierEvalBounds({
    alerts: sampleAlerts,
    freeTierMode: true,
    concurrency: 4,
    repeatCount: 3,
    callDelayMs: 0,
  });

  assert.equal(bounded.freeTierMode, true);
  assert.equal(bounded.alerts.length, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts);
  assert.equal(bounded.concurrency, GEMINI_RATE_LIMITS.freeTierConcurrency);
  assert.equal(bounded.repeatCount, GEMINI_RATE_LIMITS.freeTierMaxRepeats);
  assert.equal(bounded.callDelayMs, GEMINI_RATE_LIMITS.freeTierCallDelayMs);

  const unbounded = applyFreeTierEvalBounds({
    alerts: sampleAlerts.slice(0, 20),
    freeTierMode: false,
    concurrency: 3,
    repeatCount: 2,
    callDelayMs: 250,
  });

  assert.equal(unbounded.freeTierMode, false);
  assert.equal(unbounded.alerts.length, 20);
  assert.equal(unbounded.concurrency, 3);
  assert.equal(unbounded.repeatCount, 2);
  assert.equal(unbounded.callDelayMs, 250);
});

test('extractGemini429Details parses Google 429 model, quotaId, limit, and retryDelay', () => {
  const rawGoogle429 =
    'got status: 429 Too Many Requests. {"error":{"code":429,"message":"You exceeded your current quota.\\n* Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_requests, limit: 500, model: gemini-4-hydrogen\\nPlease retry in 22h49m34.1s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"quotaMetric":"generativelanguage.googleapis.com/generate_content_free_tier_requests","quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier","quotaDimensions":{"location":"global","model":"gemini-4-hydrogen"},"quotaValue":"500"}]},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"82174s"}]}}';

  const parsed = extractGemini429Details(rawGoogle429);
  assert.ok(parsed);
  assert.equal(parsed.model, 'gemini-4-hydrogen');
  assert.equal(parsed.quotaName, 'GenerateRequestsPerDayPerProjectPerModel-FreeTier');
  assert.equal(parsed.quotaLimit, '500');
  assert.equal(parsed.retryDelay, '82174s');
  assert.equal(parsed.retryDelaySeconds, 82174);
  assert.ok(formatRetryDelayDisplay(parsed.retryDelay, parsed.retryDelaySeconds).includes('22h'));
  assert.equal(extractGemini429Details('HTTP 500: Internal Server Error'), null);
});

test('Check #5 audit marks DEGRADED (never PASS) when any config uses fallback or deterministic recovery', () => {
  const makeRun = (
    arch: 'plain_llm' | 'single_agent' | 'multi_agent',
    overrides: Partial<EvalRunResult> = {},
  ): EvalRunResult => ({
    id: `run_${arch}`,
    config: {
      id: `cfg_${arch}`,
      name: arch,
      architecture: arch,
      model: 'gemini-4-hydrogen',
      concurrency: 1,
      repeatCount: 1,
      inputCostPerMillion: 0.1,
      outputCostPerMillion: 0.4,
    },
    startedAt: '2026-01-01T00:00:00.000Z',
    finishedAt: '2026-01-01T00:00:02.000Z',
    wallTimeMs: 1850,
    alertCount: 2,
    totalAttemptedCount: 2,
    cleanCount: 2,
    contaminatedCount: 0,
    fallbackModelCount: 0,
    deterministicFallbackCount: 0,
    executionOrigin: 'live_gemini',
    requestedModel: 'gemini-4-hydrogen',
    modelUsed: 'gemini-4-hydrogen',
    metrics: {
      accuracy: 1,
      precision: 1,
      recall: 1,
      f1: 1,
      confusionMatrix: { tp: 1, fp: 0, tn: 1, fn: 0 },
      consistencyRate: 1,
      p50LatencyMs: 900,
      p95LatencyMs: 1200,
      avgLatencyMs: 950,
      totalInputTokens: 500,
      totalOutputTokens: 200,
      totalCostUsd: 0.001,
      throughputPerMin: 60,
      failuresByMode: createEmptyFailureRecord(),
    },
    falsePositives: [],
    falseNegatives: [],
    traceIds: [`tr_${arch}`],
    ...overrides,
  });

  const degradedAudit = auditEvaluationCheckResult({
    localOk: true,
    apiOk: true,
    runs: [
      makeRun('plain_llm', {
        cleanCount: 0,
        contaminatedCount: 2,
        deterministicFallbackCount: 2,
        executionOrigin: 'mixed_fallback',
        fallbackErrors: [
          'HTTP 429: Quota exceeded [model=gemini-4-hydrogen, quota=GenerateRequestsPerDayPerProjectPerModel-FreeTier, limit=500, retryDelay=82174s]',
        ],
      }),
      makeRun('single_agent'),
      makeRun('multi_agent'),
    ],
    traces: [],
    notesMd: '## 2. Baseline & Ablation Comparison (Clean Non-Contaminated Runs)',
    pinnedModel: 'gemini-4-hydrogen',
  });

  assert.equal(degradedAudit.status, 'degraded');
  assert.equal(degradedAudit.failedModel, 'gemini-4-hydrogen');
  assert.equal(degradedAudit.perConfig.length, 3);
  assert.equal(degradedAudit.perConfig[0].contaminatedAlerts, 2);
  assert.equal(degradedAudit.perConfig[0].elapsedMs, 1850);

  const cleanAudit = auditEvaluationCheckResult({
    localOk: true,
    apiOk: true,
    runs: [makeRun('plain_llm'), makeRun('single_agent'), makeRun('multi_agent')],
    traces: [],
    notesMd: '## 2. Baseline & Ablation Comparison (Clean Non-Contaminated Runs)',
    pinnedModel: 'gemini-4-hydrogen',
  });
  assert.equal(cleanAudit.status, 'pass');
});

test('Check #7 diagnosis separates prior-agent 429 quota failures (DEGRADED) from real wiring failures (FAIL)', () => {
  const quotaTrace: ExecutionTrace = {
    id: 'tr_quota',
    label: 'Quota Trace',
    startedAt: '2026-01-01T00:00:00.000Z',
    totalDurationMs: 1500,
    totalInputTokens: 0,
    totalOutputTokens: 0,
    estimatedCostUsd: 0,
    status: 'ok',
    spans: [
      {
        id: 'sp1',
        traceId: 'tr_quota',
        kind: 'llm',
        name: 'Orchestrator Plan',
        agent: 'orchestrator',
        startTimeMs: 0,
        status: 'timeout',
        inputTokens: 0,
        outputTokens: 0,
        errorMessage: '429 RESOURCE_EXHAUSTED quotaId="GenerateRequestsPerDayPerProjectPerModel-FreeTier" model="gemini-4-hydrogen" retryDelay="120s"',
      },
      {
        id: 'sp2',
        traceId: 'tr_quota',
        kind: 'llm',
        name: 'Threat Intel LLM Turn 1',
        agent: 'threat_intel',
        startTimeMs: 100,
        status: 'timeout',
        inputTokens: 0,
        outputTokens: 0,
        errorMessage: '429 RESOURCE_EXHAUSTED',
      },
    ],
    failureEvents: [
      {
        id: 'fe1',
        mode: 'timeout',
        agent: 'threat_intel',
        message: 'HTTP 429: Quota exceeded [model=gemini-4-hydrogen, quota=FreeTier, retryDelay=120s]',
        recoveredByFallback: true,
        timestamp: '2026-01-01T00:00:01.000Z',
      },
    ],
  };

  const quotaResult = diagnoseAgentsRagCheck({
    localToolSpanOk: true,
    pinnedModel: 'gemini-4-hydrogen',
    trace: quotaTrace,
  });
  assert.equal(quotaResult.status, 'degraded');
  assert.equal(quotaResult.failedModel, 'gemini-4-hydrogen');
  assert.ok(quotaResult.stages.some((s) => s.agent === 'orchestrator' && s.status === 'failed_quota'));

  const wiringBugTrace: ExecutionTrace = {
    id: 'tr_wire',
    label: 'Wiring Bug Trace',
    startedAt: '2026-01-01T00:00:00.000Z',
    totalDurationMs: 2500,
    totalInputTokens: 500,
    totalOutputTokens: 150,
    estimatedCostUsd: 0.001,
    status: 'ok',
    spans: [
      {
        id: 'w1',
        traceId: 'tr_wire',
        kind: 'llm',
        name: 'Orchestrator Plan',
        agent: 'orchestrator',
        startTimeMs: 0,
        status: 'ok',
        inputTokens: 100,
        outputTokens: 30,
      },
      {
        id: 'w2',
        traceId: 'tr_wire',
        kind: 'llm',
        name: 'Detection Turn 1',
        agent: 'detection',
        startTimeMs: 50,
        status: 'ok',
        inputTokens: 100,
        outputTokens: 40,
      },
      {
        id: 'w3',
        traceId: 'tr_wire',
        kind: 'llm',
        name: 'Investigation Turn 1',
        agent: 'investigation',
        startTimeMs: 100,
        status: 'ok',
        inputTokens: 150,
        outputTokens: 40,
      },
      {
        id: 'w4',
        traceId: 'tr_wire',
        kind: 'llm',
        name: 'Threat Intel Turn 1',
        agent: 'threat_intel',
        startTimeMs: 150,
        status: 'ok',
        inputTokens: 150,
        outputTokens: 40,
      },
    ],
  };

  const wiringResult = diagnoseAgentsRagCheck({
    localToolSpanOk: true,
    pinnedModel: 'gemini-4-hydrogen',
    trace: wiringBugTrace,
  });
  assert.equal(wiringResult.status, 'fail');
  assert.ok(wiringResult.summary.includes('wiring'));
});

test('System Check quota planner covers all 10 checks and discounts cached Check #3 trace', () => {
  assert.equal(SYSTEM_CHECK_QUOTA_META.length, 10);
  const full = estimateTotalSuiteLiveCalls(false);
  const cached = estimateTotalSuiteLiveCalls(true);
  assert.ok(full > cached);
  assert.equal(full - cached, 7);
});

test('isDailyQuota429 and createModelExhaustionRecord compute per-model exhaustion until retryDelay expires', () => {
  const daily429 =
    'got status: 429 Too Many Requests. {"error":{"code":429,"message":"You exceeded your current quota. limit: 500, model: gemini-4-hydrogen. Please retry in 2h0m0s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier","quotaValue":"500"}]},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"7200s"}]}}';
  const perMinute429 =
    '429 RESOURCE_EXHAUSTED: quotaId="GenerateRequestsPerMinutePerProjectPerModel-FreeTier" retryDelay="15s"';

  assert.equal(isDailyQuota429(daily429), true);
  assert.equal(isDailyQuota429(perMinute429), false);
  assert.equal(
    isDailyQuota429('Daily quota exhausted until about 11:59 PM. Live runs are paused.'),
    false,
  );

  const nowMs = Date.parse('2026-06-01T10:00:00.000Z');
  const details = extractGemini429Details(daily429);
  assert.ok(details);
  details.occurredAt = new Date(nowMs).toISOString();

  const rec = createModelExhaustionRecord(details, 'gemini-4-hydrogen', nowMs);
  assert.ok(rec);
  assert.equal(rec.model, 'gemini-4-hydrogen');
  assert.equal(rec.exhaustedUntilMs, nowMs + 7200 * 1000);

  const map = { [rec.model]: rec };
  // Model itself is blocked during window, while unrelated model is not blocked
  assert.ok(findBlockingModelExhaustion(['gemini-4-hydrogen'], map, nowMs + 60_000));
  assert.equal(findBlockingModelExhaustion(['gemini-3.5-flash-lite'], map, nowMs + 60_000), null);
  // Once window expires, model is unblocked
  assert.equal(findBlockingModelExhaustion(['gemini-4-hydrogen'], map, rec.exhaustedUntilMs), null);

  const msg = formatDailyExhaustedMessage(rec.exhaustedUntilMs);
  assert.match(msg, /^Daily quota exhausted until about .+\. Live runs are paused\.$/);
});

test('shouldWarnOver80Percent and live call estimators flag runs >80% of remaining budget', () => {
  assert.equal(shouldWarnOver80Percent(80, 100), false);
  assert.equal(shouldWarnOver80Percent(81, 100), true);
  assert.equal(shouldWarnOver80Percent(5, 0), true);
  assert.equal(shouldWarnOver80Percent(0, 0), false);

  const eval3WayDefaultOff = estimateEvaluationLiveCalls({
    alertCount: 10,
    architectures: ['plain_llm', 'single_agent', 'multi_agent'],
    repeatCount: 1,
  });
  // Opt-in judge defaults OFF: 10*1 + 10*2 + 10*6 = 90 calls
  assert.equal(eval3WayDefaultOff, 90);

  const eval3WayWithJudge = estimateEvaluationLiveCalls({
    alertCount: 10,
    architectures: ['plain_llm', 'single_agent', 'multi_agent'],
    repeatCount: 1,
    enableJudge: true,
    judgeSampleSize: 10,
  });
  // 90 + 3*min(10,10) judge = 120 calls
  assert.equal(eval3WayWithJudge, 120);

  assert.equal(
    estimateSecurityLabLiveCalls({ action: 'live16', executionMode: 'live_gemini' }),
    64,
  );
  assert.equal(
    estimateSecurityLabLiveCalls({
      action: 'suite',
      payloadCount: 16,
      executionMode: 'deterministic_controls',
    }),
    0,
  );
});

test('server quota guard marks daily-quota 429 per model and blocks SDK execution without retry/fallback', () => {
  clearServerQuotaExhaustionForTests();
  const baseMs = Date.parse('2026-06-01T12:00:00.000Z');
  const errStr =
    '429 RESOURCE_EXHAUSTED quotaId="GenerateRequestsPerDayPerProjectPerModel-FreeTier" model="gemini-4-hydrogen" retryDelay="3600s"';

  const rec = markServerModelExhaustedIfDaily429(errStr, 'gemini-4-hydrogen', baseMs);
  assert.ok(rec);
  assert.equal(Object.keys(getServerExhaustedModels(baseMs)).length, 1);

  let thrown: unknown = null;
  try {
    assertServerModelNotExhausted('gemini-4-hydrogen', baseMs + 5000);
  } catch (err) {
    thrown = err;
  }
  assert.ok(thrown instanceof Error);
  assert.match(thrown.message, /^Daily quota exhausted until about .+\. Live runs are paused\.$/);
  assert.equal(isRetryableError(thrown), false);
  assert.equal(isFallbackEligibleModelError(thrown), false);

  // Unexhausted lite model stays callable
  assert.doesNotThrow(() => assertServerModelNotExhausted('gemini-3.5-flash-lite', baseMs + 5000));
  clearServerQuotaExhaustionForTests();
});

test('getPacificDateKey resets strictly at midnight Pacific Time (America/Los_Angeles)', () => {
  // 2026-06-02T06:59:59Z is 2026-06-01 23:59:59 PDT (UTC-7)
  const beforeMidnightPt = Date.parse('2026-06-02T06:59:59.000Z');
  // 2026-06-02T07:00:01Z is 2026-06-02 00:00:01 PDT (UTC-7)
  const afterMidnightPt = Date.parse('2026-06-02T07:00:01.000Z');

  assert.equal(getPacificDateKey(beforeMidnightPt), '2026-06-01');
  assert.equal(getPacificDateKey(afterMidnightPt), '2026-06-02');
});

test('server quota snaps count to 500 on daily-quota 429, never returns remaining > 0, persists across reloads, and resets on PT day rollover', () => {
  const beforeMidnightPt = Date.parse('2026-06-02T06:55:00.000Z');
  const afterMidnightPt = Date.parse('2026-06-02T07:05:00.000Z');
  clearServerQuotaExhaustionForTests(beforeMidnightPt);

  const errStr =
    'got status: 429 Too Many Requests. {"error":{"code":429,"message":"Quota exceeded, limit: 500, model: gemini-4-hydrogen. Please retry in 15m0s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier","quotaValue":"500"}]},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"900s"}]}}';

  const rec = markServerModelExhaustedIfDaily429(errStr, 'gemini-4-hydrogen', beforeMidnightPt);
  assert.ok(rec);

  // Simulated server restart reloads disk state intact
  const reloaded = reloadServerQuotaStateFromDisk(beforeMidnightPt + 1000);
  assert.equal(reloaded.countsByModel?.['gemini-4-hydrogen'], 500);
  assert.equal(reloaded.limitsByModel?.['gemini-4-hydrogen'], 500);

  // Even if user raised local dailyBudget to 1000, remaining stays 0 while exhausted
  const summary = getModelQuotaSummary('gemini-4-hydrogen', {
    dailyBudget: 1000,
    countsByModel: reloaded.countsByModel ?? {},
    limitsByModel: reloaded.limitsByModel ?? {},
    exhaustedModels: reloaded.exhaustedModels ?? {},
    nowMs: beforeMidnightPt + 1000,
  });
  assert.equal(summary.usedToday, 500);
  assert.equal(summary.remaining, 0);
  assert.equal(computeRemainingBudget(1000, 29, true), 0);

  // Next Pacific calendar day resets per-model counts cleanly
  const rolledOver = getGeminiQuotaTelemetry(afterMidnightPt);
  assert.equal(rolledOver.datePt, '2026-06-02');
  assert.equal(rolledOver.countsByModel?.['gemini-4-hydrogen'] ?? 0, 0);

  clearServerQuotaExhaustionForTests();
});

test('SDK wrappers count every HTTP attempt (retries, embeddings, failed calls) per model on disk with no auto-fallback', async () => {
  clearServerQuotaExhaustionForTests();
  let highAccuracyCalls = 0;
  let defaultCalls = 0;
  let embedCalls = 0;

  const mockAi = {
    models: {
      generateContent: async (params: { model: string }) => {
        if (params.model === GEMINI_MODELS.highAccuracy) {
          highAccuracyCalls += 1;
          if (highAccuracyCalls === 1) {
            throw new Error('503 UNAVAILABLE: transient upstream');
          }
          throw new Error('403 PERMISSION_DENIED: Billing required for opt-in model');
        }
        defaultCalls += 1;
        return {
          text: JSON.stringify({ status: 'ok' }),
          usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 },
        };
      },
      embedContent: async () => {
        embedCalls += 1;
        throw new Error('500 Internal Server Error');
      },
    },
  } as unknown as GoogleGenAI;

  setGeminiClientForTests(mockAi);
  try {
    // High-accuracy opt-in model fails cleanly without switching to gemini-3.5-flash-lite
    await assert.rejects(
      () =>
        generateStructuredJson<{ status: string }>({
          model: GEMINI_MODELS.highAccuracy,
          prompt: 'test',
          responseSchema: {
            type: Type.OBJECT,
            properties: { status: { type: Type.STRING } },
            required: ['status'],
          },
          maxRetries: 1,
        }),
      /PERMISSION_DENIED/,
    );

    const res = await generateStructuredJson<{ status: string }>({
      model: GEMINI_MODELS.generation,
      prompt: 'test-default',
      responseSchema: {
        type: Type.OBJECT,
        properties: { status: { type: Type.STRING } },
        required: ['status'],
      },
      maxRetries: 0,
    });
    assert.equal(res.usedFallbackModel, false);
    assert.equal(res.model, GEMINI_MODELS.generation);

    await assert.rejects(() => embedTexts(['hello'], GEMINI_MODELS.embedding, 5000, 0));

    // Reload from disk to prove HTTP attempt counts persisted per model
    const telemetry = reloadServerQuotaStateFromDisk();
    assert.equal(highAccuracyCalls, 2); // 1 initial 503 + 1 retry -> 403, zero automatic fallback calls
    assert.equal(defaultCalls, 1); // explicit call on gemini-3.5-flash-lite
    assert.equal(embedCalls, 1); // 1 failed embed attempt
    assert.equal(telemetry.countsByModel?.[GEMINI_MODELS.highAccuracy], 2);
    assert.equal(telemetry.countsByModel?.[GEMINI_MODELS.generation], 1);
    assert.equal(telemetry.countsByModel?.[GEMINI_MODELS.embedding], 1);
    assert.equal(telemetry.liveCallsAttempted, 4);

    // Manual sync updates per-model count and persists on disk
    syncServerModelUsedCalls(GEMINI_MODELS.generation, 412);
    const afterSync = reloadServerQuotaStateFromDisk();
    assert.equal(afterSync.countsByModel?.[GEMINI_MODELS.generation], 412);
  } finally {
    setGeminiClientForTests(null);
    clearServerQuotaExhaustionForTests();
  }
});

test('generateFunctionCallingTurn blocks exhausted models and global daily budget without calling SDK', async () => {
  clearServerQuotaExhaustionForTests();
  let sdkCalled = 0;
  const mockAi = {
    models: {
      generateContent: async () => {
        sdkCalled += 1;
        return { text: 'ok', usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1 } };
      },
    },
  } as unknown as GoogleGenAI;

  setGeminiClientForTests(mockAi);
  try {
    markServerModelExhaustedIfDaily429(
      `429 RESOURCE_EXHAUSTED quotaId="GenerateRequestsPerDayPerProjectPerModel-FreeTier" model="${GEMINI_MODELS.generation}" retryDelay="3600s"`,
      GEMINI_MODELS.generation,
    );

    await assert.rejects(
      () =>
        generateFunctionCallingTurn({
          model: GEMINI_MODELS.generation,
          contents: [{ role: 'user', parts: [{ text: 'hello' }] }],
          functionDeclarations: [],
        }),
      (err: unknown) =>
        err instanceof Error &&
        /Daily quota exhausted until about .+\. Live runs are paused\./.test(err.message),
    );
    assert.equal(sdkCalled, 0);

    // Also enforce SENTINEL_GLOBAL_DAILY_BUDGET
    clearServerQuotaExhaustionForTests();
    process.env.SENTINEL_GLOBAL_DAILY_BUDGET = '1';
    await generateFunctionCallingTurn({
      model: GEMINI_MODELS.lite,
      contents: [{ role: 'user', parts: [{ text: 'first' }] }],
      functionDeclarations: [],
    });
    assert.equal(sdkCalled, 1);

    await assert.rejects(
      () =>
        generateFunctionCallingTurn({
          model: GEMINI_MODELS.lite,
          contents: [{ role: 'user', parts: [{ text: 'second' }] }],
          functionDeclarations: [],
        }),
      (err: unknown) =>
        err instanceof Error && /Global daily demo budget reached \(1\/1/i.test(err.message),
    );
    assert.equal(sdkCalled, 1);
  } finally {
    delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
    setGeminiClientForTests(null);
    clearServerQuotaExhaustionForTests();
  }
});

test('JUDGE: scoreOutputsWithJudge samples cleanly across all chunks (skipping contaminated) with configurable n', async () => {
  clearServerQuotaExhaustionForTests();
  const judgedAlertIds: string[] = [];
  const mockAi = {
    models: {
      generateContent: async (params: { contents?: unknown }) => {
        const promptText = JSON.stringify(params.contents ?? '');
        const match = promptText.match(/Alert (ALT-J-\d+)/);
        if (match) judgedAlertIds.push(match[1]);
        return {
          text: JSON.stringify({ evidenceSupport: 4, completeness: 4, clarity: 5 }),
          usageMetadata: { promptTokenCount: 120, candidatesTokenCount: 30 },
        };
      },
    },
  } as unknown as GoogleGenAI;

  setGeminiClientForTests(mockAi);
  try {
    const emptyEntities = {
      senders: [],
      replyTo: [],
      urls: [],
      domains: [],
      ips: [],
      users: [],
      fileHashes: [],
      attachments: [],
    };
    const items = Array.from({ length: 20 }, (_, i) => ({
      alert: {
        id: `ALT-J-${i}`,
        timestamp: '2026-12-01T00:00:00Z',
        source: 'Email Gateway',
        type: 'email' as const,
        severity: 'Medium' as const,
        entities: emptyEntities,
        triageDisposition: 'pending' as const,
        title: `Alert ALT-J-${i}`,
        rawContent: `Body for Alert ALT-J-${i}`,
        groundTruth: i % 2 === 0 ? ('true_positive' as const) : ('false_positive' as const),
        category: 'credential_phishing' as const,
        difficulty: 'medium' as const,
      },
      verdict: 'Phishing' as const,
      explanation: `Explanation for ALT-J-${i}`,
      // Mark first 5 alerts (chunk 0) contaminated so judge MUST exclude them and pull across remaining chunks
      contaminated: i < 5,
    }));

    const res = await scoreOutputsWithJudge({
      outcomes: items,
      temperature: 0,
      callDelayMs: 0,
      sampleSize: 10,
    });
    assert.ok(res.scores);
    assert.equal(res.sampleCount, 10);
    assert.equal(res.judgeInputTokens, 1200);
    assert.equal(res.judgeOutputTokens, 300);
    assert.ok(res.judgeCostUsd > 0);
    // Must never pick contaminated alerts ALT-J-0..4, and must reach into later chunks (e.g. ALT-J-19)
    assert.equal(
      judgedAlertIds.some((id) => ['ALT-J-0', 'ALT-J-1', 'ALT-J-2', 'ALT-J-3', 'ALT-J-4'].includes(id)),
      false,
    );
    assert.ok(judgedAlertIds.includes('ALT-J-19'));
  } finally {
    setGeminiClientForTests(null);
    clearServerQuotaExhaustionForTests();
  }
});





