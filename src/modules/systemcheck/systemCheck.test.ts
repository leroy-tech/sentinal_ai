import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  classifyGeminiErrorMessage,
  executeWithModelFallback,
  withRetry,
} from '../../../server/geminiClient';
import { applyFreeTierEvalBounds } from '../../../server/evaluationService';
import {
  GEMINI_MODELS,
  GEMINI_RATE_LIMITS,
  getFallbackModelFor,
  resolveApiModelId,
} from '../../config/geminiModels';
import { computeDashboardMetrics, createInitialWorkspaceState } from '../../core/stateStore';
import { TraceRecorder } from '../../core/tracing';
import { generateSampleAlerts } from '../alerts/sampleAlertGenerator';
import { applyRuleTriageBatch } from '../alerts/triageEngine';
import { scoreRisk } from '../analyzer/deterministicAnalyzer';
import { SAMPLE_EMAIL_PRESETS } from '../analyzer/sampleEmails';
import { extractGemini429Details, formatRetryDelayDisplay } from '../../utils/geminiQuota';
import {
  auditEvaluationCheckResult,
  diagnoseAgentsRagCheck,
  estimateTotalSuiteLiveCalls,
  SYSTEM_CHECK_QUOTA_META,
} from './systemCheckRunner';
import type { EvalRunResult, ExecutionTrace } from '../../types/sentinel';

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

test('Central Gemini config defaults to free-tier models, rate limits, and alias resolution', () => {
  assert.equal(GEMINI_MODELS.generation, 'gemini-4-hydrogen');
  assert.equal(GEMINI_MODELS.lite, 'gemini-3.5-flash-lite');
  assert.equal(GEMINI_MODELS.fallbackGeneration, 'gemini-3.5-flash-lite');
  assert.equal(GEMINI_MODELS.embedding, 'gemini-embedding-2');
  assert.equal(GEMINI_RATE_LIMITS.defaultConcurrency, 2);
  assert.ok(GEMINI_RATE_LIMITS.defaultCallDelayMs >= 200);
  assert.ok(
    GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts >= 10 &&
      GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts <= 20,
  );
  assert.equal(resolveApiModelId(GEMINI_MODELS.hybridMode), GEMINI_MODELS.generation);
  assert.equal(getFallbackModelFor(GEMINI_MODELS.generation), GEMINI_MODELS.fallbackGeneration);
  assert.equal(getFallbackModelFor(GEMINI_MODELS.lite), null);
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

test('executeWithModelFallback falls back to fallbackGeneration on 403/404 errors and records exact error', async () => {
  const seenModels: string[] = [];
  const outcome = await executeWithModelFallback({
    requestedModel: GEMINI_MODELS.generation,
    run: async (activeModel) => {
      seenModels.push(activeModel);
      if (activeModel === GEMINI_MODELS.generation) {
        throw new Error('403 PERMISSION_DENIED: Model requires billing enabled');
      }
      return { verdict: 'Phishing' };
    },
  });

  assert.deepEqual(seenModels, [GEMINI_MODELS.generation, GEMINI_MODELS.fallbackGeneration]);
  assert.equal(outcome.requestedModel, GEMINI_MODELS.generation);
  assert.equal(outcome.actualModel, GEMINI_MODELS.fallbackGeneration);
  assert.equal(outcome.usedFallbackModel, true);
  assert.ok(outcome.fallbackError?.includes('403 PERMISSION_DENIED'));
  assert.deepEqual(outcome.result, { verdict: 'Phishing' });

  // Missing / invalid key errors should NOT silently fall back
  await assert.rejects(
    () =>
      executeWithModelFallback({
        requestedModel: GEMINI_MODELS.generation,
        run: async () => {
          throw new Error('403 PERMISSION_DENIED: API_KEY_INVALID');
        },
      }),
    /API_KEY_INVALID/,
  );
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
      failuresByMode: {
        wrong_tool: 0,
        looping_agent: 0,
        timeout: 0,
        malformed_output: 0,
        contradictory_agents: 0,
        hallucinated_evidence: 0,
      },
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

