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
