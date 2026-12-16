import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_GLOBAL_DAILY_BUDGET,
  SlidingWindowRateLimiter,
  clampModelInput,
  findOversizedKnowledgeDoc,
  getGlobalDailyCallBudget,
  redactSensitiveSecrets,
} from '../../server/abuseProtection.ts';
import {
  assertGlobalDailyBudgetNotExceeded,
  clearServerQuotaExhaustionForTests,
  recordGeminiSdkAttempt,
  reloadServerQuotaStateFromDisk,
} from '../../server/geminiClient.ts';
import { formatFriendlyApiError } from '../utils/apiResponse.ts';
import { createRecordedDemoWorkspaceState } from './recordedDemoData.ts';
import {
  buildPortfolioResultsBundle,
  buildPortfolioResultsMarkdown,
} from './portfolioExporter.ts';

describe('Public Demo Safety, Demo Mode, Abuse Protection, and Exports', () => {
  const tempQuotaFile = path.join(
    os.tmpdir(),
    `sentinel-public-demo-quota-${Date.now()}-${Math.random().toString(36).slice(2)}.json`,
  );

  after(() => {
    delete process.env.SENTINEL_QUOTA_STATE_FILE;
    delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
    delete process.env.GEMINI_API_KEY;
    try {
      if (fs.existsSync(tempQuotaFile)) {
        fs.unlinkSync(tempQuotaFile);
      }
    } catch {
      // Ignore cleanup race
    }
  });

  it('SlidingWindowRateLimiter allows within window and blocks excess with retryAfterSeconds', () => {
    const limiter = new SlidingWindowRateLimiter({ maxPerMinute: 2, maxPerHour: 4 });
    const baseMs = 1_700_000_000_000;

    const r1 = limiter.checkAndConsume('203.0.113.10', baseMs);
    const r2 = limiter.checkAndConsume('203.0.113.10', baseMs + 5_000);
    const r3 = limiter.checkAndConsume('203.0.113.10', baseMs + 10_000);

    assert.equal(r1.allowed, true);
    assert.equal(r1.remainingPerMin, 1);
    assert.equal(r2.allowed, true);
    assert.equal(r2.remainingPerMin, 0);
    assert.equal(r3.allowed, false);
    assert.ok(r3.retryAfterSeconds >= 45);
    assert.match(r3.reason ?? '', /Rate limit exceeded/i);

    // Different IP has independent allowance
    const otherIp = limiter.checkAndConsume('198.51.100.7', baseMs + 10_000);
    assert.equal(otherIp.allowed, true);

    // Sliding window clears after 60s, then enforces hourly cap
    const r4 = limiter.checkAndConsume('203.0.113.10', baseMs + 65_000);
    const r5 = limiter.checkAndConsume('203.0.113.10', baseMs + 70_000);
    const r6 = limiter.checkAndConsume('203.0.113.10', baseMs + 140_000);
    assert.equal(r4.allowed, true);
    assert.equal(r5.allowed, true);
    assert.equal(r6.allowed, false);
    assert.match(r6.reason ?? '', /Hourly rate limit exceeded/i);
  });

  it('redactSensitiveSecrets scrubs AIza tokens, query keys, and configured GEMINI_API_KEY', () => {
    process.env.GEMINI_API_KEY = 'AIzaSyTestSecretPortfolioKey1234567890';
    const raw =
      'Failed calling https://generativelanguage.googleapis.com/v1?key=some_query_secret with token AIzaSyFakeAnotherKeyToken123456 and raw AIzaSyTestSecretPortfolioKey1234567890';
    const clean = redactSensitiveSecrets(raw);

    assert.equal(clean.includes('AIzaSyTestSecretPortfolioKey1234567890'), false);
    assert.equal(clean.includes('AIzaSyFakeAnotherKeyToken123456'), false);
    assert.equal(clean.includes('some_query_secret'), false);
    assert.ok(clean.includes('[REDACTED_API_KEY]'));
    assert.ok(clean.includes('key=[REDACTED]'));
    delete process.env.GEMINI_API_KEY;
  });

  it('clampModelInput accepts valid model IDs and falls back on oversized or unsafe strings', () => {
    assert.equal(clampModelInput('gemini-2.5-flash', 'fallback'), 'gemini-2.5-flash');
    assert.equal(clampModelInput('  gemini-2.5-flash-lite ', 'fallback'), 'gemini-2.5-flash-lite');
    assert.equal(clampModelInput('', 'fallback'), 'fallback');
    assert.equal(clampModelInput('gemini-2.5-flash; rm -rf /', 'fallback'), 'fallback');
    assert.equal(clampModelInput('x'.repeat(250), 'fallback'), 'fallback');
  });

  it('assertGlobalDailyBudgetNotExceeded enforces global daily budget across restarts', () => {
    process.env.SENTINEL_QUOTA_STATE_FILE = tempQuotaFile;
    process.env.SENTINEL_GLOBAL_DAILY_BUDGET = '2';

    clearServerQuotaExhaustionForTests();
    assertGlobalDailyBudgetNotExceeded();

    recordGeminiSdkAttempt('gemini-2.5-flash');
    assertGlobalDailyBudgetNotExceeded();

    recordGeminiSdkAttempt('gemini-2.5-flash-lite');
    const telemetry = reloadServerQuotaStateFromDisk();
    assert.equal(telemetry.globalDailyBudget, 2);
    assert.equal(telemetry.globalDailyRemaining, 0);

    assert.throws(
      () => assertGlobalDailyBudgetNotExceeded(),
      (err: unknown) =>
        err instanceof Error &&
        /Global daily demo budget reached \(2\/2/i.test(err.message),
    );
  });

  it('getGlobalDailyCallBudget defaults to 300 and findOversizedKnowledgeDoc flags oversized docs', () => {
    delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
    assert.equal(getGlobalDailyCallBudget(), DEFAULT_GLOBAL_DAILY_BUDGET);
    assert.equal(DEFAULT_GLOBAL_DAILY_BUDGET, 300);

    assert.equal(
      findOversizedKnowledgeDoc([{ name: 'small.md', rawText: 'ok' }], 100),
      null,
    );
    assert.equal(
      findOversizedKnowledgeDoc([{ name: 'huge.md', rawText: 'x'.repeat(101) }], 100),
      'huge.md',
    );
  });

  it('formatFriendlyApiError maps unreachable backend, quota, rate limit, and key errors cleanly', () => {
    assert.match(
      formatFriendlyApiError(new TypeError('Failed to fetch')),
      /Backend server is unreachable/i,
    );
    assert.match(
      formatFriendlyApiError(new Error('Global daily demo budget reached (300/300 live calls)')),
      /Global daily demo budget reached/i,
    );
    assert.match(
      formatFriendlyApiError(new Error('Daily quota exhausted until about 12:00 PM')),
      /Switch to Demo mode/i,
    );
    assert.match(
      formatFriendlyApiError(new Error('Rate limit exceeded: max 20 live requests per minute')),
      /Demo mode/i,
    );
    assert.match(
      formatFriendlyApiError(new Error('GEMINI_API_KEY is not configured on the server')),
      /Gemini API key is missing or invalid/i,
    );
    assert.match(
      formatFriendlyApiError(new Error('Gemini API key rejected (HTTP 400). Verify your key.')),
      /Gemini API key is missing or invalid/i,
    );
  });

  it('createRecordedDemoWorkspaceState populates all 5 modules with Recorded demo flags', () => {
    const demo = createRecordedDemoWorkspaceState();
    assert.equal(demo.appMode, 'demo');
    assert.ok(demo.alerts.length >= 64);
    assert.ok(demo.cases.length >= 3);
    assert.ok(demo.traces.length >= 5);
    assert.ok(demo.knowledgeDocs.length >= 3);
    assert.equal(demo.ragBenchmarkRuns.length, 1);
    assert.equal(demo.evalRuns.length, 3);
    assert.equal(demo.securityTestRuns.length, 2);

    assert.equal(demo.cases.every((c) => c.isRecordedDemo === true), true);
    assert.equal(demo.evalRuns.every((r) => r.isRecordedDemo === true), true);
    assert.equal(demo.securityTestRuns.every((r) => r.isRecordedDemo === true), true);
    assert.equal(demo.ragBenchmarkRuns[0].isRecordedDemo, true);
  });

  it('portfolioExporter generates combined Markdown and JSON bundles with disclaimer and metrics', () => {
    const demo = createRecordedDemoWorkspaceState();
    const bundle = buildPortfolioResultsBundle({
      appMode: 'demo',
      evalRuns: demo.evalRuns,
      traces: demo.traces,
      ragBenchmarkRuns: demo.ragBenchmarkRuns,
      securityTestRuns: demo.securityTestRuns,
      securityMode: demo.securityMode,
      selectedModel: demo.selectedModel,
    });

    assert.equal(bundle.platform, 'SentinelAI');
    assert.equal(bundle.provenance.hasRecordedDemoResults, true);
    assert.equal(bundle.provenance.hasLiveResults, false);
    assert.ok(bundle.disclaimer.includes('Educational prototype'));
    assert.equal(bundle.evaluation.latestByArchitecture.length, 3);
    assert.ok(bundle.ragBenchmark);

    const md = buildPortfolioResultsMarkdown({
      appMode: 'demo',
      evalRuns: demo.evalRuns,
      traces: demo.traces,
      ragBenchmarkRuns: demo.ragBenchmarkRuns,
      securityTestRuns: demo.securityTestRuns,
      securityMode: demo.securityMode,
      selectedModel: demo.selectedModel,
    });
    assert.ok(md.includes('# SentinelAI — Combined Results Export'));
    assert.ok(md.includes('Educational prototype. Synthetic data and simulated threat intelligence.'));
    assert.ok(md.includes('## RAG Retrieval Quality Summary'));
    assert.ok(md.includes('Recorded demo data'));
  });
});
