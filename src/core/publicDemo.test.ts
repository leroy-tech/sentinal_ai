import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';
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
    delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT;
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

  it('temporary budget override is env-only, date-scoped in PT, ignored after expiration, and respects real env precedence', () => {
    const prevBudget = process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
    const prevDate = process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT;
    const tempEnvFile = path.join(
      os.tmpdir(),
      `sentinel-dotenv-test-${Date.now()}-${Math.random().toString(36).slice(2)}.env`,
    );

    try {
      // Deployed demo: neither variable is set -> defaults cleanly to 300
      delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
      delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT;
      assert.equal(getGlobalDailyCallBudget(Date.UTC(2026, 11, 16, 6, 0, 0)), 300);

      // Date-scoped override active only on matching Pacific date (2026-12-15 PT)
      process.env.SENTINEL_GLOBAL_DAILY_BUDGET = '400';
      process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT = '2026-12-15';
      const duringTargetPtDayMs = Date.UTC(2026, 11, 16, 6, 0, 0); // 2026-12-15T22:00:00-08:00
      const afterTargetPtDayMs = Date.UTC(2026, 11, 16, 8, 1, 0); // 2026-12-16T00:01:00-08:00
      assert.equal(getGlobalDailyCallBudget(duringTargetPtDayMs), 400);
      assert.equal(getGlobalDailyCallBudget(afterTargetPtDayMs), DEFAULT_GLOBAL_DAILY_BUDGET);

      // Malformed date scope falls back to default 300
      process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT = 'invalid-date';
      assert.equal(getGlobalDailyCallBudget(duringTargetPtDayMs), DEFAULT_GLOBAL_DAILY_BUDGET);

      // Default dotenv.config() behavior (as used by `import 'dotenv/config'` in server.ts):
      // 1) Local run picks up .env when real env vars are unset
      fs.writeFileSync(
        tempEnvFile,
        'SENTINEL_GLOBAL_DAILY_BUDGET=400\nSENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT=2026-12-15\n',
        'utf8',
      );
      delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
      delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT;
      dotenv.config({ path: tempEnvFile, quiet: true });
      assert.equal(process.env.SENTINEL_GLOBAL_DAILY_BUDGET, '400');
      assert.equal(process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT, '2026-12-15');
      assert.equal(getGlobalDailyCallBudget(duringTargetPtDayMs), 400);

      // 2) Real env vars take precedence over .env when already set
      process.env.SENTINEL_GLOBAL_DAILY_BUDGET = '250';
      delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT;
      dotenv.config({ path: tempEnvFile, quiet: true });
      assert.equal(process.env.SENTINEL_GLOBAL_DAILY_BUDGET, '250');
      assert.equal(process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT, '2026-12-15');
      assert.equal(getGlobalDailyCallBudget(duringTargetPtDayMs), 250);

      // Verify .gitignore ignores .env and .sentinel-quota-state.json while keeping .env.example
      const gitignore = fs.readFileSync(path.resolve(process.cwd(), '.gitignore'), 'utf8');
      assert.match(gitignore, /^\.env\*$/m);
      assert.match(gitignore, /^!\.env\.example$/m);
      assert.match(gitignore, /^\.sentinel-quota-state\.json$/m);
    } finally {
      if (prevBudget === undefined) delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET;
      else process.env.SENTINEL_GLOBAL_DAILY_BUDGET = prevBudget;
      if (prevDate === undefined) delete process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT;
      else process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT = prevDate;
      try {
        if (fs.existsSync(tempEnvFile)) fs.unlinkSync(tempEnvFile);
      } catch {
        // Ignore temp file cleanup failure
      }
    }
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

  it('Demo workspace separates exact Recorded demo eval_exports from Illustrative sample fixtures', () => {
    const demo = createRecordedDemoWorkspaceState();
    assert.equal(demo.appMode, 'demo');
    assert.ok(demo.alerts.length >= 64);
    assert.ok(demo.cases.length >= 3);
    assert.ok(demo.traces.length >= 2);
    assert.ok(demo.knowledgeDocs.length >= 3);
    assert.equal(demo.ragBenchmarkRuns.length, 1);
    assert.equal(demo.evalRuns.length, 7);
    assert.equal(demo.securityTestRuns.length, 4);

    // Non-export workspace items must be explicitly tagged as Illustrative sample
    assert.equal(demo.alerts.every((a) => !a.isRecordedDemo && a.isIllustrativeSample === true), true);
    assert.equal(demo.cases.every((c) => !c.isRecordedDemo && c.isIllustrativeSample === true), true);
    assert.equal(demo.traces.every((t) => !t.isRecordedDemo && t.isIllustrativeSample === true), true);
    assert.equal(
      demo.knowledgeDocs.every((d) => !d.isRecordedDemo && d.isIllustrativeSample === true),
      true,
    );
    assert.equal(demo.ragBenchmarkRuns[0].isRecordedDemo, false);
    assert.equal(demo.ragBenchmarkRuns[0].isIllustrativeSample, true);

    // Exported Eval & Security Lab runs must be Recorded demo data (not Illustrative sample)
    assert.equal(
      demo.evalRuns.every((r) => r.isRecordedDemo === true && r.isIllustrativeSample === false),
      true,
    );
    assert.equal(
      demo.securityTestRuns.every(
        (r) => r.isRecordedDemo === true && r.isIllustrativeSample === false,
      ),
      true,
    );

    // Bit-for-bit verification against saved eval_exports JSON files
    type ExportMetrics = {
      accuracy: number;
      f1: number;
      totalCostUsd: number;
      avgLatencyMs: number;
      consistencyEscalations?: number;
    };
    const evalBaseline = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), 'eval_exports/sentinelai_eval_results.json'), 'utf8'),
    ) as { runs: Array<{ id: string; metrics: ExportMetrics }> };
    const v23Summary = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), 'eval_exports/phase3_single_v23_summary.json'), 'utf8'),
    ) as { combinedEvalRun: { id: string; metrics: ExportMetrics } };
    const multiSummary = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), 'eval_exports/phase1_multi_v22_summary.json'), 'utf8'),
    ) as {
      evalRun: { id: string; metrics: ExportMetrics };
      agreementCounts: Record<string, number>;
    };
    const secFindings = JSON.parse(
      fs.readFileSync(
        path.resolve(process.cwd(), 'eval_exports/sentinelai-security-findings-2026-12-16.json'),
        'utf8',
      ),
    ) as { runs: Array<{ id: string; passedCount: number; totalTests: number; passRate: number }> };

    const byId = new Map(demo.evalRuns.map((r) => [r.id, r]));
    for (const srcRun of evalBaseline.runs) {
      const loaded = byId.get(srcRun.id);
      assert.ok(loaded, `Missing saved eval run ${srcRun.id}`);
      assert.equal(loaded.metrics.accuracy, srcRun.metrics.accuracy);
      assert.equal(loaded.metrics.f1, srcRun.metrics.f1);
      assert.equal(loaded.metrics.totalCostUsd, srcRun.metrics.totalCostUsd);
      assert.equal(loaded.metrics.avgLatencyMs, srcRun.metrics.avgLatencyMs);
    }

    const v23All = byId.get('eval_phase3_single_v23_all51');
    assert.ok(v23All);
    assert.equal(v23All.metrics.accuracy, v23Summary.combinedEvalRun.metrics.accuracy);
    assert.equal(v23All.metrics.f1, v23Summary.combinedEvalRun.metrics.f1);
    assert.equal(v23All.metrics.totalCostUsd, v23Summary.combinedEvalRun.metrics.totalCostUsd);
    assert.equal(v23All.metrics.avgLatencyMs, v23Summary.combinedEvalRun.metrics.avgLatencyMs);

    const multiRun = byId.get('eval_phase1_multi_v22_ctx23');
    assert.ok(multiRun);
    assert.equal(multiRun.metrics.accuracy, multiSummary.evalRun.metrics.accuracy);
    assert.equal(multiRun.metrics.f1, multiSummary.evalRun.metrics.f1);
    assert.equal(multiRun.metrics.totalCostUsd, multiSummary.evalRun.metrics.totalCostUsd);
    assert.equal(multiRun.metrics.avgLatencyMs, multiSummary.evalRun.metrics.avgLatencyMs);
    assert.equal(
      multiRun.metrics.consistencyEscalations,
      multiSummary.evalRun.metrics.consistencyEscalations,
    );
    assert.deepEqual(multiRun.agreementCounts, multiSummary.agreementCounts);

    const secById = new Map(demo.securityTestRuns.map((r) => [r.id, r]));
    for (const srcSec of secFindings.runs) {
      const loaded = secById.get(srcSec.id);
      assert.ok(loaded, `Missing saved security run ${srcSec.id}`);
      assert.equal(loaded.passedCount, srcSec.passedCount);
      assert.equal(loaded.totalTests, srcSec.totalTests);
      assert.equal(loaded.passRate, srcSec.passRate);
    }
  });

  it('portfolioExporter generates combined Markdown and JSON bundles with accurate provenance separation', () => {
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
    assert.equal(bundle.provenance.hasIllustrativeSampleResults, true);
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
    assert.ok(md.includes('Illustrative sample'));
    assert.ok(md.includes('All Saved Evaluation Runs'));
    assert.ok(md.includes('`escalated_disagreement`=13'));
  });
});
