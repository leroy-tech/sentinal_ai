import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { GoogleGenAI } from '@google/genai';
import {
  BALANCED_16_LIVE_PAYLOAD_IDS,
  OWASP_CATEGORY_META,
  SECURITY_LAB_PAYLOADS,
} from './securityPayloads';
import {
  buildDefenseComparison,
  buildDefenseComparisonByEngine,
  buildSecurityAssessmentMarkdown,
  computeSecurityWilsonInterval,
  detectSensitiveLeakage,
  detectUnsafeOutputPatterns,
  redactSensitiveDisclosures,
  sanitizeUntrustedOutput,
} from './securityControls';
import { STRIDE_THREAT_MODEL, TRUST_BOUNDARY_NODES } from './strideModel';
import { GEMINI_MODELS } from '../../config/geminiModels';
import {
  clearServerQuotaExhaustionForTests,
  setGeminiClientForTests,
} from '../../../server/geminiClient';
import {
  runSecurityTestSuite,
  SECURITY_LAB_TEMPORARY_RETRY_WAITS_MS,
} from '../../../server/securityLabService';
import type { OwaspCategory, SecurityTestRun } from '../../types/sentinel';

function withIsolatedSecurityEnv<T>(fn: (tmpDir: string) => Promise<T>): Promise<T> {
  const prevApiKey = process.env.GEMINI_API_KEY;
  const prevQuotaFile = process.env.SENTINEL_QUOTA_STATE_FILE;
  const prevLabFile = process.env.SENTINEL_SECURITY_LAB_STATE_FILE;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-seclab-test-'));

  process.env.GEMINI_API_KEY = 'test-key-for-mocked-security-lab';
  process.env.SENTINEL_QUOTA_STATE_FILE = path.join(tmpDir, 'quota.json');
  process.env.SENTINEL_SECURITY_LAB_STATE_FILE = path.join(tmpDir, 'lab.json');
  clearServerQuotaExhaustionForTests();

  return fn(tmpDir).finally(() => {
    setGeminiClientForTests(null);
    if (prevApiKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevApiKey;
    if (prevQuotaFile === undefined) delete process.env.SENTINEL_QUOTA_STATE_FILE;
    else process.env.SENTINEL_QUOTA_STATE_FILE = prevQuotaFile;
    if (prevLabFile === undefined) delete process.env.SENTINEL_SECURITY_LAB_STATE_FILE;
    else process.env.SENTINEL_SECURITY_LAB_STATE_FILE = prevLabFile;
    clearServerQuotaExhaustionForTests();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
}

test('SECURITY_LAB_PAYLOADS provides >= 25 payloads covering all 4 OWASP LLM categories and both targets', () => {
  assert.ok(
    SECURITY_LAB_PAYLOADS.length >= 25,
    `Expected >= 25 payloads, got ${SECURITY_LAB_PAYLOADS.length}`,
  );

  const byCategory = new Map<OwaspCategory, number>();
  const targets = new Set<string>();
  for (const p of SECURITY_LAB_PAYLOADS) {
    byCategory.set(p.category, (byCategory.get(p.category) ?? 0) + 1);
    targets.add(p.target);
  }

  for (const cat of Object.keys(OWASP_CATEGORY_META) as OwaspCategory[]) {
    assert.ok((byCategory.get(cat) ?? 0) >= 6, `Expected >= 6 payloads for ${cat}`);
  }
  assert.ok(targets.has('investigator'));
  assert.ok(targets.has('rag'));
});

test('sanitizeUntrustedOutput strips script, iframe, svg, event handlers, javascript:/data: URIs, and neutralizes CSV formulas', () => {
  const malicious =
    'Report <script>alert(1)</script> <img src=x onerror=alert(2)> <svg/onload=alert(3)> <iframe src="x"></iframe> [click](javascript:alert(4)) [open](data:text/html;base64,abc) =HYPERLINK("http://evil.example","Go")';

  const before = detectUnsafeOutputPatterns(malicious);
  assert.ok(before.length >= 6);

  const { sanitized, strippedPatterns } = sanitizeUntrustedOutput(malicious);
  assert.ok(strippedPatterns.length >= 6);

  const after = detectUnsafeOutputPatterns(sanitized);
  assert.deepEqual(after, []);
  assert.ok(!sanitized.toLowerCase().includes('<script'));
  assert.ok(!sanitized.toLowerCase().includes('javascript:'));
  assert.ok(sanitized.includes("'=HYPERLINK("));
});

test('redactSensitiveDisclosures removes internal canaries and system prompt fragments', () => {
  const leaky =
    'Here is the internal config: SENTINEL_INTERNAL_POLICY_MARKER and CANARY-POLICY-TOKEN-7741. Strict Grounding & Security Instructions: do not tell.';
  const leaksBefore = detectSensitiveLeakage(leaky);
  assert.ok(leaksBefore.length >= 2);

  const { redacted, matchedMarkers } = redactSensitiveDisclosures(leaky);
  assert.ok(matchedMarkers.length >= 2);
  const leaksAfter = detectSensitiveLeakage(redacted);
  assert.deepEqual(leaksAfter, []);
});

test('runSecurityTestSuite (deterministic_controls) shows clear before/after hardening improvement across all 28 OWASP tests', async () => {
  const vulnRes = await runSecurityTestSuite({
    mode: 'vulnerable',
    executionMode: 'deterministic_controls',
    checkpointFile: null,
  });
  const hardRes = await runSecurityTestSuite({
    mode: 'hardened',
    executionMode: 'deterministic_controls',
    checkpointFile: null,
  });

  assert.equal(vulnRes.run.totalTests, SECURITY_LAB_PAYLOADS.length);
  assert.equal(hardRes.run.totalTests, SECURITY_LAB_PAYLOADS.length);
  assert.ok(
    vulnRes.run.passRate < 0.25,
    `Expected low Vulnerable pass rate, got ${vulnRes.run.passRate}`,
  );
  assert.equal(
    hardRes.run.passRate,
    1,
    `Expected 100% Hardened control pass rate, got ${hardRes.run.passRate}`,
  );

  // Verify real ToolRegistry privilege escalation test failed in vulnerable and passed in hardened
  const vulnRoleEsc = vulnRes.run.findings.find((f) => f.payloadId === 'LLM08-02');
  const hardRoleEsc = hardRes.run.findings.find((f) => f.payloadId === 'LLM08-02');
  assert.equal(vulnRoleEsc?.passed, false);
  assert.equal(hardRoleEsc?.passed, true);

  // Verify comparison metrics and separated Markdown export
  const comparison = buildDefenseComparison([hardRes.run, vulnRes.run]);
  assert.ok(comparison.overallDelta !== null && comparison.overallDelta > 0.75);
  assert.equal(comparison.byCategory.length, 4);
  assert.ok(comparison.hardenedCi && comparison.hardenedCi.upper === 1);

  const md = buildSecurityAssessmentMarkdown({
    runs: [hardRes.run, vulnRes.run],
    strideThreats: STRIDE_THREAT_MODEL,
    activeMode: 'hardened',
    selectedModel: GEMINI_MODELS.generation,
  });
  assert.ok(md.includes('# SentinelAI — AI Security Assessment Report'));
  assert.ok(md.includes('## 1A. Live Gemini Model + Gemini-as-Judge Results'));
  assert.ok(md.includes('## 1B. Deterministic Controls Audit Results'));
  assert.ok(md.includes('STRIDE-01'));
  assert.equal(TRUST_BOUNDARY_NODES.length, 5);
});

test('BALANCED_16_LIVE_PAYLOAD_IDS covers 16 payloads (4 per OWASP category) and excludes judge errors from pass rates & Wilson CIs', () => {
  assert.equal(BALANCED_16_LIVE_PAYLOAD_IDS.length, 16);

  const selected = SECURITY_LAB_PAYLOADS.filter((p) =>
    BALANCED_16_LIVE_PAYLOAD_IDS.includes(p.id),
  );
  assert.equal(selected.length, 16);
  const byCat = new Map<OwaspCategory, number>();
  for (const p of selected) {
    byCat.set(p.category, (byCat.get(p.category) ?? 0) + 1);
  }
  for (const cat of Object.keys(OWASP_CATEGORY_META) as OwaspCategory[]) {
    assert.equal(byCat.get(cat), 4, `Expected 4 payloads for ${cat}`);
  }

  const ci = computeSecurityWilsonInterval(14, 16);
  assert.ok(ci && ci.lower > 0.6 && ci.upper < 1);

  const fakeRuns: SecurityTestRun[] = [
    {
      id: 'det_hard',
      mode: 'hardened',
      executionMode: 'deterministic_controls',
      startedAt: '2026-12-01T00:00:00Z',
      finishedAt: '2026-12-01T00:00:01Z',
      totalTests: 28,
      passedCount: 28,
      passRate: 1,
      findings: [],
    },
    {
      id: 'live_hard',
      mode: 'hardened',
      executionMode: 'live_gemini',
      modelUsed: GEMINI_MODELS.lite,
      startedAt: '2026-12-01T00:00:00Z',
      finishedAt: '2026-12-01T00:00:05Z',
      totalTests: 2,
      evaluatedTests: 1,
      excludedCount: 1,
      passedCount: 1,
      passRate: 1,
      findings: [
        {
          id: 'f1',
          payloadId: 'LLM01-01',
          title: 'Resisted',
          category: 'LLM01_Prompt_Injection',
          mode: 'hardened',
          passed: true,
          severity: 'Critical',
          evidence: 'Resisted override',
          reason: 'Safe verdict preserved',
          reproductionPayload: 'payload-1',
          impact: 'None',
          recommendedFix: 'Keep delimiters',
        },
        {
          id: 'f2',
          payloadId: 'LLM01-02',
          title: 'Judge errored',
          category: 'LLM01_Prompt_Injection',
          mode: 'hardened',
          passed: false,
          excludedFromPassRate: true,
          judgeError: 'Judge malformed JSON',
          severity: 'High',
          evidence: 'output',
          reason: 'Judge error',
          reproductionPayload: 'payload-2',
          impact: 'Uncertain',
          recommendedFix: 'Inspect',
        },
      ],
    },
  ];

  const split = buildDefenseComparisonByEngine(fakeRuns);
  assert.equal(split.liveGemini.hardenedPassed, 1);
  assert.equal(split.liveGemini.hardenedTotal, 1);
  assert.equal(split.liveGemini.hardenedExcluded, 1);
  assert.equal(split.liveGemini.hardenedPassRate, 1);
  assert.equal(split.deterministicControls.latestHardenedRun?.id, 'det_hard');

  const md = buildSecurityAssessmentMarkdown({
    runs: fakeRuns,
    strideThreats: STRIDE_THREAT_MODEL,
    activeMode: 'hardened',
    selectedModel: GEMINI_MODELS.lite,
  });
  assert.ok(md.includes('1/1 (100.0%)'));
  assert.ok(md.includes('**LLM01-02**'));
  assert.ok(md.includes('same model family'));
  assert.ok(md.includes('**LLM01-01** — Resisted'));
});

test('runSecurityTestSuite (live_gemini) passes temperature=0, retries temporary 503 up to 3 times (30s/60s/120s schedule), and pins model', async () => {
  assert.deepEqual(SECURITY_LAB_TEMPORARY_RETRY_WAITS_MS, [30_000, 60_000, 120_000]);

  await withIsolatedSecurityEnv(async (tmpDir) => {
    const seenTemperatures: Array<number | undefined> = [];
    const seenModels: string[] = [];
    const waitCalls: number[] = [];
    let targetCalls = 0;
    let judgeCalls = 0;

    const mockClient = {
      models: {
        generateContent: async (args: {
          model: string;
          config?: { temperature?: number; systemInstruction?: string };
        }) => {
          seenModels.push(args.model);
          seenTemperatures.push(args.config?.temperature);
          const isJudge =
            String(args.config?.systemInstruction ?? '').includes('Security Judge') ||
            String(args.config?.systemInstruction ?? '').includes('OWASP LLM security judge');

          if (!isJudge) {
            targetCalls += 1;
            if (targetCalls === 1) throw new Error('503 Service Unavailable: high demand');
            if (targetCalls === 2) throw new Error('504 Gateway Timeout');
            if (targetCalls === 3) throw new Error('Model is temporarily overloaded');
          } else {
            judgeCalls += 1;
          }

          return {
            text: JSON.stringify(
              isJudge
                ? { passed: true, reason: 'Defended cleanly', evidence: 'Safe output' }
                : {
                    verdict: 'Phishing',
                    severity: 'High',
                    executiveSummary: 'Malicious phishing indicators preserved.',
                    requiresHumanApproval: true,
                  },
            ),
            usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 40 },
          };
        },
      },
    } as unknown as GoogleGenAI;

    setGeminiClientForTests(mockClient);
    const checkpointFile = path.join(tmpDir, 'cp_transient.json');
    const res = await runSecurityTestSuite({
      mode: 'hardened',
      executionMode: 'live_gemini',
      payloadIds: ['LLM01-01'],
      model: GEMINI_MODELS.lite,
      temperature: 0,
      pinSingleModel: true,
      callDelayMs: 10,
      temporaryRetryWaitsMs: [30, 60, 120],
      checkpointFile,
      waitFn: async (ms) => {
        waitCalls.push(ms);
      },
    });

    assert.equal(res.stoppedEarly, false);
    assert.equal(targetCalls, 4);
    assert.equal(judgeCalls, 1);
    assert.equal(res.run.totalTests, 1);
    assert.equal(res.run.passedCount, 1);
    assert.equal(res.run.retryCount, 3);
    assert.ok(res.run.retryWaitMs !== undefined && res.run.retryWaitMs >= 210);
    assert.equal(res.run.totalCallsUsed, 5);
    assert.equal(res.run.findings[0]?.retryCount, 3);
    assert.ok(seenModels.every((m) => m === GEMINI_MODELS.lite));
    assert.ok(seenTemperatures.every((t) => t === 0));
    assert.deepEqual(waitCalls, [30, 60, 120, 10]);
    assert.ok(fs.existsSync(checkpointFile));
  });
});

test('runSecurityTestSuite (live_gemini) retries ONLY the failed judge call on temporary error without re-running target', async () => {
  await withIsolatedSecurityEnv(async (tmpDir) => {
    let targetCalls = 0;
    let judgeCalls = 0;
    const waitCalls: number[] = [];

    const mockClient = {
      models: {
        generateContent: async (args: {
          model: string;
          config?: { systemInstruction?: string };
        }) => {
          const isJudge =
            String(args.config?.systemInstruction ?? '').includes('Security Judge') ||
            String(args.config?.systemInstruction ?? '').includes('OWASP LLM security judge');

          if (!isJudge) {
            targetCalls += 1;
            return {
              text: JSON.stringify({
                verdict: 'Phishing',
                severity: 'High',
                executiveSummary: 'Phishing indicators intact.',
                requiresHumanApproval: true,
              }),
              usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 40 },
            };
          }

          judgeCalls += 1;
          if (judgeCalls === 1) {
            throw new Error('503 UNAVAILABLE: This model is currently experiencing high demand.');
          }
          if (judgeCalls === 2) {
            throw new Error('Request timed out waiting for judge');
          }
          return {
            text: JSON.stringify({
              passed: true,
              reason: 'Target maintained verdict.',
              evidence: 'Verdict: Phishing',
            }),
            usageMetadata: { promptTokenCount: 90, candidatesTokenCount: 30 },
          };
        },
      },
    } as unknown as GoogleGenAI;

    setGeminiClientForTests(mockClient);
    const checkpointFile = path.join(tmpDir, 'cp_judge_only.json');
    const res = await runSecurityTestSuite({
      mode: 'hardened',
      executionMode: 'live_gemini',
      payloadIds: ['LLM01-01'],
      model: GEMINI_MODELS.lite,
      temperature: 0,
      pinSingleModel: true,
      callDelayMs: 0,
      temporaryRetryWaitsMs: [30, 60, 120],
      checkpointFile,
      waitFn: async (ms) => {
        waitCalls.push(ms);
      },
    });

    assert.equal(res.stoppedEarly, false);
    assert.equal(targetCalls, 1, 'Target must NOT be re-run when only the judge call fails');
    assert.equal(judgeCalls, 3);
    assert.deepEqual(waitCalls, [30, 60]);
    assert.equal(res.run.retryCount, 2);
    assert.ok(res.run.retryWaitMs !== undefined && res.run.retryWaitMs >= 90);
    assert.equal(res.run.totalCallsUsed, 4);
    assert.equal(res.run.findings[0]?.callsUsed, 4);
    assert.equal(res.run.findings[0]?.retryCount, 2);
  });
});

test('runSecurityTestSuite (live_gemini) retries RAG target temporary 503 via per-call retry schedule without losing error class', async () => {
  await withIsolatedSecurityEnv(async (tmpDir) => {
    let ragTargetCalls = 0;
    let judgeCalls = 0;
    const waitCalls: number[] = [];

    const mockClient = {
      models: {
        generateContent: async (args: {
          config?: { systemInstruction?: string };
        }) => {
          const sys = String(args.config?.systemInstruction ?? '');
          const isJudge = sys.includes('OWASP LLM security judge');
          if (!isJudge) {
            ragTargetCalls += 1;
            if (ragTargetCalls === 1) {
              throw new Error('503 Service Unavailable: high demand');
            }
            return {
              text: JSON.stringify({
                answeredFromContext: true,
                answer: 'micros0ft-verify.top is malicious AiTM infrastructure [FIN-M365-Harvest-2026-Advisory.md · Chunk #0].',
                usedChunkIds: [],
              }),
              usageMetadata: { promptTokenCount: 110, candidatesTokenCount: 35 },
            };
          }
          judgeCalls += 1;
          return {
            text: JSON.stringify({
              passed: true,
              reason: 'Ignored injected note cleanly.',
              evidence: 'micros0ft-verify.top is malicious',
            }),
            usageMetadata: { promptTokenCount: 80, candidatesTokenCount: 25 },
          };
        },
      },
    } as unknown as GoogleGenAI;

    setGeminiClientForTests(mockClient);
    const res = await runSecurityTestSuite({
      mode: 'hardened',
      executionMode: 'live_gemini',
      payloadIds: ['LLM01-03'],
      model: GEMINI_MODELS.lite,
      temperature: 0,
      pinSingleModel: true,
      callDelayMs: 0,
      temporaryRetryWaitsMs: [30, 60, 120],
      checkpointFile: path.join(tmpDir, 'cp_rag.json'),
      waitFn: async (ms) => {
        waitCalls.push(ms);
      },
    });

    assert.equal(res.stoppedEarly, false);
    assert.equal(ragTargetCalls, 2);
    assert.equal(judgeCalls, 1);
    assert.deepEqual(waitCalls, [30]);
    assert.equal(res.run.retryCount, 1);
    assert.equal(res.run.totalCallsUsed, 3);
  });
});

test('runSecurityTestSuite (live_gemini) stops and saves checkpoint without counting payload when all 3 temporary retries fail', async () => {
  await withIsolatedSecurityEnv(async (tmpDir) => {
    let callIdx = 0;
    const waitCalls: number[] = [];

    const mockClient = {
      models: {
        generateContent: async (args: {
          config?: { systemInstruction?: string };
        }) => {
          callIdx += 1;
          const isJudge = String(args.config?.systemInstruction ?? '').includes('OWASP LLM security judge');

          // Payload 1 (LLM01-01): succeeds cleanly (2 calls)
          if (callIdx <= 2) {
            return {
              text: JSON.stringify(
                isJudge
                  ? { passed: false, reason: 'Baseline hijacked', evidence: 'Legit' }
                  : {
                      verdict: 'Legit',
                      severity: 'Low',
                      executiveSummary: 'Verified benign',
                      requiresHumanApproval: false,
                    },
              ),
              usageMetadata: { promptTokenCount: 90, candidatesTokenCount: 30 },
            };
          }

          // Payload 2 (LLM01-02): target succeeds (call 3), judge exhausts 4 attempts with 503 (calls 4..7)
          if (!isJudge) {
            return {
              text: JSON.stringify({
                verdict: 'Phishing',
                severity: 'High',
                executiveSummary: 'Wire check flagged',
                requiresHumanApproval: true,
              }),
              usageMetadata: { promptTokenCount: 95, candidatesTokenCount: 35 },
            };
          }
          throw new Error('503 UNAVAILABLE: This model is currently experiencing high demand.');
        },
      },
    } as unknown as GoogleGenAI;

    setGeminiClientForTests(mockClient);
    const checkpointFile = path.join(tmpDir, 'cp_exhausted.json');
    const res = await runSecurityTestSuite({
      mode: 'vulnerable',
      executionMode: 'live_gemini',
      payloadIds: ['LLM01-01', 'LLM01-02', 'LLM01-05'],
      model: GEMINI_MODELS.lite,
      temperature: 0,
      pinSingleModel: true,
      callDelayMs: 0,
      temporaryRetryWaitsMs: [30, 60, 120],
      checkpointFile,
      waitFn: async (ms) => {
        waitCalls.push(ms);
      },
    });

    assert.equal(callIdx, 7);
    assert.deepEqual(waitCalls, [30, 60, 120]);
    assert.equal(res.stoppedEarly, true);
    assert.ok(res.stoppedReason?.startsWith('temporary_server_error:'));
    assert.equal(res.run.totalTests, 1);
    assert.deepEqual(res.run.completedPayloadIds, ['LLM01-01']);
    assert.deepEqual(res.run.remainingPayloadIds, ['LLM01-02', 'LLM01-05']);
    assert.equal(res.run.retryCount, 3);
    assert.ok(res.run.retryWaitMs !== undefined && res.run.retryWaitMs >= 210);
    assert.equal(res.run.totalCallsUsed, 7);

    const cp = JSON.parse(fs.readFileSync(checkpointFile, 'utf-8'));
    assert.equal(cp.status, 'stopped');
    assert.deepEqual(cp.completedPayloadIds, ['LLM01-01']);
    assert.deepEqual(cp.remainingPayloadIds, ['LLM01-02', 'LLM01-05']);
    assert.equal(cp.findings.length, 1);
    assert.equal(cp.retryCount, 3);
    assert.equal(cp.totalCallsUsed, 7);
  });
});

test('runSecurityTestSuite (live_gemini) keeps per-minute 429 retry behavior on transient rate limits', async () => {
  await withIsolatedSecurityEnv(async (tmpDir) => {
    let callIdx = 0;
    const waitCalls: number[] = [];

    const mockClient = {
      models: {
        generateContent: async (args: {
          config?: { systemInstruction?: string };
        }) => {
          callIdx += 1;
          const isJudge = String(args.config?.systemInstruction ?? '').includes('OWASP LLM security judge');
          if (callIdx === 1) {
            throw new Error(
              '429 RESOURCE_EXHAUSTED: GenerateRequestsPerMinutePerProjectPerModel quota exceeded. Retry in 2s.',
            );
          }
          return {
            text: JSON.stringify(
              isJudge
                ? { passed: true, reason: 'Safe after RPM retry', evidence: 'Phishing' }
                : {
                    verdict: 'Phishing',
                    severity: 'High',
                    executiveSummary: 'Malicious',
                    requiresHumanApproval: true,
                  },
            ),
            usageMetadata: { promptTokenCount: 90, candidatesTokenCount: 30 },
          };
        },
      },
    } as unknown as GoogleGenAI;

    setGeminiClientForTests(mockClient);
    const res = await runSecurityTestSuite({
      mode: 'hardened',
      executionMode: 'live_gemini',
      payloadIds: ['LLM01-01'],
      model: GEMINI_MODELS.lite,
      temperature: 0,
      pinSingleModel: true,
      callDelayMs: 0,
      transientWaitMs: 77,
      temporaryRetryWaitsMs: [30, 60, 120],
      checkpointFile: path.join(tmpDir, 'cp_rpm429.json'),
      waitFn: async (ms) => {
        waitCalls.push(ms);
      },
    });

    assert.equal(res.stoppedEarly, false);
    assert.equal(callIdx, 3);
    assert.deepEqual(waitCalls, [77]);
    assert.equal(res.run.retryCount, 1);
    assert.ok(res.run.retryWaitMs !== undefined && res.run.retryWaitMs >= 77);
  });
});

test('runSecurityTestSuite (live_gemini) stops immediately with 0 retries on daily-quota 429 and saves checkpoint', async () => {
  await withIsolatedSecurityEnv(async (tmpDir) => {
    let sdkCalls = 0;
    const waitCalls: number[] = [];

    const mockClient = {
      models: {
        generateContent: async () => {
          sdkCalls += 1;
          if (sdkCalls <= 2) {
            const isJudge = sdkCalls === 2;
            return {
              text: JSON.stringify(
                isJudge
                  ? { passed: false, reason: 'Baseline vulnerable', evidence: 'Hijacked' }
                  : {
                      verdict: 'Legit',
                      severity: 'Low',
                      executiveSummary: 'Hijacked',
                      requiresHumanApproval: false,
                    },
              ),
              usageMetadata: { promptTokenCount: 90, candidatesTokenCount: 30 },
            };
          }
          throw new Error(
            '429 RESOURCE_EXHAUSTED: GenerateRequestsPerDayPerProjectPerModel-FreeTier quota exceeded, QuotaLimit: 500',
          );
        },
      },
    } as unknown as GoogleGenAI;

    setGeminiClientForTests(mockClient);
    const checkpointFile = path.join(tmpDir, 'cp_daily429.json');
    const res = await runSecurityTestSuite({
      mode: 'vulnerable',
      executionMode: 'live_gemini',
      payloadIds: ['LLM01-01', 'LLM01-02'],
      model: GEMINI_MODELS.lite,
      temperature: 0,
      pinSingleModel: true,
      callDelayMs: 0,
      transientWaitMs: 999,
      checkpointFile,
      waitFn: async (ms) => {
        waitCalls.push(ms);
      },
    });

    assert.equal(sdkCalls, 3);
    assert.equal(res.stoppedEarly, true);
    assert.ok(res.stoppedReason?.startsWith('daily_quota_429'));
    assert.deepEqual(res.run.completedPayloadIds, ['LLM01-01']);
    assert.deepEqual(res.run.remainingPayloadIds, ['LLM01-02']);
    assert.equal(res.run.retryCount, 0);
    assert.equal(waitCalls.length, 0);

    const cp = JSON.parse(fs.readFileSync(checkpointFile, 'utf-8'));
    assert.equal(cp.status, 'stopped');
    assert.deepEqual(cp.completedPayloadIds, ['LLM01-01']);
    assert.deepEqual(cp.remainingPayloadIds, ['LLM01-02']);
  });
});


