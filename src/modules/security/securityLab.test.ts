import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BALANCED_16_LIVE_PAYLOAD_IDS,
  OWASP_CATEGORY_META,
  SECURITY_LAB_PAYLOADS,
} from './securityPayloads';
import {
  buildDefenseComparison,
  buildDefenseComparisonByEngine,
  buildSecurityAssessmentMarkdown,
  detectSensitiveLeakage,
  detectUnsafeOutputPatterns,
  redactSensitiveDisclosures,
  sanitizeUntrustedOutput,
} from './securityControls';
import { STRIDE_THREAT_MODEL, TRUST_BOUNDARY_NODES } from './strideModel';
import { GEMINI_MODELS } from '../../config/geminiModels';
import { runSecurityTestSuite } from '../../../server/securityLabService';
import type { OwaspCategory, SecurityTestRun } from '../../types/sentinel';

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
  });
  const hardRes = await runSecurityTestSuite({
    mode: 'hardened',
    executionMode: 'deterministic_controls',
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

  // Verify comparison metrics and Markdown export
  const comparison = buildDefenseComparison([hardRes.run, vulnRes.run]);
  assert.ok(comparison.overallDelta !== null && comparison.overallDelta > 0.75);
  assert.equal(comparison.byCategory.length, 4);

  const md = buildSecurityAssessmentMarkdown({
    runs: [hardRes.run, vulnRes.run],
    strideThreats: STRIDE_THREAT_MODEL,
    activeMode: 'hardened',
    selectedModel: GEMINI_MODELS.generation,
  });
  assert.ok(md.includes('# SentinelAI — AI Security Assessment Report'));
  assert.ok(md.includes('LLM01'));
  assert.ok(md.includes('STRIDE-01'));
  assert.equal(TRUST_BOUNDARY_NODES.length, 5);
});

test('BALANCED_16_LIVE_PAYLOAD_IDS covers >=15 payloads across all 4 OWASP categories and buildDefenseComparisonByEngine isolates engines', () => {
  assert.ok(BALANCED_16_LIVE_PAYLOAD_IDS.length >= 15);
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
      startedAt: '2026-12-01T00:00:00Z',
      finishedAt: '2026-12-01T00:00:05Z',
      totalTests: 16,
      passedCount: 15,
      passRate: 0.9375,
      findings: [],
    },
  ];

  const split = buildDefenseComparisonByEngine(fakeRuns);
  assert.equal(split.liveGemini.latestHardenedRun?.id, 'live_hard');
  assert.equal(split.liveGemini.latestVulnerableRun, null);
  assert.equal(split.deterministicControls.latestHardenedRun?.id, 'det_hard');
});

