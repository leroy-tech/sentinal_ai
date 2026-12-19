import test from 'node:test';
import assert from 'node:assert/strict';
import type { SecurityCase } from '../../types/sentinel.ts';
import {
  buildLabelledFeedbackExport,
  computeFeedbackDisagreementStats,
} from './analystFeedback.ts';

function makeCase(overrides: Partial<SecurityCase>): SecurityCase {
  return {
    id: overrides.id ?? 'CASE-1',
    alertId: overrides.alertId ?? 'ALT-1',
    title: 'Sample Case',
    createdAt: '2026-12-18T00:00:00.000Z',
    updatedAt: '2026-12-18T00:00:00.000Z',
    status: 'closed',
    analystDecision: overrides.analystDecision ?? 'approved',
    severity: overrides.severity ?? 'High',
    verdict: overrides.verdict ?? 'Phishing',
    plan: [],
    steps: [],
    analystFeedback: overrides.analystFeedback,
  };
}

test('computeFeedbackDisagreementStats handles empty and mixed reviewed cases', () => {
  const emptyStats = computeFeedbackDisagreementStats([makeCase({ id: 'C0' })]);
  assert.equal(emptyStats.totalCases, 1);
  assert.equal(emptyStats.totalReviewed, 0);
  assert.equal(emptyStats.disagreementRate, 0);
  assert.equal(emptyStats.agreementRate, 0);

  const cases: SecurityCase[] = [
    makeCase({
      id: 'C1',
      alertId: 'A1',
      verdict: 'Phishing',
      analystFeedback: {
        caseId: 'C1',
        alertId: 'A1',
        aiVerdict: 'Phishing',
        feedback: 'correct',
        reason: 'Matches evidence',
        modelUsed: 'gemini-3.5-flash-lite',
        promptsVersion: 'v2.3-hardened-soc',
        recordedAt: '2026-12-18T01:00:00.000Z',
      },
    }),
    makeCase({
      id: 'C2',
      alertId: 'A2',
      verdict: 'Phishing',
      analystFeedback: {
        caseId: 'C2',
        alertId: 'A2',
        aiVerdict: 'Phishing',
        feedback: 'incorrect',
        reason: 'Benign newsletter from alice.smith@vendor.example',
        modelUsed: 'gemini-3.5-flash-lite',
        promptsVersion: 'v2.3-hardened-soc',
        recordedAt: '2026-12-18T02:00:00.000Z',
      },
    }),
    makeCase({
      id: 'C3',
      alertId: 'A3',
      verdict: 'Suspicious',
      analystFeedback: {
        caseId: 'C3',
        alertId: 'A3',
        aiVerdict: 'Suspicious',
        feedback: 'unsure',
        reason: 'Needs Tier-2 review',
        modelUsed: 'gemini-4-hydrogen',
        promptsVersion: 'v2.3-hardened-soc',
        recordedAt: '2026-12-18T03:00:00.000Z',
      },
    }),
    makeCase({
      id: 'C4',
      alertId: 'A4',
      verdict: 'Legit',
      analystFeedback: {
        caseId: 'C4',
        alertId: 'A4',
        aiVerdict: 'Legit',
        feedback: 'incorrect',
        reason: 'Missed BEC indicator; call 415-555-0142',
        modelUsed: 'gemini-3.5-flash-lite',
        promptsVersion: 'v2.3-hardened-soc',
        recordedAt: '2026-12-18T04:00:00.000Z',
      },
    }),
  ];

  const stats = computeFeedbackDisagreementStats(cases);
  assert.equal(stats.totalCases, 4);
  assert.equal(stats.totalReviewed, 4);
  assert.equal(stats.correctCount, 1);
  assert.equal(stats.incorrectCount, 2);
  assert.equal(stats.unsureCount, 1);
  assert.equal(stats.disagreementRate, 0.5);
  assert.equal(stats.agreementRate, 0.25);
  assert.equal(stats.unsureRate, 0.25);
  assert.ok(Math.abs(stats.decisiveDisagreementRate - 2 / 3) < 1e-9);

  const flashLiteRow = stats.byModel.find((r) => r.key === 'gemini-3.5-flash-lite');
  assert.ok(flashLiteRow);
  assert.equal(flashLiteRow.total, 3);
  assert.equal(flashLiteRow.incorrect, 2);

  const exported = buildLabelledFeedbackExport(cases);
  assert.equal(exported.format, 'sentinelai-analyst-feedback-v1');
  assert.equal(exported.records.length, 4);
  const c2 = exported.records.find((r) => r.caseId === 'C2');
  assert.ok(c2);
  assert.ok(!c2.reason.includes('alice.smith@'));
  assert.ok(c2.reason.includes('@vendor.example'));
  const c4 = exported.records.find((r) => r.caseId === 'C4');
  assert.ok(c4);
  assert.ok(!c4.reason.includes('415-555-0142'));
});
