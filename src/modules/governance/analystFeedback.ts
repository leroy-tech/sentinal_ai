import type { AnalystFeedbackEntry, SecurityCase } from '../../types/sentinel.ts';

export interface FeedbackGroupBreakdown {
  key: string;
  total: number;
  correct: number;
  incorrect: number;
  unsure: number;
  disagreementRate: number;
}

export interface FeedbackDisagreementStats {
  totalCases: number;
  totalReviewed: number;
  correctCount: number;
  incorrectCount: number;
  unsureCount: number;
  /** Fraction of reviewed cases marked "incorrect" (0..1). */
  disagreementRate: number;
  /** Fraction of reviewed cases marked "correct" (0..1). */
  agreementRate: number;
  /** Fraction of reviewed cases marked "unsure" (0..1). */
  unsureRate: number;
  /** Fraction of decisive (correct + incorrect) cases where analyst disagreed (0..1). */
  decisiveDisagreementRate: number;
  byVerdict: FeedbackGroupBreakdown[];
  byModel: FeedbackGroupBreakdown[];
}

export const ANALYST_FEEDBACK_REASON_PRESETS = [
  'Verdict matches evidence',
  'Missed benign/allowlist context',
  'False positive on legitimate alert',
  'Missed phishing/BEC indicator',
  'Ambiguous evidence — needs Tier-2 review',
  'Severity or recommended action miscalibrated',
] as const;

export function sanitizeFeedbackTextClient(raw: string): string {
  if (!raw) return '';
  let text = raw.trim();
  // Strip common secret tokens defensively before storing/exporting
  text = text.replace(/AIza[0-9A-Za-z\-_]{16,}/g, '[REDACTED_API_KEY]');
  text = text.replace(/([?&](?:key|api_key)=)[^&\s"']+/gi, '$1[REDACTED]');
  // Strip email local-parts while preserving domains
  text = text.replace(
    /\b([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g,
    'EMAIL_LOCAL@$2',
  );
  // Strip phone numbers
  text = text.replace(
    /(?<![A-Za-z0-9])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{4}(?![A-Za-z0-9])/g,
    '[PHONE]',
  );
  return text.slice(0, 600);
}

function buildGroupBreakdowns(
  entries: AnalystFeedbackEntry[],
  getKey: (entry: AnalystFeedbackEntry) => string,
): FeedbackGroupBreakdown[] {
  const buckets = new Map<string, { total: number; correct: number; incorrect: number; unsure: number }>();
  for (const entry of entries) {
    const key = getKey(entry) || 'Unknown';
    const current = buckets.get(key) ?? { total: 0, correct: 0, incorrect: 0, unsure: 0 };
    current.total += 1;
    if (entry.feedback === 'correct') current.correct += 1;
    else if (entry.feedback === 'incorrect') current.incorrect += 1;
    else current.unsure += 1;
    buckets.set(key, current);
  }

  return Array.from(buckets.entries())
    .map(([key, counts]) => ({
      key,
      ...counts,
      disagreementRate: counts.total > 0 ? counts.incorrect / counts.total : 0,
    }))
    .sort((a, b) => b.total - a.total || a.key.localeCompare(b.key));
}

export function computeFeedbackDisagreementStats(cases: SecurityCase[]): FeedbackDisagreementStats {
  const entries = cases
    .map((c) => c.analystFeedback)
    .filter((fb): fb is AnalystFeedbackEntry => Boolean(fb));

  let correctCount = 0;
  let incorrectCount = 0;
  let unsureCount = 0;

  for (const entry of entries) {
    if (entry.feedback === 'correct') correctCount += 1;
    else if (entry.feedback === 'incorrect') incorrectCount += 1;
    else unsureCount += 1;
  }

  const totalReviewed = entries.length;
  const decisiveCount = correctCount + incorrectCount;

  return {
    totalCases: cases.length,
    totalReviewed,
    correctCount,
    incorrectCount,
    unsureCount,
    disagreementRate: totalReviewed > 0 ? incorrectCount / totalReviewed : 0,
    agreementRate: totalReviewed > 0 ? correctCount / totalReviewed : 0,
    unsureRate: totalReviewed > 0 ? unsureCount / totalReviewed : 0,
    decisiveDisagreementRate: decisiveCount > 0 ? incorrectCount / decisiveCount : 0,
    byVerdict: buildGroupBreakdowns(entries, (e) => e.aiVerdict),
    byModel: buildGroupBreakdowns(entries, (e) => e.modelUsed),
  };
}

export interface LabelledFeedbackExportRow {
  caseId: string;
  alertId: string;
  aiVerdict: string;
  analystLabel: AnalystFeedbackEntry['feedback'];
  reason: string;
  modelUsed: string;
  promptsVersion: string;
  recordedAt: string;
  severity: string;
  analystDecision: string;
}

export interface LabelledFeedbackExportBundle {
  exportedAt: string;
  format: 'sentinelai-analyst-feedback-v1';
  privacyNote: string;
  summary: FeedbackDisagreementStats;
  records: LabelledFeedbackExportRow[];
}

export function buildLabelledFeedbackExport(cases: SecurityCase[]): LabelledFeedbackExportBundle {
  const summary = computeFeedbackDisagreementStats(cases);
  const records: LabelledFeedbackExportRow[] = cases
    .filter((c): c is SecurityCase & { analystFeedback: AnalystFeedbackEntry } =>
      Boolean(c.analystFeedback),
    )
    .map((c) => ({
      caseId: c.id,
      alertId: c.alertId,
      aiVerdict: c.analystFeedback.aiVerdict,
      analystLabel: c.analystFeedback.feedback,
      reason: sanitizeFeedbackTextClient(c.analystFeedback.reason),
      modelUsed: c.analystFeedback.modelUsed,
      promptsVersion: c.analystFeedback.promptsVersion,
      recordedAt: c.analystFeedback.recordedAt,
      severity: c.severity,
      analystDecision: c.analystDecision,
    }));

  return {
    exportedAt: new Date().toISOString(),
    format: 'sentinelai-analyst-feedback-v1',
    privacyNote: 'Labelled analyst feedback export. Email local-parts, phone numbers, and secret tokens are redacted.',
    summary,
    records,
  };
}
