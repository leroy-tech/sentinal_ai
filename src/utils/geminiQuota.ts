export interface Gemini429Details {
  model: string;
  quotaName: string;
  quotaMetric?: string;
  quotaLimit?: string;
  retryDelay: string;
  retryDelaySeconds?: number;
  occurredAt: string;
  rawMessage: string;
}

export interface GeminiQuotaTelemetry {
  liveCallsAttempted: number;
  liveCallsSucceeded: number;
  liveCalls429: number;
  last429: Gemini429Details | null;
}

export function is429OrQuotaMessage(errOrText: unknown): boolean {
  const raw = errOrText instanceof Error ? errOrText.message : String(errOrText ?? '');
  const lower = raw.toLowerCase();
  return (
    raw.includes('429') ||
    raw.includes('RESOURCE_EXHAUSTED') ||
    lower.includes('quota') ||
    lower.includes('rate limit') ||
    lower.includes('perday') ||
    lower.includes('per day') ||
    lower.includes('retrieval_only_degraded') ||
    lower.includes('mixed_fallback')
  );
}

export function formatRetryDelayDisplay(retryDelay: string, retryDelaySeconds?: number): string {
  const secs =
    typeof retryDelaySeconds === 'number' && Number.isFinite(retryDelaySeconds)
      ? retryDelaySeconds
      : (() => {
          const m = retryDelay.match(/^(\d+(?:\.\d+)?)s$/i);
          return m ? Number(m[1]) : undefined;
        })();

  if (typeof secs === 'number' && secs >= 120) {
    const hours = Math.floor(secs / 3600);
    const mins = Math.floor((secs % 3600) / 60);
    const remSecs = Math.round(secs % 60);
    const parts: string[] = [];
    if (hours > 0) parts.push(`${hours}h`);
    if (mins > 0) parts.push(`${mins}m`);
    if (hours === 0 && remSecs > 0) parts.push(`${remSecs}s`);
    return `${retryDelay} (~${parts.join(' ')})`;
  }

  return retryDelay;
}

export function extractGemini429Details(
  errOrText: unknown,
  fallbackModel?: string,
): Gemini429Details | null {
  const raw = errOrText instanceof Error ? errOrText.message : String(errOrText ?? '');
  if (!raw.trim()) return null;

  const lower = raw.toLowerCase();
  const looksLike429 =
    raw.includes('429') ||
    raw.includes('RESOURCE_EXHAUSTED') ||
    lower.includes('quota') ||
    lower.includes('rate limit') ||
    raw.includes('quotaId') ||
    raw.includes('retryDelay');

  if (!looksLike429) {
    return null;
  }

  // Unescape common JSON-escaped quotes/newlines when error payload is nested in strings
  const normalized = raw.replace(/\\"/g, '"').replace(/\\n/g, '\n');

  const modelMatch =
    normalized.match(/"model"\s*:\s*"([^"]+)"/i) ??
    normalized.match(/model:\s*([a-z0-9._-]+)/i) ??
    normalized.match(/\b(gemini-[a-z0-9._-]+)\b/i);

  const quotaIdMatch =
    normalized.match(/"quotaId"\s*:\s*"([^"]+)"/i) ??
    normalized.match(/quotaId[=:\s]+"?([A-Za-z0-9_.-]+)"?/i) ??
    normalized.match(/\bquota=([A-Za-z0-9_.-]+)/i);

  const quotaMetricMatch =
    normalized.match(/"quotaMetric"\s*:\s*"([^"]+)"/i) ??
    normalized.match(/metric:\s*([^\s,\n"]+)/i);

  const quotaLimitMatch =
    normalized.match(/"quotaValue"\s*:\s*"?(\d+)"?/i) ??
    normalized.match(/limit[:=]\s*(\d+)/i);

  const retryJsonMatch =
    normalized.match(/"retryDelay"\s*:\s*"([^"]+)"/i) ??
    normalized.match(/retryDelay:\s*"([^"]+)"/i) ??
    normalized.match(/\bretryDelay=([A-Za-z0-9.]+)/i);

  const retryTextMatch = normalized.match(
    /(?:please\s+)?retry\s+in\s+([0-9hms.\s]+?)(?:\.|,|\n|"|\)|$)/i,
  );

  const retryDelay = retryJsonMatch?.[1]?.trim() || retryTextMatch?.[1]?.trim() || 'Not specified';
  let retryDelaySeconds: number | undefined;
  const secOnly = retryDelay.match(/^(\d+(?:\.\d+)?)s$/i);
  if (secOnly) {
    retryDelaySeconds = Math.round(Number(secOnly[1]));
  } else {
    const h = retryDelay.match(/(\d+)\s*h/i);
    const m = retryDelay.match(/(\d+)\s*m/i);
    const s = retryDelay.match(/(\d+(?:\.\d+)?)\s*s/i);
    if (h || m || s) {
      retryDelaySeconds = Math.round(
        (h ? Number(h[1]) * 3600 : 0) +
          (m ? Number(m[1]) * 60 : 0) +
          (s ? Number(s[1]) : 0),
      );
    }
  }

  const quotaMetric = quotaMetricMatch?.[1]?.trim();
  const quotaName =
    quotaIdMatch?.[1]?.trim() ||
    (quotaMetric ? quotaMetric.split('/').pop() || quotaMetric : undefined) ||
    (normalized.includes('PerDay') || lower.includes('per day') || lower.includes('free_tier')
      ? 'Daily Free-Tier Quota'
      : 'HTTP 429 Rate Limit');

  const model = modelMatch?.[1]?.trim() || fallbackModel || 'unknown';
  const quotaLimit = quotaLimitMatch?.[1]?.trim();

  // Extract a readable 1-line summary
  const msgMatch = normalized.match(/"message"\s*:\s*"([^"]+)"/);
  const conciseSource = msgMatch?.[1] ?? normalized;
  const rawMessage = conciseSource.replace(/\s+/g, ' ').trim().slice(0, 260);

  return {
    model,
    quotaName,
    quotaMetric,
    quotaLimit,
    retryDelay,
    retryDelaySeconds,
    occurredAt: new Date().toISOString(),
    rawMessage,
  };
}
