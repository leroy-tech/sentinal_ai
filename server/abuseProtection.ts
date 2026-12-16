import type { Request } from 'express';
import { getPacificDateKey } from '../src/utils/geminiQuota.ts';

export const DEFAULT_GLOBAL_DAILY_BUDGET = 300;
export const DEFAULT_RATE_LIMIT_PER_MIN = 20;
export const DEFAULT_RATE_LIMIT_PER_HOUR = 80;

export const INPUT_LIMITS = {
  maxAlertChars: 100_000,
  maxQueryChars: 4_000,
  maxKbDocChars: 250_000,
  maxKbBatchDocs: 25,
  maxTriageAlertsBatch: 15,
  maxEvalAlertsBatch: 25,
  maxCaseDbItems: 30,
  maxKnowledgeDocsPayload: 25,
  maxCustomPayloadChars: 8_000,
  maxTitleChars: 200,
  maxModelNameChars: 100,
} as const;

export function getGlobalDailyCallBudget(nowMs = Date.now()): number {
  const scopedDatePt = process.env.SENTINEL_GLOBAL_DAILY_BUDGET_DATE_PT?.trim();
  if (
    scopedDatePt &&
    (!/^\d{4}-\d{2}-\d{2}$/.test(scopedDatePt) || getPacificDateKey(nowMs) !== scopedDatePt)
  ) {
    return DEFAULT_GLOBAL_DAILY_BUDGET;
  }
  const raw = Number(process.env.SENTINEL_GLOBAL_DAILY_BUDGET);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 50_000) {
    return Math.round(raw);
  }
  return DEFAULT_GLOBAL_DAILY_BUDGET;
}

export function findOversizedKnowledgeDoc(
  docs: unknown,
  maxChars: number = INPUT_LIMITS.maxKbDocChars,
): string | null {
  if (!Array.isArray(docs)) return null;
  for (const item of docs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as { name?: unknown; rawText?: unknown; text?: unknown; content?: unknown };
    const name = typeof rec.name === 'string' && rec.name.trim() ? rec.name.trim() : 'unnamed';
    const rawLen =
      (typeof rec.rawText === 'string' ? rec.rawText.length : 0) ||
      (typeof rec.text === 'string' ? rec.text.length : 0) ||
      (typeof rec.content === 'string' ? rec.content.length : 0);
    if (rawLen > maxChars) {
      return name;
    }
  }
  return null;
}

export function getPerMinRateLimit(): number {
  const raw = Number(process.env.SENTINEL_RATE_LIMIT_PER_MIN);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 10_000) {
    return Math.round(raw);
  }
  return DEFAULT_RATE_LIMIT_PER_MIN;
}

export function getPerHourRateLimit(): number {
  const raw = Number(process.env.SENTINEL_RATE_LIMIT_PER_HOUR);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 100_000) {
    return Math.round(raw);
  }
  return DEFAULT_RATE_LIMIT_PER_HOUR;
}

export function formatGlobalDailyBudgetMessage(usedCalls: number, budget: number): string {
  return `Global daily demo budget reached (${usedCalls}/${budget} live Gemini calls used today). Live mode is paused until midnight Pacific time — switch to Demo mode to explore all modules with recorded data.`;
}

/**
 * Defensive redaction so upstream SDK errors or stack strings can never echo
 * GEMINI_API_KEY or Google API key tokens back to browsers or logs.
 */
export function redactSensitiveSecrets(text: string): string {
  if (!text) return text;
  let scrubbed = text.replace(/AIza[0-9A-Za-z\-_]{16,}/g, '[REDACTED_API_KEY]');
  scrubbed = scrubbed.replace(/([?&](?:key|api_key)=)[^&\s"']+/gi, '$1[REDACTED]');

  const configuredKey = process.env.GEMINI_API_KEY?.trim();
  if (configuredKey && configuredKey.length >= 8 && scrubbed.includes(configuredKey)) {
    scrubbed = scrubbed.split(configuredKey).join('[REDACTED_API_KEY]');
  }
  return scrubbed;
}

export function extractClientIp(req: Pick<Request, 'headers' | 'ip' | 'socket'>): string {
  const forwarded = req.headers?.['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim().slice(0, 128);
  }
  if (Array.isArray(forwarded) && forwarded[0]) {
    return String(forwarded[0]).split(',')[0].trim().slice(0, 128);
  }
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return String(ip).slice(0, 128);
}

export interface RateLimitCheckResult {
  allowed: boolean;
  retryAfterSeconds: number;
  remainingPerMin: number;
  remainingPerHour: number;
  limitPerMin: number;
  limitPerHour: number;
  reason?: string;
}

export class SlidingWindowRateLimiter {
  private readonly hitsByIp = new Map<string, number[]>();
  private readonly maxPerMinute: number;
  private readonly maxPerHour: number;

  constructor(options?: { maxPerMinute?: number; maxPerHour?: number }) {
    this.maxPerMinute = options?.maxPerMinute ?? getPerMinRateLimit();
    this.maxPerHour = options?.maxPerHour ?? getPerHourRateLimit();
  }

  checkAndConsume(ip: string, nowMs = Date.now()): RateLimitCheckResult {
    const key = ip || 'unknown';
    const oneHourAgo = nowMs - 3_600_000;
    const oneMinuteAgo = nowMs - 60_000;

    // Periodic pruning when map grows large
    if (this.hitsByIp.size > 5_000) {
      for (const [k, stamps] of this.hitsByIp.entries()) {
        const recent = stamps.filter((t) => t > oneHourAgo);
        if (recent.length === 0) {
          this.hitsByIp.delete(k);
        } else {
          this.hitsByIp.set(k, recent);
        }
      }
    }

    const existing = (this.hitsByIp.get(key) ?? []).filter((t) => t > oneHourAgo);
    const minuteHits = existing.filter((t) => t > oneMinuteAgo);

    if (minuteHits.length >= this.maxPerMinute) {
      const oldestInMin = minuteHits[0];
      const retryAfterSeconds = Math.max(1, Math.ceil((oldestInMin + 60_000 - nowMs) / 1000));
      this.hitsByIp.set(key, existing);
      return {
        allowed: false,
        retryAfterSeconds,
        remainingPerMin: 0,
        remainingPerHour: Math.max(0, this.maxPerHour - existing.length),
        limitPerMin: this.maxPerMinute,
        limitPerHour: this.maxPerHour,
        reason: `Rate limit exceeded: max ${this.maxPerMinute} live requests per minute per visitor. Please wait ${retryAfterSeconds}s or switch to Demo mode.`,
      };
    }

    if (existing.length >= this.maxPerHour) {
      const oldestInHour = existing[0];
      const retryAfterSeconds = Math.max(1, Math.ceil((oldestInHour + 3_600_000 - nowMs) / 1000));
      this.hitsByIp.set(key, existing);
      return {
        allowed: false,
        retryAfterSeconds,
        remainingPerMin: Math.max(0, this.maxPerMinute - minuteHits.length),
        remainingPerHour: 0,
        limitPerMin: this.maxPerMinute,
        limitPerHour: this.maxPerHour,
        reason: `Hourly rate limit exceeded: max ${this.maxPerHour} live requests per hour per visitor. Switch to Demo mode to continue exploring without waiting.`,
      };
    }

    existing.push(nowMs);
    this.hitsByIp.set(key, existing);

    return {
      allowed: true,
      retryAfterSeconds: 0,
      remainingPerMin: Math.max(0, this.maxPerMinute - (minuteHits.length + 1)),
      remainingPerHour: Math.max(0, this.maxPerHour - existing.length),
      limitPerMin: this.maxPerMinute,
      limitPerHour: this.maxPerHour,
    };
  }

  reset(): void {
    this.hitsByIp.clear();
  }
}

export function clampModelInput(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > INPUT_LIMITS.maxModelNameChars) return fallback;
  // Allow only plausible Gemini model IDs / hybrid alias characters
  if (!/^[a-zA-Z0-9._-]+$/.test(trimmed)) return fallback;
  return trimmed;
}
