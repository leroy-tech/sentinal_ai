import { GEMINI_MODELS, resolveApiModelId } from '../config/geminiModels.ts';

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

export interface ModelQuotaExhaustionRecord {
  model: string;
  quotaName: string;
  retryDelay: string;
  retryDelaySeconds?: number;
  occurredAt: string;
  exhaustedUntil: string;
  exhaustedUntilMs: number;
}

export interface GeminiQuotaTelemetry {
  datePt?: string;
  liveCallsAttempted: number;
  liveCallsSucceeded: number;
  liveCalls429: number;
  globalDailyBudget?: number;
  globalDailyRemaining?: number;
  countsByModel?: Record<string, number>;
  limitsByModel?: Record<string, number>;
  manualSyncRevision?: number;
  last429: Gemini429Details | null;
  exhaustedModels?: Record<string, ModelQuotaExhaustionRecord>;
}

export interface ModelQuotaSummary {
  model: string;
  modelsChecked: string[];
  usedToday: number;
  limit: number;
  remaining: number;
  exhaustedRecord: ModelQuotaExhaustionRecord | null;
}

export const DAILY_USAGE_STORAGE_KEY = 'sentinelai_daily_quota_usage_v1';
export const DAILY_BUDGET_STORAGE_KEY = 'sentinelai_daily_quota_budget_v1';
export const SERVER_CURSOR_STORAGE_KEY = 'sentinelai_last_server_calls_v1';
export const EXHAUSTED_MODELS_STORAGE_KEY = 'sentinelai_daily_quota_exhausted_v1';
export const DEFAULT_DAILY_QUOTA_BUDGET = 500;
export const QUOTA_STATE_EVENT = 'sentinel-quota-state-updated';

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

export function parseRetryDelaySeconds(retryDelay: string): number | undefined {
  const trimmed = retryDelay.trim();
  if (!trimmed) return undefined;
  const secOnly = trimmed.match(/^(\d+(?:\.\d+)?)s$/i);
  if (secOnly) {
    return Math.round(Number(secOnly[1]));
  }
  const h = trimmed.match(/(\d+)\s*h/i);
  const m = trimmed.match(/(\d+)\s*m/i);
  const s = trimmed.match(/(\d+(?:\.\d+)?)\s*s/i);
  if (h || m || s) {
    return Math.round(
      (h ? Number(h[1]) * 3600 : 0) +
        (m ? Number(m[1]) * 60 : 0) +
        (s ? Number(s[1]) : 0),
    );
  }
  return undefined;
}

export function formatRetryDelayDisplay(retryDelay: string, retryDelaySeconds?: number): string {
  const secs =
    typeof retryDelaySeconds === 'number' && Number.isFinite(retryDelaySeconds)
      ? retryDelaySeconds
      : parseRetryDelaySeconds(retryDelay);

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
    normalized.match(/model[=:]\s*([a-z0-9._-]+)/i) ??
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
    /(?:please\s+)?retry\s+in\s+([0-9hms.\s]+?)(?:\.|,|\n|"|\)|\]|$)/i,
  );

  const retryDelay = retryJsonMatch?.[1]?.trim() || retryTextMatch?.[1]?.trim() || 'Not specified';
  const retryDelaySeconds = parseRetryDelaySeconds(retryDelay);

  const quotaMetric = quotaMetricMatch?.[1]?.trim();
  const quotaName =
    quotaIdMatch?.[1]?.trim() ||
    (quotaMetric ? quotaMetric.split('/').pop() || quotaMetric : undefined) ||
    (normalized.includes('PerDay') || lower.includes('per day') || lower.includes('free_tier')
      ? 'Daily Free-Tier Quota'
      : 'HTTP 429 Rate Limit');

  const rawParsedModel = modelMatch?.[1]?.trim().replace(/[.,;:]+$/, '');
  const model = rawParsedModel || fallbackModel || 'unknown';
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

function isDetailsObject(value: unknown): value is Gemini429Details {
  return (
    typeof value === 'object' &&
    value !== null &&
    'quotaName' in value &&
    'rawMessage' in value &&
    'model' in value
  );
}

/**
 * Returns true strictly when a 429 / quota error represents a per-day exhaustion
 * (e.g. GenerateRequestsPerDayPerProjectPerModel), avoiding false triggers on RPM limits.
 */
export function isDailyQuota429(errOrDetails: unknown): boolean {
  const combined = isDetailsObject(errOrDetails)
    ? `${errOrDetails.quotaName} ${errOrDetails.quotaMetric ?? ''} ${errOrDetails.rawMessage}`
    : errOrDetails instanceof Error
      ? errOrDetails.message
      : String(errOrDetails ?? '');

  if (!combined.trim()) return false;
  const lower = combined.toLowerCase();

  // Never treat our own client/server pause message as a brand-new Google error
  if (lower.includes('live runs are paused')) {
    return false;
  }

  const hasExplicitDailyId =
    lower.includes('generaterequestsperdayperprojectpermodel') ||
    lower.includes('generaterequestsperday') ||
    lower.includes('requestsperday') ||
    lower.includes('perday') ||
    lower.includes('per day') ||
    lower.includes('daily free-tier quota');

  if (hasExplicitDailyId) {
    return true;
  }

  return false;
}

function computeNextPacificMidnightMs(fromMs: number): number {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: 'America/Los_Angeles',
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).formatToParts(new Date(fromMs));
    const hour = Number(parts.find((p) => p.type === 'hour')?.value ?? 0) % 24;
    const minute = Number(parts.find((p) => p.type === 'minute')?.value ?? 0);
    const second = Number(parts.find((p) => p.type === 'second')?.value ?? 0);
    const secondsIntoDay = hour * 3600 + minute * 60 + second;
    const remainingSeconds = Math.max(60, 86400 - secondsIntoDay);
    return fromMs + remainingSeconds * 1000;
  } catch {
    return fromMs + 12 * 3600 * 1000;
  }
}

export function computeExhaustedUntilMs(
  details: Pick<Gemini429Details, 'retryDelay' | 'retryDelaySeconds' | 'occurredAt'>,
  nowMs = Date.now(),
): number {
  const parsedOccurred = Date.parse(details.occurredAt);
  const baseMs = Number.isFinite(parsedOccurred) ? parsedOccurred : nowMs;
  const secs =
    typeof details.retryDelaySeconds === 'number' && Number.isFinite(details.retryDelaySeconds)
      ? details.retryDelaySeconds
      : parseRetryDelaySeconds(details.retryDelay);

  if (typeof secs === 'number' && secs > 0) {
    return baseMs + secs * 1000;
  }
  return computeNextPacificMidnightMs(baseMs);
}

export function createModelExhaustionRecord(
  errOrDetails: unknown,
  fallbackModel?: string,
  nowMs = Date.now(),
): ModelQuotaExhaustionRecord | null {
  const details = isDetailsObject(errOrDetails)
    ? errOrDetails
    : extractGemini429Details(errOrDetails, fallbackModel);
  if (!details || !isDailyQuota429(details)) {
    return null;
  }

  const rawModel = details.model && details.model !== 'unknown' ? details.model : fallbackModel;
  if (!rawModel || rawModel === 'unknown') {
    return null;
  }

  const resolvedModel = resolveApiModelId(rawModel, rawModel);
  const exhaustedUntilMs = computeExhaustedUntilMs(details, nowMs);
  if (exhaustedUntilMs <= nowMs) {
    return null;
  }

  return {
    model: resolvedModel,
    quotaName: details.quotaName,
    retryDelay: details.retryDelay,
    retryDelaySeconds: details.retryDelaySeconds,
    occurredAt: details.occurredAt,
    exhaustedUntil: new Date(exhaustedUntilMs).toISOString(),
    exhaustedUntilMs,
  };
}

export function formatExhaustedLocalTime(exhaustedUntilMs: number): string {
  const target = new Date(exhaustedUntilMs);
  if (!Number.isFinite(target.getTime())) return 'quota reset';

  const now = new Date();
  const sameLocalDay =
    target.getFullYear() === now.getFullYear() &&
    target.getMonth() === now.getMonth() &&
    target.getDate() === now.getDate();

  const timePart = target.toLocaleTimeString([], {
    hour: 'numeric',
    minute: '2-digit',
  });

  if (sameLocalDay) {
    return timePart;
  }

  const datePart = target.toLocaleDateString([], {
    month: 'short',
    day: 'numeric',
  });
  return `${datePart}, ${timePart}`;
}

export function formatDailyExhaustedMessage(exhaustedUntilMs: number): string {
  return `Daily quota exhausted until about ${formatExhaustedLocalTime(exhaustedUntilMs)}. Live runs are paused.`;
}

export function mergeAndPruneExhaustedModels(
  base: Record<string, ModelQuotaExhaustionRecord>,
  incoming?: Record<string, ModelQuotaExhaustionRecord> | null,
  nowMs = Date.now(),
): Record<string, ModelQuotaExhaustionRecord> {
  const next: Record<string, ModelQuotaExhaustionRecord> = {};
  const addEntry = (rawKey: string, rec?: ModelQuotaExhaustionRecord) => {
    if (!rec || typeof rec.exhaustedUntilMs !== 'number' || rec.exhaustedUntilMs <= nowMs) {
      return;
    }
    const model = resolveApiModelId(rec.model || rawKey, rawKey);
    const prev = next[model];
    if (!prev || rec.exhaustedUntilMs >= prev.exhaustedUntilMs) {
      next[model] = {
        ...rec,
        model,
        exhaustedUntil: new Date(rec.exhaustedUntilMs).toISOString(),
      };
    }
  };

  for (const [k, v] of Object.entries(base || {})) {
    addEntry(k, v);
  }
  for (const [k, v] of Object.entries(incoming || {})) {
    addEntry(k, v);
  }
  return next;
}

export function getModelsUsedBySelection(
  modelOrAlias?: string | null,
  options?: { includeLiteJudge?: boolean; includeEmbedding?: boolean },
): string[] {
  const models = new Set<string>();
  const clean = modelOrAlias?.trim();
  if (clean === GEMINI_MODELS.hybridMode) {
    models.add(GEMINI_MODELS.generation);
    models.add(GEMINI_MODELS.lite);
  } else {
    models.add(resolveApiModelId(clean, GEMINI_MODELS.generation));
  }
  if (options?.includeLiteJudge) {
    models.add(GEMINI_MODELS.lite);
  }
  if (options?.includeEmbedding) {
    models.add(GEMINI_MODELS.embedding);
  }
  return Array.from(models);
}

export function getSystemCheckModels(
  checkNumber: number | 'all',
  selectedModel: string,
  hasCachedCheck3Trace = false,
): string[] {
  if (checkNumber === 'all') {
    return getModelsUsedBySelection(selectedModel, {
      includeLiteJudge: true,
      includeEmbedding: true,
    });
  }
  switch (checkNumber) {
    case 1:
    case 2:
    case 4:
    case 9:
      return [];
    case 3:
      return getModelsUsedBySelection(selectedModel, { includeEmbedding: true });
    case 5:
      return getModelsUsedBySelection(selectedModel, { includeLiteJudge: true });
    case 6:
      return getModelsUsedBySelection(selectedModel, { includeEmbedding: true });
    case 7:
      return hasCachedCheck3Trace
        ? []
        : getModelsUsedBySelection(selectedModel, { includeEmbedding: true });
    case 8:
      return getModelsUsedBySelection(selectedModel, { includeLiteJudge: true });
    case 10:
      return [GEMINI_MODELS.fallbackGeneration, GEMINI_MODELS.embedding];
    default:
      return getModelsUsedBySelection(selectedModel);
  }
}

export function findBlockingModelExhaustion(
  models: string[],
  exhaustedMap: Record<string, ModelQuotaExhaustionRecord>,
  nowMs = Date.now(),
): ModelQuotaExhaustionRecord | null {
  let blocking: ModelQuotaExhaustionRecord | null = null;
  for (const raw of models) {
    const resolved = resolveApiModelId(raw, raw);
    const rec = exhaustedMap[resolved] ?? exhaustedMap[raw];
    if (rec && rec.exhaustedUntilMs > nowMs) {
      if (!blocking || rec.exhaustedUntilMs > blocking.exhaustedUntilMs) {
        blocking = rec;
      }
    }
  }
  return blocking;
}

export function parseQuotaLimitNumber(quotaLimit?: string | number | null): number | undefined {
  if (typeof quotaLimit === 'number') {
    return Number.isFinite(quotaLimit) && quotaLimit > 0 ? Math.round(quotaLimit) : undefined;
  }
  if (typeof quotaLimit === 'string') {
    const cleaned = quotaLimit.trim();
    if (!cleaned) return undefined;
    const n = Number(cleaned);
    return Number.isFinite(n) && n > 0 ? Math.round(n) : undefined;
  }
  return undefined;
}

/**
 * Returns YYYY-MM-DD in Pacific Time (America/Los_Angeles), matching Google AI Studio's
 * daily free-tier RPD quota reset at midnight Pacific time.
 */
export function getPacificDateKey(nowMs = Date.now()): string {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: 'America/Los_Angeles',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).formatToParts(new Date(nowMs));
    const y = parts.find((p) => p.type === 'year')?.value;
    const m = parts.find((p) => p.type === 'month')?.value;
    const d = parts.find((p) => p.type === 'day')?.value;
    if (y && m && d) return `${y}-${m}-${d}`;
  } catch {
    // Fallback to UTC-8 approximation
  }
  const pt = new Date(nowMs - 8 * 3600 * 1000);
  const y = pt.getUTCFullYear();
  const m = String(pt.getUTCMonth() + 1).padStart(2, '0');
  const d = String(pt.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

export function getLocalDateKey(now = new Date()): string {
  return getPacificDateKey(now.getTime());
}

export interface PerModelQuotaStore {
  datePt: string;
  countsByModel: Record<string, number>;
  limitsByModel: Record<string, number>;
  manualSyncRevision: number;
}

function hasBrowserStorage(): boolean {
  return typeof window !== 'undefined' && typeof window.localStorage !== 'undefined';
}

function emitQuotaStateUpdated(): void {
  if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
    try {
      window.dispatchEvent(new CustomEvent(QUOTA_STATE_EVENT));
    } catch {
      // Ignore in non-DOM test runtimes
    }
  }
}

export function createEmptyPerModelStore(nowMs = Date.now()): PerModelQuotaStore {
  return {
    datePt: getPacificDateKey(nowMs),
    countsByModel: {},
    limitsByModel: {},
    manualSyncRevision: 0,
  };
}

export function readPerModelQuotaStore(nowMs = Date.now()): PerModelQuotaStore {
  const todayPt = getPacificDateKey(nowMs);
  if (!hasBrowserStorage()) {
    return createEmptyPerModelStore(nowMs);
  }
  try {
    const raw = window.localStorage.getItem(DAILY_USAGE_STORAGE_KEY);
    if (!raw) return createEmptyPerModelStore(nowMs);
    const parsed = JSON.parse(raw) as Partial<PerModelQuotaStore> & {
      date?: string;
      callsUsed?: number;
    };

    const storedDate = parsed.datePt ?? parsed.date;
    if (storedDate !== todayPt) {
      const fresh = createEmptyPerModelStore(nowMs);
      window.localStorage.setItem(DAILY_USAGE_STORAGE_KEY, JSON.stringify(fresh));
      return fresh;
    }

    const countsByModel: Record<string, number> = {};
    if (parsed.countsByModel && typeof parsed.countsByModel === 'object') {
      for (const [rawModel, val] of Object.entries(parsed.countsByModel)) {
        if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
          const resolved = resolveApiModelId(rawModel, rawModel);
          countsByModel[resolved] = Math.max(countsByModel[resolved] ?? 0, Math.round(val));
        }
      }
    } else if (typeof parsed.callsUsed === 'number' && parsed.callsUsed > 0) {
      countsByModel[GEMINI_MODELS.generation] = Math.round(parsed.callsUsed);
    }

    const limitsByModel: Record<string, number> = {};
    if (parsed.limitsByModel && typeof parsed.limitsByModel === 'object') {
      for (const [rawModel, val] of Object.entries(parsed.limitsByModel)) {
        if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
          const resolved = resolveApiModelId(rawModel, rawModel);
          limitsByModel[resolved] = Math.round(val);
        }
      }
    }

    return {
      datePt: todayPt,
      countsByModel,
      limitsByModel,
      manualSyncRevision:
        typeof parsed.manualSyncRevision === 'number' && Number.isFinite(parsed.manualSyncRevision)
          ? parsed.manualSyncRevision
          : 0,
    };
  } catch {
    return createEmptyPerModelStore(nowMs);
  }
}

export function savePerModelQuotaStore(
  store: PerModelQuotaStore,
  nowMs = Date.now(),
): PerModelQuotaStore {
  const todayPt = getPacificDateKey(nowMs);
  const normalized: PerModelQuotaStore = {
    datePt: todayPt,
    countsByModel: { ...(store.countsByModel ?? {}) },
    limitsByModel: { ...(store.limitsByModel ?? {}) },
    manualSyncRevision: store.manualSyncRevision ?? 0,
  };
  if (!hasBrowserStorage()) return normalized;
  try {
    window.localStorage.setItem(DAILY_USAGE_STORAGE_KEY, JSON.stringify(normalized));
    emitQuotaStateUpdated();
  } catch {
    // Ignore storage quota issues
  }
  return normalized;
}

export function readDailyQuotaUsage(model?: string, nowMs = Date.now()): number {
  const store = readPerModelQuotaStore(nowMs);
  if (model) {
    const resolved = resolveApiModelId(model, GEMINI_MODELS.generation);
    return store.countsByModel[resolved] ?? 0;
  }
  return store.countsByModel[GEMINI_MODELS.generation] ?? 0;
}

export function saveDailyQuotaUsage(
  callsUsed: number,
  model: string = GEMINI_MODELS.generation,
  nowMs = Date.now(),
): number {
  const sanitized = Math.max(0, Math.min(50_000, Math.round(callsUsed || 0)));
  const resolved = resolveApiModelId(model, GEMINI_MODELS.generation);
  const store = readPerModelQuotaStore(nowMs);
  store.countsByModel[resolved] = sanitized;
  savePerModelQuotaStore(store, nowMs);
  return sanitized;
}

export function syncDailyQuotaUsage(
  callsUsed: number,
  serverAttempted?: number,
  model: string = GEMINI_MODELS.generation,
  nowMs = Date.now(),
): number {
  const sanitized = Math.max(0, Math.min(50_000, Math.round(callsUsed || 0)));
  const resolved = resolveApiModelId(model, GEMINI_MODELS.generation);
  const store = readPerModelQuotaStore(nowMs);
  store.countsByModel[resolved] = sanitized;
  store.manualSyncRevision = (store.manualSyncRevision ?? 0) + 1;
  if (hasBrowserStorage()) {
    try {
      if (typeof serverAttempted === 'number' && Number.isFinite(serverAttempted)) {
        window.localStorage.setItem(SERVER_CURSOR_STORAGE_KEY, String(serverAttempted));
      }
    } catch {
      // Ignore storage quota issues
    }
  }
  savePerModelQuotaStore(store, nowMs);
  return sanitized;
}

export function applyServerQuotaTelemetry(
  telemetry: GeminiQuotaTelemetry,
  nowMs = Date.now(),
): {
  store: PerModelQuotaStore;
  exhaustedModels: Record<string, ModelQuotaExhaustionRecord>;
} {
  const todayPt = getPacificDateKey(nowMs);
  const localStore = readPerModelQuotaStore(nowMs);
  const serverDate = telemetry.datePt ?? todayPt;

  if (serverDate === todayPt) {
    const serverRev = telemetry.manualSyncRevision ?? 0;
    const localRev = localStore.manualSyncRevision ?? 0;

    if (telemetry.countsByModel && typeof telemetry.countsByModel === 'object') {
      if (serverRev > localRev) {
        // Explicit server-side manual sync overrides local values (including downward sync)
        const nextCounts: Record<string, number> = {};
        for (const [rawModel, val] of Object.entries(telemetry.countsByModel)) {
          if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
            const resolved = resolveApiModelId(rawModel, rawModel);
            nextCounts[resolved] = Math.round(val);
          }
        }
        localStore.countsByModel = nextCounts;
        localStore.manualSyncRevision = serverRev;
      } else {
        for (const [rawModel, val] of Object.entries(telemetry.countsByModel)) {
          if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
            const resolved = resolveApiModelId(rawModel, rawModel);
            localStore.countsByModel[resolved] = Math.max(
              localStore.countsByModel[resolved] ?? 0,
              Math.round(val),
            );
          }
        }
      }
    }

    if (telemetry.limitsByModel && typeof telemetry.limitsByModel === 'object') {
      for (const [rawModel, val] of Object.entries(telemetry.limitsByModel)) {
        if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
          const resolved = resolveApiModelId(rawModel, rawModel);
          localStore.limitsByModel[resolved] = Math.max(
            localStore.limitsByModel[resolved] ?? 0,
            Math.round(val),
          );
        }
      }
    }
  }

  let exhausted = readPersistedExhaustedModels(nowMs);
  if (telemetry.exhaustedModels) {
    exhausted = mergePersistedExhaustedModels(telemetry.exhaustedModels, nowMs);
  }
  if (telemetry.last429) {
    const rec = persistExhaustionFromError(telemetry.last429, telemetry.last429.model, nowMs);
    if (rec) {
      exhausted = readPersistedExhaustedModels(nowMs);
    }
  }

  // Never let an actively exhausted model show a used count below its limit
  const refreshedStore = readPerModelQuotaStore(nowMs);
  for (const [rawModel, val] of Object.entries(localStore.countsByModel)) {
    refreshedStore.countsByModel[rawModel] = Math.max(refreshedStore.countsByModel[rawModel] ?? 0, val);
  }
  if ((telemetry.manualSyncRevision ?? 0) > (refreshedStore.manualSyncRevision ?? 0)) {
    refreshedStore.manualSyncRevision = telemetry.manualSyncRevision ?? 0;
  }
  for (const [rawModel, val] of Object.entries(localStore.limitsByModel)) {
    refreshedStore.limitsByModel[rawModel] = Math.max(refreshedStore.limitsByModel[rawModel] ?? 0, val);
  }
  for (const [model] of Object.entries(exhausted)) {
    const limit = refreshedStore.limitsByModel[model] ?? DEFAULT_DAILY_QUOTA_BUDGET;
    refreshedStore.limitsByModel[model] = limit;
    refreshedStore.countsByModel[model] = Math.max(refreshedStore.countsByModel[model] ?? 0, limit);
  }

  const saved = savePerModelQuotaStore(refreshedStore, nowMs);
  return { store: saved, exhaustedModels: exhausted };
}

export function applyServerTelemetryDelta(
  serverAttempted: number,
  model: string = GEMINI_MODELS.generation,
): number {
  if (!Number.isFinite(serverAttempted) || serverAttempted < 0) {
    return readDailyQuotaUsage(model);
  }
  if (!hasBrowserStorage()) return 0;
  try {
    const prevCursorRaw = window.localStorage.getItem(SERVER_CURSOR_STORAGE_KEY);
    const prevCursor = prevCursorRaw ? Number(prevCursorRaw) : 0;
    const delta = serverAttempted >= prevCursor ? serverAttempted - prevCursor : serverAttempted;
    window.localStorage.setItem(SERVER_CURSOR_STORAGE_KEY, String(serverAttempted));
    const current = readDailyQuotaUsage(model);
    if (delta > 0) {
      return saveDailyQuotaUsage(current + delta, model);
    }
    return current;
  } catch {
    return readDailyQuotaUsage(model);
  }
}

export function readDailyQuotaBudget(): number {
  if (!hasBrowserStorage()) return DEFAULT_DAILY_QUOTA_BUDGET;
  try {
    const raw = window.localStorage.getItem(DAILY_BUDGET_STORAGE_KEY);
    if (!raw) return DEFAULT_DAILY_QUOTA_BUDGET;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 1 ? Math.round(n) : DEFAULT_DAILY_QUOTA_BUDGET;
  } catch {
    return DEFAULT_DAILY_QUOTA_BUDGET;
  }
}

export function saveDailyQuotaBudget(nextVal: number): number {
  const clamped = Math.max(
    1,
    Math.min(50_000, Math.round(nextVal || DEFAULT_DAILY_QUOTA_BUDGET)),
  );
  if (!hasBrowserStorage()) return clamped;
  try {
    window.localStorage.setItem(DAILY_BUDGET_STORAGE_KEY, String(clamped));
    emitQuotaStateUpdated();
  } catch {
    // Ignore storage quota issues
  }
  return clamped;
}

export function readPersistedExhaustedModels(
  nowMs = Date.now(),
): Record<string, ModelQuotaExhaustionRecord> {
  if (!hasBrowserStorage()) return {};
  try {
    const raw = window.localStorage.getItem(EXHAUSTED_MODELS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Record<string, ModelQuotaExhaustionRecord>;
    const pruned = mergeAndPruneExhaustedModels(parsed, undefined, nowMs);
    if (Object.keys(pruned).length !== Object.keys(parsed || {}).length) {
      window.localStorage.setItem(EXHAUSTED_MODELS_STORAGE_KEY, JSON.stringify(pruned));
    }
    return pruned;
  } catch {
    return {};
  }
}

export function savePersistedExhaustedModels(
  records: Record<string, ModelQuotaExhaustionRecord>,
  nowMs = Date.now(),
): Record<string, ModelQuotaExhaustionRecord> {
  const pruned = mergeAndPruneExhaustedModels(records, undefined, nowMs);
  if (!hasBrowserStorage()) return pruned;
  try {
    if (Object.keys(pruned).length === 0) {
      window.localStorage.removeItem(EXHAUSTED_MODELS_STORAGE_KEY);
    } else {
      window.localStorage.setItem(EXHAUSTED_MODELS_STORAGE_KEY, JSON.stringify(pruned));
    }
    emitQuotaStateUpdated();
  } catch {
    // Ignore storage quota issues
  }
  return pruned;
}

export function mergePersistedExhaustedModels(
  incoming?: Record<string, ModelQuotaExhaustionRecord> | null,
  nowMs = Date.now(),
): Record<string, ModelQuotaExhaustionRecord> {
  const existing = readPersistedExhaustedModels(nowMs);
  if (!incoming || Object.keys(incoming).length === 0) {
    return existing;
  }
  const merged = mergeAndPruneExhaustedModels(existing, incoming, nowMs);
  return savePersistedExhaustedModels(merged, nowMs);
}

export function persistExhaustionFromError(
  errOrDetails: unknown,
  fallbackModel?: string,
  nowMs = Date.now(),
): ModelQuotaExhaustionRecord | null {
  const details = isDetailsObject(errOrDetails)
    ? errOrDetails
    : extractGemini429Details(errOrDetails, fallbackModel);
  const rec = createModelExhaustionRecord(details ?? errOrDetails, fallbackModel, nowMs);
  if (!rec) return null;

  const limit = parseQuotaLimitNumber(details?.quotaLimit) ?? DEFAULT_DAILY_QUOTA_BUDGET;
  const store = readPerModelQuotaStore(nowMs);
  store.limitsByModel[rec.model] = Math.max(store.limitsByModel[rec.model] ?? 0, limit);
  store.countsByModel[rec.model] = Math.max(store.countsByModel[rec.model] ?? 0, limit);
  savePerModelQuotaStore(store, nowMs);
  mergePersistedExhaustedModels({ [rec.model]: rec }, nowMs);
  return rec;
}

export function computeRemainingBudget(
  dailyBudget: number,
  callsUsedToday: number,
  isExhausted = false,
): number {
  if (isExhausted) return 0;
  return Math.max(0, dailyBudget - Math.max(0, callsUsedToday));
}

export function getModelQuotaSummary(
  modelOrAlias: string | undefined | null,
  params: {
    dailyBudget: number;
    countsByModel: Record<string, number>;
    limitsByModel?: Record<string, number>;
    exhaustedModels: Record<string, ModelQuotaExhaustionRecord>;
    includeLiteJudge?: boolean;
    includeEmbedding?: boolean;
    nowMs?: number;
  },
): ModelQuotaSummary {
  const nowMs = params.nowMs ?? Date.now();
  const primaryModel = resolveApiModelId(modelOrAlias, GEMINI_MODELS.generation);
  const modelsChecked = getModelsUsedBySelection(modelOrAlias, {
    includeLiteJudge: params.includeLiteJudge,
    includeEmbedding: params.includeEmbedding,
  });

  const exhaustedRecord = findBlockingModelExhaustion(modelsChecked, params.exhaustedModels, nowMs);

  let worstModel = primaryModel;
  let worstRemaining = Infinity;
  for (const m of modelsChecked) {
    const resolved = resolveApiModelId(m, m);
    const limit = Math.max(
      1,
      params.limitsByModel?.[resolved] ?? params.dailyBudget ?? DEFAULT_DAILY_QUOTA_BUDGET,
    );
    const rec = params.exhaustedModels[resolved];
    const isModExhausted = Boolean(rec && rec.exhaustedUntilMs > nowMs);
    const used = Math.max(
      params.countsByModel[resolved] ?? 0,
      isModExhausted ? limit : 0,
    );
    const rem = computeRemainingBudget(limit, used, isModExhausted);
    if (rem < worstRemaining) {
      worstRemaining = rem;
      worstModel = resolved;
    }
  }

  const limitForDisplay = Math.max(
    1,
    params.limitsByModel?.[worstModel] ?? params.dailyBudget ?? DEFAULT_DAILY_QUOTA_BUDGET,
  );
  const usedForPrimary = Math.max(
    params.countsByModel[primaryModel] ?? 0,
    exhaustedRecord?.model === primaryModel ? limitForDisplay : 0,
  );
  const usedForWorst = Math.max(
    params.countsByModel[worstModel] ?? 0,
    exhaustedRecord ? limitForDisplay : 0,
  );
  const usedToday = exhaustedRecord ? Math.max(usedForWorst, limitForDisplay) : usedForPrimary;
  const remaining = exhaustedRecord
    ? 0
    : computeRemainingBudget(limitForDisplay, usedForWorst, false);

  return {
    model: exhaustedRecord?.model ?? primaryModel,
    modelsChecked,
    usedToday,
    limit: limitForDisplay,
    remaining,
    exhaustedRecord,
  };
}

export function shouldWarnOver80Percent(estimatedCalls: number, remainingBudget: number): boolean {
  if (!Number.isFinite(estimatedCalls) || estimatedCalls <= 0) return false;
  if (!Number.isFinite(remainingBudget) || remainingBudget <= 0) return true;
  return estimatedCalls > remainingBudget * 0.8;
}

export function computePercentOfRemainingBudget(
  estimatedCalls: number,
  remainingBudget: number,
): number {
  if (!Number.isFinite(estimatedCalls) || estimatedCalls <= 0) return 0;
  if (!Number.isFinite(remainingBudget) || remainingBudget <= 0) return 100;
  return Math.round((estimatedCalls / remainingBudget) * 100);
}

export function estimateEvaluationLiveCalls(params: {
  alertCount: number;
  architectures: Array<'plain_llm' | 'single_agent' | 'multi_agent'>;
  repeatCount: number;
  enableJudge?: boolean;
  judgeSampleSize?: number;
  skipJudge?: boolean;
}): number {
  const perAlert: Record<'plain_llm' | 'single_agent' | 'multi_agent', number> = {
    plain_llm: 1,
    single_agent: 2,
    multi_agent: 6,
  };
  const alerts = Math.max(0, Math.round(params.alertCount));
  const reps = Math.max(1, Math.round(params.repeatCount));
  const judgeEnabled = params.enableJudge === true && params.skipJudge !== true;
  const judgeN = Math.max(1, Math.min(64, Math.round(params.judgeSampleSize ?? 10)));
  let total = 0;
  for (const arch of params.architectures) {
    total += alerts * reps * (perAlert[arch] ?? 1);
    if (judgeEnabled && alerts > 0) {
      total += Math.min(judgeN, alerts);
    }
  }
  return total;
}

export function estimateSecurityLabLiveCalls(params: {
  action: 'live16' | 'suite' | 'before_after' | 'single' | 'custom';
  payloadCount?: number;
  executionMode: 'live_gemini' | 'deterministic_controls';
}): number {
  if (params.action === 'live16') {
    return 16 * 2 * 2;
  }
  if (params.executionMode === 'deterministic_controls') {
    return 0;
  }
  const count = Math.max(0, Math.round(params.payloadCount ?? 0));
  switch (params.action) {
    case 'single':
      return 2;
    case 'custom':
      return 4;
    case 'before_after':
      return count * 4;
    case 'suite':
    default:
      return count * 2;
  }
}

