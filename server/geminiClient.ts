import fs from 'node:fs';
import path from 'node:path';
import {
  GoogleGenAI,
  ThinkingLevel,
  Type,
  type Content,
  type FunctionDeclaration,
  type GenerateContentResponse,
  type Schema,
} from '@google/genai';
import {
  GEMINI_MODELS,
  GEMINI_RATE_LIMITS,
  getConfiguredDefaultGenerationModel,
  getFallbackModelFor,
  resolveApiModelId,
  type AllowedGenerationModel,
} from '../src/config/geminiModels.ts';
import {
  createModelExhaustionRecord,
  DEFAULT_DAILY_QUOTA_BUDGET,
  extractGemini429Details,
  formatDailyExhaustedMessage,
  getPacificDateKey,
  mergeAndPruneExhaustedModels,
  parseQuotaLimitNumber,
  type Gemini429Details,
  type GeminiQuotaTelemetry,
  type ModelQuotaExhaustionRecord,
} from '../src/utils/geminiQuota.ts';
import {
  formatGlobalDailyBudgetMessage,
  getGlobalDailyCallBudget,
  redactSensitiveSecrets,
} from './abuseProtection.ts';
import {
  redactContentsForLlm,
  redactTextForLlm,
} from './piiRedactor.ts';
import {
  clampMaxOutputTokens,
  clampRequestTimeoutMs,
  estimateTokenCount,
  estimateUnknownContentChars,
  getMaxInputTokensLimit,
  isEnvLiveModeLockedOff,
  isLiveModeAllowed,
} from './runtimeControls.ts';

export { ThinkingLevel, Type };
export type { Gemini429Details, GeminiQuotaTelemetry, ModelQuotaExhaustionRecord };

export const DEFAULT_REASONING_MODEL = GEMINI_MODELS.generation;
export const DEFAULT_LITE_MODEL = GEMINI_MODELS.lite;
export const DEFAULT_EMBEDDING_MODEL = GEMINI_MODELS.embedding;

export function getDefaultReasoningModel(): AllowedGenerationModel {
  return getConfiguredDefaultGenerationModel();
}

export function getDefaultLiteModel(): AllowedGenerationModel {
  return getConfiguredDefaultGenerationModel();
}

export interface GeminiUsage {
  inputTokens: number;
  outputTokens: number;
}

export interface RetryTelemetryRef {
  attemptCount?: number;
  retryCount: number;
  retryWaitMs: number;
  failedAttemptDurationMs: number;
  lastAttemptDurationMs: number;
}

export interface RetryTelemetryResult<T> {
  value: T;
  attemptCount: number;
  retryCount: number;
  retryWaitMs: number;
  failedAttemptDurationMs: number;
  lastAttemptDurationMs: number;
  totalDurationMs: number;
}

export interface StructuredGeminiOptions<T> {
  model?: string;
  allowFallback?: boolean;
  systemInstruction?: string;
  prompt: string;
  responseSchema: Schema;
  thinkingLevel?: ThinkingLevel;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  maxRetries?: number;
  waitFn?: (ms: number) => Promise<void>;
  skipInnerTemporaryServerRetry?: boolean;
  validate?: (parsed: unknown) => T;
  telemetryRef?: RetryTelemetryRef;
}

export interface StructuredGeminiResult<T> {
  data: T;
  usage: GeminiUsage;
  model: string;
  requestedModel: string;
  usedFallbackModel: boolean;
  fallbackError?: string;
  durationMs: number;
  finalAttemptLatencyMs: number;
  attemptCount?: number;
  retryCount: number;
  retryWaitMs: number;
  failedAttemptDurationMs: number;
}

export interface FunctionCallingTurnOptions {
  model?: string;
  allowFallback?: boolean;
  systemInstruction?: string;
  contents: Content[];
  functionDeclarations: FunctionDeclaration[];
  thinkingLevel?: ThinkingLevel;
  temperature?: number;
  maxOutputTokens?: number;
  timeoutMs?: number;
  maxRetries?: number;
  waitFn?: (ms: number) => Promise<void>;
  skipInnerTemporaryServerRetry?: boolean;
  telemetryRef?: RetryTelemetryRef;
}

export class GeminiClientError extends Error {
  statusCode: number;
  retryable: boolean;
  quotaExhaustedBlock: boolean;
  errorCode?: string;

  constructor(
    message: string,
    statusCode = 500,
    retryable = false,
    options?: { quotaExhaustedBlock?: boolean; errorCode?: string },
  ) {
    super(message);
    this.name = 'GeminiClientError';
    this.statusCode = statusCode;
    this.retryable = retryable;
    this.quotaExhaustedBlock = Boolean(options?.quotaExhaustedBlock);
    this.errorCode = options?.errorCode;
  }
}

export function assertLiveModeAllowed(): void {
  if (!isLiveModeAllowed()) {
    const reason = isEnvLiveModeLockedOff()
      ? 'Live mode is disabled by the server-side kill switch (LIVE_MODE_ENABLED=false). Deterministic checks and Demo mode remain available.'
      : 'Live mode is paused by the server-side kill switch. Re-enable it in Settings or switch to Demo mode.';
    throw new GeminiClientError(reason, 503, false, { errorCode: 'LIVE_MODE_DISABLED' });
  }
}

export function assertInputTokenLimit(estimatedChars: number, label: string): void {
  const maxTokens = getMaxInputTokensLimit();
  const estimatedTokens = estimateTokenCount('x'.repeat(Math.max(0, estimatedChars)));
  if (estimatedTokens > maxTokens) {
    throw new GeminiClientError(
      `${label} exceeds the per-request input token limit (~${estimatedTokens.toLocaleString()} estimated tokens > ${maxTokens.toLocaleString()} max). Shorten the input or raise GEMINI_MAX_INPUT_TOKENS.`,
      400,
      false,
      { errorCode: 'INPUT_TOKEN_LIMIT_EXCEEDED' },
    );
  }
}

let cachedClient: GoogleGenAI | null = null;
let testClientOverride: GoogleGenAI | null = null;

interface PersistedQuotaState {
  datePt: string;
  liveCallsAttempted: number;
  liveCallsSucceeded: number;
  liveCalls429: number;
  countsByModel: Record<string, number>;
  limitsByModel: Record<string, number>;
  manualSyncRevision: number;
  last429: Gemini429Details | null;
  exhaustedModels: Record<string, ModelQuotaExhaustionRecord>;
}

export function getServerQuotaStateFilePath(): string {
  const custom = process.env.SENTINEL_QUOTA_STATE_FILE?.trim();
  return custom || path.resolve(process.cwd(), '.sentinel-quota-state.json');
}

function createFreshQuotaState(nowMs = Date.now()): PersistedQuotaState {
  return {
    datePt: getPacificDateKey(nowMs),
    liveCallsAttempted: 0,
    liveCallsSucceeded: 0,
    liveCalls429: 0,
    countsByModel: {},
    limitsByModel: {},
    manualSyncRevision: 0,
    last429: null,
    exhaustedModels: {},
  };
}

let loadedQuotaFilePath: string | null = null;
let quotaTelemetryState: PersistedQuotaState = createFreshQuotaState();

function saveQuotaStateToDisk(): void {
  const filePath = getServerQuotaStateFilePath();
  try {
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(filePath, JSON.stringify(quotaTelemetryState, null, 2), 'utf-8');
    loadedQuotaFilePath = filePath;
  } catch {
    // Do not crash inference if filesystem is temporarily read-only
  }
}

function ensureQuotaStateLoaded(nowMs = Date.now()): PersistedQuotaState {
  const targetPath = getServerQuotaStateFilePath();
  if (loadedQuotaFilePath !== targetPath) {
    loadedQuotaFilePath = targetPath;
    quotaTelemetryState = createFreshQuotaState(nowMs);
    try {
      if (fs.existsSync(targetPath)) {
        const raw = fs.readFileSync(targetPath, 'utf-8');
        const parsed = JSON.parse(raw) as Partial<PersistedQuotaState>;
        if (parsed && typeof parsed === 'object') {
          const countsByModel: Record<string, number> = {};
          if (parsed.countsByModel && typeof parsed.countsByModel === 'object') {
            for (const [k, v] of Object.entries(parsed.countsByModel)) {
              if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
                countsByModel[resolveApiModelId(k, k)] = Math.round(v);
              }
            }
          }
          const limitsByModel: Record<string, number> = {};
          if (parsed.limitsByModel && typeof parsed.limitsByModel === 'object') {
            for (const [k, v] of Object.entries(parsed.limitsByModel)) {
              if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
                limitsByModel[resolveApiModelId(k, k)] = Math.round(v);
              }
            }
          }
          quotaTelemetryState = {
            datePt: typeof parsed.datePt === 'string' && parsed.datePt ? parsed.datePt : getPacificDateKey(nowMs),
            liveCallsAttempted:
              typeof parsed.liveCallsAttempted === 'number' && parsed.liveCallsAttempted >= 0
                ? parsed.liveCallsAttempted
                : 0,
            liveCallsSucceeded:
              typeof parsed.liveCallsSucceeded === 'number' && parsed.liveCallsSucceeded >= 0
                ? parsed.liveCallsSucceeded
                : 0,
            liveCalls429:
              typeof parsed.liveCalls429 === 'number' && parsed.liveCalls429 >= 0
                ? parsed.liveCalls429
                : 0,
            countsByModel,
            limitsByModel,
            manualSyncRevision:
              typeof parsed.manualSyncRevision === 'number' && parsed.manualSyncRevision >= 0
                ? parsed.manualSyncRevision
                : 0,
            last429: parsed.last429 ?? null,
            exhaustedModels: mergeAndPruneExhaustedModels(parsed.exhaustedModels ?? {}, undefined, nowMs),
          };
        }
      }
    } catch {
      quotaTelemetryState = createFreshQuotaState(nowMs);
    }
  }

  const todayPt = getPacificDateKey(nowMs);
  if (quotaTelemetryState.datePt !== todayPt) {
    quotaTelemetryState = {
      ...createFreshQuotaState(nowMs),
      datePt: todayPt,
      exhaustedModels: mergeAndPruneExhaustedModels(quotaTelemetryState.exhaustedModels, undefined, nowMs),
    };
    saveQuotaStateToDisk();
  }

  return quotaTelemetryState;
}

export function setGeminiClientForTests(mockClient: GoogleGenAI | null): void {
  testClientOverride = mockClient;
  if (!mockClient) {
    cachedClient = null;
  }
}

export function reloadServerQuotaStateFromDisk(nowMs = Date.now()): GeminiQuotaTelemetry {
  loadedQuotaFilePath = null;
  ensureQuotaStateLoaded(nowMs);
  return getGeminiQuotaTelemetry(nowMs);
}

export function getServerExhaustedModels(
  nowMs = Date.now(),
): Record<string, ModelQuotaExhaustionRecord> {
  const state = ensureQuotaStateLoaded(nowMs);
  const pruned = mergeAndPruneExhaustedModels(state.exhaustedModels ?? {}, undefined, nowMs);
  if (Object.keys(pruned).length !== Object.keys(state.exhaustedModels ?? {}).length) {
    state.exhaustedModels = pruned;
    saveQuotaStateToDisk();
  }
  return Object.fromEntries(
    Object.entries(pruned).map(([model, rec]) => [model, { ...rec }]),
  );
}

export function markServerModelExhaustedIfDaily429(
  err: unknown,
  activeModel: string,
  nowMs = Date.now(),
): ModelQuotaExhaustionRecord | null {
  const details =
    typeof err === 'object' &&
    err !== null &&
    'quotaName' in err &&
    'rawMessage' in err &&
    'model' in err
      ? (err as Gemini429Details)
      : extractGemini429Details(err, activeModel);

  const record = createModelExhaustionRecord(details ?? err, activeModel, nowMs);
  if (!record) return null;

  const state = ensureQuotaStateLoaded(nowMs);
  const limit = parseQuotaLimitNumber(details?.quotaLimit) ?? DEFAULT_DAILY_QUOTA_BUDGET;
  state.limitsByModel[record.model] = Math.max(state.limitsByModel[record.model] ?? 0, limit);
  state.countsByModel[record.model] = Math.max(state.countsByModel[record.model] ?? 0, limit);
  state.exhaustedModels = mergeAndPruneExhaustedModels(
    state.exhaustedModels ?? {},
    { [record.model]: record },
    nowMs,
  );
  saveQuotaStateToDisk();
  return { ...record };
}

export function assertServerModelNotExhausted(model: string, nowMs = Date.now()): void {
  const activeMap = getServerExhaustedModels(nowMs);
  const resolved = resolveApiModelId(model, model);
  const record = activeMap[resolved] ?? activeMap[model];
  if (record && record.exhaustedUntilMs > nowMs) {
    throw new GeminiClientError(
      formatDailyExhaustedMessage(record.exhaustedUntilMs),
      429,
      false,
      { quotaExhaustedBlock: true },
    );
  }
}

export function clearServerQuotaExhaustionForTests(nowMs = Date.now()): void {
  quotaTelemetryState = createFreshQuotaState(nowMs);
  loadedQuotaFilePath = getServerQuotaStateFilePath();
  saveQuotaStateToDisk();
}

export function syncServerModelUsedCalls(
  model: string,
  usedCalls: number,
  nowMs = Date.now(),
): GeminiQuotaTelemetry {
  const state = ensureQuotaStateLoaded(nowMs);
  const resolved = resolveApiModelId(model, DEFAULT_REASONING_MODEL);
  const sanitized = Math.max(0, Math.min(50_000, Math.round(usedCalls || 0)));
  const activeExhaustion = getServerExhaustedModels(nowMs)[resolved];
  const activeLimit = state.limitsByModel[resolved] ?? DEFAULT_DAILY_QUOTA_BUDGET;

  state.countsByModel[resolved] = activeExhaustion
    ? Math.max(sanitized, activeLimit)
    : sanitized;
  state.manualSyncRevision += 1;
  saveQuotaStateToDisk();
  return getGeminiQuotaTelemetry(nowMs);
}

export function assertGlobalDailyBudgetNotExceeded(nowMs = Date.now()): void {
  const state = ensureQuotaStateLoaded(nowMs);
  const budget = getGlobalDailyCallBudget();
  if (state.liveCallsAttempted >= budget) {
    throw new GeminiClientError(
      formatGlobalDailyBudgetMessage(state.liveCallsAttempted, budget),
      429,
      false,
      { quotaExhaustedBlock: true },
    );
  }
}

export function getGeminiQuotaTelemetry(nowMs = Date.now()): GeminiQuotaTelemetry {
  const state = ensureQuotaStateLoaded(nowMs);
  const globalDailyBudget = getGlobalDailyCallBudget();
  const globalDailyRemaining = Math.max(0, globalDailyBudget - state.liveCallsAttempted);
  return {
    datePt: state.datePt,
    liveCallsAttempted: state.liveCallsAttempted,
    liveCallsSucceeded: state.liveCallsSucceeded,
    liveCalls429: state.liveCalls429,
    globalDailyBudget,
    globalDailyRemaining,
    countsByModel: { ...state.countsByModel },
    limitsByModel: { ...state.limitsByModel },
    manualSyncRevision: state.manualSyncRevision,
    last429: state.last429 ? { ...state.last429 } : null,
    exhaustedModels: getServerExhaustedModels(nowMs),
  };
}

export function recordGeminiSdkAttempt(activeModel: string, nowMs = Date.now()): void {
  const state = ensureQuotaStateLoaded(nowMs);
  const resolved = resolveApiModelId(activeModel, activeModel || DEFAULT_REASONING_MODEL);
  state.liveCallsAttempted += 1;
  state.countsByModel[resolved] = (state.countsByModel[resolved] ?? 0) + 1;
  saveQuotaStateToDisk();
}

function recordGeminiSdkSuccess(): void {
  const state = ensureQuotaStateLoaded();
  state.liveCallsSucceeded += 1;
  saveQuotaStateToDisk();
}

function recordGeminiSdkError(err: unknown, activeModel: string, nowMs = Date.now()): void {
  const state = ensureQuotaStateLoaded(nowMs);
  const details = extractGemini429Details(err, activeModel);
  if (details) {
    state.liveCalls429 += 1;
    state.last429 = details;
    const rec = markServerModelExhaustedIfDaily429(details, activeModel, nowMs);
    if (!rec) {
      saveQuotaStateToDisk();
    }
  }
}

export function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function isGeminiConfigured(): boolean {
  return Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0);
}

export function getGeminiClient(): GoogleGenAI {
  if (testClientOverride) {
    return testClientOverride;
  }
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    throw new GeminiClientError(
      'GEMINI_API_KEY is not configured in server environment secrets.',
      503,
      false,
    );
  }
  if (!cachedClient) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
  }
  return cachedClient;
}

function extractUsage(response: GenerateContentResponse): GeminiUsage {
  const meta = response.usageMetadata;
  return {
    inputTokens: meta?.promptTokenCount ?? 0,
    outputTokens: meta?.candidatesTokenCount ?? 0,
  };
}

export function isDailyQuotaError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes('PerDay') || msg.includes('per day');
}

export function isInvalidKeyOrMissingKeyError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return (
    msg.includes('GEMINI_API_KEY is not configured') ||
    msg.includes('API_KEY_INVALID') ||
    msg.includes('API key not valid') ||
    msg.includes('invalid api key')
  );
}

export function isQuotaExhaustedBlockError(err: unknown): boolean {
  if (err instanceof GeminiClientError && err.quotaExhaustedBlock) return true;
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    msg.includes('live runs are paused.') ||
    msg.includes('global daily demo budget reached')
  );
}

export function isFallbackEligibleModelError(err: unknown): boolean {
  if (isQuotaExhaustedBlockError(err)) return false;
  if (isInvalidKeyOrMissingKeyError(err)) return false;
  if (
    err instanceof GeminiClientError &&
    (err.errorCode === 'LIVE_MODE_DISABLED' ||
      err.errorCode === 'INPUT_TOKEN_LIMIT_EXCEEDED' ||
      (err.statusCode === 503 && !err.retryable) ||
      (err.statusCode === 400 && !err.retryable))
  ) {
    return false;
  }
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    msg.includes('403') ||
    msg.includes('permission_denied') ||
    msg.includes('billing') ||
    msg.includes('paid') ||
    msg.includes('404') ||
    msg.includes('not_found') ||
    msg.includes('not found') ||
    msg.includes('not available') ||
    msg.includes('not supported') ||
    msg.includes('429') ||
    msg.includes('resource_exhausted') ||
    msg.includes('quota') ||
    msg.includes('perday') ||
    msg.includes('per day') ||
    msg.includes('503') ||
    msg.includes('unavailable') ||
    msg.includes('timed out')
  );
}

export function formatCompactGeminiError(err: unknown): string {
  const raw = redactSensitiveSecrets(err instanceof Error ? err.message : String(err));
  const details429 = extractGemini429Details(raw);
  const codeMatch = raw.match(/"code":\s*(\d+)/);
  const msgMatch = raw.match(/"message":\s*"([^"]+)"/);
  if (codeMatch && msgMatch) {
    const cleanMsg = redactSensitiveSecrets(msgMatch[1].split('\\n')[0].slice(0, 140));
    if (details429 && codeMatch[1] === '429') {
      const metaParts = [
        details429.model !== 'unknown' ? `model=${details429.model}` : null,
        `quota=${details429.quotaName}`,
        details429.quotaLimit ? `limit=${details429.quotaLimit}` : null,
        details429.retryDelay !== 'Not specified' ? `retryDelay=${details429.retryDelay}` : null,
      ].filter(Boolean);
      return `HTTP 429: ${cleanMsg} [${metaParts.join(', ')}]`;
    }
    return `HTTP ${codeMatch[1]}: ${cleanMsg}`;
  }
  if (raw.startsWith('Primary (') || (details429 && raw.includes('429'))) {
    return raw.slice(0, 340);
  }
  return raw.slice(0, 200);
}

export function classifyGeminiErrorMessage(err: unknown): {
  kind:
    | 'missing_key'
    | 'auth_invalid'
    | 'permission_billing'
    | 'model_unavailable'
    | 'daily_quota'
    | 'rate_limit'
    | 'timeout'
    | 'other';
  userMessage: string;
} {
  const raw = redactSensitiveSecrets(err instanceof Error ? err.message : String(err));
  const lower = raw.toLowerCase();
  const compact = formatCompactGeminiError(err);

  if (raw.includes('GEMINI_API_KEY is not configured')) {
    return {
      kind: 'missing_key',
      userMessage:
        'GEMINI_API_KEY is not configured. Add a Gemini API key in Settings > Secrets to enable live Gemini inference.',
    };
  }
  if (raw.includes('API_KEY_INVALID') || lower.includes('api key not valid')) {
    return {
      kind: 'auth_invalid',
      userMessage: `Gemini API key rejected (${compact}). Verify your key in Settings > Secrets.`,
    };
  }
  if (isQuotaExhaustedBlockError(err)) {
    return {
      kind: 'daily_quota',
      userMessage: raw,
    };
  }
  if (isDailyQuotaError(err)) {
    return {
      kind: 'daily_quota',
      userMessage: `Gemini daily free-tier quota reached (${compact}).`,
    };
  }
  if (raw.includes('429') || raw.includes('RESOURCE_EXHAUSTED')) {
    return {
      kind: 'rate_limit',
      userMessage: `Gemini API rate limit exceeded (${compact}). Retrying with exponential backoff (automatic model switching disabled).`,
    };
  }
  if (
    raw.includes('PERMISSION_DENIED') ||
    raw.includes('403') ||
    lower.includes('billing') ||
    lower.includes('paid')
  ) {
    return {
      kind: 'permission_billing',
      userMessage: `Gemini permission or billing restriction (${compact}).`,
    };
  }
  if (
    raw.includes('NOT_FOUND') ||
    raw.includes('404') ||
    lower.includes('not available') ||
    lower.includes('not supported')
  ) {
    return {
      kind: 'model_unavailable',
      userMessage: `Requested Gemini model unavailable (${compact}).`,
    };
  }
  if (raw.includes('timed out') || raw.includes('504')) {
    return {
      kind: 'timeout',
      userMessage: `Gemini API request timed out (${compact}). Try enabling Free-tier mode or lowering concurrency.`,
    };
  }
  return {
    kind: 'other',
    userMessage: `Gemini API request failed (${compact}).`,
  };
}

export function isRetryableError(err: unknown): boolean {
  if (isQuotaExhaustedBlockError(err) || isDailyQuotaError(err) || isInvalidKeyOrMissingKeyError(err)) {
    return false;
  }
  if (
    err instanceof GeminiClientError &&
    !err.retryable &&
    (err.errorCode === 'LIVE_MODE_DISABLED' || err.errorCode === 'INPUT_TOKEN_LIMIT_EXCEEDED')
  ) {
    return false;
  }
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (
    msg.includes('429') ||
    msg.includes('resource_exhausted') ||
    msg.includes('rate limit')
  ) {
    return true;
  }
  if (
    msg.includes('403') ||
    msg.includes('permission_denied') ||
    msg.includes('billing') ||
    msg.includes('404') ||
    msg.includes('not_found')
  ) {
    return false;
  }
  return (
    msg.includes('503') ||
    msg.includes('unavailable') ||
    msg.includes('timed out') ||
    msg.includes('econnreset')
  );
}

export function isTemporaryServerStageError(err: unknown): boolean {
  if (
    isQuotaExhaustedBlockError(err) ||
    isDailyQuotaError(err) ||
    isInvalidKeyOrMissingKeyError(err)
  ) {
    return false;
  }

  const rawStatus =
    err && typeof err === 'object'
      ? Number(
          (err as { statusCode?: unknown; status?: unknown }).statusCode ??
            (err as { status?: unknown }).status ??
            NaN,
        )
      : NaN;

  if (err instanceof GeminiClientError && !err.retryable) {
    return false;
  }
  if (rawStatus === 400 || rawStatus === 401 || rawStatus === 403 || rawStatus === 404 || rawStatus === 429) {
    return false;
  }

  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (
    msg.includes('429') ||
    msg.includes('resource_exhausted') ||
    msg.includes('perday') ||
    msg.includes('per day') ||
    msg.includes('quota') ||
    msg.includes('permission_denied') ||
    msg.includes('not_found') ||
    msg.includes('api_key_invalid') ||
    msg.includes('api key not valid') ||
    /\b40[0134]\b/.test(msg)
  ) {
    return false;
  }

  if (rawStatus === 503 || rawStatus === 504) {
    return true;
  }

  return (
    /\b503\b/.test(msg) ||
    /\b504\b/.test(msg) ||
    msg.includes('high demand') ||
    msg.includes('currently experiencing high demand') ||
    msg.includes('service unavailable') ||
    msg.includes('unavailable') ||
    msg.includes('overloaded') ||
    msg.includes('gateway timeout') ||
    msg.includes('deadline exceeded') ||
    msg.includes('timed out')
  );
}

export function parseRetryDelayMs(err: unknown): number | null {
  const msg = err instanceof Error ? err.message : String(err);
  const jsonDelay = msg.match(/"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"/i);
  if (jsonDelay) {
    const ms = Math.round(Number(jsonDelay[1]) * 1000);
    if (Number.isFinite(ms) && ms > 0) return Math.min(20000, Math.max(250, ms));
  }
  const textDelay = msg.match(/retry in\s+(\d+(?:\.\d+)?)s/i);
  if (textDelay) {
    const ms = Math.round(Number(textDelay[1]) * 1000);
    if (Number.isFinite(ms) && ms > 0) return Math.min(20000, Math.max(250, ms));
  }
  return null;
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new GeminiClientError(`${label} timed out after ${timeoutMs}ms`, 504, true));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function withRetryTelemetry<T>(
  fn: () => Promise<T>,
  maxRetries: number = GEMINI_RATE_LIMITS.defaultRetries,
  baseDelayMs: number = GEMINI_RATE_LIMITS.baseBackoffMs,
  waitFn: (ms: number) => Promise<void> = sleep,
  telemetryRef?: RetryTelemetryRef,
  shouldRetryFn: (err: unknown) => boolean = isRetryableError,
): Promise<RetryTelemetryResult<T>> {
  const totalStart = Date.now();
  let lastError: unknown;
  let attemptCount = 0;
  let retryCount = 0;
  let retryWaitMs = 0;
  let failedAttemptDurationMs = 0;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    attemptCount += 1;
    const attemptStart = Date.now();
    try {
      const value = await fn();
      const lastAttemptDurationMs = Math.max(0, Date.now() - attemptStart);
      if (telemetryRef) {
        telemetryRef.attemptCount = (telemetryRef.attemptCount ?? 0) + attemptCount;
        telemetryRef.retryCount += retryCount;
        telemetryRef.retryWaitMs += retryWaitMs;
        telemetryRef.failedAttemptDurationMs += failedAttemptDurationMs;
        telemetryRef.lastAttemptDurationMs = lastAttemptDurationMs;
      }
      return {
        value,
        attemptCount,
        retryCount,
        retryWaitMs,
        failedAttemptDurationMs,
        lastAttemptDurationMs,
        totalDurationMs: Math.max(0, Date.now() - totalStart),
      };
    } catch (err) {
      const attemptDuration = Math.max(0, Date.now() - attemptStart);
      failedAttemptDurationMs += attemptDuration;
      lastError = err;
      if (attempt === maxRetries || !shouldRetryFn(err)) {
        if (telemetryRef) {
          telemetryRef.attemptCount = (telemetryRef.attemptCount ?? 0) + attemptCount;
          telemetryRef.retryCount += retryCount;
          telemetryRef.retryWaitMs += retryWaitMs;
          telemetryRef.failedAttemptDurationMs += failedAttemptDurationMs;
          telemetryRef.lastAttemptDurationMs = attemptDuration;
        }
        throw err;
      }
      retryCount += 1;
      const jitter = Math.floor(Math.random() * Math.min(250, Math.max(10, Math.floor(baseDelayMs * 0.25))));
      const expDelay = baseDelayMs * Math.pow(2, attempt) + jitter;
      const hintDelay = parseRetryDelayMs(err);
      const delay = hintDelay ? Math.min(20000, Math.max(hintDelay, expDelay)) : Math.min(12000, expDelay);
      const waitStart = Date.now();
      await waitFn(delay);
      const actualWait = Date.now() - waitStart;
      retryWaitMs += actualWait > 0 ? actualWait : delay;
    }
  }
  throw lastError;
}

export async function withRetry<T>(
  fn: () => Promise<T>,
  maxRetries: number = GEMINI_RATE_LIMITS.defaultRetries,
  baseDelayMs: number = GEMINI_RATE_LIMITS.baseBackoffMs,
  waitFn: (ms: number) => Promise<void> = sleep,
): Promise<T> {
  const res = await withRetryTelemetry(fn, maxRetries, baseDelayMs, waitFn);
  return res.value;
}

export async function executeWithModelFallback<T>(params: {
  requestedModel?: string;
  defaultModel?: string;
  allowFallback?: boolean;
  run: (activeModel: string) => Promise<T>;
}): Promise<{
  result: T;
  requestedModel: string;
  actualModel: string;
  usedFallbackModel: boolean;
  fallbackError?: string;
}> {
  const primaryModel = resolveApiModelId(
    params.requestedModel,
    params.defaultModel ?? getDefaultReasoningModel(),
  );
  const allowFallback = params.allowFallback ?? true;

  try {
    const result = await params.run(primaryModel);
    return {
      result,
      requestedModel: primaryModel,
      actualModel: primaryModel,
      usedFallbackModel: false,
    };
  } catch (primaryErr) {
    const fallbackModel = getFallbackModelFor(primaryModel);
    if (!allowFallback || !fallbackModel || !isFallbackEligibleModelError(primaryErr)) {
      throw primaryErr;
    }

    const compactPrimary = formatCompactGeminiError(primaryErr);
    try {
      const result = await params.run(fallbackModel);
      return {
        result,
        requestedModel: primaryModel,
        actualModel: fallbackModel,
        usedFallbackModel: true,
        fallbackError: `${primaryModel} failed (${compactPrimary}); fell back to ${fallbackModel}.`,
      };
    } catch (fallbackErr) {
      const compactFallback = formatCompactGeminiError(fallbackErr);
      const statusCode =
        fallbackErr instanceof GeminiClientError
          ? fallbackErr.statusCode
          : primaryErr instanceof GeminiClientError
            ? primaryErr.statusCode
            : 502;
      throw new GeminiClientError(
        `Primary (${primaryModel}) failed: ${compactPrimary} | Fallback (${fallbackModel}) failed: ${compactFallback}`,
        statusCode,
        isRetryableError(fallbackErr),
      );
    }
  }
}

export async function generateStructuredJson<T>(
  options: StructuredGeminiOptions<T>,
): Promise<StructuredGeminiResult<T>> {
  assertLiveModeAllowed();
  const redactedPrompt = redactTextForLlm(options.prompt).text;
  const redactedSystem = options.systemInstruction
    ? redactTextForLlm(options.systemInstruction).text
    : undefined;
  assertInputTokenLimit(
    redactedPrompt.length + (redactedSystem?.length ?? 0),
    'Structured generation prompt',
  );
  const maxOutputTokens = clampMaxOutputTokens(options.maxOutputTokens);
  const ai = getGeminiClient();
  const timeoutMs = clampRequestTimeoutMs(options.timeoutMs);
  const maxRetries = options.maxRetries ?? GEMINI_RATE_LIMITS.defaultRetries;
  const waitFn = options.waitFn ?? sleep;
  const shouldRetryFn = options.skipInnerTemporaryServerRetry
    ? (err: unknown) => isRetryableError(err) && !isTemporaryServerStageError(err)
    : isRetryableError;
  const startedAt = Date.now();
  const localTelemetry: RetryTelemetryRef = {
    attemptCount: 0,
    retryCount: 0,
    retryWaitMs: 0,
    failedAttemptDurationMs: 0,
    lastAttemptDurationMs: 0,
  };

  try {
    const exec = await executeWithModelFallback({
      requestedModel: options.model,
      defaultModel: getDefaultReasoningModel(),
      allowFallback: options.allowFallback ?? true,
      run: (activeModel) =>
        withRetryTelemetry(
          async () => {
            const config: Record<string, unknown> = {
              systemInstruction: redactedSystem,
              responseMimeType: 'application/json',
              responseSchema: options.responseSchema,
              maxOutputTokens,
            };
            if (typeof options.temperature === 'number') {
              config.temperature = options.temperature;
            }
            if (options.thinkingLevel && activeModel.startsWith('gemini-4')) {
              config.thinkingConfig = { thinkingLevel: options.thinkingLevel };
            }

            assertLiveModeAllowed();
            assertGlobalDailyBudgetNotExceeded();
            assertServerModelNotExhausted(activeModel);
            recordGeminiSdkAttempt(activeModel);
            let response: GenerateContentResponse;
            try {
              response = await withTimeout(
                ai.models.generateContent({
                  model: activeModel,
                  contents: redactedPrompt,
                  config,
                }),
                timeoutMs,
                `Gemini generateContent (${activeModel})`,
              );
              recordGeminiSdkSuccess();
            } catch (sdkErr) {
              recordGeminiSdkError(sdkErr, activeModel);
              throw sdkErr;
            }

            const rawText = (response.text ?? '').trim();
            if (!rawText) {
              throw new GeminiClientError('Gemini returned an empty structured response.', 502, true);
            }

            let parsed: unknown;
            try {
              parsed = JSON.parse(rawText);
            } catch {
              throw new GeminiClientError(
                `Gemini returned malformed JSON: ${rawText.slice(0, 160)}`,
                502,
                true,
              );
            }

            const validated = options.validate ? options.validate(parsed) : (parsed as T);
            return {
              data: validated,
              usage: extractUsage(response),
            };
          },
          maxRetries,
          GEMINI_RATE_LIMITS.baseBackoffMs,
          waitFn,
          localTelemetry,
          shouldRetryFn,
        ),
    });

    const totalDuration = Math.max(0, Date.now() - startedAt);
    const finalAttemptLatencyMs = Math.max(
      1,
      exec.result.lastAttemptDurationMs || totalDuration - localTelemetry.retryWaitMs - localTelemetry.failedAttemptDurationMs,
    );

    return {
      data: exec.result.value.data,
      usage: exec.result.value.usage,
      model: exec.actualModel,
      requestedModel: exec.requestedModel,
      usedFallbackModel: exec.usedFallbackModel,
      fallbackError: exec.fallbackError,
      durationMs: totalDuration,
      finalAttemptLatencyMs,
      attemptCount: localTelemetry.attemptCount ?? exec.result.attemptCount,
      retryCount: localTelemetry.retryCount,
      retryWaitMs: localTelemetry.retryWaitMs,
      failedAttemptDurationMs: localTelemetry.failedAttemptDurationMs,
    };
  } finally {
    if (options.telemetryRef) {
      if (typeof localTelemetry.attemptCount === 'number') {
        options.telemetryRef.attemptCount =
          (options.telemetryRef.attemptCount ?? 0) + localTelemetry.attemptCount;
      }
      options.telemetryRef.retryCount += localTelemetry.retryCount;
      options.telemetryRef.retryWaitMs += localTelemetry.retryWaitMs;
      options.telemetryRef.failedAttemptDurationMs += localTelemetry.failedAttemptDurationMs;
      options.telemetryRef.lastAttemptDurationMs = localTelemetry.lastAttemptDurationMs;
    }
  }
}

export async function generateFunctionCallingTurn(
  options: FunctionCallingTurnOptions,
): Promise<{
  response: GenerateContentResponse;
  usage: GeminiUsage;
  model: string;
  requestedModel: string;
  usedFallbackModel: boolean;
  fallbackError?: string;
  durationMs: number;
  finalAttemptLatencyMs: number;
  attemptCount?: number;
  retryCount: number;
  retryWaitMs: number;
  failedAttemptDurationMs: number;
}> {
  assertLiveModeAllowed();
  const redactedSystem = options.systemInstruction
    ? redactTextForLlm(options.systemInstruction).text
    : undefined;
  const redactedContents = redactContentsForLlm(options.contents).contents;
  assertInputTokenLimit(
    estimateUnknownContentChars(redactedContents) + (redactedSystem?.length ?? 0),
    'Function-calling prompt',
  );
  const maxOutputTokens = clampMaxOutputTokens(options.maxOutputTokens);
  const ai = getGeminiClient();
  const timeoutMs = clampRequestTimeoutMs(options.timeoutMs);
  const maxRetries = options.maxRetries ?? GEMINI_RATE_LIMITS.defaultRetries;
  const waitFn = options.waitFn ?? sleep;
  const shouldRetryFn = options.skipInnerTemporaryServerRetry
    ? (err: unknown) => isRetryableError(err) && !isTemporaryServerStageError(err)
    : isRetryableError;
  const startedAt = Date.now();
  const localTelemetry: RetryTelemetryRef = {
    attemptCount: 0,
    retryCount: 0,
    retryWaitMs: 0,
    failedAttemptDurationMs: 0,
    lastAttemptDurationMs: 0,
  };

  try {
    const exec = await executeWithModelFallback({
      requestedModel: options.model,
      defaultModel: getDefaultReasoningModel(),
      allowFallback: options.allowFallback ?? true,
      run: (activeModel) =>
        withRetryTelemetry(
          async () => {
            const config: Record<string, unknown> = {
              systemInstruction: redactedSystem,
              maxOutputTokens,
              tools:
                options.functionDeclarations.length > 0
                  ? [{ functionDeclarations: options.functionDeclarations }]
                  : undefined,
            };
            if (typeof options.temperature === 'number') {
              config.temperature = options.temperature;
            }
            if (options.thinkingLevel && activeModel.startsWith('gemini-4')) {
              config.thinkingConfig = { thinkingLevel: options.thinkingLevel };
            }

            assertLiveModeAllowed();
            assertGlobalDailyBudgetNotExceeded();
            assertServerModelNotExhausted(activeModel);
            recordGeminiSdkAttempt(activeModel);
            let response: GenerateContentResponse;
            try {
              response = await withTimeout(
                ai.models.generateContent({
                  model: activeModel,
                  contents: redactedContents,
                  config,
                }),
                timeoutMs,
                `Gemini tool turn (${activeModel})`,
              );
              recordGeminiSdkSuccess();
            } catch (sdkErr) {
              recordGeminiSdkError(sdkErr, activeModel);
              throw sdkErr;
            }

            return {
              response,
              usage: extractUsage(response),
            };
          },
          maxRetries,
          GEMINI_RATE_LIMITS.baseBackoffMs,
          waitFn,
          localTelemetry,
          shouldRetryFn,
        ),
    });

    const totalDuration = Math.max(0, Date.now() - startedAt);
    const finalAttemptLatencyMs = Math.max(
      1,
      exec.result.lastAttemptDurationMs || totalDuration - localTelemetry.retryWaitMs - localTelemetry.failedAttemptDurationMs,
    );

    return {
      response: exec.result.value.response,
      usage: exec.result.value.usage,
      model: exec.actualModel,
      requestedModel: exec.requestedModel,
      usedFallbackModel: exec.usedFallbackModel,
      fallbackError: exec.fallbackError,
      durationMs: totalDuration,
      finalAttemptLatencyMs,
      attemptCount: localTelemetry.attemptCount ?? exec.result.attemptCount,
      retryCount: localTelemetry.retryCount,
      retryWaitMs: localTelemetry.retryWaitMs,
      failedAttemptDurationMs: localTelemetry.failedAttemptDurationMs,
    };
  } finally {
    if (options.telemetryRef) {
      if (typeof localTelemetry.attemptCount === 'number') {
        options.telemetryRef.attemptCount =
          (options.telemetryRef.attemptCount ?? 0) + localTelemetry.attemptCount;
      }
      options.telemetryRef.retryCount += localTelemetry.retryCount;
      options.telemetryRef.retryWaitMs += localTelemetry.retryWaitMs;
      options.telemetryRef.failedAttemptDurationMs += localTelemetry.failedAttemptDurationMs;
      options.telemetryRef.lastAttemptDurationMs = localTelemetry.lastAttemptDurationMs;
    }
  }
}

export async function embedTexts(
  texts: string[],
  model = DEFAULT_EMBEDDING_MODEL,
  timeoutMs = 20000,
  maxRetries: number = GEMINI_RATE_LIMITS.defaultRetries,
): Promise<{ embeddings: number[][]; model: string; durationMs: number }> {
  if (texts.length === 0) {
    return { embeddings: [], model, durationMs: 0 };
  }

  assertLiveModeAllowed();
  const redactedTexts = texts.map((text) => redactTextForLlm(text).text);
  const totalChars = redactedTexts.reduce((acc, t) => acc + t.length, 0);
  assertInputTokenLimit(totalChars, 'Embedding batch input');
  const clampedTimeoutMs = clampRequestTimeoutMs(timeoutMs);

  const ai = getGeminiClient();
  const startedAt = Date.now();

  return withRetry(
    async () => {
      const formattedContents = redactedTexts.map((text) => ({
        parts: [{ text }],
      }));
      assertLiveModeAllowed();
      assertGlobalDailyBudgetNotExceeded();
      assertServerModelNotExhausted(model);
      recordGeminiSdkAttempt(model);
      let result;
      try {
        result = await withTimeout(
          ai.models.embedContent({
            model,
            contents: formattedContents,
          }),
          clampedTimeoutMs,
          `Gemini embedContent (${model})`,
        );
        recordGeminiSdkSuccess();
      } catch (sdkErr) {
        recordGeminiSdkError(sdkErr, model);
        throw sdkErr;
      }

      const vectors = (result.embeddings ?? []).map((item) => item.values ?? []);
      return {
        embeddings: vectors,
        model,
        durationMs: Math.max(0, Date.now() - startedAt),
      };
    },
    maxRetries,
    GEMINI_RATE_LIMITS.baseBackoffMs,
  );
}
