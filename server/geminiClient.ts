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
  getFallbackModelFor,
  resolveApiModelId,
} from '../src/config/geminiModels.ts';
import {
  extractGemini429Details,
  type Gemini429Details,
  type GeminiQuotaTelemetry,
} from '../src/utils/geminiQuota.ts';

export { ThinkingLevel, Type };
export type { Gemini429Details, GeminiQuotaTelemetry };

export const DEFAULT_REASONING_MODEL = GEMINI_MODELS.generation;
export const DEFAULT_LITE_MODEL = GEMINI_MODELS.lite;
export const DEFAULT_FALLBACK_MODEL = GEMINI_MODELS.fallbackGeneration;
export const DEFAULT_EMBEDDING_MODEL = GEMINI_MODELS.embedding;

export interface GeminiUsage {
  inputTokens: number;
  outputTokens: number;
}

export interface StructuredGeminiOptions<T> {
  model?: string;
  allowFallback?: boolean;
  systemInstruction?: string;
  prompt: string;
  responseSchema: Schema;
  thinkingLevel?: ThinkingLevel;
  temperature?: number;
  timeoutMs?: number;
  maxRetries?: number;
  validate?: (parsed: unknown) => T;
}

export interface StructuredGeminiResult<T> {
  data: T;
  usage: GeminiUsage;
  model: string;
  requestedModel: string;
  usedFallbackModel: boolean;
  fallbackError?: string;
  durationMs: number;
}

export interface FunctionCallingTurnOptions {
  model?: string;
  allowFallback?: boolean;
  systemInstruction?: string;
  contents: Content[];
  functionDeclarations: FunctionDeclaration[];
  thinkingLevel?: ThinkingLevel;
  temperature?: number;
  timeoutMs?: number;
  maxRetries?: number;
}

export class GeminiClientError extends Error {
  statusCode: number;
  retryable: boolean;

  constructor(message: string, statusCode = 500, retryable = false) {
    super(message);
    this.name = 'GeminiClientError';
    this.statusCode = statusCode;
    this.retryable = retryable;
  }
}

let cachedClient: GoogleGenAI | null = null;

const quotaTelemetryState: GeminiQuotaTelemetry = {
  liveCallsAttempted: 0,
  liveCallsSucceeded: 0,
  liveCalls429: 0,
  last429: null,
};

export function getGeminiQuotaTelemetry(): GeminiQuotaTelemetry {
  return {
    liveCallsAttempted: quotaTelemetryState.liveCallsAttempted,
    liveCallsSucceeded: quotaTelemetryState.liveCallsSucceeded,
    liveCalls429: quotaTelemetryState.liveCalls429,
    last429: quotaTelemetryState.last429 ? { ...quotaTelemetryState.last429 } : null,
  };
}

function recordGeminiSdkAttempt(activeModel: string): void {
  quotaTelemetryState.liveCallsAttempted += 1;
  void activeModel;
}

function recordGeminiSdkSuccess(): void {
  quotaTelemetryState.liveCallsSucceeded += 1;
}

function recordGeminiSdkError(err: unknown, activeModel: string): void {
  const details = extractGemini429Details(err, activeModel);
  if (details) {
    quotaTelemetryState.liveCalls429 += 1;
    quotaTelemetryState.last429 = details;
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

export function isFallbackEligibleModelError(err: unknown): boolean {
  if (isInvalidKeyOrMissingKeyError(err)) return false;
  if (err instanceof GeminiClientError && err.statusCode === 503 && !err.retryable) {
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
  const raw = err instanceof Error ? err.message : String(err);
  const details429 = extractGemini429Details(raw);
  const codeMatch = raw.match(/"code":\s*(\d+)/);
  const msgMatch = raw.match(/"message":\s*"([^"]+)"/);
  if (codeMatch && msgMatch) {
    const cleanMsg = msgMatch[1].split('\\n')[0].slice(0, 140);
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
  const raw = err instanceof Error ? err.message : String(err);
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
  if (isDailyQuotaError(err)) {
    return {
      kind: 'daily_quota',
      userMessage: `Gemini daily free-tier quota reached (${compact}).`,
    };
  }
  if (raw.includes('429') || raw.includes('RESOURCE_EXHAUSTED')) {
    return {
      kind: 'rate_limit',
      userMessage: `Gemini API rate limit exceeded (${compact}). Retrying with backoff or falling back to ${DEFAULT_FALLBACK_MODEL}.`,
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
  if (isDailyQuotaError(err) || isInvalidKeyOrMissingKeyError(err)) return false;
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

export async function withRetry<T>(
  fn: () => Promise<T>,
  maxRetries: number = GEMINI_RATE_LIMITS.defaultRetries,
  baseDelayMs: number = GEMINI_RATE_LIMITS.baseBackoffMs,
  waitFn: (ms: number) => Promise<void> = sleep,
): Promise<T> {
  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (attempt === maxRetries || !isRetryableError(err)) {
        throw err;
      }
      const jitter = Math.floor(Math.random() * Math.min(250, Math.max(10, Math.floor(baseDelayMs * 0.25))));
      const expDelay = baseDelayMs * Math.pow(2, attempt) + jitter;
      const hintDelay = parseRetryDelayMs(err);
      const delay = hintDelay ? Math.min(20000, Math.max(hintDelay, expDelay)) : Math.min(12000, expDelay);
      await waitFn(delay);
    }
  }
  throw lastError;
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
    params.defaultModel ?? DEFAULT_REASONING_MODEL,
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
  const ai = getGeminiClient();
  const timeoutMs = options.timeoutMs ?? 25000;
  const maxRetries = options.maxRetries ?? GEMINI_RATE_LIMITS.defaultRetries;
  const startedAt = Date.now();

  const exec = await executeWithModelFallback({
    requestedModel: options.model,
    defaultModel: DEFAULT_REASONING_MODEL,
    allowFallback: options.allowFallback ?? true,
    run: (activeModel) =>
      withRetry(async () => {
        const config: Record<string, unknown> = {
          systemInstruction: options.systemInstruction,
          responseMimeType: 'application/json',
          responseSchema: options.responseSchema,
        };
        if (typeof options.temperature === 'number') {
          config.temperature = options.temperature;
        }
        if (options.thinkingLevel && activeModel.startsWith('gemini-4')) {
          config.thinkingConfig = { thinkingLevel: options.thinkingLevel };
        }

        recordGeminiSdkAttempt(activeModel);
        let response: GenerateContentResponse;
        try {
          response = await withTimeout(
            ai.models.generateContent({
              model: activeModel,
              contents: options.prompt,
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
      }, maxRetries),
  });

  return {
    data: exec.result.data,
    usage: exec.result.usage,
    model: exec.actualModel,
    requestedModel: exec.requestedModel,
    usedFallbackModel: exec.usedFallbackModel,
    fallbackError: exec.fallbackError,
    durationMs: Math.max(0, Date.now() - startedAt),
  };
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
}> {
  const ai = getGeminiClient();
  const timeoutMs = options.timeoutMs ?? 25000;
  const maxRetries = options.maxRetries ?? GEMINI_RATE_LIMITS.defaultRetries;
  const startedAt = Date.now();

  const exec = await executeWithModelFallback({
    requestedModel: options.model,
    defaultModel: DEFAULT_REASONING_MODEL,
    allowFallback: options.allowFallback ?? true,
    run: (activeModel) =>
      withRetry(async () => {
        const config: Record<string, unknown> = {
          systemInstruction: options.systemInstruction,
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

        recordGeminiSdkAttempt(activeModel);
        let response: GenerateContentResponse;
        try {
          response = await withTimeout(
            ai.models.generateContent({
              model: activeModel,
              contents: options.contents,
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
      }, maxRetries),
  });

  return {
    response: exec.result.response,
    usage: exec.result.usage,
    model: exec.actualModel,
    requestedModel: exec.requestedModel,
    usedFallbackModel: exec.usedFallbackModel,
    fallbackError: exec.fallbackError,
    durationMs: Math.max(0, Date.now() - startedAt),
  };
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

  const ai = getGeminiClient();
  const startedAt = Date.now();

  return withRetry(
    async () => {
      const formattedContents = texts.map((text) => ({
        parts: [{ text }],
      }));
      recordGeminiSdkAttempt(model);
      let result;
      try {
        result = await withTimeout(
          ai.models.embedContent({
            model,
            contents: formattedContents,
          }),
          timeoutMs,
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
