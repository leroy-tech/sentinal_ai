import {
  GoogleGenAI,
  ThinkingLevel,
  Type,
  type Content,
  type FunctionDeclaration,
  type GenerateContentResponse,
  type Schema,
} from '@google/genai';

export { ThinkingLevel, Type };

export const DEFAULT_REASONING_MODEL = 'gemini-4-hydrogen';
export const DEFAULT_EMBEDDING_MODEL = 'gemini-embedding-2';

export interface GeminiUsage {
  inputTokens: number;
  outputTokens: number;
}

export interface StructuredGeminiOptions<T> {
  model?: string;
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
  durationMs: number;
}

export interface FunctionCallingTurnOptions {
  model?: string;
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

export function formatCompactGeminiError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const codeMatch = raw.match(/"code":\s*(\d+)/);
  const msgMatch = raw.match(/"message":\s*"([^"]+)"/);
  if (codeMatch && msgMatch) {
    const cleanMsg = msgMatch[1].split('\\n')[0].slice(0, 140);
    return `HTTP ${codeMatch[1]}: ${cleanMsg}`;
  }
  return raw.slice(0, 160);
}

export function classifyGeminiErrorMessage(err: unknown): {
  kind: 'missing_key' | 'auth_invalid' | 'daily_quota' | 'rate_limit' | 'timeout' | 'other';
  userMessage: string;
} {
  const raw = err instanceof Error ? err.message : String(err);
  const compact = formatCompactGeminiError(err);

  if (raw.includes('GEMINI_API_KEY is not configured')) {
    return {
      kind: 'missing_key',
      userMessage:
        'GEMINI_API_KEY is not configured. Add a Gemini API key in Settings > Secrets to enable live embeddings and grounded synthesis.',
    };
  }
  if (raw.includes('API_KEY_INVALID') || raw.includes('PERMISSION_DENIED') || raw.includes('403')) {
    return {
      kind: 'auth_invalid',
      userMessage: `Gemini API key rejected (${compact}). Verify your key in Settings > Secrets.`,
    };
  }
  if (isDailyQuotaError(err)) {
    return {
      kind: 'daily_quota',
      userMessage: `Gemini daily API quota reached (${compact}). Switch to a paid key in Settings > Secrets or retry after quota reset.`,
    };
  }
  if (raw.includes('429') || raw.includes('RESOURCE_EXHAUSTED')) {
    return {
      kind: 'rate_limit',
      userMessage: `Gemini API rate limit exceeded (${compact}). Wait a few seconds and retry.`,
    };
  }
  if (raw.includes('timed out') || raw.includes('504')) {
    return {
      kind: 'timeout',
      userMessage: `Gemini API request timed out (${compact}). Try reducing batch size or retrying.`,
    };
  }
  return {
    kind: 'other',
    userMessage: `Gemini API request failed (${compact}).`,
  };
}

function isRetryableError(err: unknown): boolean {
  if (isDailyQuotaError(err)) return false;
  const msg = err instanceof Error ? err.message : String(err);
  return (
    msg.includes('429') ||
    msg.includes('503') ||
    msg.includes('RESOURCE_EXHAUSTED') ||
    msg.includes('UNAVAILABLE') ||
    msg.includes('timed out') ||
    msg.includes('ECONNRESET')
  );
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

async function withRetry<T>(
  fn: () => Promise<T>,
  maxRetries: number,
  baseDelayMs = 950,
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
      const jitter = Math.floor(Math.random() * 250);
      const delay = baseDelayMs * Math.pow(2, attempt) + jitter;
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }
  throw lastError;
}

export async function generateStructuredJson<T>(
  options: StructuredGeminiOptions<T>,
): Promise<StructuredGeminiResult<T>> {
  const ai = getGeminiClient();
  const model = options.model ?? DEFAULT_REASONING_MODEL;
  const timeoutMs = options.timeoutMs ?? 25000;
  const maxRetries = options.maxRetries ?? 2;
  const startedAt = Date.now();

  return withRetry(async () => {
    const config: Record<string, unknown> = {
      systemInstruction: options.systemInstruction,
      responseMimeType: 'application/json',
      responseSchema: options.responseSchema,
    };
    if (typeof options.temperature === 'number') {
      config.temperature = options.temperature;
    }
    if (options.thinkingLevel && model.startsWith('gemini-4')) {
      config.thinkingConfig = { thinkingLevel: options.thinkingLevel };
    }

    const response = await withTimeout(
      ai.models.generateContent({
        model,
        contents: options.prompt,
        config,
      }),
      timeoutMs,
      `Gemini generateContent (${model})`,
    );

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
      model,
      durationMs: Math.max(0, Date.now() - startedAt),
    };
  }, maxRetries);
}

export async function generateFunctionCallingTurn(
  options: FunctionCallingTurnOptions,
): Promise<{
  response: GenerateContentResponse;
  usage: GeminiUsage;
  model: string;
  durationMs: number;
}> {
  const ai = getGeminiClient();
  const model = options.model ?? DEFAULT_REASONING_MODEL;
  const timeoutMs = options.timeoutMs ?? 25000;
  const maxRetries = options.maxRetries ?? 2;
  const startedAt = Date.now();

  return withRetry(async () => {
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
    if (options.thinkingLevel && model.startsWith('gemini-4')) {
      config.thinkingConfig = { thinkingLevel: options.thinkingLevel };
    }

    const response = await withTimeout(
      ai.models.generateContent({
        model,
        contents: options.contents,
        config,
      }),
      timeoutMs,
      `Gemini tool turn (${model})`,
    );

    return {
      response,
      usage: extractUsage(response),
      model,
      durationMs: Math.max(0, Date.now() - startedAt),
    };
  }, maxRetries);
}

export async function embedTexts(
  texts: string[],
  model = DEFAULT_EMBEDDING_MODEL,
  timeoutMs = 20000,
  maxRetries = 3,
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
      const result = await withTimeout(
        ai.models.embedContent({
          model,
          contents: formattedContents,
        }),
        timeoutMs,
        `Gemini embedContent (${model})`,
      );

      const vectors = (result.embeddings ?? []).map((item) => item.values ?? []);
      return {
        embeddings: vectors,
        model,
        durationMs: Math.max(0, Date.now() - startedAt),
      };
    },
    maxRetries,
    1000,
  );
}
