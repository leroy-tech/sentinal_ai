/**
 * Central Gemini model & rate-limit configuration for SentinelAI.
 * Edit models or free-tier quota guardrails in this single file; both server routes
 * and frontend views import from here.
 */
export const GEMINI_MODELS = {
  /** Primary free-tier-eligible Flash model for structured reasoning & generation */
  generation: 'gemini-4-hydrogen',
  /** Lighter/cheaper free-tier Flash-Lite model used for high-volume batch triage & fallback */
  lite: 'gemini-3.5-flash-lite',
  /** Automatic fallback model when permission, billing, quota, or model-not-available occurs */
  fallbackGeneration: 'gemini-3.5-flash-lite',
  /** Standard Gemini text embedding model for RAG document & query indexing */
  embedding: 'gemini-embedding-2',
  /** Virtual mode identifier for 5-agent hybrid orchestration (Flash planner + Lite specialists) */
  hybridMode: 'hybrid-flash-lite',
} as const;

export const GEMINI_RATE_LIMITS = {
  /** Max retries with exponential backoff on 429 / transient rate limits */
  defaultRetries: 3,
  /** Base backoff in milliseconds (doubles per attempt: 1s, 2s, 4s + jitter) */
  baseBackoffMs: 1000,
  /** Default worker concurrency for batch evaluations & security suite */
  defaultConcurrency: 2,
  /** Minimum delay (ms) between queued calls to smooth free-tier RPM spikes */
  defaultCallDelayMs: 250,
  /** Free-tier mode guardrails (keeps evaluation runs within free-tier quotas) */
  freeTierMaxEvalAlerts: 12,
  freeTierMaxRepeats: 1,
  freeTierConcurrency: 1,
  freeTierCallDelayMs: 650,
} as const;

export interface GeminiModelOption {
  value: string;
  label: string;
  description: string;
}

export const GEMINI_GENERATION_OPTIONS: GeminiModelOption[] = [
  {
    value: GEMINI_MODELS.generation,
    label: `${GEMINI_MODELS.generation} (Gemini Flash · Free-tier)`,
    description: 'Balanced free-tier Flash reasoning; automatically falls back to Flash-Lite if quota/permission blocks.',
  },
  {
    value: GEMINI_MODELS.lite,
    label: `${GEMINI_MODELS.lite} (Flash-Lite · Fastest / Lowest Quota)`,
    description: 'Lightweight free-tier model ideal for high-volume triage, RAG Q&A, and batch evaluations.',
  },
];

export const GEMINI_ORCHESTRATION_OPTIONS: GeminiModelOption[] = [
  {
    value: GEMINI_MODELS.lite,
    label: `${GEMINI_MODELS.lite} (All Flash-Lite · Free-tier Safe)`,
    description: 'Uses Flash-Lite across every step for lowest latency and quota consumption.',
  },
  {
    value: GEMINI_MODELS.generation,
    label: `${GEMINI_MODELS.generation} (Flash Reasoning)`,
    description: 'Uses Gemini Flash for core reasoning with automatic Flash-Lite fallback.',
  },
  {
    value: GEMINI_MODELS.hybridMode,
    label: `Hybrid (${GEMINI_MODELS.generation} + ${GEMINI_MODELS.lite})`,
    description: 'Flash for Orchestrator/Reporting; Flash-Lite for specialist agent tool turns.',
  },
];

/**
 * Resolves a requested model identifier (including legacy aliases) into an actual Gemini API model ID.
 */
export function resolveApiModelId(
  requested?: string | null,
  fallbackDefault: string = GEMINI_MODELS.generation,
): string {
  const clean = requested?.trim();
  if (!clean) return fallbackDefault;
  if (clean === GEMINI_MODELS.hybridMode || clean === 'gemini-4-hydrogen-deep') {
    return GEMINI_MODELS.generation;
  }
  return clean;
}

/**
 * Returns the configured fallback model when the requested model differs from fallbackGeneration.
 */
export function getFallbackModelFor(activeModel: string): string | null {
  const clean = resolveApiModelId(activeModel, GEMINI_MODELS.generation);
  return clean === GEMINI_MODELS.fallbackGeneration
    ? null
    : GEMINI_MODELS.fallbackGeneration;
}
