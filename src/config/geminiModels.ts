/**
 * Single source of truth for Gemini model selection, allowlist validation,
 * per-model token pricing assumptions, and rate-limit guardrails.
 */
export const DEFAULT_GENERATION_MODEL = 'gemini-3.5-flash-lite' as const;
export const HIGH_ACCURACY_GENERATION_MODEL = 'gemini-4-hydrogen' as const;
export const DEFAULT_EMBEDDING_MODEL = 'gemini-embedding-2' as const;

export const ALLOWED_GENERATION_MODELS = [
  DEFAULT_GENERATION_MODEL,
  HIGH_ACCURACY_GENERATION_MODEL,
] as const;

export type AllowedGenerationModel = (typeof ALLOWED_GENERATION_MODELS)[number];

export const LIVE_MODE_PRIVACY_NOTICE =
  'Free-tier Gemini API content may be used by Google to improve its products. Do not enter real customer or sensitive data.' as const;

export const GEMINI_MODELS = {
  /** Default free-tier-eligible generation model across all SentinelAI capabilities */
  generation: DEFAULT_GENERATION_MODEL,
  /** Default Flash-Lite generation model for high-volume batch triage, RAG Q&A, and evals */
  lite: DEFAULT_GENERATION_MODEL,
  /** Explicit opt-in high-accuracy generation model (never auto-selected or used as fallback) */
  highAccuracy: HIGH_ACCURACY_GENERATION_MODEL,
  /** Standard Gemini text embedding model for RAG document & query indexing (unchanged) */
  embedding: DEFAULT_EMBEDDING_MODEL,
} as const;

export interface ModelPricingConfig {
  model: string;
  label: string;
  inputCostPerMillion: number | null;
  outputCostPerMillion: number | null;
  status: 'assumed' | 'unverified';
  lastVerified: string;
  note: string;
}

export const GEMINI_MODEL_PRICING: Record<AllowedGenerationModel, ModelPricingConfig> = {
  [DEFAULT_GENERATION_MODEL]: {
    model: DEFAULT_GENERATION_MODEL,
    label: 'Gemini 3.5 Flash-Lite',
    inputCostPerMillion: 0.15,
    outputCostPerMillion: 0.60,
    status: 'assumed',
    lastVerified: '2026-12-16',
    note: 'Estimated at assumed gemini-3.5-flash-lite prices ($0.15 / 1M input, $0.60 / 1M output; last verified 2026-12-16).',
  },
  [HIGH_ACCURACY_GENERATION_MODEL]: {
    model: HIGH_ACCURACY_GENERATION_MODEL,
    label: 'Gemini 4 Hydrogen (High-accuracy opt-in)',
    inputCostPerMillion: null,
    outputCostPerMillion: null,
    status: 'unverified',
    lastVerified: 'unverified',
    note: 'Pricing for gemini-4-hydrogen is unverified (lastVerified: unverified). No rates are invented.',
  },
};

export function isAllowedGenerationModel(model?: string | null): model is AllowedGenerationModel {
  const clean = model?.trim();
  return Boolean(clean && (ALLOWED_GENERATION_MODELS as readonly string[]).includes(clean));
}

export function isHighAccuracyModel(model?: string | null): boolean {
  return model?.trim() === HIGH_ACCURACY_GENERATION_MODEL;
}

/**
 * Strictly validates a generation model string against ALLOWED_GENERATION_MODELS.
 * Empty/undefined falls back to DEFAULT_GENERATION_MODEL; any non-empty disallowed
 * string throws an explicit Error rather than silently falling back.
 */
export function validateEnvGenerationModel(
  rawValue?: string | null,
  sourceLabel = 'GEMINI_MODEL',
): AllowedGenerationModel {
  if (rawValue === undefined || rawValue === null) {
    return DEFAULT_GENERATION_MODEL;
  }
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return DEFAULT_GENERATION_MODEL;
  }
  if (isAllowedGenerationModel(trimmed)) {
    return trimmed;
  }
  throw new Error(
    `Invalid ${sourceLabel} "${trimmed}". Allowed generation models: ${ALLOWED_GENERATION_MODELS.join(', ')}.`,
  );
}

/**
 * Reads and strictly validates the active default generation model from process.env.GEMINI_MODEL
 * when running on Node/server, or returns DEFAULT_GENERATION_MODEL in the browser.
 */
export function getConfiguredDefaultGenerationModel(): AllowedGenerationModel {
  if (typeof process !== 'undefined' && process?.env && typeof process.env.GEMINI_MODEL === 'string') {
    return validateEnvGenerationModel(process.env.GEMINI_MODEL, 'GEMINI_MODEL');
  }
  return DEFAULT_GENERATION_MODEL;
}

export function getModelPricingConfig(model?: string | null): ModelPricingConfig {
  const clean = model?.trim();
  if (clean && isAllowedGenerationModel(clean)) {
    return GEMINI_MODEL_PRICING[clean];
  }
  return {
    model: clean || DEFAULT_GENERATION_MODEL,
    label: clean || DEFAULT_GENERATION_MODEL,
    inputCostPerMillion: null,
    outputCostPerMillion: null,
    status: 'unverified',
    lastVerified: 'unverified',
    note: `Pricing for ${clean || 'this model'} is unverified (lastVerified: unverified).`,
  };
}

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
    value: DEFAULT_GENERATION_MODEL,
    label: `${DEFAULT_GENERATION_MODEL} (Default · Free-tier Flash-Lite)`,
    description:
      'Default generation model across triage, analyzer, RAG, investigator, evaluations, and security lab. Assumed pricing: $0.15/1M input, $0.60/1M output.',
  },
  {
    value: HIGH_ACCURACY_GENERATION_MODEL,
    label: `${HIGH_ACCURACY_GENERATION_MODEL} (High-accuracy mode · Explicit opt-in)`,
    description:
      'Explicit opt-in only. Never selected automatically or used as a fallback; pricing is unverified.',
  },
];

export const GEMINI_ORCHESTRATION_OPTIONS: GeminiModelOption[] = [
  {
    value: DEFAULT_GENERATION_MODEL,
    label: `${DEFAULT_GENERATION_MODEL} (Default · Flash-Lite)`,
    description: 'Uses the default Flash-Lite model across all 5 investigation agents and reporting.',
  },
  {
    value: HIGH_ACCURACY_GENERATION_MODEL,
    label: `${HIGH_ACCURACY_GENERATION_MODEL} (High-accuracy mode · Opt-in)`,
    description: 'Explicit opt-in only. Uses gemini-4-hydrogen across investigation steps with no automatic fallback switching.',
  },
];

/**
 * Resolves a requested model identifier into an API model ID.
 * Never switches automatically to gemini-4-hydrogen.
 */
export function resolveApiModelId(
  requested?: string | null,
  fallbackDefault: string = getConfiguredDefaultGenerationModel(),
): string {
  const clean = requested?.trim();
  if (!clean) return fallbackDefault;
  if (clean === 'hybrid-flash-lite') {
    return DEFAULT_GENERATION_MODEL;
  }
  return clean;
}

/**
 * Model switching/fallback between gemini-3.5-flash-lite and gemini-4-hydrogen is disabled.
 * SentinelAI never switches to or from gemini-4-hydrogen automatically.
 */
export function getFallbackModelFor(_activeModel: string): null {
  return null;
}
