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

export type PricingScenarioId = 'verified' | 'previous_assumption';

export const DEFAULT_PRICING_SCENARIO: PricingScenarioId = 'verified';

export type PricingStatus =
  | "verified from Google's pricing page"
  | 'previous assumption'
  | 'unverified';

export const PRICING_SCENARIO_LABELS: Record<PricingScenarioId, string> = {
  verified: "verified from Google's pricing page",
  previous_assumption: 'previous assumption',
};

export const THINKING_TOKENS_LOWER_BOUND_LABEL =
  'lower bound: may exclude thinking tokens' as const;

export const FREE_TIER_SPEND_DISCLOSURE =
  'All USD figures are estimates at paid-tier list prices; actual spend on the free tier was $0.' as const;

export const OUTPUT_TOKEN_RECORDING_AUDIT = {
  recordedField: 'usageMetadata.candidatesTokenCount',
  thinkingTokensField: 'usageMetadata.thoughtsTokenCount',
  thinkingTokensRecorded: false,
  lowerBoundLabel: THINKING_TOKENS_LOWER_BOUND_LABEL,
  summary:
    'Output token totals across Plain LLM, Single Agent, Multi-Agent, and Judge calls record usageMetadata.candidatesTokenCount (visible answer tokens) only; thoughtsTokenCount was not captured. Therefore every recalculated cost is a lower bound: may exclude thinking tokens.',
  byArchitecture: [
    {
      path: 'Plain LLM (runPlainLlmAlertEval)',
      callHelper: 'generateStructuredJson',
      recordedOutputTokens: 'candidatesTokenCount only (thoughtsTokenCount not captured)',
      thinkingConfigSent: 'Only on gemini-4* models (thinkingLevel: LOW)',
    },
    {
      path: 'Single Agent (runSingleAgentAlertEval)',
      callHelper: 'generateFunctionCallingTurn',
      recordedOutputTokens: 'candidatesTokenCount only across winning turns (thoughtsTokenCount not captured)',
      thinkingConfigSent: 'None on gemini-3.5-flash-lite',
    },
    {
      path: 'Multi-Agent (investigatorService orchestrator/specialists/reporting)',
      callHelper: 'generateStructuredJson + generateFunctionCallingTurn',
      recordedOutputTokens: 'candidatesTokenCount only across agent steps (thoughtsTokenCount not captured)',
      thinkingConfigSent: 'Only on gemini-4* models when specified',
    },
    {
      path: 'LLM-as-Judge (scoreOutputsWithJudge)',
      callHelper: 'generateStructuredJson',
      recordedOutputTokens: 'candidatesTokenCount only (thoughtsTokenCount not captured; Judge was OFF in all saved runs)',
      thinkingConfigSent: 'None on gemini-3.5-flash-lite',
    },
  ],
} as const;

export interface PricingScenarioRates {
  scenarioId: PricingScenarioId;
  scenarioLabel: string;
  inputCostPerMillion: number;
  outputCostPerMillion: number;
  status: PricingStatus;
  lastVerified: string;
  tierNote: string;
}

export interface ModelPricingConfig {
  model: string;
  label: string;
  inputCostPerMillion: number | null;
  outputCostPerMillion: number | null;
  status: PricingStatus;
  scenarioId: PricingScenarioId;
  scenarioLabel: string;
  lastVerified: string;
  tierNote: string;
  note: string;
  scenarios?: Record<PricingScenarioId, PricingScenarioRates>;
}

export const FLASH_LITE_PRICING_SCENARIOS: Record<PricingScenarioId, PricingScenarioRates> = {
  verified: {
    scenarioId: 'verified',
    scenarioLabel: PRICING_SCENARIO_LABELS.verified,
    inputCostPerMillion: 0.30,
    outputCostPerMillion: 2.50,
    status: "verified from Google's pricing page",
    lastVerified: '2026-12-16',
    tierNote: 'paid tier, standard, text; output price includes thinking tokens',
  },
  previous_assumption: {
    scenarioId: 'previous_assumption',
    scenarioLabel: PRICING_SCENARIO_LABELS.previous_assumption,
    inputCostPerMillion: 0.15,
    outputCostPerMillion: 0.60,
    status: 'previous assumption',
    lastVerified: '2026-12-16',
    tierNote: 'previous assumed benchmark rates (for comparison)',
  },
};

export function getPricingScenarioLabel(scenario: PricingScenarioId = DEFAULT_PRICING_SCENARIO): string {
  return PRICING_SCENARIO_LABELS[scenario] ?? PRICING_SCENARIO_LABELS.verified;
}

export const GEMINI_MODEL_PRICING: Record<AllowedGenerationModel, ModelPricingConfig> = {
  [DEFAULT_GENERATION_MODEL]: {
    model: DEFAULT_GENERATION_MODEL,
    label: 'Gemini 3.5 Flash-Lite',
    inputCostPerMillion: FLASH_LITE_PRICING_SCENARIOS.verified.inputCostPerMillion,
    outputCostPerMillion: FLASH_LITE_PRICING_SCENARIOS.verified.outputCostPerMillion,
    status: FLASH_LITE_PRICING_SCENARIOS.verified.status,
    scenarioId: 'verified',
    scenarioLabel: FLASH_LITE_PRICING_SCENARIOS.verified.scenarioLabel,
    lastVerified: '2026-12-16',
    tierNote: FLASH_LITE_PRICING_SCENARIOS.verified.tierNote,
    note: `verified from Google's pricing page ($0.30 / 1M input, $2.50 / 1M output; paid tier, standard, text; output price includes thinking tokens; lastVerified 2026-12-16; lower bound: may exclude thinking tokens; actual free-tier spend: $0).`,
    scenarios: FLASH_LITE_PRICING_SCENARIOS,
  },
  [HIGH_ACCURACY_GENERATION_MODEL]: {
    model: HIGH_ACCURACY_GENERATION_MODEL,
    label: 'Gemini 4 Hydrogen (High-accuracy opt-in)',
    inputCostPerMillion: null,
    outputCostPerMillion: null,
    status: 'unverified',
    scenarioId: 'verified',
    scenarioLabel: 'unverified',
    lastVerified: 'unverified',
    tierNote: 'unverified',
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

export function getModelPricingConfig(
  model?: string | null,
  scenario: PricingScenarioId = DEFAULT_PRICING_SCENARIO,
): ModelPricingConfig {
  const clean = model?.trim().replace(/\s*\(Recorded Demo\)$/i, '').trim();
  if (clean === DEFAULT_GENERATION_MODEL) {
    const base = GEMINI_MODEL_PRICING[DEFAULT_GENERATION_MODEL];
    const rates = FLASH_LITE_PRICING_SCENARIOS[scenario] ?? FLASH_LITE_PRICING_SCENARIOS.verified;
    return {
      ...base,
      inputCostPerMillion: rates.inputCostPerMillion,
      outputCostPerMillion: rates.outputCostPerMillion,
      status: rates.status,
      scenarioId: rates.scenarioId,
      scenarioLabel: rates.scenarioLabel,
      lastVerified: rates.lastVerified,
      tierNote: rates.tierNote,
      note: `${rates.scenarioLabel} ($${rates.inputCostPerMillion.toFixed(2)} / 1M input, $${rates.outputCostPerMillion.toFixed(2)} / 1M output; ${rates.tierNote}; lastVerified ${rates.lastVerified}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}; actual free-tier spend: $0).`,
    };
  }
  if (clean && isAllowedGenerationModel(clean)) {
    return GEMINI_MODEL_PRICING[clean];
  }
  return {
    model: clean || DEFAULT_GENERATION_MODEL,
    label: clean || DEFAULT_GENERATION_MODEL,
    inputCostPerMillion: null,
    outputCostPerMillion: null,
    status: 'unverified',
    scenarioId: scenario,
    scenarioLabel: 'unverified',
    lastVerified: 'unverified',
    tierNote: 'unverified',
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
      "Default generation model across triage, analyzer, RAG, investigator, evaluations, and security lab. Paid-tier standard text pricing (verified from Google's pricing page 2026-12-16): $0.30/1M input, $2.50/1M output (output includes thinking tokens; previous assumption: $0.15/$0.60; actual free-tier spend: $0).",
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
