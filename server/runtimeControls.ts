export const DEFAULT_MAX_INPUT_TOKENS = 12_000;
export const DEFAULT_MAX_OUTPUT_TOKENS = 4_096;
export const DEFAULT_REQUEST_TIMEOUT_MS = 25_000;

const MIN_INPUT_TOKENS = 100;
const MAX_INPUT_TOKENS_CAP = 200_000;
const MIN_OUTPUT_TOKENS = 64;
const MAX_OUTPUT_TOKENS_CAP = 32_768;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS_CAP = 120_000;

function parseEnvBoolean(raw: string | undefined, defaultValue: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const normalized = raw.trim().toLowerCase();
  if (['false', '0', 'off', 'no', 'disabled'].includes(normalized)) return false;
  if (['true', '1', 'on', 'yes', 'enabled'].includes(normalized)) return true;
  return defaultValue;
}

function parseClampedInt(
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const parsed = Number(raw.trim());
  if (!Number.isFinite(parsed)) return defaultValue;
  return Math.max(min, Math.min(max, Math.round(parsed)));
}

export interface RuntimeSafetyConfig {
  liveModeEnabled: boolean;
  killSwitchTripped: boolean;
  envKillSwitchLocked: boolean;
  piiRedactionEnabled: boolean;
  maxInputTokens: number;
  maxOutputTokens: number;
  requestTimeoutMs: number;
}

export interface RuntimeSafetyUpdateInput {
  killSwitchTripped?: boolean;
  piiRedactionEnabled?: boolean;
}

let runtimeKillSwitchTripped = false;
let runtimePiiRedactionOverride: boolean | null = null;
let testOverrides: Partial<{
  liveModeEnabled: boolean;
  piiRedactionEnabled: boolean;
  maxInputTokens: number;
  maxOutputTokens: number;
  requestTimeoutMs: number;
}> | null = null;

export function isEnvLiveModeLockedOff(): boolean {
  return !parseEnvBoolean(process.env.LIVE_MODE_ENABLED, true);
}

export function getMaxInputTokensLimit(): number {
  if (typeof testOverrides?.maxInputTokens === 'number') {
    return Math.max(MIN_INPUT_TOKENS, Math.min(MAX_INPUT_TOKENS_CAP, Math.round(testOverrides.maxInputTokens)));
  }
  return parseClampedInt(
    process.env.GEMINI_MAX_INPUT_TOKENS,
    DEFAULT_MAX_INPUT_TOKENS,
    MIN_INPUT_TOKENS,
    MAX_INPUT_TOKENS_CAP,
  );
}

export function getMaxOutputTokensLimit(): number {
  if (typeof testOverrides?.maxOutputTokens === 'number') {
    return Math.max(MIN_OUTPUT_TOKENS, Math.min(MAX_OUTPUT_TOKENS_CAP, Math.round(testOverrides.maxOutputTokens)));
  }
  return parseClampedInt(
    process.env.GEMINI_MAX_OUTPUT_TOKENS,
    DEFAULT_MAX_OUTPUT_TOKENS,
    MIN_OUTPUT_TOKENS,
    MAX_OUTPUT_TOKENS_CAP,
  );
}

export function getRequestTimeoutCeilingMs(): number {
  if (typeof testOverrides?.requestTimeoutMs === 'number') {
    return Math.max(MIN_TIMEOUT_MS, Math.min(MAX_TIMEOUT_MS_CAP, Math.round(testOverrides.requestTimeoutMs)));
  }
  return parseClampedInt(
    process.env.GEMINI_REQUEST_TIMEOUT_MS,
    DEFAULT_REQUEST_TIMEOUT_MS,
    MIN_TIMEOUT_MS,
    MAX_TIMEOUT_MS_CAP,
  );
}

export function isPiiRedactionEnabled(): boolean {
  if (typeof testOverrides?.piiRedactionEnabled === 'boolean') {
    return testOverrides.piiRedactionEnabled;
  }
  if (runtimePiiRedactionOverride !== null) {
    return runtimePiiRedactionOverride;
  }
  return parseEnvBoolean(process.env.PII_REDACTION_ENABLED, true);
}

export function isLiveModeAllowed(): boolean {
  if (typeof testOverrides?.liveModeEnabled === 'boolean') {
    return testOverrides.liveModeEnabled;
  }
  if (isEnvLiveModeLockedOff()) {
    return false;
  }
  return !runtimeKillSwitchTripped;
}

export function getRuntimeSafetyConfig(): RuntimeSafetyConfig {
  const envLocked = isEnvLiveModeLockedOff();
  const liveModeEnabled = isLiveModeAllowed();
  return {
    liveModeEnabled,
    killSwitchTripped: envLocked || !liveModeEnabled,
    envKillSwitchLocked: envLocked,
    piiRedactionEnabled: isPiiRedactionEnabled(),
    maxInputTokens: getMaxInputTokensLimit(),
    maxOutputTokens: getMaxOutputTokensLimit(),
    requestTimeoutMs: getRequestTimeoutCeilingMs(),
  };
}

export function updateRuntimeSafetyConfig(update: RuntimeSafetyUpdateInput): RuntimeSafetyConfig {
  if (typeof update.killSwitchTripped === 'boolean') {
    runtimeKillSwitchTripped = update.killSwitchTripped;
  }
  if (typeof update.piiRedactionEnabled === 'boolean') {
    runtimePiiRedactionOverride = update.piiRedactionEnabled;
  }
  return getRuntimeSafetyConfig();
}

export function estimateTokenCount(text: string): number {
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}

export function estimateUnknownContentChars(value: unknown, depth = 0): number {
  if (depth > 8 || value === null || value === undefined) return 0;
  if (typeof value === 'string') return value.length;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value).length;
  if (Array.isArray(value)) {
    let total = 0;
    for (const item of value) {
      total += estimateUnknownContentChars(item, depth + 1);
    }
    return total;
  }
  if (typeof value === 'object') {
    let total = 0;
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === 'thoughtSignature' || k === 'inlineData') continue;
      total += estimateUnknownContentChars(v, depth + 1);
    }
    return total;
  }
  return 0;
}

export function clampMaxOutputTokens(requested?: number): number {
  const ceiling = getMaxOutputTokensLimit();
  if (typeof requested !== 'number' || !Number.isFinite(requested) || requested <= 0) {
    return ceiling;
  }
  return Math.max(MIN_OUTPUT_TOKENS, Math.min(ceiling, Math.round(requested)));
}

export function clampRequestTimeoutMs(requestedMs?: number): number {
  const ceiling = getRequestTimeoutCeilingMs();
  if (typeof requestedMs !== 'number' || !Number.isFinite(requestedMs) || requestedMs <= 0) {
    return ceiling;
  }
  return Math.max(MIN_TIMEOUT_MS, Math.min(ceiling, Math.round(requestedMs)));
}

export function setRuntimeSafetyOverridesForTests(
  overrides: typeof testOverrides,
): void {
  testOverrides = overrides ? { ...overrides } : null;
}

export function resetRuntimeSafetyForTests(): void {
  runtimeKillSwitchTripped = false;
  runtimePiiRedactionOverride = null;
  testOverrides = null;
}
