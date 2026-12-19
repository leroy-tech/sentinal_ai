import { createHash, timingSafeEqual } from 'node:crypto';

export const LIVE_PASSCODE_HEADER = 'x-sentinel-live-passcode';

export type LiveAccessResult =
  | { ok: true }
  | {
      ok: false;
      status: 401 | 422;
      errorCode: 'LIVE_MODE_DISABLED' | 'LIVE_PASSCODE_REQUIRED' | 'INVALID_LIVE_PASSCODE';
      error: string;
    };

export function getConfiguredLivePasscode(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const raw = typeof env.SENTINEL_LIVE_PASSCODE === 'string' ? env.SENTINEL_LIVE_PASSCODE.trim() : '';
  return raw.length > 0 ? raw : null;
}

export function isLivePasscodeConfigured(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return getConfiguredLivePasscode(env) !== null;
}

export function verifyLivePasscode(
  candidate: string | null | undefined,
  env: Record<string, string | undefined> = process.env,
): boolean {
  const expected = getConfiguredLivePasscode(env);
  if (!expected) return false;
  if (typeof candidate !== 'string') return false;
  const trimmedCandidate = candidate.trim();
  if (!trimmedCandidate) return false;

  const expectedDigest = createHash('sha256').update(expected, 'utf8').digest();
  const candidateDigest = createHash('sha256').update(trimmedCandidate, 'utf8').digest();
  return timingSafeEqual(expectedDigest, candidateDigest);
}

export function extractLivePasscodeFromRequest(
  req: {
    headers?: Record<string, string | string[] | undefined>;
    body?: unknown;
  },
  allowBodyPasscode = false,
): string | null {
  const headers = req.headers ?? {};
  const directHeader = headers[LIVE_PASSCODE_HEADER];
  if (typeof directHeader === 'string' && directHeader.trim()) {
    return directHeader.trim();
  }
  if (Array.isArray(directHeader) && typeof directHeader[0] === 'string' && directHeader[0].trim()) {
    return directHeader[0].trim();
  }

  const authHeader = headers.authorization;
  const authStr =
    typeof authHeader === 'string'
      ? authHeader
      : Array.isArray(authHeader)
        ? authHeader[0]
        : undefined;
  if (typeof authStr === 'string' && authStr.toLowerCase().startsWith('bearer ')) {
    const token = authStr.slice(7).trim();
    if (token) return token;
  }

  if (
    allowBodyPasscode &&
    req.body &&
    typeof req.body === 'object' &&
    typeof (req.body as { passcode?: unknown }).passcode === 'string'
  ) {
    const bodyPasscode = ((req.body as { passcode: string }).passcode ?? '').trim();
    if (bodyPasscode) return bodyPasscode;
  }

  return null;
}

export function evaluateLiveAccessRequest(
  req: {
    headers?: Record<string, string | string[] | undefined>;
    body?: unknown;
  },
  options?: {
    allowBodyPasscode?: boolean;
    env?: Record<string, string | undefined>;
  },
): LiveAccessResult {
  const env = options?.env ?? process.env;
  if (!isLivePasscodeConfigured(env)) {
    return {
      ok: false,
      status: 422,
      errorCode: 'LIVE_MODE_DISABLED',
      error:
        'Live mode is disabled on this server (SENTINEL_LIVE_PASSCODE is not configured). Use Demo mode or deterministic Security Lab checks instead.',
    };
  }

  const candidate = extractLivePasscodeFromRequest(req, Boolean(options?.allowBodyPasscode));
  if (!candidate) {
    return {
      ok: false,
      status: 401,
      errorCode: 'LIVE_PASSCODE_REQUIRED',
      error:
        'Live mode requires an access passcode (X-Sentinel-Live-Passcode header). Unlock Live mode in Settings.',
    };
  }

  if (!verifyLivePasscode(candidate, env)) {
    return {
      ok: false,
      status: 401,
      errorCode: 'INVALID_LIVE_PASSCODE',
      error: 'Invalid Live mode access passcode.',
    };
  }

  return { ok: true };
}

export function isDeterministicSecurityLabBypass(reqPath: string, body: unknown): boolean {
  const normalizedPath = reqPath.split('?')[0];
  const isSecurityLabRunRoute =
    normalizedPath === '/api/security-lab/run-suite' ||
    normalizedPath === '/api/security-lab/run-custom';
  if (!isSecurityLabRunRoute) return false;
  return (
    typeof body === 'object' &&
    body !== null &&
    (body as { executionMode?: unknown }).executionMode === 'deterministic_controls'
  );
}
