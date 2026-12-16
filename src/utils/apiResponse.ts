/**
 * Safely parses JSON from backend /api/* responses and converts non-JSON/HTML
 * fallback responses (for example when a static proxy or SPA serves index.html)
 * into a clear, actionable error message instead of SyntaxError.
 */
export async function parseApiJson<T>(res: Response, endpoint = 'API'): Promise<T> {
  const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
  const rawText = await res.text();
  const trimmed = rawText.trimStart();
  const looksLikeHtml =
    contentType.includes('text/html') ||
    trimmed.startsWith('<!') ||
    trimmed.toLowerCase().startsWith('<html');

  if (looksLikeHtml) {
    throw new Error(
      `Backend not reachable (received HTML instead of JSON from ${endpoint}; HTTP ${res.status}). Ensure the Express backend server is running.`,
    );
  }

  if (!trimmed) {
    throw new Error(
      `Backend not reachable (empty response from ${endpoint}; HTTP ${res.status}).`,
    );
  }

  try {
    return JSON.parse(rawText) as T;
  } catch {
    const contentLabel = contentType || 'unknown content-type';
    throw new Error(
      `Backend not reachable (expected JSON from ${endpoint}, got ${contentLabel}; HTTP ${res.status}).`,
    );
  }
}

/**
 * Validates that a streaming /api/* endpoint returned an actual stream (or JSON error)
 * rather than falling back to index.html.
 */
export async function assertApiStreamReady(
  res: Response,
  endpoint = 'API stream',
): Promise<void> {
  const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
  if (contentType.includes('text/html')) {
    throw new Error(
      `Backend not reachable (received HTML instead of stream from ${endpoint}; HTTP ${res.status}). Ensure the Express backend server is running.`,
    );
  }

  if (!res.ok || !res.body) {
    const text = await res.text().catch(() => '');
    const trimmed = text.trimStart();
    if (trimmed.startsWith('<!') || trimmed.toLowerCase().startsWith('<html')) {
      throw new Error(
        `Backend not reachable (received HTML instead of JSON from ${endpoint}; HTTP ${res.status}). Ensure the Express backend server is running.`,
      );
    }
    try {
      const parsed = JSON.parse(text) as { error?: string };
      if (parsed?.error) {
        throw new Error(parsed.error);
      }
    } catch (parseErr) {
      if (parseErr instanceof Error && !parseErr.message.includes('JSON')) {
        throw parseErr;
      }
    }
    throw new Error(text || `${endpoint} failed (HTTP ${res.status}).`);
  }
}

/**
 * Normalizes network, HTTP, quota, budget, and API-key failures into plain,
 * non-technical user-facing messages with safe recovery guidance.
 */
export function formatFriendlyApiError(err: unknown, contextLabel = 'Live Gemini request'): string {
  const raw = err instanceof Error ? err.message : String(err ?? '');
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();

  if (
    !trimmed ||
    err instanceof TypeError ||
    lower.includes('failed to fetch') ||
    lower.includes('networkerror') ||
    lower.includes('econnrefused') ||
    lower.includes('backend not reachable') ||
    lower.includes('received html instead of')
  ) {
    return 'Backend server is unreachable right now. Make sure the SentinelAI server is running, or switch to Demo mode to explore recorded results.';
  }

  if (lower.includes('global daily demo budget reached')) {
    return trimmed;
  }

  if (lower.includes('daily quota exhausted') || lower.includes('live runs are paused')) {
    return `${trimmed} Switch to Demo mode to continue exploring without waiting.`;
  }

  if (
    lower.includes('rate limit exceeded') ||
    lower.includes('hourly rate limit exceeded') ||
    lower.includes('http 429') ||
    lower.includes('resource_exhausted')
  ) {
    return trimmed.includes('Demo mode')
      ? trimmed
      : `${trimmed} Please wait a moment or switch to Demo mode.`;
  }

  if (
    lower.includes('gemini_api_key is not configured') ||
    lower.includes('api_key_invalid') ||
    lower.includes('api key not valid') ||
    lower.includes('invalid api key') ||
    lower.includes('gemini api key rejected') ||
    lower.includes('api key expired')
  ) {
    return 'Gemini API key is missing or invalid on the server. Set GEMINI_API_KEY in server secrets, or switch to Demo mode to explore recorded data.';
  }

  if (lower.includes('timed out')) {
    return `${contextLabel} timed out before Gemini responded. Try lowering concurrency, enabling Free-tier mode, or switching to Demo mode.`;
  }

  return trimmed || `${contextLabel} failed. Switch to Demo mode or retry shortly.`;
}

