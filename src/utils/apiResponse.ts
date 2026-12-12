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
