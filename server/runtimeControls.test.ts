import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import type { GoogleGenAI } from '@google/genai';
import {
  clearServerQuotaExhaustionForTests,
  embedTexts,
  GeminiClientError,
  generateFunctionCallingTurn,
  generateStructuredJson,
  setGeminiClientForTests,
  Type,
} from './geminiClient.ts';
import {
  clampMaxOutputTokens,
  clampRequestTimeoutMs,
  getRuntimeSafetyConfig,
  resetRuntimeSafetyForTests,
  setRuntimeSafetyOverridesForTests,
  updateRuntimeSafetyConfig,
} from './runtimeControls.ts';
import { resetServerPiiVaultForTests } from './piiRedactor.ts';

function withTempQuotaFile(): () => void {
  const prev = process.env.SENTINEL_QUOTA_STATE_FILE;
  const tmpFile = path.join(os.tmpdir(), `sentinel-rc-test-${Date.now()}-${Math.random()}.json`);
  process.env.SENTINEL_QUOTA_STATE_FILE = tmpFile;
  clearServerQuotaExhaustionForTests();
  return () => {
    if (prev === undefined) delete process.env.SENTINEL_QUOTA_STATE_FILE;
    else process.env.SENTINEL_QUOTA_STATE_FILE = prev;
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  };
}

test('Live-mode kill switch blocks structured, function-calling, and embedding SDK calls', async () => {
  const cleanupQuota = withTempQuotaFile();
  let sdkCalls = 0;
  const mockAi = {
    models: {
      generateContent: async () => {
        sdkCalls += 1;
        return { text: '{"ok":true}', usageMetadata: { promptTokenCount: 5, candidatesTokenCount: 5 } };
      },
      embedContent: async () => {
        sdkCalls += 1;
        return { embeddings: [{ values: [0.1, 0.2] }] };
      },
    },
  } as unknown as GoogleGenAI;

  setGeminiClientForTests(mockAi);
  updateRuntimeSafetyConfig({ killSwitchTripped: true });

  try {
    await assert.rejects(
      () =>
        generateStructuredJson({
          prompt: 'Test prompt',
          responseSchema: { type: Type.OBJECT, properties: { ok: { type: Type.BOOLEAN } } },
          maxRetries: 0,
        }),
      (err: unknown) =>
        err instanceof GeminiClientError && err.errorCode === 'LIVE_MODE_DISABLED',
    );

    await assert.rejects(
      () =>
        generateFunctionCallingTurn({
          contents: [{ role: 'user', parts: [{ text: 'Hello' }] }],
          functionDeclarations: [],
          maxRetries: 0,
        }),
      (err: unknown) =>
        err instanceof GeminiClientError && err.errorCode === 'LIVE_MODE_DISABLED',
    );

    await assert.rejects(
      () => embedTexts(['sample text'], undefined, 5000, 0),
      (err: unknown) =>
        err instanceof GeminiClientError && err.errorCode === 'LIVE_MODE_DISABLED',
    );

    assert.equal(sdkCalls, 0);
  } finally {
    setGeminiClientForTests(null);
    resetRuntimeSafetyForTests();
    cleanupQuota();
  }
});

test('LIVE_MODE_ENABLED=false env var locks kill switch against runtime override', () => {
  const prev = process.env.LIVE_MODE_ENABLED;
  process.env.LIVE_MODE_ENABLED = 'false';
  resetRuntimeSafetyForTests();

  try {
    const initial = getRuntimeSafetyConfig();
    assert.equal(initial.envKillSwitchLocked, true);
    assert.equal(initial.liveModeEnabled, false);
    assert.equal(initial.killSwitchTripped, true);

    const afterAttempt = updateRuntimeSafetyConfig({ killSwitchTripped: false });
    assert.equal(afterAttempt.liveModeEnabled, false);
    assert.equal(afterAttempt.envKillSwitchLocked, true);
  } finally {
    if (prev === undefined) delete process.env.LIVE_MODE_ENABLED;
    else process.env.LIVE_MODE_ENABLED = prev;
    resetRuntimeSafetyForTests();
  }
});

test('Per-request input token cap, maxOutputTokens, timeout ceiling, and central PII redaction are enforced', async () => {
  const cleanupQuota = withTempQuotaFile();
  resetServerPiiVaultForTests();

  let capturedContents: unknown = null;
  let capturedConfig: Record<string, unknown> | null = null;
  const mockAi = {
    models: {
      generateContent: async (req: { contents: unknown; config: Record<string, unknown> }) => {
        capturedContents = req.contents;
        capturedConfig = req.config;
        return {
          text: '{"verdict":"Legit"}',
          usageMetadata: { promptTokenCount: 12, candidatesTokenCount: 6 },
        };
      },
      embedContent: async () => ({ embeddings: [{ values: [0.1, 0.2] }] }),
    },
  } as unknown as GoogleGenAI;

  setGeminiClientForTests(mockAi);
  setRuntimeSafetyOverridesForTests({
    liveModeEnabled: true,
    piiRedactionEnabled: true,
    maxInputTokens: 200,
    maxOutputTokens: 512,
    requestTimeoutMs: 4000,
  });

  try {
    // Clamping helpers enforce ceilings
    assert.equal(clampMaxOutputTokens(9999), 512);
    assert.equal(clampMaxOutputTokens(undefined), 512);
    assert.equal(clampRequestTimeoutMs(60_000), 4000);
    assert.equal(clampRequestTimeoutMs(1500), 1500);

    // Oversized input rejected BEFORE SDK call
    await assert.rejects(
      () =>
        generateStructuredJson({
          prompt: 'A'.repeat(1200),
          responseSchema: { type: Type.OBJECT, properties: { verdict: { type: Type.STRING } } },
          maxRetries: 0,
        }),
      (err: unknown) =>
        err instanceof GeminiClientError && err.errorCode === 'INPUT_TOKEN_LIMIT_EXCEEDED',
    );
    assert.equal(capturedContents, null);

    // Normal input reaches mock SDK with PII redacted & maxOutputTokens clamped
    await generateStructuredJson({
      prompt: 'Hi Alice Morgan, email alice.morgan@corp.example phone 415-555-0192 url https://evil.top/login',
      responseSchema: { type: Type.OBJECT, properties: { verdict: { type: Type.STRING } } },
      maxOutputTokens: 8192,
      timeoutMs: 30_000,
      maxRetries: 0,
    });

    const sentText = String(capturedContents ?? '');
    const sentConfig = capturedConfig as Record<string, unknown> | null;
    assert.equal(typeof capturedContents, 'string');
    assert.ok(!sentText.includes('Alice Morgan'));
    assert.ok(!sentText.includes('alice.morgan@'));
    assert.ok(!sentText.includes('415-555-0192'));
    assert.ok(sentText.includes('@corp.example'));
    assert.ok(sentText.includes('https://evil.top/login'));
    assert.equal(sentConfig?.maxOutputTokens, 512);
  } finally {
    setGeminiClientForTests(null);
    resetRuntimeSafetyForTests();
    cleanupQuota();
  }
});
