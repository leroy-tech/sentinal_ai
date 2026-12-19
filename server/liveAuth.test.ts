import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateLiveAccessRequest,
  extractLivePasscodeFromRequest,
  getConfiguredLivePasscode,
  isDeterministicSecurityLabBypass,
  isLivePasscodeConfigured,
  verifyLivePasscode,
} from './liveAuth.ts';

describe('Server-Side Live Mode Passcode Enforcement', () => {
  it('detects when SENTINEL_LIVE_PASSCODE is unset vs configured', () => {
    assert.equal(isLivePasscodeConfigured({}), false);
    assert.equal(isLivePasscodeConfigured({ SENTINEL_LIVE_PASSCODE: '   ' }), false);
    assert.equal(getConfiguredLivePasscode({ SENTINEL_LIVE_PASSCODE: '' }), null);

    assert.equal(isLivePasscodeConfigured({ SENTINEL_LIVE_PASSCODE: 'sec-soc-2026' }), true);
    assert.equal(
      getConfiguredLivePasscode({ SENTINEL_LIVE_PASSCODE: '  sec-soc-2026  ' }),
      'sec-soc-2026',
    );
  });

  it('verifies passcodes in constant time and rejects invalid or blank inputs', () => {
    const env = { SENTINEL_LIVE_PASSCODE: 'correct-horse-battery' };
    assert.equal(verifyLivePasscode('correct-horse-battery', env), true);
    assert.equal(verifyLivePasscode(' correct-horse-battery ', env), true);
    assert.equal(verifyLivePasscode('wrong-passcode', env), false);
    assert.equal(verifyLivePasscode('', env), false);
    assert.equal(verifyLivePasscode(null, env), false);
    assert.equal(verifyLivePasscode(undefined, env), false);
    assert.equal(verifyLivePasscode('correct-horse-battery', {}), false);
  });

  it('returns 422 LIVE_MODE_DISABLED when SENTINEL_LIVE_PASSCODE is unset', () => {
    const res = evaluateLiveAccessRequest(
      { headers: { 'x-sentinel-live-passcode': 'anything' } },
      { env: {} },
    );
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.status, 422);
      assert.equal(res.errorCode, 'LIVE_MODE_DISABLED');
    }
  });

  it('requires valid passcode header (or Bearer token) when SENTINEL_LIVE_PASSCODE is set', () => {
    const env = { SENTINEL_LIVE_PASSCODE: 'sentinel-live-secret' };

    const missing = evaluateLiveAccessRequest({ headers: {} }, { env });
    assert.equal(missing.ok, false);
    if (!missing.ok) {
      assert.equal(missing.status, 401);
      assert.equal(missing.errorCode, 'LIVE_PASSCODE_REQUIRED');
    }

    const wrong = evaluateLiveAccessRequest(
      { headers: { 'x-sentinel-live-passcode': 'bad-secret' } },
      { env },
    );
    assert.equal(wrong.ok, false);
    if (!wrong.ok) {
      assert.equal(wrong.status, 401);
      assert.equal(wrong.errorCode, 'INVALID_LIVE_PASSCODE');
    }

    const validHeader = evaluateLiveAccessRequest(
      { headers: { 'x-sentinel-live-passcode': 'sentinel-live-secret' } },
      { env },
    );
    assert.deepEqual(validHeader, { ok: true });

    const validBearer = evaluateLiveAccessRequest(
      { headers: { authorization: 'Bearer sentinel-live-secret' } },
      { env },
    );
    assert.deepEqual(validBearer, { ok: true });
  });

  it('supports allowBodyPasscode only on explicit auth verification endpoint', () => {
    const env = { SENTINEL_LIVE_PASSCODE: 'unlock-secret' };
    const req = { headers: {}, body: { passcode: 'unlock-secret' } };

    assert.equal(extractLivePasscodeFromRequest(req, false), null);
    assert.equal(extractLivePasscodeFromRequest(req, true), 'unlock-secret');

    const deniedWithoutOptIn = evaluateLiveAccessRequest(req, { env, allowBodyPasscode: false });
    assert.equal(deniedWithoutOptIn.ok, false);

    const allowedWithOptIn = evaluateLiveAccessRequest(req, { env, allowBodyPasscode: true });
    assert.deepEqual(allowedWithOptIn, { ok: true });
  });

  it('bypasses passcode strictly for deterministic_controls in Security Lab routes', () => {
    assert.equal(
      isDeterministicSecurityLabBypass('/api/security-lab/run-suite', {
        executionMode: 'deterministic_controls',
      }),
      true,
    );
    assert.equal(
      isDeterministicSecurityLabBypass('/api/security-lab/run-custom?foo=1', {
        executionMode: 'deterministic_controls',
      }),
      true,
    );
    assert.equal(
      isDeterministicSecurityLabBypass('/api/security-lab/run-suite', {
        executionMode: 'live_gemini',
      }),
      false,
    );
    assert.equal(
      isDeterministicSecurityLabBypass('/api/analyzer/analyze', {
        executionMode: 'deterministic_controls',
      }),
      false,
    );
  });
});
