import { useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Database,
  KeyRound,
  Loader2,
  Lock,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Unlock,
  X,
  XCircle,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  DEFAULT_GENERATION_MODEL,
  FLASH_LITE_PRICING_SCENARIOS,
  FREE_TIER_SPEND_DISCLOSURE,
  GEMINI_GENERATION_OPTIONS,
  GEMINI_MODELS,
  GEMINI_RATE_LIMITS,
  HIGH_ACCURACY_GENERATION_MODEL,
  LIVE_MODE_PRIVACY_NOTICE,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
  isHighAccuracyModel,
  type PricingScenarioId,
} from '../../config/geminiModels';

export function SettingsModal() {
  const {
    settingsOpen,
    setSettingsOpen,
    appMode,
    isDemoMode,
    liveModeAvailable,
    liveUnlocked,
    unlockLiveMode,
    lockLiveMode,
    switchAppMode,
    workspace,
    setWorkspace,
    setSecurityMode,
    setFreeTierMode,
    pricingScenario,
    setPricingScenario,
    serverHealth,
    healthError,
    geminiProbeResult,
    isTestingGemini,
    testGeminiConnection,
    updateSafetyControls,
  } = useSentinel();

  const [passcodeInput, setPasscodeInput] = useState('');
  const [passcodeBusy, setPasscodeBusy] = useState(false);
  const [passcodeError, setPasscodeError] = useState<string | null>(null);

  if (!settingsOpen) return null;

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasscodeBusy(true);
    setPasscodeError(null);
    const res = await unlockLiveMode(passcodeInput);
    setPasscodeBusy(false);
    if (!res.ok) {
      setPasscodeError(res.error || 'Passcode rejected.');
      return;
    }
    setPasscodeInput('');
  };

  const isKeyConfigured = Boolean(serverHealth?.geminiConfigured);
  const liveVerified = Boolean(isKeyConfigured && geminiProbeResult?.ok);
  const globalBudget = serverHealth?.quotaTelemetry?.globalDailyBudget;
  const globalRemaining = serverHealth?.quotaTelemetry?.globalDailyRemaining;
  const serverDefaultModel = serverHealth?.models?.defaultGeneration ?? DEFAULT_GENERATION_MODEL;
  const highAccuracyEnabled = isHighAccuracyModel(workspace.selectedModel);
  const activePricing = getModelPricingConfig(workspace.selectedModel, pricingScenario);
  const runtimeSafety = serverHealth?.runtimeSafety;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80"
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-modal-title"
    >
      <div className="w-full max-w-xl bg-[#111827] border border-slate-800 rounded-xl shadow-2xl overflow-hidden">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800 bg-[#0F172A]">
          <div>
            <h2 id="settings-modal-title" className="text-base font-semibold text-slate-100">
              Platform Settings &amp; Demo / Live Mode
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Switch between zero-quota Demo mode (saved exports + illustrative samples) and Live mode.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            aria-label="Close settings modal"
            className="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="p-5 space-y-5 max-h-[82vh] overflow-y-auto text-xs">
          {/* Demo Mode vs Live Mode Selector */}
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-slate-200">Workspace Execution Mode</span>
              <span className="font-mono text-[11px] text-slate-400">
                {isDemoMode ? 'Zero API quota spend' : 'Server-side Gemini API'}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => switchAppMode('demo')}
                className={`flex items-center justify-center gap-2 py-2 px-3 rounded-lg border text-xs font-medium transition-colors ${
                  appMode === 'demo'
                    ? 'bg-sky-500/20 border-sky-500/40 text-sky-300'
                    : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                <Database className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Demo mode (Default)</span>
              </button>
              <button
                type="button"
                disabled={!liveModeAvailable}
                onClick={() => switchAppMode('live')}
                className={`flex items-center justify-center gap-2 py-2 px-3 rounded-lg border text-xs font-medium transition-colors ${
                  !liveModeAvailable
                    ? 'bg-slate-900/60 border-slate-800 text-slate-600 cursor-not-allowed'
                    : appMode === 'live'
                      ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                      : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                <Radio className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {!liveModeAvailable
                    ? 'Live mode (Unavailable)'
                    : liveUnlocked
                      ? 'Live mode (Unlocked)'
                      : 'Live mode (Passcode Required)'}
                </span>
              </button>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Demo mode serves saved <span className="font-mono text-slate-300">eval_exports</span>{' '}
              evaluation &amp; Security Lab runs (<strong className="text-slate-200">Recorded demo data</strong>)
              alongside <strong className="text-amber-200">Illustrative sample</strong> alerts, cases,
              traces, and KB fixtures at 0 API quota spend. Live mode requires{' '}
              <span className="font-mono text-slate-300">SENTINEL_LIVE_PASSCODE</span> on the server.
            </p>

            {/* Live Mode Passcode Gate */}
            <div className="pt-2 border-t border-slate-800/80 space-y-2">
              {!liveModeAvailable ? (
                <div className="p-2.5 rounded-md bg-slate-900/80 border border-slate-800 text-[11px] text-slate-300 flex items-start gap-2">
                  <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>
                    <strong className="text-slate-100">Live mode unavailable:</strong>{' '}
                    <span className="font-mono">SENTINEL_LIVE_PASSCODE</span> is unset in this deployment&apos;s
                    server environment. Public visitors can explore all Recorded demo data, Illustrative samples,
                    and deterministic checks safely.
                  </span>
                </div>
              ) : liveUnlocked ? (
                <div className="flex items-center justify-between gap-2 p-2.5 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-[11px] text-emerald-200">
                  <span className="flex items-center gap-1.5">
                    <Unlock className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                    <span>Live mode passcode verified in memory (never written to browser storage).</span>
                  </span>
                  <button
                    type="button"
                    onClick={lockLiveMode}
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium whitespace-nowrap"
                  >
                    Lock Live mode
                  </button>
                </div>
              ) : (
                <form onSubmit={handleUnlockSubmit} className="space-y-2">
                  <label
                    htmlFor="live-passcode-input"
                    className="block text-[11px] font-medium text-slate-300"
                  >
                    Enter Live Mode Access Passcode (<span className="font-mono">SENTINEL_LIVE_PASSCODE</span>)
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      id="live-passcode-input"
                      type="password"
                      autoComplete="off"
                      value={passcodeInput}
                      onChange={(e) => setPasscodeInput(e.target.value)}
                      placeholder="Server access passcode"
                      className="flex-1 bg-slate-900 border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                    <button
                      type="submit"
                      disabled={passcodeBusy || !passcodeInput.trim()}
                      className="px-3 py-1.5 rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-medium whitespace-nowrap"
                    >
                      {passcodeBusy ? 'Verifying...' : 'Unlock Live Mode'}
                    </button>
                  </div>
                  {passcodeError && (
                    <p className="text-[11px] text-rose-300">{passcodeError}</p>
                  )}
                </form>
              )}
            </div>

            {!isDemoMode && (
              <div
                role="note"
                className="p-2.5 rounded-md bg-sky-950/60 border border-sky-500/35 text-[11px] text-sky-100 flex items-start gap-2"
              >
                <Lock className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{LIVE_MODE_PRIVACY_NOTICE}</span>
              </div>
            )}
          </div>

          {/* Runtime Mode Banner */}
          <div
            className={`p-3.5 rounded-lg border flex items-start justify-between gap-3 ${
              healthError
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                : liveVerified
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                  : isKeyConfigured
                    ? 'bg-sky-500/10 border-sky-500/30 text-sky-200'
                    : 'bg-amber-500/10 border-amber-500/30 text-amber-200'
            }`}
          >
            <div className="space-y-1">
              <div className="font-semibold flex items-center gap-2">
                {healthError ? (
                  <XCircle className="w-4 h-4 text-rose-400 shrink-0" aria-hidden="true" />
                ) : liveVerified ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                ) : isKeyConfigured ? (
                  <Activity className="w-4 h-4 text-sky-400 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" aria-hidden="true" />
                )}
                <span>
                  {healthError
                    ? 'Backend Server Unreachable'
                    : liveVerified
                      ? 'Live Gemini Mode Verified (Generation + Embeddings)'
                      : isKeyConfigured
                        ? 'Server GEMINI_API_KEY Detected — Ready for Live Mode'
                        : 'GEMINI_API_KEY Not Configured on Server'}
                </span>
              </div>
              <p className="text-[11px] opacity-90 leading-relaxed">
                {healthError
                  ? healthError
                  : liveVerified
                    ? 'Both structured reasoning and vector embeddings responded cleanly from Gemini.'
                    : isKeyConfigured
                      ? 'Server has GEMINI_API_KEY configured. Switch to Live mode or click "Test Gemini connection" below to probe both models.'
                      : 'Demo mode and deterministic local checks work without a key. To enable Live mode, configure GEMINI_API_KEY in AI Studio Secrets.'}
              </p>
              {typeof globalBudget === 'number' && typeof globalRemaining === 'number' && (
                <p className="text-[11px] font-mono text-slate-300 pt-1">
                  Server global daily live-call budget remaining: {globalRemaining} / {globalBudget}
                </p>
              )}
            </div>
          </div>

          {/* API Key Management Note (never renders API key inputs in UI) */}
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 font-semibold text-slate-200">
              <KeyRound className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <span>Server-Managed Credentials</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              SentinelAI never reads, stores, or accepts API keys in browser code. To add or rotate{' '}
              <span className="font-mono text-slate-200">GEMINI_API_KEY</span>, open{' '}
              <strong className="text-slate-200">Settings &gt; Secrets</strong> in AI Studio, add the
              secret server-side, and click <strong className="text-slate-200">Test Gemini connection</strong>.
            </p>
          </div>

          {/* Model, High-Accuracy Opt-In & Security Posture Controls */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block space-y-1.5">
              <span className="font-medium text-slate-300">Primary Generation Model</span>
              <select
                aria-label="Primary Generation Model"
                value={workspace.selectedModel}
                onChange={(e) =>
                  setWorkspace((prev) => ({ ...prev, selectedModel: e.target.value }))
                }
                className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              >
                {GEMINI_GENERATION_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
              <div className="text-[11px] text-slate-400">
                Server default (<span className="font-mono">GEMINI_MODEL</span>):{' '}
                <span className="font-mono text-slate-200">{serverDefaultModel}</span> · Embedding:{' '}
                <span className="font-mono text-slate-200">{GEMINI_MODELS.embedding}</span>
              </div>
            </label>

            <div className="space-y-1.5">
              <span className="block font-medium text-slate-300">Global Security Posture</span>
              <div className="inline-flex w-full rounded-lg bg-[#0B1120] p-1 border border-slate-700">
                <button
                  type="button"
                  onClick={() => setSecurityMode('hardened')}
                  className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 rounded text-xs font-medium transition-colors ${
                    workspace.securityMode === 'hardened'
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Hardened</span>
                </button>
                <button
                  type="button"
                  onClick={() => setSecurityMode('vulnerable')}
                  className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 rounded text-xs font-medium transition-colors ${
                    workspace.securityMode === 'vulnerable'
                      ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Vulnerable</span>
                </button>
              </div>
            </div>
          </div>

          {/* Explicit Opt-In High-Accuracy Mode & Pricing Disclosure */}
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-2.5">
            <div className="flex items-start justify-between gap-4">
              <div className="space-y-1">
                <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <Sparkles className="w-3.5 h-3.5 text-purple-400" aria-hidden="true" />
                  <span>High-accuracy mode ({HIGH_ACCURACY_GENERATION_MODEL})</span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Explicit opt-in only. SentinelAI defaults to{' '}
                  <span className="font-mono text-slate-200">{serverDefaultModel}</span> and never
                  switches to or from{' '}
                  <span className="font-mono text-slate-200">{HIGH_ACCURACY_GENERATION_MODEL}</span>{' '}
                  automatically (including as a fallback).
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={highAccuracyEnabled}
                aria-label="Toggle High-accuracy mode"
                onClick={() =>
                  setWorkspace((prev) => ({
                    ...prev,
                    selectedModel: highAccuracyEnabled
                      ? serverDefaultModel
                      : HIGH_ACCURACY_GENERATION_MODEL,
                  }))
                }
                className={`shrink-0 px-3 py-1.5 rounded-lg border text-xs font-mono font-medium transition-colors ${
                  highAccuracyEnabled
                    ? 'bg-purple-500/20 border-purple-500/45 text-purple-200'
                    : 'bg-slate-800 border-slate-700 text-slate-400 hover:text-slate-200'
                }`}
              >
                {highAccuracyEnabled ? 'OPTED IN' : 'OFF'}
              </button>
            </div>
            <div className="pt-2 border-t border-slate-800/80 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">Active model pricing ({activePricing.scenarioLabel}):</span>{' '}
              {activePricing.note}
            </div>
          </div>

          {/* Displayed Pricing Scenario Switcher */}
          <div
            data-testid="settings-pricing-scenario"
            className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-slate-200">
                Displayed Pricing Scenario ({GEMINI_MODELS.generation})
              </span>
              <span className="font-mono text-[10px] text-amber-300">
                {THINKING_TOKENS_LOWER_BOUND_LABEL}
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {(['verified', 'previous_assumption'] as PricingScenarioId[]).map((scenarioId) => {
                const sc = FLASH_LITE_PRICING_SCENARIOS[scenarioId];
                const selected = pricingScenario === scenarioId;
                return (
                  <button
                    key={scenarioId}
                    type="button"
                    aria-pressed={selected}
                    data-testid={`pricing-scenario-btn-${scenarioId}`}
                    onClick={() => setPricingScenario(scenarioId)}
                    className={`p-2.5 rounded-lg border text-left transition-colors ${
                      selected
                        ? 'bg-sky-500/20 border-sky-500/45 text-sky-100'
                        : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <div className="font-semibold text-xs text-slate-100">{sc.scenarioLabel}</div>
                    <div className="font-mono text-[11px] text-sky-300 mt-0.5">
                      ${sc.inputCostPerMillion.toFixed(2)}/1M in · ${sc.outputCostPerMillion.toFixed(2)}/1M out
                    </div>
                    <div className="text-[10px] text-slate-400 mt-0.5">
                      {sc.tierNote} · verified {sc.lastVerified}
                    </div>
                  </button>
                );
              })}
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Every recalculated cost figure displays its scenario name and is marked{' '}
              <span className="font-mono text-amber-300">{THINKING_TOKENS_LOWER_BOUND_LABEL}</span>{' '}
              because saved output tokens record <span className="font-mono text-slate-300">candidatesTokenCount</span>{' '}
              only (<span className="font-mono text-slate-300">thoughtsTokenCount</span> was not recorded).{' '}
              {FREE_TIER_SPEND_DISCLOSURE}
            </p>
          </div>

          {/* Free-tier Quota Protection */}
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 flex items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="font-semibold text-slate-200">
                Free-Tier Mode (Quota Protection)
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Caps batch evaluations at {GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts} alerts,{' '}
                {GEMINI_RATE_LIMITS.freeTierMaxRepeats}x repeat, concurrency{' '}
                {GEMINI_RATE_LIMITS.freeTierConcurrency}, and {GEMINI_RATE_LIMITS.freeTierCallDelayMs}ms
                call pacing. Uses exponential backoff on RPM 429s and never switches models
                automatically.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={workspace.freeTierMode}
              aria-label="Toggle Free-tier mode"
              onClick={() => setFreeTierMode(!workspace.freeTierMode)}
              className={`shrink-0 px-3 py-1.5 rounded-lg border text-xs font-mono font-medium transition-colors ${
                workspace.freeTierMode
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : 'bg-slate-800 border-slate-700 text-slate-400 hover:text-slate-200'
              }`}
            >
              {workspace.freeTierMode ? 'ON' : 'OFF'}
            </button>
          </div>

          {/* Server-Side Safety: Kill Switch, PII Redaction & Per-Request Limits */}
          <div
            data-testid="settings-runtime-safety"
            className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-3"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                <span>Safety Controls, PII Redaction &amp; Limits</span>
              </div>
              <span className="font-mono text-[10px] text-slate-400">Server-enforced</span>
            </div>

            {/* Live-mode Kill Switch */}
            <div className="flex items-start justify-between gap-4 pt-1 border-t border-slate-800/70">
              <div className="space-y-0.5">
                <div className="font-medium text-slate-200">Live-Mode Kill Switch</div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {runtimeSafety?.envKillSwitchLocked
                    ? 'Locked OFF by LIVE_MODE_ENABLED=false on the server. Demo mode and deterministic checks stay active.'
                    : 'Immediately blocks all server-side Gemini API calls when tripped. Demo mode keeps working.'}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                data-testid="toggle-kill-switch-btn"
                aria-checked={Boolean(runtimeSafety?.killSwitchTripped)}
                aria-label="Toggle Live-mode kill switch"
                disabled={Boolean(runtimeSafety?.envKillSwitchLocked)}
                onClick={() =>
                  void updateSafetyControls({
                    killSwitchTripped: !runtimeSafety?.killSwitchTripped,
                  })
                }
                className={`shrink-0 px-3 py-1.5 rounded-lg border text-xs font-mono font-medium transition-colors disabled:opacity-60 ${
                  runtimeSafety?.killSwitchTripped
                    ? 'bg-rose-500/20 border-rose-500/45 text-rose-200'
                    : 'bg-slate-800 border-slate-700 text-slate-300 hover:text-slate-100'
                }`}
              >
                {runtimeSafety?.envKillSwitchLocked
                  ? 'ENV LOCKED'
                  : runtimeSafety?.killSwitchTripped
                    ? 'TRIPPED'
                    : 'ARMED'}
              </button>
            </div>

            {/* PII Redaction Toggle */}
            <div className="flex items-start justify-between gap-4 pt-2 border-t border-slate-800/70">
              <div className="space-y-0.5">
                <div className="font-medium text-slate-200">
                  PII Redaction Before LLM Calls
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Replaces personal names, email local-parts, phone numbers, and internal usernames
                  with stable tokens while keeping domains, URLs, IPs, and hashes intact. Token
                  mappings stay server-side only.
                </p>
                {runtimeSafety?.piiStats && (
                  <p className="text-[10px] font-mono text-slate-500 tabular-nums">
                    Redactions this session: {runtimeSafety.piiStats.totalRedactions} (names:{' '}
                    {runtimeSafety.piiStats.countsByCategory.person}, email local-parts:{' '}
                    {runtimeSafety.piiStats.countsByCategory.emailLocal}, phones:{' '}
                    {runtimeSafety.piiStats.countsByCategory.phone}, usernames:{' '}
                    {runtimeSafety.piiStats.countsByCategory.username})
                  </p>
                )}
              </div>
              <button
                type="button"
                role="switch"
                data-testid="toggle-pii-redaction-btn"
                aria-checked={runtimeSafety?.piiRedactionEnabled ?? true}
                aria-label="Toggle PII redaction before LLM calls"
                onClick={() =>
                  void updateSafetyControls({
                    piiRedactionEnabled: !(runtimeSafety?.piiRedactionEnabled ?? true),
                  })
                }
                className={`shrink-0 px-3 py-1.5 rounded-lg border text-xs font-mono font-medium transition-colors ${
                  (runtimeSafety?.piiRedactionEnabled ?? true)
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                    : 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                }`}
              >
                {(runtimeSafety?.piiRedactionEnabled ?? true) ? 'ON' : 'OFF'}
              </button>
            </div>

            {/* Per-request token & timeout limits */}
            <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/70 font-mono text-[11px] tabular-nums">
              <div className="p-2 rounded bg-slate-900/70 border border-slate-800">
                <div className="text-[10px] text-slate-500 font-sans">Max Input Tokens</div>
                <div className="text-slate-200 mt-0.5">
                  {(runtimeSafety?.maxInputTokens ?? 12000).toLocaleString()}
                </div>
              </div>
              <div className="p-2 rounded bg-slate-900/70 border border-slate-800">
                <div className="text-[10px] text-slate-500 font-sans">Max Output Tokens</div>
                <div className="text-slate-200 mt-0.5">
                  {(runtimeSafety?.maxOutputTokens ?? 4096).toLocaleString()}
                </div>
              </div>
              <div className="p-2 rounded bg-slate-900/70 border border-slate-800">
                <div className="text-[10px] text-slate-500 font-sans">Request Timeout</div>
                <div className="text-slate-200 mt-0.5">
                  {((runtimeSafety?.requestTimeoutMs ?? 25000) / 1000).toFixed(0)}s
                </div>
              </div>
            </div>
          </div>

          {/* Dual Live Gemini Connection Test */}
          <div className="pt-4 border-t border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="font-semibold text-slate-200">
                  Live Generation &amp; Embedding Probe
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Sends one minimal test request to active model{' '}
                  <span className="font-mono text-slate-200">{workspace.selectedModel}</span> and
                  one to <span className="font-mono text-slate-200">{GEMINI_MODELS.embedding}</span>
                  {' '}(no automatic model switching).
                </div>
              </div>
              <button
                type="button"
                onClick={() => void testGeminiConnection()}
                disabled={isTestingGemini || !liveModeAvailable || !liveUnlocked}
                title={
                  !liveModeAvailable
                    ? 'Unavailable while SENTINEL_LIVE_PASSCODE is unset'
                    : !liveUnlocked
                      ? 'Unlock Live mode above before testing Gemini connectivity'
                      : 'Test live Gemini generation and embedding models'
                }
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                {isTestingGemini ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>
                  {isTestingGemini
                    ? 'Testing Models...'
                    : !liveModeAvailable
                      ? 'Probe Disabled (Live Off)'
                      : !liveUnlocked
                        ? 'Unlock Live Mode First'
                        : 'Test Gemini connection'}
                </span>
              </button>
            </div>

            {geminiProbeResult && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {/* Generation Probe Card */}
                <div
                  className={`p-3 rounded-lg border space-y-1.5 ${
                    geminiProbeResult.generation.ok
                      ? 'bg-emerald-500/10 border-emerald-500/30'
                      : 'bg-rose-500/10 border-rose-500/30'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100 flex items-center gap-1.5">
                      {geminiProbeResult.generation.ok ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
                      )}
                      <span>Generation Model</span>
                    </span>
                    <span className="font-mono text-[11px] tabular-nums text-slate-300">
                      {geminiProbeResult.generation.latencyMs > 0
                        ? `${geminiProbeResult.generation.latencyMs}ms`
                        : '—'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300">
                    <span>{geminiProbeResult.generation.model}</span>
                    {geminiProbeResult.generation.usedFallbackModel && (
                      <span className="px-1.5 py-0.5 text-[10px] rounded border bg-amber-500/15 border-amber-500/35 text-amber-300">
                        fallback model
                      </span>
                    )}
                  </div>
                  <p className="text-[11px] text-slate-300 break-words">
                    {geminiProbeResult.generation.ok
                      ? geminiProbeResult.generation.summary || 'Structured JSON generation verified.'
                      : geminiProbeResult.generation.error}
                  </p>
                  {geminiProbeResult.generation.usedFallbackModel &&
                    geminiProbeResult.generation.fallbackError && (
                      <p className="text-[10px] text-amber-200/90 break-words border-t border-amber-500/25 pt-1">
                        Primary model error ({geminiProbeResult.generation.requestedModel}):{' '}
                        {geminiProbeResult.generation.fallbackError}
                      </p>
                    )}
                </div>

                {/* Embedding Probe Card */}
                <div
                  className={`p-3 rounded-lg border space-y-1.5 ${
                    geminiProbeResult.embedding.ok
                      ? 'bg-emerald-500/10 border-emerald-500/30'
                      : 'bg-rose-500/10 border-rose-500/30'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100 flex items-center gap-1.5">
                      {geminiProbeResult.embedding.ok ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-rose-400" aria-hidden="true" />
                      )}
                      <span>Embedding Model</span>
                    </span>
                    <span className="font-mono text-[11px] tabular-nums text-slate-300">
                      {geminiProbeResult.embedding.latencyMs > 0
                        ? `${geminiProbeResult.embedding.latencyMs}ms`
                        : '—'}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-300">
                    {geminiProbeResult.embedding.model}
                  </div>
                  <p className="text-[11px] text-slate-300 break-words">
                    {geminiProbeResult.embedding.ok
                      ? `Verified vector output (${geminiProbeResult.embedding.dimensions ?? 0} dimensions).`
                      : geminiProbeResult.embedding.error}
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-slate-800 bg-[#0F172A] flex justify-end">
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            className="px-4 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
