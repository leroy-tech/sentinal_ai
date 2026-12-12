import {
  Activity,
  CheckCircle2,
  KeyRound,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  GEMINI_GENERATION_OPTIONS,
  GEMINI_MODELS,
  GEMINI_RATE_LIMITS,
} from '../../config/geminiModels';

export function SettingsModal() {
  const {
    settingsOpen,
    setSettingsOpen,
    workspace,
    setWorkspace,
    setSecurityMode,
    setFreeTierMode,
    serverHealth,
    geminiProbeResult,
    isTestingGemini,
    testGeminiConnection,
  } = useSentinel();

  if (!settingsOpen) return null;

  const isKeyConfigured = Boolean(serverHealth?.geminiConfigured);
  const liveVerified = Boolean(isKeyConfigured && geminiProbeResult?.ok);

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
              Platform Settings & Gemini Connectivity
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Inspect runtime mode, switch active reasoning models, and probe live API endpoints.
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
          {/* Runtime Mode Banner */}
          <div
            className={`p-3.5 rounded-lg border flex items-start justify-between gap-3 ${
              liveVerified
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                : isKeyConfigured
                  ? 'bg-sky-500/10 border-sky-500/30 text-sky-200'
                  : 'bg-amber-500/10 border-amber-500/30 text-amber-200'
            }`}
          >
            <div className="space-y-1">
              <div className="font-semibold flex items-center gap-2">
                {liveVerified ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                ) : isKeyConfigured ? (
                  <Activity className="w-4 h-4 text-sky-400 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" aria-hidden="true" />
                )}
                <span>
                  {liveVerified
                    ? 'Live Gemini Mode Verified (Generation + Embeddings)'
                    : isKeyConfigured
                      ? 'Gemini API Key Detected — Run Connection Test to Verify'
                      : 'Deterministic / Fallback Mode (GEMINI_API_KEY Not Configured)'}
                </span>
              </div>
              <p className="text-[11px] opacity-90 leading-relaxed">
                {liveVerified
                  ? 'Both structured reasoning and vector embeddings responded cleanly from Gemini.'
                  : isKeyConfigured
                    ? 'Server has GEMINI_API_KEY configured. Click "Test Gemini connection" below to probe both models.'
                    : 'Deterministic analyzers, rule triage, BM25/lexical retrieval, and security control audits run locally. Live LLM workflows require a key in Settings > Secrets.'}
              </p>
            </div>
          </div>

          {/* API Key Management Note (never renders API key inputs in UI) */}
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 font-semibold text-slate-200">
              <KeyRound className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <span>Server-Managed Credentials</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              SentinelAI never accepts or stores API keys in browser code. To add or rotate{' '}
              <span className="font-mono text-slate-200">GEMINI_API_KEY</span>, open{' '}
              <strong className="text-slate-200">Settings &gt; Secrets</strong> in AI Studio, add the
              secret, and click <strong className="text-slate-200">Test Gemini connection</strong>.
            </p>
          </div>

          {/* Model, Security Posture & Free-tier Controls */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block space-y-1.5">
              <span className="font-medium text-slate-300">Primary Reasoning Model</span>
              <select
                aria-label="Primary Reasoning Model"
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

          {/* Free-tier Quota Protection */}
          <div className="p-3.5 rounded-lg bg-[#0B1120] border border-slate-800 flex items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="font-semibold text-slate-200">
                Free-Tier Mode (Quota Protection &amp; Auto-Fallback)
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Caps batch evaluations at {GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts} alerts,{' '}
                {GEMINI_RATE_LIMITS.freeTierMaxRepeats}x repeat, concurrency{' '}
                {GEMINI_RATE_LIMITS.freeTierConcurrency}, and {GEMINI_RATE_LIMITS.freeTierCallDelayMs}ms
                call pacing. Automatically falls back to{' '}
                <span className="font-mono text-slate-200">{GEMINI_MODELS.fallbackGeneration}</span>{' '}
                with backoff on 429/permission/billing errors.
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

          {/* Dual Live Gemini Connection Test */}
          <div className="pt-4 border-t border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="font-semibold text-slate-200">
                  Live Generation &amp; Embedding Probe
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Sends one minimal test request to{' '}
                  <span className="font-mono text-slate-300">{workspace.selectedModel}</span> and
                  one to <span className="font-mono text-slate-300">{GEMINI_MODELS.embedding}</span>.
                </div>
              </div>
              <button
                type="button"
                onClick={() => void testGeminiConnection()}
                disabled={isTestingGemini}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                {isTestingGemini ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{isTestingGemini ? 'Testing Models...' : 'Test Gemini connection'}</span>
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
