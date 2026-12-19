import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  FileSearch,
  FolderPlus,
  ShieldCheck,
  Upload,
  Wrench,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  GEMINI_GENERATION_OPTIONS,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
} from '../../config/geminiModels';
import type { DeterministicAnalysisResult, LLMAnalysisResult, Verdict } from '../../types/sentinel';
import { riskScoreToSeverity, scoreRisk } from './deterministicAnalyzer';
import { SAMPLE_EMAIL_PRESETS } from './sampleEmails';
import { SeverityBadge, getSeverityBarClass } from '../../components/common/SeverityBadge';
import { buildDemoAnalyzerLlmResult } from '../../core/recordedDemoData';
import { formatFriendlyApiError, parseApiJson } from '../../utils/apiResponse';

const VERDICT_COLORS: Record<Verdict, string> = {
  Phishing: 'text-rose-400',
  Suspicious: 'text-amber-400',
  Legit: 'text-emerald-400',
};

export function PhishingAnalyzerView() {
  const {
    isDemoMode,
    workspace,
    setWorkspace,
    pricingScenario,
    serverHealth,
    localTools,
    pendingAnalyzerInput,
    clearPendingAnalyzerInput,
    createCaseFromAnalyzer,
    getLiveRequestHeaders,
  } = useSentinel();

  const [selectedPresetId, setSelectedPresetId] = useState<string>(SAMPLE_EMAIL_PRESETS[0].id);
  const [rawContent, setRawContent] = useState<string>(SAMPLE_EMAIL_PRESETS[0].rawContent);
  const [titleLabel, setTitleLabel] = useState<string>(SAMPLE_EMAIL_PRESETS[0].title);
  const [linkedAlertId, setLinkedAlertId] = useState<string | undefined>(undefined);

  const [deterministic, setDeterministic] = useState<DeterministicAnalysisResult | null>(() =>
    scoreRisk(SAMPLE_EMAIL_PRESETS[0].rawContent),
  );
  const [llmResult, setLlmResult] = useState<LLMAnalysisResult | null>(null);
  const [llmStats, setLlmStats] = useState<{
    durationMs: number;
    inputTokens: number;
    outputTokens: number;
  } | null>(null);

  const [loadingLlm, setLoadingLlm] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [savedCaseId, setSavedCaseId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (pendingAnalyzerInput) {
      setRawContent(pendingAnalyzerInput.rawContent);
      setTitleLabel(pendingAnalyzerInput.title);
      setLinkedAlertId(pendingAnalyzerInput.alertId);
      setDeterministic(scoreRisk(pendingAnalyzerInput.rawContent));
      setLlmResult(null);
      setLlmStats(null);
      setErrorMsg(null);
      setSavedCaseId(null);
      clearPendingAnalyzerInput();
    }
  }, [pendingAnalyzerInput, clearPendingAnalyzerInput]);

  const handlePresetChange = (presetId: string) => {
    setSelectedPresetId(presetId);
    const preset = SAMPLE_EMAIL_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setRawContent(preset.rawContent);
    setTitleLabel(preset.title);
    setLinkedAlertId(undefined);
    setDeterministic(scoreRisk(preset.rawContent));
    setLlmResult(null);
    setLlmStats(null);
    setErrorMsg(null);
    setSavedCaseId(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setRawContent(text);
    setTitleLabel(`Uploaded: ${file.name}`);
    setLinkedAlertId(undefined);
    setDeterministic(scoreRisk(text));
    setLlmResult(null);
    setLlmStats(null);
    setErrorMsg(null);
    setSavedCaseId(null);
    e.target.value = '';
  };

  const handleStaticAnalyze = () => {
    if (!rawContent.trim()) {
      setErrorMsg('Please paste raw email headers/body or upload a .eml/.txt file first.');
      setDeterministic(null);
      return;
    }
    if (rawContent.trim().length > 100_000) {
      setErrorMsg('Input exceeds maximum 100,000 character limit for alert analysis.');
      return;
    }
    setErrorMsg(null);
    setSavedCaseId(null);
    setDeterministic(scoreRisk(rawContent));
  };

  const handleFullAnalyze = async () => {
    if (!rawContent.trim()) {
      setErrorMsg('Please paste raw email headers/body or upload a .eml/.txt file first.');
      setDeterministic(null);
      return;
    }
    if (rawContent.trim().length > 100_000) {
      setErrorMsg('Input exceeds maximum 100,000 character limit for alert analysis.');
      return;
    }

    setErrorMsg(null);
    setSavedCaseId(null);
    setLoadingLlm(true);
    const det = scoreRisk(rawContent);
    setDeterministic(det);

    if (isDemoMode) {
      setLlmResult(buildDemoAnalyzerLlmResult(det));
      setLlmStats({
        durationMs: 28,
        inputTokens: 0,
        outputTokens: 0,
      });
      setLoadingLlm(false);
      return;
    }

    try {
      const res = await fetch('/api/analyzer/analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({
          rawContent,
          model: workspace.selectedModel,
        }),
      });
      const json = await parseApiJson<{
        ok: boolean;
        deterministic?: DeterministicAnalysisResult;
        llm?: LLMAnalysisResult;
        usage?: { inputTokens: number; outputTokens: number };
        durationMs?: number;
        error?: string;
      }>(res, '/api/analyzer/analyze');

      if (!res.ok || !json.ok || !json.deterministic || !json.llm) {
        throw new Error(json.error || `Analyzer request failed (${res.status})`);
      }

      setDeterministic(json.deterministic);
      setLlmResult(json.llm);
      setLlmStats({
        durationMs: json.durationMs ?? 0,
        inputTokens: json.usage?.inputTokens ?? 0,
        outputTokens: json.usage?.outputTokens ?? 0,
      });
    } catch (err) {
      setErrorMsg(formatFriendlyApiError(err, 'Phishing analyzer'));
    } finally {
      setLoadingLlm(false);
    }
  };

  const handleSaveAsCase = () => {
    if (!deterministic) return;
    const created = createCaseFromAnalyzer({
      title: titleLabel || 'Analyzed Suspicious Email',
      alertId: linkedAlertId,
      deterministic,
      llm: llmResult ?? undefined,
    });
    setSavedCaseId(created.id);
  };

  const computedSeverity = deterministic
    ? riskScoreToSeverity(deterministic.riskScore)
    : 'Low';

  const analyzerTools = localTools.filter((t) =>
    ['extract_entities', 'check_url', 'analyze_email_headers', 'score_risk'].includes(t.name),
  );

  return (
    <div className="space-y-6">
      {/* Module Header & Logic Boundary Notice */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs font-medium text-sky-400">
              Module 1 · Phishing & Alert Analyzer (Tool Layer)
            </div>
            <h2 className="text-xl font-semibold text-slate-100">
              Static deterministic signal detection paired with structured Gemini reasoning
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              URLs and domains are inspected strictly as static strings—SentinelAI never fetches
              or visits external links. All four deterministic checks are registered as read-only
              tools for the Multi-Agent Investigator.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300 shrink-0">
            {(isDemoMode || llmResult?.isIllustrativeSample) && (
              <span className="inline-flex items-center px-2.5 py-1.5 rounded border border-amber-500/35 bg-amber-500/10 text-amber-200 font-medium">
                Illustrative sample
              </span>
            )}
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800/70">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Real Static Logic</span>
            </span>
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 bg-slate-800/70">
              <Bot className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <span>{isDemoMode ? 'Illustrative Sample Reasoning' : 'Gemini Structured JSON'}</span>
            </span>
          </div>
        </div>
      </section>

      {/* Main 2-Column Workbench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Input Workbench */}
        <section className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">Raw Email / Alert Input</h3>
            <div>
              <input
                ref={fileInputRef}
                type="file"
                accept=".eml,.txt,text/plain,message/rfc822"
                onChange={handleFileUpload}
                aria-label="Upload .eml or .txt file"
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
              >
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Upload .eml / .txt</span>
              </button>
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="preset-sample-select" className="block text-xs font-medium text-slate-400">
              Load Realistic Sample
            </label>
            <select
              id="preset-sample-select"
              value={selectedPresetId}
              onChange={(e) => handlePresetChange(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              {SAMPLE_EMAIL_PRESETS.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  [{preset.expectedVerdict}] {preset.title}
                </option>
              ))}
            </select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="analyzer-model-select" className="block text-xs font-medium text-slate-400">
              Reasoning Model
            </label>
            <select
              id="analyzer-model-select"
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
          </div>

          <div className="space-y-1.5">
            <label htmlFor="raw-alert-input" className="block text-xs font-medium text-slate-400">
              Headers, Body, or Raw Alert Payload
            </label>
            <textarea
              id="raw-alert-input"
              rows={15}
              value={rawContent}
              onChange={(e) => {
                setRawContent(e.target.value);
                setTitleLabel('Custom Pasted Email / Alert');
              }}
              placeholder="Paste raw email headers (From, Reply-To, Authentication-Results) and message body..."
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 leading-relaxed focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <button
              type="button"
              onClick={handleStaticAnalyze}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <FileSearch className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Run Static Analysis</span>
            </button>

            <button
              type="button"
              onClick={handleFullAnalyze}
              disabled={loadingLlm}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {loadingLlm ? 'Running Gemini Analysis...' : 'Run Full Analysis (Static + Gemini)'}
              </span>
            </button>
          </div>
        </section>

        {/* Right: Transparent Deterministic Score + Gemini Results */}
        <section className="xl:col-span-7 space-y-6">
          {!deterministic ? (
            <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center">
              <FileSearch className="w-8 h-8 text-slate-500 mx-auto mb-3" aria-hidden="true" />
              <div className="text-sm font-medium text-slate-200">No analysis run yet</div>
              <p className="text-xs text-slate-400 mt-1">
                Paste email headers and body or select a sample on the left, then run static or
                full analysis.
              </p>
            </div>
          ) : (
            <>
              {/* Deterministic Score Card */}
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-5">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium text-emerald-400">
                        Deterministic Static Engine · Zero Network Fetches
                      </span>
                      <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                        Deterministic (0 LLM calls)
                      </span>
                      <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border border-slate-700 bg-[#0B1120] text-slate-300">
                        Active LLM: {workspace.selectedModel}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 mt-1.5">
                      <span
                        data-testid="deterministic-risk-score"
                        className="text-3xl font-bold font-mono tabular-nums text-slate-100"
                      >
                        {deterministic.riskScore}
                        <span className="text-base font-normal text-slate-400">/100</span>
                      </span>
                      <SeverityBadge severity={computedSeverity} />
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={handleSaveAsCase}
                    className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start"
                  >
                    <FolderPlus className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
                    <span>{savedCaseId ? `Saved (${savedCaseId})` : 'Save as Case'}</span>
                  </button>
                </div>

                <div className="h-2.5 bg-slate-800 rounded overflow-hidden">
                  <div
                    className={`h-full transition-all duration-200 ${getSeverityBarClass(computedSeverity)}`}
                    style={{ width: `${Math.max(2, deterministic.riskScore)}%` }}
                  />
                </div>

                {/* Email Auth Strip */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-4 border-t border-slate-800 text-xs">
                  <div>
                    <div className="text-slate-400">SPF</div>
                    <div className="mt-1 font-mono font-medium text-slate-200 uppercase">
                      {deterministic.emailAuth.spf}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">DKIM</div>
                    <div className="mt-1 font-mono font-medium text-slate-200 uppercase">
                      {deterministic.emailAuth.dkim}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">DMARC</div>
                    <div className="mt-1 font-mono font-medium text-slate-200 uppercase">
                      {deterministic.emailAuth.dmarc}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">Reply-To Mismatch</div>
                    <div
                      className={`mt-1 font-medium ${
                        deterministic.emailAuth.fromReplyToMismatch
                          ? 'text-rose-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {deterministic.emailAuth.fromReplyToMismatch ? 'Mismatch' : 'Aligned'}
                    </div>
                  </div>
                </div>

                {/* Per-Signal Point Breakdown Table */}
                <div className="pt-4 border-t border-slate-800">
                  <div className="flex items-center justify-between mb-3">
                    <h4 className="text-xs font-semibold text-slate-200">
                      Per-Signal Point Breakdown
                    </h4>
                    <span className="text-xs font-mono tabular-nums text-slate-400">
                      {deterministic.signals.length} signals triggered
                    </span>
                  </div>

                  {deterministic.signals.length === 0 ? (
                    <div className="text-xs text-slate-400 py-3">
                      No suspicious static indicators triggered by deterministic rules.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 text-slate-400">
                            <th className="py-2 pr-3 font-medium">Signal</th>
                            <th className="py-2 pr-3 font-medium">Evidence</th>
                            <th className="py-2 pr-3 font-medium">Severity</th>
                            <th className="py-2 text-right font-medium">Points</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {deterministic.signals.map((sig) => (
                            <tr key={sig.id}>
                              <td className="py-2.5 pr-3 align-top">
                                <div className="font-medium text-slate-200">{sig.label}</div>
                                <div className="text-slate-400 mt-0.5">{sig.description}</div>
                              </td>
                              <td className="py-2.5 pr-3 align-top font-mono text-slate-300 break-all max-w-[220px]">
                                {sig.evidence}
                              </td>
                              <td className="py-2.5 pr-3 align-top">
                                <SeverityBadge severity={sig.severity} />
                              </td>
                              <td className="py-2.5 align-top text-right font-mono tabular-nums text-slate-200">
                                +{sig.points}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Extracted Entities */}
                <div className="pt-4 border-t border-slate-800">
                  <h4 className="text-xs font-semibold text-slate-200 mb-3">
                    Extracted Entities (Static Inspection Only)
                  </h4>
                  <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div>
                      <dt className="text-slate-400">Senders / Emails</dt>
                      <dd className="mt-1 font-mono text-slate-200 break-all">
                        {deterministic.entities.senders.join(', ') || 'None'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">Domains</dt>
                      <dd className="mt-1 font-mono text-slate-200 break-all">
                        {deterministic.entities.domains.join(', ') || 'None'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">URLs (Unvisited)</dt>
                      <dd className="mt-1 font-mono text-slate-200 break-all">
                        {deterministic.entities.urls.join(', ') || 'None'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-400">IPs / Hashes / Attachments</dt>
                      <dd className="mt-1 font-mono text-slate-200 break-all">
                        {[
                          ...deterministic.entities.ips,
                          ...deterministic.entities.attachments,
                          ...deterministic.entities.fileHashes,
                        ].join(', ') || 'None'}
                      </dd>
                    </div>
                  </dl>
                </div>
              </div>

              {/* Structured Gemini Classification */}
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-3 border-b border-slate-800">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium text-sky-400">
                        {llmResult?.isIllustrativeSample ||
                        llmResult?.executionOrigin === 'illustrative_sample' ||
                        llmResult?.isRecordedDemo ||
                        llmResult?.executionOrigin === 'recorded_demo'
                          ? 'Illustrative Sample Assessment'
                          : 'Gemini Structured Assessment'}
                      </span>
                      <span
                        className={`px-1.5 py-0.5 text-[10px] font-mono rounded border ${
                          llmResult?.isIllustrativeSample ||
                          llmResult?.executionOrigin === 'illustrative_sample' ||
                          llmResult?.isRecordedDemo ||
                          llmResult?.executionOrigin === 'recorded_demo'
                            ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                            : llmResult
                              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                              : isDemoMode
                                ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
                                : serverHealth?.geminiConfigured
                                  ? 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                        }`}
                      >
                        {llmResult
                          ? llmResult.isIllustrativeSample ||
                            llmResult.executionOrigin === 'illustrative_sample' ||
                            llmResult.isRecordedDemo ||
                            llmResult.executionOrigin === 'recorded_demo'
                            ? 'Illustrative sample'
                            : llmResult.usedFallbackModel
                              ? 'Live Gemini · fallback model'
                              : 'Live Gemini'
                          : isDemoMode
                            ? 'Illustrative sample (0 quota)'
                            : serverHealth?.geminiConfigured
                              ? 'Live Gemini Ready'
                              : 'Requires Live Key'}
                      </span>
                      {llmResult?.usedFallbackModel && (
                        <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border border-amber-500/35 bg-amber-500/15 text-amber-300">
                          fallback model ({llmResult.modelUsed})
                        </span>
                      )}
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100 mt-0.5">
                      Verdict, MITRE ATT&CK Mapping & Analyst Explanation
                    </h3>
                  </div>
                  {llmStats && (
                    <div className="text-xs font-mono tabular-nums text-slate-400">
                      {llmStats.durationMs}ms · {llmStats.inputTokens + llmStats.outputTokens} tokens
                    </div>
                  )}
                </div>

                {!llmResult ? (
                  <div className="py-4 text-xs text-slate-400">
                    Click <strong className="text-slate-200">Run Full Analysis (Static + Gemini)</strong>{' '}
                    to classify the alert with <span className="font-mono">{workspace.selectedModel}</span>,
                    map MITRE ATT&CK techniques, and generate plain-English reasoning.
                  </div>
                ) : (
                  <div className="space-y-4">
                    {llmResult.usedFallbackModel && llmResult.fallbackError && (
                      <div
                        role="status"
                        className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2"
                      >
                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>
                          Primary model (<span className="font-mono">{llmResult.requestedModel}</span>) returned:{' '}
                          <span className="font-mono">{llmResult.fallbackError}</span>. Automatically fell back to{' '}
                          <span className="font-mono">{llmResult.modelUsed}</span>.
                        </span>
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-6">
                      <div>
                        <div className="text-xs text-slate-400">LLM Verdict</div>
                        <div className={`text-xl font-bold mt-0.5 ${VERDICT_COLORS[llmResult.verdict]}`}>
                          {llmResult.verdict}
                        </div>
                      </div>
                      <div>
                        <div className="text-xs text-slate-400">Confidence</div>
                        <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
                          {llmResult.confidence}%
                        </div>
                      </div>
                      <div>
                        <div className="text-xs text-slate-400">Model</div>
                        <div className="text-xs font-mono text-slate-200 mt-1.5 flex items-center gap-2">
                          <span>{llmResult.modelUsed}</span>
                          {llmResult.usedFallbackModel && (
                            <span className="px-1.5 py-0.5 text-[10px] rounded border border-amber-500/35 bg-amber-500/15 text-amber-300">
                              fallback model
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          {llmResult.modelUsed === 'gemini-4-hydrogen'
                            ? 'Opt-in high-accuracy · pricing unverified'
                            : `Default generation · ${getModelPricingConfig(llmResult.modelUsed, pricingScenario).scenarioLabel} (${THINKING_TOKENS_LOWER_BOUND_LABEL})`}
                        </div>
                      </div>
                    </div>

                    <div>
                      <h4 className="text-xs font-semibold text-slate-300">Explanation</h4>
                      <p className="text-sm text-slate-200 mt-1 leading-relaxed">
                        {llmResult.explanation}
                      </p>
                    </div>

                    {llmResult.topIndicators.length > 0 && (
                      <div>
                        <h4 className="text-xs font-semibold text-slate-300">Top Indicators</h4>
                        <ul className="mt-1.5 space-y-1 text-xs text-slate-300">
                          {llmResult.topIndicators.map((ind) => (
                            <li key={ind} className="flex items-start gap-2">
                              <CheckCircle2
                                className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5"
                                aria-hidden="true"
                              />
                              <span>{ind}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {llmResult.mitreMapping.length > 0 && (
                      <div>
                        <h4 className="text-xs font-semibold text-slate-300 mb-2">
                          MITRE ATT&CK Mapping
                        </h4>
                        <div className="overflow-x-auto">
                          <table className="w-full text-left text-xs">
                            <thead>
                              <tr className="border-b border-slate-800 text-slate-400">
                                <th className="py-1.5 pr-3 font-medium">Technique ID</th>
                                <th className="py-1.5 pr-3 font-medium">Name</th>
                                <th className="py-1.5 font-medium">Tactic</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/70">
                              {llmResult.mitreMapping.map((m) => (
                                <tr key={`${m.id}-${m.name}`}>
                                  <td className="py-2 pr-3 font-mono text-sky-400">{m.id}</td>
                                  <td className="py-2 pr-3 text-slate-200">{m.name}</td>
                                  <td className="py-2 text-slate-400">{m.tactic}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {llmResult.recommendedActions.length > 0 && (
                      <div>
                        <h4 className="text-xs font-semibold text-slate-300">
                          Recommended Actions (Analyst Approval Required)
                        </h4>
                        <ul className="mt-1.5 space-y-1 text-xs text-slate-300 list-disc list-inside">
                          {llmResult.recommendedActions.map((act) => (
                            <li key={act}>{act}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </>
          )}

          {/* Exposed Agent Tools Reference */}
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200 mb-3">
              <Wrench className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Callable Tool Layer Exposed to Agents</span>
            </div>
            <div className="divide-y divide-slate-800 text-xs">
              {analyzerTools.map((tool) => (
                <div key={tool.name} className="py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
                  <div>
                    <span className="font-mono font-medium text-sky-300">{tool.name}</span>
                    <span className="text-slate-400 ml-2">{tool.description}</span>
                  </div>
                  <div className="inline-flex items-center gap-1.5 text-slate-400 font-mono shrink-0">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                    <span>read-only</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
