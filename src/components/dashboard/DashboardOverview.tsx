import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  Database,
  FileSearch,
  FileText,
  Inbox,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
  isHighAccuracyModel,
} from '../../config/geminiModels';
import type { Severity } from '../../types/sentinel';
import { SeverityBadge, getSeverityBarClass } from '../common/SeverityBadge';

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low'];

export function DashboardOverview() {
  const {
    appMode,
    isDemoMode,
    switchAppMode,
    exportPortfolioResults,
    workspace,
    metrics,
    pricingScenario,
    setActiveRoute,
    setSelectedCaseId,
    serverHealth,
    healthError,
    geminiProbeResult,
    isTestingGemini,
    testGeminiConnection,
    setSettingsOpen,
    localTools,
  } = useSentinel();

  const maxSeverityCount = Math.max(
    1,
    ...SEVERITIES.map((s) => metrics.severityDistribution[s]),
  );

  const hasRecordedDemoData =
    isDemoMode ||
    workspace.alerts.some((a) => a.isRecordedDemo) ||
    workspace.cases.some((c) => c.isRecordedDemo) ||
    workspace.evalRuns.some((r) => r.isRecordedDemo);

  const latestEvalModel =
    workspace.evalRuns[0]?.modelUsed ??
    workspace.evalRuns[0]?.config.model ??
    workspace.selectedModel;
  const latestEvalModelForPricing =
    workspace.evalRuns[0]?.config.model ??
    latestEvalModel.replace(/\s*\(Recorded Demo\)\s*$/i, '');
  const latestEvalPricing = getModelPricingConfig(latestEvalModelForPricing, pricingScenario);

  return (
    <div className="space-y-6">
      {/* Problem Framing Hero */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="space-y-2 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-sky-400">
                AI-Assisted Security Operations Center
              </span>
              {hasRecordedDemoData && (
                <span className="px-2 py-0.5 text-[11px] font-medium rounded border border-sky-500/35 bg-sky-500/15 text-sky-300">
                  Recorded demo data
                </span>
              )}
            </div>
            <h2 className="text-2xl font-semibold text-slate-100 text-balance">
              Triage high-volume alerts, investigate with verifiable evidence, and keep analysts in command.
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              An enterprise security team can receive 10,000 alerts a day—far more than human
              analysts can manually inspect. SentinelAI pairs deterministic analysis tools, a
              five-agent investigation workflow, and retrieval-augmented threat intelligence to
              produce evidence-backed recommendations. <strong className="text-slate-100 font-medium">The AI assists the analyst; a human makes every final containment decision.</strong>
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setActiveRoute('alerts')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <Inbox className="w-4 h-4" aria-hidden="true" />
              <span>Open Alert Queue</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveRoute('analyzer')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <FileSearch className="w-4 h-4" aria-hidden="true" />
              <span>Analyze Raw Alert</span>
            </button>
            <button
              type="button"
              onClick={() => exportPortfolioResults('markdown')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <FileText className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Export results</span>
            </button>
          </div>
        </div>

        {/* Mode & Read-Only Simulation Context */}
        <div className="mt-5 pt-4 border-t border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-2">
            <span>
              {appMode === 'demo'
                ? 'Demo mode active: pre-saved investigation traces, evaluation baselines, and security lab runs (0 Gemini API calls spent).'
                : 'Live mode active: requests run through the server-side Gemini proxy with rate limits and daily budget protection.'}
            </span>
            <button
              type="button"
              onClick={() => switchAppMode(isDemoMode ? 'live' : 'demo')}
              className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300 font-medium underline underline-offset-2"
            >
              {isDemoMode ? (
                <>
                  <Radio className="w-3 h-3" aria-hidden="true" />
                  <span>Switch to Live mode</span>
                </>
              ) : (
                <>
                  <Database className="w-3 h-3" aria-hidden="true" />
                  <span>Return to Demo mode</span>
                </>
              )}
            </button>
          </div>
          <span className="font-mono text-slate-300 tabular-nums whitespace-nowrap">
            Active Model: {workspace.selectedModel}
            {isHighAccuracyModel(workspace.selectedModel) ? ' (High-accuracy opt-in)' : ''}
          </span>
        </div>
      </section>

      {/* 4-Column SOC KPI Strip */}
      <section aria-label="SOC Key Metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-400">Alert Volume & Triage</div>
          <div className="mt-2 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {metrics.totalAlerts}
          </div>
          <div className="mt-2 text-xs text-slate-400 tabular-nums">
            {metrics.triageBreakdown.autoClosed} auto-closed · {metrics.triageBreakdown.fullInvestigation} investigating · {metrics.triageBreakdown.escalated} escalated
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-400">Active Cases</div>
          <div className="mt-2 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {metrics.totalCases}
          </div>
          <div className="mt-2 text-xs text-slate-400 tabular-nums">
            {metrics.awaitingAnalystDecision} awaiting analyst decision
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-400">Agent Performance</div>
          <div className="mt-2 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {metrics.avgAccuracy !== null ? `${Math.round(metrics.avgAccuracy * 100)}%` : '—'}
          </div>
          <div className="mt-2 text-xs text-slate-400 tabular-nums">
            Avg latency {metrics.avgLatencyMs !== null ? `${metrics.avgLatencyMs}ms` : '—'} · Avg cost{' '}
            {metrics.avgCostUsd !== null ? `$${metrics.avgCostUsd.toFixed(4)}` : '—'}{' '}
            <span className="block text-[11px] text-slate-400 mt-0.5">
              Model <span className="font-mono text-slate-300">{latestEvalModel}</span> ·{' '}
              <span className="text-sky-300">{latestEvalPricing.scenarioLabel}</span> ·{' '}
              {THINKING_TOKENS_LOWER_BOUND_LABEL} · actual free-tier spend: $0
            </span>
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <div className="text-xs font-medium text-slate-400">Knowledge & Security Lab</div>
          <div className="mt-2 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {metrics.latestSecurityPassRate !== null
              ? `${Math.round(metrics.latestSecurityPassRate * 100)}%`
              : '—'}
          </div>
          <div className="mt-2 text-xs text-slate-400 tabular-nums">
            {metrics.knowledgeDocCount} KB docs ({metrics.knowledgeChunkCount} chunks) ·{' '}
            {metrics.latestSecurityMode ? `${metrics.latestSecurityMode} run` : 'No lab run yet'}
          </div>
        </div>
      </section>

      {/* Main 2-Column Operations Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Risk / Severity Distribution */}
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-100">Risk Distribution</h3>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              Total {metrics.totalAlerts || metrics.totalCases}
            </span>
          </div>

          <div className="space-y-4">
            {SEVERITIES.map((severity) => {
              const count = metrics.severityDistribution[severity];
              const pct = Math.round((count / maxSeverityCount) * 100);
              return (
                <div key={severity} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <SeverityBadge severity={severity} />
                    <span className="font-mono tabular-nums text-slate-300">{count}</span>
                  </div>
                  <div className="h-2 bg-slate-800/80 rounded overflow-hidden">
                    <div
                      className={`h-full transition-all duration-200 ${getSeverityBarClass(severity)}`}
                      style={{ width: `${count === 0 ? 0 : Math.max(6, pct)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="mt-6 pt-4 border-t border-slate-800 text-xs text-slate-400">
            Counts automatically aggregate across incoming alerts and escalated investigation cases.
          </div>
        </section>

        {/* Recent Investigations */}
        <section className="xl:col-span-2 bg-[#111827] border border-slate-800 rounded-lg p-6 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-100">Recent Investigations</h3>
            <button
              type="button"
              onClick={() => setActiveRoute('investigator')}
              className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
            >
              <span>Open Investigator</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          {workspace.cases.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-10 px-4">
              <Bot className="w-8 h-8 text-slate-500 mb-3" aria-hidden="true" />
              <div className="text-sm font-medium text-slate-200">No investigation cases yet</div>
              <p className="text-xs text-slate-400 mt-1 max-w-md">
                Generate sample alerts in the Alert Queue or analyze a suspicious email in the
                Phishing Analyzer to open your first case.
              </p>
              <div className="mt-4 flex flex-wrap justify-center gap-2">
                <button
                  type="button"
                  onClick={() => setActiveRoute('alerts')}
                  className="px-3.5 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap"
                >
                  Go to Alert Queue
                </button>
                <button
                  type="button"
                  onClick={() => setActiveRoute('analyzer')}
                  className="px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                >
                  Go to Analyzer
                </button>
              </div>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs text-slate-400">
                    <th className="py-2 pr-4 font-medium">Case</th>
                    <th className="py-2 pr-4 font-medium">Severity</th>
                    <th className="py-2 pr-4 font-medium">Verdict</th>
                    <th className="py-2 text-right font-medium">Decision</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {workspace.cases.slice(0, 6).map((c) => (
                    <tr key={c.id} className="hover:bg-slate-800/40">
                      <td className="py-2.5 pr-4">
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedCaseId(c.id);
                            setActiveRoute('investigator');
                          }}
                          className="text-left hover:underline focus:outline-none focus-visible:underline"
                        >
                          <div className="font-medium text-slate-200">{c.title}</div>
                          <div className="text-xs text-slate-400 font-mono">{c.id}</div>
                        </button>
                      </td>
                      <td className="py-2.5 pr-4">
                        <SeverityBadge severity={c.severity} />
                      </td>
                      <td className="py-2.5 pr-4 text-slate-300">
                        <div>{c.verdict ?? 'Pending'}</div>
                        <div className="text-[10px] font-mono text-slate-500">
                          {c.modelUsed ?? workspace.selectedModel}
                        </div>
                      </td>
                      <td className="py-2.5 text-right text-xs text-slate-300 capitalize">
                        {c.analystDecision}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Infrastructure Readiness: Gemini Wrapper, Tool Registry & Tracing */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Platform Infrastructure Readiness
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Server-side Gemini client wrapper, least-privilege tool registry, and span tracing engine.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              if (isDemoMode) {
                setSettingsOpen(true);
              } else {
                void testGeminiConnection();
              }
            }}
            disabled={isTestingGemini}
            title={
              isDemoMode
                ? 'Demo mode active (0 quota spent) — open Settings to test or switch to Live mode'
                : 'Send live generation & embedding connectivity probe'
            }
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 disabled:opacity-60 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 self-start"
          >
            <Activity className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
            <span>
              {isDemoMode
                ? 'Live Readiness & Settings'
                : isTestingGemini
                  ? 'Verifying Gemini...'
                  : 'Verify Gemini Connection'}
            </span>
          </button>
        </div>

        {(geminiProbeResult || healthError) && (
          <div
            className={`mt-4 p-3 rounded-lg border text-xs flex items-start gap-2.5 ${
              geminiProbeResult?.error || healthError
                ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
            }`}
          >
            {geminiProbeResult?.error || healthError ? (
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <span>
              {healthError ||
                geminiProbeResult?.error ||
                `Verified ${geminiProbeResult?.generation.model} (${geminiProbeResult?.generation.latencyMs}ms) & ${geminiProbeResult?.embedding.model} (${geminiProbeResult?.embedding.dimensions}d, ${geminiProbeResult?.embedding.latencyMs}ms).`}
            </span>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mt-5">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
              <Terminal className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Gemini Client Wrapper</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Server-only SDK proxy with structured JSON schemas, exponential backoff retries,
              and per-request timeouts. Reasoning:{' '}
              <span className="font-mono text-slate-200">
                {serverHealth?.models.reasoning ?? workspace.selectedModel}
              </span>
              .
            </p>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
              <ShieldCheck className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Tool Registry & Allowlists</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              {localTools.length} read-only tools registered ({localTools.map((t) => t.name).join(', ')})
              with schema validation and role allowlists.
            </p>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
              <Database className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>Execution Trace Store</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              {workspace.traces.length} execution traces in memory. Every agent step, prompt
              preview, tool input/output, token count, and latency span is captured automatically.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
