import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  Play,
  SlidersHorizontal,
  XCircle,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  runSystemChecklist,
  type SystemCheckItem,
  type SystemCheckRunSummary,
} from './systemCheckRunner';

function StatusBadge({ status }: { status: SystemCheckItem['status'] }) {
  if (status === 'pass') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-mono font-semibold whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
        PASS
      </span>
    );
  }
  if (status === 'not_verified') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 text-[11px] font-mono font-semibold whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
        NOT VERIFIED (needs live key)
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 text-[11px] font-mono font-semibold whitespace-nowrap">
      <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
      FAIL
    </span>
  );
}

export function SystemCheckView() {
  const { serverHealth, refreshHealth, workspace, setSettingsOpen, notify } = useSentinel();
  const [running, setRunning] = useState(false);
  const [summary, setSummary] = useState<SystemCheckRunSummary | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const geminiConfigured = Boolean(serverHealth?.geminiConfigured);

  const handleRunChecks = async () => {
    setRunning(true);
    try {
      await refreshHealth();
      const result = await runSystemChecklist({
        geminiConfigured,
        selectedModel: workspace.selectedModel,
        workspace,
      });
      setSummary(result);
      const nextExpanded: Record<string, boolean> = {};
      for (const item of result.items) {
        if (item.status !== 'pass') {
          nextExpanded[item.id] = true;
        }
      }
      setExpandedIds(nextExpanded);
      notify(
        result.counts.fail > 0 ? 'error' : 'success',
        `System Check completed: ${result.counts.pass} pass, ${result.counts.notVerified} needs live key, ${result.counts.fail} fail.`,
      );
    } catch (err) {
      notify(
        'error',
        err instanceof Error ? err.message : 'Unable to execute System Check suite.',
      );
    } finally {
      setRunning(false);
    }
  };

  const toggleDetails = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <h2 className="text-lg font-semibold text-slate-100">
              End-to-End Platform System Check (10-Point Verification)
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Executes live checks across Analyzer, Alert Queue, Multi-Agent Investigator, Tracing,
              Evaluation, RAG Knowledge Base, Agents + RAG tool binding, AI Security Lab, Dashboard
              integrity, and error handling. Checks requiring live Gemini inference are strictly
              marked <span className="font-mono text-amber-300">NOT VERIFIED (needs live key)</span>{' '}
              if <span className="font-mono text-slate-300">GEMINI_API_KEY</span> is unset.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <SlidersHorizontal className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
              <span>Gemini Settings</span>
            </button>
            <button
              type="button"
              onClick={handleRunChecks}
              disabled={running}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
            >
              {running ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{running ? 'Running All 10 Checks…' : 'Run All 10 System Checks'}</span>
            </button>
          </div>
        </div>

        {/* Status Banner */}
        {!geminiConfigured && (
          <div className="mt-4 px-4 py-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <strong className="font-semibold">Deterministic / Fallback Runtime Active:</strong>{' '}
              <span className="font-mono">GEMINI_API_KEY</span> is not configured in{' '}
              <strong className="text-slate-100">Settings &gt; Secrets</strong>. Deterministic checks
              will execute against live server routes and local engines, while LLM-dependent checks
              (Checks 3, 5, and live portions of 6, 7, 8) will honestly report{' '}
              <span className="font-mono text-amber-300">NOT VERIFIED (needs live key)</span>.
            </div>
          </div>
        )}
      </section>

      {/* Summary KPIs */}
      {summary && (
        <section className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Passed</div>
            <div className="mt-1 text-2xl font-bold font-mono text-emerald-400 tabular-nums">
              {summary.counts.pass} / {summary.items.length}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Needs Live Key</div>
            <div className="mt-1 text-2xl font-bold font-mono text-amber-400 tabular-nums">
              {summary.counts.notVerified}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Failed</div>
            <div className="mt-1 text-2xl font-bold font-mono text-rose-400 tabular-nums">
              {summary.counts.fail}
            </div>
          </div>
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
            <div className="text-xs text-slate-400">Completed At</div>
            <div className="mt-1 text-xs font-mono text-slate-200 tabular-nums">
              {new Date(summary.ranAt).toLocaleTimeString()}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400">
              Mode: {summary.geminiConfigured ? 'Live Gemini' : 'Fallback Mode'}
            </div>
          </div>
        </section>
      )}

      {/* Results List */}
      <section className="space-y-3">
        {!summary && !running && (
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-8 text-center text-xs text-slate-400">
            Click <strong className="text-slate-200">Run All 10 System Checks</strong> above to verify
            every module and inspect pass/fail or live-key requirements.
          </div>
        )}

        {summary?.items.map((item) => {
          const isOpen = Boolean(expandedIds[item.id]);
          return (
            <div
              key={item.id}
              className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden"
            >
              <button
                type="button"
                onClick={() => toggleDetails(item.id)}
                className="w-full px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-left hover:bg-slate-800/30 transition-colors"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-xs text-sky-400 font-semibold">
                      #{item.number}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">{item.title}</span>
                    <StatusBadge status={item.status} />
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{item.summary}</p>
                </div>

                <div className="flex items-center gap-3 shrink-0 text-xs font-mono text-slate-400">
                  <span className="tabular-nums">{item.durationMs}ms</span>
                  {isOpen ? (
                    <ChevronUp className="w-4 h-4" aria-hidden="true" />
                  ) : (
                    <ChevronDown className="w-4 h-4" aria-hidden="true" />
                  )}
                </div>
              </button>

              {isOpen && (
                <div className="px-5 py-3.5 border-t border-slate-800 bg-[#0B1120] space-y-1.5 text-xs">
                  {item.details.map((line, idx) => (
                    <div key={idx} className="font-mono text-[11px] text-slate-300 leading-relaxed">
                      • {line}
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </section>
    </div>
  );
}
