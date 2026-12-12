import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  BookOpen,
  CheckCircle2,
  Download,
  FileText,
  GitBranch,
  Loader2,
  Play,
  RotateCcw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import {
  GEMINI_MODELS,
  GEMINI_ORCHESTRATION_OPTIONS,
  GEMINI_RATE_LIMITS,
} from '../../config/geminiModels';
import type {
  EvalArchitecture,
  EvalConfig,
  EvalRunResult,
  ExecutionTrace,
  FailureMode,
} from '../../types/sentinel';
import type { EvaluationStreamEvent } from '../../../server/evaluationService';
import {
  aggregateFailureModes,
  ALL_FAILURE_MODES,
  ARCHITECTURE_LABELS,
  buildEvalRunsCsv,
  FAILURE_MODE_LABELS,
  getLatestByArchitecture,
  selectBalancedEvalSample,
  SENTINEL_PROMPTS_VERSION,
} from './evalMetrics';
import { TraceWaterfallPanel } from './TraceWaterfallPanel';
import { ResearchNotesPanel } from './ResearchNotesPanel';
import { RagQualityBenchmarkPanel } from '../knowledge/RagQualityBenchmarkPanel';

const ARCH_COLORS: Record<EvalArchitecture, { bar: string; text: string; short: string }> = {
  plain_llm: { bar: 'bg-amber-500', text: 'text-amber-300', short: 'Plain LLM' },
  single_agent: { bar: 'bg-sky-500', text: 'text-sky-300', short: 'Single Agent' },
  multi_agent: { bar: 'bg-emerald-500', text: 'text-emerald-300', short: '5-Agent System' },
};

export function EvaluationObservabilityView() {
  const {
    workspace,
    setFreeTierMode,
    addEvaluationResults,
    selectedTraceId,
    setSelectedTraceId,
    evaluationInitialTab,
    setEvaluationInitialTab,
    setActiveRoute,
  } = useSentinel();

  const [activeTab, setActiveTab] = useState<
    'benchmarks' | 'rag_quality' | 'traces' | 'research_notes'
  >(evaluationInitialTab);

  // Reproducible experiment settings
  const [sampleSize, setSampleSize] = useState<number>(6);
  const [model, setModel] = useState<string>(GEMINI_MODELS.lite);
  const [concurrency, setConcurrency] = useState<number>(GEMINI_RATE_LIMITS.defaultConcurrency);
  const [callDelayMs, setCallDelayMs] = useState<number>(
    workspace.freeTierMode
      ? GEMINI_RATE_LIMITS.freeTierCallDelayMs
      : GEMINI_RATE_LIMITS.defaultCallDelayMs,
  );
  const [repeatCount, setRepeatCount] = useState<number>(1);
  const [temperature, setTemperature] = useState<number>(0);
  const [chunkSize, setChunkSize] = useState<number>(800);
  const [singleArch, setSingleArch] = useState<EvalArchitecture>('multi_agent');
  const [selectedRunId, setSelectedRunId] = useState<string>('');

  // Streaming progress state
  const [isRunning, setIsRunning] = useState(false);
  const [progressText, setProgressText] = useState<string | null>(null);
  const [progressPercent, setProgressPercent] = useState<number>(0);
  const [runError, setRunError] = useState<string | null>(null);

  useEffect(() => {
    if (workspace.freeTierMode) {
      setSampleSize((prev) => Math.min(prev, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts));
      setRepeatCount((prev) => Math.min(prev, GEMINI_RATE_LIMITS.freeTierMaxRepeats));
      setConcurrency((prev) => Math.min(prev, GEMINI_RATE_LIMITS.freeTierConcurrency));
      setCallDelayMs((prev) => Math.max(prev, GEMINI_RATE_LIMITS.freeTierCallDelayMs));
    } else {
      setCallDelayMs((prev) =>
        prev === GEMINI_RATE_LIMITS.freeTierCallDelayMs
          ? GEMINI_RATE_LIMITS.defaultCallDelayMs
          : prev,
      );
    }
  }, [workspace.freeTierMode]);

  useEffect(() => {
    setActiveTab(evaluationInitialTab);
  }, [evaluationInitialTab]);

  useEffect(() => {
    if (workspace.evalRuns.length > 0) {
      if (!selectedRunId || !workspace.evalRuns.some((r) => r.id === selectedRunId)) {
        setSelectedRunId(workspace.evalRuns[0].id);
      }
    }
  }, [workspace.evalRuns, selectedRunId]);

  const switchTab = (tab: 'benchmarks' | 'rag_quality' | 'traces' | 'research_notes') => {
    setActiveTab(tab);
    setEvaluationInitialTab(tab);
  };

  const latestByArch = useMemo(
    () => getLatestByArchitecture(workspace.evalRuns),
    [workspace.evalRuns],
  );

  const inspectedRun: EvalRunResult | null = useMemo(() => {
    if (selectedRunId) {
      const hit = workspace.evalRuns.find((r) => r.id === selectedRunId);
      if (hit) return hit;
    }
    return workspace.evalRuns[0] ?? null;
  }, [workspace.evalRuns, selectedRunId]);

  const globalFailureTotals = useMemo(
    () => aggregateFailureModes(workspace.traces),
    [workspace.traces],
  );

  const runBenchmark = async (
    architectures: EvalArchitecture[],
    overrideConfig?: Partial<EvalConfig> & { alertCount?: number },
  ) => {
    const rawCount = overrideConfig?.alertCount ?? sampleSize;
    const count = workspace.freeTierMode
      ? Math.min(rawCount, GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts)
      : rawCount;
    const sampleAlerts = selectBalancedEvalSample(workspace.alerts, count);

    setIsRunning(true);
    setRunError(null);
    setProgressPercent(4);
    setProgressText(
      `Preparing ${sampleAlerts.length} balanced alerts (${architectures.map((a) => ARCH_COLORS[a].short).join(' -> ')})...`,
    );

    const effectiveModel = overrideConfig?.model ?? model;
    const rawConcurrency = overrideConfig?.concurrency ?? concurrency;
    const effectiveConcurrency = workspace.freeTierMode
      ? Math.min(rawConcurrency, GEMINI_RATE_LIMITS.freeTierConcurrency)
      : rawConcurrency;
    const rawRepeat = overrideConfig?.repeatCount ?? repeatCount;
    const effectiveRepeat = workspace.freeTierMode
      ? Math.min(rawRepeat, GEMINI_RATE_LIMITS.freeTierMaxRepeats)
      : rawRepeat;
    const rawDelay = overrideConfig?.callDelayMs ?? callDelayMs;
    const effectiveCallDelay = workspace.freeTierMode
      ? Math.max(rawDelay, GEMINI_RATE_LIMITS.freeTierCallDelayMs)
      : rawDelay;
    const effectiveTemp = overrideConfig?.temperature ?? temperature;
    const effectiveChunkSize = overrideConfig?.chunkSize ?? chunkSize;

    try {
      const res = await fetch('/api/evaluation/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          alerts: sampleAlerts,
          architectures,
          model: effectiveModel,
          promptsVersion: overrideConfig?.promptsVersion ?? SENTINEL_PROMPTS_VERSION,
          chunkSize: effectiveChunkSize,
          temperature: effectiveTemp,
          concurrency: effectiveConcurrency,
          callDelayMs: effectiveCallDelay,
          freeTierMode: workspace.freeTierMode,
          repeatCount: effectiveRepeat,
          caseDatabase: workspace.cases.slice(0, 20),
          knowledgeDocs: workspace.knowledgeDocs,
        }),
      });

      if (!res.ok || !res.body) {
        const text = await res.text();
        throw new Error(text || `Evaluation API failed (${res.status})`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let activeConfigIdx = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          const evt = JSON.parse(trimmed) as EvaluationStreamEvent;

          if (evt.type === 'config_started') {
            activeConfigIdx = evt.index - 1;
            setProgressText(
              `[${evt.index}/${evt.totalConfigs}] Running ${evt.label}...`,
            );
            setProgressPercent(
              Math.max(8, Math.round((activeConfigIdx / evt.totalConfigs) * 100)),
            );
          } else if (evt.type === 'alert_progress') {
            const perConfigShare = 100 / architectures.length;
            const innerPct = (evt.completed / Math.max(1, evt.total)) * perConfigShare;
            setProgressPercent(
              Math.min(98, Math.round(activeConfigIdx * perConfigShare + innerPct)),
            );
            setProgressText(
              `[${activeConfigIdx + 1}/${architectures.length}] ${ARCH_COLORS[evt.architecture].short}: ${evt.completed}/${evt.total} alerts (${evt.alertId} -> ${evt.verdict}, ${evt.latencyMs}ms)`,
            );
          } else if (evt.type === 'config_complete') {
            addEvaluationResults([evt.evalRun], evt.traces);
            setSelectedRunId(evt.evalRun.id);
          } else if (evt.type === 'complete') {
            setProgressPercent(100);
            setProgressText(
              `Completed ${evt.evalRuns.length} configuration(s) across ${sampleAlerts.length} alerts (${evt.traces.length} traces recorded).`,
            );
          } else if (evt.type === 'error') {
            throw new Error(evt.error);
          }
        }
      }
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Evaluation run failed.');
    } finally {
      setIsRunning(false);
    }
  };

  const handleExportCsv = () => {
    if (workspace.evalRuns.length === 0) return;
    const csv = buildEvalRunsCsv(workspace.evalRuns);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-eval-runs-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleExportJson = () => {
    if (workspace.evalRuns.length === 0) return;
    const json = JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        evalRuns: workspace.evalRuns,
        tracesCount: workspace.traces.length,
      },
      null,
      2,
    );
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-eval-runs-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const maxLatencyChartMs = useMemo(() => {
    if (latestByArch.length === 0) return 1000;
    return Math.max(
      1000,
      ...latestByArch.map((r) => Math.max(r.metrics.p95LatencyMs, r.metrics.avgLatencyMs)),
    );
  }, [latestByArch]);

  return (
    <div className="space-y-6">
      {/* Header & Experiment Configuration */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-wider text-sky-400">
              Module 5 · Evaluation & Observability
            </div>
            <h2 className="text-lg font-semibold text-slate-100 mt-0.5">
              Baselines, ablations, failure observability, and reproducible research notes
            </h2>
            <p className="text-xs text-slate-400 mt-1 max-w-3xl">
              Compare Plain LLM (no tools), Single Agent (with tools), and the full 5-Agent
              Orchestrator across detection quality, latency percentiles, cost, reliability, and
              span-level traces.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              role="switch"
              aria-checked={workspace.freeTierMode}
              disabled={isRunning}
              onClick={() => setFreeTierMode(!workspace.freeTierMode)}
              title="Free-tier mode caps eval runs to <= 12 alerts, 1x repeat, concurrency <= 2, and >= 450ms pacing"
              className={`inline-flex items-center gap-2 px-3 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap disabled:opacity-50 ${
                workspace.freeTierMode
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : 'bg-[#0B1120] border-slate-700 text-slate-300 hover:text-slate-100'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  workspace.freeTierMode ? 'bg-emerald-400' : 'bg-slate-500'
                }`}
                aria-hidden="true"
              />
              <span>Free-tier Mode: {workspace.freeTierMode ? 'ON' : 'OFF'}</span>
            </button>

            <button
              type="button"
              disabled={isRunning}
              onClick={() => void runBenchmark(['plain_llm', 'single_agent', 'multi_agent'])}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
            >
              {isRunning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{isRunning ? 'Running Ablation...' : 'Run 3-Way Ablation'}</span>
            </button>
          </div>
        </div>

        {/* Reproducible Experiment Setup Controls */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-4 border-t border-slate-800">
          <div>
            <label htmlFor="eval-sample-size" className="block text-[11px] text-slate-400 mb-1">
              Balanced Sample {workspace.freeTierMode ? `(Max ${GEMINI_RATE_LIMITS.freeTierMaxEvalAlerts})` : ''}
            </label>
            <select
              id="eval-sample-size"
              value={sampleSize}
              disabled={isRunning}
              onChange={(e) => setSampleSize(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
            >
              <option value={4}>4 alerts (2 TP / 2 FP)</option>
              <option value={6}>6 alerts (3 TP / 3 FP)</option>
              <option value={9}>9 alerts (stratified)</option>
              <option value={12}>12 alerts (Free-tier cap)</option>
              <option value={16} disabled={workspace.freeTierMode}>
                16 alerts {workspace.freeTierMode ? '(Free-tier OFF)' : '(stratified)'}
              </option>
              <option value={20} disabled={workspace.freeTierMode}>
                20 alerts {workspace.freeTierMode ? '(Free-tier OFF)' : '(stratified)'}
              </option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-model" className="block text-[11px] text-slate-400 mb-1">
              Reasoning Model
            </label>
            <select
              id="eval-model"
              value={model}
              disabled={isRunning}
              onChange={(e) => setModel(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
            >
              {GEMINI_ORCHESTRATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="eval-concurrency" className="block text-[11px] text-slate-400 mb-1">
              Concurrency {workspace.freeTierMode ? `(Max ${GEMINI_RATE_LIMITS.freeTierConcurrency})` : ''}
            </label>
            <select
              id="eval-concurrency"
              value={concurrency}
              disabled={isRunning}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={1}>1 worker</option>
              <option value={2}>2 workers (Balanced Default)</option>
              <option value={3} disabled={workspace.freeTierMode}>
                3 workers {workspace.freeTierMode ? '(Free-tier OFF)' : ''}
              </option>
              <option value={4} disabled={workspace.freeTierMode}>
                4 workers {workspace.freeTierMode ? '(Free-tier OFF)' : ''}
              </option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-repeat" className="block text-[11px] text-slate-400 mb-1">
              Repeat Runs {workspace.freeTierMode ? `(Max ${GEMINI_RATE_LIMITS.freeTierMaxRepeats}x)` : ''}
            </label>
            <select
              id="eval-repeat"
              value={repeatCount}
              disabled={isRunning}
              onChange={(e) => setRepeatCount(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={1}>1x (Single Pass)</option>
              <option value={2} disabled={workspace.freeTierMode}>
                2x (Consistency Check){workspace.freeTierMode ? ' — Free-tier OFF' : ''}
              </option>
              <option value={3} disabled={workspace.freeTierMode}>
                3x (Reliability Audit){workspace.freeTierMode ? ' — Free-tier OFF' : ''}
              </option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-call-delay" className="block text-[11px] text-slate-400 mb-1">
              Call Delay (Quota Pacing)
            </label>
            <select
              id="eval-call-delay"
              value={callDelayMs}
              disabled={isRunning}
              onChange={(e) => setCallDelayMs(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={0} disabled={workspace.freeTierMode}>
                0ms (No Delay)
              </option>
              <option value={250} disabled={workspace.freeTierMode}>
                250ms (Standard Default)
              </option>
              <option value={450}>450ms (Free-tier Pacing)</option>
              <option value={750}>750ms (Conservative)</option>
              <option value={1000}>1000ms (Ultra-Safe)</option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-temp" className="block text-[11px] text-slate-400 mb-1">
              Temperature
            </label>
            <select
              id="eval-temp"
              value={temperature}
              disabled={isRunning}
              onChange={(e) => setTemperature(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={0}>0.0 (Deterministic)</option>
              <option value={0.2}>0.2 (Low Variance)</option>
            </select>
          </div>

          <div>
            <label htmlFor="eval-chunk-size" className="block text-[11px] text-slate-400 mb-1">
              KB Chunk Size
            </label>
            <select
              id="eval-chunk-size"
              value={chunkSize}
              disabled={isRunning}
              onChange={(e) => setChunkSize(Number(e.target.value))}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 font-mono"
            >
              <option value={400}>400 chars</option>
              <option value={800}>800 chars</option>
              <option value={1200}>1200 chars</option>
            </select>
          </div>

          <div className="flex flex-col justify-end">
            <label htmlFor="single-arch-select" className="block text-[11px] text-slate-400 mb-1">
              Single Configuration Benchmark
            </label>
            <div className="flex items-center gap-2">
              <select
                id="single-arch-select"
                value={singleArch}
                disabled={isRunning}
                onChange={(e) => setSingleArch(e.target.value as EvalArchitecture)}
                className="flex-1 min-w-0 bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="plain_llm">Plain LLM (No Tools)</option>
                <option value="single_agent">Single Agent (With Tools)</option>
                <option value="multi_agent">5-Agent System + Consistency</option>
              </select>
              <button
                type="button"
                disabled={isRunning}
                onClick={() => void runBenchmark([singleArch])}
                className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                Run One
              </button>
            </div>
          </div>
        </div>

        {/* Navigation Tabs + Export Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => switchTab('benchmarks')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'benchmarks'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <BarChart3 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Benchmarks & Ablations ({workspace.evalRuns.length})</span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('rag_quality')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'rag_quality'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
              <span>RAG Retrieval Quality ({workspace.ragBenchmarkRuns.length})</span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('traces')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'traces'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Trace Waterfall & Compare ({workspace.traces.length})</span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('research_notes')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                activeTab === 'research_notes'
                  ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                  : 'bg-[#0B1120] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Research Notes</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono text-[11px] text-slate-400 mr-1">
              Prompts: {SENTINEL_PROMPTS_VERSION} · Dataset:{' '}
              {workspace.alerts.length > 0
                ? `${workspace.alerts.length} queue alerts`
                : 'Built-in 100-alert suite'}
            </span>
            <button
              type="button"
              disabled={workspace.evalRuns.length === 0}
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg disabled:opacity-40 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>CSV</span>
            </button>
            <button
              type="button"
              disabled={workspace.evalRuns.length === 0}
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg disabled:opacity-40 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>JSON</span>
            </button>
          </div>
        </div>

        {/* Live Progress & Errors */}
        {(isRunning || progressText || runError) && (
          <div className="space-y-2 pt-2">
            {progressText && (
              <div
                role="status"
                className="p-3 bg-[#0B1120] border border-sky-500/30 rounded-lg space-y-2"
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="text-sky-200 font-medium">{progressText}</span>
                  <span className="font-mono tabular-nums text-sky-400">{progressPercent}%</span>
                </div>
                <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-sky-500 transition-all duration-300"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>
              </div>
            )}
            {runError && (
              <div className="p-3 bg-rose-500/10 border border-rose-500/30 rounded-lg text-xs text-rose-300 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{runError}</span>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Active Sub-View */}
      {activeTab === 'rag_quality' && <RagQualityBenchmarkPanel embeddedInEvaluation />}

      {activeTab === 'traces' && (
        <TraceWaterfallPanel
          traces={workspace.traces}
          selectedTraceId={selectedTraceId}
          onSelectTrace={setSelectedTraceId}
        />
      )}

      {activeTab === 'research_notes' && (
        <ResearchNotesPanel evalRuns={workspace.evalRuns} traces={workspace.traces} />
      )}

      {activeTab === 'benchmarks' && (
        <>
          {workspace.evalRuns.length === 0 ? (
            <section className="bg-[#111827] border border-slate-800 rounded-xl p-10 text-center space-y-4">
              <div className="w-10 h-10 mx-auto rounded-lg bg-sky-500/10 border border-sky-500/25 flex items-center justify-center text-sky-400">
                <Activity className="w-5 h-5" aria-hidden="true" />
              </div>
              <div className="space-y-1">
                <h3 className="text-base font-semibold text-slate-100">
                  No evaluation benchmarks run yet
                </h3>
                <p className="text-xs text-slate-400 max-w-lg mx-auto">
                  Click <strong className="text-slate-200">Run 3-Way Ablation</strong> above to
                  benchmark Plain LLM (no tools), Single Agent (with tools), and the 5-Agent
                  System side-by-side on balanced ground-truth alerts using live Gemini inference.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  disabled={isRunning}
                  onClick={() => void runBenchmark(['plain_llm', 'single_agent', 'multi_agent'])}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Run 3-Way Ablation ({sampleSize} alerts)</span>
                </button>
                {workspace.traces.length > 0 && (
                  <button
                    type="button"
                    onClick={() => switchTab('traces')}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors"
                  >
                    <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Inspect {workspace.traces.length} Existing Traces</span>
                  </button>
                )}
              </div>
            </section>
          ) : (
            <div className="space-y-6">
              {/* 1. Ablation Comparison Table */}
              <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">
                      Architecture Ablation Comparison
                    </h3>
                    <p className="text-xs text-slate-400">
                      Latest benchmark run per architecture showing detection quality, latency
                      distribution, cost, throughput, and judge scores.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => switchTab('research_notes')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Open Research Notes</span>
                  </button>
                </div>

                <div className="overflow-x-auto border border-slate-800 rounded-lg">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-3 py-2.5 font-medium">Configuration</th>
                        <th className="px-3 py-2.5 font-medium text-right">Accuracy</th>
                        <th className="px-3 py-2.5 font-medium text-right">Precision</th>
                        <th className="px-3 py-2.5 font-medium text-right">Recall</th>
                        <th className="px-3 py-2.5 font-medium text-right">F1</th>
                        <th className="px-3 py-2.5 font-medium text-right">Consistency</th>
                        <th className="px-3 py-2.5 font-medium text-right">Avg / p95</th>
                        <th className="px-3 py-2.5 font-medium text-right">Tokens</th>
                        <th className="px-3 py-2.5 font-medium text-right">Cost (USD)</th>
                        <th className="px-3 py-2.5 font-medium text-right">Judge</th>
                        <th className="px-3 py-2.5 font-medium text-right">Repeat</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                      {latestByArch.map((run) => {
                        const m = run.metrics;
                        const totalTok = m.totalInputTokens + m.totalOutputTokens;
                        const judgeAvg = m.judgeScores
                          ? (
                              (m.judgeScores.evidenceSupport +
                                m.judgeScores.completeness +
                                m.judgeScores.clarity) /
                              3
                            ).toFixed(2)
                          : '—';
                        return (
                          <tr
                            key={run.id}
                            className={`hover:bg-slate-900/60 ${
                              inspectedRun?.id === run.id ? 'bg-sky-500/5' : ''
                            }`}
                          >
                            <td className="px-3 py-2.5 font-sans">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-medium text-slate-100">
                                  {ARCHITECTURE_LABELS[run.config.architecture]}
                                </span>
                                {run.executionOrigin && (
                                  <span
                                    className={`px-1.5 py-0.5 text-[10px] font-mono rounded border ${
                                      run.executionOrigin === 'live_gemini'
                                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                        : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                    }`}
                                  >
                                    {run.executionOrigin === 'live_gemini'
                                      ? 'Live Gemini'
                                      : `Mixed Fallback (${run.fallbackCount ?? 0})`}
                                  </span>
                                )}
                                {run.usedFallbackModel && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded border bg-amber-500/15 border-amber-500/35 text-amber-300">
                                    fallback model ({run.modelUsed ?? GEMINI_MODELS.fallbackGeneration})
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] font-mono text-slate-400">
                                {run.modelUsed ?? run.config.model} · {run.alertCount} alerts · {run.config.repeatCount}x
                                {run.freeTierMode ? ' · free-tier' : ''}
                              </div>
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-100 font-semibold">
                              {(m.accuracy * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200">
                              {(m.precision * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200">
                              {(m.recall * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-emerald-400 font-semibold">
                              {(m.f1 * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-sky-300">
                              {(m.consistencyRate * 100).toFixed(0)}%
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200 whitespace-nowrap">
                              {m.avgLatencyMs}ms / {m.p95LatencyMs}ms
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-300">
                              {totalTok.toLocaleString()}
                            </td>
                            <td className="px-3 py-2.5 text-right text-slate-200">
                              ${m.totalCostUsd.toFixed(4)}
                            </td>
                            <td className="px-3 py-2.5 text-right text-amber-300">
                              {m.judgeScores ? `${judgeAvg}/5` : 'Unavailable'}
                            </td>
                            <td className="px-3 py-2.5 text-right">
                              <button
                                type="button"
                                disabled={isRunning}
                                onClick={() =>
                                  void runBenchmark([run.config.architecture], {
                                    ...run.config,
                                    alertCount: run.alertCount,
                                  })
                                }
                                title="Repeat this exact benchmark configuration"
                                className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-sans text-slate-300 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded disabled:opacity-40"
                              >
                                <RotateCcw className="w-3 h-3" aria-hidden="true" />
                                <span>Repeat</span>
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>

              {/* 2. Side-by-Side Visual Charts */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Quality Chart */}
                <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Detection Quality Comparison (%)
                    </h3>
                    <span className="text-[11px] text-slate-400">
                      Accuracy · Precision · Recall · F1
                    </span>
                  </div>
                  <div className="space-y-4">
                    {latestByArch.map((run) => {
                      const style = ARCH_COLORS[run.config.architecture];
                      const bars = [
                        { label: 'Accuracy', val: run.metrics.accuracy },
                        { label: 'Precision', val: run.metrics.precision },
                        { label: 'Recall', val: run.metrics.recall },
                        { label: 'F1 Score', val: run.metrics.f1 },
                      ];
                      return (
                        <div
                          key={run.id}
                          className="p-3 bg-[#0B1120] border border-slate-800 rounded-lg space-y-2"
                        >
                          <div className="flex items-center justify-between text-xs">
                            <span className={`font-semibold ${style.text}`}>
                              {ARCHITECTURE_LABELS[run.config.architecture]}
                            </span>
                            <span className="font-mono tabular-nums text-slate-300">
                              F1 {(run.metrics.f1 * 100).toFixed(1)}%
                            </span>
                          </div>
                          <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
                            {bars.map((b) => (
                              <div key={b.label} className="space-y-0.5">
                                <div className="flex justify-between text-[11px] text-slate-400 font-mono tabular-nums">
                                  <span className="font-sans">{b.label}</span>
                                  <span className="text-slate-200">{(b.val * 100).toFixed(0)}%</span>
                                </div>
                                <div className="h-1.5 bg-slate-800 rounded overflow-hidden">
                                  <div
                                    className={`h-full ${style.bar}`}
                                    style={{ width: `${Math.round(b.val * 100)}%` }}
                                  />
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>

                {/* Latency, Throughput & Cost Chart */}
                <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Latency & Cost Trade-off
                    </h3>
                    <span className="text-[11px] text-slate-400">
                      Avg / p95 ms · Batch USD · Throughput
                    </span>
                  </div>
                  <div className="space-y-4">
                    {latestByArch.map((run) => {
                      const style = ARCH_COLORS[run.config.architecture];
                      const avgPct = Math.max(
                        4,
                        Math.round((run.metrics.avgLatencyMs / maxLatencyChartMs) * 100),
                      );
                      const p95Pct = Math.max(
                        4,
                        Math.round((run.metrics.p95LatencyMs / maxLatencyChartMs) * 100),
                      );
                      return (
                        <div
                          key={run.id}
                          className="p-3 bg-[#0B1120] border border-slate-800 rounded-lg space-y-2.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span className={`font-semibold ${style.text}`}>
                              {ARCHITECTURE_LABELS[run.config.architecture]}
                            </span>
                            <span className="font-mono tabular-nums text-slate-300">
                              ${run.metrics.totalCostUsd.toFixed(4)} · {run.metrics.throughputPerMin}/min
                            </span>
                          </div>

                          <div className="space-y-1.5 text-[11px] font-mono tabular-nums">
                            <div className="flex items-center gap-2">
                              <span className="w-12 text-slate-400">Avg</span>
                              <div className="flex-1 h-2 bg-slate-800 rounded overflow-hidden">
                                <div className={`h-full ${style.bar}`} style={{ width: `${avgPct}%` }} />
                              </div>
                              <span className="w-16 text-right text-slate-200">
                                {run.metrics.avgLatencyMs}ms
                              </span>
                            </div>
                            <div className="flex items-center gap-2">
                              <span className="w-12 text-slate-400">p95</span>
                              <div className="flex-1 h-2 bg-slate-800 rounded overflow-hidden">
                                <div
                                  className={`h-full ${style.bar} opacity-60`}
                                  style={{ width: `${p95Pct}%` }}
                                />
                              </div>
                              <span className="w-16 text-right text-slate-300">
                                {run.metrics.p95LatencyMs}ms
                              </span>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              </div>

              {/* 3. Selected Run Detailed Diagnostics: Confusion Matrix, Judge Scores, Failure Modes */}
              {inspectedRun && (
                <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        Run Diagnostics, Confusion Matrix & Failure Modes
                      </h3>
                      <p className="text-xs text-slate-400">
                        Inspect classification errors, LLM-as-judge report quality, and categorized
                        failure rates.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {inspectedRun.usedFallbackModel && (
                        <span className="px-2 py-0.5 rounded border bg-amber-500/15 border-amber-500/35 text-amber-300 text-[11px] font-mono">
                          fallback model ({inspectedRun.modelUsed ?? GEMINI_MODELS.fallbackGeneration})
                        </span>
                      )}
                      <label htmlFor="inspect-run-select" className="text-xs text-slate-400">
                        Run:
                      </label>
                      <select
                        id="inspect-run-select"
                        value={inspectedRun.id}
                        onChange={(e) => setSelectedRunId(e.target.value)}
                        className="bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 max-w-xs"
                      >
                        {workspace.evalRuns.map((r) => (
                          <option key={r.id} value={r.id}>
                            {ARCHITECTURE_LABELS[r.config.architecture]} · F1{' '}
                            {(r.metrics.f1 * 100).toFixed(0)}% ({r.alertCount} alerts)
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {inspectedRun.usedFallbackModel &&
                    inspectedRun.fallbackErrors &&
                    inspectedRun.fallbackErrors.length > 0 && (
                      <div
                        role="status"
                        className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2"
                      >
                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>
                          Fallback model active ({inspectedRun.requestedModel} →{' '}
                          <span className="font-mono">{inspectedRun.modelUsed}</span>):{' '}
                          <span className="font-mono">{inspectedRun.fallbackErrors[0]}</span>
                        </span>
                      </div>
                    )}

                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                    {/* Confusion Matrix */}
                    <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-3">
                      <h4 className="text-xs font-semibold text-slate-200">
                        Confusion Matrix ({inspectedRun.alertCount} Alerts)
                      </h4>
                      <div className="grid grid-cols-2 gap-2 text-center font-mono tabular-nums">
                        <div className="p-3 bg-emerald-500/10 border border-emerald-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-emerald-300">True Positive</div>
                          <div className="text-xl font-semibold text-emerald-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.tp}
                          </div>
                        </div>
                        <div className="p-3 bg-amber-500/10 border border-amber-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-amber-300">False Positive</div>
                          <div className="text-xl font-semibold text-amber-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.fp}
                          </div>
                        </div>
                        <div className="p-3 bg-rose-500/10 border border-rose-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-rose-300">False Negative</div>
                          <div className="text-xl font-semibold text-rose-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.fn}
                          </div>
                        </div>
                        <div className="p-3 bg-sky-500/10 border border-sky-500/25 rounded-lg">
                          <div className="text-[11px] font-sans text-sky-300">True Negative</div>
                          <div className="text-xl font-semibold text-sky-400 mt-0.5">
                            {inspectedRun.metrics.confusionMatrix.tn}
                          </div>
                        </div>
                      </div>
                      <div className="text-[11px] text-slate-400 space-y-1">
                        <div>
                          FP IDs:{' '}
                          <span className="font-mono text-amber-300">
                            {inspectedRun.falsePositives.length > 0
                              ? inspectedRun.falsePositives.join(', ')
                              : 'None'}
                          </span>
                        </div>
                        <div>
                          FN IDs:{' '}
                          <span className="font-mono text-rose-300">
                            {inspectedRun.falseNegatives.length > 0
                              ? inspectedRun.falseNegatives.join(', ')
                              : 'None'}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* LLM-as-Judge Quality Scorecard */}
                    <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-3">
                      <div className="flex items-center gap-2">
                        <Sparkles className="w-4 h-4 text-sky-400" aria-hidden="true" />
                        <h4 className="text-xs font-semibold text-slate-200">
                          LLM-as-Judge Report Quality (1–5)
                        </h4>
                      </div>
                      {inspectedRun.metrics.judgeScores ? (
                        <div className="space-y-3 pt-1">
                          {[
                            {
                              label: 'Evidence Support',
                              val: inspectedRun.metrics.judgeScores.evidenceSupport,
                            },
                            {
                              label: 'Completeness',
                              val: inspectedRun.metrics.judgeScores.completeness,
                            },
                            {
                              label: 'Analyst Clarity',
                              val: inspectedRun.metrics.judgeScores.clarity,
                            },
                          ].map((metric) => (
                            <div key={metric.label} className="space-y-1">
                              <div className="flex justify-between text-xs font-mono tabular-nums">
                                <span className="font-sans text-slate-300">{metric.label}</span>
                                <span className="text-sky-300 font-semibold">
                                  {metric.val.toFixed(2)} / 5.0
                                </span>
                              </div>
                              <div className="h-2 bg-slate-800 rounded overflow-hidden">
                                <div
                                  className="h-full bg-sky-500"
                                  style={{ width: `${Math.round((metric.val / 5) * 100)}%` }}
                                />
                              </div>
                            </div>
                          ))}
                          <p className="text-[11px] text-slate-400 pt-1">
                            Graded blindly via structured Gemini judge on alert evidence support, completeness, and clarity.
                          </p>
                        </div>
                      ) : (
                        <p className="text-xs text-slate-400">No judge scores recorded.</p>
                      )}
                    </div>

                    {/* Failure Mode Register */}
                    <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-3">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <ShieldCheck className="w-4 h-4 text-amber-400" aria-hidden="true" />
                          <h4 className="text-xs font-semibold text-slate-200">
                            Failure Categories (Run / Total Traces)
                          </h4>
                        </div>
                      </div>
                      <div className="space-y-2 text-xs">
                        {ALL_FAILURE_MODES.map((mode: FailureMode) => {
                          const runCount = inspectedRun.metrics.failuresByMode[mode] ?? 0;
                          const totalCount = globalFailureTotals[mode] ?? 0;
                          return (
                            <div
                              key={mode}
                              className="flex items-center justify-between py-1 border-b border-slate-800/70 last:border-0"
                            >
                              <span className="text-slate-300">{FAILURE_MODE_LABELS[mode]}</span>
                              <span
                                className={`font-mono tabular-nums ${
                                  runCount > 0 || totalCount > 0
                                    ? 'text-amber-300 font-semibold'
                                    : 'text-slate-500'
                                }`}
                              >
                                {runCount} / {totalCount}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </div>

                  {/* Per-Alert Outcome Breakdown */}
                  {inspectedRun.outcomes && inspectedRun.outcomes.length > 0 && (
                    <div className="space-y-2 pt-2">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-semibold text-slate-200">
                          Per-Alert Evaluation Breakdown ({inspectedRun.outcomes.length})
                        </h4>
                        {inspectedRun.traceIds && inspectedRun.traceIds[0] && (
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedTraceId(inspectedRun.traceIds![0]);
                              switchTab('traces');
                            }}
                            className="text-xs text-sky-400 hover:text-sky-300"
                          >
                            Open First Run Trace in Waterfall
                          </button>
                        )}
                      </div>
                      <div className="overflow-x-auto border border-slate-800 rounded-lg">
                        <table className="w-full text-xs text-left">
                          <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                            <tr>
                              <th className="px-3 py-2 font-medium">Alert</th>
                              <th className="px-3 py-2 font-medium">Category / Diff</th>
                              <th className="px-3 py-2 font-medium">Truth</th>
                              <th className="px-3 py-2 font-medium">Predicted</th>
                              <th className="px-3 py-2 font-medium text-right">Latency</th>
                              <th className="px-3 py-2 font-medium text-right">Result</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40">
                            {inspectedRun.outcomes.map((out, idx) => (
                              <tr key={`${out.alertId}_${idx}`} className="hover:bg-slate-900/60">
                                <td className="px-3 py-2 font-mono text-slate-200 whitespace-nowrap">
                                  {out.alertId}
                                </td>
                                <td className="px-3 py-2 text-slate-300">
                                  <div>{out.title}</div>
                                  <div className="text-[11px] text-slate-400">
                                    {out.category} · {out.difficulty}
                                  </div>
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                                  {out.groundTruth}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-slate-200 whitespace-nowrap">
                                  {out.predictedVerdict}
                                </td>
                                <td className="px-3 py-2 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                                  {out.latencyMs}ms
                                </td>
                                <td className="px-3 py-2 text-right whitespace-nowrap">
                                  {out.correct ? (
                                    <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400 font-medium">
                                      <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                                      <span>Match</span>
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center gap-1 text-[11px] text-rose-400 font-medium">
                                      <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                                      <span>Miss</span>
                                    </span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </section>
              )}
            </div>
          )}

          {/* RAG Retrieval Quality Comparison Table (Chunk Size x Reranking) */}
          <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  RAG Retrieval Quality Comparison (400 / 800 / 1200 chars × Reranking)
                </h3>
                <p className="text-xs text-slate-400">
                  Hit Rate@K and Mean Reciprocal Rank (MRR) across chunk sizes with and without
                  reranking.
                </p>
              </div>
              <button
                type="button"
                onClick={() => switchTab('rag_quality')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap"
              >
                <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
                <span>
                  {workspace.ragBenchmarkRuns.length > 0
                    ? 'Open Full RAG Matrix & Drilldown'
                    : 'Run RAG Retrieval Benchmark'}
                </span>
              </button>
            </div>

            {workspace.ragBenchmarkRuns.length > 0 ? (
              <div className="overflow-x-auto border border-slate-800 rounded-lg">
                <table className="w-full text-xs text-left">
                  <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="px-3 py-2.5 font-medium">Chunk Size</th>
                      <th className="px-3 py-2.5 font-medium">Reranking</th>
                      <th className="px-3 py-2.5 font-medium text-right">Chunks</th>
                      <th className="px-3 py-2.5 font-medium text-right">Hit@1</th>
                      <th className="px-3 py-2.5 font-medium text-right">Hit@3</th>
                      <th className="px-3 py-2.5 font-medium text-right">Hit@5</th>
                      <th className="px-3 py-2.5 font-medium text-right">MRR</th>
                      <th className="px-3 py-2.5 font-medium text-right">Avg Latency</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/40 font-mono tabular-nums">
                    {workspace.ragBenchmarkRuns[0].results.map((row) => (
                      <tr key={row.id} className="hover:bg-slate-900/60">
                        <td className="px-3 py-2 text-slate-200 whitespace-nowrap">
                          {row.chunkSize} chars
                        </td>
                        <td className="px-3 py-2 font-sans whitespace-nowrap">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[11px] font-medium ${
                              row.reranked
                                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                : 'bg-slate-800 border-slate-700 text-slate-300'
                            }`}
                          >
                            {row.rerankMode === 'none'
                              ? 'Off (Cosine)'
                              : row.rerankMode === 'llm_gemini'
                                ? 'On (Gemini LLM)'
                                : 'On (Score Hybrid)'}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right text-slate-400">{row.totalChunks}</td>
                        <td className="px-3 py-2 text-right text-slate-200">
                          {Math.round(row.hitRateAt1 * 100)}%
                        </td>
                        <td className="px-3 py-2 text-right text-emerald-300 font-semibold">
                          {Math.round(row.hitRateAt3 * 100)}%
                        </td>
                        <td className="px-3 py-2 text-right text-slate-200">
                          {Math.round(row.hitRateAt5 * 100)}%
                        </td>
                        <td className="px-3 py-2 text-right text-sky-300 font-semibold">
                          {row.mrr.toFixed(3)}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-400">
                          {row.avgLatencyMs.toFixed(1)}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-4 rounded-lg border border-dashed border-slate-800 bg-[#0B1120]/40 text-xs text-slate-400 flex flex-wrap items-center justify-between gap-3">
                <span>
                  No RAG retrieval benchmark recorded yet. Run the 400 / 800 / 1200-char chunk size
                  and reranking comparison to populate Hit@K and MRR metrics here.
                </span>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
