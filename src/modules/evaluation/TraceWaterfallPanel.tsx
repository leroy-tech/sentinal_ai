import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Filter,
  GitCompare,
  Search,
  XCircle,
} from 'lucide-react';
import type { ExecutionTrace, SpanKind, SpanStatus, TraceSpan } from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';
import {
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
} from '../../config/geminiModels';
import { calculateCostForPricingScenario } from '../../core/tracing';
import { compareTwoTraces, FAILURE_MODE_LABELS } from './evalMetrics';

const KIND_STYLE: Record<SpanKind, { bar: string; text: string; label: string }> = {
  orchestrator: { bar: 'bg-sky-500', text: 'text-sky-300', label: 'orchestrator' },
  agent: { bar: 'bg-indigo-500', text: 'text-indigo-300', label: 'agent' },
  llm: { bar: 'bg-cyan-500', text: 'text-cyan-300', label: 'llm' },
  tool: { bar: 'bg-emerald-500', text: 'text-emerald-300', label: 'tool' },
  handoff: { bar: 'bg-violet-500', text: 'text-violet-300', label: 'handoff' },
  consistency: { bar: 'bg-amber-500', text: 'text-amber-300', label: 'consistency' },
};

function StatusChip({ status }: { status: SpanStatus }) {
  if (status === 'ok') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
        <span>ok</span>
      </span>
    );
  }
  if (status === 'timeout') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-mono text-amber-400 whitespace-nowrap">
        <Clock className="w-3 h-3" aria-hidden="true" />
        <span>timeout</span>
      </span>
    );
  }
  if (status === 'error') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] font-mono text-rose-400 whitespace-nowrap">
        <XCircle className="w-3 h-3" aria-hidden="true" />
        <span>error</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[11px] font-mono text-sky-400 whitespace-nowrap">
      <span>running</span>
    </span>
  );
}

interface TraceWaterfallPanelProps {
  traces: ExecutionTrace[];
  selectedTraceId: string | null;
  onSelectTrace: (traceId: string) => void;
}

export function TraceWaterfallPanel({
  traces,
  selectedTraceId,
  onSelectTrace,
}: TraceWaterfallPanelProps) {
  const { workspace, pricingScenario } = useSentinel();
  const [agentFilter, setAgentFilter] = useState<string>('all');
  const [toolFilter, setToolFilter] = useState<string>('all');
  const [kindFilter, setKindFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [searchText, setSearchText] = useState('');
  const [expandedSpanId, setExpandedSpanId] = useState<string | null>(null);
  const [compareTraceId, setCompareTraceId] = useState<string>('');

  const activeTrace = useMemo(() => {
    if (selectedTraceId) {
      const hit = traces.find((t) => t.id === selectedTraceId);
      if (hit) return hit;
    }
    return traces[0] ?? null;
  }, [traces, selectedTraceId]);

  useEffect(() => {
    setExpandedSpanId(null);
    if (traces.length >= 2 && activeTrace) {
      const other = traces.find((t) => t.id !== activeTrace.id);
      if (other && (!compareTraceId || compareTraceId === activeTrace.id)) {
        setCompareTraceId(other.id);
      }
    }
  }, [activeTrace?.id, traces.length]);

  const availableAgents = useMemo(() => {
    if (!activeTrace) return [];
    const set = new Set<string>();
    for (const s of activeTrace.spans) {
      if (s.agent) set.add(s.agent);
    }
    return Array.from(set);
  }, [activeTrace]);

  const availableTools = useMemo(() => {
    if (!activeTrace) return [];
    const set = new Set<string>();
    for (const s of activeTrace.spans) {
      if (s.toolName) set.add(s.toolName);
    }
    return Array.from(set);
  }, [activeTrace]);

  const filteredSpans = useMemo(() => {
    if (!activeTrace) return [];
    const q = searchText.trim().toLowerCase();
    return activeTrace.spans.filter((span) => {
      if (agentFilter !== 'all' && span.agent !== agentFilter) return false;
      if (toolFilter !== 'all' && span.toolName !== toolFilter) return false;
      if (kindFilter !== 'all' && span.kind !== kindFilter) return false;
      if (statusFilter !== 'all' && span.status !== statusFilter) return false;
      if (q) {
        const hay = `${span.name} ${span.agent ?? ''} ${span.toolName ?? ''} ${span.outputPreview ?? ''} ${span.errorMessage ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeTrace, agentFilter, toolFilter, kindFilter, statusFilter, searchText]);

  const timelineBounds = useMemo(() => {
    if (!activeTrace || activeTrace.spans.length === 0) {
      return { minStart: 0, totalMs: 1 };
    }
    let minStart = Number.POSITIVE_INFINITY;
    let maxEnd = 0;
    for (const span of activeTrace.spans) {
      if (span.startTimeMs < minStart) minStart = span.startTimeMs;
      const end = span.endTimeMs ?? span.startTimeMs + (span.durationMs ?? 1);
      if (end > maxEnd) maxEnd = end;
    }
    return {
      minStart: Number.isFinite(minStart) ? minStart : 0,
      totalMs: Math.max(1, maxEnd - (Number.isFinite(minStart) ? minStart : 0)),
    };
  }, [activeTrace]);

  const compareTrace = useMemo(() => {
    if (!activeTrace || !compareTraceId) return null;
    return traces.find((t) => t.id === compareTraceId) ?? null;
  }, [traces, activeTrace, compareTraceId]);

  const comparison = useMemo(() => {
    if (!activeTrace || !compareTrace || activeTrace.id === compareTrace.id) return null;
    return compareTwoTraces(activeTrace, compareTrace);
  }, [activeTrace, compareTrace]);

  if (traces.length === 0 || !activeTrace) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-8 text-center space-y-2">
        <p className="text-sm font-semibold text-slate-200">No execution traces captured yet</p>
        <p className="text-xs text-slate-400 max-w-lg mx-auto">
          Run an investigation in the Multi-Agent Investigator or run a benchmark in Benchmarks &
          Ablations to inspect span waterfalls, tool inputs/outputs, and trace comparisons.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Trace Selection & Summary Header */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <label htmlFor="trace-select" className="block text-[11px] font-medium text-slate-400">
                Inspect Execution Trace ({traces.length} available)
              </label>
              {activeTrace.isRecordedDemo ? (
                <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/35 text-[10px] font-semibold text-sky-300">
                  Recorded demo data
                </span>
              ) : activeTrace.isIllustrativeSample ? (
                <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/35 text-[10px] font-semibold text-amber-200">
                  Illustrative sample
                </span>
              ) : null}
            </div>
            <select
              id="trace-select"
              value={activeTrace.id}
              onChange={(e) => onSelectTrace(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              {traces.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.label} · {t.totalDurationMs}ms · {(t.totalInputTokens + t.totalOutputTokens).toLocaleString()} tok · {t.spans.length} spans ({t.status})
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs shrink-0">
            <div className="px-3 py-2 bg-[#0B1120] border border-slate-800 rounded-lg">
              <div className="text-[11px] text-slate-400">Duration</div>
              <div className="font-mono tabular-nums font-semibold text-slate-100">
                {activeTrace.totalDurationMs.toLocaleString()}ms
              </div>
            </div>
            <div className="px-3 py-2 bg-[#0B1120] border border-slate-800 rounded-lg">
              <div className="text-[11px] text-slate-400">Tokens (In / Out)</div>
              <div className="font-mono tabular-nums font-semibold text-slate-100">
                {activeTrace.totalInputTokens.toLocaleString()} /{' '}
                {activeTrace.totalOutputTokens.toLocaleString()}
              </div>
            </div>
            <div className="px-3 py-2 bg-[#0B1120] border border-slate-800 rounded-lg">
              {(() => {
                const linkedCase = workspace.cases.find((c) => c.id === activeTrace.caseId);
                const traceModel = linkedCase?.modelUsed ?? workspace.selectedModel;
                const pricing = getModelPricingConfig(traceModel, pricingScenario);
                const dynamicCost = calculateCostForPricingScenario(
                  activeTrace.totalInputTokens,
                  activeTrace.totalOutputTokens,
                  traceModel,
                  pricingScenario,
                );
                return (
                  <>
                    <div className="text-[11px] text-slate-400">
                      Est. Cost ({traceModel})
                    </div>
                    <div className="font-mono tabular-nums font-semibold text-emerald-400">
                      {dynamicCost !== null ? `$${dynamicCost.toFixed(5)}` : 'Unverified'}
                    </div>
                    <div className="text-[10px] text-slate-400">
                      {pricing.status === 'unverified'
                        ? 'unverified model rates'
                        : `${pricing.scenarioLabel} · ${THINKING_TOKENS_LOWER_BOUND_LABEL} · free-tier $0`}
                    </div>
                  </>
                );
              })()}
            </div>
            <div className="px-3 py-2 bg-[#0B1120] border border-slate-800 rounded-lg">
              <div className="text-[11px] text-slate-400">Failures</div>
              <div className="font-mono tabular-nums font-semibold text-slate-100">
                {(activeTrace.failureEvents ?? []).length}
              </div>
            </div>
          </div>
        </div>

        {/* Failure Events Recorded on this Trace */}
        {activeTrace.failureEvents && activeTrace.failureEvents.length > 0 && (
          <div className="p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Logged Failure Events ({activeTrace.failureEvents.length})</span>
            </div>
            <ul className="space-y-1 text-xs text-slate-200">
              {activeTrace.failureEvents.map((evt) => (
                <li key={evt.id} className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] px-1.5 py-0.5 bg-[#0B1120] border border-amber-500/30 rounded text-amber-300">
                    {FAILURE_MODE_LABELS[evt.mode]}
                  </span>
                  {evt.agent && (
                    <span className="font-mono text-[11px] text-sky-400">{evt.agent}</span>
                  )}
                  <span>{evt.message}</span>
                  <span className="text-[11px] text-slate-400">
                    (
                    {evt.mode === 'contradictory_agents' || evt.agent === 'consistency_checker'
                      ? 'consistency escalation — not a fallback'
                      : evt.recoveredByFallback
                        ? 'recovered via fallback'
                        : 'unrecovered'}
                    )
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Filter Bar */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 pt-2 border-t border-slate-800">
          <div>
            <label htmlFor="span-search" className="sr-only">
              Search spans
            </label>
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5"
                aria-hidden="true"
              />
              <input
                id="span-search"
                type="text"
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                placeholder="Search spans or outputs..."
                className="w-full bg-[#0B1120] border border-slate-700 rounded-lg pl-8 pr-2.5 py-1.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
              />
            </div>
          </div>

          <div>
            <label htmlFor="filter-agent" className="sr-only">
              Filter by agent
            </label>
            <select
              id="filter-agent"
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">Agent: All ({availableAgents.length})</option>
              {availableAgents.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="filter-tool" className="sr-only">
              Filter by tool
            </label>
            <select
              id="filter-tool"
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">Tool: All ({availableTools.length})</option>
              {availableTools.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="filter-kind" className="sr-only">
              Filter by span kind
            </label>
            <select
              id="filter-kind"
              value={kindFilter}
              onChange={(e) => setKindFilter(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">Kind: All</option>
              <option value="orchestrator">orchestrator</option>
              <option value="agent">agent</option>
              <option value="llm">llm</option>
              <option value="tool">tool</option>
              <option value="handoff">handoff</option>
              <option value="consistency">consistency</option>
            </select>
          </div>

          <div>
            <label htmlFor="filter-status" className="sr-only">
              Filter by status
            </label>
            <select
              id="filter-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="w-full bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="all">Status: All</option>
              <option value="ok">ok</option>
              <option value="error">error</option>
              <option value="timeout">timeout</option>
            </select>
          </div>
        </div>
      </section>

      {/* Waterfall Timeline */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Filter className="w-4 h-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Span Waterfall ({filteredSpans.length} / {activeTrace.spans.length} spans)
            </h3>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
            {(Object.keys(KIND_STYLE) as SpanKind[]).map((k) => (
              <span key={k} className="inline-flex items-center gap-1.5">
                <span className={`w-2.5 h-2.5 rounded-sm ${KIND_STYLE[k].bar}`} />
                <span>{KIND_STYLE[k].label}</span>
              </span>
            ))}
          </div>
        </div>

        <div className="divide-y divide-slate-800/80 border border-slate-800 rounded-lg overflow-hidden">
          {filteredSpans.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-400">
              No spans match the current filters.
            </div>
          ) : (
            filteredSpans.map((span: TraceSpan) => {
              const duration = span.durationMs ?? 0;
              const leftPct = Math.max(
                0,
                Math.min(
                  96,
                  ((span.startTimeMs - timelineBounds.minStart) / timelineBounds.totalMs) * 100,
                ),
              );
              const widthPct = Math.max(
                1.5,
                Math.min(100 - leftPct, (duration / timelineBounds.totalMs) * 100),
              );
              const isExpanded = expandedSpanId === span.id;
              const style = KIND_STYLE[span.kind];
              const isIndented = Boolean(span.parentSpanId);

              return (
                <div key={span.id} className="bg-[#0B1120]">
                  <button
                    type="button"
                    onClick={() => setExpandedSpanId(isExpanded ? null : span.id)}
                    aria-expanded={isExpanded}
                    className="w-full text-left px-3 py-2.5 hover:bg-slate-900/80 transition-colors grid grid-cols-1 md:grid-cols-12 items-center gap-2 text-xs"
                  >
                    <div
                      className={`md:col-span-5 flex items-center gap-2 min-w-0 ${
                        isIndented ? 'md:pl-4' : ''
                      }`}
                    >
                      <span
                        className={`font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 shrink-0 ${style.text}`}
                      >
                        {span.kind}
                      </span>
                      <span className="font-medium text-slate-100 truncate">{span.name}</span>
                      {span.agent && (
                        <span className="font-mono text-[10px] text-slate-400 shrink-0">
                          [{span.agent}]
                        </span>
                      )}
                    </div>

                    <div className="md:col-span-4">
                      <div className="h-3 bg-slate-900 rounded relative overflow-hidden border border-slate-800/80">
                        <div
                          className={`h-full rounded-sm ${
                            span.status === 'error'
                              ? 'bg-rose-500'
                              : span.status === 'timeout'
                                ? 'bg-amber-500'
                                : style.bar
                          }`}
                          style={{
                            marginLeft: `${leftPct}%`,
                            width: `${widthPct}%`,
                          }}
                        />
                      </div>
                    </div>

                    <div className="md:col-span-3 flex items-center justify-end gap-3 font-mono tabular-nums text-[11px] text-slate-300">
                      <span>{duration}ms</span>
                      <span className="text-slate-400">
                        {span.inputTokens + span.outputTokens > 0
                          ? `${span.inputTokens + span.outputTokens} tok`
                          : '—'}
                      </span>
                      <StatusChip status={span.status} />
                      {isExpanded ? (
                        <ChevronUp className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                      )}
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="px-4 py-3 bg-[#0D1526] border-t border-slate-800/80 text-xs space-y-2.5">
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono text-slate-400">
                        <div>Span ID: {span.id}</div>
                        <div>Tokens In: {span.inputTokens}</div>
                        <div>Tokens Out: {span.outputTokens}</div>
                        <div>Tool: {span.toolName ?? '—'}</div>
                      </div>
                      {span.errorMessage && (
                        <div className="p-2 bg-rose-500/10 border border-rose-500/30 rounded text-rose-300 font-mono text-[11px]">
                          Error: {span.errorMessage}
                        </div>
                      )}
                      {span.promptPreview && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-400 mb-1">
                            Prompt Preview
                          </div>
                          <pre className="p-2.5 bg-[#0B1120] border border-slate-800 rounded text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap">
                            {span.promptPreview}
                          </pre>
                        </div>
                      )}
                      {span.outputPreview && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-400 mb-1">
                            Output Preview
                          </div>
                          <pre className="p-2.5 bg-[#0B1120] border border-slate-800 rounded text-[11px] text-slate-200 overflow-x-auto whitespace-pre-wrap">
                            {span.outputPreview}
                          </pre>
                        </div>
                      )}
                      {span.toolArgs && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-400 mb-1">
                            Tool Arguments
                          </div>
                          <pre className="p-2.5 bg-[#0B1120] border border-slate-800 rounded text-[11px] text-sky-200 overflow-x-auto">
                            {JSON.stringify(span.toolArgs, null, 2)}
                          </pre>
                        </div>
                      )}
                      {span.toolResult !== undefined && (
                        <div>
                          <div className="text-[11px] font-semibold text-slate-400 mb-1">
                            Tool Result
                          </div>
                          <pre className="p-2.5 bg-[#0B1120] border border-slate-800 rounded text-[11px] text-emerald-200 overflow-x-auto max-h-48">
                            {JSON.stringify(span.toolResult, null, 2)}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>

      {/* Side-by-Side Trace Comparison */}
      <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-sky-400" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Side-by-Side Trace Comparison
            </h3>
          </div>
          {traces.length >= 2 && (
            <div className="flex items-center gap-2">
              <label htmlFor="compare-trace-select" className="text-xs text-slate-400">
                Compare against:
              </label>
              <select
                id="compare-trace-select"
                value={compareTraceId}
                onChange={(e) => setCompareTraceId(e.target.value)}
                className="bg-[#0B1120] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100 max-w-xs"
              >
                {traces
                  .filter((t) => t.id !== activeTrace.id)
                  .map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.label} ({t.totalDurationMs}ms)
                    </option>
                  ))}
              </select>
            </div>
          )}
        </div>

        {traces.length < 2 || !compareTrace || !comparison ? (
          <p className="text-xs text-slate-400">
            Capture at least two execution traces (e.g., from Plain LLM vs. 5-Agent System or two
            case investigations) to inspect side-by-side latency, token, and cost differences.
          </p>
        ) : (
          <div className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#0B1120] text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-3 py-2.5 font-medium">Metric</th>
                  <th className="px-3 py-2.5 font-medium">Trace A: {activeTrace.label}</th>
                  <th className="px-3 py-2.5 font-medium">Trace B: {compareTrace.label}</th>
                  <th className="px-3 py-2.5 font-medium text-right">Delta (B - A)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 bg-[#0B1120]/50 font-mono tabular-nums">
                <tr>
                  <td className="px-3 py-2 font-sans text-slate-300">Total Latency</td>
                  <td className="px-3 py-2 text-slate-100">{activeTrace.totalDurationMs}ms</td>
                  <td className="px-3 py-2 text-slate-100">{compareTrace.totalDurationMs}ms</td>
                  <td className="px-3 py-2 text-right text-sky-300">
                    {comparison.durationDeltaMs >= 0 ? '+' : ''}
                    {comparison.durationDeltaMs}ms
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-sans text-slate-300">Total Tokens</td>
                  <td className="px-3 py-2 text-slate-100">
                    {(activeTrace.totalInputTokens + activeTrace.totalOutputTokens).toLocaleString()}
                  </td>
                  <td className="px-3 py-2 text-slate-100">
                    {(compareTrace.totalInputTokens + compareTrace.totalOutputTokens).toLocaleString()}
                  </td>
                  <td className="px-3 py-2 text-right text-sky-300">
                    {comparison.tokenDelta >= 0 ? '+' : ''}
                    {comparison.tokenDelta.toLocaleString()}
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-sans text-slate-300">
                    Estimated Cost ({getModelPricingConfig(workspace.selectedModel, pricingScenario).scenarioLabel} · {THINKING_TOKENS_LOWER_BOUND_LABEL})
                  </td>
                  <td className="px-3 py-2 text-slate-100">
                    {(() => {
                      const traceModel =
                        workspace.cases.find((c) => c.id === activeTrace.caseId)?.modelUsed ??
                        workspace.selectedModel;
                      const cost = calculateCostForPricingScenario(
                        activeTrace.totalInputTokens,
                        activeTrace.totalOutputTokens,
                        traceModel,
                        pricingScenario,
                      );
                      return cost !== null ? `$${cost.toFixed(5)}` : 'Unverified';
                    })()}
                  </td>
                  <td className="px-3 py-2 text-slate-100">
                    {(() => {
                      const traceModel =
                        workspace.cases.find((c) => c.id === compareTrace.caseId)?.modelUsed ??
                        workspace.selectedModel;
                      const cost = calculateCostForPricingScenario(
                        compareTrace.totalInputTokens,
                        compareTrace.totalOutputTokens,
                        traceModel,
                        pricingScenario,
                      );
                      return cost !== null ? `$${cost.toFixed(5)}` : 'Unverified';
                    })()}
                  </td>
                  <td className="px-3 py-2 text-right text-emerald-300">
                    {(() => {
                      const modelA =
                        workspace.cases.find((c) => c.id === activeTrace.caseId)?.modelUsed ??
                        workspace.selectedModel;
                      const modelB =
                        workspace.cases.find((c) => c.id === compareTrace.caseId)?.modelUsed ??
                        workspace.selectedModel;
                      const costA = calculateCostForPricingScenario(
                        activeTrace.totalInputTokens,
                        activeTrace.totalOutputTokens,
                        modelA,
                        pricingScenario,
                      );
                      const costB = calculateCostForPricingScenario(
                        compareTrace.totalInputTokens,
                        compareTrace.totalOutputTokens,
                        modelB,
                        pricingScenario,
                      );
                      if (costA === null || costB === null) return '—';
                      const delta = Number((costB - costA).toFixed(5));
                      return `${delta >= 0 ? '+' : ''}$${delta.toFixed(5)}`;
                    })()}
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-sans text-slate-300">Span Count / Failures</td>
                  <td className="px-3 py-2 text-slate-100">
                    {activeTrace.spans.length} spans · {comparison.failureEventsA} failures
                  </td>
                  <td className="px-3 py-2 text-slate-100">
                    {compareTrace.spans.length} spans · {comparison.failureEventsB} failures
                  </td>
                  <td className="px-3 py-2 text-right text-slate-300">
                    {comparison.spanCountDelta >= 0 ? '+' : ''}
                    {comparison.spanCountDelta} spans
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
