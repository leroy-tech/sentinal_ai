import { useMemo, useState } from 'react';
import { Check, Copy, Download, FileText } from 'lucide-react';
import type { EvalRunResult, ExecutionTrace } from '../../types/sentinel';
import { useSentinel } from '../../context/SentinelContext';
import {
  GEMINI_MODELS,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getPricingScenarioLabel,
} from '../../config/geminiModels';
import { generateResearchNotesMarkdown } from './evalMetrics';

interface ResearchNotesPanelProps {
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
}

export function ResearchNotesPanel({ evalRuns, traces }: ResearchNotesPanelProps) {
  const { serverHealth, pricingScenario } = useSentinel();
  const [viewMode, setViewMode] = useState<'formatted' | 'raw'>('formatted');
  const [copied, setCopied] = useState(false);

  const activeDefaultModel = serverHealth?.models?.defaultGeneration ?? GEMINI_MODELS.generation;

  const markdown = useMemo(
    () =>
      generateResearchNotesMarkdown({
        evalRuns,
        traces,
        activeDefaultModel,
        pricingScenario,
      }),
    [evalRuns, traces, activeDefaultModel, pricingScenario],
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard denial in headless browsers
    }
  };

  const handleDownload = () => {
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-research-notes-${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const lines = useMemo(() => markdown.split('\n'), [markdown]);

  const hasRecordedDemo = evalRuns.some((r) => r.isRecordedDemo);

  return (
    <section className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <FileText className="w-4 h-4 text-sky-400 shrink-0" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-100">
              Auto-Generated Experiment Research Notes
            </h3>
            {hasRecordedDemo && (
              <span className="px-2 py-0.5 text-[11px] font-medium rounded border border-sky-500/35 bg-sky-500/15 text-sky-300">
                Recorded demo data
              </span>
            )}
            <span className="px-2 py-0.5 text-[10px] font-mono rounded border border-slate-700 bg-[#0B1120] text-slate-300">
              Scenario: {getPricingScenarioLabel(pricingScenario)} · {THINKING_TOKENS_LOWER_BOUND_LABEL}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Reproducible Markdown summary synthesized directly from your latest evaluation config,
            ablation results, dual-scenario cost audit, and failure logs.
          </p>
        </div>

        <div className="flex flex-wrap lg:flex-nowrap items-center gap-2 shrink-0">
          <div className="inline-flex rounded-lg bg-[#0B1120] border border-slate-800 p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('formatted')}
              className={`px-2.5 py-1 text-xs rounded-md transition-colors ${
                viewMode === 'formatted'
                  ? 'bg-sky-500/20 text-sky-300 font-medium'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Formatted View
            </button>
            <button
              type="button"
              onClick={() => setViewMode('raw')}
              className={`px-2.5 py-1 text-xs rounded-md transition-colors ${
                viewMode === 'raw'
                  ? 'bg-sky-500/20 text-sky-300 font-medium'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Raw Markdown
            </button>
          </div>

          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
            ) : (
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            <span>{copied ? 'Copied' : 'Copy Markdown'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export .md</span>
          </button>
        </div>
      </div>

      {viewMode === 'raw' ? (
        <pre className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg text-xs text-slate-200 font-mono whitespace-pre-wrap overflow-x-auto leading-relaxed">
          {markdown}
        </pre>
      ) : (
        <div className="p-4 bg-[#0B1120] border border-slate-800 rounded-lg space-y-2 text-xs text-slate-300 leading-relaxed overflow-x-auto">
          {renderMarkdownLines(lines)}
        </div>
      )}
    </section>
  );
}

function renderMarkdownLines(lines: string[]) {
  const nodes: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (!line.trim()) {
      i += 1;
      continue;
    }

    // Markdown table block
    if (line.trim().startsWith('|') && i + 1 < lines.length && lines[i + 1].includes('---')) {
      const tableLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        tableLines.push(lines[i]);
        i += 1;
      }
      const parseCells = (row: string) =>
        row
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim());

      const headers = parseCells(tableLines[0]);
      const rows = tableLines.slice(2).map(parseCells);

      nodes.push(
        <div key={`tbl_${i}`} className="my-3 overflow-x-auto border border-slate-800 rounded-lg">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#111827] text-slate-300 border-b border-slate-800">
              <tr>
                {headers.map((h, idx) => (
                  <th key={idx} className="px-3 py-2 font-semibold whitespace-nowrap">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
              {rows.map((cells, rIdx) => (
                <tr key={rIdx} className="hover:bg-slate-900/50">
                  {cells.map((cell, cIdx) => (
                    <td
                      key={cIdx}
                      className={`px-3 py-2 whitespace-nowrap ${
                        cIdx === 0 ? 'font-sans font-medium text-slate-100' : 'text-slate-300'
                      }`}
                    >
                      {cell.replace(/\*\*/g, '').replace(/`/g, '')}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    if (line.startsWith('# ')) {
      nodes.push(
        <h3 key={`h1_${i}`} className="text-base font-semibold text-slate-100 pt-1">
          {line.slice(2)}
        </h3>,
      );
    } else if (line.startsWith('## ')) {
      nodes.push(
        <h4
          key={`h2_${i}`}
          className="text-sm font-semibold text-sky-300 pt-3 border-t border-slate-800/80"
        >
          {line.slice(3)}
        </h4>,
      );
    } else if (line.startsWith('### ')) {
      nodes.push(
        <h5 key={`h3_${i}`} className="text-xs font-semibold text-slate-200 pt-2">
          {line.slice(4)}
        </h5>,
      );
    } else if (line.startsWith('#### ')) {
      nodes.push(
        <h6 key={`h4_${i}`} className="text-xs font-semibold text-amber-300 pt-2">
          {line.slice(5)}
        </h6>,
      );
    } else if (line.startsWith('> ')) {
      const content = line.slice(2).replace(/\*\*/g, '').replace(/`/g, '');
      const isWarn = content.toLowerCase().includes('warning') || content.toLowerCase().includes('unfair');
      nodes.push(
        <blockquote
          key={`bq_${i}`}
          className={`px-3 py-2 rounded-lg border text-xs ${
            isWarn
              ? 'bg-amber-950/40 border-amber-500/40 text-amber-200'
              : 'bg-slate-900/70 border-slate-700 text-slate-300'
          }`}
        >
          {content}
        </blockquote>,
      );
    } else if (line.startsWith('- ')) {
      const content = line.slice(2).replace(/\*\*/g, '').replace(/`/g, '');
      nodes.push(
        <div key={`li_${i}`} className="flex items-start gap-2 pl-2">
          <span className="text-sky-400">·</span>
          <span>{content}</span>
        </div>,
      );
    } else {
      const cleaned = line
        .replace(/\*\*/g, '')
        .replace(/`/g, '')
        .replace(/^_+|_+$/g, '');
      nodes.push(
        <p key={`p_${i}`} className="text-slate-300">
          {cleaned}
        </p>,
      );
    }

    i += 1;
  }

  return nodes;
}
