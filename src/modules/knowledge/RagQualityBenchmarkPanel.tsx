import { useEffect, useMemo, useState } from 'react';
import {
  ArrowUpRight,
  BarChart3,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  Loader2,
  Play,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import { GEMINI_GENERATION_OPTIONS, GEMINI_MODELS } from '../../config/geminiModels';
import type {
  RagBenchmarkRun,
  RagConfigBenchmarkResult,
  RagEmbeddingCacheStats,
  RerankMode,
} from '../../types/sentinel';
import {
  buildLocalKnowledgeChunks,
  buildRagBenchmarkCsv,
  searchChunksWithHybridScore,
} from './ragEngine';
import { RAG_BENCHMARK_QUESTIONS, SEED_KNOWLEDGE_DOCUMENTS } from './seedKnowledge';
import { formatFriendlyApiError, parseApiJson } from '../../utils/apiResponse';

interface RagQualityBenchmarkPanelProps {
  onBenchmarkComplete?: (note?: string) => void;
  embeddedInEvaluation?: boolean;
}

export function RagQualityBenchmarkPanel({
  onBenchmarkComplete,
  embeddedInEvaluation = false,
}: RagQualityBenchmarkPanelProps) {
  const {
    isDemoMode,
    workspace,
    saveRagBenchmarkRun,
    openRagQualityInEvaluator,
    getLiveRequestHeaders,
  } = useSentinel();

  const latestRun: RagBenchmarkRun | null = workspace.ragBenchmarkRuns[0] ?? null;

  const [rerankerToCompare, setRerankerToCompare] = useState<'score_hybrid' | 'llm_gemini'>(
    latestRun?.rerankerTested ?? 'score_hybrid',
  );
  const [model, setModel] = useState<string>(
    latestRun?.model ?? workspace.selectedModel ?? GEMINI_MODELS.generation,
  );
  useEffect(() => {
    if (!latestRun?.model && workspace.selectedModel) {
      setModel(workspace.selectedModel);
    }
  }, [latestRun?.model, workspace.selectedModel]);
  const [isRunning, setIsRunning] = useState(false);
  const [selectedConfigId, setSelectedConfigId] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showQuestions, setShowQuestions] = useState(false);

  const results = latestRun?.results ?? [];
  const embeddingActive = latestRun ? latestRun.embeddingActive : null;
  const benchmarkNote = latestRun?.note ?? null;
  const cacheStats = latestRun?.cacheStats ?? null;

  const bestMrr = useMemo(() => {
    if (results.length === 0) return 0;
    return Math.max(...results.map((r) => r.mrr));
  }, [results]);

  const bestHit3 = useMemo(() => {
    if (results.length === 0) return 0;
    return Math.max(...results.map((r) => r.hitRateAt3));
  }, [results]);

  const inspectedConfig: RagConfigBenchmarkResult | null = useMemo(() => {
    if (results.length === 0) return null;
    if (selectedConfigId) {
      const hit = results.find((r) => r.id === selectedConfigId);
      if (hit) return hit;
    }
    return [...results].sort((a, b) => b.mrr - a.mrr)[0] ?? results[0];
  }, [results, selectedConfigId]);

  const handleRunMatrix = async () => {
    setIsRunning(true);
    setErrorMsg(null);

    if (isDemoMode) {
      const now = new Date().toISOString();
      const matrixResults: RagConfigBenchmarkResult[] = [];
      for (const size of [400, 800, 1200]) {
        const docsForSize = SEED_KNOWLEDGE_DOCUMENTS.map((doc) => {
          const chunks = buildLocalKnowledgeChunks(
            doc.id,
            doc.name,
            doc.content,
            size,
            Math.min(100, Math.floor(size * 0.2)),
          );
          return {
            id: doc.id,
            name: doc.name,
            mimeType: doc.mimeType,
            uploadedAt: now,
            charCount: doc.content.length,
            chunkCount: chunks.length,
            chunkSize: size,
            chunks,
          };
        });
        const totalChunks = docsForSize.reduce((acc, d) => acc + d.chunkCount, 0);

        for (const mode of ['none', 'score_hybrid'] as const) {
          const reranked = mode !== 'none';
          const perQuestion = RAG_BENCHMARK_QUESTIONS.map((q) => {
            const hits = searchChunksWithHybridScore({
              query: q.question,
              queryEmbedding: [],
              docs: docsForSize,
              topK: 5,
              rerankMode: mode,
            });
            const hitIdx = hits.findIndex(
              (h) =>
                h.documentName === q.expectedDocName &&
                q.expectedKeywords.some((kw) =>
                  h.text.toLowerCase().includes(kw.toLowerCase()),
                ),
            );
            const hitRank = hitIdx >= 0 ? hitIdx + 1 : null;
            return {
              questionId: q.id,
              question: q.question,
              expectedDocName: q.expectedDocName,
              hitRank,
              hitAt1: hitRank === 1,
              hitAt3: hitRank !== null && hitRank <= 3,
              hitAt5: hitRank !== null && hitRank <= 5,
              reciprocalRank: hitRank ? Number((1 / hitRank).toFixed(3)) : 0,
              topRetrievedDoc: hits[0]?.documentName ?? null,
              topRetrievedChunkIndex: hits[0]?.chunkIndex ?? null,
              topSimilarity: hits[0]?.rerankScore ?? hits[0]?.similarity ?? 0,
            };
          });
          const qCount = Math.max(1, perQuestion.length);
          matrixResults.push({
            id: `${size}_${mode}`,
            chunkSize: size,
            rerankMode: mode,
            reranked,
            totalChunks,
            questionCount: perQuestion.length,
            hitRateAt1: Number(
              (perQuestion.filter((p) => p.hitAt1).length / qCount).toFixed(3),
            ),
            hitRateAt3: Number(
              (perQuestion.filter((p) => p.hitAt3).length / qCount).toFixed(3),
            ),
            hitRateAt5: Number(
              (perQuestion.filter((p) => p.hitAt5).length / qCount).toFixed(3),
            ),
            mrr: Number(
              (
                perQuestion.reduce((acc, p) => acc + p.reciprocalRank, 0) / qCount
              ).toFixed(3),
            ),
            avgLatencyMs: size === 400 ? 21 : size === 800 ? 17 : 14,
            perQuestion,
          });
        }
      }

      const demoNote =
        'Illustrative sample: computed deterministic 400/800/1200 chunk & hybrid rerank metrics locally (0 Gemini calls).';
      saveRagBenchmarkRun({
        id: `rag_demo_${Date.now().toString(36)}`,
        createdAt: now,
        rerankerTested: 'score_hybrid',
        model: `${model} (Illustrative Sample)`,
        embeddingActive: false,
        note: demoNote,
        results: matrixResults,
        isRecordedDemo: false,
        isIllustrativeSample: true,
      });
      const top = [...matrixResults].sort((a, b) => b.mrr - a.mrr)[0];
      if (top) setSelectedConfigId(top.id);
      onBenchmarkComplete?.(demoNote);
      setIsRunning(false);
      return;
    }

    try {
      const res = await fetch('/api/knowledge/benchmark', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({
          documents: SEED_KNOWLEDGE_DOCUMENTS,
          chunkSizes: [400, 800, 1200],
          rerankMode: rerankerToCompare,
          model,
        }),
      });
      const json = await parseApiJson<{
        ok: boolean;
        results?: RagConfigBenchmarkResult[];
        embeddingActive?: boolean;
        cacheStats?: RagEmbeddingCacheStats;
        note?: string;
        error?: string;
      }>(res, '/api/knowledge/benchmark');
      if (!res.ok || !json.ok || !json.results) {
        throw new Error(json.error || `Benchmark failed (${res.status})`);
      }

      const runRecord: RagBenchmarkRun = {
        id: `rag_run_${Date.now().toString(36)}`,
        createdAt: new Date().toISOString(),
        rerankerTested: rerankerToCompare,
        model,
        embeddingActive: Boolean(json.embeddingActive),
        note: json.note,
        cacheStats: json.cacheStats,
        results: json.results,
      };
      saveRagBenchmarkRun(runRecord);

      if (json.results.length > 0) {
        const top = [...json.results].sort((a, b) => b.mrr - a.mrr)[0];
        setSelectedConfigId(top.id);
      }
      onBenchmarkComplete?.(json.note);
    } catch (err) {
      setErrorMsg(formatFriendlyApiError(err, 'RAG quality benchmark'));
    } finally {
      setIsRunning(false);
    }
  };

  const handleExportCsv = () => {
    if (results.length === 0) return;
    const csv = buildRagBenchmarkCsv(results);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-rag-benchmark-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const rerankLabel = (mode: RerankMode) => {
    if (mode === 'none') return 'No Reranking (Cosine)';
    if (mode === 'llm_gemini') return 'Gemini LLM Reranker';
    return 'Score-Based Hybrid';
  };

  return (
    <div className="space-y-6">
      {/* Control Bar */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-semibold text-slate-100">
                Retrieval Quality Ablation Matrix (Chunk Size × Reranking)
              </h3>
              {(isDemoMode || latestRun?.isIllustrativeSample || latestRun?.isRecordedDemo) && (
                <span className="px-2 py-0.5 text-[11px] font-medium rounded border border-amber-500/35 bg-amber-500/10 text-amber-200">
                  Illustrative sample
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Benchmarks <span className="font-mono text-slate-200">400 / 800 / 1200</span> character
              chunks with and without reranking across {RAG_BENCHMARK_QUESTIONS.length} curated SOC
              questions requiring exact source document + IOC keyword verification.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {!embeddedInEvaluation && results.length > 0 && (
              <button
                type="button"
                onClick={openRagQualityInEvaluator}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded-lg transition-colors whitespace-nowrap"
              >
                <span>View in Evaluation</span>
                <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={results.length === 0}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              onClick={() => void handleRunMatrix()}
              disabled={isRunning}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
            >
              {isRunning ? (
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="w-4 h-4" aria-hidden="true" />
              )}
              <span>{isRunning ? 'Evaluating 6 Configs...' : 'Run Chunk & Rerank Matrix'}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 pt-2 border-t border-slate-800">
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-400">Reranking Strategy</span>
            <select
              aria-label="Reranking Strategy for Benchmark"
              value={rerankerToCompare}
              onChange={(e) =>
                setRerankerToCompare(e.target.value as 'score_hybrid' | 'llm_gemini')
              }
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              <option value="score_hybrid">Score-Based Hybrid (Vector + IOC Lexical)</option>
              <option value="llm_gemini">Gemini LLM Cross-Encoder Reranker</option>
            </select>
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-400">Rerank Judge Model</span>
            <select
              aria-label="Benchmark Reranker Model"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              disabled={rerankerToCompare !== 'llm_gemini'}
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-sky-500"
            >
              {GEMINI_GENERATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          <div className="flex items-end">
            <button
              type="button"
              onClick={() => setShowQuestions((v) => !v)}
              aria-expanded={showQuestions}
              className="w-full inline-flex items-center justify-between gap-2 px-3 py-2 text-sm text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors"
            >
              <span>Inspect {RAG_BENCHMARK_QUESTIONS.length} Expected-Chunk Questions</span>
              {showQuestions ? (
                <ChevronUp className="w-4 h-4 text-slate-400" aria-hidden="true" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {errorMsg}
          </div>
        )}

        {embeddingActive !== null && (
          <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-slate-900/70 border border-slate-800 text-xs">
            <span className="flex items-center gap-2 text-slate-300">
              <Sparkles
                className={`w-3.5 h-3.5 ${embeddingActive ? 'text-emerald-400' : 'text-amber-400'}`}
                aria-hidden="true"
              />
              <span>
                Retrieval Vector Engine:{' '}
                <strong className={embeddingActive ? 'text-emerald-300' : 'text-amber-300'}>
                  {embeddingActive ? `${GEMINI_MODELS.embedding} Active` : 'Lexical Fallback Active'}
                </strong>
              </span>
              {latestRun?.rerankerTested === 'llm_gemini' && (
                <span
                  className={`px-1.5 py-0.5 font-mono text-[10px] rounded border ${
                    benchmarkNote?.includes('fell back')
                      ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                      : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  }`}
                >
                  {benchmarkNote?.includes('fell back')
                    ? 'Reranker Fallback (Hybrid)'
                    : 'Live Gemini Reranker'}
                </span>
              )}
              {cacheStats && (
                <span className="font-mono text-[11px] text-slate-400">
                  · Cache: {cacheStats.cachedHits} hits / {cacheStats.newlyEmbedded} new
                </span>
              )}
            </span>
            {benchmarkNote && <span className="text-slate-400">{benchmarkNote}</span>}
          </div>
        )}

        {showQuestions && (
          <div className="pt-2 border-t border-slate-800 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3 font-medium">ID</th>
                  <th className="py-2 pr-3 font-medium">Evaluation Question</th>
                  <th className="py-2 pr-3 font-medium">Expected Document</th>
                  <th className="py-2 font-medium">Required Chunk Keywords</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-slate-300">
                {RAG_BENCHMARK_QUESTIONS.map((q) => (
                  <tr key={q.id}>
                    <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">{q.id}</td>
                    <td className="py-2 pr-3">{q.question}</td>
                    <td className="py-2 pr-3 font-mono text-sky-300 whitespace-nowrap">
                      {q.expectedDocName}
                    </td>
                    <td className="py-2 font-mono text-slate-400">
                      {q.expectedKeywords.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {results.length === 0 ? (
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center space-y-2">
          <BarChart3 className="w-8 h-8 text-slate-500 mx-auto" aria-hidden="true" />
          <h4 className="text-sm font-medium text-slate-200">
            No RAG retrieval benchmark run yet
          </h4>
          <p className="text-xs text-slate-400 max-w-lg mx-auto">
            Click <strong className="text-slate-200">Run Chunk & Rerank Matrix</strong> above to
            compare <span className="font-mono">400 / 800 / 1200</span> character chunk sizes with
            and without reranking on Hit Rate@K and Mean Reciprocal Rank (MRR).
          </p>
        </section>
      ) : (
        <>
          {/* Comparison Table & Visual Bar Chart */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
            <section className="xl:col-span-7 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-slate-100">
                  Chunk Size × Reranking Comparison
                </h4>
                <span className="text-xs text-slate-400 font-mono tabular-nums">
                  {results.length} configs · Model: {latestRun?.model ?? model} · Embed: {GEMINI_MODELS.embedding}
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 pr-3 font-medium">Chunk Size</th>
                      <th className="py-2.5 pr-3 font-medium">Reranking</th>
                      <th className="py-2.5 pr-3 font-medium text-right">Chunks</th>
                      <th className="py-2.5 pr-3 font-medium text-right">Hit@1</th>
                      <th className="py-2.5 pr-3 font-medium text-right">Hit@3</th>
                      <th className="py-2.5 pr-3 font-medium text-right">Hit@5</th>
                      <th className="py-2.5 pr-3 font-medium text-right">MRR</th>
                      <th className="py-2.5 font-medium text-right">Latency</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {results.map((r) => {
                      const isSelected = inspectedConfig?.id === r.id;
                      const isBestMrr = r.mrr === bestMrr && bestMrr > 0;
                      const isBestHit3 = r.hitRateAt3 === bestHit3 && bestHit3 > 0;
                      return (
                        <tr
                          key={r.id}
                          onClick={() => setSelectedConfigId(r.id)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-sky-500/10' : 'hover:bg-slate-800/40'
                          }`}
                        >
                          <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                            {r.chunkSize} chars
                          </td>
                          <td className="py-2.5 pr-3 whitespace-nowrap">
                            <span
                              className={`inline-block px-2 py-0.5 rounded border text-[11px] font-medium ${
                                r.reranked
                                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                  : 'bg-slate-800 border-slate-700 text-slate-300'
                              }`}
                            >
                              {rerankLabel(r.rerankMode)}
                            </span>
                          </td>
                          <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-400">
                            {r.totalChunks}
                          </td>
                          <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-200">
                            {Math.round(r.hitRateAt1 * 100)}%
                          </td>
                          <td
                            className={`py-2.5 pr-3 text-right font-mono tabular-nums ${
                              isBestHit3 ? 'text-emerald-300 font-semibold' : 'text-slate-200'
                            }`}
                          >
                            {Math.round(r.hitRateAt3 * 100)}%
                          </td>
                          <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-200">
                            {Math.round(r.hitRateAt5 * 100)}%
                          </td>
                          <td
                            className={`py-2.5 pr-3 text-right font-mono tabular-nums ${
                              isBestMrr ? 'text-sky-300 font-semibold' : 'text-slate-100'
                            }`}
                          >
                            {r.mrr.toFixed(3)}
                          </td>
                          <td className="py-2.5 text-right font-mono tabular-nums text-slate-400">
                            {r.avgLatencyMs.toFixed(1)}ms
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="text-[11px] text-slate-400">
                Click any row to inspect per-question hit ranks below.
              </p>
            </section>

            {/* Proportional Bar Chart */}
            <section className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-semibold text-slate-100">
                  MRR & Hit@3 Comparison
                </h4>
                <div className="flex items-center gap-3 text-[11px] text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-sm bg-sky-500" />
                    MRR
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" />
                    Hit@3
                  </span>
                </div>
              </div>

              <div className="space-y-3">
                {results.map((r) => (
                  <div key={r.id} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-300 font-medium">
                        {r.chunkSize}c · {r.reranked ? 'Reranked' : 'Cosine Only'}
                      </span>
                      <span className="font-mono tabular-nums text-slate-400">
                        MRR {r.mrr.toFixed(3)} · Hit@3 {Math.round(r.hitRateAt3 * 100)}%
                      </span>
                    </div>
                    <div className="space-y-1">
                      <div className="h-2 w-full bg-slate-900 rounded overflow-hidden">
                        <div
                          className="h-full bg-sky-500 rounded transition-all"
                          style={{ width: `${Math.max(2, Math.round(r.mrr * 100))}%` }}
                        />
                      </div>
                      <div className="h-2 w-full bg-slate-900 rounded overflow-hidden">
                        <div
                          className="h-full bg-emerald-500 rounded transition-all"
                          style={{ width: `${Math.max(2, Math.round(r.hitRateAt3 * 100))}%` }}
                        />
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </div>

          {/* Per-Question Drilldown */}
          {inspectedConfig && (
            <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h4 className="text-sm font-semibold text-slate-100">
                    Per-Question Diagnostic · {inspectedConfig.chunkSize} chars ·{' '}
                    {rerankLabel(inspectedConfig.rerankMode)}
                  </h4>
                  <p className="text-xs text-slate-400">
                    Model <span className="font-mono text-slate-300">{latestRun?.model ?? model}</span> ·{' '}
                    MRR{' '}
                    <span className="font-mono text-sky-300">{inspectedConfig.mrr.toFixed(3)}</span>{' '}
                    · Hit@1{' '}
                    <span className="font-mono text-slate-200">
                      {Math.round(inspectedConfig.hitRateAt1 * 100)}%
                    </span>{' '}
                    · Hit@3{' '}
                    <span className="font-mono text-emerald-300">
                      {Math.round(inspectedConfig.hitRateAt3 * 100)}%
                    </span>
                  </p>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3 font-medium">Question</th>
                      <th className="py-2 pr-3 font-medium">Expected Doc</th>
                      <th className="py-2 pr-3 font-medium">Rank #1 Retrieved</th>
                      <th className="py-2 pr-3 font-medium text-right">Hit Rank</th>
                      <th className="py-2 font-medium text-right">RR</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {inspectedConfig.perQuestion.map((pq) => (
                      <tr key={pq.questionId}>
                        <td className="py-2.5 pr-3 text-slate-200 max-w-md">{pq.question}</td>
                        <td className="py-2.5 pr-3 font-mono text-sky-300 whitespace-nowrap">
                          {pq.expectedDocName}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap">
                          {pq.topRetrievedDoc
                            ? `${pq.topRetrievedDoc} #${pq.topRetrievedChunkIndex} (${pq.topSimilarity.toFixed(3)})`
                            : 'No match'}
                        </td>
                        <td className="py-2.5 pr-3 text-right whitespace-nowrap">
                          {pq.hitRank !== null ? (
                            <span className="inline-flex items-center gap-1 font-mono tabular-nums text-emerald-300">
                              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                              #{pq.hitRank}
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 font-mono text-rose-300">
                              <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
                              Miss
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums text-slate-200">
                          {pq.reciprocalRank.toFixed(2)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
