import { useMemo, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  BarChart3,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  FileText,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import type {
  KnowledgeChunk,
  KnowledgeDocument,
  RerankMode,
  RetrievedChunk,
} from '../../types/sentinel';
import { tokenizeSearchTerms } from './ragEngine';
import { SAMPLE_QA_CHIPS, SEED_KNOWLEDGE_DOCUMENTS } from './seedKnowledge';
import { RagQualityBenchmarkPanel } from './RagQualityBenchmarkPanel';

interface GroundedQueryResponse {
  answer: string;
  grounded: boolean;
  refused: boolean;
  citations: Array<{
    chunkId: string;
    documentName: string;
    chunkIndex: number;
    similarity: number;
    rerankScore?: number;
  }>;
  retrievedChunks: RetrievedChunk[];
  latencyMs: number;
  modelUsed: string;
  rerankMode: RerankMode;
}

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const base64 = result.includes(',') ? result.split(',')[1] ?? '' : result;
      resolve(base64);
    };
    reader.onerror = () => reject(new Error(`Failed to read ${file.name}`));
    reader.readAsDataURL(file);
  });
}

function renderHighlightedText(text: string, query: string) {
  const terms = tokenizeSearchTerms(query).filter((t) => t.length >= 3);
  if (terms.length === 0) return text;
  const escaped = terms
    .slice(0, 8)
    .map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);
  return parts.map((part, idx) =>
    idx % 2 === 1 ? (
      <mark
        key={idx}
        className="bg-sky-500/25 text-sky-200 px-0.5 rounded-sm font-medium"
      >
        {part}
      </mark>
    ) : (
      part
    ),
  );
}

export function KnowledgeBaseView() {
  const {
    workspace,
    upsertKnowledgeDocs,
    removeKnowledgeDoc,
    clearKnowledgeDocs,
    notify,
  } = useSentinel();

  const [activeTab, setActiveTab] = useState<'qa_corpus' | 'quality_lab'>('qa_corpus');
  const [chunkSize, setChunkSize] = useState<number>(800);
  const [rerankMode, setRerankMode] = useState<RerankMode>('score_hybrid');
  const [topK, setTopK] = useState<number>(4);
  const [qaModel, setQaModel] = useState<string>('gemini-3.5-flash-lite');

  const [isIndexing, setIsIndexing] = useState(false);
  const [embeddingNote, setEmbeddingNote] = useState<string | null>(null);

  const [question, setQuestion] = useState<string>('');
  const [lastSubmittedQuery, setLastSubmittedQuery] = useState<string>('');
  const [isQuerying, setIsQuerying] = useState(false);
  const [queryResult, setQueryResult] = useState<GroundedQueryResponse | null>(null);
  const [queryError, setQueryError] = useState<string | null>(null);

  const [expandedDocIds, setExpandedDocIds] = useState<Record<string, boolean>>({});
  const [inspectedChunk, setInspectedChunk] = useState<KnowledgeChunk | null>(null);
  const [selectedRetrievedId, setSelectedRetrievedId] = useState<string | null>(null);

  const totalChunks = useMemo(
    () => workspace.knowledgeDocs.reduce((acc, d) => acc + d.chunkCount, 0),
    [workspace.knowledgeDocs],
  );

  const embeddedChunksCount = useMemo(
    () =>
      workspace.knowledgeDocs.reduce(
        (acc, d) => acc + d.chunks.filter((c) => c.embedding.length > 0).length,
        0,
      ),
    [workspace.knowledgeDocs],
  );

  const handleSeedCorpus = async () => {
    setIsIndexing(true);
    setEmbeddingNote(null);
    try {
      const res = await fetch('/api/knowledge/index', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          documents: SEED_KNOWLEDGE_DOCUMENTS.map((d) => ({
            id: d.id,
            name: d.name,
            mimeType: d.mimeType,
            text: d.content,
          })),
          chunkSize,
          overlap: Math.min(100, Math.floor(chunkSize * 0.25)),
        }),
      });
      const json = (await res.json()) as {
        ok: boolean;
        documents?: KnowledgeDocument[];
        embeddingStatus?: 'embedded' | 'lexical_fallback';
        note?: string;
        error?: string;
      };
      if (!res.ok || !json.ok || !json.documents) {
        throw new Error(json.error || `Seeding failed (${res.status})`);
      }

      upsertKnowledgeDocs(json.documents, false);
      setEmbeddingNote(json.note ?? null);
      const chunksSum = json.documents.reduce((s, d) => s + d.chunkCount, 0);
      notify(
        'success',
        `Loaded ${json.documents.length} threat reports (${chunksSum} chunks at ${chunkSize} chars · ${
          json.embeddingStatus === 'embedded' ? 'gemini-embedding-2' : 'lexical fallback'
        }).`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Failed to seed threat reports.');
    } finally {
      setIsIndexing(false);
    }
  };

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    e.target.value = '';
    if (files.length === 0) return;

    setIsIndexing(true);
    setEmbeddingNote(null);
    try {
      const inputs = await Promise.all(
        files.map(async (file) => {
          const isPdf =
            file.type === 'application/pdf' || file.name.toLowerCase().endsWith('.pdf');
          if (isPdf) {
            const base64Pdf = await readFileAsBase64(file);
            return {
              name: file.name,
              mimeType: 'application/pdf',
              base64Pdf,
            };
          }
          const text = await file.text();
          return {
            name: file.name,
            mimeType: file.name.toLowerCase().endsWith('.md') ? 'text/markdown' : 'text/plain',
            text,
          };
        }),
      );

      const res = await fetch('/api/knowledge/index', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          documents: inputs,
          chunkSize,
          overlap: Math.min(100, Math.floor(chunkSize * 0.25)),
        }),
      });
      const json = (await res.json()) as {
        ok: boolean;
        documents?: KnowledgeDocument[];
        embeddingStatus?: 'embedded' | 'lexical_fallback';
        note?: string;
        error?: string;
      };
      if (!res.ok || !json.ok || !json.documents) {
        throw new Error(json.error || `Upload failed (${res.status})`);
      }

      upsertKnowledgeDocs(json.documents, false);
      setEmbeddingNote(json.note ?? null);
      notify(
        'success',
        `Indexed ${json.documents.length} uploaded document${json.documents.length === 1 ? '' : 's'} into Knowledge Base.`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Unable to parse uploaded file.');
    } finally {
      setIsIndexing(false);
    }
  };

  const handleReindexCorpus = async (newChunkSize = chunkSize) => {
    if (workspace.knowledgeDocs.length === 0) return;
    setIsIndexing(true);
    setEmbeddingNote(null);
    try {
      // Reconstruct original text cleanly from seeded docs when available or joined chunks
      const seedById = new Map(SEED_KNOWLEDGE_DOCUMENTS.map((d) => [d.id, d.content]));
      const inputs = workspace.knowledgeDocs.map((doc) => ({
        id: doc.id,
        name: doc.name,
        mimeType: doc.mimeType,
        text: seedById.get(doc.id) ?? doc.chunks.map((c) => c.text).join('\n\n'),
      }));

      const res = await fetch('/api/knowledge/index', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          documents: inputs,
          chunkSize: newChunkSize,
          overlap: Math.min(100, Math.floor(newChunkSize * 0.25)),
        }),
      });
      const json = (await res.json()) as {
        ok: boolean;
        documents?: KnowledgeDocument[];
        embeddingStatus?: 'embedded' | 'lexical_fallback';
        note?: string;
        error?: string;
      };
      if (!res.ok || !json.ok || !json.documents) {
        throw new Error(json.error || `Re-index failed (${res.status})`);
      }

      upsertKnowledgeDocs(json.documents, true);
      setEmbeddingNote(json.note ?? null);
      const chunksSum = json.documents.reduce((s, d) => s + d.chunkCount, 0);
      notify(
        'success',
        `Re-indexed ${json.documents.length} documents into ${chunksSum} chunks (${newChunkSize} chars).`,
      );
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Re-index failed.');
    } finally {
      setIsIndexing(false);
    }
  };

  const runGroundedQuery = async (rawQuestion: string) => {
    const trimmed = rawQuestion.trim();
    if (!trimmed) {
      setQueryError('Please enter a security question.');
      return;
    }

    setIsQuerying(true);
    setQueryError(null);
    setInspectedChunk(null);
    setLastSubmittedQuery(trimmed);

    try {
      const res = await fetch('/api/knowledge/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: trimmed,
          documents: workspace.knowledgeDocs,
          topK,
          rerankMode,
          model: qaModel,
        }),
      });
      const json = (await res.json()) as { ok: boolean; error?: string } & Partial<GroundedQueryResponse>;
      if (!res.ok || !json.ok) {
        throw new Error(json.error || `Query failed (${res.status})`);
      }

      const payload = json as GroundedQueryResponse;
      setQueryResult(payload);
      setSelectedRetrievedId(payload.retrievedChunks[0]?.chunkId ?? null);
    } catch (err) {
      setQueryError(err instanceof Error ? err.message : 'Knowledge Base query failed.');
    } finally {
      setIsQuerying(false);
    }
  };

  const handleSubmitQuery = (e: FormEvent) => {
    e.preventDefault();
    void runGroundedQuery(question);
  };

  const toggleDocExpand = (docId: string) => {
    setExpandedDocIds((prev) => ({ ...prev, [docId]: !prev[docId] }));
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-medium text-sky-400">
              <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Module 2 · Retrieval-Augmented Threat Intelligence</span>
            </div>
            <h2 className="text-xl font-semibold text-slate-100">
              Security Knowledge Base (RAG)
            </h2>
            <p className="text-sm text-slate-400">
              Chunk advisories & playbooks, embed with{' '}
              <span className="font-mono text-slate-300">gemini-embedding-2</span>, rerank candidates,
              answer strictly from retrieved evidence, and expose{' '}
              <span className="font-mono text-slate-300">search_knowledge_base</span> to investigation agents.
            </p>
          </div>

          <div className="grid grid-cols-3 sm:flex sm:flex-wrap items-stretch gap-2.5 sm:gap-3 text-xs shrink-0">
            <div className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-slate-400">Documents</div>
              <div className="font-mono text-base font-semibold text-slate-100 tabular-nums">
                {workspace.knowledgeDocs.length}
              </div>
            </div>
            <div className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-slate-400">Chunks</div>
              <div className="font-mono text-base font-semibold text-slate-100 tabular-nums">
                {totalChunks}
              </div>
            </div>
            <div className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-800">
              <div className="text-slate-400">Vector Index</div>
              <div
                className={`font-mono text-xs font-medium mt-1 truncate ${
                  totalChunks === 0
                    ? 'text-slate-400'
                    : embeddedChunksCount === totalChunks
                      ? 'text-emerald-300'
                      : 'text-amber-300'
                }`}
              >
                {totalChunks === 0
                  ? 'Empty'
                  : embeddedChunksCount === totalChunks
                    ? `Active (${embeddedChunksCount})`
                    : `Lexical (${embeddedChunksCount}/${totalChunks})`}
              </div>
            </div>
          </div>
        </div>

        {/* Sub-Tabs */}
        <div
          role="tablist"
          aria-label="Knowledge Base Sections"
          className="mt-5 pt-4 border-t border-slate-800 flex flex-wrap gap-2"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'qa_corpus'}
            onClick={() => setActiveTab('qa_corpus')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'qa_corpus'
                ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Search className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Grounded Q&A & Corpus</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'quality_lab'}
            onClick={() => setActiveTab('quality_lab')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'quality_lab'
                ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <BarChart3 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Retrieval Quality Lab (Hit@K & MRR)</span>
          </button>
        </div>
      </section>

      {activeTab === 'quality_lab' ? (
        <RagQualityBenchmarkPanel
          onBenchmarkComplete={(note) => {
            if (note) setEmbeddingNote(note);
          }}
        />
      ) : (
        <>
          {/* Corpus & Indexing Controls */}
          <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => void handleSeedCorpus()}
                  disabled={isIndexing}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
                >
                  {isIndexing ? (
                    <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <Database className="w-4 h-4" aria-hidden="true" />
                  )}
                  <span>Seed with sample data (6 Reports)</span>
                </button>

                <label className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-lg cursor-pointer transition-colors whitespace-nowrap">
                  <Upload className="w-4 h-4 text-sky-400" aria-hidden="true" />
                  <span>Upload .PDF / .TXT / .MD</span>
                  <input
                    type="file"
                    multiple
                    accept=".pdf,.txt,.md,application/pdf,text/plain,text/markdown"
                    onChange={(e) => void handleFileUpload(e)}
                    disabled={isIndexing}
                    className="sr-only"
                  />
                </label>

                {workspace.knowledgeDocs.length > 0 && (
                  <button
                    type="button"
                    onClick={() => void handleReindexCorpus(chunkSize)}
                    disabled={isIndexing}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                  >
                    <RefreshCw className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                    <span>Re-index ({chunkSize}c)</span>
                  </button>
                )}
              </div>

              {workspace.knowledgeDocs.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    clearKnowledgeDocs();
                    setQueryResult(null);
                    setInspectedChunk(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/10 border border-rose-500/30 rounded-lg transition-colors whitespace-nowrap"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Clear Corpus</span>
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-3 border-t border-slate-800">
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-400">Chunk Size (100 overlap)</span>
                <select
                  aria-label="Chunk Size"
                  value={chunkSize}
                  onChange={(e) => setChunkSize(Number(e.target.value))}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value={400}>400 chars (Granular)</option>
                  <option value={800}>800 chars (Standard)</option>
                  <option value={1200}>1200 chars (Wide Context)</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-400">Retrieval Reranking</span>
                <select
                  aria-label="Retrieval Reranking"
                  value={rerankMode}
                  onChange={(e) => setRerankMode(e.target.value as RerankMode)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="score_hybrid">Score-Based Hybrid Reranker</option>
                  <option value="llm_gemini">Gemini LLM Reranker</option>
                  <option value="none">None (Cosine Similarity Only)</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-400">Retrieved Top-K</span>
                <select
                  aria-label="Retrieved Top-K"
                  value={topK}
                  onChange={(e) => setTopK(Number(e.target.value))}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value={3}>Top 3 Chunks</option>
                  <option value={4}>Top 4 Chunks</option>
                  <option value={6}>Top 6 Chunks</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-400">Q&A Synthesis Model</span>
                <select
                  aria-label="Q&A Synthesis Model"
                  value={qaModel}
                  onChange={(e) => setQaModel(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="gemini-3.5-flash-lite">gemini-3.5-flash-lite (Fast)</option>
                  <option value="gemini-4-hydrogen">gemini-4-hydrogen (Reasoning)</option>
                </select>
              </label>
            </div>

            {embeddingNote && (
              <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400" aria-hidden="true" />
                <span>{embeddingNote}</span>
              </div>
            )}
          </section>

          {/* Main 2-Column Layout: Q&A + Corpus List (Left) & Side-Panel Chunk Inspector (Right) */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <div className="xl:col-span-7 space-y-6">
              {/* Grounded Analyst Q&A */}
              <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-base font-semibold text-slate-100">
                    Strictly Grounded Security Q&A
                  </h3>
                  <span className="text-[11px] text-slate-400">
                    Refuses unsupported claims
                  </span>
                </div>

                <form onSubmit={handleSubmitQuery} className="space-y-3">
                  <div>
                    <label htmlFor="kb-question-input" className="sr-only">
                      Ask the Security Knowledge Base
                    </label>
                    <div className="flex flex-col sm:flex-row gap-2.5">
                      <input
                        id="kb-question-input"
                        type="text"
                        value={question}
                        onChange={(e) => setQuestion(e.target.value)}
                        placeholder="Ask about campaign IOCs, containment SLAs, or SOC policies..."
                        className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-sky-500"
                      />
                      <button
                        type="submit"
                        disabled={isQuerying}
                        className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-sky-600 hover:bg-sky-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
                      >
                        {isQuerying ? (
                          <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                        ) : (
                          <Sparkles className="w-4 h-4" aria-hidden="true" />
                        )}
                        <span>{isQuerying ? 'Retrieving...' : 'Ask Knowledge Base'}</span>
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {SAMPLE_QA_CHIPS.map((chip) => (
                      <button
                        key={chip.label}
                        type="button"
                        onClick={() => {
                          setQuestion(chip.question);
                          void runGroundedQuery(chip.question);
                        }}
                        className={`px-2.5 py-1 text-xs rounded border transition-colors ${
                          chip.expectRefusal
                            ? 'bg-amber-500/10 border-amber-500/30 text-amber-200 hover:bg-amber-500/20'
                            : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-sky-500/50 hover:text-sky-200'
                        }`}
                      >
                        {chip.label}
                      </button>
                    ))}
                  </div>
                </form>

                {queryError && (
                  <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                    {queryError}
                  </div>
                )}

                {queryResult && (
                  <div
                    className={`rounded-lg border p-4 space-y-3 ${
                      queryResult.refused
                        ? 'bg-amber-500/10 border-amber-500/30'
                        : 'bg-slate-900/70 border-slate-800'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {queryResult.refused ? (
                          <ShieldAlert className="w-4 h-4 text-amber-400" aria-hidden="true" />
                        ) : (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400" aria-hidden="true" />
                        )}
                        <span
                          className={`text-xs font-semibold ${
                            queryResult.refused ? 'text-amber-300' : 'text-emerald-300'
                          }`}
                        >
                          {queryResult.refused
                            ? 'Refused — Insufficient Evidence in Knowledge Base'
                            : 'Grounded Answer from Retrieved Chunks'}
                        </span>
                      </div>

                      <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                        {queryResult.modelUsed} · {queryResult.latencyMs}ms ·{' '}
                        {queryResult.rerankMode}
                      </span>
                    </div>

                    <p className="text-sm text-slate-100 leading-relaxed whitespace-pre-line">
                      {queryResult.answer}
                    </p>

                    {queryResult.citations.length > 0 && (
                      <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-2">
                        <span className="text-[11px] font-medium text-slate-400">Citations:</span>
                        {queryResult.citations.map((cit) => (
                          <button
                            key={cit.chunkId}
                            type="button"
                            onClick={() => {
                              setInspectedChunk(null);
                              setSelectedRetrievedId(cit.chunkId);
                            }}
                            className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded text-sky-300 transition-colors"
                          >
                            <span>
                              {cit.documentName} · #{cit.chunkIndex}
                            </span>
                            <span className="text-slate-400">
                              ({(cit.rerankScore ?? cit.similarity).toFixed(3)})
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </section>

              {/* Indexed Documents & Chunk Browser */}
              <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-base font-semibold text-slate-100">
                    Indexed Advisories & Playbooks
                  </h3>
                  <span className="text-xs text-slate-400 font-mono tabular-nums">
                    {workspace.knowledgeDocs.length} docs · {totalChunks} chunks
                  </span>
                </div>

                {workspace.knowledgeDocs.length === 0 ? (
                  <div className="py-8 text-center space-y-2 border border-dashed border-slate-800 rounded-lg">
                    <FileText className="w-7 h-7 text-slate-500 mx-auto" aria-hidden="true" />
                    <p className="text-sm text-slate-300">Knowledge Base is empty</p>
                    <p className="text-xs text-slate-400 max-w-md mx-auto">
                      Click <strong className="text-slate-200">Seed with sample data</strong> or
                      upload <span className="font-mono">.pdf / .txt / .md</span> threat reports
                      above. Loaded documents automatically power the Multi-Agent Investigator&apos;s{' '}
                      <span className="font-mono">search_knowledge_base</span> tool.
                    </p>
                  </div>
                ) : (
                  <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg overflow-hidden">
                    {workspace.knowledgeDocs.map((doc) => {
                      const isExpanded = Boolean(expandedDocIds[doc.id]);
                      const hasVectors = doc.chunks.some((c) => c.embedding.length > 0);
                      const dims = doc.chunks.find((c) => c.embedding.length > 0)?.embedding.length;
                      return (
                        <div key={doc.id} className="bg-slate-900/40">
                          <div className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                            <div className="min-w-0 space-y-1">
                              <div className="flex items-center gap-2 min-w-0">
                                <FileText
                                  className="w-4 h-4 text-sky-400 shrink-0"
                                  aria-hidden="true"
                                />
                                <span className="text-sm font-medium text-slate-100 truncate">
                                  {doc.name}
                                </span>
                              </div>
                              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400 font-mono tabular-nums">
                                <span>{doc.charCount.toLocaleString()} chars</span>
                                <span>{doc.chunkCount} chunks</span>
                                {doc.chunkSize && <span>{doc.chunkSize}c window</span>}
                                <span
                                  className={
                                    hasVectors ? 'text-emerald-400' : 'text-amber-400'
                                  }
                                >
                                  {hasVectors ? `${dims}d vector` : 'lexical index'}
                                </span>
                              </div>
                            </div>

                            <div className="flex items-center gap-2 shrink-0">
                              <button
                                type="button"
                                onClick={() => toggleDocExpand(doc.id)}
                                aria-expanded={isExpanded}
                                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded transition-colors"
                              >
                                <span>{isExpanded ? 'Hide Chunks' : 'Inspect Chunks'}</span>
                                {isExpanded ? (
                                  <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                                ) : (
                                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => removeKnowledgeDoc(doc.id)}
                                aria-label={`Delete ${doc.name}`}
                                className="p-1.5 text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 rounded transition-colors"
                              >
                                <Trash2 className="w-4 h-4" aria-hidden="true" />
                              </button>
                            </div>
                          </div>

                          {isExpanded && (
                            <div className="px-3.5 pb-3.5 pt-2 border-t border-slate-800/80 space-y-2 bg-[#0B1120]/60">
                              {doc.chunks.map((chunk) => (
                                <div
                                  key={chunk.id}
                                  className="p-2.5 rounded border border-slate-800 bg-slate-900/70 flex items-start justify-between gap-3"
                                >
                                  <div className="min-w-0 space-y-1">
                                    <div className="text-[11px] font-mono text-sky-300">
                                      Chunk #{chunk.chunkIndex} · {chunk.text.length} chars
                                    </div>
                                    <p className="text-xs text-slate-300 line-clamp-2">
                                      {chunk.text}
                                    </p>
                                  </div>
                                  <button
                                    type="button"
                                    onClick={() => setInspectedChunk(chunk)}
                                    className="px-2 py-1 text-[11px] font-medium text-sky-300 hover:bg-sky-500/15 border border-sky-500/30 rounded shrink-0"
                                  >
                                    Inspect
                                  </button>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            </div>

            {/* Right Column: Side-Panel Chunk Inspector */}
            <aside
              aria-label="Side-Panel Chunk Inspector"
              className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4 xl:sticky xl:top-6"
            >
              <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">
                    Side-Panel Chunk Inspector
                  </h3>
                  <p className="text-xs text-slate-400">
                    {inspectedChunk
                      ? `Raw Document Chunk · ${inspectedChunk.documentName}`
                      : queryResult
                        ? `Top ${queryResult.retrievedChunks.length} Retrieved Chunks`
                        : 'Similarity, rerank deltas & full retrieved text'}
                  </p>
                </div>

                {inspectedChunk && queryResult && (
                  <button
                    type="button"
                    onClick={() => setInspectedChunk(null)}
                    className="px-2.5 py-1 text-xs font-medium text-sky-300 bg-sky-500/10 border border-sky-500/30 rounded"
                  >
                    Show Query Hits
                  </button>
                )}
              </div>

              {inspectedChunk ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-300">
                    <span className="text-sky-300">
                      {inspectedChunk.documentName} · Chunk #{inspectedChunk.chunkIndex}
                    </span>
                    <span className="text-slate-400">
                      {inspectedChunk.text.length} chars ·{' '}
                      {inspectedChunk.embedding.length > 0
                        ? `${inspectedChunk.embedding.length}d vector`
                        : 'no vector'}
                    </span>
                  </div>
                  <div className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 leading-relaxed whitespace-pre-wrap max-h-[520px] overflow-y-auto">
                    {inspectedChunk.text}
                  </div>
                </div>
              ) : queryResult && queryResult.retrievedChunks.length > 0 ? (
                <div className="space-y-3 max-h-[640px] overflow-y-auto pr-1">
                  {queryResult.retrievedChunks.map((chunk, idx) => {
                    const isFocused = selectedRetrievedId === chunk.chunkId;
                    const rankShift =
                      typeof chunk.rankBeforeRerank === 'number'
                        ? chunk.rankBeforeRerank - (idx + 1)
                        : 0;
                    return (
                      <div
                        key={chunk.chunkId}
                        className={`p-3.5 rounded-lg border space-y-2 transition-colors ${
                          isFocused
                            ? 'bg-sky-500/10 border-sky-500/40'
                            : 'bg-slate-900/70 border-slate-800'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="px-1.5 py-0.5 text-[11px] font-mono font-semibold bg-slate-800 border border-slate-700 rounded text-slate-100">
                              #{idx + 1}
                            </span>
                            <span className="text-xs font-mono text-sky-300 truncate">
                              {chunk.documentName} · Chunk #{chunk.chunkIndex}
                            </span>
                          </div>

                          <span
                            className={`px-1.5 py-0.5 text-[10px] font-mono rounded border ${
                              chunk.retrievalMethod === 'vector'
                                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                            }`}
                          >
                            {chunk.retrievalMethod === 'vector' ? 'Vector' : 'Lexical'}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums text-slate-400">
                          <span>Cosine Sim: {chunk.similarity.toFixed(3)}</span>
                          {typeof chunk.rerankScore === 'number' && (
                            <span className="text-emerald-300">
                              Rerank: {chunk.rerankScore.toFixed(3)}
                            </span>
                          )}
                          {rankShift !== 0 && (
                            <span
                              className={
                                rankShift > 0 ? 'text-emerald-400' : 'text-slate-400'
                              }
                            >
                              {rankShift > 0
                                ? `↑ moved #${chunk.rankBeforeRerank} -> #${idx + 1}`
                                : `↓ #${chunk.rankBeforeRerank} -> #${idx + 1}`}
                            </span>
                          )}
                        </div>

                        <p className="text-xs text-slate-200 leading-relaxed whitespace-pre-wrap">
                          {renderHighlightedText(chunk.text, lastSubmittedQuery)}
                        </p>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="py-12 text-center space-y-2 border border-dashed border-slate-800 rounded-lg">
                  <Search className="w-6 h-6 text-slate-500 mx-auto" aria-hidden="true" />
                  <p className="text-xs text-slate-300">No chunk selected yet</p>
                  <p className="text-xs text-slate-400 max-w-xs mx-auto">
                    Ask a question or click <strong className="text-slate-200">Inspect</strong> on
                    any document chunk to inspect cosine similarity, reranker scores, and full text.
                  </p>
                </div>
              )}
            </aside>
          </div>
        </>
      )}
    </div>
  );
}
