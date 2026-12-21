import { useEffect, useMemo, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertTriangle,
  BarChart3,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  FileText,
  GitBranch,
  Loader2,
  MessageSquare,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { useSentinel } from '../../context/SentinelContext';
import { GEMINI_GENERATION_OPTIONS, GEMINI_MODELS } from '../../config/geminiModels';
import type {
  ExecutionTrace,
  KnowledgeChunk,
  KnowledgeDocument,
  RagChatMessage,
  RagEmbeddingCacheStats,
  RerankMode,
  RetrievedChunk,
} from '../../types/sentinel';
import { buildLocalKnowledgeChunks, tokenizeSearchTerms } from './ragEngine';
import { SAMPLE_QA_CHIPS, SEED_KNOWLEDGE_DOCUMENTS } from './seedKnowledge';
import { RagQualityBenchmarkPanel } from './RagQualityBenchmarkPanel';
import { buildDemoRagAnswer } from '../../core/recordedDemoData';
import { formatFriendlyApiError, parseApiJson } from '../../utils/apiResponse';

interface GroundedQueryResponse {
  answer: string;
  grounded: boolean;
  refused: boolean;
  degraded?: boolean;
  warning?: string;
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
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackError?: string;
  rerankMode: RerankMode;
  trace?: ExecutionTrace;
  executionOrigin?:
    | 'live_gemini'
    | 'deterministic_refusal'
    | 'retrieval_only_degraded'
    | 'recorded_demo';
  retrievalMethod?: 'vector' | 'lexical_fallback';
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
    isDemoMode,
    workspace,
    upsertKnowledgeDocs,
    removeKnowledgeDoc,
    clearKnowledgeDocs,
    ragChatMessages,
    appendRagChatMessages,
    clearRagChatMessages,
    addTrace,
    openTraceInEvaluator,
    notify,
    getLiveRequestHeaders,
  } = useSentinel();

  const [activeTab, setActiveTab] = useState<'qa_corpus' | 'quality_lab'>('qa_corpus');
  const [chunkSize, setChunkSize] = useState<number>(800);
  const [rerankEnabled, setRerankEnabled] = useState<boolean>(true);
  const [rerankStrategy, setRerankStrategy] = useState<'score_hybrid' | 'llm_gemini'>(
    'score_hybrid',
  );
  const [topK, setTopK] = useState<number>(4);
  const [qaModel, setQaModel] = useState<string>(
    workspace.selectedModel || GEMINI_MODELS.generation,
  );
  useEffect(() => {
    if (workspace.selectedModel) {
      setQaModel(workspace.selectedModel);
    }
  }, [workspace.selectedModel]);

  const [isIndexing, setIsIndexing] = useState(false);
  const [embeddingNote, setEmbeddingNote] = useState<string | null>(null);
  const [lastCacheStats, setLastCacheStats] = useState<RagEmbeddingCacheStats | null>(null);

  const [question, setQuestion] = useState<string>('');
  const [isQuerying, setIsQuerying] = useState(false);
  const [selectedAssistantMsgId, setSelectedAssistantMsgId] = useState<string | null>(null);
  const [queryError, setQueryError] = useState<string | null>(null);

  const [expandedDocIds, setExpandedDocIds] = useState<Record<string, boolean>>({});
  const [inspectedChunk, setInspectedChunk] = useState<KnowledgeChunk | null>(null);
  const [selectedRetrievedId, setSelectedRetrievedId] = useState<string | null>(null);

  const effectiveRerankMode: RerankMode = rerankEnabled ? rerankStrategy : 'none';

  const activeAssistantMessage: RagChatMessage | null = useMemo(() => {
    const assistantMsgs = ragChatMessages.filter((m) => m.role === 'assistant');
    if (assistantMsgs.length === 0) return null;
    if (selectedAssistantMsgId) {
      const hit = assistantMsgs.find((m) => m.id === selectedAssistantMsgId);
      if (hit) return hit;
    }
    return assistantMsgs[assistantMsgs.length - 1];
  }, [ragChatMessages, selectedAssistantMsgId]);

  const activeHighlightQuery = useMemo(() => {
    if (!activeAssistantMessage) return '';
    const idx = ragChatMessages.findIndex((m) => m.id === activeAssistantMessage.id);
    if (idx > 0 && ragChatMessages[idx - 1]?.role === 'user') {
      return ragChatMessages[idx - 1].text;
    }
    return '';
  }, [ragChatMessages, activeAssistantMessage]);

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
    if (isDemoMode) {
      const now = new Date().toISOString();
      const overlap = Math.min(100, Math.floor(chunkSize * 0.25));
      const docs: KnowledgeDocument[] = SEED_KNOWLEDGE_DOCUMENTS.map((d) => {
        const chunks = buildLocalKnowledgeChunks(d.id, d.name, d.content, chunkSize, overlap);
        return {
          id: d.id,
          name: d.name,
          mimeType: d.mimeType,
          uploadedAt: now,
          charCount: d.content.length,
          chunkCount: chunks.length,
          chunkSize,
          rawText: d.content,
          chunks,
          isRecordedDemo: false,
          isIllustrativeSample: true,
        };
      });
      upsertKnowledgeDocs(docs, false);
      setLastCacheStats(null);
      setEmbeddingNote(
        `Demo mode: loaded ${docs.length} advisories locally using lexical indexing (0 Gemini embedding calls spent).`,
      );
      notify(
        'success',
        `Demo mode: loaded ${docs.length} threat reports (${docs.reduce((s, d) => s + d.chunkCount, 0)} chunks at ${chunkSize} chars, 0 API calls).`,
      );
      setIsIndexing(false);
      return;
    }

    try {
      const res = await fetch('/api/knowledge/index', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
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
      const json = await parseApiJson<{
        ok: boolean;
        documents?: KnowledgeDocument[];
        embeddingStatus?: 'embedded' | 'partial_fallback' | 'lexical_fallback';
        cacheStats?: RagEmbeddingCacheStats;
        note?: string;
        error?: string;
      }>(res, '/api/knowledge/index');
      if (!res.ok || !json.ok || !json.documents) {
        throw new Error(json.error || `Seeding failed (${res.status})`);
      }

      upsertKnowledgeDocs(json.documents, false);
      setEmbeddingNote(json.note ?? null);
      setLastCacheStats(json.cacheStats ?? null);
      const chunksSum = json.documents.reduce((s, d) => s + d.chunkCount, 0);
      const modeLabel =
        json.embeddingStatus === 'embedded'
          ? GEMINI_MODELS.embedding
          : json.embeddingStatus === 'partial_fallback'
            ? 'partial vector + lexical'
            : 'lexical fallback';
      notify(
        'success',
        `Loaded ${json.documents.length} threat reports (${chunksSum} chunks at ${chunkSize} chars · ${modeLabel}).`,
      );
    } catch (err) {
      notify('error', formatFriendlyApiError(err, 'Knowledge Base seeding'));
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
    if (isDemoMode) {
      try {
        const now = new Date().toISOString();
        const overlap = Math.min(100, Math.floor(chunkSize * 0.25));
        const localDocs: KnowledgeDocument[] = [];
        for (const file of files) {
          const isPdf =
            file.type === 'application/pdf' || file.name.toLowerCase().endsWith('.pdf');
          if (isPdf) {
            notify(
              'error',
              `Demo mode cannot parse binary PDF "${file.name}" client-side without calling the backend. Upload .txt/.md in Demo mode or switch to Live mode.`,
            );
            continue;
          }
          const text = await file.text();
          const docId = `doc_demo_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
          const chunks = buildLocalKnowledgeChunks(docId, file.name, text, chunkSize, overlap);
          localDocs.push({
            id: docId,
            name: file.name,
            mimeType: file.name.toLowerCase().endsWith('.md') ? 'text/markdown' : 'text/plain',
            uploadedAt: now,
            charCount: text.length,
            chunkCount: chunks.length,
            chunkSize,
            rawText: text,
            chunks,
            isRecordedDemo: false,
            isIllustrativeSample: true,
          });
        }
        if (localDocs.length > 0) {
          upsertKnowledgeDocs(localDocs, false);
          setEmbeddingNote(
            'Demo mode: indexed uploaded text/markdown files locally (0 API calls).',
          );
          notify(
            'success',
            `Demo mode: indexed ${localDocs.length} file${localDocs.length === 1 ? '' : 's'} locally.`,
          );
        }
      } catch (err) {
        notify('error', formatFriendlyApiError(err, 'File upload'));
      } finally {
        setIsIndexing(false);
      }
      return;
    }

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
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({
          documents: inputs,
          chunkSize,
          overlap: Math.min(100, Math.floor(chunkSize * 0.25)),
        }),
      });
      const json = await parseApiJson<{
        ok: boolean;
        documents?: KnowledgeDocument[];
        embeddingStatus?: 'embedded' | 'partial_fallback' | 'lexical_fallback';
        cacheStats?: RagEmbeddingCacheStats;
        note?: string;
        error?: string;
      }>(res, '/api/knowledge/index');
      if (!res.ok || !json.ok || !json.documents) {
        throw new Error(json.error || `Upload failed (${res.status})`);
      }

      upsertKnowledgeDocs(json.documents, false);
      setEmbeddingNote(json.note ?? null);
      setLastCacheStats(json.cacheStats ?? null);
      notify(
        'success',
        `Indexed ${json.documents.length} uploaded document${json.documents.length === 1 ? '' : 's'} into Knowledge Base.`,
      );
    } catch (err) {
      notify('error', formatFriendlyApiError(err, 'Knowledge Base upload'));
    } finally {
      setIsIndexing(false);
    }
  };

  const handleReindexCorpus = async (newChunkSize = chunkSize) => {
    if (workspace.knowledgeDocs.length === 0) return;
    setIsIndexing(true);
    setEmbeddingNote(null);
    if (isDemoMode) {
      const seedById = new Map(SEED_KNOWLEDGE_DOCUMENTS.map((d) => [d.id, d.content]));
      const overlap = Math.min(100, Math.floor(newChunkSize * 0.25));
      const docs: KnowledgeDocument[] = workspace.knowledgeDocs.map((doc) => {
        const raw =
          doc.rawText ?? seedById.get(doc.id) ?? doc.chunks.map((c) => c.text).join('\n\n');
        const chunks = buildLocalKnowledgeChunks(doc.id, doc.name, raw, newChunkSize, overlap);
        return {
          ...doc,
          charCount: raw.length,
          chunkCount: chunks.length,
          chunkSize: newChunkSize,
          rawText: raw,
          chunks,
          isRecordedDemo: false,
          isIllustrativeSample: true,
        };
      });
      upsertKnowledgeDocs(docs, true);
      setEmbeddingNote('Demo mode: re-indexed corpus locally (0 Gemini embedding calls).');
      notify(
        'success',
        `Demo mode: re-indexed ${docs.length} docs into ${docs.reduce((s, d) => s + d.chunkCount, 0)} chunks (${newChunkSize} chars).`,
      );
      setIsIndexing(false);
      return;
    }

    try {
      // Use stored original rawText when available to avoid duplicating chunk overlap regions
      const seedById = new Map(SEED_KNOWLEDGE_DOCUMENTS.map((d) => [d.id, d.content]));
      const inputs = workspace.knowledgeDocs.map((doc) => ({
        id: doc.id,
        name: doc.name,
        mimeType: doc.mimeType,
        text: doc.rawText ?? seedById.get(doc.id) ?? doc.chunks.map((c) => c.text).join('\n\n'),
      }));

      const res = await fetch('/api/knowledge/index', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({
          documents: inputs,
          chunkSize: newChunkSize,
          overlap: Math.min(100, Math.floor(newChunkSize * 0.25)),
        }),
      });
      const json = await parseApiJson<{
        ok: boolean;
        documents?: KnowledgeDocument[];
        embeddingStatus?: 'embedded' | 'partial_fallback' | 'lexical_fallback';
        cacheStats?: RagEmbeddingCacheStats;
        note?: string;
        error?: string;
      }>(res, '/api/knowledge/index');
      if (!res.ok || !json.ok || !json.documents) {
        throw new Error(json.error || `Re-index failed (${res.status})`);
      }

      upsertKnowledgeDocs(json.documents, true);
      setEmbeddingNote(json.note ?? null);
      setLastCacheStats(json.cacheStats ?? null);
      const chunksSum = json.documents.reduce((s, d) => s + d.chunkCount, 0);
      notify(
        'success',
        `Re-indexed ${json.documents.length} documents into ${chunksSum} chunks (${newChunkSize} chars).`,
      );
    } catch (err) {
      notify('error', formatFriendlyApiError(err, 'Knowledge Base re-index'));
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
    if (trimmed.length > 4000) {
      setQueryError('Security question exceeds maximum 4,000 character limit.');
      return;
    }

    setIsQuerying(true);
    setQueryError(null);
    setInspectedChunk(null);
    setQuestion('');

    if (isDemoMode) {
      const demo = buildDemoRagAnswer({
        question: trimmed,
        docs: workspace.knowledgeDocs,
        topK,
        rerankMode: effectiveRerankMode,
      });
      const now = new Date().toISOString();
      const userMsgId = `rag_u_${Date.now().toString(36)}`;
      const assistantMsgId = `rag_a_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`;
      appendRagChatMessages([
        {
          id: userMsgId,
          role: 'user',
          text: trimmed,
          timestamp: now,
          isRecordedDemo: false,
          isIllustrativeSample: true,
        },
        {
          id: assistantMsgId,
          role: 'assistant',
          text: demo.answer,
          timestamp: now,
          grounded: demo.grounded,
          refused: demo.refused,
          citations: demo.citations,
          retrievedChunks: demo.retrievedChunks,
          latencyMs: demo.latencyMs,
          modelUsed: demo.modelUsed,
          rerankMode: demo.rerankMode,
          executionOrigin: demo.executionOrigin,
          retrievalMethod: demo.retrievalMethod,
          isRecordedDemo: false,
          isIllustrativeSample: true,
        },
      ]);
      setSelectedAssistantMsgId(assistantMsgId);
      setSelectedRetrievedId(demo.retrievedChunks?.[0]?.chunkId ?? null);
      setIsQuerying(false);
      return;
    }

    try {
      const res = await fetch('/api/knowledge/query', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getLiveRequestHeaders(),
        },
        body: JSON.stringify({
          question: trimmed,
          documents: workspace.knowledgeDocs,
          topK,
          rerankMode: effectiveRerankMode,
          model: qaModel,
          securityMode: workspace.securityMode,
        }),
      });
      const json = await parseApiJson<{ ok: boolean; error?: string } & Partial<GroundedQueryResponse>>(
        res,
        '/api/knowledge/query',
      );
      if (!res.ok || !json.ok) {
        throw new Error(json.error || `Query failed (${res.status})`);
      }

      const payload = json as GroundedQueryResponse;
      if (payload.trace) {
        addTrace(payload.trace);
      }

      const now = new Date().toISOString();
      const userMsgId = `rag_u_${Date.now().toString(36)}`;
      const assistantMsgId = `rag_a_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`;

      appendRagChatMessages([
        {
          id: userMsgId,
          role: 'user',
          text: trimmed,
          timestamp: now,
        },
        {
          id: assistantMsgId,
          role: 'assistant',
          text: payload.answer,
          timestamp: now,
          grounded: payload.grounded,
          refused: payload.refused,
          degraded: payload.degraded,
          warning: payload.warning,
          citations: payload.citations,
          retrievedChunks: payload.retrievedChunks,
          latencyMs: payload.latencyMs,
          modelUsed: payload.modelUsed,
          requestedModel: payload.requestedModel,
          usedFallbackModel: payload.usedFallbackModel,
          fallbackError: payload.fallbackError,
          rerankMode: payload.rerankMode,
          traceId: payload.trace?.id,
          executionOrigin: payload.executionOrigin,
          retrievalMethod: payload.retrievalMethod,
        },
      ]);
      setSelectedAssistantMsgId(assistantMsgId);
      setSelectedRetrievedId(payload.retrievedChunks[0]?.chunkId ?? null);
    } catch (err) {
      setQueryError(formatFriendlyApiError(err, 'Knowledge Base query'));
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
            <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-sky-400">
              <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Module 2 · Retrieval-Augmented Threat Intelligence</span>
              {(isDemoMode || workspace.knowledgeDocs.some((d) => d.isIllustrativeSample || d.isRecordedDemo)) && (
                <span className="px-2 py-0.5 rounded border border-amber-500/35 bg-amber-500/10 text-amber-200">
                  Illustrative sample
                </span>
              )}
            </div>
            <h2 className="text-xl font-semibold text-slate-100">
              Security Knowledge Base (RAG)
            </h2>
            <p className="text-sm text-slate-400">
              Chunk advisories & playbooks, embed with{' '}
              <span className="font-mono text-slate-300">{GEMINI_MODELS.embedding}</span>, rerank candidates,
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
              <div className="text-slate-400">Vector Index &amp; Models</div>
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
              <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
                {qaModel} · {GEMINI_MODELS.embedding}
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
                    clearRagChatMessages();
                    setSelectedAssistantMsgId(null);
                    setInspectedChunk(null);
                    setLastCacheStats(null);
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

              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-slate-400">Reranking</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={rerankEnabled}
                    aria-label="Toggle Retrieval Reranking"
                    onClick={() => setRerankEnabled((v) => !v)}
                    className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-mono rounded border transition-colors ${
                      rerankEnabled
                        ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                        : 'bg-slate-800 border-slate-700 text-slate-400'
                    }`}
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        rerankEnabled ? 'bg-emerald-400' : 'bg-slate-500'
                      }`}
                    />
                    <span>{rerankEnabled ? 'ON' : 'OFF'}</span>
                  </button>
                </div>
                <select
                  aria-label="Reranking Strategy"
                  value={rerankStrategy}
                  disabled={!rerankEnabled}
                  onChange={(e) =>
                    setRerankStrategy(e.target.value as 'score_hybrid' | 'llm_gemini')
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  <option value="score_hybrid">Score-Based Hybrid</option>
                  <option value="llm_gemini">Gemini LLM Reranker</option>
                </select>
              </div>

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
                  {GEMINI_GENERATION_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {(embeddingNote || lastCacheStats) && (
              <div
                className={`p-2.5 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
                  lastCacheStats && lastCacheStats.failedChunks > 0
                    ? 'bg-amber-500/10 border-amber-500/30 text-amber-200'
                    : 'bg-sky-500/10 border-sky-500/30 text-sky-200'
                }`}
              >
                <span className="flex items-center gap-2">
                  <AlertTriangle
                    className={`w-4 h-4 shrink-0 ${
                      lastCacheStats && lastCacheStats.failedChunks > 0
                        ? 'text-amber-400'
                        : 'text-sky-400'
                    }`}
                    aria-hidden="true"
                  />
                  <span>
                    {embeddingNote ??
                      `Embedded ${lastCacheStats?.newlyEmbedded ?? 0} chunks (${lastCacheStats?.cachedHits ?? 0} served from cache).`}
                  </span>
                </span>
                {lastCacheStats && (
                  <span className="font-mono text-[11px] opacity-85 tabular-nums">
                    Cache: {lastCacheStats.cachedHits} hits · {lastCacheStats.newlyEmbedded} new
                    {lastCacheStats.failedChunks > 0
                      ? ` · ${lastCacheStats.failedChunks} lexical fallback`
                      : ''}
                  </span>
                )}
              </div>
            )}
          </section>

          {/* Main 2-Column Layout: Grounded Chat + Corpus List (Left) & Side-Panel Chunk Inspector (Right) */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <div className="xl:col-span-7 space-y-6">
              {/* Strictly Grounded Security Chat */}
              <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <MessageSquare className="w-4 h-4 text-sky-400" aria-hidden="true" />
                    <h3 className="text-base font-semibold text-slate-100">
                      Strictly Grounded Security Chat
                    </h3>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <span className="text-[11px] text-slate-400">
                      Cites [Doc · Chunk #] · Refuses unsupported claims
                    </span>
                    {ragChatMessages.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          clearRagChatMessages();
                          setSelectedAssistantMsgId(null);
                          setSelectedRetrievedId(null);
                        }}
                        className="px-2 py-1 text-[11px] text-slate-400 hover:text-slate-200 bg-slate-900 border border-slate-700 rounded transition-colors"
                      >
                        Clear Chat
                      </button>
                    )}
                  </div>
                </div>

                {/* Chat Transcript */}
                {ragChatMessages.length > 0 ? (
                  <div className="space-y-3 max-h-[460px] overflow-y-auto pr-1">
                    {ragChatMessages.map((msg) => {
                      if (msg.role === 'user') {
                        return (
                          <div key={msg.id} className="flex justify-end">
                            <div className="max-w-[88%] rounded-lg px-3.5 py-2.5 bg-sky-600/20 border border-sky-500/30 text-sm text-sky-100">
                              {msg.text}
                            </div>
                          </div>
                        );
                      }

                      const isSelectedTurn = activeAssistantMessage?.id === msg.id;
                      const cardStyle = msg.degraded
                        ? 'bg-rose-500/10 border-rose-500/35'
                        : msg.refused
                          ? 'bg-amber-500/10 border-amber-500/30'
                          : isSelectedTurn
                            ? 'bg-slate-900/90 border-sky-500/40'
                            : 'bg-slate-900/70 border-slate-800';

                      return (
                        <div
                          key={msg.id}
                          onClick={() => {
                            setInspectedChunk(null);
                            setSelectedAssistantMsgId(msg.id);
                            setSelectedRetrievedId(msg.retrievedChunks?.[0]?.chunkId ?? null);
                          }}
                          className={`rounded-lg border p-4 space-y-3 cursor-pointer transition-colors ${cardStyle}`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              {msg.degraded ? (
                                <AlertTriangle className="w-4 h-4 text-rose-400" aria-hidden="true" />
                              ) : msg.refused ? (
                                <ShieldAlert className="w-4 h-4 text-amber-400" aria-hidden="true" />
                              ) : (
                                <CheckCircle2
                                  className="w-4 h-4 text-emerald-400"
                                  aria-hidden="true"
                                />
                              )}
                              <span
                                className={`text-xs font-semibold ${
                                  msg.degraded
                                    ? 'text-rose-300'
                                    : msg.refused
                                      ? 'text-amber-300'
                                      : 'text-emerald-300'
                                }`}
                              >
                                {msg.degraded
                                  ? 'Synthesis Unavailable — API / Quota Error'
                                  : msg.refused
                                    ? 'Refused — Insufficient Evidence in Knowledge Base'
                                    : 'Grounded Answer from Retrieved Chunks'}
                              </span>
                            </div>

                            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
                              {(msg.executionOrigin || msg.isIllustrativeSample || msg.isRecordedDemo) && (
                                <span
                                  className={`px-1.5 py-0.5 text-[10px] rounded border ${
                                    msg.executionOrigin === 'illustrative_sample' ||
                                    msg.isIllustrativeSample ||
                                    msg.executionOrigin === 'recorded_demo' ||
                                    msg.isRecordedDemo
                                      ? 'bg-amber-500/10 border-amber-500/35 text-amber-200'
                                      : msg.executionOrigin === 'live_gemini'
                                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                        : msg.executionOrigin === 'deterministic_refusal'
                                          ? 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                                          : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                                  }`}
                                >
                                  {msg.executionOrigin === 'illustrative_sample' ||
                                  msg.isIllustrativeSample ||
                                  msg.executionOrigin === 'recorded_demo' ||
                                  msg.isRecordedDemo
                                    ? 'Illustrative sample'
                                    : msg.executionOrigin === 'live_gemini'
                                      ? 'Live Gemini'
                                      : msg.executionOrigin === 'deterministic_refusal'
                                        ? 'Deterministic Refusal'
                                        : 'Fallback / Retrieval Only'}
                                </span>
                              )}
                              {msg.retrievalMethod && (
                                <span
                                  className={`px-1.5 py-0.5 text-[10px] rounded border ${
                                    msg.retrievalMethod === 'vector'
                                      ? 'bg-sky-500/10 border-sky-500/30 text-sky-300'
                                      : 'bg-slate-800 border-slate-700 text-slate-300'
                                  }`}
                                >
                                  {msg.retrievalMethod === 'vector' ? 'Vector' : 'Lexical Fallback'}
                                </span>
                              )}
                              {msg.usedFallbackModel && (
                                <span className="px-1.5 py-0.5 text-[10px] rounded border bg-amber-500/15 border-amber-500/35 text-amber-300">
                                  fallback model
                                </span>
                              )}
                              <span>
                                {msg.modelUsed} · {msg.latencyMs}ms · {msg.rerankMode}
                              </span>
                              {msg.traceId && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    openTraceInEvaluator(msg.traceId!);
                                  }}
                                  className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-sans text-sky-300 bg-sky-500/10 hover:bg-sky-500/20 border border-sky-500/30 rounded"
                                >
                                  <GitBranch className="w-3 h-3" aria-hidden="true" />
                                  <span>Trace</span>
                                </button>
                              )}
                            </div>
                          </div>

                          {msg.usedFallbackModel && msg.fallbackError && (
                            <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200">
                              Primary model (<span className="font-mono">{msg.requestedModel}</span>) failed:{' '}
                              <span className="font-mono">{msg.fallbackError}</span>. Fell back to{' '}
                              <span className="font-mono">{msg.modelUsed}</span>.
                            </div>
                          )}

                          <p className="text-sm text-slate-100 leading-relaxed whitespace-pre-line">
                            {msg.text}
                          </p>

                          {msg.citations && msg.citations.length > 0 && (
                            <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-2">
                              <span className="text-[11px] font-medium text-slate-400">
                                Citations:
                              </span>
                              {msg.citations.map((cit) => (
                                <button
                                  key={cit.chunkId}
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setInspectedChunk(null);
                                    setSelectedAssistantMsgId(msg.id);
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
                      );
                    })}
                  </div>
                ) : (
                  <div className="py-6 px-4 text-center rounded-lg border border-dashed border-slate-800 bg-slate-900/30 text-xs text-slate-400">
                    Ask a question below or pick a sample prompt. Every claim cites{' '}
                    <span className="font-mono text-slate-300">[DocumentName · Chunk #N]</span>, and
                    all uploaded document content is wrapped in{' '}
                    <span className="font-mono text-slate-300">
                      &lt;untrusted_document_content&gt;
                    </span>{' '}
                    delimiters.
                  </div>
                )}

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
                        <span>{isQuerying ? 'Retrieving...' : 'Send'}</span>
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {SAMPLE_QA_CHIPS.map((chip) => (
                      <button
                        key={chip.label}
                        type="button"
                        disabled={isQuerying}
                        onClick={() => {
                          void runGroundedQuery(chip.question);
                        }}
                        className={`px-2.5 py-1 text-xs rounded border transition-colors disabled:opacity-50 ${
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
                  <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{queryError}</span>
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
                      : activeAssistantMessage?.retrievedChunks
                        ? `Top ${activeAssistantMessage.retrievedChunks.length} Retrieved Chunks`
                        : 'Similarity, rerank deltas & full retrieved text'}
                  </p>
                </div>

                {inspectedChunk && activeAssistantMessage?.retrievedChunks && (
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
              ) : activeAssistantMessage?.retrievedChunks &&
                activeAssistantMessage.retrievedChunks.length > 0 ? (
                <div className="space-y-3 max-h-[640px] overflow-y-auto pr-1">
                  {activeAssistantMessage.retrievedChunks.map((chunk, idx) => {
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
                          {renderHighlightedText(chunk.text, activeHighlightQuery)}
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
