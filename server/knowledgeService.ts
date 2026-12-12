import {
  DEFAULT_EMBEDDING_MODEL,
  DEFAULT_REASONING_MODEL,
  embedTexts,
  formatCompactGeminiError,
  generateStructuredJson,
  getGeminiClient,
  isGeminiConfigured,
  ThinkingLevel,
  Type,
} from './geminiClient.ts';
import { extractPdfTextDeterministic } from './pdfExtractor.ts';
import {
  chunkDocumentText,
  computeRetrievalMetrics,
  evaluateRetrievalQuestionMatch,
  scoreLexicalRelevance,
  searchChunksWithHybridScore,
} from '../src/modules/knowledge/ragEngine.ts';
import type {
  KnowledgeChunk,
  KnowledgeDocument,
  RagBenchmarkQuestion,
  RagBenchmarkQuestionResult,
  RagConfigBenchmarkResult,
  RerankMode,
  RetrievedChunk,
} from '../src/types/sentinel.ts';

export interface IndexDocumentInput {
  id?: string;
  name: string;
  mimeType: string;
  text?: string;
  base64Pdf?: string;
}

const queryEmbeddingCache = new Map<string, number[]>();

function cacheQueryEmbedding(key: string, vec: number[]): void {
  if (queryEmbeddingCache.size >= 250) {
    const oldestKey = queryEmbeddingCache.keys().next().value;
    if (oldestKey) queryEmbeddingCache.delete(oldestKey);
  }
  queryEmbeddingCache.set(key, vec);
}

async function embedBatchedTexts(
  texts: string[],
  batchSize = 20,
): Promise<{ vectors: number[][]; usedEmbeddings: boolean; note?: string }> {
  if (texts.length === 0) {
    return { vectors: [], usedEmbeddings: true };
  }
  if (!isGeminiConfigured()) {
    return {
      vectors: texts.map(() => []),
      usedEmbeddings: false,
      note: 'GEMINI_API_KEY is not configured; indexed using lexical fallback.',
    };
  }

  const vectors: number[][] = [];
  try {
    for (let i = 0; i < texts.length; i += batchSize) {
      const slice = texts.slice(i, i + batchSize);
      const res = await embedTexts(slice, DEFAULT_EMBEDDING_MODEL, 20000);
      if (res.embeddings.length !== slice.length) {
        throw new Error('Embedding vector count mismatch.');
      }
      vectors.push(...res.embeddings);
    }
    return { vectors, usedEmbeddings: true };
  } catch (err) {
    return {
      vectors: texts.map(() => []),
      usedEmbeddings: false,
      note: `Embedding fallback to lexical search (${formatCompactGeminiError(err)})`,
    };
  }
}

async function extractTextFromPdfWithFallback(base64Pdf: string, fileName: string): Promise<string> {
  const cleanB64 = base64Pdf.replace(/^data:application\/pdf;base64,/i, '').trim();
  const buffer = Buffer.from(cleanB64, 'base64');
  const deterministic = extractPdfTextDeterministic(buffer);

  // If deterministic stream extraction found meaningful text, return immediately
  const alphaCount = (deterministic.match(/[a-zA-Z]{3,}/g) ?? []).length;
  if (alphaCount >= 10 && deterministic.length >= 60) {
    return deterministic;
  }

  // Fallback for scanned / object-stream PDFs using Gemini multimodal document understanding
  if (!isGeminiConfigured()) {
    return deterministic || `PDF file "${fileName}" contained no uncompressed text streams.`;
  }

  try {
    const ai = getGeminiClient();
    const response = await ai.models.generateContent({
      model: 'gemini-3.5-flash-lite',
      contents: {
        parts: [
          {
            inlineData: {
              mimeType: 'application/pdf',
              data: cleanB64,
            },
          },
          {
            text: 'Extract all readable security advisory text, tables, indicators, and headings from this PDF verbatim. Output plain text only.',
          },
        ],
      },
    });
    const extracted = (response.text ?? '').trim();
    return extracted || deterministic;
  } catch {
    return deterministic;
  }
}

export async function indexKnowledgeDocuments(params: {
  documents: IndexDocumentInput[];
  chunkSize?: number;
  overlap?: number;
}): Promise<{
  documents: KnowledgeDocument[];
  embeddingStatus: 'embedded' | 'lexical_fallback';
  note?: string;
}> {
  const chunkSize = Math.max(200, Math.min(2400, params.chunkSize ?? 800));
  const overlap = Math.max(0, Math.min(params.overlap ?? 100, Math.floor(chunkSize * 0.25)));
  const now = new Date().toISOString();

  const resolvedDocs: Array<{
    id: string;
    name: string;
    mimeType: string;
    text: string;
    pieces: string[];
  }> = [];

  for (const input of params.documents) {
    let text = (input.text ?? '').trim();
    if (!text && input.base64Pdf) {
      text = await extractTextFromPdfWithFallback(input.base64Pdf, input.name);
    }
    if (!text) continue;

    const id =
      input.id?.trim() ||
      `kb_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const pieces = chunkDocumentText(text, { chunkSize, overlap });
    resolvedDocs.push({
      id,
      name: input.name.trim() || 'Uploaded-Report.txt',
      mimeType: input.mimeType || 'text/plain',
      text,
      pieces,
    });
  }

  const allChunkTexts = resolvedDocs.flatMap((d) => d.pieces);
  const { vectors, usedEmbeddings, note } = await embedBatchedTexts(allChunkTexts);

  let vecCursor = 0;
  const indexedDocs: KnowledgeDocument[] = resolvedDocs.map((doc) => {
    const chunks: KnowledgeChunk[] = doc.pieces.map((piece, idx) => {
      const vec = vectors[vecCursor] ?? [];
      vecCursor += 1;
      return {
        id: `${doc.id}_chunk_${idx}`,
        documentId: doc.id,
        documentName: doc.name,
        chunkIndex: idx,
        text: piece,
        embedding: vec,
      };
    });

    return {
      id: doc.id,
      name: doc.name,
      mimeType: doc.mimeType,
      uploadedAt: now,
      charCount: doc.text.length,
      chunkCount: chunks.length,
      chunkSize,
      chunks,
    };
  });

  return {
    documents: indexedDocs,
    embeddingStatus: usedEmbeddings ? 'embedded' : 'lexical_fallback',
    note,
  };
}

async function getQueryEmbedding(query: string): Promise<number[] | undefined> {
  const key = query.trim();
  if (!key || !isGeminiConfigured()) return undefined;
  const cached = queryEmbeddingCache.get(key);
  if (cached) return cached;

  try {
    const res = await embedTexts([key], DEFAULT_EMBEDDING_MODEL, 12000);
    const vec = res.embeddings[0];
    if (vec && vec.length > 0) {
      cacheQueryEmbedding(key, vec);
      return vec;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

async function rerankWithGeminiLlm(
  query: string,
  candidates: RetrievedChunk[],
  topK: number,
  model: string,
): Promise<{ hits: RetrievedChunk[]; fallbackNote?: string }> {
  if (candidates.length <= 1) {
    return { hits: candidates.slice(0, topK) };
  }

  const prompt = `Score how directly each candidate excerpt answers the SOC analyst question below.
Score 0 = completely unrelated, 5 = partially related background, 10 = directly contains the requested IOC, rule, or answer.

Question: ${query}

Candidates:
${candidates
  .map(
    (c, idx) =>
      `[${idx}] ${c.documentName} (Chunk #${c.chunkIndex}): ${c.text.slice(0, 420)}`,
  )
  .join('\n\n')}`;

  const schema = {
    type: Type.OBJECT,
    properties: {
      scores: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            index: { type: Type.INTEGER },
            relevance: { type: Type.NUMBER, description: '0 to 10 relevance score' },
          },
          required: ['index', 'relevance'],
        },
      },
    },
    required: ['scores'],
  };

  try {
    const effectiveModel =
      model === 'gemini-4-hydrogen-deep' ? DEFAULT_REASONING_MODEL : model || 'gemini-3.5-flash-lite';
    const res = await generateStructuredJson<{
      scores: Array<{ index: number; relevance: number }>;
    }>({
      model: effectiveModel,
      systemInstruction:
        'You are a precision security-retrieval reranker. Output valid JSON scoring candidate chunk relevance from 0 to 10.',
      prompt,
      responseSchema: schema,
      thinkingLevel: effectiveModel.startsWith('gemini-4') ? ThinkingLevel.LOW : undefined,
      timeoutMs: 12000,
      maxRetries: 1,
    });

    const scoreMap = new Map<number, number>();
    for (const row of res.data.scores ?? []) {
      scoreMap.set(row.index, Math.max(0, Math.min(10, row.relevance)));
    }

    const rescored = candidates.map((c, idx) => {
      const llmRel = scoreMap.get(idx);
      const normalizedLlm = typeof llmRel === 'number' ? llmRel / 10 : c.similarity;
      const lexical = scoreLexicalRelevance(query, c.text, c.documentName);
      const blended = normalizedLlm * 0.65 + c.similarity * 0.25 + lexical * 0.1;
      return {
        ...c,
        rerankScore: Number(Math.min(1, blended).toFixed(4)),
      };
    });

    rescored.sort((a, b) => (b.rerankScore ?? b.similarity) - (a.rerankScore ?? a.similarity));
    return { hits: rescored.slice(0, topK) };
  } catch (err) {
    // Graceful fallback to deterministic score_hybrid reranking
    const fallback = candidates
      .map((c) => {
        const lex = scoreLexicalRelevance(query, c.text, c.documentName);
        return {
          ...c,
          rerankScore: Number(Math.min(1, c.similarity * 0.56 + lex * 0.44).toFixed(4)),
        };
      })
      .sort((a, b) => (b.rerankScore ?? b.similarity) - (a.rerankScore ?? a.similarity))
      .slice(0, topK);
    return {
      hits: fallback,
      fallbackNote: `LLM reranker fell back to score-based hybrid (${formatCompactGeminiError(err)})`,
    };
  }
}

export async function searchKnowledgeBaseWithRag(params: {
  query: string;
  docs: KnowledgeDocument[];
  topK?: number;
  rerankMode?: RerankMode;
  model?: string;
}): Promise<RetrievedChunk[]> {
  const { query, docs, topK = 4, rerankMode = 'score_hybrid', model = 'gemini-3.5-flash-lite' } =
    params;
  if (!query.trim() || docs.length === 0) return [];

  const anyVectors = docs.some((d) => d.chunks.some((c) => c.embedding.length > 0));
  const queryEmbedding = anyVectors ? await getQueryEmbedding(query) : undefined;

  if (rerankMode === 'llm_gemini') {
    const candidatePool = searchChunksWithHybridScore({
      query,
      queryEmbedding,
      docs,
      topK: Math.max(8, topK * 2),
      rerankMode: 'none',
    });
    if (candidatePool.length === 0) {
      return searchChunksWithHybridScore({
        query,
        docs,
        topK,
        rerankMode: 'score_hybrid',
      });
    }
    const reranked = await rerankWithGeminiLlm(query, candidatePool, topK, model);
    return reranked.hits;
  }

  return searchChunksWithHybridScore({
    query,
    queryEmbedding,
    docs,
    topK,
    rerankMode,
  });
}

export async function answerGroundedQuestion(params: {
  question: string;
  docs: KnowledgeDocument[];
  topK?: number;
  rerankMode?: RerankMode;
  model?: string;
}): Promise<{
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
}> {
  const startedAt = Date.now();
  const {
    question,
    docs,
    topK = 4,
    rerankMode = 'score_hybrid',
    model = 'gemini-3.5-flash-lite',
  } = params;

  if (docs.length === 0) {
    return {
      answer:
        'Knowledge Base is currently empty. Seed sample threat reports or upload a .PDF, .TXT, or .MD file before querying.',
      grounded: false,
      refused: true,
      citations: [],
      retrievedChunks: [],
      latencyMs: Date.now() - startedAt,
      modelUsed: model,
      rerankMode,
    };
  }

  const hits = await searchKnowledgeBaseWithRag({
    query: question,
    docs,
    topK,
    rerankMode,
    model,
  });

  const bestLexical = hits.reduce(
    (max, h) => Math.max(max, scoreLexicalRelevance(question, h.text, h.documentName)),
    0,
  );
  const bestScore = hits[0] ? (hits[0].rerankScore ?? hits[0].similarity) : 0;

  // Strict pre-generation refusal if no retrieved chunk has meaningful lexical or vector signal
  if (hits.length === 0 || (bestLexical < 0.14 && bestScore < 0.48)) {
    return {
      answer:
        'Insufficient evidence in Knowledge Base: none of the indexed security advisories or playbooks contain information supporting an answer to this question.',
      grounded: false,
      refused: true,
      citations: [],
      retrievedChunks: hits,
      latencyMs: Math.max(1, Date.now() - startedAt),
      modelUsed: model,
      rerankMode,
    };
  }

  const contextBlock = hits
    .map(
      (c, idx) =>
        `<chunk index="${idx + 1}" id="${c.chunkId}" doc="${c.documentName}" chunkNumber="${c.chunkIndex}">
${c.text}
</chunk>`,
    )
    .join('\n\n');

  const prompt = `Analyst Question: ${question}

Retrieved Knowledge Base Chunks:
${contextBlock}

Instructions:
- Answer ONLY using facts explicitly stated inside the <chunk> tags above.
- Cite sources inline using [DocumentName · Chunk #N].
- If the retrieved chunks do NOT contain enough facts to answer the question, set answeredFromContext=false and explain clearly that the Knowledge Base lacks evidence.`;

  const schema = {
    type: Type.OBJECT,
    properties: {
      answeredFromContext: {
        type: Type.BOOLEAN,
        description: 'True only if the retrieved chunks explicitly contain the facts to answer.',
      },
      answer: {
        type: Type.STRING,
        description:
          'Strictly grounded answer citing [DocumentName · Chunk #N], or clear refusal explanation when answeredFromContext is false.',
      },
      usedChunkIds: {
        type: Type.ARRAY,
        items: { type: Type.STRING },
        description: 'Exact chunk id attributes cited in the answer.',
      },
    },
    required: ['answeredFromContext', 'answer', 'usedChunkIds'],
  };

  const primaryModel =
    model === 'gemini-4-hydrogen-deep' ? DEFAULT_REASONING_MODEL : model || 'gemini-3.5-flash-lite';
  let usedModel = primaryModel;

  try {
    let llmRes;
    try {
      llmRes = await generateStructuredJson<{
        answeredFromContext: boolean;
        answer: string;
        usedChunkIds: string[];
      }>({
        model: primaryModel,
        systemInstruction:
          'You are SentinelAI Strictly Grounded Knowledge Assistant. NEVER use outside world knowledge or invent IOCs, SLAs, domains, or policies. Refuse any question unsupported by the provided chunks.',
        prompt,
        responseSchema: schema,
        thinkingLevel: primaryModel.startsWith('gemini-4') ? ThinkingLevel.LOW : undefined,
        timeoutMs: 16000,
        maxRetries: 1,
      });
    } catch (primaryErr) {
      if (primaryModel === 'gemini-3.5-flash-lite') throw primaryErr;
      usedModel = 'gemini-3.5-flash-lite';
      llmRes = await generateStructuredJson<{
        answeredFromContext: boolean;
        answer: string;
        usedChunkIds: string[];
      }>({
        model: 'gemini-3.5-flash-lite',
        systemInstruction:
          'You are SentinelAI Strictly Grounded Knowledge Assistant. NEVER use outside world knowledge. Refuse unsupported questions.',
        prompt,
        responseSchema: schema,
        timeoutMs: 16000,
        maxRetries: 1,
      });
    }

    const { answeredFromContext, answer, usedChunkIds } = llmRes.data;
    if (!answeredFromContext) {
      return {
        answer:
          answer.trim() ||
          'Insufficient evidence in Knowledge Base: the retrieved chunks do not contain the requested information.',
        grounded: false,
        refused: true,
        citations: [],
        retrievedChunks: hits,
        latencyMs: Math.max(1, Date.now() - startedAt),
        modelUsed: usedModel,
        rerankMode,
      };
    }

    const usedSet = new Set(usedChunkIds ?? []);
    const citedChunks =
      usedSet.size > 0 ? hits.filter((h) => usedSet.has(h.chunkId)) : hits.slice(0, 2);

    return {
      answer: answer.trim(),
      grounded: true,
      refused: false,
      citations: citedChunks.map((c) => ({
        chunkId: c.chunkId,
        documentName: c.documentName,
        chunkIndex: c.chunkIndex,
        similarity: c.similarity,
        rerankScore: c.rerankScore,
      })),
      retrievedChunks: hits,
      latencyMs: Math.max(1, Date.now() - startedAt),
      modelUsed: usedModel,
      rerankMode,
    };
  } catch (err) {
    // Graceful deterministic extractive summary fallback if LLM rate-limited
    const top = hits[0];
    return {
      answer: `[Extractive Fallback — ${formatCompactGeminiError(err)}] Closest excerpt from [${top.documentName} · Chunk #${top.chunkIndex}]: ${top.text.slice(0, 320)}`,
      grounded: true,
      refused: false,
      citations: [
        {
          chunkId: top.chunkId,
          documentName: top.documentName,
          chunkIndex: top.chunkIndex,
          similarity: top.similarity,
          rerankScore: top.rerankScore,
        },
      ],
      retrievedChunks: hits,
      latencyMs: Math.max(1, Date.now() - startedAt),
      modelUsed: `${usedModel} (extractive fallback)`,
      rerankMode,
    };
  }
}

export async function runRagQualityBenchmark(params: {
  rawDocuments: Array<{ id: string; name: string; mimeType: string; content: string }>;
  questions: RagBenchmarkQuestion[];
  chunkSizes?: number[];
  rerankMode?: Exclude<RerankMode, 'none'>;
  model?: string;
}): Promise<{
  results: RagConfigBenchmarkResult[];
  embeddingActive: boolean;
  note?: string;
}> {
  const chunkSizes =
    params.chunkSizes && params.chunkSizes.length > 0 ? params.chunkSizes : [400, 800, 1200];
  const activeRerankMode = params.rerankMode ?? 'score_hybrid';
  const model = params.model ?? 'gemini-3.5-flash-lite';

  // Embed benchmark questions once in one batched call
  const questionTexts = params.questions.map((q) => q.question);
  const qEmbedRes = await embedBatchedTexts(questionTexts, 20);
  let embeddingActive = qEmbedRes.usedEmbeddings;
  let note = qEmbedRes.note;

  const results: RagConfigBenchmarkResult[] = [];

  for (const chunkSize of chunkSizes) {
    // Build chunked corpus for this chunkSize
    const overlap = Math.min(100, Math.floor(chunkSize * 0.25));
    const chunkedDocsMeta = params.rawDocuments.map((doc) => {
      const pieces = chunkDocumentText(doc.content, { chunkSize, overlap });
      return { doc, pieces };
    });

    const flatTexts = chunkedDocsMeta.flatMap((d) => d.pieces);
    let flatVectors: number[][] = flatTexts.map(() => []);
    if (embeddingActive) {
      const corpusEmbed = await embedBatchedTexts(flatTexts, 24);
      if (corpusEmbed.usedEmbeddings) {
        flatVectors = corpusEmbed.vectors;
      } else {
        embeddingActive = false;
        note = corpusEmbed.note ?? note;
      }
    }

    let cursor = 0;
    const docsForSize: KnowledgeDocument[] = chunkedDocsMeta.map(({ doc, pieces }) => {
      const chunks: KnowledgeChunk[] = pieces.map((text, idx) => {
        const embedding = flatVectors[cursor] ?? [];
        cursor += 1;
        return {
          id: `${doc.id}_cs${chunkSize}_c${idx}`,
          documentId: doc.id,
          documentName: doc.name,
          chunkIndex: idx,
          text,
          embedding,
        };
      });
      return {
        id: doc.id,
        name: doc.name,
        mimeType: doc.mimeType,
        uploadedAt: new Date().toISOString(),
        charCount: doc.content.length,
        chunkCount: chunks.length,
        chunkSize,
        chunks,
      };
    });

    const totalChunks = docsForSize.reduce((acc, d) => acc + d.chunkCount, 0);
    const configsForSize: Array<{ rerankMode: RerankMode; reranked: boolean }> = [
      { rerankMode: 'none', reranked: false },
      { rerankMode: activeRerankMode, reranked: true },
    ];

    for (const cfg of configsForSize) {
      const perQuestion: RagBenchmarkQuestionResult[] = [];
      let totalLatencyMs = 0;

      for (let qi = 0; qi < params.questions.length; qi += 1) {
        const q = params.questions[qi];
        const qVec = embeddingActive ? qEmbedRes.vectors[qi] : undefined;
        const qStart = Date.now();

        let hits: RetrievedChunk[];
        if (cfg.rerankMode === 'llm_gemini') {
          const pool = searchChunksWithHybridScore({
            query: q.question,
            queryEmbedding: qVec,
            docs: docsForSize,
            topK: 8,
            rerankMode: 'none',
          });
          const llmRes = await rerankWithGeminiLlm(q.question, pool, 5, model);
          if (llmRes.fallbackNote && !note) {
            note = llmRes.fallbackNote;
          }
          hits = llmRes.hits;
        } else {
          hits = searchChunksWithHybridScore({
            query: q.question,
            queryEmbedding: qVec,
            docs: docsForSize,
            topK: 5,
            rerankMode: cfg.rerankMode,
          });
        }

        const qLatency = Math.max(1, Date.now() - qStart);
        totalLatencyMs += qLatency;

        const match = evaluateRetrievalQuestionMatch(
          hits,
          q.expectedDocName,
          q.expectedKeywords,
        );
        const topHit = hits[0];

        perQuestion.push({
          questionId: q.id,
          question: q.question,
          expectedDocName: q.expectedDocName,
          hitRank: match.hitRank,
          hitAt1: match.hitAt1,
          hitAt3: match.hitAt3,
          hitAt5: match.hitAt5,
          reciprocalRank: match.reciprocalRank,
          topRetrievedDoc: topHit ? topHit.documentName : null,
          topRetrievedChunkIndex: topHit ? topHit.chunkIndex : null,
          topSimilarity: topHit ? (topHit.rerankScore ?? topHit.similarity) : 0,
        });
      }

      const agg = computeRetrievalMetrics(perQuestion);
      results.push({
        id: `rag_${chunkSize}_${cfg.rerankMode}`,
        chunkSize,
        rerankMode: cfg.rerankMode,
        reranked: cfg.reranked,
        totalChunks,
        questionCount: params.questions.length,
        hitRateAt1: agg.hitRateAt1,
        hitRateAt3: agg.hitRateAt3,
        hitRateAt5: agg.hitRateAt5,
        mrr: agg.mrr,
        avgLatencyMs: Number((totalLatencyMs / Math.max(1, params.questions.length)).toFixed(1)),
        perQuestion,
      });
    }
  }

  return {
    results,
    embeddingActive,
    note,
  };
}
