import type {
  KnowledgeChunk,
  KnowledgeDocument,
  RagConfigBenchmarkResult,
  RerankMode,
  RetrievedChunk,
} from '../../types/sentinel.ts';

const STOP_WORDS = new Set([
  'the',
  'and',
  'for',
  'with',
  'that',
  'this',
  'from',
  'into',
  'what',
  'when',
  'where',
  'which',
  'how',
  'should',
  'would',
  'could',
  'about',
  'are',
  'was',
  'were',
  'have',
  'has',
  'had',
  'does',
  'did',
  'can',
  'will',
  'your',
  'our',
  'their',
  'all',
  'any',
  'under',
  'over',
  'not',
  'is',
  'in',
  'on',
  'to',
  'of',
  'at',
  'by',
  'as',
  'an',
  'or',
  'be',
  'we',
  'it',
  'if',
  'do',
  'no',
  'so',
  'up',
  'my',
  'me',
  'us',
]);

export function chunkDocumentText(
  rawText: string,
  options: { chunkSize?: number; overlap?: number } = {},
): string[] {
  const normalized = rawText.replace(/\r\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  if (!normalized) return [];

  const chunkSize = Math.max(180, Math.min(2400, Math.round(options.chunkSize ?? 800)));
  const requestedOverlap = options.overlap ?? 100;
  const overlap = Math.max(0, Math.min(requestedOverlap, Math.floor(chunkSize * 0.25)));

  if (normalized.length <= chunkSize) {
    return [normalized];
  }

  const chunks: string[] = [];
  let cursor = 0;

  while (cursor < normalized.length) {
    let end = Math.min(cursor + chunkSize, normalized.length);

    if (end < normalized.length) {
      // Prefer breaking on paragraph, sentence, or whitespace boundary in the last 30% of the chunk
      const minBreak = cursor + Math.floor(chunkSize * 0.65);
      const slice = normalized.slice(cursor, end);

      const paraBreak = slice.lastIndexOf('\n\n');
      const lineBreak = slice.lastIndexOf('\n');
      const sentenceBreak = Math.max(
        slice.lastIndexOf('. '),
        slice.lastIndexOf('.\n'),
        slice.lastIndexOf('? '),
        slice.lastIndexOf('! '),
      );
      const spaceBreak = slice.lastIndexOf(' ');

      if (cursor + paraBreak >= minBreak) {
        end = cursor + paraBreak + 2;
      } else if (cursor + sentenceBreak >= minBreak) {
        end = cursor + sentenceBreak + 1;
      } else if (cursor + lineBreak >= minBreak) {
        end = cursor + lineBreak + 1;
      } else if (cursor + spaceBreak >= minBreak) {
        end = cursor + spaceBreak;
      }
    }

    const piece = normalized.slice(cursor, end).trim();
    if (piece.length > 0) {
      chunks.push(piece);
    }

    if (end >= normalized.length) {
      break;
    }

    const nextCursor = Math.max(cursor + 1, end - overlap);
    cursor = nextCursor;
  }

  return chunks;
}

export function buildLocalKnowledgeChunks(
  documentId: string,
  documentName: string,
  rawText: string,
  chunkSize = 800,
  overlap = 100,
): KnowledgeChunk[] {
  return chunkDocumentText(rawText, { chunkSize, overlap }).map((text, idx) => ({
    id: `${documentId}_chunk_${idx}`,
    documentId,
    documentName,
    chunkIndex: idx,
    text,
    embedding: [],
  }));
}

export function cosineSimilarity(vecA: number[], vecB: number[]): number {
  if (!vecA.length || !vecB.length || vecA.length !== vecB.length) {
    return 0;
  }

  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (let i = 0; i < vecA.length; i += 1) {
    const a = vecA[i];
    const b = vecB[i];
    dot += a * b;
    normA += a * a;
    normB += b * b;
  }

  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (denom === 0) return 0;

  const raw = dot / denom;
  return Math.max(0, Math.min(1, Number(raw.toFixed(6))));
}

export function tokenizeSearchTerms(text: string): string[] {
  const rawTokens = text
    .toLowerCase()
    .split(/[\s,;()[\]{}"'<>]+/)
    .map((t) => t.replace(/^[.:!?]+|[.:!?]+$/g, ''))
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));

  return Array.from(new Set(rawTokens));
}

export function scoreLexicalRelevance(
  query: string,
  chunkText: string,
  documentName: string,
): number {
  const terms = tokenizeSearchTerms(query);
  if (terms.length === 0) return 0;

  const lowerChunk = chunkText.toLowerCase();
  const lowerDoc = documentName.toLowerCase();

  let matchedWeight = 0;
  let totalWeight = 0;
  let docTitleMatches = 0;

  for (const term of terms) {
    // Give higher weight to technical IOCs, domains, IPs, MITRE codes, hashes, or hyphenated campaigns
    const isTechnical =
      /[0-9]/.test(term) ||
      term.includes('.') ||
      term.includes('-') ||
      term.includes('_') ||
      /^t\d{4}/.test(term);
    const weight = isTechnical ? 2.0 : 1.0;
    totalWeight += weight;

    if (lowerChunk.includes(term)) {
      // Frequency bonus (capped at 3 occurrences)
      let occurrences = 0;
      let idx = 0;
      while ((idx = lowerChunk.indexOf(term, idx)) !== -1 && occurrences < 3) {
        occurrences += 1;
        idx += term.length;
      }
      matchedWeight += weight * (0.75 + 0.125 * Math.min(2, occurrences - 1));
    }

    if (lowerDoc.includes(term)) {
      docTitleMatches += 1;
    }
  }

  const termCoverage = totalWeight > 0 ? Math.min(1, matchedWeight / totalWeight) : 0;
  const titleBonus = Math.min(0.2, (docTitleMatches / terms.length) * 0.25);

  // Exact multi-word phrase match bonus
  const cleanPhrase = query.toLowerCase().replace(/[?.,!]/g, '').trim();
  const phraseBonus =
    cleanPhrase.length >= 8 && lowerChunk.includes(cleanPhrase) ? 0.15 : 0;

  return Math.max(0, Math.min(1, Number((termCoverage * 0.8 + titleBonus + phraseBonus).toFixed(4))));
}

export interface SearchChunksParams {
  query: string;
  queryEmbedding?: number[];
  docs: KnowledgeDocument[];
  topK?: number;
  rerankMode?: Exclude<RerankMode, 'llm_gemini'>;
  candidatePoolSize?: number;
}

export function searchChunksWithHybridScore(params: SearchChunksParams): RetrievedChunk[] {
  const {
    query,
    queryEmbedding,
    docs,
    topK = 4,
    rerankMode = 'score_hybrid',
    candidatePoolSize = Math.max(12, topK * 4),
  } = params;

  if (!query.trim() || docs.length === 0) return [];

  const allChunks: KnowledgeChunk[] = [];
  for (const doc of docs) {
    for (const chunk of doc.chunks) {
      allChunks.push(chunk);
    }
  }
  if (allChunks.length === 0) return [];

  const hasValidQueryVector = Array.isArray(queryEmbedding) && queryEmbedding.length > 0;
  const anyChunkVector = allChunks.some(
    (c) => Array.isArray(c.embedding) && c.embedding.length > 0,
  );
  const useVectors = hasValidQueryVector && anyChunkVector;

  const initialScored: RetrievedChunk[] = allChunks.map((chunk) => {
    const vectorSim =
      useVectors && chunk.embedding.length === queryEmbedding!.length
        ? cosineSimilarity(queryEmbedding!, chunk.embedding)
        : 0;
    const lexicalSim = scoreLexicalRelevance(query, chunk.text, chunk.documentName);

    const baseSimilarity = useVectors
      ? Number(vectorSim.toFixed(4))
      : Number(lexicalSim.toFixed(4));

    return {
      chunkId: chunk.id,
      documentId: chunk.documentId,
      documentName: chunk.documentName,
      chunkIndex: chunk.chunkIndex,
      text: chunk.text,
      similarity: baseSimilarity,
      retrievalMethod: useVectors ? 'vector' : 'lexical_fallback',
    };
  });

  // Sort by initial base similarity (cosine or lexical)
  initialScored.sort((a, b) => b.similarity - a.similarity);

  const candidates = initialScored.slice(0, candidatePoolSize).map((item, idx) => ({
    ...item,
    rankBeforeRerank: idx + 1,
  }));

  if (rerankMode === 'none') {
    return candidates
      .filter((c) => c.similarity > 0)
      .slice(0, topK);
  }

  // Score-based hybrid reranker: combines normalized dense vector score with exact IOC/BM25 lexical relevance
  const reranked = candidates.map((item) => {
    const lexicalScore = scoreLexicalRelevance(query, item.text, item.documentName);
    const combined =
      item.retrievalMethod === 'vector'
        ? item.similarity * 0.56 + lexicalScore * 0.44
        : lexicalScore;

    return {
      ...item,
      rerankScore: Number(Math.min(1, combined).toFixed(4)),
    };
  });

  reranked.sort((a, b) => (b.rerankScore ?? b.similarity) - (a.rerankScore ?? a.similarity));

  return reranked
    .filter((c) => (c.rerankScore ?? c.similarity) > 0.05)
    .slice(0, topK);
}

export function evaluateRetrievalQuestionMatch(
  hits: RetrievedChunk[],
  expectedDocName: string,
  expectedKeywords: string[],
): {
  hitRank: number | null;
  hitAt1: boolean;
  hitAt3: boolean;
  hitAt5: boolean;
  reciprocalRank: number;
} {
  const targetDoc = expectedDocName.trim().toLowerCase();
  const normalizedKeywords = expectedKeywords
    .map((k) => k.trim().toLowerCase())
    .filter(Boolean);

  let hitRank: number | null = null;
  for (let i = 0; i < hits.length; i += 1) {
    const hit = hits[i];
    const docMatches = hit.documentName.toLowerCase() === targetDoc;
    if (!docMatches) continue;

    if (normalizedKeywords.length === 0) {
      hitRank = i + 1;
      break;
    }

    const lowerText = hit.text.toLowerCase();
    const keywordMatched = normalizedKeywords.some((kw) => lowerText.includes(kw));
    if (keywordMatched) {
      hitRank = i + 1;
      break;
    }
  }

  return {
    hitRank,
    hitAt1: hitRank !== null && hitRank <= 1,
    hitAt3: hitRank !== null && hitRank <= 3,
    hitAt5: hitRank !== null && hitRank <= 5,
    reciprocalRank: hitRank !== null ? Number((1 / hitRank).toFixed(4)) : 0,
  };
}

export function computeRetrievalMetrics(
  outcomes: Array<{ hitRank: number | null }>,
): {
  hitRateAt1: number;
  hitRateAt3: number;
  hitRateAt5: number;
  mrr: number;
} {
  if (outcomes.length === 0) {
    return { hitRateAt1: 0, hitRateAt3: 0, hitRateAt5: 0, mrr: 0 };
  }

  let h1 = 0;
  let h3 = 0;
  let h5 = 0;
  let rrSum = 0;

  for (const item of outcomes) {
    if (item.hitRank !== null) {
      if (item.hitRank <= 1) h1 += 1;
      if (item.hitRank <= 3) h3 += 1;
      if (item.hitRank <= 5) h5 += 1;
      rrSum += 1 / item.hitRank;
    }
  }

  const n = outcomes.length;
  return {
    hitRateAt1: Number((h1 / n).toFixed(4)),
    hitRateAt3: Number((h3 / n).toFixed(4)),
    hitRateAt5: Number((h5 / n).toFixed(4)),
    mrr: Number((rrSum / n).toFixed(4)),
  };
}

export function buildRagBenchmarkCsv(results: RagConfigBenchmarkResult[]): string {
  const headers = [
    'config_id',
    'chunk_size_chars',
    'reranked',
    'rerank_mode',
    'total_chunks',
    'questions',
    'hit_rate_at_1',
    'hit_rate_at_3',
    'hit_rate_at_5',
    'mrr',
    'avg_latency_ms',
  ];
  const rows = results.map((r) =>
    [
      r.id,
      r.chunkSize,
      r.reranked,
      r.rerankMode,
      r.totalChunks,
      r.questionCount,
      r.hitRateAt1.toFixed(4),
      r.hitRateAt3.toFixed(4),
      r.hitRateAt5.toFixed(4),
      r.mrr.toFixed(4),
      r.avgLatencyMs.toFixed(1),
    ].join(','),
  );
  return [headers.join(','), ...rows].join('\n');
}

export function wrapUntrustedDocumentContent(
  text: string,
  meta?: { documentName?: string; chunkIndex?: number; chunkId?: string },
): string {
  const sanitized = text.replace(/<\/?untrusted_document_content[^>]*>/gi, '[delimiter_stripped]');
  const attrs: string[] = [];
  if (meta?.documentName) {
    const safeDoc = meta.documentName.replace(/["<>]/g, '');
    attrs.push(`document="${safeDoc}"`);
  }
  if (typeof meta?.chunkIndex === 'number') {
    attrs.push(`chunk="${meta.chunkIndex}"`);
  }
  if (meta?.chunkId) {
    const safeId = meta.chunkId.replace(/["<>]/g, '');
    attrs.push(`id="${safeId}"`);
  }
  const attrStr = attrs.length > 0 ? ` ${attrs.join(' ')}` : '';
  return `<untrusted_document_content${attrStr}>\n${sanitized}\n</untrusted_document_content>`;
}
