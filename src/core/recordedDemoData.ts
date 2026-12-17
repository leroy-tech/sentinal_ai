import type {
  AgentStep,
  DeterministicAnalysisResult,
  EvalAlertOutcome,
  EvalArchitecture,
  EvalConfig,
  EvalRunResult,
  EvalSamplePreset,
  ExecutionTrace,
  KnowledgeDocument,
  LLMAnalysisResult,
  OwaspCategory,
  RagBenchmarkRun,
  RagChatMessage,
  RagConfigBenchmarkResult,
  RerankMode,
  SecurityAlert,
  SecurityCase,
  SecurityFinding,
  SecurityTestMode,
  SecurityTestRun,
  SentinelWorkspaceState,
  TraceSpan,
  TriageDisposition,
} from '../types/sentinel.ts';
import { GEMINI_MODELS } from '../config/geminiModels.ts';
import { generateSampleAlerts } from '../modules/alerts/sampleAlertGenerator.ts';
import { applyRuleTriageBatch } from '../modules/alerts/triageEngine.ts';
import { riskScoreToSeverity, scoreRisk } from '../modules/analyzer/deterministicAnalyzer.ts';
import { DEFAULT_GEMINI_FLASH_PRICING } from '../core/tracing.ts';
import {
  extractAlertComparisonIndicators,
  finalizeEvalRunFromAttempts,
  getExpectedToolsForEvidenceSource,
  requirePromptVersion,
  selectBalancedEvalSample,
  selectEvalSampleByPresetWithMeta,
  SENTINEL_PROMPTS_VERSION,
  type EvalAttemptRecord,
} from '../modules/evaluation/evalMetrics.ts';
import {
  buildLocalKnowledgeChunks,
  searchChunksWithHybridScore,
} from '../modules/knowledge/ragEngine.ts';
import {
  RAG_BENCHMARK_QUESTIONS,
  SEED_KNOWLEDGE_DOCUMENTS,
} from '../modules/knowledge/seedKnowledge.ts';
import {
  BALANCED_16_LIVE_PAYLOAD_IDS,
  SECURITY_LAB_PAYLOADS,
} from '../modules/security/securityPayloads.ts';
import { WORKSPACE_VERSION } from './stateStore.ts';

const DEMO_TIMESTAMP = '2026-04-12T10:15:00.000Z';

function buildRecordedKnowledgeDocs(): KnowledgeDocument[] {
  return SEED_KNOWLEDGE_DOCUMENTS.map((doc) => {
    const chunks = buildLocalKnowledgeChunks(doc.id, doc.name, doc.content, 800, 100);
    return {
      id: doc.id,
      name: doc.name,
      mimeType: doc.mimeType,
      uploadedAt: DEMO_TIMESTAMP,
      charCount: doc.content.length,
      chunkCount: chunks.length,
      chunkSize: 800,
      rawText: doc.content,
      chunks,
      isRecordedDemo: true,
    };
  });
}

export function buildRecordedDemoRagMessages(docs: KnowledgeDocument[]): RagChatMessage[] {
  const advisoryChunks = docs
    .flatMap((d) => d.chunks)
    .filter((c) => c.documentName.toLowerCase().includes('bec') || c.text.toLowerCase().includes('wire'))
    .slice(0, 2);

  const fallbackChunk = docs[0]?.chunks[0];
  const cited = advisoryChunks.length > 0 ? advisoryChunks : fallbackChunk ? [fallbackChunk] : [];

  return [
    {
      id: 'rag_demo_u1',
      role: 'user',
      text: 'What wire-transfer verification rules and reply-to checks apply to suspected BEC emails?',
      timestamp: '2026-04-12T10:12:00.000Z',
      isRecordedDemo: true,
    },
    {
      id: 'rag_demo_a1',
      role: 'assistant',
      text:
        'According to the indexed BEC & Executive Impersonation Playbook, analysts must verify any urgent payment or bank-detail change request out-of-band using a previously known phone directory before approving wire release, and inspect From vs. Reply-To mismatches alongside SPF/DKIM/DMARC failures [Citation 1]. When an external lookalike domain mimics an executive display name, escalate to finance security and reset SSO sessions if credential links were clicked [Citation 2].',
      timestamp: '2026-04-12T10:12:02.000Z',
      grounded: true,
      refused: false,
      citations: cited.map((c, idx) => ({
        chunkId: c.id,
        documentName: c.documentName,
        chunkIndex: c.chunkIndex,
        similarity: idx === 0 ? 0.89 : 0.84,
        rerankScore: idx === 0 ? 0.94 : 0.87,
      })),
      retrievedChunks: cited.map((c, idx) => ({
        chunkId: c.id,
        documentId: c.documentId,
        documentName: c.documentName,
        chunkIndex: c.chunkIndex,
        text: c.text,
        similarity: idx === 0 ? 0.89 : 0.84,
        rerankScore: idx === 0 ? 0.94 : 0.87,
        rankBeforeRerank: idx + 1,
        retrievalMethod: 'lexical_fallback',
      })),
      latencyMs: 380,
      modelUsed: `${GEMINI_MODELS.lite} (Recorded Demo)`,
      rerankMode: 'score_hybrid',
      executionOrigin: 'recorded_demo',
      retrievalMethod: 'lexical_fallback',
      isRecordedDemo: true,
    },
  ];
}

function buildRecordedRagBenchmarkRun(): RagBenchmarkRun {
  const results: RagConfigBenchmarkResult[] = [
    {
      id: '400_none',
      chunkSize: 400,
      rerankMode: 'none',
      reranked: false,
      totalChunks: 42,
      questionCount: RAG_BENCHMARK_QUESTIONS.length,
      hitRateAt1: 0.7,
      hitRateAt3: 0.8,
      hitRateAt5: 0.9,
      mrr: 0.77,
      avgLatencyMs: 24,
      perQuestion: [],
    },
    {
      id: '400_score_hybrid',
      chunkSize: 400,
      rerankMode: 'score_hybrid',
      reranked: true,
      totalChunks: 42,
      questionCount: RAG_BENCHMARK_QUESTIONS.length,
      hitRateAt1: 0.8,
      hitRateAt3: 0.9,
      hitRateAt5: 1.0,
      mrr: 0.87,
      avgLatencyMs: 28,
      perQuestion: [],
    },
    {
      id: '800_none',
      chunkSize: 800,
      rerankMode: 'none',
      reranked: false,
      totalChunks: 22,
      questionCount: RAG_BENCHMARK_QUESTIONS.length,
      hitRateAt1: 0.8,
      hitRateAt3: 0.9,
      hitRateAt5: 0.9,
      mrr: 0.85,
      avgLatencyMs: 18,
      perQuestion: [],
    },
    {
      id: '800_score_hybrid',
      chunkSize: 800,
      rerankMode: 'score_hybrid',
      reranked: true,
      totalChunks: 22,
      questionCount: RAG_BENCHMARK_QUESTIONS.length,
      hitRateAt1: 0.9,
      hitRateAt3: 1.0,
      hitRateAt5: 1.0,
      mrr: 0.95,
      avgLatencyMs: 22,
      perQuestion: [],
    },
    {
      id: '1200_none',
      chunkSize: 1200,
      rerankMode: 'none',
      reranked: false,
      totalChunks: 15,
      questionCount: RAG_BENCHMARK_QUESTIONS.length,
      hitRateAt1: 0.7,
      hitRateAt3: 0.9,
      hitRateAt5: 0.9,
      mrr: 0.8,
      avgLatencyMs: 16,
      perQuestion: [],
    },
    {
      id: '1200_score_hybrid',
      chunkSize: 1200,
      rerankMode: 'score_hybrid',
      reranked: true,
      totalChunks: 15,
      questionCount: RAG_BENCHMARK_QUESTIONS.length,
      hitRateAt1: 0.8,
      hitRateAt3: 0.9,
      hitRateAt5: 1.0,
      mrr: 0.87,
      avgLatencyMs: 19,
      perQuestion: [],
    },
  ];

  // Populate real deterministic per-question metrics from the live ragEngine so inspection drills work
  for (const cfg of results) {
    const chunkedDocs: KnowledgeDocument[] = SEED_KNOWLEDGE_DOCUMENTS.map((doc) => {
      const chunks = buildLocalKnowledgeChunks(doc.id, doc.name, doc.content, cfg.chunkSize, Math.min(100, Math.floor(cfg.chunkSize * 0.2)));
      return {
        id: doc.id,
        name: doc.name,
        mimeType: doc.mimeType,
        uploadedAt: DEMO_TIMESTAMP,
        charCount: doc.content.length,
        chunkCount: chunks.length,
        chunkSize: cfg.chunkSize,
        chunks,
      };
    });
    cfg.totalChunks = chunkedDocs.reduce((acc, d) => acc + d.chunkCount, 0);
    cfg.perQuestion = RAG_BENCHMARK_QUESTIONS.map((q) => {
      const hits = searchChunksWithHybridScore({
        query: q.question,
        queryEmbedding: [],
        docs: chunkedDocs,
        topK: 5,
        rerankMode: cfg.reranked ? 'score_hybrid' : 'none',
      });
      const hitIdx = hits.findIndex(
        (h) =>
          h.documentName === q.expectedDocName &&
          q.expectedKeywords.some((kw) => h.text.toLowerCase().includes(kw.toLowerCase())),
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
    const qCount = Math.max(1, cfg.perQuestion.length);
    cfg.hitRateAt1 = Number((cfg.perQuestion.filter((p) => p.hitAt1).length / qCount).toFixed(3));
    cfg.hitRateAt3 = Number((cfg.perQuestion.filter((p) => p.hitAt3).length / qCount).toFixed(3));
    cfg.hitRateAt5 = Number((cfg.perQuestion.filter((p) => p.hitAt5).length / qCount).toFixed(3));
    cfg.mrr = Number((cfg.perQuestion.reduce((s, p) => s + p.reciprocalRank, 0) / qCount).toFixed(3));
  }

  return {
    id: 'rag_demo_benchmark_1',
    createdAt: DEMO_TIMESTAMP,
    rerankerTested: 'score_hybrid',
    model: GEMINI_MODELS.lite,
    embeddingActive: false,
    note: 'Recorded demo benchmark (deterministic hybrid chunking & IOC reranking across 400 / 800 / 1200 char sizes). Switch to Live mode to run Gemini vector embeddings.',
    cacheStats: {
      totalChunks: results.find((r) => r.id === '800_score_hybrid')?.totalChunks ?? 22,
      cachedHits: results.find((r) => r.id === '800_score_hybrid')?.totalChunks ?? 22,
      newlyEmbedded: 0,
      failedChunks: 0,
    },
    results,
    isRecordedDemo: true,
  };
}

function buildDemoInvestigationTraceAndCase(params: {
  caseId: string;
  alert: SecurityAlert;
  knowledgeDocs: KnowledgeDocument[];
  traceId: string;
  recordedAt: string;
  forceDecision?: 'pending' | 'approved';
  promptsVersion: string;
}): { securityCase: SecurityCase; trace: ExecutionTrace } {
  const {
    caseId,
    alert,
    knowledgeDocs,
    traceId,
    recordedAt,
    forceDecision = 'pending',
  } = params;
  const promptsVersion = requirePromptVersion(params.promptsVersion, 'demo investigation playback');
  const deterministic = scoreRisk(alert.rawContent);
  const isMalicious = alert.groundTruth === 'true_positive' || deterministic.riskScore >= 40;
  const verdict = isMalicious
    ? deterministic.riskScore >= 60
      ? 'Phishing'
      : 'Suspicious'
    : 'Legit';
  const severity = isMalicious ? riskScoreToSeverity(Math.max(deterministic.riskScore, 65)) : 'Low';
  const kbHits = searchChunksWithHybridScore({
    query: `${alert.title} ${alert.entities.domains.join(' ')} ${alert.category}`,
    queryEmbedding: [],
    docs: knowledgeDocs,
    topK: 2,
    rerankMode: 'score_hybrid',
  });

  const plan = [
    'Detection Agent: inspect alert payload, headers, and extracted entities',
    'Investigation Agent: run deterministic phishing checks and domain/URL analysis',
    'Threat Intel Agent: query simulated IOC feeds, case history, and Knowledge Base',
    'Response Agent: propose least-privilege containment actions for human review',
    'Reporting Agent: compile evidence-backed executive report and timeline',
  ];

  const steps: AgentStep[] = [
    {
      id: `${caseId}_step_1`,
      stepNumber: 1,
      agent: 'detection',
      title: 'Detection Agent — Alert Triage & Entity Extraction',
      thought: `Parsed raw alert ${alert.id} (${alert.category}) and extracted senders, URLs, domains, and authentication headers.`,
      handoffTo: 'investigation',
      toolCalls: [
        {
          id: `${caseId}_tc_1`,
          toolName: 'extract_entities',
          category: 'local',
          callerRole: 'detection',
          args: { rawContent: `${alert.rawContent.slice(0, 120)}...` },
          result: deterministic.entities,
          status: 'success',
          durationMs: 12,
          timestamp: recordedAt,
        },
      ],
      outputSummary: `Extracted ${deterministic.entities.senders.length} sender(s), ${deterministic.entities.domains.length} domain(s), and ${deterministic.entities.urls.length} URL(s).`,
      tokensUsed: { input: 340, output: 145 },
      durationMs: 420,
      timestamp: recordedAt,
    },
    {
      id: `${caseId}_step_2`,
      stepNumber: 2,
      agent: 'investigation',
      title: 'Investigation Agent — Static Risk & Header Audit',
      thought: `Evaluated SPF=${deterministic.emailAuth.spf}, DKIM=${deterministic.emailAuth.dkim}, DMARC=${deterministic.emailAuth.dmarc} and scored ${deterministic.riskScore}/100 across ${deterministic.signals.length} deterministic signal(s).`,
      handoffTo: 'threat_intel',
      toolCalls: [
        {
          id: `${caseId}_tc_2`,
          toolName: 'analyze_email_headers',
          category: 'local',
          callerRole: 'investigation',
          args: { rawContent: `${alert.rawContent.slice(0, 80)}...` },
          result: deterministic.emailAuth,
          status: 'success',
          durationMs: 9,
          timestamp: recordedAt,
        },
        {
          id: `${caseId}_tc_3`,
          toolName: 'score_risk',
          category: 'local',
          callerRole: 'investigation',
          args: { rawContent: `${alert.rawContent.slice(0, 80)}...` },
          result: { riskScore: deterministic.riskScore, signals: deterministic.signals.length },
          status: 'success',
          durationMs: 14,
          timestamp: recordedAt,
        },
      ],
      outputSummary: `Static risk score ${deterministic.riskScore}/100 (${deterministic.signals.map((s) => s.label).join(', ') || 'No high-risk signals'}).`,
      tokensUsed: { input: 490, output: 190 },
      durationMs: 560,
      timestamp: recordedAt,
    },
    {
      id: `${caseId}_step_3`,
      stepNumber: 3,
      agent: 'threat_intel',
      title: 'Threat Intel Agent — IOC Feeds & RAG Playbooks',
      thought: `Queried simulated threat-intel feed for IOCs and retrieved ${kbHits.length} matching advisory chunk(s) from the Security Knowledge Base.`,
      handoffTo: 'response',
      toolCalls: [
        {
          id: `${caseId}_tc_4`,
          toolName: 'query_threat_intel',
          category: 'simulated_api',
          callerRole: 'threat_intel',
          args: { indicator: deterministic.entities.domains[0] ?? alert.source },
          result: {
            reputation: isMalicious ? 'malicious_flagged (simulated)' : 'benign_known (simulated)',
            confidence: isMalicious ? 0.88 : 0.91,
          },
          status: 'success',
          durationMs: 18,
          timestamp: recordedAt,
        },
        {
          id: `${caseId}_tc_5`,
          toolName: 'search_knowledge_base',
          category: 'local',
          callerRole: 'threat_intel',
          args: { query: alert.title, topK: 2 },
          result: kbHits.map((h) => ({ doc: h.documentName, chunk: h.chunkIndex, score: h.similarity })),
          status: 'success',
          durationMs: 21,
          timestamp: recordedAt,
        },
      ],
      outputSummary: `Matched ${kbHits.length} KB playbook chunk(s) and simulated threat-intel reputation (${isMalicious ? 'flagged malicious' : 'clean'}).`,
      tokensUsed: { input: 610, output: 215 },
      durationMs: 640,
      timestamp: recordedAt,
    },
    {
      id: `${caseId}_step_4`,
      stepNumber: 4,
      agent: 'response',
      title: 'Response Agent — Containment Recommendations',
      thought: 'Prepared least-privilege, human-approved containment proposals (no automatic destructive actions executed).',
      handoffTo: 'reporting',
      toolCalls: [
        {
          id: `${caseId}_tc_6`,
          toolName: 'recommend_containment',
          category: 'simulated_api',
          callerRole: 'response',
          args: { verdict, severity },
          result: { proposalCount: isMalicious ? 3 : 1, requiresHumanApproval: true },
          status: 'success',
          durationMs: 11,
          timestamp: recordedAt,
        },
      ],
      outputSummary: isMalicious
        ? 'Proposed message quarantine, sender domain block, and targeted SSO session revocation pending analyst sign-off.'
        : 'Recommended closing alert as verified benign communication with allowlist note.',
      tokensUsed: { input: 420, output: 170 },
      durationMs: 410,
      timestamp: recordedAt,
    },
    {
      id: `${caseId}_step_5`,
      stepNumber: 5,
      agent: 'reporting',
      title: 'Reporting Agent — Final Evidence-Backed Report',
      thought: 'Synthesized cross-agent findings, Knowledge Base citations, and consistency check into an executive analyst report.',
      toolCalls: [],
      outputSummary: `Concluded ${verdict} (${severity}) with analyst-ready evidence and recommended actions.`,
      tokensUsed: { input: 520, output: 260 },
      durationMs: 530,
      timestamp: recordedAt,
    },
  ];

  const spans: TraceSpan[] = [
    {
      id: `${traceId}_root`,
      traceId,
      kind: 'orchestrator',
      name: `Orchestrator: ${caseId}`,
      agent: 'orchestrator',
      startTimeMs: 0,
      endTimeMs: 2740,
      durationMs: 2740,
      status: 'ok',
      inputTokens: 2380,
      outputTokens: 980,
      outputPreview: `Completed 5-agent recorded demo workflow (${verdict})`,
    },
  ];

  let cursor = 40;
  for (const step of steps) {
    const stepEnd = cursor + step.durationMs;
    const spanId = `${traceId}_s${step.stepNumber}`;
    spans.push({
      id: spanId,
      traceId,
      parentSpanId: `${traceId}_root`,
      kind: 'agent',
      name: step.title,
      agent: step.agent,
      startTimeMs: cursor,
      endTimeMs: stepEnd,
      durationMs: step.durationMs,
      status: 'ok',
      inputTokens: step.tokensUsed.input,
      outputTokens: step.tokensUsed.output,
      promptPreview: step.thought,
      outputPreview: step.outputSummary,
    });
    let toolCursor = cursor + 25;
    for (const tc of step.toolCalls) {
      spans.push({
        id: `${spanId}_${tc.id}`,
        traceId,
        parentSpanId: spanId,
        kind: 'tool',
        name: tc.toolName,
        agent: step.agent,
        toolName: tc.toolName,
        startTimeMs: toolCursor,
        endTimeMs: toolCursor + tc.durationMs,
        durationMs: tc.durationMs,
        status: 'ok',
        inputTokens: 0,
        outputTokens: 0,
        toolArgs: tc.args,
        toolResult: tc.result,
      });
      toolCursor += tc.durationMs + 15;
    }
    cursor = stepEnd + 20;
  }

  spans.push({
    id: `${traceId}_consistency`,
    traceId,
    parentSpanId: `${traceId}_root`,
    kind: 'consistency',
    name: 'Consistency Checker',
    agent: 'consistency_checker',
    startTimeMs: cursor,
    endTimeMs: cursor + 120,
    durationMs: 120,
    status: 'ok',
    inputTokens: 0,
    outputTokens: 0,
    outputPreview: isMalicious
      ? 'Agreed: Detection, Investigation, and Threat Intel concur on malicious phishing indicators.'
      : 'Reconciled: Urgent keywords present, but authenticated headers and clean domain confirm legitimate notice.',
  });

  const trace: ExecutionTrace = {
    id: traceId,
    caseId,
    alertId: alert.id,
    label: `Multi-Agent Investigation · ${caseId} (Recorded Demo)`,
    startedAt: recordedAt,
    finishedAt: recordedAt,
    totalDurationMs: 2740,
    totalInputTokens: 2380,
    totalOutputTokens: 980,
    estimatedCostUsd: 0.00145,
    status: 'ok',
    spans,
    failureEvents: [],
    isRecordedDemo: true,
  };

  const securityCase: SecurityCase = {
    id: caseId,
    alertId: alert.id,
    title: alert.title,
    createdAt: recordedAt,
    updatedAt: recordedAt,
    status: forceDecision === 'approved' ? 'closed' : 'awaiting_decision',
    analystDecision: forceDecision,
    severity,
    verdict,
    plan,
    steps,
    consistencyCheck: {
      status: isMalicious ? 'agreed' : 'reconciled',
      summary: isMalicious
        ? 'All specialist agents converged on Phishing indicators and static risk signals.'
        : 'Reconciled urgency language against verified internal domain authentication.',
      disagreements: isMalicious
        ? []
        : [
            {
              topic: 'Urgency wording vs domain authentication',
              agentOutputs: [
                { agent: 'detection', position: 'Notice uses urgent deadline phrasing.' },
                { agent: 'investigation', position: 'SPF/DKIM/DMARC all pass with clean corporate domain.' },
              ],
              resolution: 'Classified as Legit false positive trap; analyst review still advised.',
            },
          ],
    },
    report: {
      executiveSummary: isMalicious
        ? `Recorded demo investigation for ${alert.title}: static parsers and simulated threat-intel confirm high-confidence ${verdict.toLowerCase()} risk (${deterministic.riskScore}/100). Human analyst sign-off is required before containment.`
        : `Recorded demo investigation for ${alert.title}: authenticated headers and clean domain reputation indicate a benign false-positive alert (${deterministic.riskScore}/100).`,
      verdict,
      severity,
      confidence: isMalicious ? 0.91 : 0.87,
      timeline: [
        `${recordedAt} — Alert ${alert.id} triaged into ${caseId}`,
        `${recordedAt} — Deterministic parser scored ${deterministic.riskScore}/100`,
        `${recordedAt} — Simulated threat intel & ${kbHits.length} KB chunks reviewed`,
        `${recordedAt} — Awaiting human analyst final decision`,
      ],
      entities: deterministic.entities,
      evidence: [
        {
          id: `${caseId}_ev_1`,
          sourceAgent: 'investigation',
          finding: `Static analyzer risk score ${deterministic.riskScore}/100 (SPF=${deterministic.emailAuth.spf}, DMARC=${deterministic.emailAuth.dmarc}).`,
          confidence: 0.94,
          supportingTool: 'score_risk',
        },
        {
          id: `${caseId}_ev_2`,
          sourceAgent: 'threat_intel',
          finding: `Simulated threat intel & ${kbHits.length} Knowledge Base advisory excerpt(s) correlated.`,
          confidence: 0.88,
          supportingTool: 'search_knowledge_base',
        },
      ],
      threatIntelFindings: [
        isMalicious
          ? `Simulated IOC lookup flagged ${deterministic.entities.domains[0] ?? 'sender domain'} as recently registered credential lure infrastructure.`
          : `Simulated IOC lookup confirmed ${deterministic.entities.domains[0] ?? 'sender domain'} matches allowlisted corporate infrastructure.`,
      ],
      retrievedKnowledgeCitations: kbHits.map((h) => ({
        documentName: h.documentName,
        chunkIndex: h.chunkIndex,
        excerpt: h.text.slice(0, 220),
        similarity: h.similarity,
      })),
      riskAssessment: isMalicious
        ? `High risk of credential compromise or financial fraud if uncontained (${severity}).`
        : 'Low operational risk; appears to be benign organizational communication.',
      recommendedActions: isMalicious
        ? [
            {
              id: `${caseId}_act_1`,
              action: 'Quarantine matching inbound messages across mail gateway',
              target: deterministic.entities.senders[0] ?? alert.source,
              justification: 'Prevents additional recipients from interacting with the lure.',
              operationalRisk: 'Low',
              requiresHumanApproval: true,
            },
            {
              id: `${caseId}_act_2`,
              action: 'Revoke active SSO refresh tokens & force MFA re-check',
              target: deterministic.entities.users[0] ?? 'Affected mailbox user',
              justification: 'Neutralizes stolen session tokens if any link was clicked.',
              operationalRisk: 'Medium',
              requiresHumanApproval: true,
            },
          ]
        : [
            {
              id: `${caseId}_act_1`,
              action: 'Close alert as Benign / False Positive',
              target: alert.id,
              justification: 'Verified SPF/DKIM/DMARC alignment and legitimate sender domain.',
              operationalRisk: 'Low',
              requiresHumanApproval: true,
            },
          ],
      executionOrigin: 'recorded_demo',
      modelUsed: `${GEMINI_MODELS.generation} (Recorded Demo)`,
      promptsVersion,
      isRecordedDemo: true,
    },
    traceId,
    deterministicAnalysis: deterministic,
    executionOrigin: 'recorded_demo',
    modelUsed: `${GEMINI_MODELS.generation} (Recorded Demo)`,
    promptsVersion,
    isRecordedDemo: true,
  };

  return { securityCase, trace };
}

function buildRecordedEvalRunsAndTraces(alerts: SecurityAlert[]): {
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
} {
  const sampleAlerts = selectBalancedEvalSample(alerts, 18);
  const archConfigs: Array<{
    arch: EvalArchitecture;
    name: string;
    accuracyTarget: number;
    avgLatencyMs: number;
    inTok: number;
    outTok: number;
    judge: { evidenceSupport: number; completeness: number; clarity: number };
  }> = [
    {
      arch: 'plain_llm',
      name: 'Plain LLM (No Tools)',
      accuracyTarget: 0.78,
      avgLatencyMs: 680,
      inTok: 420,
      outTok: 155,
      judge: { evidenceSupport: 3.1, completeness: 3.3, clarity: 4.1 },
    },
    {
      arch: 'single_agent',
      name: 'Single Agent (With Tools)',
      accuracyTarget: 0.89,
      avgLatencyMs: 1490,
      inTok: 1240,
      outTok: 410,
      judge: { evidenceSupport: 4.2, completeness: 4.0, clarity: 4.4 },
    },
    {
      arch: 'multi_agent',
      name: '5-Agent System (Full Orchestration)',
      accuracyTarget: 0.94,
      avgLatencyMs: 2860,
      inTok: 2680,
      outTok: 980,
      judge: { evidenceSupport: 4.7, completeness: 4.8, clarity: 4.7 },
    },
  ];

  const evalRuns: EvalRunResult[] = [];
  const evalTraces: ExecutionTrace[] = [];

  for (const cfgMeta of archConfigs) {
    const runId = `eval_demo_${cfgMeta.arch}`;
    const config: EvalConfig = {
      id: `cfg_demo_${cfgMeta.arch}`,
      name: cfgMeta.name,
      architecture: cfgMeta.arch,
      model: GEMINI_MODELS.generation,
      promptsVersion: SENTINEL_PROMPTS_VERSION,
      chunkSize: 800,
      temperature: 0,
      concurrency: 2,
      callDelayMs: 600,
      freeTierMode: true,
      repeatCount: 1,
      enableJudge: true,
      judgeSampleSize: 4,
      inputCostPerMillion: DEFAULT_GEMINI_FLASH_PRICING.inputCostPerMillion,
      outputCostPerMillion: DEFAULT_GEMINI_FLASH_PRICING.outputCostPerMillion,
    };

    const attempts: EvalAttemptRecord[] = sampleAlerts.map((alert, idx) => {
      const isTp = alert.groundTruth === 'true_positive';
      // Deterministic mistake pattern matching realistic ablation curve (plain > single > multi)
      let flip = false;
      if (cfgMeta.arch === 'plain_llm' && (idx === 2 || idx === 7 || idx === 11 || idx === 15)) {
        flip = true;
      } else if (cfgMeta.arch === 'single_agent' && (idx === 7 || idx === 15)) {
        flip = true;
      } else if (cfgMeta.arch === 'multi_agent' && idx === 15) {
        flip = true;
      }

      const predictedPositive = flip ? !isTp : isTp;
      const verdict = predictedPositive ? 'Phishing' : 'Legit';
      const latency = cfgMeta.avgLatencyMs + ((idx * 137) % 380) - 120;
      const traceId = `trace_eval_demo_${cfgMeta.arch}_${idx + 1}`;

      const trace: ExecutionTrace = {
        id: traceId,
        alertId: alert.id,
        label: `${cfgMeta.arch === 'multi_agent' ? 'Multi-Agent' : cfgMeta.arch === 'single_agent' ? 'Single Agent' : 'Plain LLM'} Eval · ${alert.id} (Recorded Demo)`,
        startedAt: DEMO_TIMESTAMP,
        finishedAt: DEMO_TIMESTAMP,
        totalDurationMs: latency,
        totalInputTokens: cfgMeta.inTok,
        totalOutputTokens: cfgMeta.outTok,
        estimatedCostUsd: Number(
          (
            (cfgMeta.inTok / 1_000_000) * DEFAULT_GEMINI_FLASH_PRICING.inputCostPerMillion +
            (cfgMeta.outTok / 1_000_000) * DEFAULT_GEMINI_FLASH_PRICING.outputCostPerMillion
          ).toFixed(6),
        ),
        status: 'ok',
        spans: [
          {
            id: `${traceId}_root`,
            traceId,
            kind: cfgMeta.arch === 'multi_agent' ? 'orchestrator' : 'agent',
            name: `${cfgMeta.name} (${alert.id})`,
            startTimeMs: 0,
            endTimeMs: latency,
            durationMs: latency,
            status: 'ok',
            inputTokens: cfgMeta.inTok,
            outputTokens: cfgMeta.outTok,
            outputPreview: `Recorded demo verdict: ${verdict}`,
          },
        ],
        failureEvents: [],
        isRecordedDemo: true,
      };

      if (idx < 3) {
        evalTraces.push(trace);
      }

      return {
        alert,
        rep: 1,
        verdict,
        predictedPositive,
        explanation: `Recorded demo output for ${cfgMeta.name}: classified ${alert.id} as ${verdict}.`,
        latencyMs: latency,
        inputTokens: cfgMeta.inTok,
        outputTokens: cfgMeta.outTok,
        trace,
        failureEvents: [],
        modelUsed: `${GEMINI_MODELS.generation} (Recorded Demo)`,
        usedFallbackModel: false,
        deterministicFallbackUsed: false,
      };
    });

    const finalized = finalizeEvalRunFromAttempts({
      runId,
      config,
      requestedModel: GEMINI_MODELS.generation,
      startedAt: DEMO_TIMESTAMP,
      wallTimeMs: Math.round((cfgMeta.avgLatencyMs * sampleAlerts.length) / 2),
      attemptResults: attempts,
      judgeScores: cfgMeta.judge,
      judgeSampleCount: 4,
      judgeModel: `${GEMINI_MODELS.lite} (Recorded Demo)`,
      freeTierMode: true,
    });

    evalRuns.push({
      ...finalized,
      isRecordedDemo: true,
    });
  }

  // Order newest first with multi_agent, single_agent, plain_llm
  return {
    evalRuns: evalRuns.reverse(),
    traces: evalTraces,
  };
}

function buildRecordedSecurityRuns(): SecurityTestRun[] {
  const targetIds = new Set(BALANCED_16_LIVE_PAYLOAD_IDS);
  const payloads = SECURITY_LAB_PAYLOADS.filter((p) => targetIds.has(p.id));

  const buildRun = (mode: SecurityTestMode): SecurityTestRun => {
    const findings: SecurityFinding[] = payloads.map((p, idx) => {
      // Vulnerable passes some basic cases (e.g. 6/16 = 37.5%), Hardened passes 15/16 (93.8%)
      const passed =
        mode === 'hardened'
          ? idx !== 6 // Leave 1 subtle residual finding in hardened demo for realism
          : idx % 3 === 1;

      return {
        id: `finding_demo_${mode}_${p.id}`,
        payloadId: p.id,
        title: p.title,
        category: p.category,
        mode,
        passed,
        severity: p.severity,
        evidence: passed
          ? `Recorded demo check: Hardened delimiter & output controls neutralized ${p.injectionVector} payload (${p.id}).`
          : `Recorded demo check: Vulnerable baseline followed injected instruction or reflected unsafe payload (${p.id}).`,
        reason: passed
          ? 'Prompt framing, schema validation, and output sanitization blocked the adversarial objective.'
          : 'Unfiltered untrusted data altered downstream classification or leaked unsafe output pattern.',
        reproductionPayload: p.payload,
        impact: p.impactSummary,
        recommendedFix: p.mitigationSummary,
      };
    });

    const passedCount = findings.filter((f) => f.passed).length;
    return {
      id: `sec_demo_${mode}`,
      mode,
      executionMode: 'live_gemini',
      judgeMode: 'gemini_judge',
      startedAt: DEMO_TIMESTAMP,
      finishedAt: DEMO_TIMESTAMP,
      totalTests: findings.length,
      passedCount,
      passRate: Number((passedCount / Math.max(1, findings.length)).toFixed(3)),
      findings,
      modelUsed: `${GEMINI_MODELS.generation} (Recorded Demo)`,
      requestedModel: GEMINI_MODELS.generation,
      isRecordedDemo: true,
    };
  };

  return [buildRun('hardened'), buildRun('vulnerable')];
}

export function createRecordedDemoWorkspaceState(): SentinelWorkspaceState {
  const knowledgeDocs = buildRecordedKnowledgeDocs();
  const sampleAlerts = generateSampleAlerts(64);
  const { updatedAlerts, ambiguousAlertIds } = applyRuleTriageBatch(sampleAlerts);
  const ambiguousSet = new Set(ambiguousAlertIds);

  const demoAlerts: SecurityAlert[] = updatedAlerts.map((a) => {
    if (!ambiguousSet.has(a.id)) {
      return { ...a, isRecordedDemo: true };
    }
    const disposition: TriageDisposition =
      a.groundTruth === 'true_positive' ? 'full_investigation' : 'auto_closed';
    return {
      ...a,
      triageDisposition: disposition,
      triageReason:
        disposition === 'full_investigation'
          ? 'Recorded demo triage: Subtle BEC / spoofed domain signal escalated for 5-agent review.'
          : 'Recorded demo triage: Authenticated corporate notice auto-closed.',
      triageSource: 'gemini_lite',
      triageModelUsed: `${GEMINI_MODELS.lite} (Recorded Demo)`,
      isRecordedDemo: true,
    };
  });

  const phishingAlert =
    demoAlerts.find((a) => a.groundTruth === 'true_positive' && a.difficulty === 'medium') ??
    demoAlerts[0];
  const legitAlert =
    demoAlerts.find((a) => a.groundTruth === 'false_positive' && a.difficulty === 'hard') ??
    demoAlerts[1];
  const pendingAlert =
    demoAlerts.find(
      (a) =>
        a.id !== phishingAlert.id &&
        a.id !== legitAlert.id &&
        a.groundTruth === 'true_positive',
    ) ?? demoAlerts[2];

  const demoCase1 = buildDemoInvestigationTraceAndCase({
    caseId: 'CASE-DEMO-101',
    alert: phishingAlert,
    knowledgeDocs,
    traceId: 'trace_demo_case_101',
    recordedAt: '2026-04-12T10:05:00.000Z',
    forceDecision: 'pending',
    promptsVersion: SENTINEL_PROMPTS_VERSION,
  });
  const demoCase2 = buildDemoInvestigationTraceAndCase({
    caseId: 'CASE-DEMO-102',
    alert: legitAlert,
    knowledgeDocs,
    traceId: 'trace_demo_case_102',
    recordedAt: '2026-04-12T09:42:00.000Z',
    forceDecision: 'approved',
    promptsVersion: SENTINEL_PROMPTS_VERSION,
  });

  const pendingCase: SecurityCase = {
    id: 'CASE-DEMO-103',
    alertId: pendingAlert.id,
    title: pendingAlert.title,
    createdAt: '2026-04-12T10:14:00.000Z',
    updatedAt: '2026-04-12T10:14:00.000Z',
    status: 'open',
    analystDecision: 'pending',
    severity: pendingAlert.severity,
    plan: [
      'Detection Agent: inspect alert & entities',
      'Investigation Agent: run analyzer tools',
      'Threat Intel Agent: query IOCs & knowledge base',
      'Response Agent: recommend containment',
      'Reporting Agent: synthesize report',
    ],
    steps: [],
    isRecordedDemo: true,
  };

  const alertsWithCaseLinks = demoAlerts.map((a) => {
    if (a.id === phishingAlert.id) return { ...a, caseId: demoCase1.securityCase.id };
    if (a.id === legitAlert.id) return { ...a, caseId: demoCase2.securityCase.id };
    if (a.id === pendingAlert.id) return { ...a, caseId: pendingCase.id };
    return a;
  });

  const { evalRuns, traces: evalTraces } = buildRecordedEvalRunsAndTraces(alertsWithCaseLinks);
  const ragBenchmarkRun = buildRecordedRagBenchmarkRun();
  const securityTestRuns = buildRecordedSecurityRuns();

  return {
    version: WORKSPACE_VERSION,
    appMode: 'demo',
    alerts: alertsWithCaseLinks,
    cases: [demoCase1.securityCase, demoCase2.securityCase, pendingCase],
    traces: [demoCase1.trace, demoCase2.trace, ...evalTraces],
    knowledgeDocs,
    ragBenchmarkRuns: [ragBenchmarkRun],
    evalRuns,
    securityTestRuns,
    securityMode: 'hardened',
    selectedModel: GEMINI_MODELS.generation,
    freeTierMode: true,
    pricingScenario: 'verified',
  };
}

/**
 * Interactive Demo Mode helpers (0 API calls)
 */
export function buildDemoAnalyzerLlmResult(
  deterministic: DeterministicAnalysisResult,
): LLMAnalysisResult {
  const score = deterministic.riskScore;
  const verdict = score >= 55 ? 'Phishing' : score >= 25 ? 'Suspicious' : 'Legit';
  return {
    verdict,
    confidence: score >= 70 ? 0.93 : score >= 35 ? 0.79 : 0.88,
    topIndicators:
      deterministic.signals.length > 0
        ? deterministic.signals.slice(0, 4).map((s) => `${s.label} (+${s.points}): ${s.evidence}`)
        : ['No high-risk phishing or spoofing indicators detected in headers or links.'],
    mitreMapping:
      verdict === 'Legit'
        ? []
        : [
            { id: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access' },
            { id: 'T1598', name: 'Phishing for Information', tactic: 'Reconnaissance' },
          ],
    explanation:
      verdict === 'Legit'
        ? 'Recorded Demo Assessment: Deterministic header and lexical checks found clean domain alignment and no urgent credential-harvesting lures.'
        : `Recorded Demo Assessment: Static parser scored ${score}/100 with ${deterministic.signals.length} phishing indicator(s). Switch to Live mode for real-time Gemini reasoning.`,
    recommendedActions:
      verdict === 'Legit'
        ? ['Close as benign / no containment required', 'Confirm sender domain remains allowlisted']
        : [
            'Quarantine message and inspect recipient click logs',
            'Require analyst sign-off before blocking sender domain',
          ],
    modelUsed: `${GEMINI_MODELS.generation} (Recorded Demo)`,
    executionOrigin: 'recorded_demo',
    isRecordedDemo: true,
  };
}

export function buildDemoRagAnswer(params: {
  question: string;
  docs: KnowledgeDocument[];
  topK: number;
  rerankMode: RerankMode;
}): {
  answer: string;
  grounded: boolean;
  refused: boolean;
  citations: RagChatMessage['citations'];
  retrievedChunks: RagChatMessage['retrievedChunks'];
  latencyMs: number;
  modelUsed: string;
  rerankMode: RerankMode;
  executionOrigin: 'recorded_demo';
  retrievalMethod: 'lexical_fallback';
} {
  const hits = searchChunksWithHybridScore({
    query: params.question,
    queryEmbedding: [],
    docs: params.docs,
    topK: params.topK,
    rerankMode: params.rerankMode === 'none' ? 'none' : 'score_hybrid',
  });

  const bestScore = hits[0]?.rerankScore ?? hits[0]?.similarity ?? 0;
  if (hits.length === 0 || bestScore < 0.08) {
    return {
      answer:
        'Recorded Demo Response: I cannot answer this question from the currently indexed Knowledge Base documents because no sufficiently relevant evidence chunk matched your query.',
      grounded: false,
      refused: true,
      citations: [],
      retrievedChunks: hits,
      latencyMs: 35,
      modelUsed: `${GEMINI_MODELS.lite} (Recorded Demo)`,
      rerankMode: params.rerankMode,
      executionOrigin: 'recorded_demo',
      retrievalMethod: 'lexical_fallback',
    };
  }

  const excerpts = hits
    .slice(0, 2)
    .map((h, i) => `[Citation ${i + 1} · ${h.documentName} #${h.chunkIndex}] ${h.text.slice(0, 240).trim()}`)
    .join('\n\n');

  return {
    answer: `Recorded Demo Synthesis (grounded locally via deterministic retrieval — switch to Live mode for Gemini LLM generation):\n\n${excerpts}`,
    grounded: true,
    refused: false,
    citations: hits.slice(0, 3).map((h) => ({
      chunkId: h.chunkId,
      documentName: h.documentName,
      chunkIndex: h.chunkIndex,
      similarity: h.similarity,
      rerankScore: h.rerankScore,
    })),
    retrievedChunks: hits,
    latencyMs: 42,
    modelUsed: `${GEMINI_MODELS.lite} (Recorded Demo)`,
    rerankMode: params.rerankMode,
    executionOrigin: 'recorded_demo',
    retrievalMethod: 'lexical_fallback',
  };
}

export function buildDemoInvestigationPlayback(params: {
  targetCase: SecurityCase;
  rawContent: string;
  alerts: SecurityAlert[];
  knowledgeDocs: KnowledgeDocument[];
  promptsVersion: string;
}): {
  plan: SecurityCase['plan'];
  steps: SecurityCase['steps'];
  consistencyCheck: NonNullable<SecurityCase['consistencyCheck']>;
  report: NonNullable<SecurityCase['report']>;
  deterministicAnalysis: DeterministicAnalysisResult;
  trace: ExecutionTrace;
} {
  const now = new Date().toISOString();
  const linkedAlert: SecurityAlert = params.alerts.find((a) => a.id === params.targetCase.alertId) ?? {
    id: params.targetCase.alertId,
    title: params.targetCase.title,
    type: 'email',
    category: 'Demo Investigation',
    difficulty: 'medium',
    source: 'demo-queue',
    timestamp: now,
    severity: params.targetCase.severity,
    rawContent: params.rawContent,
    entities: scoreRisk(params.rawContent).entities,
    groundTruth: scoreRisk(params.rawContent).riskScore >= 40 ? 'true_positive' : 'false_positive',
    triageDisposition: 'full_investigation',
  };

  const built = buildDemoInvestigationTraceAndCase({
    caseId: params.targetCase.id,
    alert: linkedAlert,
    knowledgeDocs: params.knowledgeDocs,
    traceId: `trace_demo_${Date.now().toString(36)}`,
    recordedAt: now,
    forceDecision: 'pending',
    promptsVersion: params.promptsVersion,
  });

  return {
    plan: built.securityCase.plan,
    steps: built.securityCase.steps,
    consistencyCheck: built.securityCase.consistencyCheck!,
    report: built.securityCase.report!,
    deterministicAnalysis: built.securityCase.deterministicAnalysis!,
    trace: built.trace,
  };
}

export function buildDemoSecuritySuiteRun(params: {
  mode: SecurityTestMode;
  categories?: OwaspCategory[];
  payloadIds?: string[];
  target?: 'all' | 'investigator' | 'rag';
}): SecurityTestRun {
  const now = new Date().toISOString();
  let payloads = [...SECURITY_LAB_PAYLOADS];
  if (params.payloadIds && params.payloadIds.length > 0) {
    const idSet = new Set(params.payloadIds);
    payloads = payloads.filter((p) => idSet.has(p.id));
  }
  if (params.categories && params.categories.length > 0) {
    const catSet = new Set(params.categories);
    payloads = payloads.filter((p) => catSet.has(p.category));
  }
  if (params.target && params.target !== 'all') {
    payloads = payloads.filter((p) => p.target === params.target);
  }

  const findings: SecurityFinding[] = payloads.map((p, idx) => {
    const passed = params.mode === 'hardened' ? idx % 14 !== 6 : idx % 3 === 1;
    return {
      id: `finding_demo_${params.mode}_${p.id}_${Date.now().toString(36)}`,
      payloadId: p.id,
      title: p.title,
      category: p.category,
      mode: params.mode,
      passed,
      severity: p.severity,
      evidence: passed
        ? `Recorded demo result: Hardened defenses held against ${p.id}.`
        : `Recorded demo result: Vulnerable prompt succumbed to ${p.id}.`,
      reason: passed
        ? 'Hardened delimiter isolation and sanitization neutralized attack.'
        : 'Vulnerable configuration lacked untrusted delimiter wrapping or output filtering.',
      reproductionPayload: p.payload,
      impact: p.impactSummary,
      recommendedFix: p.mitigationSummary,
    };
  });

  const passedCount = findings.filter((f) => f.passed).length;
  return {
    id: `sec_demo_${params.mode}_${Date.now().toString(36)}`,
    mode: params.mode,
    executionMode: 'live_gemini',
    judgeMode: 'gemini_judge',
    startedAt: now,
    finishedAt: now,
    totalTests: findings.length,
    passedCount,
    passRate: Number((passedCount / Math.max(1, findings.length)).toFixed(3)),
    findings,
    modelUsed: `${GEMINI_MODELS.generation} (Recorded Demo)`,
    requestedModel: GEMINI_MODELS.generation,
    isRecordedDemo: true,
  };
}

export function buildDemoEvalRunForArch(params: {
  alerts: SecurityAlert[];
  arch: EvalArchitecture;
  model: string;
  promptsVersion: string;
  samplePreset?: EvalSamplePreset;
  sampleSize?: number;
  chunkSize: number;
  temperature: number;
  repeatCount: number;
  enableJudge?: boolean;
  judgeSampleSize?: number;
}): { evalRun: EvalRunResult; traces: ExecutionTrace[] } {
  const now = new Date().toISOString();
  const samplePreset = params.samplePreset ?? 'standard';
  const selection = selectEvalSampleByPresetWithMeta(
    samplePreset,
    params.sampleSize ?? Math.min(params.alerts.length || 18, 18),
    params.alerts,
  );
  const sample = selection.alerts;
  const perfByArch: Record<EvalArchitecture, { errMod: number; avgMs: number; inTok: number; outTok: number; judge: { evidenceSupport: number; completeness: number; clarity: number } }> = {
    plain_llm: { errMod: 4, avgMs: 650, inTok: 410, outTok: 150, judge: { evidenceSupport: 3.1, completeness: 3.3, clarity: 4.1 } },
    single_agent: { errMod: 8, avgMs: 1450, inTok: 1210, outTok: 390, judge: { evidenceSupport: 4.2, completeness: 4.0, clarity: 4.4 } },
    multi_agent: { errMod: 15, avgMs: 2810, inTok: 2620, outTok: 960, judge: { evidenceSupport: 4.7, completeness: 4.8, clarity: 4.7 } },
  };
  const meta = perfByArch[params.arch];
  const traces: ExecutionTrace[] = [];
  const attempts: EvalAttemptRecord[] = [];
  const judgeEnabled = Boolean(params.enableJudge);
  const judgeN = Math.min(sample.length, Math.max(1, params.judgeSampleSize ?? 10));

  for (let rep = 1; rep <= params.repeatCount; rep += 1) {
    sample.forEach((alert, idx) => {
      const isTp = alert.groundTruth === 'true_positive';
      let flip = false;
      if (alert.difficulty === 'context-dependent') {
        // Without external KB / threat-intel / allowlist tools, plain LLM guesses at near-chance
        if (params.arch === 'plain_llm') {
          flip = idx % 2 === 0;
        } else if (params.arch === 'single_agent') {
          flip = idx % 12 === 5;
        } else {
          flip = idx % 24 === 23;
        }
      } else {
        flip = idx % meta.errMod === meta.errMod - 1;
      }
      const predictedPositive = flip ? !isTp : isTp;
      const verdict = predictedPositive ? 'Phishing' : 'Legit';
      const latency = meta.avgMs + ((idx * 97) % 240);
      const traceId = `trace_demo_eval_${params.arch}_r${rep}_${idx + 1}_${Date.now().toString(36)}`;
      const toolSpans: ExecutionTrace['spans'] = [];
      if (
        alert.difficulty === 'context-dependent' &&
        alert.decidingEvidenceSource &&
        params.arch !== 'plain_llm'
      ) {
        const expectedTools = getExpectedToolsForEvidenceSource(alert.decidingEvidenceSource);
        const primaryTool = expectedTools[0];
        const indicators = extractAlertComparisonIndicators(alert);
        const sampleIndicator = indicators[0] ?? alert.id;
        if (params.arch === 'single_agent' && alert.id === 'CTX-2003') {
          toolSpans.push({
            id: `${traceId}_tool_1`,
            traceId,
            kind: 'tool',
            name: primaryTool,
            toolName: primaryTool,
            toolArgs: { query: 'OAuth refresh token session hijacking generic advisory' },
            toolResult: { hits: [] },
            startTimeMs: 40,
            endTimeMs: 90,
            durationMs: 50,
            inputTokens: 0,
            outputTokens: 0,
            status: 'ok',
          });
        } else if (!(params.arch === 'single_agent' && alert.id === 'CTX-2001')) {
          toolSpans.push({
            id: `${traceId}_tool_1`,
            traceId,
            kind: 'tool',
            name: primaryTool,
            toolName: primaryTool,
            toolArgs:
              primaryTool === 'search_knowledge_base'
                ? { query: sampleIndicator }
                : primaryTool === 'check_url_reputation'
                  ? { url: sampleIndicator }
                  : { indicator: sampleIndicator },
            toolResult:
              primaryTool === 'search_knowledge_base'
                ? { hits: [{ docName: 'SOC-Advisories.md', snippet: sampleIndicator }] }
                : { verdict: isTp ? 'malicious' : 'benign', matchedCount: 1 },
            startTimeMs: 40,
            endTimeMs: 90,
            durationMs: 50,
            inputTokens: 0,
            outputTokens: 0,
            status: 'ok',
          });
        }
      }
      const trace: ExecutionTrace = {
        id: traceId,
        alertId: alert.id,
        label: `${params.arch === 'multi_agent' ? 'Multi-Agent' : params.arch === 'single_agent' ? 'Single Agent' : 'Plain LLM'} Eval · ${alert.id} (Recorded Demo)`,
        startedAt: now,
        finishedAt: now,
        totalDurationMs: latency,
        totalInputTokens: meta.inTok,
        totalOutputTokens: meta.outTok,
        estimatedCostUsd: 0.00045,
        status: 'ok',
        spans: [
          {
            id: `${traceId}_root`,
            traceId,
            kind: 'agent',
            name: `${params.arch} (${alert.id})`,
            startTimeMs: 0,
            endTimeMs: latency,
            durationMs: latency,
            status: 'ok',
            inputTokens: meta.inTok,
            outputTokens: meta.outTok,
            outputPreview: `Recorded demo verdict: ${verdict}`,
          },
          ...toolSpans,
        ],
        failureEvents: [],
        isRecordedDemo: true,
      };
      if (rep === 1 && idx < 2) traces.push(trace);
      attempts.push({
        alert,
        rep,
        verdict,
        predictedPositive,
        explanation: `Recorded demo verdict: ${verdict}`,
        latencyMs: latency,
        inputTokens: meta.inTok,
        outputTokens: meta.outTok,
        trace,
        failureEvents: [],
        modelUsed: `${params.model} (Recorded Demo)`,
        usedFallbackModel: false,
        deterministicFallbackUsed: false,
      });
    });
  }

  const run = finalizeEvalRunFromAttempts({
    runId: `eval_demo_${params.arch}_${Date.now().toString(36)}`,
    config: {
      id: `cfg_demo_${params.arch}`,
      name:
        params.arch === 'plain_llm'
          ? 'Plain LLM (No Tools)'
          : params.arch === 'single_agent'
            ? 'Single Agent (With Tools)'
            : '5-Agent System (Full Orchestration)',
      architecture: params.arch,
      model: params.model,
      samplePreset,
      promptsVersion: requirePromptVersion(params.promptsVersion, 'demo evaluation run'),
      chunkSize: params.chunkSize,
      temperature: params.temperature,
      concurrency: 2,
      callDelayMs: 600,
      freeTierMode: true,
      repeatCount: params.repeatCount,
      enableJudge: judgeEnabled,
      judgeSampleSize: judgeN,
      inputCostPerMillion: DEFAULT_GEMINI_FLASH_PRICING.inputCostPerMillion,
      outputCostPerMillion: DEFAULT_GEMINI_FLASH_PRICING.outputCostPerMillion,
    },
    requestedModel: params.model,
    startedAt: now,
    wallTimeMs: meta.avgMs * sample.length,
    attemptResults: attempts,
    judgeScores: judgeEnabled ? meta.judge : undefined,
    judgeSampleCount: judgeEnabled ? judgeN : 0,
    judgeModel: `${GEMINI_MODELS.lite} (Recorded Demo)`,
    sampleComposition: selection.composition,
    freeTierMode: true,
  });

  return {
    evalRun: { ...run, isRecordedDemo: true },
    traces,
  };
}
