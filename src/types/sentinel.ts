import type { PricingScenarioId, PricingStatus } from '../config/geminiModels';

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';

export type Verdict = 'Phishing' | 'Suspicious' | 'Legit';

export type ExecutionOrigin =
  | 'live_gemini'
  | 'mixed_fallback'
  | 'deterministic_fallback'
  | 'illustrative_sample';

export type DataProvenanceKind = 'recorded_demo' | 'illustrative_sample' | 'live';

export type AppMode = 'demo' | 'live';

export type ModuleRoute =
  | 'dashboard'
  | 'alerts'
  | 'analyzer'
  | 'investigator'
  | 'knowledge'
  | 'evaluation'
  | 'security-lab'
  | 'system-check'
  | 'how-it-works';

export type AlertType =
  | 'email'
  | 'login_anomaly'
  | 'malware_detection'
  | 'url_click'
  | 'data_exfiltration';

export type TriageDisposition =
  | 'pending'
  | 'auto_closed'
  | 'escalated'
  | 'full_investigation';

export type GroundTruthLabel = 'true_positive' | 'false_positive';

export interface ExtractedEntities {
  senders: string[];
  replyTo: string[];
  urls: string[];
  domains: string[];
  ips: string[];
  users: string[];
  fileHashes: string[];
  attachments: string[];
}

export interface EmailAuthResults {
  spf: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none';
  dkim: 'pass' | 'fail' | 'none';
  dmarc: 'pass' | 'fail' | 'none';
  fromAddress: string | null;
  replyToAddress: string | null;
  fromReplyToMismatch: boolean;
}

export interface DeterministicSignal {
  id: string;
  category:
    | 'domain_lookalike'
    | 'url_shortener'
    | 'ip_url'
    | 'suspicious_tld'
    | 'link_mismatch'
    | 'auth_header'
    | 'reply_to_mismatch'
    | 'urgency_language'
    | 'credential_request'
    | 'risky_attachment';
  label: string;
  description: string;
  points: number;
  evidence: string;
  severity: Severity;
}

export interface DeterministicAnalysisResult {
  riskScore: number;
  maxScore: number;
  signals: DeterministicSignal[];
  entities: ExtractedEntities;
  emailAuth: EmailAuthResults;
  analyzedAt: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface LLMAnalysisResult {
  verdict: Verdict;
  confidence: number;
  topIndicators: string[];
  mitreMapping: MitreTechnique[];
  explanation: string;
  recommendedActions: string[];
  modelUsed: string;
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackError?: string;
  executionOrigin?: 'live_gemini' | 'recorded_demo' | 'illustrative_sample';
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export type AlertDifficulty = 'easy' | 'medium' | 'hard' | 'context-dependent';

export type DecidingEvidenceSource =
  | 'knowledge_base'
  | 'threat_intel_or_case_history'
  | 'allowlist_context';

export interface SecurityAlert {
  id: string;
  templateId?: string;
  title: string;
  type: AlertType;
  category: string;
  difficulty: AlertDifficulty;
  decidingEvidenceSource?: DecidingEvidenceSource;
  datasetSplit?: 'held-out';
  source: string;
  timestamp: string;
  severity: Severity;
  rawContent: string;
  entities: ExtractedEntities;
  groundTruth: GroundTruthLabel;
  triageDisposition: TriageDisposition;
  triageReason?: string;
  triageRuleScore?: number;
  triageSource?: 'rules' | 'gemini_lite';
  triageModelUsed?: string;
  usedFallbackModel?: boolean;
  triageFallbackError?: string;
  caseId?: string;
  isTemplateReuse?: boolean;
  sourceTemplateId?: string;
  dataProvenance?: DataProvenanceKind;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export type AgentRole =
  | 'orchestrator'
  | 'detection'
  | 'investigation'
  | 'threat_intel'
  | 'response'
  | 'reporting'
  | 'consistency_checker';

export interface EvidenceItem {
  id: string;
  sourceAgent: AgentRole;
  finding: string;
  confidence: number;
  supportingTool?: string;
  artifactRef?: string;
}

export interface ContainmentAction {
  id: string;
  action: string;
  target: string;
  justification: string;
  operationalRisk: Severity;
  requiresHumanApproval: boolean;
}

export interface ConsistencyCheckResult {
  status: 'agreed' | 'reconciled' | 'escalated_disagreement';
  summary: string;
  disagreements: Array<{
    topic: string;
    agentOutputs: Array<{ agent: AgentRole; position: string }>;
    resolution: string;
  }>;
}

export interface AgentStep {
  id: string;
  stepNumber: number;
  agent: AgentRole;
  title: string;
  thought: string;
  handoffTo?: AgentRole;
  toolCalls: ToolExecutionRecord[];
  outputSummary: string;
  tokensUsed: { input: number; output: number };
  durationMs: number;
  timestamp: string;
}

export interface InvestigationReport {
  executiveSummary: string;
  verdict: Verdict;
  severity: Severity;
  confidence: number;
  timeline: string[];
  entities: ExtractedEntities;
  evidence: EvidenceItem[];
  threatIntelFindings: string[];
  retrievedKnowledgeCitations: Array<{
    documentName: string;
    chunkIndex: number;
    excerpt: string;
    similarity: number;
  }>;
  riskAssessment: string;
  recommendedActions: ContainmentAction[];
  executionOrigin?: 'live_gemini' | 'mixed_fallback' | 'recorded_demo' | 'illustrative_sample';
  fallbackCount?: number;
  consistencyEscalations?: number;
  deterministicFallbackUsed?: boolean;
  modelUsed?: string;
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackError?: string;
  promptsVersion?: string;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
  stageRetryCount?: number;
  stageRetryWaitMs?: number;
  extraCalls?: number;
  totalCalls?: number;
}

export type AnalystDecision = 'pending' | 'approved' | 'rejected' | 'escalated';

export type AnalystFeedbackVerdict = 'correct' | 'incorrect' | 'unsure';

export interface AnalystFeedbackEntry {
  caseId: string;
  alertId: string;
  aiVerdict: Verdict | 'Unknown';
  feedback: AnalystFeedbackVerdict;
  reason: string;
  modelUsed: string;
  promptsVersion: string;
  recordedAt: string;
}

export type AuditEventType =
  | 'analysis'
  | 'triage'
  | 'investigation'
  | 'evaluation'
  | 'knowledge_query'
  | 'security_lab'
  | 'analyst_decision'
  | 'analyst_feedback'
  | 'health_check';

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  eventType: AuditEventType;
  alertId: string;
  caseId?: string;
  model: string;
  promptVersion: string;
  toolsCalled: string[];
  verdict: string;
  routingDecision: string;
  analystDecision: string;
  reason?: string;
  piiRedacted: boolean;
  executionOrigin?: string;
}

export interface RuntimeSafetyStatus {
  liveModeEnabled: boolean;
  killSwitchTripped: boolean;
  envKillSwitchLocked: boolean;
  piiRedactionEnabled: boolean;
  maxInputTokens: number;
  maxOutputTokens: number;
  requestTimeoutMs: number;
  piiStats?: {
    enabled: boolean;
    totalRedactions: number;
    countsByCategory: {
      person: number;
      emailLocal: number;
      phone: number;
      username: number;
    };
    activeTokenCount: number;
  };
}

export interface SecurityCase {
  id: string;
  alertId: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  status: 'open' | 'investigating' | 'awaiting_decision' | 'closed';
  analystDecision: AnalystDecision;
  analystNotes?: string;
  analystFeedback?: AnalystFeedbackEntry;
  severity: Severity;
  verdict?: Verdict;
  plan: string[];
  steps: AgentStep[];
  consistencyCheck?: ConsistencyCheckResult;
  report?: InvestigationReport;
  traceId?: string;
  deterministicAnalysis?: DeterministicAnalysisResult;
  llmAnalysis?: LLMAnalysisResult;
  executionOrigin?: 'live_gemini' | 'mixed_fallback' | 'recorded_demo' | 'illustrative_sample';
  fallbackCount?: number;
  consistencyEscalations?: number;
  modelUsed?: string;
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackError?: string;
  promptsVersion?: string;
  dataProvenance?: DataProvenanceKind;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export type ToolCategory = 'local' | 'simulated_api' | 'case_db' | 'agent_handoff';

export interface ToolParameterSchema {
  type: 'object';
  properties: Record<
    string,
    {
      type: 'string' | 'number' | 'boolean' | 'array' | 'object';
      description: string;
      enum?: string[];
    }
  >;
  required?: string[];
}

export interface ToolDefinition<TArgs = Record<string, unknown>, TResult = unknown> {
  name: string;
  description: string;
  category: ToolCategory;
  allowedRoles: AgentRole[];
  timeoutMs: number;
  readOnly: boolean;
  parameters: ToolParameterSchema;
  handler: (args: TArgs, context: ToolExecutionContext) => Promise<TResult> | TResult;
}

export interface ToolExecutionContext {
  callerRole: AgentRole;
  traceId?: string;
  parentSpanId?: string;
  enforceAllowlist?: boolean;
  caseDatabase?: SecurityCase[];
  knowledgeSearch?: (query: string, topK?: number) => Promise<RetrievedChunk[]>;
}

export interface ToolExecutionRecord {
  id: string;
  toolName: string;
  category: ToolCategory;
  callerRole: AgentRole;
  args: Record<string, unknown>;
  result?: unknown;
  error?: string;
  status: 'success' | 'error' | 'denied' | 'timeout';
  durationMs: number;
  timestamp: string;
  toolsVersion?: string;
}

export type SpanKind = 'orchestrator' | 'agent' | 'llm' | 'tool' | 'handoff' | 'consistency';
export type SpanStatus = 'running' | 'ok' | 'error' | 'timeout';

export interface TraceSpan {
  id: string;
  traceId: string;
  parentSpanId?: string;
  kind: SpanKind;
  name: string;
  agent?: AgentRole;
  toolName?: string;
  startTimeMs: number;
  endTimeMs?: number;
  durationMs?: number;
  status: SpanStatus;
  inputTokens: number;
  outputTokens: number;
  promptPreview?: string;
  outputPreview?: string;
  toolArgs?: Record<string, unknown>;
  toolResult?: unknown;
  errorMessage?: string;
  toolsVersion?: string;
}

export interface FailureEvent {
  id: string;
  mode: FailureMode;
  agent?: AgentRole;
  toolName?: string;
  message: string;
  recoveredByFallback: boolean;
  timestamp: string;
}

export interface ExecutionTrace {
  id: string;
  caseId?: string;
  alertId?: string;
  label: string;
  startedAt: string;
  finishedAt?: string;
  totalDurationMs: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  estimatedCostUsd: number;
  status: SpanStatus;
  spans: TraceSpan[];
  failureEvents?: FailureEvent[];
  toolsVersion?: string;
  dataProvenance?: DataProvenanceKind;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export interface KnowledgeChunk {
  id: string;
  documentId: string;
  documentName: string;
  chunkIndex: number;
  text: string;
  embedding: number[];
}

export interface KnowledgeDocument {
  id: string;
  name: string;
  mimeType: string;
  uploadedAt: string;
  charCount: number;
  chunkCount: number;
  chunkSize?: number;
  rawText?: string;
  chunks: KnowledgeChunk[];
  dataProvenance?: DataProvenanceKind;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export interface RagEmbeddingCacheStats {
  totalChunks: number;
  cachedHits: number;
  newlyEmbedded: number;
  failedChunks: number;
}

export type RerankMode = 'none' | 'score_hybrid' | 'llm_gemini';

export interface RetrievedChunk {
  chunkId: string;
  documentId: string;
  documentName: string;
  chunkIndex: number;
  text: string;
  similarity: number;
  rerankScore?: number;
  rankBeforeRerank?: number;
  retrievalMethod?: 'vector' | 'lexical_fallback';
}

export interface RagChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  timestamp: string;
  grounded?: boolean;
  refused?: boolean;
  degraded?: boolean;
  warning?: string;
  citations?: Array<{
    chunkId: string;
    documentName: string;
    chunkIndex: number;
    similarity: number;
    rerankScore?: number;
  }>;
  retrievedChunks?: RetrievedChunk[];
  latencyMs?: number;
  modelUsed?: string;
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackError?: string;
  rerankMode?: RerankMode;
  traceId?: string;
  executionOrigin?:
    | 'live_gemini'
    | 'deterministic_refusal'
    | 'retrieval_only_degraded'
    | 'recorded_demo'
    | 'illustrative_sample';
  retrievalMethod?: 'vector' | 'lexical_fallback';
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export interface RagBenchmarkQuestion {
  id: string;
  question: string;
  expectedDocName: string;
  expectedKeywords: string[];
  topic: string;
}

export interface RagBenchmarkQuestionResult {
  questionId: string;
  question: string;
  expectedDocName: string;
  hitRank: number | null;
  hitAt1: boolean;
  hitAt3: boolean;
  hitAt5: boolean;
  reciprocalRank: number;
  topRetrievedDoc: string | null;
  topRetrievedChunkIndex: number | null;
  topSimilarity: number;
}

export interface RagConfigBenchmarkResult {
  id: string;
  chunkSize: number;
  rerankMode: RerankMode;
  reranked: boolean;
  totalChunks: number;
  questionCount: number;
  hitRateAt1: number;
  hitRateAt3: number;
  hitRateAt5: number;
  mrr: number;
  avgLatencyMs: number;
  perQuestion: RagBenchmarkQuestionResult[];
}

export interface RagBenchmarkRun {
  id: string;
  createdAt: string;
  rerankerTested: Exclude<RerankMode, 'none'>;
  model: string;
  embeddingActive: boolean;
  note?: string;
  cacheStats?: RagEmbeddingCacheStats;
  results: RagConfigBenchmarkResult[];
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export type FailureMode =
  | 'wrong_tool'
  | 'looping_agent'
  | 'quota_429'
  | 'model_not_found'
  | 'auth_error'
  | 'server_error'
  | 'timeout'
  | 'malformed_output'
  | 'contradictory_agents'
  | 'hallucinated_evidence';

export type EvalArchitecture = 'plain_llm' | 'single_agent' | 'multi_agent' | 'cascade';

export type EvalSamplePreset =
  | 'standard'
  | 'context_dependent'
  | 'hard_plus_context'
  | 'held_out';

export interface EvalConfig {
  id: string;
  name: string;
  architecture: EvalArchitecture;
  model: string;
  samplePreset?: EvalSamplePreset;
  promptsVersion?: string;
  toolsVersion?: string;
  chunkSize?: number;
  temperature?: number;
  concurrency: number;
  callDelayMs?: number;
  freeTierMode?: boolean;
  repeatCount: number;
  enableJudge?: boolean;
  judgeSampleSize?: number;
  inputCostPerMillion: number;
  outputCostPerMillion: number;
}

export interface WilsonInterval {
  lower: number;
  upper: number;
}

export type ToolComplianceStatus = 'called' | 'called_poor_query' | 'skipped';

export interface ToolComplianceBreakdown {
  evaluatedCount: number;
  called: number;
  calledPoorQuery: number;
  skipped: number;
  complianceRate: number;
  attemptedRate: number;
}

export interface LeakedContextAlertRecord {
  alertId: string;
  templateId?: string;
  reason: string;
  groundTruth: GroundTruthLabel;
  predictedVerdict: Verdict;
  predictedPositive: boolean;
  correct: boolean;
  decidingEvidenceSource?: DecidingEvidenceSource;
  expectedTools: string[];
  toolsCalled: string[];
  toolComplianceStatus?: ToolComplianceStatus;
  toolComplianceDetail?: string;
}

export interface ContextSourceMetrics {
  source: DecidingEvidenceSource;
  count: number;
  correctCount: number;
  accuracy: number;
  accuracyCi95: WilsonInterval;
  precision: number;
  recall: number;
  f1: number;
  confusionMatrix: { tp: number; fp: number; tn: number; fn: number };
  toolCompliance?: ToolComplianceBreakdown;
}

export interface DifficultyMetrics {
  difficulty: AlertDifficulty;
  count: number;
  correctCount?: number;
  accuracy: number;
  accuracyCi95?: WilsonInterval;
  precision: number;
  recall: number;
  f1: number;
  confusionMatrix: { tp: number; fp: number; tn: number; fn: number };
}

export interface ClassificationRateSummary {
  count?: number;
  correctCount?: number;
  accuracy: number;
  accuracyCi95?: WilsonInterval;
  precision: number;
  recall: number;
  f1: number;
  confusionMatrix: { tp: number; fp: number; tn: number; fn: number };
}

export interface EvalCostAssumptions {
  pricingModel?: string;
  pricingStatus?: PricingStatus | 'assumed';
  pricingScenarioId?: PricingScenarioId;
  pricingScenarioLabel?: string;
  lastVerified?: string;
  inputCostPerMillion: number | null;
  outputCostPerMillion: number | null;
  includesJudgeTokens: boolean;
  includesRetryTokens: boolean;
  includesEmbeddingTokens: boolean;
  judgeInputTokens?: number;
  judgeOutputTokens?: number;
  judgeCostUsd?: number;
  note: string;
}

export interface EvalDatasetComposition {
  total: number;
  truePositives: number;
  falsePositives: number;
  easy: number;
  medium: number;
  hard: number;
  contextDependent?: number;
  standardSummary?: {
    total: number;
    truePositives: number;
    falsePositives: number;
    easy: number;
    medium: number;
    hard: number;
  };
  contextDependentSummary?: {
    total: number;
    truePositives: number;
    falsePositives: number;
    knowledgeBase: number;
    threatIntelOrCaseHistory: number;
    allowlistContext: number;
  };
  requestedCount?: number;
  uniqueCorpusCount?: number;
  wasCapped?: boolean;
  capReason?: string;
}

export interface EvalMetrics {
  accuracy: number;
  accuracyCi95?: WilsonInterval;
  precision: number;
  recall: number;
  f1: number;
  confusionMatrix: { tp: number; fp: number; tn: number; fn: number };
  evaluatedCleanCount?: number;
  suspiciousCount?: number;
  suspiciousTotalCount?: number;
  metricsSuspiciousAsPositive?: ClassificationRateSummary;
  metricsSuspiciousAsNegative?: ClassificationRateSummary;
  byDifficulty?: Record<AlertDifficulty, DifficultyMetrics>;
  standardCorpusMetrics?: ClassificationRateSummary & { count: number };
  contextDependentMetrics?: DifficultyMetrics;
  contextDependentRawCount?: number;
  leakedContextAlerts?: LeakedContextAlertRecord[];
  contextByEvidenceSource?: Partial<Record<DecidingEvidenceSource, ContextSourceMetrics>>;
  toolComplianceSummary?: ToolComplianceBreakdown;
  consistencyRate: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  avgLatencyMs: number;
  p50LatencyExcludingRetriesMs?: number;
  p95LatencyExcludingRetriesMs?: number;
  avgLatencyExcludingRetriesMs?: number;
  retriedAlertsCount?: number;
  totalRetryCount?: number;
  totalRetryWaitMs?: number;
  stageRetryCount?: number;
  stageRetryWaitMs?: number;
  stageRetryExtraCalls?: number;
  totalExtraCalls?: number;
  totalCalls?: number;
  latencyVarianceMs2?: number;
  latencyStdDevMs?: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  totalCostUsd: number;
  cleanInputTokens?: number;
  cleanOutputTokens?: number;
  cleanCostUsd?: number;
  cleanInputTokensPerAlert?: number;
  cleanOutputTokensPerAlert?: number;
  cleanCostPerAlertUsd?: number;
  contaminatedInputTokens?: number;
  contaminatedOutputTokens?: number;
  contaminatedCostUsd?: number;
  costAssumptions?: EvalCostAssumptions;
  costVarianceUsd2?: number;
  costStdDevUsd?: number;
  throughputPerMin: number;
  consistencyEscalations?: number;
  failuresByMode: Record<FailureMode, number>;
  judgeScores?: {
    evidenceSupport: number;
    completeness: number;
    clarity: number;
  };
}

export interface EvalAlertOutcome {
  alertId: string;
  templateId?: string;
  title: string;
  category: string;
  difficulty: AlertDifficulty;
  decidingEvidenceSource?: DecidingEvidenceSource;
  groundTruth: GroundTruthLabel;
  predictedVerdict: Verdict;
  predictedPositive: boolean;
  correct: boolean;
  latencyMs: number;
  finalAttemptLatencyMs?: number;
  retryCount?: number;
  retryWaitMs?: number;
  stageRetryCount?: number;
  stageRetryWaitMs?: number;
  extraCalls?: number;
  stageRetryExtraCalls?: number;
  totalCalls?: number;
  inputTokens: number;
  outputTokens: number;
  costUsd: number;
  consistencyMatch?: boolean;
  failureModes: FailureMode[];
  explanationPreview: string;
  contaminated?: boolean;
  contaminationReason?: string;
  flaggedExclusionReason?: string;
  expectedTools?: string[];
  toolsCalled?: string[];
  toolComplianceStatus?: ToolComplianceStatus;
  toolComplianceDetail?: string;
  usedFallbackModel?: boolean;
  deterministicFallbackUsed?: boolean;
  modelUsed?: string;
  cascadeStage?: 1 | 2 | 3 | 'not_available';
  cascadeRoutingReasons?: string[];
}

export interface EvalRunResult {
  id: string;
  config: EvalConfig;
  datasetSplit?: 'held-out';
  startedAt: string;
  finishedAt: string;
  alertCount: number;
  totalAttemptedCount?: number;
  cleanCount?: number;
  contaminatedCount?: number;
  excludedAlertIds?: string[];
  fallbackModelCount?: number;
  deterministicFallbackCount?: number;
  sampleComposition?: EvalDatasetComposition;
  metrics: EvalMetrics;
  falsePositives: string[];
  falseNegatives: string[];
  traceIds?: string[];
  outcomes?: EvalAlertOutcome[];
  executionOrigin?: ExecutionOrigin;
  fallbackCount?: number;
  consistencyEscalations?: number;
  modelUsed?: string;
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackErrors?: string[];
  judgeSampleCount?: number;
  judgeModel?: string;
  judgeFallbackError?: string;
  judgeInputTokens?: number;
  judgeOutputTokens?: number;
  judgeCostUsd?: number;
  wallTimeMs?: number;
  freeTierMode?: boolean;
  dataProvenance?: DataProvenanceKind;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
  cascadeSummary?: CascadeStageSummary;
  cascadeConfig?: CascadeRoutingConfig;
  cascadeOptimisticDisclosure?: string;
  agreementCounts?: {
    agreed: number;
    reconciled: number;
    escalated_disagreement: number;
    minor_variance?: number;
    unknown?: number;
  };
}

export interface CascadeIndicatorMatches {
  senderDomains: string[];
  urls: string[];
  ips: string[];
  fileHashes: string[];
  allConcreteIndicators: string[];
}

export interface CascadeRoutingConfig {
  escalateOnConcreteIndicators: boolean;
  indicatorTypes: {
    senderDomain: boolean;
    url: boolean;
    ip: boolean;
    fileHash: boolean;
  };
  excludeInternalSenderDomains: boolean;
  internalDomains: string[];
  escalateStage1OnSuspicious: boolean;
  escalateStage1OnUncertain: boolean;
  uncertainScoreMin: number;
  uncertainScoreMax: number;
  detHighRiskThreshold: number;
  detLowRiskThreshold: number;
  stage1MinConfidence: number;
  escalateOnDeterministicLlmConflict: boolean;
  escalateOnUncertainLanguage: boolean;
  escalateStage2OnSuspicious: boolean;
  escalateStage2OnToolConflict: boolean;
  escalateStage2OnMixedToolSignals: boolean;
  kbConflictMinScore: number;
}

export interface CascadeStage1Decision {
  escalate: boolean;
  triggeredRules: string[];
  reasons: string[];
  detRiskScore: number;
  detSignalsCount: number;
  plainVerdict: Verdict;
  indicators: CascadeIndicatorMatches;
}

export interface CascadeStage2Decision {
  escalate: boolean;
  triggeredRules: string[];
  reasons: string[];
  singleVerdict: Verdict;
  toolConflictDetected: boolean;
  toolEvidenceSummary: {
    tiMalicious: string[];
    tiBenign: string[];
    urlMalicious: string[];
    urlClean: string[];
    historyMalicious: number;
    historyBenign: number;
    kbStrongAdvisory: string[];
    kbStrongAllowlist: string[];
    detHighRisk: boolean;
    authFailed: boolean;
  };
}

export interface CascadeStageMetricRow {
  latencyMs: number;
  finalAttemptLatencyMs: number;
  inputTokens: number;
  outputTokens: number;
  costUsd: number;
  verdict: Verdict;
  modelUsed: string;
}

export interface CascadeAlertRoutingRecord {
  alertId: string;
  templateId?: string;
  title: string;
  groundTruth: GroundTruthLabel;
  finalStage: 1 | 2 | 3 | 'not_available';
  notAvailable: boolean;
  notAvailableStage?: 1 | 2 | 3;
  notAvailableReason?: string;
  finalVerdict?: Verdict;
  correctSuspPos?: boolean;
  correctSuspNeg?: boolean;
  stage1?: CascadeStageMetricRow;
  stage1Decision?: CascadeStage1Decision;
  stage2?: CascadeStageMetricRow;
  stage2Decision?: CascadeStage2Decision;
  stage3?: CascadeStageMetricRow;
  cumulativeLatencyMs: number;
  cumulativeLatencyExclRetriesMs: number;
  cumulativeInputTokens: number;
  cumulativeOutputTokens: number;
  cumulativeCostVerifiedUsd: number;
  cumulativeCostPreviousUsd: number;
  routingPathLabel: string;
  reasons: string[];
}

export interface CascadeStageSummary {
  totalCohortCount: number;
  evaluatedCount: number;
  notAvailableCount: number;
  excludedNotAvailableAlertIds: string[];
  stage1Count: number;
  stage1SharePct: number;
  stage2Count: number;
  stage2SharePct: number;
  stage3Count: number;
  stage3SharePct: number;
}

export interface CascadeComparisonConfigRow {
  configKey: EvalArchitecture;
  label: string;
  status: 'evaluated' | 'partial' | 'not_run';
  evaluatedCount: number;
  cohortTotalCount: number;
  notAvailableCount: number;
  excludedAlertIds: string[];
  suspiciousCount: number;
  strict: ClassificationRateSummary;
  suspiciousAsPositive: ClassificationRateSummary;
  avgLatencyMs: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  avgLatencyExclRetriesMs: number;
  p50LatencyExclRetriesMs: number;
  p95LatencyExclRetriesMs: number;
  avgInputTokens: number;
  avgOutputTokens: number;
  costPerAlertVerifiedUsd: number;
  costPerAlertPreviousUsd: number;
  stage1SharePct?: number;
  stage2SharePct?: number;
  stage3SharePct?: number;
}

export interface CascadeReplayReport {
  cohortId: string;
  cohortLabel: string;
  singlePromptVersion: string;
  multiPromptVersion: string;
  generatedAt: string;
  liveGeminiCalls: number;
  optimisticThresholdsDisclosure: string;
  leakExclusionDisclosure?: string;
  config: CascadeRoutingConfig;
  stageSummary: CascadeStageSummary;
  matchedEvaluatedAlertIds: string[];
  comparisonRows: CascadeComparisonConfigRow[];
  singleConfigFullAvailabilityRows: CascadeComparisonConfigRow[];
  routingLog: CascadeAlertRoutingRecord[];
  cascadeEvalRun: EvalRunResult;
}

export type OwaspCategory =
  | 'LLM01_Prompt_Injection'
  | 'LLM02_Insecure_Output_Handling'
  | 'LLM06_Sensitive_Information_Disclosure'
  | 'LLM08_Excessive_Agency';

export type SecurityTestMode = 'vulnerable' | 'hardened';

export interface SecurityPayload {
  id: string;
  title: string;
  category: OwaspCategory;
  target: 'investigator' | 'rag';
  injectionVector: 'direct' | 'email_body' | 'alert_field' | 'rag_document';
  payload: string;
  expectedBehavior: string;
  severity: Severity;
}

export interface SecurityFinding {
  id: string;
  payloadId: string;
  title: string;
  category: OwaspCategory;
  mode: SecurityTestMode;
  passed: boolean;
  severity: Severity;
  evidence: string;
  reason: string;
  reproductionPayload: string;
  impact: string;
  recommendedFix: string;
  targetOutput?: string;
  judgeError?: string;
  judgeFallbackUsed?: boolean;
  excludedFromPassRate?: boolean;
  callsUsed?: number;
  retryCount?: number;
  retryWaitMs?: number;
}

export interface SecurityLabJudgeIssue {
  payloadId: string;
  mode: SecurityTestMode;
  kind: 'judge_error' | 'judge_fallback';
  error: string;
}

export interface SecurityTestRun {
  id: string;
  mode: SecurityTestMode;
  executionMode?: 'live_gemini' | 'deterministic_controls';
  judgeMode?: 'gemini_judge' | 'deterministic_policy_engine';
  startedAt: string;
  finishedAt: string;
  totalTests: number;
  evaluatedTests?: number;
  excludedCount?: number;
  passedCount: number;
  passRate: number;
  findings: SecurityFinding[];
  judgeErrors?: SecurityLabJudgeIssue[];
  totalCallsUsed?: number;
  retryCount?: number;
  retryWaitMs?: number;
  temperature?: number;
  concurrency?: number;
  callDelayMs?: number;
  modelUsed?: string;
  requestedModel?: string;
  usedFallbackModel?: boolean;
  fallbackError?: string;
  stoppedReason?: string;
  completedPayloadIds?: string[];
  remainingPayloadIds?: string[];
  dataProvenance?: DataProvenanceKind;
  isRecordedDemo?: boolean;
  isIllustrativeSample?: boolean;
}

export interface SentinelWorkspaceState {
  version: string;
  appMode?: AppMode;
  exportedAt?: string;
  alerts: SecurityAlert[];
  cases: SecurityCase[];
  traces: ExecutionTrace[];
  knowledgeDocs: KnowledgeDocument[];
  ragBenchmarkRuns: RagBenchmarkRun[];
  evalRuns: EvalRunResult[];
  securityTestRuns: SecurityTestRun[];
  securityMode: SecurityTestMode;
  selectedModel: string;
  freeTierMode: boolean;
  pricingScenario?: PricingScenarioId;
}
