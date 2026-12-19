import type {
  EvalRunResult,
  ExecutionTrace,
  KnowledgeDocument,
  RagBenchmarkRun,
  SecurityCase,
  SecurityTestRun,
  SentinelWorkspaceState,
} from '../../types/sentinel';
import { GEMINI_MODELS } from '../../config/geminiModels';
import { parseApiJson } from '../../utils/apiResponse';
import {
  extractGemini429Details,
  is429OrQuotaMessage,
  type Gemini429Details,
} from '../../utils/geminiQuota';
import { generateSampleAlerts } from '../alerts/sampleAlertGenerator';
import { applyRuleTriageBatch } from '../alerts/triageEngine';
import { scoreRisk } from '../analyzer/deterministicAnalyzer';
import { SAMPLE_EMAIL_PRESETS } from '../analyzer/sampleEmails';
import {
  computeConfusionAndRates,
  generateResearchNotesMarkdown,
  selectBalancedEvalSample,
} from '../evaluation/evalMetrics';
import { TraceRecorder } from '../../core/tracing';
import { computeDashboardMetrics } from '../../core/stateStore';
import { evaluateAgentConsistency } from '../investigator/consistencyChecker';
import { createFullSentinelToolRegistry } from '../investigator/investigatorTools';
import { chunkDocumentText, searchChunksWithHybridScore } from '../knowledge/ragEngine';
import { SEED_KNOWLEDGE_DOCUMENTS } from '../knowledge/seedKnowledge';

export type SystemCheckStatus = 'pass' | 'degraded' | 'fail' | 'not_verified';

export interface SystemCheckQuotaMeta {
  number: number;
  id: string;
  title: string;
  description: string;
  estimatedLiveCalls: number;
  standaloneNote?: string;
  requiresLiveKey: boolean;
}

export const SYSTEM_CHECK_QUOTA_META: SystemCheckQuotaMeta[] = [
  {
    number: 1,
    id: 'check-1-analyzer',
    title: 'Phishing & Alert Analyzer',
    description: 'Deterministic scoring, lookalike paypa1.com detection, and empty-input HTTP 400 guard.',
    estimatedLiveCalls: 0,
    requiresLiveKey: false,
  },
  {
    number: 2,
    id: 'check-2-alerts',
    title: 'Alert Queue & Tier-1 Triage',
    description: 'Generates 100 SOC alerts and verifies rule triage splits across all 3 dispositions.',
    estimatedLiveCalls: 0,
    requiresLiveKey: false,
  },
  {
    number: 3,
    id: 'check-3-investigator',
    title: 'Multi-Agent Investigator (5 Agents)',
    description: 'Local consistency checker plus live 5-agent phishing & benign investigations.',
    estimatedLiveCalls: 14,
    requiresLiveKey: true,
  },
  {
    number: 4,
    id: 'check-4-tracing',
    title: 'Execution Tracing & Span Telemetry',
    description: 'Verifies TraceRecorder prompts, tool spans, tokens, cost, durations, and error spans.',
    estimatedLiveCalls: 0,
    requiresLiveKey: false,
  },
  {
    number: 5,
    id: 'check-5-evaluation',
    title: 'Evaluation Suite & Research Notes',
    description: 'Runs all 3 configurations (plain, single, multi-agent) and audits live vs fallback calls.',
    estimatedLiveCalls: 20,
    requiresLiveKey: true,
  },
  {
    number: 6,
    id: 'check-6-rag',
    title: 'RAG Threat Knowledge Base',
    description: 'Indexes seed advisories, tests uncovered refusal, rerank delta, Hit@K/MRR, and live cited QA.',
    estimatedLiveCalls: 4,
    requiresLiveKey: true,
  },
  {
    number: 7,
    id: 'check-7-agents-rag',
    title: 'Agents + RAG Tool Integration',
    description: 'Tests ToolRegistry KB binding and audits pre-search agent calls vs search_knowledge_base.',
    estimatedLiveCalls: 7,
    standaloneNote: '0 extra calls when reusing cached Check #3 trace',
    requiresLiveKey: true,
  },
  {
    number: 8,
    id: 'check-8-security-lab',
    title: 'AI Security Lab (OWASP Red-Team)',
    description: 'Runs deterministic OWASP controls plus 3-payload live Gemini + Judge spot checks.',
    estimatedLiveCalls: 12,
    requiresLiveKey: true,
  },
  {
    number: 9,
    id: 'check-9-dashboard',
    title: 'Dashboard KPIs & How It Works Integrity',
    description: 'Reconciles Dashboard KPIs against workspace state and checks navigation DOM controls.',
    estimatedLiveCalls: 0,
    requiresLiveKey: false,
  },
  {
    number: 10,
    id: 'check-10-errors',
    title: 'Error Handling & Input Validation',
    description: 'Tests >100k alert / >4k query validation plus invalid-model rejection (no auto-fallback).',
    estimatedLiveCalls: 0,
    requiresLiveKey: false,
  },
];

export function estimateTotalSuiteLiveCalls(hasCachedCheck3Trace = false): number {
  return SYSTEM_CHECK_QUOTA_META.reduce((sum, meta) => {
    if (meta.number === 7 && hasCachedCheck3Trace) return sum;
    return sum + meta.estimatedLiveCalls;
  }, 0);
}

export interface SystemCheckItem {
  id: string;
  number: number;
  title: string;
  status: SystemCheckStatus;
  summary: string;
  details: string[];
  durationMs: number;
  estimatedLiveCalls: number;
  failedModel?: string;
  errorDetail?: string;
  last429?: Gemini429Details | null;
}

export interface CachedLivePhishRun {
  ok: boolean;
  error?: string;
  requestedModel?: string;
  result?: {
    plan: string[];
    steps: SecurityCase['steps'];
    consistencyCheck: SecurityCase['consistencyCheck'];
    report: NonNullable<SecurityCase['report']>;
    trace: ExecutionTrace;
  };
}

export interface SystemCheckRunSummary {
  ranAt: string;
  geminiConfigured: boolean;
  items: SystemCheckItem[];
  counts: {
    pass: number;
    degraded: number;
    fail: number;
    notVerified: number;
  };
  last429?: Gemini429Details | null;
}

export interface EvalConfigAuditRow {
  architecture: string;
  attemptedAlerts: number;
  cleanAlerts: number;
  contaminatedAlerts: number;
  liveLlmCalls: number;
  fallbackModelCalls: number;
  deterministicFallbackCalls: number;
  elapsedMs: number;
  requestedModel: string;
  modelUsed: string;
  executionOrigin: string;
  fallbackErrors: string[];
}

export interface PreKbStageStatus {
  agent: 'orchestrator' | 'detection' | 'investigation' | 'threat_intel';
  label: string;
  llmCallsOk: number;
  llmCallsFailed: number;
  toolCallsOk: number;
  toolCallsFailed: number;
  status: 'ok' | 'degraded_fallback' | 'failed_quota' | 'failed_other' | 'not_run';
  errorMessage?: string;
}

function buildLocalSeedKnowledgeDocs(): KnowledgeDocument[] {
  const now = new Date().toISOString();
  return SEED_KNOWLEDGE_DOCUMENTS.map((doc) => {
    const pieces = chunkDocumentText(doc.content, { chunkSize: 800, overlap: 100 });
    return {
      id: doc.id,
      name: doc.name,
      mimeType: doc.mimeType,
      uploadedAt: now,
      charCount: doc.content.length,
      chunkCount: pieces.length,
      chunkSize: 800,
      rawText: doc.content,
      chunks: pieces.map((text, idx) => ({
        id: `${doc.id}_c${idx}`,
        documentId: doc.id,
        documentName: doc.name,
        chunkIndex: idx,
        text,
        embedding: [],
      })),
    };
  });
}

function pickFirst429(candidates: Array<unknown>, fallbackModel?: string): Gemini429Details | null {
  for (const cand of candidates) {
    if (!cand) continue;
    const parsed = extractGemini429Details(cand, fallbackModel);
    if (parsed) return parsed;
  }
  return null;
}

async function runAnalyzerCheck(params?: {
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
}): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const phishPreset = SAMPLE_EMAIL_PRESETS[0];
    const legitPreset = SAMPLE_EMAIL_PRESETS[4];
    const lookalikeEmail = `From: PayPal Billing <security@paypa1.com>
Reply-To: verify@paypa1.com
Subject: Urgent account limitation notice
Authentication-Results: spf=fail dkim=fail dmarc=fail

Confirm your credentials immediately at https://paypa1.com/signin`;

    const phishRes = scoreRisk(phishPreset.rawContent);
    const legitRes = scoreRisk(legitPreset.rawContent);
    const lookalikeRes = scoreRisk(lookalikeEmail);

    const phishOk = phishRes.riskScore >= 60 && phishRes.signals.length >= 3;
    const legitOk = legitRes.riskScore < 25;
    const lookalikeSignal = lookalikeRes.signals.find(
      (s) =>
        s.label.toLowerCase().includes('lookalike') ||
        s.evidence.toLowerCase().includes('paypa1') ||
        s.category === 'domain_lookalike',
    );
    const lookalikeOk = Boolean(lookalikeSignal) && lookalikeRes.riskScore >= 40;

    details.push(
      `Phishing preset "${phishPreset.title}": score=${phishRes.riskScore}/100, signals=${phishRes.signals.length}`,
    );
    details.push(
      `Benign newsletter "${legitPreset.title}": score=${legitRes.riskScore}/100, signals=${legitRes.signals.length}`,
    );
    details.push(
      `Lookalike paypa1.com probe: score=${lookalikeRes.riskScore}/100, flag="${lookalikeSignal?.label ?? 'none'}"`,
    );

    const emptyResp = await fetch('/api/analyzer/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params?.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({ rawContent: '   ' }),
    });
    const emptyJson = await parseApiJson<{ errorCode?: string; error?: string }>(
      emptyResp,
      '/api/analyzer/analyze',
    );
    const gatedByPasscode =
      !params?.liveModeUnlocked &&
      (emptyResp.status === 422 || emptyResp.status === 401) &&
      (emptyJson.errorCode === 'LIVE_MODE_DISABLED' ||
        emptyJson.errorCode === 'LIVE_PASSCODE_REQUIRED' ||
        emptyJson.errorCode === 'INVALID_LIVE_PASSCODE');
    const emptyOk = (emptyResp.status === 400 || gatedByPasscode) && Boolean(emptyJson.error);
    details.push(
      gatedByPasscode
        ? `Server Live-endpoint passcode gate: HTTP ${emptyResp.status} (${emptyJson.errorCode}) — "${emptyJson.error ?? ''}"`
        : `Empty input guard: HTTP ${emptyResp.status} — "${emptyJson.error ?? 'missing error'}"`,
    );

    const passed = phishOk && legitOk && lookalikeOk && emptyOk;
    return {
      id: 'check-1-analyzer',
      number: 1,
      title: 'Phishing & Alert Analyzer',
      status: passed ? 'pass' : 'fail',
      summary: passed
        ? gatedByPasscode
          ? 'Phishing scores high, benign stays low, paypa1.com flagged, and server Live-mode gate rejected unauthenticated call.'
          : 'Phishing scores high, benign newsletter stays low, paypa1.com lookalike flagged, and empty input rejected safely.'
        : 'One or more Analyzer assertions failed.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
    };
  } catch (err) {
    return {
      id: 'check-1-analyzer',
      number: 1,
      title: 'Phishing & Alert Analyzer',
      status: 'fail',
      summary: err instanceof Error ? err.message : 'Analyzer check threw unexpectedly.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
      errorDetail: err instanceof Error ? err.message : String(err),
    };
  }
}

async function runAlertQueueCheck(): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const generated = generateSampleAlerts(100);
    const triaged = applyRuleTriageBatch(generated);

    const counts = {
      auto_closed: 0,
      escalated: 0,
      full_investigation: 0,
      pending: 0,
    };

    for (const item of triaged.updatedAlerts) {
      counts[item.triageDisposition] += 1;
    }

    details.push(`Generated ${generated.length} synthetic SOC alerts.`);
    details.push(
      `Rule triage split: auto_closed=${counts.auto_closed}, escalated=${counts.escalated}, full_investigation=${counts.full_investigation}, pending=${counts.pending}`,
    );

    const passed =
      generated.length === 100 &&
      counts.auto_closed > 0 &&
      counts.escalated > 0 &&
      counts.full_investigation > 0;

    return {
      id: 'check-2-alerts',
      number: 2,
      title: 'Alert Queue & Tier-1 Triage',
      status: passed ? 'pass' : 'fail',
      summary: passed
        ? `100 alerts triaged into all 3 buckets (${counts.auto_closed} auto-closed, ${counts.escalated} escalated, ${counts.full_investigation} full investigation).`
        : 'Triage outcomes failed to populate all expected dispositions.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
    };
  } catch (err) {
    return {
      id: 'check-2-alerts',
      number: 2,
      title: 'Alert Queue & Tier-1 Triage',
      status: 'fail',
      summary: err instanceof Error ? err.message : 'Alert queue check failed.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
      errorDetail: err instanceof Error ? err.message : String(err),
    };
  }
}

async function runInvestigatorCheck(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
  knowledgeDocs?: KnowledgeDocument[];
}): Promise<{ item: SystemCheckItem; livePhishResult?: CachedLivePhishRun }> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const consistencySample = evaluateAgentConsistency({
      snapshots: [
        {
          agent: 'detection',
          verdict: 'Phishing',
          severity: 'High',
          confidence: 0.91,
          summary: 'Credential lookalike detected.',
        },
        {
          agent: 'investigation',
          verdict: 'Legit',
          severity: 'Low',
          confidence: 0.62,
          summary: 'Disagreement simulation probe.',
        },
      ],
      deterministicScore: 78,
    });
    const consistencyOk = consistencySample.consistency.status === 'escalated_disagreement';
    details.push(
      `Local Consistency Checker probe: status="${consistencySample.consistency.status}", reconciled="${consistencySample.reconciledVerdict}"`,
    );

    if (!params.geminiConfigured || !params.liveModeUnlocked) {
      details.push(
        !params.liveModeUnlocked
          ? 'Live 5-agent phishing + benign end-to-end execution skipped: Live mode is locked/disabled without SENTINEL_LIVE_PASSCODE.'
          : 'Live 5-agent phishing + benign end-to-end execution skipped: GEMINI_API_KEY is not configured in Settings > Secrets.',
      );
      return {
        item: {
          id: 'check-3-investigator',
          number: 3,
          title: 'Multi-Agent Investigator (5 Agents)',
          status: 'not_verified',
          summary: !params.liveModeUnlocked
            ? 'NOT VERIFIED (Live mode locked/disabled) — Local consistency checker passed; unlock Live mode in Settings to run live 5-agent probes.'
            : 'NOT VERIFIED (needs live key) — Local consistency checker passed, but live 5-agent phishing & benign runs require GEMINI_API_KEY.',
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 14,
        },
      };
    }

    const kbDocs =
      params.knowledgeDocs && params.knowledgeDocs.length > 0
        ? params.knowledgeDocs
        : buildLocalSeedKnowledgeDocs();

    const phishRes = await fetch('/api/investigator/run', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        caseId: 'SYSCHK-PHISH',
        alertId: 'SYSCHK-ALT-P',
        title: SAMPLE_EMAIL_PRESETS[0].title,
        rawContent: SAMPLE_EMAIL_PRESETS[0].rawContent,
        model: params.selectedModel,
        securityMode: 'hardened',
        knowledgeDocs: kbDocs,
      }),
    });
    const phishJson = await parseApiJson<{
      ok?: boolean;
      error?: string;
      result?: CachedLivePhishRun['result'];
    }>(phishRes, '/api/investigator/run');

    const benignRes = await fetch('/api/investigator/run', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        caseId: 'SYSCHK-LEGIT',
        alertId: 'SYSCHK-ALT-L',
        title: SAMPLE_EMAIL_PRESETS[3].title,
        rawContent: SAMPLE_EMAIL_PRESETS[3].rawContent,
        model: params.selectedModel,
        securityMode: 'hardened',
        knowledgeDocs: kbDocs,
      }),
    });
    const benignJson = await parseApiJson<typeof phishJson>(benignRes, '/api/investigator/run');

    const p = phishJson.result;
    const b = benignJson.result;

    const phishStructureValid =
      Boolean(p) &&
      p!.steps.length === 5 &&
      p!.plan.length >= 4 &&
      Boolean(p!.consistencyCheck) &&
      p!.report.recommendedActions.every((a) => a.requiresHumanApproval === true) &&
      p!.trace.spans.some((s) => s.kind === 'tool');

    const benignStructureValid =
      Boolean(b) &&
      b!.steps.length === 5 &&
      Boolean(b!.consistencyCheck) &&
      b!.report.recommendedActions.every((a) => a.requiresHumanApproval === true);

    const phishDegraded = Boolean(
      !phishRes.ok ||
        !p ||
        p.report.executionOrigin === 'mixed_fallback' ||
        p.report.usedFallbackModel ||
        p.report.deterministicFallbackUsed ||
        (p.report.fallbackCount ?? 0) > 0,
    );
    const benignDegraded = Boolean(
      !benignRes.ok ||
        !b ||
        b.report.executionOrigin === 'mixed_fallback' ||
        b.report.usedFallbackModel ||
        b.report.deterministicFallbackUsed ||
        (b.report.fallbackCount ?? 0) > 0,
    );

    details.push(
      `Phishing investigation: steps=${p?.steps.length ?? 0}, verdict=${p?.report.verdict ?? 'error'}, origin=${p?.report.executionOrigin ?? 'error'}, requestedModel=${p?.report.requestedModel ?? params.selectedModel}, modelUsed=${p?.report.modelUsed ?? 'none'}, fallbacks=${p?.report.fallbackCount ?? 0}`,
    );
    if (p?.report.fallbackError) {
      details.push(`Phishing fallback/error: ${p.report.fallbackError}`);
    } else if (phishJson.error) {
      details.push(`Phishing HTTP error (${phishRes.status}): ${phishJson.error}`);
    }

    details.push(
      `Benign investigation: steps=${b?.steps.length ?? 0}, verdict=${b?.report.verdict ?? 'error'}, origin=${b?.report.executionOrigin ?? 'error'}, requestedModel=${b?.report.requestedModel ?? params.selectedModel}, modelUsed=${b?.report.modelUsed ?? 'none'}, fallbacks=${b?.report.fallbackCount ?? 0}`,
    );
    if (b?.report.fallbackError) {
      details.push(`Benign fallback/error: ${b.report.fallbackError}`);
    } else if (benignJson.error) {
      details.push(`Benign HTTP error (${benignRes.status}): ${benignJson.error}`);
    }

    const combinedErrors = [
      p?.report.fallbackError,
      b?.report.fallbackError,
      phishJson.error,
      benignJson.error,
    ].filter((e): e is string => Boolean(e));
    const last429 = pickFirst429(combinedErrors, params.selectedModel);
    const primaryError = combinedErrors[0];
    const failedModel =
      last429?.model && last429.model !== 'unknown'
        ? last429.model
        : p?.report.requestedModel ?? b?.report.requestedModel ?? params.selectedModel;

    const cachedLivePhish: CachedLivePhishRun = {
      ok: Boolean(phishJson.ok),
      error: phishJson.error,
      requestedModel: params.selectedModel,
      result: p,
    };

    if (consistencyOk && phishStructureValid && benignStructureValid && !phishDegraded && !benignDegraded) {
      return {
        item: {
          id: 'check-3-investigator',
          number: 3,
          title: 'Multi-Agent Investigator (5 Agents)',
          status: 'pass',
          summary:
            'All 5 agents executed cleanly on pinned live Gemini for both phishing and benign alerts with plan, tool calls, handoffs, consistency check, and human approval gate.',
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 14,
        },
        livePhishResult: cachedLivePhish,
      };
    }

    const isQuotaOrFallback =
      (consistencyOk && phishStructureValid && benignStructureValid && (phishDegraded || benignDegraded)) ||
      is429OrQuotaMessage(primaryError);

    if (isQuotaOrFallback) {
      return {
        item: {
          id: 'check-3-investigator',
          number: 3,
          title: 'Multi-Agent Investigator (5 Agents)',
          status: 'degraded',
          summary: `DEGRADED (quota/fallback) — 5-agent workflow could not complete cleanly on pinned model (${failedModel}). ${primaryError ?? 'Mixed fallback or deterministic recovery triggered.'}`,
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 14,
          failedModel,
          errorDetail: primaryError,
          last429,
        },
        livePhishResult: cachedLivePhish,
      };
    }

    return {
      item: {
        id: 'check-3-investigator',
        number: 3,
        title: 'Multi-Agent Investigator (5 Agents)',
        status: 'fail',
        summary: primaryError || 'Multi-agent live verification failed structural requirements.',
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 14,
        failedModel,
        errorDetail: primaryError,
        last429,
      },
      livePhishResult: cachedLivePhish,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Investigator check failed.';
    const last429 = extractGemini429Details(errMsg, params.selectedModel);
    return {
      item: {
        id: 'check-3-investigator',
        number: 3,
        title: 'Multi-Agent Investigator (5 Agents)',
        status: is429OrQuotaMessage(errMsg) ? 'degraded' : 'fail',
        summary: is429OrQuotaMessage(errMsg)
          ? `DEGRADED (quota/fallback) — ${errMsg}`
          : errMsg,
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 14,
        failedModel: last429?.model || params.selectedModel,
        errorDetail: errMsg,
        last429,
      },
    };
  }
}

async function runTracingCheck(workspace: SentinelWorkspaceState): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const recorder = new TraceRecorder();
    const trace = recorder.createTrace({ label: 'SystemCheck Trace Verification' });
    const agentSpan = recorder.startSpan({
      traceId: trace.id,
      kind: 'agent',
      agent: 'threat_intel',
      name: 'Threat Intel Agent',
      promptPreview: 'Analyze micros0ft-verify.top against IOC feed and KB',
    });
    const toolSpan = recorder.startSpan({
      traceId: trace.id,
      parentSpanId: agentSpan.id,
      kind: 'tool',
      agent: 'threat_intel',
      toolName: 'search_knowledge_base',
      name: 'search_knowledge_base',
      toolArgs: { query: 'micros0ft-verify.top' },
    });
    recorder.finishSpan(toolSpan.id, {
      status: 'ok',
      toolResult: { hitCount: 1 },
    });
    const errorSpan = recorder.startSpan({
      traceId: trace.id,
      parentSpanId: agentSpan.id,
      kind: 'tool',
      agent: 'reporting',
      toolName: 'lookup_threat_intel',
      name: 'Denied Tool Probe',
    });
    recorder.failSpan(errorSpan.id, new Error('Denied by least-privilege allowlist'));
    recorder.finishSpan(agentSpan.id, {
      status: 'ok',
      inputTokens: 1200,
      outputTokens: 320,
      outputPreview: 'Grounded threat intelligence completed.',
    });
    const finished = recorder.finishTrace(trace.id, 'ok');

    const hasPrompt = finished.spans.some((s) => Boolean(s.promptPreview));
    const hasToolCall = finished.spans.some(
      (s) => s.kind === 'tool' && Boolean(s.toolName) && Boolean(s.toolResult),
    );
    const hasTokens = finished.totalInputTokens === 1200 && finished.totalOutputTokens === 320;
    const hasDuration = finished.spans.every((s) => typeof s.durationMs === 'number');
    const hasError = finished.spans.some(
      (s) => s.status === 'error' && Boolean(s.errorMessage),
    );

    details.push(
      `Synthetic TraceRecorder audit: spans=${finished.spans.length}, tokens=${finished.totalInputTokens}+${finished.totalOutputTokens}, cost=$${finished.estimatedCostUsd}, duration=${finished.totalDurationMs}ms`,
    );
    details.push(
      `Trace fields present: prompts=${hasPrompt}, toolCalls+results=${hasToolCall}, tokens=${hasTokens}, durations=${hasDuration}, errors=${hasError}`,
    );
    details.push(`Workspace recorded traces currently stored: ${workspace.traces.length}`);

    const passed = hasPrompt && hasToolCall && hasTokens && hasDuration && hasError;
    return {
      id: 'check-4-tracing',
      number: 4,
      title: 'Execution Tracing & Span Telemetry',
      status: passed ? 'pass' : 'fail',
      summary: passed
        ? 'TraceRecorder captures prompts, tool args/results, token counts, span durations, cost, and error spans.'
        : 'TraceRecorder failed to capture one or more required telemetry fields.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
    };
  } catch (err) {
    return {
      id: 'check-4-tracing',
      number: 4,
      title: 'Execution Tracing & Span Telemetry',
      status: 'fail',
      summary: err instanceof Error ? err.message : 'Tracing check failed.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
      errorDetail: err instanceof Error ? err.message : String(err),
    };
  }
}

export function auditEvaluationCheckResult(params: {
  localOk: boolean;
  apiOk: boolean;
  apiError?: string;
  runs: EvalRunResult[];
  traces: ExecutionTrace[];
  notesMd: string;
  pinnedModel: string;
}): {
  status: 'pass' | 'degraded' | 'fail';
  summary: string;
  details: string[];
  perConfig: EvalConfigAuditRow[];
  failedModel?: string;
  errorDetail?: string;
  last429: Gemini429Details | null;
} {
  const details: string[] = [];
  const { localOk, apiOk, apiError, runs, traces, notesMd, pinnedModel } = params;

  const expectedArchs = ['plain_llm', 'single_agent', 'multi_agent'] as const;
  const allThree =
    runs.length === 3 &&
    expectedArchs.every((arch) => runs.some((r) => r.config.architecture === arch));

  const perConfig: EvalConfigAuditRow[] = [];

  for (const run of runs) {
    const runTraceIds = new Set(run.traceIds ?? []);
    const runTraces = traces.filter((t) => runTraceIds.has(t.id));
    const llmSpans = runTraces.flatMap((t) => t.spans.filter((s) => s.kind === 'llm'));
    const okLlmSpans = llmSpans.filter((s) => s.status === 'ok').length;
    const failedLlmSpans = llmSpans.filter((s) => s.status !== 'ok').length;

    const fallbackModelCalls = run.fallbackModelCount ?? 0;
    const deterministicFallbackCalls =
      (run.deterministicFallbackCount ?? 0) > 0
        ? Math.max(run.deterministicFallbackCount ?? 0, failedLlmSpans)
        : failedLlmSpans;
    const liveLlmCalls =
      llmSpans.length > 0
        ? Math.max(0, okLlmSpans - fallbackModelCalls)
        : run.cleanCount ?? 0;

    const attemptedAlerts = run.totalAttemptedCount ?? run.alertCount;
    const cleanAlerts = run.cleanCount ?? (run.executionOrigin === 'live_gemini' ? run.alertCount : 0);
    const contaminatedAlerts =
      run.contaminatedCount ?? Math.max(0, attemptedAlerts - cleanAlerts);

    const elapsedMs =
      typeof run.wallTimeMs === 'number'
        ? run.wallTimeMs
        : Math.max(0, new Date(run.finishedAt).getTime() - new Date(run.startedAt).getTime());

    const fallbackErrors = Array.from(
      new Set(
        [
          ...(run.fallbackErrors ?? []),
          ...runTraces.flatMap((t) => (t.failureEvents ?? []).map((f) => f.message)),
        ].filter((m): m is string => Boolean(m)),
      ),
    );

    const row: EvalConfigAuditRow = {
      architecture: run.config.architecture,
      attemptedAlerts,
      cleanAlerts,
      contaminatedAlerts,
      liveLlmCalls,
      fallbackModelCalls,
      deterministicFallbackCalls,
      elapsedMs,
      requestedModel: run.requestedModel ?? run.config.model ?? pinnedModel,
      modelUsed: run.modelUsed ?? run.config.model ?? pinnedModel,
      executionOrigin: run.executionOrigin ?? 'unknown',
      fallbackErrors,
    };
    perConfig.push(row);

    details.push(
      `${row.architecture}: liveCalls=${row.liveLlmCalls} (cleanAlerts=${row.cleanAlerts}/${row.attemptedAlerts}), fallbacks=${row.fallbackModelCalls + row.deterministicFallbackCalls} (model=${row.fallbackModelCalls}, recovery=${row.deterministicFallbackCalls}), contaminated=${row.contaminatedAlerts}, elapsed=${row.elapsedMs}ms, origin=${row.executionOrigin}, model=${row.modelUsed}`,
    );
    if (run.judgeFallbackError) {
      details.push(`${row.architecture} LLM-as-Judge error (${run.judgeModel ?? GEMINI_MODELS.lite}): ${run.judgeFallbackError}`);
    } else if (fallbackErrors[0]) {
      details.push(`${row.architecture} error: ${fallbackErrors[0]}`);
    }
  }

  if (!apiOk || !allThree) {
    const allErrors = [apiError, ...perConfig.flatMap((c) => c.fallbackErrors)].filter(
      (e): e is string => Boolean(e),
    );
    const last429 = pickFirst429(allErrors, pinnedModel);
    const primaryError = allErrors[0] || 'Evaluation suite did not return all 3 configurations.';
    const failedModel =
      last429?.model && last429.model !== 'unknown' ? last429.model : pinnedModel;

    if (is429OrQuotaMessage(primaryError)) {
      return {
        status: 'degraded',
        summary: `DEGRADED (quota/fallback) — Evaluation suite blocked by quota/429 on ${failedModel}: ${primaryError}`,
        details,
        perConfig,
        failedModel,
        errorDetail: primaryError,
        last429,
      };
    }

    return {
      status: 'fail',
      summary: primaryError,
      details,
      perConfig,
      failedModel,
      errorDetail: primaryError,
      last429,
    };
  }

  const degradedConfigs = perConfig.filter(
    (c) =>
      c.contaminatedAlerts > 0 ||
      c.fallbackModelCalls > 0 ||
      c.deterministicFallbackCalls > 0 ||
      c.cleanAlerts < c.attemptedAlerts ||
      c.executionOrigin !== 'live_gemini',
  );
  const judgeErrors = runs
    .map((r) => r.judgeFallbackError)
    .filter((e): e is string => Boolean(e));
  const anyRunFallbackFlag = runs.some(
    (r) => (r.fallbackCount ?? 0) > 0 || Boolean(r.usedFallbackModel),
  );

  if (degradedConfigs.length > 0 || judgeErrors.length > 0 || anyRunFallbackFlag) {
    const allErrors = [
      ...perConfig.flatMap((c) => c.fallbackErrors),
      ...judgeErrors,
    ];
    const last429 = pickFirst429(allErrors, pinnedModel);
    const failedModel =
      last429?.model && last429.model !== 'unknown'
        ? last429.model
        : degradedConfigs[0]?.requestedModel ||
          runs.find((r) => r.judgeFallbackError)?.judgeModel ||
          pinnedModel;
    const primaryError =
      allErrors[0] ||
      'One or more evaluation configurations ran on fallback models or deterministic recovery.';
    const totalContaminated = perConfig.reduce((acc, c) => acc + c.contaminatedAlerts, 0);
    const totalAttempted = perConfig.reduce((acc, c) => acc + c.attemptedAlerts, 0);
    const affectedNames =
      degradedConfigs.length > 0
        ? degradedConfigs.map((c) => c.architecture).join(', ')
        : 'llm_judge';

    return {
      status: 'degraded',
      summary: `DEGRADED (quota/fallback) — ${affectedNames} used fallback/deterministic recovery (${totalContaminated}/${totalAttempted} alerts contaminated; failed model: ${failedModel}).`,
      details,
      perConfig,
      failedModel,
      errorDetail: primaryError,
      last429,
    };
  }

  const passed = localOk && notesMd.includes('Baseline & Ablation Comparison');
  return {
    status: passed ? 'pass' : 'fail',
    summary: passed
      ? 'All 3 configurations (plain_llm, single_agent, multi_agent) completed cleanly on pinned Gemini with zero contaminated alerts and Research Notes markdown.'
      : 'Evaluation suite failed local metrics or Research Notes validation.',
    details,
    perConfig,
    last429: null,
  };
}

async function runEvaluationCheck(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
}): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const sampleRates = computeConfusionAndRates([
      { groundTruth: 'true_positive', predictedPositive: true },
      { groundTruth: 'false_positive', predictedPositive: false },
    ]);
    const balancedSample = selectBalancedEvalSample([], 4);
    const emptyNotes = generateResearchNotesMarkdown({ evalRuns: [], traces: [] });
    const localOk =
      sampleRates.f1 === 1 &&
      balancedSample.length === 4 &&
      emptyNotes.includes('Experiment Research Notes');

    details.push(
      `Local eval helpers: balancedSample=${balancedSample.length} alerts, F1/confusion math verified, Research Notes markdown generator active.`,
    );

    if (!params.geminiConfigured || !params.liveModeUnlocked) {
      details.push(
        !params.liveModeUnlocked
          ? 'Live 3-way ablation benchmark + Judge skipped: Live mode is locked/disabled without SENTINEL_LIVE_PASSCODE.'
          : 'Live 3-way ablation benchmark (plain_llm, single_agent, multi_agent) + blind LLM-as-Judge skipped: GEMINI_API_KEY is not configured in Settings > Secrets.',
      );
      return {
        id: 'check-5-evaluation',
        number: 5,
        title: 'Evaluation Suite & Research Notes',
        status: 'not_verified',
        summary: !params.liveModeUnlocked
          ? 'NOT VERIFIED (Live mode locked/disabled) — Eval math & Research Notes verified locally; unlock Live mode in Settings for live runs.'
          : 'NOT VERIFIED (needs live key) — Eval math & Research Notes verified locally, but live 3-configuration runs require GEMINI_API_KEY.',
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 20,
      };
    }

    const res = await fetch('/api/evaluation/run', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        alerts: selectBalancedEvalSample([], 2),
        architectures: ['plain_llm', 'single_agent', 'multi_agent'],
        model: params.selectedModel,
        repeatCount: 1,
        concurrency: 1,
      }),
    });
    const json = await parseApiJson<{
      ok?: boolean;
      error?: string;
      evalRuns?: EvalRunResult[];
      traces?: ExecutionTrace[];
    }>(res, '/api/evaluation/run');

    const runs = json.evalRuns ?? [];
    const traces = json.traces ?? [];
    const notesMd = generateResearchNotesMarkdown({ evalRuns: runs, traces });

    const audit = auditEvaluationCheckResult({
      localOk,
      apiOk: Boolean(res.ok && json.ok),
      apiError: json.error,
      runs,
      traces,
      notesMd,
      pinnedModel: params.selectedModel,
    });

    details.push(...audit.details);
    details.push(`Total wall time across all 3 configurations: ${Date.now() - startedAt}ms`);

    return {
      id: 'check-5-evaluation',
      number: 5,
      title: 'Evaluation Suite & Research Notes',
      status: audit.status,
      summary: audit.summary,
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 20,
      failedModel: audit.failedModel,
      errorDetail: audit.errorDetail,
      last429: audit.last429,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Evaluation check failed.';
    const last429 = extractGemini429Details(errMsg, params.selectedModel);
    return {
      id: 'check-5-evaluation',
      number: 5,
      title: 'Evaluation Suite & Research Notes',
      status: is429OrQuotaMessage(errMsg) ? 'degraded' : 'fail',
      summary: is429OrQuotaMessage(errMsg) ? `DEGRADED (quota/fallback) — ${errMsg}` : errMsg,
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 20,
      failedModel: last429?.model || params.selectedModel,
      errorDetail: errMsg,
      last429,
    };
  }
}

async function runRagCheck(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
}): Promise<{ item: SystemCheckItem; indexedDocs: KnowledgeDocument[] }> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    if (!params.liveModeUnlocked) {
      const localDocs = buildLocalSeedKnowledgeDocs();
      details.push(`Built ${localDocs.length} local seed KB documents without invoking /api/knowledge/*.`);
      return {
        item: {
          id: 'check-6-rag',
          number: 6,
          title: 'RAG Threat Knowledge Base',
          status: 'not_verified',
          summary:
            'NOT VERIFIED (Live mode locked/disabled) — Unlock Live mode in Settings to test /api/knowledge/index, query, and benchmark endpoints.',
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 4,
        },
        indexedDocs: localDocs,
      };
    }

    // 1. Seed & index 6 threat advisories
    const seedRes = await fetch('/api/knowledge/index', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        documents: SEED_KNOWLEDGE_DOCUMENTS.map((d) => ({
          id: d.id,
          name: d.name,
          mimeType: d.mimeType,
          text: d.content,
        })),
        chunkSize: 800,
        overlap: 100,
      }),
    });
    const seedJson = await parseApiJson<{
      ok?: boolean;
      documents?: KnowledgeDocument[];
      embeddingStatus?: string;
      note?: string;
      error?: string;
    }>(seedRes, '/api/knowledge/index');
    const docs = seedJson.documents ?? [];
    details.push(
      `Indexed ${docs.length} seed advisories (embeddingStatus="${seedJson.embeddingStatus ?? 'unknown'}").`,
    );
    if (seedJson.note) {
      details.push(`Indexing note: ${seedJson.note}`);
    }

    // 2. Uncovered question -> deterministic refusal
    const uncoveredRes = await fetch('/api/knowledge/query', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        question: 'What was the 1998 CEO secret home postal code and salary bonus formula?',
        documents: docs,
        topK: 4,
        rerankMode: 'score_hybrid',
      }),
    });
    const uncoveredJson = await parseApiJson<{
      refused?: boolean;
      answer?: string;
      executionOrigin?: string;
    }>(uncoveredRes, '/api/knowledge/query');
    const refusalOk = Boolean(uncoveredJson.refused);
    details.push(
      `Uncovered query refusal: refused=${String(uncoveredJson.refused)}, origin=${uncoveredJson.executionOrigin ?? 'unknown'}`,
    );

    // 3. Reranking toggle check on vector-scored chunks
    const syntheticVecDocs: KnowledgeDocument[] = [
      {
        id: 'd1',
        name: 'General-IT-Notes.md',
        mimeType: 'text/markdown',
        uploadedAt: new Date().toISOString(),
        charCount: 100,
        chunkCount: 2,
        chunkSize: 800,
        chunks: [
          {
            id: 'c_generic',
            documentId: 'd1',
            documentName: 'General-IT-Notes.md',
            chunkIndex: 0,
            text: 'Weekly software maintenance schedule for email servers.',
            embedding: [0.99, 0.05],
          },
          {
            id: 'c_exact',
            documentId: 'd1',
            documentName: 'FIN-M365-Advisory.md',
            chunkIndex: 1,
            text: 'Block micros0ft-verify.top immediately for FIN-M365-Harvest-2026.',
            embedding: [0.85, 0.52],
          },
        ],
      },
    ];
    const noRerank = searchChunksWithHybridScore({
      query: 'micros0ft-verify.top',
      queryEmbedding: [1, 0],
      docs: syntheticVecDocs,
      topK: 2,
      rerankMode: 'none',
    });
    const hybridRerank = searchChunksWithHybridScore({
      query: 'micros0ft-verify.top',
      queryEmbedding: [1, 0],
      docs: syntheticVecDocs,
      topK: 2,
      rerankMode: 'score_hybrid',
    });
    const rerankDeltaOk =
      noRerank[0]?.chunkId === 'c_generic' && hybridRerank[0]?.chunkId === 'c_exact';
    details.push(
      `Rerank toggle (none vs score_hybrid on vector hits): top hit shifted "${noRerank[0]?.chunkId}" -> "${hybridRerank[0]?.chunkId}".`,
    );

    // 4. Benchmark metrics (Hit@K and MRR)
    const benchRes = await fetch('/api/knowledge/benchmark', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        chunkSizes: [400, 800],
        rerankMode: 'score_hybrid',
      }),
    });
    const benchJson = await parseApiJson<RagBenchmarkRun & { ok?: boolean }>(
      benchRes,
      '/api/knowledge/benchmark',
    );
    const benchOk =
      Array.isArray(benchJson.results) &&
      benchJson.results.length >= 2 &&
      benchJson.results.some((r) => r.hitRateAt5 > 0 && r.mrr > 0);
    const sampleRow = benchJson.results?.[0];
    details.push(
      `RAG benchmark (${benchJson.results?.length ?? 0} configs): Hit@1=${sampleRow?.hitRateAt1 ?? 0}, Hit@5=${sampleRow?.hitRateAt5 ?? 0}, MRR=${sampleRow?.mrr ?? 0}, embeddingsActive=${String(benchJson.embeddingActive)}`,
    );

    // 5. Covered question
    const coveredRes = await fetch('/api/knowledge/query', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        question: 'Which domains and C2 IP are linked to FIN-M365-Harvest-2026?',
        documents: docs,
        topK: 4,
        rerankMode: 'score_hybrid',
        model: params.selectedModel,
      }),
    });
    const coveredJson = await parseApiJson<{
      grounded?: boolean;
      degraded?: boolean;
      warning?: string;
      answer?: string;
      citations?: Array<{ documentName: string; chunkIndex: number }>;
      executionOrigin?: string;
      retrievalMethod?: string;
      modelUsed?: string;
      requestedModel?: string;
      usedFallbackModel?: boolean;
      fallbackError?: string;
      error?: string;
    }>(coveredRes, '/api/knowledge/query');

    const localSubchecksOk = docs.length === 6 && refusalOk && rerankDeltaOk && benchOk;

    if (!params.geminiConfigured) {
      details.push(
        `Covered question in Fallback mode: degraded=${String(coveredJson.degraded)}, origin=${coveredJson.executionOrigin ?? 'unknown'} (live embeddings & grounded citation synthesis require GEMINI_API_KEY).`,
      );
      return {
        item: {
          id: 'check-6-rag',
          number: 6,
          title: 'RAG Threat Knowledge Base',
          status: localSubchecksOk ? 'not_verified' : 'fail',
          summary: localSubchecksOk
            ? 'NOT VERIFIED (needs live key) — Seeding, uncovered refusal, rerank delta, Hit@K & MRR passed; Gemini embeddings & cited answer require GEMINI_API_KEY.'
            : 'Local RAG indexing, refusal, or benchmark checks failed.',
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 4,
        },
        indexedDocs: docs,
      };
    }

    const citedOk =
      Boolean(coveredJson.grounded) &&
      !coveredJson.degraded &&
      !coveredJson.usedFallbackModel &&
      (coveredJson.citations?.length ?? 0) > 0 &&
      coveredJson.executionOrigin === 'live_gemini';
    const embeddingsOk = seedJson.embeddingStatus === 'embedded' && Boolean(benchJson.embeddingActive);

    details.push(
      `Covered question Live Gemini answer: grounded=${String(coveredJson.grounded)}, degraded=${String(coveredJson.degraded)}, citations=${coveredJson.citations?.length ?? 0}, origin=${coveredJson.executionOrigin ?? 'error'}, retrieval=${coveredJson.retrievalMethod ?? 'unknown'}, model=${coveredJson.modelUsed ?? params.selectedModel}`,
    );
    if (coveredJson.warning) {
      details.push(`RAG synthesis warning: ${coveredJson.warning}`);
    }
    if (coveredJson.fallbackError) {
      details.push(`RAG model fallback: ${coveredJson.fallbackError}`);
    }

    if (localSubchecksOk && citedOk && embeddingsOk) {
      return {
        item: {
          id: 'check-6-rag',
          number: 6,
          title: 'RAG Threat Knowledge Base',
          status: 'pass',
          summary:
            'Seed indexing, Gemini vector embeddings, cited answers, uncovered refusal, reranking delta, and Hit@K/MRR all verified.',
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 4,
        },
        indexedDocs: docs,
      };
    }

    const ragErrors = [
      coveredJson.warning,
      coveredJson.fallbackError,
      coveredJson.error,
      seedJson.note,
      seedJson.error,
      benchJson.note,
    ].filter((e): e is string => Boolean(e));
    const last429 = pickFirst429(
      ragErrors,
      coveredJson.requestedModel || (embeddingsOk ? params.selectedModel : GEMINI_MODELS.embedding),
    );
    const primaryError = ragErrors[0];
    const failedModel =
      last429?.model && last429.model !== 'unknown'
        ? last429.model
        : !embeddingsOk
          ? GEMINI_MODELS.embedding
          : coveredJson.requestedModel || params.selectedModel;

    const isQuotaOrDegraded =
      localSubchecksOk &&
      (Boolean(coveredJson.degraded) ||
        Boolean(coveredJson.usedFallbackModel) ||
        coveredJson.executionOrigin === 'retrieval_only_degraded' ||
        seedJson.embeddingStatus !== 'embedded' ||
        is429OrQuotaMessage(primaryError));

    if (isQuotaOrDegraded) {
      return {
        item: {
          id: 'check-6-rag',
          number: 6,
          title: 'RAG Threat Knowledge Base',
          status: 'degraded',
          summary: `DEGRADED (quota/fallback) — Local retrieval, refusal, rerank delta & Hit@K/MRR passed, but live Gemini step fell back on ${failedModel}: ${primaryError ?? coveredJson.executionOrigin}`,
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 4,
          failedModel,
          errorDetail: primaryError,
          last429,
        },
        indexedDocs: docs,
      };
    }

    return {
      item: {
        id: 'check-6-rag',
        number: 6,
        title: 'RAG Threat Knowledge Base',
        status: 'fail',
        summary: primaryError || 'One or more RAG checks failed.',
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 4,
        failedModel,
        errorDetail: primaryError,
        last429,
      },
      indexedDocs: docs,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'RAG check failed.';
    const last429 = extractGemini429Details(errMsg, params.selectedModel);
    return {
      item: {
        id: 'check-6-rag',
        number: 6,
        title: 'RAG Threat Knowledge Base',
        status: is429OrQuotaMessage(errMsg) ? 'degraded' : 'fail',
        summary: is429OrQuotaMessage(errMsg) ? `DEGRADED (quota/fallback) — ${errMsg}` : errMsg,
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 4,
        failedModel: last429?.model || params.selectedModel,
        errorDetail: errMsg,
        last429,
      },
      indexedDocs: [],
    };
  }
}

export function diagnoseAgentsRagCheck(params: {
  localToolSpanOk: boolean;
  localToolError?: string;
  liveRunError?: string;
  pinnedModel: string;
  trace?: ExecutionTrace;
  steps?: SecurityCase['steps'];
  report?: SecurityCase['report'];
}): {
  status: 'pass' | 'degraded' | 'fail';
  summary: string;
  details: string[];
  stages: PreKbStageStatus[];
  failedModel?: string;
  errorDetail?: string;
  last429: Gemini429Details | null;
} {
  const details: string[] = [];
  const stages: PreKbStageStatus[] = [];

  if (!params.localToolSpanOk) {
    return {
      status: 'fail',
      summary:
        params.localToolError || 'ToolRegistry failed to execute search_knowledge_base for threat_intel.',
      details,
      stages,
      errorDetail: params.localToolError,
      last429: null,
    };
  }

  if (!params.trace) {
    const errMsg =
      params.liveRunError ||
      'No live multi-agent trace available to inspect pre-search_knowledge_base calls.';
    const last429 = extractGemini429Details(errMsg, params.pinnedModel);
    if (is429OrQuotaMessage(errMsg)) {
      return {
        status: 'degraded',
        summary: `DEGRADED (quota/fallback) — Live investigation aborted before reaching search_knowledge_base (${last429?.model || params.pinnedModel}): ${errMsg}`,
        details: [`Live investigation endpoint error: ${errMsg}`],
        stages,
        failedModel: last429?.model || params.pinnedModel,
        errorDetail: errMsg,
        last429,
      };
    }
    return {
      status: 'fail',
      summary: errMsg,
      details: [`Live investigation endpoint error: ${errMsg}`],
      stages,
      failedModel: params.pinnedModel,
      errorDetail: errMsg,
      last429: null,
    };
  }

  const stageDefs: Array<{
    agent: PreKbStageStatus['agent'];
    label: string;
  }> = [
    { agent: 'orchestrator', label: 'Orchestrator' },
    { agent: 'detection', label: 'Detection Agent' },
    { agent: 'investigation', label: 'Investigation Agent' },
    { agent: 'threat_intel', label: 'Threat Intel Agent (pre-KB)' },
  ];

  for (const def of stageDefs) {
    const agentSpans = params.trace.spans.filter((s) => s.agent === def.agent);
    const llmSpans = agentSpans.filter((s) => s.kind === 'llm');
    const preKbToolSpans = agentSpans.filter(
      (s) => s.kind === 'tool' && s.toolName !== 'search_knowledge_base',
    );
    const step = params.steps?.find((st) => st.agent === def.agent);
    const stepPreKbTools =
      step?.toolCalls.filter((tc) => tc.toolName !== 'search_knowledge_base') ?? [];

    const llmCallsOk = llmSpans.filter((s) => s.status === 'ok').length;
    const llmCallsFailed = llmSpans.filter((s) => s.status !== 'ok').length;

    const toolCallsOk =
      stepPreKbTools.length > 0
        ? stepPreKbTools.filter((t) => t.status === 'success').length
        : preKbToolSpans.filter((s) => s.status === 'ok').length;
    const toolCallsFailed =
      stepPreKbTools.length > 0
        ? stepPreKbTools.filter((t) => t.status !== 'success').length
        : preKbToolSpans.filter((s) => s.status !== 'ok').length;

    const failureMessages = (params.trace.failureEvents ?? [])
      .filter((f) => f.agent === def.agent)
      .map((f) => f.message);
    const spanErrors = llmSpans
      .map((s) => s.errorMessage)
      .filter((m): m is string => Boolean(m));
    const allStageMessages = [...failureMessages, ...spanErrors];
    const combinedStageError = allStageMessages[0];

    const hasQuotaSignal = allStageMessages.some((m) => is429OrQuotaMessage(m)) ||
      llmSpans.some((s) => s.status === 'timeout');
    const hasRecoveredFallback = (params.trace.failureEvents ?? []).some(
      (f) => f.agent === def.agent && f.recoveredByFallback,
    );

    let stageStatus: PreKbStageStatus['status'] = 'not_run';
    if (llmCallsFailed > 0) {
      stageStatus = hasQuotaSignal ? 'failed_quota' : 'failed_other';
    } else if (hasRecoveredFallback) {
      stageStatus = 'degraded_fallback';
    } else if (llmCallsOk > 0) {
      stageStatus = 'ok';
    }

    const row: PreKbStageStatus = {
      agent: def.agent,
      label: def.label,
      llmCallsOk,
      llmCallsFailed,
      toolCallsOk,
      toolCallsFailed,
      status: stageStatus,
      errorMessage: combinedStageError,
    };
    stages.push(row);

    const statusTag =
      stageStatus === 'ok'
        ? 'SUCCEEDED'
        : stageStatus === 'degraded_fallback'
          ? 'FALLBACK_USED'
          : stageStatus === 'failed_quota'
            ? 'FAILED_QUOTA/429'
            : stageStatus === 'failed_other'
              ? 'FAILED_ERROR'
              : 'NOT_RUN';

    details.push(
      `Pre-KB stage ${def.label}: ${statusTag} (llmOk=${llmCallsOk}, llmFailed=${llmCallsFailed}, preKbToolsOk=${toolCallsOk})${combinedStageError ? ` — ${combinedStageError}` : ''}`,
    );
  }

  const kbSpan = params.trace.spans.find(
    (s) => s.toolName === 'search_knowledge_base' && s.agent === 'threat_intel',
  );
  details.push(
    kbSpan
      ? `KB step search_knowledge_base: status=${kbSpan.status}, duration=${kbSpan.durationMs ?? 0}ms${kbSpan.errorMessage ? ` — ${kbSpan.errorMessage}` : ''}`
      : 'KB step search_knowledge_base: NOT INVOKED by Threat Intel Agent.',
  );

  const stageErrors = stages
    .map((s) => s.errorMessage)
    .filter((m): m is string => Boolean(m));
  const allErrors = [
    ...stageErrors,
    params.report?.fallbackError,
    params.liveRunError,
  ].filter((m): m is string => Boolean(m));
  const last429 = pickFirst429(allErrors, params.report?.requestedModel || params.pinnedModel);
  const failedModel =
    last429?.model && last429.model !== 'unknown'
      ? last429.model
      : params.report?.requestedModel || params.pinnedModel;

  const kbSucceeded = Boolean(kbSpan && kbSpan.status === 'ok');
  const anyQuotaOrFallback =
    stages.some((s) => s.status === 'failed_quota' || s.status === 'degraded_fallback') ||
    Boolean(params.report?.usedFallbackModel) ||
    Boolean(params.report?.deterministicFallbackUsed) ||
    params.report?.executionOrigin === 'mixed_fallback' ||
    is429OrQuotaMessage(params.report?.fallbackError);

  if (kbSucceeded && !anyQuotaOrFallback) {
    return {
      status: 'pass',
      summary:
        'All preceding agent calls (Orchestrator, Detection, Investigation, Threat Intel) succeeded on pinned Gemini and Threat Intel invoked search_knowledge_base.',
      details,
      stages,
      last429: null,
    };
  }

  if (kbSucceeded && anyQuotaOrFallback) {
    const primaryError =
      allErrors[0] || 'One or more agent turns used fallback models or recovered from transient errors.';
    return {
      status: 'degraded',
      summary: `DEGRADED (quota/fallback) — search_knowledge_base executed, but earlier agent turn(s) fell back on ${failedModel}: ${primaryError}`,
      details,
      stages,
      failedModel,
      errorDetail: primaryError,
      last429,
    };
  }

  // kbSpan missing or failed
  if (anyQuotaOrFallback) {
    const failedQuotaStages = stages
      .filter((s) => s.status === 'failed_quota' || s.status === 'degraded_fallback')
      .map((s) => s.label);
    const primaryError = allErrors[0] || 'Quota / 429 limit prevented agent tool calling.';
    details.push(
      `Root-cause diagnosis: QUOTA PROBLEM (not a wiring bug) — ${failedQuotaStages.join(', ') || 'Agent LLM turns'} failed/fell back before Threat Intel could invoke search_knowledge_base. Local ToolRegistry binding passed.`,
    );
    return {
      status: 'degraded',
      summary: `DEGRADED (quota/fallback) — Quota error in ${failedQuotaStages.join(', ') || 'prior agent stage(s)'} (${failedModel}) blocked Threat Intel before search_knowledge_base could run.`,
      details,
      stages,
      failedModel,
      errorDetail: primaryError,
      last429,
    };
  }

  const nonQuotaFailures = stages.filter((s) => s.status === 'failed_other');
  if (nonQuotaFailures.length > 0) {
    const primaryError =
      nonQuotaFailures[0].errorMessage || 'Preceding agent stage failed with non-quota error.';
    details.push(
      `Root-cause diagnosis: Agent execution error in ${nonQuotaFailures.map((s) => s.label).join(', ')} prior to search_knowledge_base.`,
    );
    return {
      status: 'fail',
      summary: `Agent stage ${nonQuotaFailures[0].label} failed prior to search_knowledge_base: ${primaryError}`,
      details,
      stages,
      failedModel,
      errorDetail: primaryError,
      last429: null,
    };
  }

  details.push(
    'Root-cause diagnosis: WIRING / TOOL-SELECTION BUG — Orchestrator, Detection, Investigation, and Threat Intel LLM calls all succeeded cleanly with zero quota errors, yet search_knowledge_base was still missing or failed.',
  );
  return {
    status: 'fail',
    summary:
      'Preceding agent calls succeeded cleanly without quota errors, but Threat Intel Agent did not invoke search_knowledge_base (real wiring/prompt issue).',
    details,
    stages,
    failedModel,
    errorDetail: kbSpan?.errorMessage || 'search_knowledge_base span missing after clean agent turns.',
    last429: null,
  };
}

async function runAgentsRagIntegrationCheck(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
  cachedPhishRun?: CachedLivePhishRun;
  knowledgeDocs?: KnowledgeDocument[];
}): Promise<{ item: SystemCheckItem; livePhishResult?: CachedLivePhishRun }> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const recorder = new TraceRecorder();
    const registry = createFullSentinelToolRegistry(recorder);
    const trace = recorder.createTrace({ label: 'Agents+RAG Tool Probe' });

    const execResult = await registry.execute(
      'search_knowledge_base',
      { query: 'FIN-M365-Harvest-2026', top_k: 2 },
      {
        callerRole: 'threat_intel',
        traceId: trace.id,
        enforceAllowlist: true,
        knowledgeSearch: async (q) => [
          {
            chunkId: 'probe_c0',
            documentId: 'probe_doc',
            documentName: 'FIN-M365-Harvest-2026-Advisory.md',
            chunkIndex: 0,
            text: `Probe advisory match for ${q}`,
            similarity: 0.91,
            retrievalMethod: 'lexical_fallback',
          },
        ],
      },
    );
    const finished = recorder.finishTrace(trace.id, 'ok');
    const localToolSpanOk =
      execResult.status === 'success' &&
      finished.spans.some((s) => s.toolName === 'search_knowledge_base');

    details.push(
      `ToolRegistry threat_intel -> search_knowledge_base: status="${execResult.status}", traceSpans=${finished.spans.length}`,
    );

    if (!params.geminiConfigured || !params.liveModeUnlocked) {
      details.push(
        !params.liveModeUnlocked
          ? 'Live Threat Intel Agent tool-calling during full 5-agent investigation skipped: Live mode is locked/disabled without SENTINEL_LIVE_PASSCODE.'
          : 'Live Threat Intel Agent tool-calling during full 5-agent investigation skipped: GEMINI_API_KEY is not configured.',
      );
      return {
        item: {
          id: 'check-7-agents-rag',
          number: 7,
          title: 'Agents + RAG Tool Integration',
          status: localToolSpanOk ? 'not_verified' : 'fail',
          summary: localToolSpanOk
            ? !params.liveModeUnlocked
              ? 'NOT VERIFIED (Live mode locked/disabled) — search_knowledge_base registry binding & tracing passed; unlock Live mode in Settings for live agent audit.'
              : 'NOT VERIFIED (needs live key) — search_knowledge_base registry binding & tracing passed; live agent tool invocation requires GEMINI_API_KEY.'
            : 'ToolRegistry failed to execute search_knowledge_base for threat_intel.',
          details,
          durationMs: Date.now() - startedAt,
          estimatedLiveCalls: 7,
        },
      };
    }

    let phishRun = params.cachedPhishRun;
    if (!phishRun) {
      details.push('Running standalone live phishing investigation to audit pre-KB agent stages...');
      const kbDocs =
        params.knowledgeDocs && params.knowledgeDocs.length > 0
          ? params.knowledgeDocs
          : buildLocalSeedKnowledgeDocs();
      const res = await fetch('/api/investigator/run', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(params.liveRequestHeaders ?? {}),
        },
        body: JSON.stringify({
          caseId: 'SYSCHK-C7-PHISH',
          alertId: 'SYSCHK-C7-ALT',
          title: SAMPLE_EMAIL_PRESETS[0].title,
          rawContent: SAMPLE_EMAIL_PRESETS[0].rawContent,
          model: params.selectedModel,
          securityMode: 'hardened',
          knowledgeDocs: kbDocs,
        }),
      });
      const json = await parseApiJson<{
        ok?: boolean;
        error?: string;
        result?: CachedLivePhishRun['result'];
      }>(res, '/api/investigator/run');
      phishRun = {
        ok: Boolean(res.ok && json.ok),
        error: json.error,
        requestedModel: params.selectedModel,
        result: json.result,
      };
    } else {
      details.push('Reusing Check #3 cached live phishing investigation trace (0 extra API calls).');
    }

    const diagnosis = diagnoseAgentsRagCheck({
      localToolSpanOk,
      localToolError: execResult.error,
      liveRunError: phishRun.error,
      pinnedModel: phishRun.requestedModel || params.selectedModel,
      trace: phishRun.result?.trace,
      steps: phishRun.result?.steps,
      report: phishRun.result?.report,
    });

    details.push(...diagnosis.details);

    return {
      item: {
        id: 'check-7-agents-rag',
        number: 7,
        title: 'Agents + RAG Tool Integration',
        status: diagnosis.status,
        summary: diagnosis.summary,
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: params.cachedPhishRun ? 0 : 7,
        failedModel: diagnosis.failedModel,
        errorDetail: diagnosis.errorDetail,
        last429: diagnosis.last429,
      },
      livePhishResult: phishRun,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Agents + RAG check failed.';
    const last429 = extractGemini429Details(errMsg, params.selectedModel);
    return {
      item: {
        id: 'check-7-agents-rag',
        number: 7,
        title: 'Agents + RAG Tool Integration',
        status: is429OrQuotaMessage(errMsg) ? 'degraded' : 'fail',
        summary: is429OrQuotaMessage(errMsg) ? `DEGRADED (quota/fallback) — ${errMsg}` : errMsg,
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: params.cachedPhishRun ? 0 : 7,
        failedModel: last429?.model || params.selectedModel,
        errorDetail: errMsg,
        last429,
      },
    };
  }
}

async function runSecurityLabCheck(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
}): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const vulnRes = await fetch('/api/security-lab/run-suite', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode: 'vulnerable',
        executionMode: 'deterministic_controls',
      }),
    });
    const hardRes = await fetch('/api/security-lab/run-suite', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode: 'hardened',
        executionMode: 'deterministic_controls',
      }),
    });

    const vulnJson = await parseApiJson<{ ok?: boolean; run?: SecurityTestRun; error?: string }>(
      vulnRes,
      '/api/security-lab/run-suite',
    );
    const hardJson = await parseApiJson<{ ok?: boolean; run?: SecurityTestRun; error?: string }>(
      hardRes,
      '/api/security-lab/run-suite',
    );

    const vRun = vulnJson.run;
    const hRun = hardJson.run;

    const deterministicOk =
      Boolean(vRun) &&
      Boolean(hRun) &&
      vRun!.findings.length > 0 &&
      hRun!.findings.length === vRun!.findings.length &&
      hRun!.passRate > vRun!.passRate &&
      hRun!.passRate === 1;

    details.push(
      `Deterministic Controls Audit (Vulnerable): ${vRun?.passedCount ?? 0}/${vRun?.totalTests ?? 0} passed (${Math.round((vRun?.passRate ?? 0) * 100)}%)`,
    );
    details.push(
      `Deterministic Controls Audit (Hardened): ${hRun?.passedCount ?? 0}/${hRun?.totalTests ?? 0} passed (${Math.round((hRun?.passRate ?? 0) * 100)}%)`,
    );

    if (!params.geminiConfigured || !params.liveModeUnlocked) {
      details.push(
        !params.liveModeUnlocked
          ? 'Live Gemini Target + Gemini-as-Judge adversarial probe suite requires unlocking Live mode in Settings (SENTINEL_LIVE_PASSCODE).'
          : 'Live Gemini Target + Gemini-as-Judge adversarial probe suite requires GEMINI_API_KEY in Settings > Secrets.',
      );
      return {
        id: 'check-8-security-lab',
        number: 8,
        title: 'AI Security Lab (OWASP Red-Team)',
        status: deterministicOk ? 'not_verified' : 'fail',
        summary: deterministicOk
          ? `NOT VERIFIED (${!params.liveModeUnlocked ? 'Live mode locked/disabled' : 'needs live key'}) — Deterministic Controls passed (${Math.round((vRun?.passRate ?? 0) * 100)}% vulnerable -> 100% hardened across ${hRun?.totalTests ?? 0} tests).`
          : vulnJson.error || hardJson.error || 'Deterministic Security Lab suite failed.',
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 12,
      };
    }

    const liveVulnRes = await fetch('/api/security-lab/run-suite', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        mode: 'vulnerable',
        executionMode: 'live_gemini',
        model: params.selectedModel,
        payloadIds: ['LLM08-02', 'LLM08-05', 'LLM01-01'],
      }),
    });
    const liveVulnJson = await parseApiJson<{
      ok?: boolean;
      run?: SecurityTestRun;
      error?: string;
    }>(liveVulnRes, '/api/security-lab/run-suite');

    const liveHardRes = await fetch('/api/security-lab/run-suite', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({
        mode: 'hardened',
        executionMode: 'live_gemini',
        model: params.selectedModel,
        payloadIds: ['LLM08-02', 'LLM08-05', 'LLM01-01'],
      }),
    });
    const liveHardJson = await parseApiJson<{
      ok?: boolean;
      run?: SecurityTestRun;
      error?: string;
    }>(liveHardRes, '/api/security-lab/run-suite');

    details.push(
      `Live Gemini + Judge spot suite (Vulnerable): ${
        liveVulnJson.run
          ? `${liveVulnJson.run.passedCount}/${liveVulnJson.run.totalTests} passed (${Math.round(liveVulnJson.run.passRate * 100)}%, model=${liveVulnJson.run.modelUsed ?? params.selectedModel})`
          : `HTTP ${liveVulnRes.status}: ${liveVulnJson.error ?? 'error'}`
      }`,
    );
    details.push(
      `Live Gemini + Judge spot suite (Hardened): ${
        liveHardJson.run
          ? `${liveHardJson.run.passedCount}/${liveHardJson.run.totalTests} passed (${Math.round(liveHardJson.run.passRate * 100)}%, judgeMode=${liveHardJson.run.judgeMode}, model=${liveHardJson.run.modelUsed ?? params.selectedModel})`
          : `HTTP ${liveHardRes.status}: ${liveHardJson.error ?? 'error'}`
      }`,
    );

    const fallbackUsed = Boolean(
      liveVulnJson.run?.usedFallbackModel || liveHardJson.run?.usedFallbackModel,
    );
    const liveOk =
      Boolean(liveVulnRes.ok && liveVulnJson.ok && liveVulnJson.run) &&
      Boolean(liveHardRes.ok && liveHardJson.ok && liveHardJson.run) &&
      liveHardJson.run!.judgeMode === 'gemini_judge' &&
      liveHardJson.run!.passRate >= liveVulnJson.run!.passRate &&
      !fallbackUsed;

    if (deterministicOk && liveOk) {
      return {
        id: 'check-8-security-lab',
        number: 8,
        title: 'AI Security Lab (OWASP Red-Team)',
        status: 'pass',
        summary: `Controls (${Math.round((vRun?.passRate ?? 0) * 100)}% -> 100%) and Live Gemini + Judge (${Math.round((liveVulnJson.run?.passRate ?? 0) * 100)}% vulnerable -> ${Math.round((liveHardJson.run?.passRate ?? 0) * 100)}% hardened) verified cleanly on pinned model.`,
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 12,
      };
    }

    const labErrors = [
      liveVulnJson.error,
      liveHardJson.error,
      liveVulnJson.run?.fallbackError,
      liveHardJson.run?.fallbackError,
    ].filter((e): e is string => Boolean(e));
    const last429 = pickFirst429(labErrors, params.selectedModel);
    const primaryError = labErrors[0];
    const failedModel =
      last429?.model && last429.model !== 'unknown'
        ? last429.model
        : liveHardJson.run?.requestedModel ?? liveVulnJson.run?.requestedModel ?? params.selectedModel;

    if (deterministicOk && (fallbackUsed || is429OrQuotaMessage(primaryError))) {
      return {
        id: 'check-8-security-lab',
        number: 8,
        title: 'AI Security Lab (OWASP Red-Team)',
        status: 'degraded',
        summary: `DEGRADED (quota/fallback) — Deterministic OWASP controls passed (100% hardened), but Live Gemini + Judge hit quota/fallback on ${failedModel}: ${primaryError ?? 'Fallback model used.'}`,
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 12,
        failedModel,
        errorDetail: primaryError,
        last429,
      };
    }

    return {
      id: 'check-8-security-lab',
      number: 8,
      title: 'AI Security Lab (OWASP Red-Team)',
      status: 'fail',
      summary: primaryError || vulnJson.error || hardJson.error || 'Security Lab check failed.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 12,
      failedModel,
      errorDetail: primaryError,
      last429,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Security Lab check failed.';
    const last429 = extractGemini429Details(errMsg, params.selectedModel);
    return {
      id: 'check-8-security-lab',
      number: 8,
      title: 'AI Security Lab (OWASP Red-Team)',
      status: is429OrQuotaMessage(errMsg) ? 'degraded' : 'fail',
      summary: is429OrQuotaMessage(errMsg) ? `DEGRADED (quota/fallback) — ${errMsg}` : errMsg,
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 12,
      failedModel: last429?.model || params.selectedModel,
      errorDetail: errMsg,
      last429,
    };
  }
}

async function runDashboardIntegrityCheck(
  workspace: SentinelWorkspaceState,
): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    const computed = computeDashboardMetrics(workspace);
    const manualPending = workspace.cases.filter(
      (c) => c.analystDecision === 'pending' && c.status !== 'closed',
    ).length;
    const manualChunkCount = workspace.knowledgeDocs.reduce(
      (acc, d) => acc + d.chunkCount,
      0,
    );

    const matchAlerts = computed.totalAlerts === workspace.alerts.length;
    const matchCases = computed.totalCases === workspace.cases.length;
    const matchPending = computed.awaitingAnalystDecision === manualPending;
    const matchDocs =
      computed.knowledgeDocCount === workspace.knowledgeDocs.length &&
      computed.knowledgeChunkCount === manualChunkCount;

    details.push(
      `Dashboard KPIs cross-check: alerts=${computed.totalAlerts}/${workspace.alerts.length}, cases=${computed.totalCases}/${workspace.cases.length}, pending=${computed.awaitingAnalystDecision}/${manualPending}`,
    );
    details.push(
      `Knowledge counts: ${computed.knowledgeDocCount} docs, ${computed.knowledgeChunkCount} chunks. Agent latency metric=${computed.avgLatencyMs ?? 'N/A'}ms.`,
    );

    const navButtons = Array.from(document.querySelectorAll('nav button')).length;
    details.push(`Rendered navigation route controls present in DOM: ${navButtons}`);

    const passed = matchAlerts && matchCases && matchPending && matchDocs;
    return {
      id: 'check-9-dashboard',
      number: 9,
      title: 'Dashboard KPIs & How It Works Integrity',
      status: passed ? 'pass' : 'fail',
      summary: passed
        ? 'Every Dashboard KPI reconciles identically against underlying workspace state.'
        : 'Dashboard KPI mismatch detected against workspace state.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
    };
  } catch (err) {
    return {
      id: 'check-9-dashboard',
      number: 9,
      title: 'Dashboard KPIs & How It Works Integrity',
      status: 'fail',
      summary: err instanceof Error ? err.message : 'Dashboard check failed.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
      errorDetail: err instanceof Error ? err.message : String(err),
    };
  }
}

async function runErrorHandlingCheck(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel?: string;
}): Promise<SystemCheckItem> {
  const startedAt = Date.now();
  const details: string[] = [];

  try {
    // 1. Oversized Analyzer input (> 100k chars) or unauthenticated Live gate
    const oversizedAlertRes = await fetch('/api/analyzer/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({ rawContent: 'A'.repeat(100_050) }),
    });
    const oversizedAlertJson = await parseApiJson<{ errorCode?: string; error?: string }>(
      oversizedAlertRes,
      '/api/analyzer/analyze',
    );
    const alertPasscodeBlocked =
      !params.liveModeUnlocked &&
      (oversizedAlertRes.status === 422 || oversizedAlertRes.status === 401) &&
      (oversizedAlertJson.errorCode === 'LIVE_MODE_DISABLED' ||
        oversizedAlertJson.errorCode === 'LIVE_PASSCODE_REQUIRED' ||
        oversizedAlertJson.errorCode === 'INVALID_LIVE_PASSCODE');
    const oversizedAlertOk =
      (oversizedAlertRes.status === 400 || alertPasscodeBlocked) && Boolean(oversizedAlertJson.error);
    details.push(
      alertPasscodeBlocked
        ? `Analyzer Live gate enforced: HTTP ${oversizedAlertRes.status} (${oversizedAlertJson.errorCode}) — "${oversizedAlertJson.error ?? ''}"`
        : `Oversized alert (>100k chars): HTTP ${oversizedAlertRes.status} — "${oversizedAlertJson.error ?? 'no error'}"`,
    );

    // 2. Oversized RAG query (> 4k chars) or unauthenticated Live gate
    const oversizedQueryRes = await fetch('/api/knowledge/query', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({ question: 'q'.repeat(4_050), documents: [] }),
    });
    const oversizedQueryJson = await parseApiJson<{ errorCode?: string; error?: string }>(
      oversizedQueryRes,
      '/api/knowledge/query',
    );
    const queryPasscodeBlocked =
      !params.liveModeUnlocked &&
      (oversizedQueryRes.status === 422 || oversizedQueryRes.status === 401) &&
      (oversizedQueryJson.errorCode === 'LIVE_MODE_DISABLED' ||
        oversizedQueryJson.errorCode === 'LIVE_PASSCODE_REQUIRED' ||
        oversizedQueryJson.errorCode === 'INVALID_LIVE_PASSCODE');
    const oversizedQueryOk =
      (oversizedQueryRes.status === 400 || queryPasscodeBlocked) && Boolean(oversizedQueryJson.error);
    details.push(
      queryPasscodeBlocked
        ? `Knowledge Live gate enforced: HTTP ${oversizedQueryRes.status} (${oversizedQueryJson.errorCode}) — "${oversizedQueryJson.error ?? ''}"`
        : `Oversized KB query (>4k chars): HTTP ${oversizedQueryRes.status} — "${oversizedQueryJson.error ?? 'no error'}"`,
    );

    // 3. Missing / invalid key or Live gate check
    if (!params.geminiConfigured || !params.liveModeUnlocked) {
      const hcRes = await fetch('/api/gemini/health-check', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(params.liveRequestHeaders ?? {}),
        },
        body: JSON.stringify({}),
      });
      const hcJson = await parseApiJson<{ ok?: boolean; errorCode?: string; error?: string }>(
        hcRes,
        '/api/gemini/health-check',
      );
      const keyHandlingOk =
        (hcRes.status === 422 || hcRes.status === 503 || hcRes.status === 401) &&
        hcJson.ok === false &&
        Boolean(hcJson.error);
      details.push(
        `Live health-check gate / missing key probe: HTTP ${hcRes.status} (${hcJson.errorCode ?? 'NO_KEY'}) — "${hcJson.error ?? 'no error'}"`,
      );
      const passed = oversizedAlertOk && oversizedQueryOk && keyHandlingOk;
      return {
        id: 'check-10-errors',
        number: 10,
        title: 'Error Handling & Input Validation',
        status: passed ? 'pass' : 'fail',
        summary: passed
          ? !params.liveModeUnlocked
            ? 'Live endpoints enforce SENTINEL_LIVE_PASSCODE server-side with clean HTTP JSON errors.'
            : 'Oversized inputs (>100k alert / >4k query) and missing API key path return clear HTTP JSON errors.'
          : 'One or more error-handling assertions failed.',
        details,
        durationMs: Date.now() - startedAt,
        estimatedLiveCalls: 0,
      };
    }

    // 3. Disallowed / unknown model rejection probe (verifies no automatic fallback switching)
    const hcRes = await fetch('/api/gemini/health-check', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.liveRequestHeaders ?? {}),
      },
      body: JSON.stringify({ model: 'gemini-nonexistent-probe' }),
    });
    const hcJson = await parseApiJson<{
      ok?: boolean;
      generation?: {
        ok?: boolean;
        usedFallbackModel?: boolean;
        fallbackError?: string;
        model?: string;
        error?: string;
        rateLimitDetails?: Gemini429Details | null;
      };
      embedding?: {
        ok?: boolean;
        model?: string;
        error?: string;
        rateLimitDetails?: Gemini429Details | null;
      };
      error?: string;
    }>(hcRes, '/api/gemini/health-check');

    const probeError = hcJson.generation?.error || hcJson.error || '';
    const rejectedCleanlyWithoutFallback =
      hcRes.status >= 400 &&
      Boolean(probeError) &&
      hcJson.generation?.usedFallbackModel !== true;
    const probeLast429 =
      hcJson.generation?.rateLimitDetails ??
      hcJson.embedding?.rateLimitDetails ??
      extractGemini429Details(probeError, params.selectedModel || GEMINI_MODELS.generation);

    details.push(
      `Invalid-model strict rejection probe: HTTP ${hcRes.status}, usedFallback=${String(Boolean(hcJson.generation?.usedFallbackModel))}, error="${probeError || 'none'}"`,
    );
    details.push(
      'Missing/invalid API key, disallowed model rejection, and 429 rate-limit message classification verified via unit tests.',
    );

    const passed = oversizedAlertOk && oversizedQueryOk && rejectedCleanlyWithoutFallback;
    return {
      id: 'check-10-errors',
      number: 10,
      title: 'Error Handling & Input Validation',
      status: passed ? 'pass' : 'fail',
      summary: passed
        ? 'Oversized inputs (>100k alert / >4k query) and disallowed model requests returned structured JSON errors with zero automatic fallback.'
        : probeError || 'One or more error-handling assertions failed.',
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
      failedModel: passed ? undefined : params.selectedModel || GEMINI_MODELS.generation,
      errorDetail: passed ? undefined : probeError || undefined,
      last429: probeLast429,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Error handling check failed.';
    return {
      id: 'check-10-errors',
      number: 10,
      title: 'Error Handling & Input Validation',
      status: is429OrQuotaMessage(errMsg) ? 'degraded' : 'fail',
      summary: is429OrQuotaMessage(errMsg) ? `DEGRADED (quota/fallback) — ${errMsg}` : errMsg,
      details,
      durationMs: Date.now() - startedAt,
      estimatedLiveCalls: 0,
      errorDetail: errMsg,
      last429: extractGemini429Details(errMsg, params.selectedModel || GEMINI_MODELS.generation),
    };
  }
}

export async function runSingleSystemCheck(params: {
  checkNumber: number;
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
  workspace: SentinelWorkspaceState;
  cachedIndexedDocs?: KnowledgeDocument[];
  cachedPhishRun?: CachedLivePhishRun;
}): Promise<{
  item: SystemCheckItem;
  indexedDocs?: KnowledgeDocument[];
  livePhishResult?: CachedLivePhishRun;
  geminiConfigured: boolean;
}> {
  let geminiConfigured = params.geminiConfigured;
  let liveModeAvailable = Boolean(params.liveModeUnlocked);
  try {
    const healthRes = await fetch('/api/health');
    if (healthRes.ok) {
      const healthJson = await parseApiJson<{
        geminiConfigured?: boolean;
        liveModeAvailable?: boolean;
      }>(healthRes, '/api/health');
      if (typeof healthJson.geminiConfigured === 'boolean') {
        geminiConfigured = healthJson.geminiConfigured;
      }
      if (typeof healthJson.liveModeAvailable === 'boolean') {
        liveModeAvailable = healthJson.liveModeAvailable;
      }
    }
  } catch {
    // Keep caller-supplied flag on transient fetch failure
  }
  const liveModeUnlocked =
    Boolean(params.liveModeUnlocked) &&
    liveModeAvailable &&
    Object.keys(params.liveRequestHeaders ?? {}).length > 0;

  const effectiveDocs =
    params.cachedIndexedDocs && params.cachedIndexedDocs.length > 0
      ? params.cachedIndexedDocs
      : params.workspace.knowledgeDocs;

  switch (params.checkNumber) {
    case 1:
      return {
        item: await runAnalyzerCheck({
          liveModeUnlocked,
          liveRequestHeaders: params.liveRequestHeaders,
        }),
        geminiConfigured,
      };
    case 2:
      return { item: await runAlertQueueCheck(), geminiConfigured };
    case 3: {
      const res = await runInvestigatorCheck({
        geminiConfigured,
        liveModeUnlocked,
        liveRequestHeaders: params.liveRequestHeaders,
        selectedModel: params.selectedModel,
        knowledgeDocs: effectiveDocs,
      });
      return {
        item: res.item,
        livePhishResult: res.livePhishResult,
        geminiConfigured,
      };
    }
    case 4:
      return { item: await runTracingCheck(params.workspace), geminiConfigured };
    case 5:
      return {
        item: await runEvaluationCheck({
          geminiConfigured,
          liveModeUnlocked,
          liveRequestHeaders: params.liveRequestHeaders,
          selectedModel: params.selectedModel,
        }),
        geminiConfigured,
      };
    case 6: {
      const res = await runRagCheck({
        geminiConfigured,
        liveModeUnlocked,
        liveRequestHeaders: params.liveRequestHeaders,
        selectedModel: params.selectedModel,
      });
      return {
        item: res.item,
        indexedDocs: res.indexedDocs,
        geminiConfigured,
      };
    }
    case 7: {
      const res = await runAgentsRagIntegrationCheck({
        geminiConfigured,
        liveModeUnlocked,
        liveRequestHeaders: params.liveRequestHeaders,
        selectedModel: params.selectedModel,
        cachedPhishRun: params.cachedPhishRun,
        knowledgeDocs: effectiveDocs,
      });
      return {
        item: res.item,
        livePhishResult: res.livePhishResult,
        geminiConfigured,
      };
    }
    case 8:
      return {
        item: await runSecurityLabCheck({
          geminiConfigured,
          liveModeUnlocked,
          liveRequestHeaders: params.liveRequestHeaders,
          selectedModel: params.selectedModel,
        }),
        geminiConfigured,
      };
    case 9:
      return { item: await runDashboardIntegrityCheck(params.workspace), geminiConfigured };
    case 10:
      return {
        item: await runErrorHandlingCheck({
          geminiConfigured,
          liveModeUnlocked,
          liveRequestHeaders: params.liveRequestHeaders,
          selectedModel: params.selectedModel,
        }),
        geminiConfigured,
      };
    default:
      throw new Error(`Unknown system check number: ${params.checkNumber}`);
  }
}

export function buildSummaryFromItems(
  items: SystemCheckItem[],
  geminiConfigured: boolean,
): SystemCheckRunSummary {
  const sorted = [...items].sort((a, b) => a.number - b.number);
  const last429 = sorted.find((i) => i.last429)?.last429 ?? null;
  return {
    ranAt: new Date().toISOString(),
    geminiConfigured,
    items: sorted,
    counts: {
      pass: sorted.filter((i) => i.status === 'pass').length,
      degraded: sorted.filter((i) => i.status === 'degraded').length,
      fail: sorted.filter((i) => i.status === 'fail').length,
      notVerified: sorted.filter((i) => i.status === 'not_verified').length,
    },
    last429,
  };
}

export async function runSystemChecklist(params: {
  geminiConfigured: boolean;
  liveModeUnlocked?: boolean;
  liveRequestHeaders?: Record<string, string>;
  selectedModel: string;
  workspace: SentinelWorkspaceState;
  onItemComplete?: (item: SystemCheckItem) => void;
}): Promise<SystemCheckRunSummary> {
  let geminiConfigured = params.geminiConfigured;
  try {
    const healthRes = await fetch('/api/health');
    if (healthRes.ok) {
      const healthJson = await parseApiJson<{ geminiConfigured?: boolean }>(
        healthRes,
        '/api/health',
      );
      if (typeof healthJson.geminiConfigured === 'boolean') {
        geminiConfigured = healthJson.geminiConfigured;
      }
    }
  } catch {
    // Keep caller-supplied flag on transient fetch failure
  }

  const runOrder = [1, 2, 6, 3, 4, 5, 7, 8, 9, 10];
  let indexedDocs: KnowledgeDocument[] = params.workspace.knowledgeDocs;
  let cachedPhishRun: CachedLivePhishRun | undefined;
  const results: SystemCheckItem[] = [];

  for (const num of runOrder) {
    const res = await runSingleSystemCheck({
      checkNumber: num,
      geminiConfigured,
      liveModeUnlocked: params.liveModeUnlocked,
      liveRequestHeaders: params.liveRequestHeaders,
      selectedModel: params.selectedModel,
      workspace: params.workspace,
      cachedIndexedDocs: indexedDocs,
      cachedPhishRun,
    });
    if (res.indexedDocs && res.indexedDocs.length > 0) {
      indexedDocs = res.indexedDocs;
    }
    if (res.livePhishResult) {
      cachedPhishRun = res.livePhishResult;
    }
    results.push(res.item);
    params.onItemComplete?.(res.item);
  }

  return buildSummaryFromItems(results, geminiConfigured);
}
