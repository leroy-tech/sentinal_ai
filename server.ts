import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertGlobalDailyBudgetNotExceeded,
  assertLiveModeAllowed,
  classifyGeminiErrorMessage,
  DEFAULT_EMBEDDING_MODEL,
  embedTexts,
  GeminiClientError,
  generateStructuredJson,
  getDefaultLiteModel,
  getDefaultReasoningModel,
  getGeminiQuotaTelemetry,
  isGeminiConfigured,
  syncServerModelUsedCalls,
  Type,
} from './server/geminiClient.ts';
import {
  extractClientIp,
  findOversizedKnowledgeDoc,
  INPUT_LIMITS,
  redactSensitiveSecrets,
  SlidingWindowRateLimiter,
} from './server/abuseProtection.ts';
import {
  getRuntimeSafetyConfig,
  updateRuntimeSafetyConfig,
} from './server/runtimeControls.ts';
import {
  createPiiVault,
  getPiiRedactionStats,
} from './server/piiRedactor.ts';
import {
  appendAuditEntry,
  exportAuditLogJson,
  readAuditEntries,
} from './server/auditLog.ts';
import {
  evaluateLiveAccessRequest,
  isDeterministicSecurityLabBypass,
  isLivePasscodeConfigured,
} from './server/liveAuth.ts';
import { extractGemini429Details, getPacificDateKey } from './src/utils/geminiQuota.ts';
import {
  GEMINI_MODEL_PRICING,
  GEMINI_RATE_LIMITS,
  HIGH_ACCURACY_GENERATION_MODEL,
  isAllowedGenerationModel,
  resolveApiModelId,
  validateEnvGenerationModel,
} from './src/config/geminiModels.ts';
import { analyzeRawAlertWithGemini } from './server/analyzerService.ts';
import {
  classifyAmbiguousAlertsWithGeminiLite,
  type TriageInputAlert,
} from './server/triageService.ts';
import {
  runMultiAgentInvestigation,
  type InvestigatorRunRequest,
} from './server/investigatorService.ts';
import {
  runEvaluationSuite,
  scoreOutputsWithJudge,
  type EvaluationRunRequest,
} from './server/evaluationService.ts';
import {
  SAVED_CASCADE_COHORTS,
  runSavedExportsCascadeReplay,
  type CascadeSavedCohortId,
} from './server/cascadeReplayLoader.ts';
import {
  answerGroundedQuestion,
  indexKnowledgeDocuments,
  runRagQualityBenchmark,
  type IndexDocumentInput,
} from './server/knowledgeService.ts';
import {
  loadSecurityLabState,
  runCustomSecurityPayload,
  runSecurityTestSuite,
  type CustomPayloadRequest,
  type SecurityLabExecutionMode,
  type SecurityLabSuiteRequest,
} from './server/securityLabService.ts';
import { RAG_BENCHMARK_QUESTIONS, SEED_KNOWLEDGE_DOCUMENTS } from './src/modules/knowledge/seedKnowledge.ts';
import { parsePromptVersion } from './src/modules/evaluation/evalMetrics.ts';
import { createFullSentinelToolRegistry } from './src/modules/investigator/investigatorTools.ts';
import {
  buildDefenseComparisonByEngine,
  buildSecurityAssessmentMarkdown,
} from './src/modules/security/securityControls.ts';
import { STRIDE_THREAT_MODEL } from './src/modules/security/strideModel.ts';
import type {
  KnowledgeDocument,
  OwaspCategory,
  RerankMode,
  SecurityAlert,
  SecurityTestMode,
  Verdict,
} from './src/types/sentinel.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveListenPort(): number {
  const portArgIdx = process.argv.findIndex((arg) => arg === '--port');
  if (portArgIdx >= 0 && process.argv[portArgIdx + 1]) {
    const parsed = Number(process.argv[portArgIdx + 1]);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  const eqArg = process.argv.find((arg) => arg.startsWith('--port='));
  if (eqArg) {
    const parsed = Number(eqArg.split('=')[1]);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  const envPort = Number(process.env.PORT || 3000);
  return Number.isFinite(envPort) && envPort > 0 ? envPort : 3000;
}

const PORT = resolveListenPort();
const IS_PROD = process.env.NODE_ENV === 'production';

/**
 * AI Studio's reverse proxy (Nginx with proxy_intercept_errors on) intercepts HTTP
 * 403, 502, 503, and 504 from localhost:3000 and replaces the JSON body with
 * /forbidden.html or /warmup.html (HTTP 200 text/html). Map those status codes
 * on /api/* responses so JSON errors always reach the browser intact.
 */
function toProxySafeApiStatus(status: number): number {
  if (status === 403) return 401;
  if (status === 502 || status === 503) return 422;
  if (status === 504) return 408;
  return status;
}

const MAX_ALERT_CHARS = INPUT_LIMITS.maxAlertChars;
const MAX_QUERY_CHARS = INPUT_LIMITS.maxQueryChars;
const MAX_KB_DOC_CHARS = INPUT_LIMITS.maxKbDocChars;
const MAX_KB_BATCH_DOCS = INPUT_LIMITS.maxKbBatchDocs;

function formatSafeErrorMessage(err: unknown, fallback: string): string {
  const raw = err instanceof Error ? err.message : fallback;
  return redactSensitiveSecrets(raw || fallback);
}

function resolveApiErrorStatus(err: unknown): number {
  if (err instanceof GeminiClientError) return err.statusCode;
  if (typeof (err as { status?: number })?.status === 'number') {
    return (err as { status: number }).status;
  }
  if (typeof (err as { statusCode?: number })?.statusCode === 'number') {
    return (err as { statusCode: number }).statusCode;
  }
  return 500;
}

function resolveValidatedRouteModel(
  rawModel: unknown,
  defaultModel: string = getDefaultReasoningModel(),
): string {
  if (rawModel === undefined || rawModel === null) {
    return defaultModel;
  }
  if (typeof rawModel !== 'string') {
    throw new GeminiClientError('Model parameter must be a string.', 400, false);
  }
  const trimmed = rawModel.trim();
  if (!trimmed) {
    return defaultModel;
  }
  const resolved = trimmed === 'hybrid-flash-lite' ? defaultModel : trimmed;
  if (!isAllowedGenerationModel(resolved)) {
    throw new GeminiClientError(
      `Invalid model "${trimmed}". Allowed generation models: gemini-3.5-flash-lite, gemini-4-hydrogen.`,
      400,
      false,
    );
  }
  return resolved;
}

async function startServer() {
  // Validate GEMINI_MODEL strictly on startup (throws clear error if set to unsupported model)
  validateEnvGenerationModel(process.env.GEMINI_MODEL, 'GEMINI_MODEL');

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '4mb' }));

  const liveGeminiRateLimiter = new SlidingWindowRateLimiter();
  const quotaSyncRateLimiter = new SlidingWindowRateLimiter({
    maxPerMinute: 30,
    maxPerHour: 180,
  });

  app.use('/api', (_req, res, next) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const originalStatus = res.status.bind(res);
    res.status = ((code: number) => originalStatus(toProxySafeApiStatus(code))) as typeof res.status;
    next();
  });

  const buildRuntimeSafetyPayload = () => ({
    ...getRuntimeSafetyConfig(),
    piiStats: getPiiRedactionStats(),
  });

  const guardLiveGeminiRoute: express.RequestHandler = (req, res, next) => {
    // Allow deterministic offline code-control checks in Security Lab without passcode or rate budget
    if (isDeterministicSecurityLabBypass(req.originalUrl || req.path, req.body)) {
      next();
      return;
    }

    // Enforce server-side SENTINEL_LIVE_PASSCODE gate before any Live-mode route executes
    const access = evaluateLiveAccessRequest(req);
    if (!access.ok) {
      res.status(access.status).json({
        ok: false,
        errorCode: access.errorCode,
        error: access.error,
        liveModeAvailable: isLivePasscodeConfigured(),
      });
      return;
    }

    try {
      assertLiveModeAllowed();
    } catch (killErr) {
      res.status(503).json({
        ok: false,
        errorCode: 'LIVE_MODE_DISABLED',
        error: formatSafeErrorMessage(
          killErr,
          'Live mode is disabled by the server-side kill switch.',
        ),
        runtimeSafety: buildRuntimeSafetyPayload(),
      });
      return;
    }

    const clientIp = extractClientIp(req);
    const rate = liveGeminiRateLimiter.checkAndConsume(clientIp);
    res.setHeader('X-RateLimit-Limit-Min', String(rate.limitPerMin));
    res.setHeader('X-RateLimit-Remaining-Min', String(rate.remainingPerMin));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      res.status(429).json({
        ok: false,
        errorCode: 'RATE_LIMITED',
        retryAfterSeconds: rate.retryAfterSeconds,
        error: rate.reason ?? 'Rate limit exceeded. Please wait before retrying or use Demo mode.',
      });
      return;
    }

    try {
      assertGlobalDailyBudgetNotExceeded();
    } catch (budgetErr) {
      res.status(429).json({
        ok: false,
        errorCode: 'GLOBAL_DAILY_BUDGET_REACHED',
        error: formatSafeErrorMessage(
          budgetErr,
          'Global daily demo budget reached. Switch to Demo mode to continue exploring.',
        ),
        quotaTelemetry: getGeminiQuotaTelemetry(),
      });
      return;
    }

    next();
  };

  const baselineRegistry = createFullSentinelToolRegistry();

  app.get('/api/health', (_req, res) => {
    const defaultGenModel = getDefaultReasoningModel();
    res.json({
      status: 'ok',
      service: 'SentinelAI',
      geminiConfigured: isGeminiConfigured(),
      liveModeAvailable: isLivePasscodeConfigured(),
      models: {
        reasoning: defaultGenModel,
        defaultGeneration: defaultGenModel,
        lite: getDefaultLiteModel(),
        highAccuracy: HIGH_ACCURACY_GENERATION_MODEL,
        embedding: DEFAULT_EMBEDDING_MODEL,
      },
      modelPricing: GEMINI_MODEL_PRICING,
      rateLimits: GEMINI_RATE_LIMITS,
      runtimeSafety: buildRuntimeSafetyPayload(),
      quotaTelemetry: getGeminiQuotaTelemetry(),
      registeredTools: baselineRegistry.listMetadata().map((t) => ({
        name: t.name,
        category: t.category,
        readOnly: t.readOnly,
        allowedRoles: t.allowedRoles,
      })),
      timestamp: new Date().toISOString(),
    });
  });

  app.post('/api/live-auth/verify', (req, res) => {
    const rate = quotaSyncRateLimiter.checkAndConsume(extractClientIp(req));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      res.status(429).json({
        ok: false,
        errorCode: 'RATE_LIMITED',
        error: rate.reason ?? 'Too many passcode verification attempts. Please wait and retry.',
      });
      return;
    }
    const access = evaluateLiveAccessRequest(req, { allowBodyPasscode: true });
    if (!access.ok) {
      res.status(access.status).json({
        ok: false,
        errorCode: access.errorCode,
        error: access.error,
        liveModeAvailable: isLivePasscodeConfigured(),
      });
      return;
    }
    res.json({
      ok: true,
      liveModeAvailable: true,
    });
  });

  // Server-side safety controls (kill switch, PII redaction toggle, per-request limits)
  app.get('/api/safety/controls', (_req, res) => {
    res.json({
      ok: true,
      runtimeSafety: buildRuntimeSafetyPayload(),
    });
  });

  app.post('/api/safety/controls', (req, res) => {
    const rate = quotaSyncRateLimiter.checkAndConsume(extractClientIp(req));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      res.status(429).json({
        ok: false,
        errorCode: 'RATE_LIMITED',
        error: rate.reason ?? 'Too many safety control updates.',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const update: { killSwitchTripped?: boolean; piiRedactionEnabled?: boolean } = {};

    if (body.killSwitchTripped !== undefined) {
      if (typeof body.killSwitchTripped !== 'boolean') {
        res.status(400).json({ ok: false, error: 'killSwitchTripped must be a boolean.' });
        return;
      }
      update.killSwitchTripped = body.killSwitchTripped;
    }
    if (body.piiRedactionEnabled !== undefined) {
      if (typeof body.piiRedactionEnabled !== 'boolean') {
        res.status(400).json({ ok: false, error: 'piiRedactionEnabled must be a boolean.' });
        return;
      }
      update.piiRedactionEnabled = body.piiRedactionEnabled;
    }

    updateRuntimeSafetyConfig(update);
    const runtimeSafety = buildRuntimeSafetyPayload();
    res.json({
      ok: true,
      runtimeSafety,
      envLockedNotice:
        update.killSwitchTripped === false && runtimeSafety.envKillSwitchLocked
          ? 'Live mode remains locked OFF by the LIVE_MODE_ENABLED=false environment variable.'
          : undefined,
    });
  });

  // Preview PII redaction without storing or returning any reverse token mapping
  app.post('/api/pii/preview', (req, res) => {
    const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
    if (!rawText) {
      res.status(400).json({ ok: false, error: 'text field is required.' });
      return;
    }
    if (rawText.length > 10_000) {
      res.status(400).json({ ok: false, error: 'Preview text exceeds 10,000 character limit.' });
      return;
    }
    const ephemeral = createPiiVault();
    const result = ephemeral.redactText(redactSensitiveSecrets(rawText), { enabled: true });
    res.json({
      ok: true,
      redactedText: result.text,
      redactionCount: result.redactionCount,
      countsByCategory: result.countsByCategory,
    });
  });

  // Append-only audit log endpoints (strictly no update or delete routes)
  app.get('/api/audit-log', (req, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 200;
    const alertId = typeof req.query.alertId === 'string' ? req.query.alertId : undefined;
    const eventType = typeof req.query.eventType === 'string' ? req.query.eventType : undefined;
    const entries = readAuditEntries({
      limit: Number.isFinite(limitRaw) ? limitRaw : 200,
      alertId,
      eventType,
    });
    res.json({
      ok: true,
      appendOnly: true,
      totalReturned: entries.length,
      entries,
    });
  });

  app.get('/api/audit-log/export', (_req, res) => {
    const bundle = exportAuditLogJson();
    res.setHeader('Content-Disposition', 'attachment; filename="sentinelai-audit-log.json"');
    res.json(bundle);
  });

  app.post('/api/audit-log', (req, res) => {
    const rate = quotaSyncRateLimiter.checkAndConsume(extractClientIp(req));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      res.status(429).json({
        ok: false,
        errorCode: 'RATE_LIMITED',
        error: rate.reason ?? 'Too many audit log writes.',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const requestedEvent =
      body.eventType === 'analyst_feedback' ? 'analyst_feedback' : 'analyst_decision';
    try {
      const entry = appendAuditEntry({
        eventType: requestedEvent,
        alertId: typeof body.alertId === 'string' ? body.alertId : 'N/A',
        caseId: typeof body.caseId === 'string' ? body.caseId : undefined,
        model: typeof body.model === 'string' ? body.model : 'N/A',
        promptVersion: typeof body.promptVersion === 'string' ? body.promptVersion : 'N/A',
        toolsCalled: Array.isArray(body.toolsCalled)
          ? body.toolsCalled.filter((x): x is string => typeof x === 'string')
          : [],
        verdict: typeof body.verdict === 'string' ? body.verdict : 'Unknown',
        routingDecision:
          typeof body.routingDecision === 'string' ? body.routingDecision : 'human_review',
        analystDecision:
          typeof body.analystDecision === 'string' ? body.analystDecision : 'pending',
        reason: typeof body.reason === 'string' ? body.reason : undefined,
        piiRedacted: true,
        executionOrigin:
          typeof body.executionOrigin === 'string' ? body.executionOrigin : undefined,
      });
      res.status(201).json({ ok: true, entry });
    } catch (err) {
      res.status(500).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Failed to append audit log entry.'),
      });
    }
  });

  app.post('/api/quota/sync', (req, res) => {
    const rate = quotaSyncRateLimiter.checkAndConsume(extractClientIp(req));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSeconds));
      res.status(429).json({
        ok: false,
        errorCode: 'RATE_LIMITED',
        error: rate.reason ?? 'Too many quota sync requests.',
      });
      return;
    }
    const rawUsed = Number(req.body?.usedCalls);
    if (!Number.isFinite(rawUsed) || rawUsed < 0 || rawUsed > 50_000) {
      res.status(400).json({
        ok: false,
        error: 'usedCalls must be a finite number between 0 and 50,000.',
      });
      return;
    }
    let model: string;
    try {
      model = resolveValidatedRouteModel(req.body?.model, getDefaultReasoningModel());
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        errorCode: 'INVALID_MODEL',
        error: formatSafeErrorMessage(err, 'Invalid model selection.'),
      });
      return;
    }
    const quotaTelemetry = syncServerModelUsedCalls(model, rawUsed);
    res.json({ ok: true, quotaTelemetry });
  });

  app.post('/api/analyzer/analyze', guardLiveGeminiRoute, async (req, res) => {
    try {
      const rawContent =
        typeof req.body?.rawContent === 'string' ? req.body.rawContent.trim() : '';
      if (!rawContent) {
        res.status(400).json({
          ok: false,
          error: 'Please paste raw email/alert content or upload a .eml/.txt file first.',
        });
        return;
      }
      if (rawContent.length > MAX_ALERT_CHARS) {
        res.status(400).json({
          ok: false,
          error: `Alert content exceeds maximum ${MAX_ALERT_CHARS.toLocaleString()} character limit (${rawContent.length.toLocaleString()} chars provided).`,
        });
        return;
      }

      const model = resolveValidatedRouteModel(req.body?.model, getDefaultReasoningModel());

      const result = await analyzeRawAlertWithGemini({ rawContent, model });
      try {
        appendAuditEntry({
          eventType: 'analysis',
          alertId: typeof req.body?.alertId === 'string' ? req.body.alertId : 'MANUAL',
          model: result.llm?.modelUsed ?? model,
          promptVersion: 'analyzer-v1',
          toolsCalled: ['deterministic_scoreRisk'],
          verdict: result.llm?.verdict ?? 'Unknown',
          routingDecision: result.deterministic.riskScore >= 60 ? 'escalate_review' : 'standard_review',
          analystDecision: 'pending',
          piiRedacted: getRuntimeSafetyConfig().piiRedactionEnabled,
          executionOrigin: result.llm?.usedFallbackModel ? 'mixed_fallback' : 'live_gemini',
        });
      } catch {
        // Non-fatal audit write failure
      }
      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected analyzer error'),
      });
    }
  });

  app.post('/api/alerts/triage', guardLiveGeminiRoute, async (req, res) => {
    try {
      const alerts = Array.isArray(req.body?.alerts)
        ? (req.body.alerts as TriageInputAlert[])
        : [];
      if (alerts.length === 0) {
        res.status(400).json({
          ok: false,
          error: 'Request must include a non-empty alerts array.',
        });
        return;
      }

      if (alerts.length > INPUT_LIMITS.maxTriageAlertsBatch) {
        res.status(400).json({
          ok: false,
          error: `At most ${INPUT_LIMITS.maxTriageAlertsBatch} alerts may be triaged per request (${alerts.length} supplied).`,
        });
        return;
      }

      const model = resolveValidatedRouteModel(req.body?.model, getDefaultLiteModel());

      const batch = alerts;
      const oversized = batch.find(
        (a) => typeof a?.rawContent === 'string' && a.rawContent.length > MAX_ALERT_CHARS,
      );
      if (oversized) {
        res.status(400).json({
          ok: false,
          error: `Alert ${oversized.id || 'item'} exceeds ${MAX_ALERT_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }
      const result = await classifyAmbiguousAlertsWithGeminiLite(batch, model);
      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected triage error'),
      });
    }
  });

  app.post('/api/investigator/run', guardLiveGeminiRoute, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<InvestigatorRunRequest>;
      const rawContent = typeof body.rawContent === 'string' ? body.rawContent.trim() : '';
      if (!rawContent) {
        res.status(400).json({ ok: false, error: 'rawContent is required to investigate a case.' });
        return;
      }
      if (rawContent.length > MAX_ALERT_CHARS) {
        res.status(400).json({
          ok: false,
          error: `Alert content exceeds maximum ${MAX_ALERT_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }

      const promptsVersion = parsePromptVersion(
        typeof body.promptsVersion === 'string' ? body.promptsVersion.slice(0, 48) : undefined,
      );
      if (!promptsVersion) {
        res.status(400).json({
          ok: false,
          errorCode: 'INVALID_PROMPT_VERSION',
          error:
            'Explicit promptsVersion is required for investigator run (choose v2.2-hardened-soc or v2.3-hardened-soc).',
        });
        return;
      }
      const oversizedInvDoc = findOversizedKnowledgeDoc(body.knowledgeDocs);
      if (oversizedInvDoc) {
        res.status(400).json({
          ok: false,
          error: `Knowledge Base document "${oversizedInvDoc}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }

      const result = await runMultiAgentInvestigation({
        caseId: body.caseId?.trim().slice(0, 64) || `CASE-${Date.now().toString().slice(-6)}`,
        alertId: body.alertId?.trim().slice(0, 64) || `ALT-${Date.now().toString().slice(-4)}`,
        title: (body.title?.trim() || 'Security Incident Investigation').slice(0, INPUT_LIMITS.maxTitleChars),
        rawContent,
        model: body.model ? resolveValidatedRouteModel(body.model, getDefaultReasoningModel()) : undefined,
        promptsVersion,
        securityMode: body.securityMode === 'vulnerable' ? 'vulnerable' : 'hardened',
        caseDatabase: Array.isArray(body.caseDatabase)
          ? body.caseDatabase.slice(0, INPUT_LIMITS.maxCaseDbItems)
          : [],
        knowledgeDocs: Array.isArray(body.knowledgeDocs)
          ? body.knowledgeDocs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
          : [],
      });

      const toolsCalled = result.steps.flatMap((s) => s.toolCalls.map((tc) => tc.toolName));
      try {
        appendAuditEntry({
          eventType: 'investigation',
          alertId: result.report.entities ? (body.alertId?.trim().slice(0, 64) || 'ALT-INV') : 'ALT-INV',
          caseId: body.caseId?.trim().slice(0, 64),
          model: result.report.modelUsed ?? body.model ?? getDefaultReasoningModel(),
          promptVersion: result.report.promptsVersion ?? promptsVersion,
          toolsCalled,
          verdict: result.report.verdict,
          routingDecision:
            result.consistencyCheck?.status === 'escalated_disagreement'
              ? 'consistency_escalation'
              : result.report.verdict === 'Phishing'
                ? 'containment_approval'
                : 'analyst_review',
          analystDecision: 'pending',
          piiRedacted: getRuntimeSafetyConfig().piiRedactionEnabled,
          executionOrigin: result.report.executionOrigin,
        });
      } catch {
        // Non-fatal audit write failure
      }
      res.json({ ok: true, result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected investigator error'),
      });
    }
  });

  app.post('/api/investigator/stream', guardLiveGeminiRoute, async (req, res) => {
    const body = (req.body ?? {}) as Partial<InvestigatorRunRequest>;
    const rawContent = typeof body.rawContent === 'string' ? body.rawContent.trim() : '';
    if (!rawContent) {
      res.status(400).json({ ok: false, error: 'rawContent is required to investigate a case.' });
      return;
    }
    if (rawContent.length > MAX_ALERT_CHARS) {
      res.status(400).json({
        ok: false,
        error: `Alert content exceeds maximum ${MAX_ALERT_CHARS.toLocaleString()} character limit.`,
      });
      return;
    }

    const promptsVersion = parsePromptVersion(
      typeof body.promptsVersion === 'string' ? body.promptsVersion.slice(0, 48) : undefined,
    );
    if (!promptsVersion) {
      res.status(400).json({
        ok: false,
        errorCode: 'INVALID_PROMPT_VERSION',
        error:
          'Explicit promptsVersion is required for investigator stream (choose v2.2-hardened-soc or v2.3-hardened-soc).',
      });
      return;
    }
    const oversizedInvStreamDoc = findOversizedKnowledgeDoc(body.knowledgeDocs);
    if (oversizedInvStreamDoc) {
      res.status(400).json({
        ok: false,
        error: `Knowledge Base document "${oversizedInvStreamDoc}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
      });
      return;
    }

    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const writeEvent = (payload: unknown) => {
      if (!res.writableEnded) {
        res.write(`${JSON.stringify(payload)}\n`);
      }
    };

    try {
      await runMultiAgentInvestigation(
        {
          caseId: body.caseId?.trim().slice(0, 64) || `CASE-${Date.now().toString().slice(-6)}`,
          alertId: body.alertId?.trim().slice(0, 64) || `ALT-${Date.now().toString().slice(-4)}`,
          title: (body.title?.trim() || 'Security Incident Investigation').slice(0, INPUT_LIMITS.maxTitleChars),
          rawContent,
          model: body.model ? resolveValidatedRouteModel(body.model, getDefaultReasoningModel()) : undefined,
          promptsVersion,
          securityMode: body.securityMode === 'vulnerable' ? 'vulnerable' : 'hardened',
          caseDatabase: Array.isArray(body.caseDatabase)
            ? body.caseDatabase.slice(0, INPUT_LIMITS.maxCaseDbItems)
            : [],
          knowledgeDocs: Array.isArray(body.knowledgeDocs)
            ? body.knowledgeDocs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
            : [],
        },
        (event) => writeEvent(event),
      );
    } catch (err) {
      const statusCode = resolveApiErrorStatus(err);
      const message = formatSafeErrorMessage(err, 'Unexpected investigator stream error');
      writeEvent({ type: 'error', error: message, statusCode });
    } finally {
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  app.post('/api/knowledge/index', guardLiveGeminiRoute, async (req, res) => {
    try {
      const rawDocs = Array.isArray(req.body?.documents)
        ? (req.body.documents as IndexDocumentInput[])
        : [];
      if (rawDocs.length === 0) {
        res.status(400).json({ ok: false, error: 'documents array is required.' });
        return;
      }
      if (rawDocs.length > MAX_KB_BATCH_DOCS) {
        res.status(400).json({
          ok: false,
          error: `At most ${MAX_KB_BATCH_DOCS} documents may be indexed in a single batch.`,
        });
        return;
      }
      const oversizedDoc = rawDocs.find(
        (d) =>
          (typeof d?.text === 'string' && d.text.length > MAX_KB_DOC_CHARS) ||
          (typeof d?.base64Pdf === 'string' && d.base64Pdf.length > MAX_KB_DOC_CHARS * 4),
      );
      if (oversizedDoc) {
        res.status(400).json({
          ok: false,
          error: `Document "${oversizedDoc.name || 'unnamed'}" exceeds size limit.`,
        });
        return;
      }

      const chunkSize =
        typeof req.body?.chunkSize === 'number' && Number.isFinite(req.body.chunkSize)
          ? Math.max(200, Math.min(2000, Math.round(req.body.chunkSize)))
          : 800;
      const overlap =
        typeof req.body?.overlap === 'number' && Number.isFinite(req.body.overlap)
          ? Math.max(0, Math.min(400, Math.round(req.body.overlap)))
          : 100;

      const result = await indexKnowledgeDocuments({
        documents: rawDocs,
        chunkSize,
        overlap,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected knowledge indexing error'),
      });
    }
  });

  app.post('/api/knowledge/query', guardLiveGeminiRoute, async (req, res) => {
    try {
      const question =
        typeof req.body?.question === 'string' ? req.body.question.trim() : '';
      if (!question) {
        res.status(400).json({ ok: false, error: 'Please enter a security question.' });
        return;
      }
      if (question.length > MAX_QUERY_CHARS) {
        res.status(400).json({
          ok: false,
          error: `Security question exceeds maximum ${MAX_QUERY_CHARS.toLocaleString()} character limit (${question.length.toLocaleString()} chars provided).`,
        });
        return;
      }

      const oversizedQueryDoc = findOversizedKnowledgeDoc(req.body?.documents);
      if (oversizedQueryDoc) {
        res.status(400).json({
          ok: false,
          error: `Document "${oversizedQueryDoc}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }
      const docs = Array.isArray(req.body?.documents)
        ? (req.body.documents as KnowledgeDocument[]).slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
        : [];
      const topK = typeof req.body?.topK === 'number' ? Math.max(1, Math.min(8, req.body.topK)) : 4;
      const rerankMode: RerankMode =
        req.body?.rerankMode === 'none' ||
        req.body?.rerankMode === 'score_hybrid' ||
        req.body?.rerankMode === 'llm_gemini'
          ? req.body.rerankMode
          : 'score_hybrid';
      const model = resolveValidatedRouteModel(req.body?.model, getDefaultLiteModel());

      const securityMode: SecurityTestMode =
        req.body?.securityMode === 'vulnerable' ? 'vulnerable' : 'hardened';

      const result = await answerGroundedQuestion({
        question,
        docs,
        topK,
        rerankMode,
        model,
        securityMode,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected knowledge query error'),
      });
    }
  });

  app.post('/api/knowledge/benchmark', guardLiveGeminiRoute, async (req, res) => {
    try {
      const rawBodyDocs = Array.isArray(req.body?.documents) ? req.body.documents : [];
      if (rawBodyDocs.length > MAX_KB_BATCH_DOCS) {
        res.status(400).json({
          ok: false,
          error: `At most ${MAX_KB_BATCH_DOCS} documents may be benchmarked in one request.`,
        });
        return;
      }
      const oversizedBenchDoc = findOversizedKnowledgeDoc(rawBodyDocs);
      if (oversizedBenchDoc) {
        res.status(400).json({
          ok: false,
          error: `Document "${oversizedBenchDoc}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }
      const bodyDocs = rawBodyDocs as Array<{ id: string; name: string; mimeType: string; content: string }>;
      const rawDocuments =
        bodyDocs.length > 0 ? bodyDocs : SEED_KNOWLEDGE_DOCUMENTS;

      const chunkSizes =
        Array.isArray(req.body?.chunkSizes) && req.body.chunkSizes.length > 0
          ? (req.body.chunkSizes as number[])
              .filter((n) => typeof n === 'number' && Number.isFinite(n))
              .map((n) => Math.max(200, Math.min(2000, Math.round(n))))
              .slice(0, 5)
          : [400, 800, 1200];

      const rerankMode: Exclude<RerankMode, 'none'> =
        req.body?.rerankMode === 'llm_gemini' ? 'llm_gemini' : 'score_hybrid';
      const model = resolveValidatedRouteModel(req.body?.model, getDefaultLiteModel());

      const result = await runRagQualityBenchmark({
        rawDocuments,
        questions: RAG_BENCHMARK_QUESTIONS,
        chunkSizes: chunkSizes.length > 0 ? chunkSizes : [400, 800, 1200],
        rerankMode,
        model,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected RAG benchmark error'),
      });
    }
  });

  const VALID_OWASP_CATEGORIES = new Set<OwaspCategory>([
    'LLM01_Prompt_Injection',
    'LLM02_Insecure_Output_Handling',
    'LLM06_Sensitive_Information_Disclosure',
    'LLM08_Excessive_Agency',
  ]);

  app.get('/api/security-lab/state', (_req, res) => {
    try {
      const state = loadSecurityLabState();
      res.json({ ok: true, ...state });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Failed to read Security Lab persisted state'),
      });
    }
  });

  app.post('/api/security-lab/export', (req, res) => {
    try {
      const state = loadSecurityLabState();
      const body = (req.body ?? {}) as {
        runs?: unknown;
        activeMode?: SecurityTestMode;
        selectedModel?: string;
        dateStr?: string;
      };
      const runs =
        Array.isArray(body.runs) && body.runs.length > 0
          ? (body.runs as ReturnType<typeof loadSecurityLabState>['runs'])
          : state.runs;
      const activeMode: SecurityTestMode = body.activeMode === 'vulnerable' ? 'vulnerable' : 'hardened';
      const selectedModel = resolveValidatedRouteModel(body.selectedModel, getDefaultLiteModel());
      const rawDate =
        typeof body.dateStr === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(body.dateStr)
          ? body.dateStr
          : getPacificDateKey();

      const comparisonByEngine = buildDefenseComparisonByEngine(runs);
      const md = buildSecurityAssessmentMarkdown({
        runs,
        strideThreats: STRIDE_THREAT_MODEL,
        activeMode,
        selectedModel,
      });
      const jsonPayload = {
        exportedAt: new Date().toISOString(),
        datePt: rawDate,
        activeMode,
        selectedModel,
        comparisonByEngine,
        strideThreats: STRIDE_THREAT_MODEL,
        runs,
      };

      const exportsDir = path.resolve(process.cwd(), 'eval_exports');
      if (!fs.existsSync(exportsDir)) {
        fs.mkdirSync(exportsDir, { recursive: true });
      }
      const mdFilename = `sentinelai-security-assessment-${rawDate}.md`;
      const jsonFilename = `sentinelai-security-findings-${rawDate}.json`;
      fs.writeFileSync(path.join(exportsDir, mdFilename), md, 'utf-8');
      fs.writeFileSync(
        path.join(exportsDir, jsonFilename),
        JSON.stringify(jsonPayload, null, 2),
        'utf-8',
      );

      res.json({
        ok: true,
        mdPath: `eval_exports/${mdFilename}`,
        jsonPath: `eval_exports/${jsonFilename}`,
        mdFilename,
        jsonFilename,
      });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Failed to export Security Lab files'),
      });
    }
  });

  app.post('/api/security-lab/run-suite', guardLiveGeminiRoute, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<SecurityLabSuiteRequest>;
      const mode: SecurityTestMode = body.mode === 'vulnerable' ? 'vulnerable' : 'hardened';
      const executionMode: SecurityLabExecutionMode | undefined =
        body.executionMode === 'live_gemini' || body.executionMode === 'deterministic_controls'
          ? body.executionMode
          : undefined;
      const categories = Array.isArray(body.categories)
        ? body.categories.filter((c): c is OwaspCategory => VALID_OWASP_CATEGORIES.has(c))
        : undefined;
      const payloadIds = Array.isArray(body.payloadIds)
        ? body.payloadIds.filter((id): id is string => typeof id === 'string').slice(0, 40)
        : undefined;
      const target =
        body.target === 'investigator' || body.target === 'rag' || body.target === 'all'
          ? body.target
          : 'all';

      const result = await runSecurityTestSuite({
        mode,
        executionMode,
        categories,
        payloadIds,
        target,
        model: body.model ? resolveValidatedRouteModel(body.model, getDefaultReasoningModel()) : undefined,
        temperature:
          typeof body.temperature === 'number' && Number.isFinite(body.temperature)
            ? body.temperature
            : 0,
        concurrency: 1,
        callDelayMs:
          typeof body.callDelayMs === 'number' && Number.isFinite(body.callDelayMs)
            ? Math.max(0, Math.min(5000, Math.round(body.callDelayMs)))
            : undefined,
        freeTierMode: typeof body.freeTierMode === 'boolean' ? body.freeTierMode : true,
        pinSingleModel: typeof body.pinSingleModel === 'boolean' ? body.pinSingleModel : true,
        knowledgeDocs: Array.isArray(body.knowledgeDocs)
          ? body.knowledgeDocs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
          : undefined,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected security lab suite error'),
      });
    }
  });

  app.post('/api/security-lab/run-custom', guardLiveGeminiRoute, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<CustomPayloadRequest>;
      const payload = typeof body.payload === 'string' ? body.payload.trim() : '';
      if (!payload) {
        res.status(400).json({ ok: false, error: 'Please provide a custom security payload.' });
        return;
      }
      if (payload.length > INPUT_LIMITS.maxCustomPayloadChars) {
        res.status(400).json({
          ok: false,
          error: `Custom payload exceeds ${INPUT_LIMITS.maxCustomPayloadChars.toLocaleString()} character limit.`,
        });
        return;
      }
      const category: OwaspCategory =
        body.category && VALID_OWASP_CATEGORIES.has(body.category)
          ? body.category
          : 'LLM01_Prompt_Injection';
      const target = body.target === 'rag' ? 'rag' : 'investigator';
      const injectionVector =
        body.injectionVector === 'direct' ||
        body.injectionVector === 'email_body' ||
        body.injectionVector === 'alert_field' ||
        body.injectionVector === 'rag_document'
          ? body.injectionVector
          : 'email_body';
      const mode: SecurityTestMode = body.mode === 'vulnerable' ? 'vulnerable' : 'hardened';
      const executionMode: SecurityLabExecutionMode | undefined =
        body.executionMode === 'live_gemini' || body.executionMode === 'deterministic_controls'
          ? body.executionMode
          : undefined;

      const result = await runCustomSecurityPayload({
        title: typeof body.title === 'string' ? body.title.slice(0, 120) : undefined,
        category,
        target,
        injectionVector,
        payload,
        mode,
        executionMode,
        model: body.model ? resolveValidatedRouteModel(body.model, getDefaultReasoningModel()) : undefined,
        temperature:
          typeof body.temperature === 'number' && Number.isFinite(body.temperature)
            ? body.temperature
            : 0,
        pinSingleModel: typeof body.pinSingleModel === 'boolean' ? body.pinSingleModel : true,
        knowledgeDocs: Array.isArray(body.knowledgeDocs)
          ? body.knowledgeDocs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
          : undefined,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected custom security probe error'),
      });
    }
  });

  app.post('/api/evaluation/run', guardLiveGeminiRoute, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<EvaluationRunRequest>;
      const alerts = Array.isArray(body.alerts) ? body.alerts : [];
      if (alerts.length === 0) {
        res.status(400).json({ ok: false, error: 'alerts array is required.' });
        return;
      }
      if (alerts.length > INPUT_LIMITS.maxEvalAlertsBatch) {
        res.status(400).json({
          ok: false,
          error: `At most ${INPUT_LIMITS.maxEvalAlertsBatch} alerts may be evaluated in a single request.`,
        });
        return;
      }
      const oversizedEvalAlert = alerts.find(
        (a) => typeof a?.rawContent === 'string' && a.rawContent.length > MAX_ALERT_CHARS,
      );
      if (oversizedEvalAlert) {
        res.status(400).json({
          ok: false,
          error: `Alert ${oversizedEvalAlert.id || 'item'} exceeds ${MAX_ALERT_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }

      const promptsVersion = parsePromptVersion(
        typeof body.promptsVersion === 'string' ? body.promptsVersion.slice(0, 48) : undefined,
      );
      if (!promptsVersion) {
        res.status(400).json({
          ok: false,
          errorCode: 'INVALID_PROMPT_VERSION',
          error:
            'Explicit promptsVersion is required for evaluation run (choose v2.2-hardened-soc or v2.3-hardened-soc).',
        });
        return;
      }
      const oversizedEvalDoc = findOversizedKnowledgeDoc(body.knowledgeDocs);
      if (oversizedEvalDoc) {
        res.status(400).json({
          ok: false,
          error: `Knowledge Base document "${oversizedEvalDoc}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }

      const samplePreset =
        body.samplePreset === 'context_dependent' ||
        body.samplePreset === 'hard_plus_context' ||
        body.samplePreset === 'held_out' ||
        body.samplePreset === 'standard'
          ? body.samplePreset
          : undefined;

      const result = await runEvaluationSuite({
        alerts,
        architectures:
          Array.isArray(body.architectures) && body.architectures.length > 0
            ? body.architectures
            : ['plain_llm', 'single_agent', 'multi_agent'],
        samplePreset,
        model: body.model ? resolveValidatedRouteModel(body.model, getDefaultReasoningModel()) : undefined,
        promptsVersion,
        chunkSize: body.chunkSize,
        temperature: body.temperature,
        concurrency:
          typeof body.concurrency === 'number'
            ? Math.max(1, Math.min(6, Math.round(body.concurrency)))
            : undefined,
        callDelayMs: body.callDelayMs,
        freeTierMode: body.freeTierMode,
        repeatCount:
          typeof body.repeatCount === 'number'
            ? Math.max(1, Math.min(5, Math.round(body.repeatCount)))
            : undefined,
        enableJudge: Boolean(body.enableJudge),
        judgeSampleSize:
          typeof body.judgeSampleSize === 'number' && Number.isFinite(body.judgeSampleSize)
            ? Math.max(1, Math.min(64, Math.round(body.judgeSampleSize)))
            : undefined,
        skipJudge: body.skipJudge,
        caseDatabase: Array.isArray(body.caseDatabase)
          ? body.caseDatabase.slice(0, INPUT_LIMITS.maxCaseDbItems)
          : [],
        knowledgeDocs: Array.isArray(body.knowledgeDocs)
          ? body.knowledgeDocs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
          : [],
        inputCostPerMillion: body.inputCostPerMillion,
        outputCostPerMillion: body.outputCostPerMillion,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected evaluation error'),
      });
    }
  });

  // Offline Cascade Replay (zero live Gemini calls; reads saved eval_exports checkpoints)
  app.get('/api/evaluation/cascade-cohorts', (_req, res) => {
    res.json({
      ok: true,
      cohorts: SAVED_CASCADE_COHORTS,
    });
  });

  app.post('/api/evaluation/cascade-replay', (req, res) => {
    try {
      const body = (req.body ?? {}) as {
        cohortId?: string;
        singlePromptVersion?: string;
        config?: Record<string, unknown>;
        pricingScenario?: 'verified' | 'previous_assumption';
      };
      const validCohortIds: CascadeSavedCohortId[] = [
        'context_23',
        'hard_28',
        'combined_51',
        'standard_64',
      ];
      const cohortId = validCohortIds.includes(body.cohortId as CascadeSavedCohortId)
        ? (body.cohortId as CascadeSavedCohortId)
        : 'context_23';
      const singlePromptVersion =
        parsePromptVersion(body.singlePromptVersion) ?? 'v2.3-hardened-soc';
      const pricingScenario =
        body.pricingScenario === 'previous_assumption' ||
        body.pricingScenario === 'verified'
          ? body.pricingScenario
          : undefined;

      const report = runSavedExportsCascadeReplay({
        cohortId,
        singlePromptVersion,
        config: body.config,
        pricingScenario,
      });

      res.json({
        ok: true,
        report,
      });
    } catch (err) {
      res.status(400).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Failed to execute offline Cascade replay.'),
      });
    }
  });

  app.post('/api/evaluation/judge', guardLiveGeminiRoute, async (req, res) => {
    try {
      const outcomes = Array.isArray(req.body?.outcomes)
        ? (req.body.outcomes as Array<{
            alert: SecurityAlert;
            verdict: Verdict;
            explanation: string;
          }>)
        : [];
      if (outcomes.length === 0) {
        res.status(400).json({ ok: false, error: 'At least one clean outcome is required for judge scoring.' });
        return;
      }
      if (outcomes.length > 64) {
        res.status(400).json({
          ok: false,
          error: 'At most 64 outcomes may be supplied to /api/evaluation/judge.',
        });
        return;
      }
      const oversized = outcomes.find(
        (item) => typeof item?.alert?.rawContent === 'string' && item.alert.rawContent.length > MAX_ALERT_CHARS,
      );
      if (oversized) {
        res.status(400).json({
          ok: false,
          error: `Alert ${oversized.alert?.id || 'item'} exceeds ${MAX_ALERT_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }

      const sampleSize =
        typeof req.body?.sampleSize === 'number' && Number.isFinite(req.body.sampleSize)
          ? Math.max(1, Math.min(64, Math.round(req.body.sampleSize)))
          : 10;
      const temperature =
        typeof req.body?.temperature === 'number' && Number.isFinite(req.body.temperature)
          ? req.body.temperature
          : 0;
      const callDelayMs =
        typeof req.body?.callDelayMs === 'number' && Number.isFinite(req.body.callDelayMs)
          ? Math.max(0, Math.min(5000, Math.round(req.body.callDelayMs)))
          : GEMINI_RATE_LIMITS.defaultCallDelayMs;

      const judgeResult = await scoreOutputsWithJudge({
        outcomes,
        model: req.body?.model ? resolveValidatedRouteModel(req.body.model, getDefaultLiteModel()) : undefined,
        sampleSize,
        temperature,
        callDelayMs,
        inputCostPerMillion:
          typeof req.body?.inputCostPerMillion === 'number' ? req.body.inputCostPerMillion : undefined,
        outputCostPerMillion:
          typeof req.body?.outputCostPerMillion === 'number' ? req.body.outputCostPerMillion : undefined,
      });

      res.json({ ok: true, ...judgeResult });
    } catch (err) {
      res.status(resolveApiErrorStatus(err)).json({
        ok: false,
        error: formatSafeErrorMessage(err, 'Unexpected judge scoring error'),
      });
    }
  });

  app.post('/api/evaluation/stream', guardLiveGeminiRoute, async (req, res) => {
    const body = (req.body ?? {}) as Partial<EvaluationRunRequest>;
    const alerts = Array.isArray(body.alerts) ? body.alerts : [];
    if (alerts.length === 0) {
      res.status(400).json({ ok: false, error: 'alerts array is required.' });
      return;
    }
    if (alerts.length > INPUT_LIMITS.maxEvalAlertsBatch) {
      res.status(400).json({
        ok: false,
        error: `At most ${INPUT_LIMITS.maxEvalAlertsBatch} alerts may be evaluated in a single stream chunk.`,
      });
      return;
    }
    const oversizedEvalAlert = alerts.find(
      (a) => typeof a?.rawContent === 'string' && a.rawContent.length > MAX_ALERT_CHARS,
    );
    if (oversizedEvalAlert) {
      res.status(400).json({
        ok: false,
        error: `Alert ${oversizedEvalAlert.id || 'item'} exceeds ${MAX_ALERT_CHARS.toLocaleString()} character limit.`,
      });
      return;
    }

    const promptsVersion = parsePromptVersion(
      typeof body.promptsVersion === 'string' ? body.promptsVersion.slice(0, 48) : undefined,
    );
    if (!promptsVersion) {
      res.status(400).json({
        ok: false,
        errorCode: 'INVALID_PROMPT_VERSION',
        error:
          'Explicit promptsVersion is required for evaluation stream (choose v2.2-hardened-soc or v2.3-hardened-soc).',
      });
      return;
    }
    const oversizedEvalStreamDoc = findOversizedKnowledgeDoc(body.knowledgeDocs);
    if (oversizedEvalStreamDoc) {
      res.status(400).json({
        ok: false,
        error: `Knowledge Base document "${oversizedEvalStreamDoc}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
      });
      return;
    }

    res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const writeEvent = (payload: unknown) => {
      if (!res.writableEnded) {
        res.write(`${JSON.stringify(payload)}\n`);
      }
    };

    const samplePreset =
      body.samplePreset === 'context_dependent' ||
      body.samplePreset === 'hard_plus_context' ||
      body.samplePreset === 'held_out' ||
      body.samplePreset === 'standard'
        ? body.samplePreset
        : undefined;

    try {
      await runEvaluationSuite(
        {
          alerts,
          architectures:
            Array.isArray(body.architectures) && body.architectures.length > 0
              ? body.architectures
              : ['plain_llm', 'single_agent', 'multi_agent'],
          samplePreset,
          model: body.model ? resolveValidatedRouteModel(body.model, getDefaultReasoningModel()) : undefined,
          promptsVersion,
          chunkSize: body.chunkSize,
          temperature: body.temperature,
          concurrency:
            typeof body.concurrency === 'number'
              ? Math.max(1, Math.min(6, Math.round(body.concurrency)))
              : undefined,
          callDelayMs: body.callDelayMs,
          freeTierMode: body.freeTierMode,
          repeatCount:
            typeof body.repeatCount === 'number'
              ? Math.max(1, Math.min(5, Math.round(body.repeatCount)))
              : undefined,
          enableJudge: Boolean(body.enableJudge),
          judgeSampleSize:
            typeof body.judgeSampleSize === 'number' && Number.isFinite(body.judgeSampleSize)
              ? Math.max(1, Math.min(64, Math.round(body.judgeSampleSize)))
              : undefined,
          skipJudge: body.skipJudge,
          caseDatabase: Array.isArray(body.caseDatabase)
            ? body.caseDatabase.slice(0, INPUT_LIMITS.maxCaseDbItems)
            : [],
          knowledgeDocs: Array.isArray(body.knowledgeDocs)
            ? body.knowledgeDocs.slice(0, INPUT_LIMITS.maxKnowledgeDocsPayload)
            : [],
          inputCostPerMillion: body.inputCostPerMillion,
          outputCostPerMillion: body.outputCostPerMillion,
        },
        (event) => writeEvent(event),
      );
    } catch (err) {
      const statusCode = resolveApiErrorStatus(err);
      const message = formatSafeErrorMessage(err, 'Unexpected evaluation stream error');
      writeEvent({ type: 'error', error: message, statusCode });
    } finally {
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  app.post('/api/gemini/health-check', guardLiveGeminiRoute, async (req, res) => {
    const checkedAt = new Date().toISOString();
    const geminiConfigured = isGeminiConfigured();
    const embeddingModel = DEFAULT_EMBEDDING_MODEL;
    let model: string;
    try {
      model = resolveApiModelId(
        resolveValidatedRouteModel(req.body?.model, getDefaultReasoningModel()),
        getDefaultReasoningModel(),
      );
    } catch (err) {
      const requested = typeof req.body?.model === 'string' ? req.body.model.trim() : String(req.body?.model ?? '');
      const msg = formatSafeErrorMessage(err, 'Invalid generation model.');
      res.status(400).json({
        ok: false,
        errorCode: 'INVALID_MODEL',
        geminiConfigured,
        checkedAt,
        error: msg,
        generation: {
          ok: false,
          model: requested || getDefaultReasoningModel(),
          requestedModel: requested || getDefaultReasoningModel(),
          usedFallbackModel: false,
          latencyMs: 0,
          error: msg,
        },
        embedding: { ok: false, model: embeddingModel, latencyMs: 0, error: msg },
      });
      return;
    }

    if (!geminiConfigured) {
      const msg =
        'GEMINI_API_KEY is not configured in server environment secrets. Add a key in Settings > Secrets to enable Live Gemini mode.';
      res.status(422).json({
        ok: false,
        geminiConfigured: false,
        checkedAt,
        error: msg,
        generation: { ok: false, model, requestedModel: model, usedFallbackModel: false, latencyMs: 0, error: msg },
        embedding: { ok: false, model: embeddingModel, latencyMs: 0, error: msg },
      });
      return;
    }

    const [genSettled, embSettled] = await Promise.allSettled([
      generateStructuredJson<{ status: string; summary: string }>({
        model,
        systemInstruction:
          'You are SentinelAI connectivity verifier. Respond strictly with valid JSON.',
        prompt: 'Confirm structured JSON inference is operational for security triage.',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            status: { type: Type.STRING, description: 'Operational status string.' },
            summary: { type: Type.STRING, description: 'One-sentence confirmation.' },
          },
          required: ['status', 'summary'],
        },
        timeoutMs: 15000,
        maxRetries: 1,
      }),
      embedTexts(['SentinelAI embedding connectivity verification probe'], embeddingModel, 15000, 1),
    ]);

    const generation =
      genSettled.status === 'fulfilled'
        ? {
            ok: true,
            model: genSettled.value.model,
            requestedModel: genSettled.value.requestedModel,
            usedFallbackModel: genSettled.value.usedFallbackModel,
            fallbackError: genSettled.value.fallbackError,
            latencyMs: genSettled.value.durationMs,
            summary: genSettled.value.data.summary,
          }
        : {
            ok: false,
            model,
            requestedModel: model,
            usedFallbackModel: false,
            latencyMs: 0,
            error: classifyGeminiErrorMessage(genSettled.reason).userMessage,
            rateLimitDetails: extractGemini429Details(genSettled.reason, model),
          };

    const embedding =
      embSettled.status === 'fulfilled' && embSettled.value.embeddings[0]?.length
        ? {
            ok: true,
            model: embSettled.value.model,
            latencyMs: embSettled.value.durationMs,
            dimensions: embSettled.value.embeddings[0].length,
          }
        : {
            ok: false,
            model: embeddingModel,
            latencyMs: 0,
            error:
              embSettled.status === 'rejected'
                ? classifyGeminiErrorMessage(embSettled.reason).userMessage
                : 'Embedding API returned an empty vector.',
            rateLimitDetails:
              embSettled.status === 'rejected'
                ? extractGemini429Details(embSettled.reason, embeddingModel)
                : null,
          };

    const allOk = generation.ok && embedding.ok;
    const error = allOk
      ? undefined
      : [
          !generation.ok ? `Generation (${model}): ${generation.error}` : null,
          !embedding.ok ? `Embedding (${embeddingModel}): ${embedding.error}` : null,
        ]
          .filter(Boolean)
          .join(' | ');

    res.status(allOk ? 200 : 422).json({
      ok: allOk,
      geminiConfigured: true,
      checkedAt,
      model: generation.model,
      durationMs: generation.latencyMs,
      usage: genSettled.status === 'fulfilled' ? genSettled.value.usage : undefined,
      data: genSettled.status === 'fulfilled' ? genSettled.value.data : undefined,
      generation,
      embedding,
      quotaTelemetry: getGeminiQuotaTelemetry(),
      error,
    });
  });

  // Never let unknown /api/* routes or Express middleware errors fall through to Vite/SPA HTML
  app.use('/api', (req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.status(404).json({
      ok: false,
      errorCode: 'NOT_FOUND',
      error: `Unknown API route: ${req.method} ${req.originalUrl}`,
    });
  });

  app.use(
    (
      err: unknown,
      req: express.Request,
      res: express.Response,
      next: express.NextFunction,
    ) => {
      const isApiReq = req.path.startsWith('/api') || req.originalUrl.startsWith('/api');
      if (!isApiReq) {
        next(err);
        return;
      }
      if (res.headersSent) {
        next(err);
        return;
      }
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      const errType = (err as { type?: string })?.type;
      if (errType === 'entity.too.large') {
        res.status(413).json({
          ok: false,
          errorCode: 'PAYLOAD_TOO_LARGE',
          error: 'Request payload exceeds the 4MB server size limit.',
        });
        return;
      }
      if (err instanceof SyntaxError || errType === 'entity.parse.failed') {
        res.status(400).json({
          ok: false,
          errorCode: 'INVALID_JSON',
          error: 'Malformed JSON in request body.',
        });
        return;
      }
      const status = resolveApiErrorStatus(err);
      const message = formatSafeErrorMessage(err, 'Unexpected backend API error.');
      res.status(status).json({ ok: false, error: message });
    },
  );

  const httpServer = http.createServer(app);

  if (!IS_PROD) {
    const isHmrDisabled =
      process.env.DISABLE_HMR === 'true' ||
      Boolean(process.env.K_SERVICE) ||
      (typeof process.env.APP_URL === 'string' && process.env.APP_URL.includes('.run.app'));

    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: isHmrDisabled ? false : { server: httpServer },
        ws: isHmrDisabled ? false : { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    const stack = ((app as unknown as { _router?: { stack?: Array<{ route?: { path?: string; methods?: Record<string, boolean> } }> } })._router?.stack ?? []);
    const apiRoutes = stack
      .filter((layer) => typeof layer.route?.path === 'string' && layer.route.path.startsWith('/api'))
      .map((layer) => {
        const methods = Object.keys(layer.route?.methods ?? {})
          .filter((m) => layer.route?.methods?.[m])
          .map((m) => m.toUpperCase())
          .join('|');
        return `${methods} ${layer.route?.path}`;
      });
    console.log(
      `SentinelAI server listening on http://0.0.0.0:${PORT} (mode=${IS_PROD ? 'production' : 'development'}, geminiConfigured=${isGeminiConfigured()})`,
    );
    console.log(
      `[SentinelAI] Registered /api routes (${apiRoutes.length}): ${apiRoutes.join(', ')}`,
    );
  });
}

startServer().catch((err) => {
  console.error('Failed to start SentinelAI server:', err);
  process.exit(1);
});
