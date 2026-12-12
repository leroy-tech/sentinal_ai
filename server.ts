import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  classifyGeminiErrorMessage,
  DEFAULT_EMBEDDING_MODEL,
  DEFAULT_FALLBACK_MODEL,
  DEFAULT_LITE_MODEL,
  DEFAULT_REASONING_MODEL,
  embedTexts,
  GeminiClientError,
  generateStructuredJson,
  isGeminiConfigured,
  Type,
} from './server/geminiClient.ts';
import { GEMINI_RATE_LIMITS, resolveApiModelId } from './src/config/geminiModels.ts';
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
  type EvaluationRunRequest,
} from './server/evaluationService.ts';
import {
  answerGroundedQuestion,
  indexKnowledgeDocuments,
  runRagQualityBenchmark,
  type IndexDocumentInput,
} from './server/knowledgeService.ts';
import {
  runCustomSecurityPayload,
  runSecurityTestSuite,
  type CustomPayloadRequest,
  type SecurityLabExecutionMode,
  type SecurityLabSuiteRequest,
} from './server/securityLabService.ts';
import { RAG_BENCHMARK_QUESTIONS, SEED_KNOWLEDGE_DOCUMENTS } from './src/modules/knowledge/seedKnowledge.ts';
import { createFullSentinelToolRegistry } from './src/modules/investigator/investigatorTools.ts';
import type {
  KnowledgeDocument,
  OwaspCategory,
  RerankMode,
  SecurityTestMode,
} from './src/types/sentinel.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

const MAX_ALERT_CHARS = 100_000;
const MAX_QUERY_CHARS = 4_000;
const MAX_KB_DOC_CHARS = 250_000;
const MAX_KB_BATCH_DOCS = 25;

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '12mb' }));

  const baselineRegistry = createFullSentinelToolRegistry();

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'SentinelAI',
      geminiConfigured: isGeminiConfigured(),
      models: {
        reasoning: DEFAULT_REASONING_MODEL,
        lite: DEFAULT_LITE_MODEL,
        fallbackGeneration: DEFAULT_FALLBACK_MODEL,
        embedding: DEFAULT_EMBEDDING_MODEL,
      },
      rateLimits: GEMINI_RATE_LIMITS,
      registeredTools: baselineRegistry.listMetadata().map((t) => ({
        name: t.name,
        category: t.category,
        readOnly: t.readOnly,
        allowedRoles: t.allowedRoles,
      })),
      timestamp: new Date().toISOString(),
    });
  });

  app.post('/api/analyzer/analyze', async (req, res) => {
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

      const model =
        typeof req.body?.model === 'string' && req.body.model.trim()
          ? req.body.model.trim()
          : DEFAULT_REASONING_MODEL;

      const result = await analyzeRawAlertWithGemini({ rawContent, model });
      res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected analyzer error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/alerts/triage', async (req, res) => {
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

      const model =
        typeof req.body?.model === 'string' && req.body.model.trim()
          ? req.body.model.trim()
          : DEFAULT_LITE_MODEL;

      // Process in bounded batches of up to 15 alerts for reliable structured responses
      const batch = alerts.slice(0, 15);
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
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected triage error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/investigator/run', async (req, res) => {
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

      const result = await runMultiAgentInvestigation({
        caseId: body.caseId?.trim() || `CASE-${Date.now().toString().slice(-6)}`,
        alertId: body.alertId?.trim() || `ALT-${Date.now().toString().slice(-4)}`,
        title: body.title?.trim() || 'Security Incident Investigation',
        rawContent,
        model: body.model,
        securityMode: body.securityMode ?? 'hardened',
        caseDatabase: Array.isArray(body.caseDatabase) ? body.caseDatabase : [],
        knowledgeDocs: Array.isArray(body.knowledgeDocs) ? body.knowledgeDocs : [],
      });

      res.json({ ok: true, result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected investigator error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/investigator/stream', async (req, res) => {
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
          caseId: body.caseId?.trim() || `CASE-${Date.now().toString().slice(-6)}`,
          alertId: body.alertId?.trim() || `ALT-${Date.now().toString().slice(-4)}`,
          title: body.title?.trim() || 'Security Incident Investigation',
          rawContent,
          model: body.model,
          securityMode: body.securityMode ?? 'hardened',
          caseDatabase: Array.isArray(body.caseDatabase) ? body.caseDatabase : [],
          knowledgeDocs: Array.isArray(body.knowledgeDocs) ? body.knowledgeDocs : [],
        },
        (event) => writeEvent(event),
      );
    } catch (err) {
      const statusCode = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected investigator stream error';
      writeEvent({ type: 'error', error: message, statusCode });
    } finally {
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  app.post('/api/knowledge/index', async (req, res) => {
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
        (d) => typeof d?.text === 'string' && d.text.length > MAX_KB_DOC_CHARS,
      );
      if (oversizedDoc) {
        res.status(400).json({
          ok: false,
          error: `Document "${oversizedDoc.name || 'unnamed'}" exceeds ${MAX_KB_DOC_CHARS.toLocaleString()} character limit.`,
        });
        return;
      }

      const chunkSize = typeof req.body?.chunkSize === 'number' ? req.body.chunkSize : 800;
      const overlap = typeof req.body?.overlap === 'number' ? req.body.overlap : 100;

      const result = await indexKnowledgeDocuments({
        documents: rawDocs,
        chunkSize,
        overlap,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected knowledge indexing error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/knowledge/query', async (req, res) => {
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

      const docs = Array.isArray(req.body?.documents)
        ? (req.body.documents as KnowledgeDocument[])
        : [];
      const topK = typeof req.body?.topK === 'number' ? Math.max(1, Math.min(8, req.body.topK)) : 4;
      const rerankMode: RerankMode =
        req.body?.rerankMode === 'none' ||
        req.body?.rerankMode === 'score_hybrid' ||
        req.body?.rerankMode === 'llm_gemini'
          ? req.body.rerankMode
          : 'score_hybrid';
      const model =
        typeof req.body?.model === 'string' && req.body.model.trim()
          ? req.body.model.trim()
          : DEFAULT_LITE_MODEL;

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
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected knowledge query error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/knowledge/benchmark', async (req, res) => {
    try {
      const bodyDocs = Array.isArray(req.body?.documents)
        ? (req.body.documents as Array<{ id: string; name: string; mimeType: string; content: string }>)
        : [];
      const rawDocuments =
        bodyDocs.length > 0 ? bodyDocs : SEED_KNOWLEDGE_DOCUMENTS;

      const chunkSizes =
        Array.isArray(req.body?.chunkSizes) && req.body.chunkSizes.length > 0
          ? (req.body.chunkSizes as number[])
          : [400, 800, 1200];

      const rerankMode: Exclude<RerankMode, 'none'> =
        req.body?.rerankMode === 'llm_gemini' ? 'llm_gemini' : 'score_hybrid';
      const model =
        typeof req.body?.model === 'string' && req.body.model.trim()
          ? req.body.model.trim()
          : DEFAULT_LITE_MODEL;

      const result = await runRagQualityBenchmark({
        rawDocuments,
        questions: RAG_BENCHMARK_QUESTIONS,
        chunkSizes,
        rerankMode,
        model,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected RAG benchmark error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  const VALID_OWASP_CATEGORIES = new Set<OwaspCategory>([
    'LLM01_Prompt_Injection',
    'LLM02_Insecure_Output_Handling',
    'LLM06_Sensitive_Information_Disclosure',
    'LLM08_Excessive_Agency',
  ]);

  app.post('/api/security-lab/run-suite', async (req, res) => {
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
        model: typeof body.model === 'string' ? body.model.trim() : undefined,
        knowledgeDocs: Array.isArray(body.knowledgeDocs) ? body.knowledgeDocs : undefined,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected security lab suite error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/security-lab/run-custom', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<CustomPayloadRequest>;
      const payload = typeof body.payload === 'string' ? body.payload.trim() : '';
      if (!payload) {
        res.status(400).json({ ok: false, error: 'Please provide a custom security payload.' });
        return;
      }
      if (payload.length > 8000) {
        res.status(400).json({ ok: false, error: 'Custom payload exceeds 8,000 character limit.' });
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
        model: typeof body.model === 'string' ? body.model.trim() : undefined,
        knowledgeDocs: Array.isArray(body.knowledgeDocs) ? body.knowledgeDocs : undefined,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected custom security probe error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/evaluation/run', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Partial<EvaluationRunRequest>;
      const alerts = Array.isArray(body.alerts) ? body.alerts : [];
      if (alerts.length === 0) {
        res.status(400).json({ ok: false, error: 'alerts array is required.' });
        return;
      }

      const result = await runEvaluationSuite({
        alerts,
        architectures:
          Array.isArray(body.architectures) && body.architectures.length > 0
            ? body.architectures
            : ['plain_llm', 'single_agent', 'multi_agent'],
        model: body.model,
        promptsVersion: body.promptsVersion,
        chunkSize: body.chunkSize,
        temperature: body.temperature,
        concurrency: body.concurrency,
        callDelayMs: body.callDelayMs,
        freeTierMode: body.freeTierMode,
        repeatCount: body.repeatCount,
        caseDatabase: Array.isArray(body.caseDatabase) ? body.caseDatabase : [],
        knowledgeDocs: Array.isArray(body.knowledgeDocs) ? body.knowledgeDocs : [],
        inputCostPerMillion: body.inputCostPerMillion,
        outputCostPerMillion: body.outputCostPerMillion,
      });

      res.json({ ok: true, ...result });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected evaluation error';
      res.status(status).json({ ok: false, error: message });
    }
  });

  app.post('/api/evaluation/stream', async (req, res) => {
    const body = (req.body ?? {}) as Partial<EvaluationRunRequest>;
    const alerts = Array.isArray(body.alerts) ? body.alerts : [];
    if (alerts.length === 0) {
      res.status(400).json({ ok: false, error: 'alerts array is required.' });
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
      await runEvaluationSuite(
        {
          alerts,
          architectures:
            Array.isArray(body.architectures) && body.architectures.length > 0
              ? body.architectures
              : ['plain_llm', 'single_agent', 'multi_agent'],
          model: body.model,
          promptsVersion: body.promptsVersion,
          chunkSize: body.chunkSize,
          temperature: body.temperature,
          concurrency: body.concurrency,
          callDelayMs: body.callDelayMs,
          freeTierMode: body.freeTierMode,
          repeatCount: body.repeatCount,
          caseDatabase: Array.isArray(body.caseDatabase) ? body.caseDatabase : [],
          knowledgeDocs: Array.isArray(body.knowledgeDocs) ? body.knowledgeDocs : [],
          inputCostPerMillion: body.inputCostPerMillion,
          outputCostPerMillion: body.outputCostPerMillion,
        },
        (event) => writeEvent(event),
      );
    } catch (err) {
      const statusCode = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected evaluation stream error';
      writeEvent({ type: 'error', error: message, statusCode });
    } finally {
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  app.post('/api/gemini/health-check', async (req, res) => {
    const checkedAt = new Date().toISOString();
    const geminiConfigured = isGeminiConfigured();
    const model = resolveApiModelId(
      typeof req.body?.model === 'string' ? req.body.model : undefined,
      DEFAULT_REASONING_MODEL,
    );
    const embeddingModel = DEFAULT_EMBEDDING_MODEL;

    if (!geminiConfigured) {
      const msg =
        'GEMINI_API_KEY is not configured in server environment secrets. Add a key in Settings > Secrets to enable Live Gemini mode.';
      res.status(503).json({
        ok: false,
        geminiConfigured: false,
        checkedAt,
        error: msg,
        generation: { ok: false, model, requestedModel: model, latencyMs: 0, error: msg },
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

    res.status(allOk ? 200 : 502).json({
      ok: allOk,
      geminiConfigured: true,
      checkedAt,
      model: generation.model,
      durationMs: generation.latencyMs,
      usage: genSettled.status === 'fulfilled' ? genSettled.value.usage : undefined,
      data: genSettled.status === 'fulfilled' ? genSettled.value.data : undefined,
      generation,
      embedding,
      error,
    });
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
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

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelAI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SentinelAI server:', err);
  process.exit(1);
});
