import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_EMBEDDING_MODEL,
  DEFAULT_REASONING_MODEL,
  GeminiClientError,
  generateStructuredJson,
  isGeminiConfigured,
  Type,
} from './server/geminiClient.ts';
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
import { RAG_BENCHMARK_QUESTIONS, SEED_KNOWLEDGE_DOCUMENTS } from './src/modules/knowledge/seedKnowledge.ts';
import { createFullSentinelToolRegistry } from './src/modules/investigator/investigatorTools.ts';
import type { KnowledgeDocument, RerankMode } from './src/types/sentinel.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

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
        embedding: DEFAULT_EMBEDDING_MODEL,
      },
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
          : 'gemini-3.5-flash-lite';

      // Process in bounded batches of up to 15 alerts for reliable structured responses
      const batch = alerts.slice(0, 15);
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
          : 'gemini-3.5-flash-lite';

      const result = await answerGroundedQuestion({
        question,
        docs,
        topK,
        rerankMode,
        model,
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
          : 'gemini-3.5-flash-lite';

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
    try {
      const model =
        typeof req.body?.model === 'string' && req.body.model.trim()
          ? req.body.model.trim()
          : DEFAULT_REASONING_MODEL;

      const result = await generateStructuredJson<{ status: string; summary: string }>({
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
      });

      res.json({
        ok: true,
        ...result,
      });
    } catch (err) {
      const status = err instanceof GeminiClientError ? err.statusCode : 500;
      const message = err instanceof Error ? err.message : 'Unexpected server error';
      res.status(status).json({ ok: false, error: message });
    }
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
