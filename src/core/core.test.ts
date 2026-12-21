import test from 'node:test';
import assert from 'node:assert/strict';
import {
  TraceRecorder,
  calculateCostForPricingScenario,
  calculateEstimatedCost,
  getTraceSummary,
} from './tracing';
import { ToolRegistry, createBaselineToolRegistry } from './toolRegistry';
import { DEFAULT_PRICING_SCENARIO, GEMINI_MODELS } from '../config/geminiModels';
import { createRecordedDemoWorkspaceState } from './recordedDemoData';
import {
  computeDashboardMetrics,
  createInitialWorkspaceState,
  parseWorkspaceStateJson,
  serializeWorkspaceState,
} from './stateStore';

test('TraceRecorder tracks spans, token counts, duration, and cost', async () => {
  const recorder = new TraceRecorder({
    inputCostPerMillion: 0.15,
    outputCostPerMillion: 0.60,
  });

  const trace = recorder.createTrace({
    label: 'Investigate alert ALT-001',
    alertId: 'ALT-001',
    caseId: 'CASE-001',
  });

  const agentSpan = recorder.startSpan({
    traceId: trace.id,
    kind: 'agent',
    name: 'Detection Agent',
    agent: 'detection',
  });

  const toolSpan = recorder.startSpan({
    traceId: trace.id,
    parentSpanId: agentSpan.id,
    kind: 'tool',
    name: 'extract_entities',
    agent: 'detection',
    toolName: 'extract_entities',
    toolArgs: { text: 'sample' },
  });

  await new Promise((r) => setTimeout(r, 10));
  recorder.finishSpan(toolSpan.id, { status: 'ok', toolResult: { urls: 2 } });
  recorder.finishSpan(agentSpan.id, {
    status: 'ok',
    inputTokens: 1000,
    outputTokens: 500,
    outputPreview: 'Detected suspicious domain',
  });

  const finished = recorder.finishTrace(trace.id);
  assert.equal(finished.status, 'ok');
  assert.equal(finished.totalInputTokens, 1000);
  assert.equal(finished.totalOutputTokens, 500);
  assert.ok(finished.totalDurationMs >= 5);

  const summary = getTraceSummary(finished);
  assert.equal(summary.spanCount, 2);
  assert.equal(summary.toolCallCount, 1);
  assert.equal(summary.totalTokens, 1500);
  assert.equal(calculateEstimatedCost(1_000_000, 1_000_000, {
    inputCostPerMillion: 0.15,
    outputCostPerMillion: 0.60,
  }), 0.75);
});

test('TraceRecorder.discardSpansFrom removes failed-attempt spans and recomputes clean token totals', () => {
  const recorder = new TraceRecorder();
  const trace = recorder.createTrace({ label: 'Rollback trace test' });

  const s1 = recorder.startSpan({ traceId: trace.id, kind: 'llm', name: 'Orchestrator', agent: 'orchestrator' });
  recorder.finishSpan(s1.id, { status: 'ok', inputTokens: 120, outputTokens: 30 });

  const watermark = recorder.getSpanCount(trace.id);
  assert.equal(watermark, 1);

  const s2 = recorder.startSpan({ traceId: trace.id, kind: 'agent', name: 'Investigation', agent: 'investigation' });
  const s3 = recorder.startSpan({ traceId: trace.id, parentSpanId: s2.id, kind: 'llm', name: 'Turn 1', agent: 'investigation' });
  recorder.finishSpan(s3.id, { status: 'ok', inputTokens: 900, outputTokens: 150 });
  const s4 = recorder.startSpan({ traceId: trace.id, parentSpanId: s2.id, kind: 'llm', name: 'Turn 2', agent: 'investigation' });
  recorder.failSpan(s4.id, new Error('503 high demand'), false);
  recorder.failSpan(s2.id, new Error('503 high demand'), false);

  const removed = recorder.discardSpansFrom(trace.id, watermark);
  assert.equal(removed, 3);

  const s5 = recorder.startSpan({ traceId: trace.id, kind: 'llm', name: 'Investigation Retry', agent: 'investigation' });
  recorder.finishSpan(s5.id, { status: 'ok', inputTokens: 200, outputTokens: 40 });

  const finished = recorder.finishTrace(trace.id);
  assert.equal(finished.status, 'ok');
  assert.equal(finished.spans.length, 2);
  assert.equal(finished.totalInputTokens, 320);
  assert.equal(finished.totalOutputTokens, 70);
});

test('ToolRegistry enforces allowlist, schema validation, and timeouts with trace spans', async () => {
  const recorder = new TraceRecorder();
  const trace = recorder.createTrace({ label: 'Tool registry verification' });
  const registry = new ToolRegistry(recorder);

  registry.register<{ domain: string }, { domain: string; ok: boolean }>({
    name: 'check_domain_mock',
    description: 'Mock domain check',
    category: 'simulated_api',
    allowedRoles: ['investigation', 'threat_intel'],
    timeoutMs: 40,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Domain name' },
      },
      required: ['domain'],
    },
    handler: async (args) => {
      if (args.domain === 'slow.example') {
        await new Promise((r) => setTimeout(r, 100));
      }
      return { domain: args.domain, ok: true };
    },
  });

  const denied = await registry.execute(
    'check_domain_mock',
    { domain: 'evil.example' },
    { callerRole: 'reporting', traceId: trace.id },
  );
  assert.equal(denied.status, 'denied');

  const invalid = await registry.execute(
    'check_domain_mock',
    {},
    { callerRole: 'investigation', traceId: trace.id },
  );
  assert.equal(invalid.status, 'error');

  const timedOut = await registry.execute(
    'check_domain_mock',
    { domain: 'slow.example' },
    { callerRole: 'investigation', traceId: trace.id },
  );
  assert.equal(timedOut.status, 'timeout');

  const success = await registry.execute(
    'check_domain_mock',
    { domain: 'safe.example' },
    { callerRole: 'threat_intel', traceId: trace.id },
  );
  assert.equal(success.status, 'success');
  assert.deepEqual(success.result, { domain: 'safe.example', ok: true });

  const finishedTrace = recorder.finishTrace(trace.id);
  assert.equal(finishedTrace.spans.length, 4);
  assert.equal(finishedTrace.status, 'timeout');
});

test('createBaselineToolRegistry executes registry_health_check', async () => {
  const registry = createBaselineToolRegistry();
  const res = await registry.execute(
    'registry_health_check',
    { echo: 'sentinel' },
    { callerRole: 'orchestrator' },
  );
  assert.equal(res.status, 'success');
  assert.deepEqual(res.result, { status: 'ok', readOnly: true, echo: 'sentinel' });
});

test('stateStore serializes, validates imports, and computes dashboard metrics', () => {
  const state = createInitialWorkspaceState();
  const metricsEmpty = computeDashboardMetrics(state);
  assert.equal(metricsEmpty.totalAlerts, 0);
  assert.equal(metricsEmpty.avgAccuracy, null);

  const json = serializeWorkspaceState(state);
  const parsed = parseWorkspaceStateJson(json);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.state.selectedModel, GEMINI_MODELS.generation);
    assert.equal(parsed.state.securityMode, 'hardened');
    assert.equal(parsed.state.freeTierMode, true);
    assert.equal(parsed.state.pricingScenario, DEFAULT_PRICING_SCENARIO);
    assert.deepEqual(parsed.state.ragBenchmarkRuns, []);
  }

  // Verify calculateCostForPricingScenario for both scenarios
  assert.equal(
    calculateCostForPricingScenario(1_000_000, 1_000_000, GEMINI_MODELS.generation, 'verified'),
    2.80,
  );
  assert.equal(
    calculateCostForPricingScenario(
      1_000_000,
      1_000_000,
      GEMINI_MODELS.generation,
      'previous_assumption',
    ),
    0.75,
  );
  assert.equal(
    calculateCostForPricingScenario(1_000_000, 1_000_000, GEMINI_MODELS.highAccuracy, 'verified'),
    null,
  );

  // Verify computeDashboardMetrics updates avgCostUsd dynamically with pricingScenario
  const demoState = createRecordedDemoWorkspaceState();
  const verifiedMetrics = computeDashboardMetrics({ ...demoState, pricingScenario: 'verified' });
  const prevMetrics = computeDashboardMetrics({
    ...demoState,
    pricingScenario: 'previous_assumption',
  });
  assert.ok(verifiedMetrics.avgCostUsd !== null && prevMetrics.avgCostUsd !== null);
  assert.ok(verifiedMetrics.avgCostUsd! > prevMetrics.avgCostUsd!);

  // Backward compatibility: older exported JSON without ragBenchmarkRuns or pricingScenario
  const legacyObj = JSON.parse(json) as Record<string, unknown>;
  delete legacyObj.ragBenchmarkRuns;
  delete legacyObj.pricingScenario;
  const parsedLegacy = parseWorkspaceStateJson(JSON.stringify(legacyObj));
  assert.equal(parsedLegacy.ok, true);
  if (parsedLegacy.ok) {
    assert.deepEqual(parsedLegacy.state.ragBenchmarkRuns, []);
    assert.equal(parsedLegacy.state.pricingScenario, 'verified');
  }

  const badJson = parseWorkspaceStateJson('{broken');
  assert.equal(badJson.ok, false);

  const missingField = parseWorkspaceStateJson('{"alerts": []}');
  assert.equal(missingField.ok, false);
});

test('apiResponse helpers reject HTML fallback responses with Backend not reachable instead of JSON syntax errors', async () => {
  const { parseApiJson, assertApiStreamReady } = await import('../utils/apiResponse.ts');

  const htmlResp = new Response('<!doctype html><html><body>SPA</body></html>', {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  });
  await assert.rejects(
    () => parseApiJson(htmlResp, '/api/gemini/health-check'),
    /Backend not reachable.*received HTML instead of JSON/i,
  );

  const okResp = new Response(JSON.stringify({ ok: true, status: 'ok' }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
  const parsed = await parseApiJson<{ ok: boolean; status: string }>(okResp, '/api/health');
  assert.deepEqual(parsed, { ok: true, status: 'ok' });

  const htmlStreamResp = new Response('<!doctype html><html></html>', {
    status: 200,
    headers: { 'content-type': 'text/html' },
  });
  await assert.rejects(
    () => assertApiStreamReady(htmlStreamResp, '/api/evaluation/stream'),
    /Backend not reachable.*received HTML instead of stream/i,
  );
});

test('computeDashboardMetrics classifies synthetic demo data as illustrative_sample and splits mixed provenances', () => {
  const demo = createRecordedDemoWorkspaceState();
  const demoMetrics = computeDashboardMetrics(demo);

  assert.equal(demoMetrics.provenance.alerts.illustrativeSample, demo.alerts.length);
  assert.equal(demoMetrics.provenance.alerts.recordedDemo, 0);
  assert.equal(demoMetrics.provenance.cases.illustrativeSample, demo.cases.length);
  assert.equal(demoMetrics.provenance.cases.recordedDemo, 0);
  assert.equal(demoMetrics.provenance.evalAccuracy, 'illustrative_sample');
  assert.equal(demoMetrics.provenance.securityLab, 'illustrative_sample');
  assert.equal(demoMetrics.provenance.knowledgeDocs.illustrativeSample, demo.knowledgeDocs.length);
  assert.equal(demoMetrics.provenance.traces.illustrativeSample, demo.traces.length);

  // Mix recorded_demo items alongside illustrative_sample items and verify split counts
  const mixed = {
    ...demo,
    alerts: [
      ...demo.alerts.slice(0, 2),
      {
        ...demo.alerts[2],
        id: 'REC-1',
        dataProvenance: 'recorded_demo' as const,
      },
    ],
    cases: [
      ...demo.cases.slice(0, 1),
      {
        ...demo.cases[1],
        id: 'CASE-REC-1',
        analystDecision: 'pending' as const,
        status: 'awaiting_decision' as const,
        dataProvenance: 'recorded_demo' as const,
      },
    ],
    traces: [
      ...demo.traces.slice(0, 2),
      {
        ...demo.traces[2],
        id: 'trace_rec_1',
        label: 'Multi-Agent Investigation · REC-1',
        totalDurationMs: 5000,
        dataProvenance: 'recorded_demo' as const,
      },
    ],
    knowledgeDocs: [
      ...demo.knowledgeDocs.slice(0, 2),
      {
        ...demo.knowledgeDocs[2],
        id: 'kb_rec_1',
        dataProvenance: 'recorded_demo' as const,
      },
    ],
    evalRuns: [
      {
        ...demo.evalRuns[0],
        id: 'eval_phase1_recorded',
        isRecordedDemo: false,
        dataProvenance: 'recorded_demo' as const,
      },
      ...demo.evalRuns,
    ],
    securityTestRuns: [
      {
        ...demo.securityTestRuns[0],
        id: 'SECRUN-HARDENED-z35y9',
        isRecordedDemo: false,
        dataProvenance: 'recorded_demo' as const,
      },
      ...demo.securityTestRuns,
    ],
  };

  const mixedMetrics = computeDashboardMetrics(mixed);
  assert.equal(mixedMetrics.totalAlerts, 3);
  assert.equal(mixedMetrics.provenance.alerts.illustrativeSample, 2);
  assert.equal(mixedMetrics.provenance.alerts.recordedDemo, 1);

  assert.equal(mixedMetrics.totalCases, 2);
  assert.equal(mixedMetrics.provenance.cases.illustrativeSample, 1);
  assert.equal(mixedMetrics.provenance.cases.recordedDemo, 1);
  assert.equal(mixedMetrics.provenance.awaitingAnalystDecision.recordedDemo, 1);

  assert.equal(mixedMetrics.provenance.evalAccuracy, 'recorded_demo');
  assert.equal(mixedMetrics.provenance.securityLab, 'recorded_demo');
  assert.equal(mixedMetrics.provenance.agentTraces.illustrativeSample, 2);
  assert.equal(mixedMetrics.provenance.agentTraces.recordedDemo, 1);
  assert.equal(mixedMetrics.provenance.agentTraceMetrics.recorded_demo.avgLatencyMs, 5000);
  assert.equal(mixedMetrics.provenance.knowledgeDocs.illustrativeSample, 2);
  assert.equal(mixedMetrics.provenance.knowledgeDocs.recordedDemo, 1);
  assert.equal(mixedMetrics.provenance.traces.illustrativeSample, 2);
  assert.equal(mixedMetrics.provenance.traces.recordedDemo, 1);
});
