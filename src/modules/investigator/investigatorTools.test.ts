import test from 'node:test';
import assert from 'node:assert/strict';
import { TraceRecorder } from '../../core/tracing';
import {
  createFullSentinelToolRegistry,
  lexicalKnowledgeFallbackSearch,
} from './investigatorTools';
import { evaluateAgentConsistency } from './consistencyChecker';
import type { KnowledgeDocument, SecurityCase } from '../../types/sentinel';

test('Investigator ToolRegistry enforces role allowlists and distinguishes simulated vs real tools', async () => {
  const recorder = new TraceRecorder();
  const trace = recorder.createTrace({ label: 'tool-allowlist-test' });
  const registry = createFullSentinelToolRegistry(recorder);

  const sampleCases: SecurityCase[] = [
    {
      id: 'CASE-PRIOR-1',
      alertId: 'ALT-1001',
      title: 'Prior M365 phish from micros0ft-verify.top',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      status: 'closed',
      analystDecision: 'approved',
      severity: 'Critical',
      verdict: 'Phishing',
      plan: [],
      steps: [],
    },
  ];

  // Threat Intel Agent CAN call lookup_threat_intel (simulated) and query_case_history (case_db)
  const tiRecord = await registry.execute(
    'lookup_threat_intel',
    { indicator: 'micros0ft-verify.top' },
    { callerRole: 'threat_intel', traceId: trace.id },
  );
  assert.equal(tiRecord.status, 'success');
  assert.equal((tiRecord.result as { simulated: boolean; verdict: string }).simulated, true);
  assert.equal((tiRecord.result as { verdict: string }).verdict, 'malicious');

  const urlRepRecord = await registry.execute(
    'check_url_reputation',
    { url: 'https://xn--microsft-1qa.com/oauth2/authorize' },
    { callerRole: 'threat_intel', traceId: trace.id },
  );
  assert.equal(urlRepRecord.status, 'success');
  assert.equal((urlRepRecord.result as { neverFetchesUrl: boolean; reputation: string }).neverFetchesUrl, true);
  assert.equal((urlRepRecord.result as { reputation: string }).reputation, 'malicious');

  const caseHistoryRecord = await registry.execute(
    'query_case_history',
    { query: 'micros0ft-verify.top' },
    { callerRole: 'investigation', traceId: trace.id, caseDatabase: sampleCases },
  );
  assert.equal(caseHistoryRecord.status, 'success');
  assert.equal((caseHistoryRecord.result as { matchedCount: number }).matchedCount, 1);

  // Least privilege check: Reporting Agent CANNOT call check_url or lookup_threat_intel
  const deniedTool = await registry.execute(
    'lookup_threat_intel',
    { indicator: 'micros0ft-verify.top' },
    { callerRole: 'reporting', traceId: trace.id },
  );
  assert.equal(deniedTool.status, 'denied');

  // Detection Agent CANNOT call lookup_threat_intel
  const deniedDetection = await registry.execute(
    'lookup_threat_intel',
    { indicator: '185.220.101.44' },
    { callerRole: 'detection', traceId: trace.id },
  );
  assert.equal(deniedDetection.status, 'denied');

  const finished = recorder.finishTrace(trace.id);
  assert.equal(finished.spans.length, 5);
});

test('lexicalKnowledgeFallbackSearch returns relevant doc chunks for search_knowledge_base', async () => {
  const recorder = new TraceRecorder();
  const registry = createFullSentinelToolRegistry(recorder);

  const docs: KnowledgeDocument[] = [
    {
      id: 'doc-1',
      name: 'Playbook-M365-AiTM.md',
      mimeType: 'text/markdown',
      uploadedAt: new Date().toISOString(),
      charCount: 220,
      chunkCount: 1,
      chunks: [
        {
          id: 'doc-1-c0',
          documentId: 'doc-1',
          documentName: 'Playbook-M365-AiTM.md',
          chunkIndex: 0,
          text: 'Adversary-in-the-middle M365 phishing kits using micros0ft-verify.top require immediate session revocation and MFA reset.',
          embedding: [],
        },
      ],
    },
  ];

  const kbRecord = await registry.execute(
    'search_knowledge_base',
    { query: 'micros0ft-verify.top session revocation' },
    {
      callerRole: 'threat_intel',
      knowledgeSearch: async (q, k) => lexicalKnowledgeFallbackSearch(q, docs, k),
    },
  );
  assert.equal(kbRecord.status, 'success');
  assert.equal((kbRecord.result as { hitCount: number }).hitCount, 1);
});

test('evaluateAgentConsistency agrees on aligned verdicts and flags severe contradictions', () => {
  const aligned = evaluateAgentConsistency({
    deterministicScore: 85,
    snapshots: [
      { agent: 'detection', verdict: 'Phishing', severity: 'Critical', confidence: 0.9, summary: 'SPF fail' },
      { agent: 'investigation', verdict: 'Phishing', severity: 'Critical', confidence: 0.92, summary: 'Lookalike URL' },
      { agent: 'threat_intel', verdict: 'Phishing', severity: 'High', confidence: 0.88, summary: 'IOC malicious' },
    ],
  });
  assert.equal(aligned.consistency.status, 'agreed');
  assert.equal(aligned.reconciledVerdict, 'Phishing');
  assert.equal(aligned.failureEvent, undefined);

  const conflict = evaluateAgentConsistency({
    deterministicScore: 72,
    snapshots: [
      { agent: 'detection', verdict: 'Phishing', severity: 'Critical', confidence: 0.9, summary: 'Auth fail + lookalike' },
      { agent: 'threat_intel', verdict: 'Legit', severity: 'Low', confidence: 0.6, summary: 'Unknown domain' },
    ],
  });
  assert.equal(conflict.consistency.status, 'escalated_disagreement');
  assert.equal(conflict.reconciledVerdict, 'Phishing');
  assert.ok(conflict.failureEvent);
  assert.equal(conflict.failureEvent.mode, 'contradictory_agents');
});
