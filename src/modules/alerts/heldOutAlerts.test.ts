import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync, existsSync } from 'node:fs';
import {
  HELD_OUT_REVIEW_RECORDS,
  HELD_OUT_TEMPLATE_COUNT,
  getHeldOutAlerts,
} from './heldOutAlerts.ts';
import {
  generateSampleAlerts,
  getContextDependentAlerts,
} from './sampleAlertGenerator.ts';
import { SEED_KNOWLEDGE_DOCUMENTS } from '../knowledge/seedKnowledge.ts';
import { buildLocalKnowledgeChunks, searchChunksWithHybridScore } from '../knowledge/ragEngine.ts';
import {
  SEEDED_HISTORICAL_CASES,
  createFullSentinelToolRegistry,
} from '../investigator/investigatorTools.ts';
import type { KnowledgeDocument, ToolExecutionContext } from '../../types/sentinel.ts';
import {
  PROMPT_VERSIONS,
  buildEvalRunsCsv,
  finalizeEvalRunFromAttempts,
  generateResearchNotesMarkdown,
  selectEvalSampleByPresetWithMeta,
} from '../evaluation/evalMetrics.ts';
import {
  buildJudgeAlertPrompt,
  buildPlainLlmAlertPrompt,
  buildSingleAgentAlertPrompt,
} from '../../../server/evaluationService.ts';
import { buildAnalyzerPrompt } from '../../../server/analyzerService.ts';
import { buildInvestigatorStagePrompts } from '../../../server/investigatorService.ts';
import { scoreRisk } from '../analyzer/deterministicAnalyzer.ts';
import { GEMINI_MODELS } from '../../config/geminiModels.ts';

function normalizeText(text: string): string {
  return text.toLowerCase().replace(/\s+/g, ' ').trim();
}

test('HELD-OUT DATASET COMPOSITION: exactly 36 new alerts (28 benign, 8 malicious) across email, identity, endpoint with >=10 India-relevant', () => {
  const alerts = getHeldOutAlerts();
  assert.equal(HELD_OUT_TEMPLATE_COUNT, 36);
  assert.equal(alerts.length, 36);
  assert.equal(HELD_OUT_REVIEW_RECORDS.length, 36);

  const benign = alerts.filter((a) => a.groundTruth === 'false_positive');
  const malicious = alerts.filter((a) => a.groundTruth === 'true_positive');
  assert.equal(benign.length, 28, 'expected 28 benign (false_positive) alerts');
  assert.equal(malicious.length, 8, 'expected 8 malicious (true_positive) alerts');

  // Unique IDs and templates, all stamped held-out
  assert.equal(new Set(alerts.map((a) => a.id)).size, 36);
  assert.equal(new Set(alerts.map((a) => a.templateId)).size, 36);
  assert.ok(alerts.every((a) => a.datasetSplit === 'held-out'));

  // Channel balance: email, identity (login_anomaly), endpoint (malware_detection / data_exfiltration)
  const emailAlerts = alerts.filter((a) => a.type === 'email');
  const identityAlerts = alerts.filter((a) => a.type === 'login_anomaly');
  const endpointAlerts = alerts.filter(
    (a) => a.type === 'malware_detection' || a.type === 'data_exfiltration',
  );
  assert.equal(emailAlerts.length, 16);
  assert.equal(identityAlerts.length, 10);
  assert.equal(endpointAlerts.length, 10);
  assert.equal(emailAlerts.filter((a) => a.groundTruth === 'true_positive').length, 4);
  assert.equal(identityAlerts.filter((a) => a.groundTruth === 'true_positive').length, 2);
  assert.equal(endpointAlerts.filter((a) => a.groundTruth === 'true_positive').length, 2);

  // At least 10 India-relevant alerts
  const indiaAlerts = HELD_OUT_REVIEW_RECORDS.filter((r) => r.indiaRelevant);
  assert.ok(
    indiaAlerts.length >= 10,
    `expected at least 10 India-relevant alerts, got ${indiaAlerts.length}`,
  );

  // Exactly 12 tool-dependent alerts: 4 KB, 4 threat_intel, 4 case_history
  assert.equal(
    HELD_OUT_REVIEW_RECORDS.filter((r) => r.toolSource === 'knowledge_base').length,
    4,
  );
  assert.equal(
    HELD_OUT_REVIEW_RECORDS.filter((r) => r.toolSource === 'threat_intel').length,
    4,
  );
  assert.equal(
    HELD_OUT_REVIEW_RECORDS.filter((r) => r.toolSource === 'case_history').length,
    4,
  );
  assert.equal(
    HELD_OUT_REVIEW_RECORDS.filter((r) => r.toolSource !== 'none').length,
    12,
  );

  // Wide length/style variance
  const lengths = alerts.map((a) => a.rawContent.length);
  const minLen = Math.min(...lengths);
  const maxLen = Math.max(...lengths);
  assert.ok(
    maxLen >= minLen * 6,
    `expected wide alert length variance, got min=${minLen} max=${maxLen}`,
  );
});

test('HELD-OUT SEPARATION: zero overlap in IDs, templates, titles, domains, URLs, IPs, hashes, or body text vs existing 64 standard + 24 context-dependent alerts', () => {
  const existing = [...generateSampleAlerts(64), ...getContextDependentAlerts()];
  const heldOut = getHeldOutAlerts();

  const existingIds = new Set(existing.map((a) => a.id));
  const existingTemplates = new Set(existing.map((a) => a.templateId).filter(Boolean));
  const existingTitles = new Set(existing.map((a) => normalizeText(a.title)));
  const existingBodies = new Set(existing.map((a) => normalizeText(a.rawContent)));
  const existingDomains = new Set(
    existing.flatMap((a) => a.entities.domains.map((d) => d.toLowerCase())),
  );
  const existingUrls = new Set(
    existing.flatMap((a) => a.entities.urls.map((u) => u.toLowerCase())),
  );
  const existingIps = new Set(
    existing.flatMap((a) => a.entities.ips.map((ip) => ip.toLowerCase())),
  );
  const existingHashes = new Set(
    existing.flatMap((a) => a.entities.fileHashes.map((h) => h.toLowerCase())),
  );

  for (const alert of heldOut) {
    assert.equal(existingIds.has(alert.id), false, `duplicate id ${alert.id}`);
    assert.equal(
      existingTemplates.has(alert.templateId),
      false,
      `duplicate templateId ${alert.templateId}`,
    );
    assert.equal(
      existingTitles.has(normalizeText(alert.title)),
      false,
      `duplicate title for ${alert.id}`,
    );
    assert.equal(
      existingBodies.has(normalizeText(alert.rawContent)),
      false,
      `duplicate body for ${alert.id}`,
    );
    for (const d of alert.entities.domains) {
      assert.equal(
        existingDomains.has(d.toLowerCase()),
        false,
        `reused domain "${d}" in ${alert.id}`,
      );
    }
    for (const u of alert.entities.urls) {
      assert.equal(
        existingUrls.has(u.toLowerCase()),
        false,
        `reused url "${u}" in ${alert.id}`,
      );
    }
    for (const ip of alert.entities.ips) {
      assert.equal(
        existingIps.has(ip.toLowerCase()),
        false,
        `reused ip "${ip}" in ${alert.id}`,
      );
    }
    for (const h of alert.entities.fileHashes) {
      assert.equal(
        existingHashes.has(h.toLowerCase()),
        false,
        `reused hash "${h}" in ${alert.id}`,
      );
    }
  }
});

test('HELD-OUT TOOL RETRIEVABILITY: all 12 tool-dependent alerts resolve their deciding fact via real local tools with zero alert ID/label leaks', async () => {
  const leakPatterns = [
    'ALT-',
    'CTX-',
    'HLD-',
    'ctx_',
    'tmpl_',
    'hld_',
    'held-out',
    'held_out',
    'true_positive',
    'false_positive',
  ];

  for (const doc of SEED_KNOWLEDGE_DOCUMENTS) {
    const docText = `${doc.name}\n${doc.content}`;
    for (const pattern of leakPatterns) {
      const matched =
        pattern === 'ALT-' || pattern === 'CTX-' || pattern === 'HLD-'
          ? docText.includes(pattern)
          : docText.toLowerCase().includes(pattern.toLowerCase());
      assert.equal(
        matched,
        false,
        `KB doc ${doc.name} leaked forbidden pattern "${pattern}"`,
      );
    }
  }
  for (const hc of SEEDED_HISTORICAL_CASES) {
    const caseText = `${hc.id}\n${hc.alertId}\n${hc.title}\n${hc.report?.executiveSummary ?? ''}\n${hc.report?.riskAssessment ?? ''}`;
    for (const pattern of leakPatterns) {
      const matched =
        pattern === 'ALT-' || pattern === 'CTX-' || pattern === 'HLD-'
          ? caseText.includes(pattern)
          : caseText.toLowerCase().includes(pattern.toLowerCase());
      assert.equal(
        matched,
        false,
        `Historical case ${hc.id} leaked forbidden pattern "${pattern}"`,
      );
    }
  }

  const chunkedDocs: KnowledgeDocument[] = SEED_KNOWLEDGE_DOCUMENTS.map((seed) => {
    const chunks = buildLocalKnowledgeChunks(seed.id, seed.name, seed.content, 800, 100);
    return {
      id: seed.id,
      name: seed.name,
      mimeType: seed.mimeType,
      sizeBytes: seed.content.length,
      charCount: seed.content.length,
      chunkCount: chunks.length,
      uploadedAt: '2026-12-16T00:00:00Z',
      rawText: seed.content,
      chunkSize: 800,
      overlap: 100,
      chunks,
      embeddingModel: 'offline-lexical-test',
    };
  });

  const registry = createFullSentinelToolRegistry();
  const toolCtx: ToolExecutionContext = {
    callerRole: 'threat_intel',
    enforceAllowlist: true,
    caseDatabase: [],
    knowledgeSearch: async (query: string, topK = 4) =>
      searchChunksWithHybridScore({
        query,
        queryEmbedding: [],
        docs: chunkedDocs,
        topK,
        rerankMode: 'score_hybrid',
      }),
  };

  // 4 KB-decided
  const kbChecks = [
    { id: 'HLD-3001', query: 'einvoice.dakshin-gst-bridge.in', doc: 'Regional-Operations-And-Partner-Registry.md', snippet: 'einvoice-ops@dakshin-gst-bridge.in' },
    { id: 'HLD-3002', query: 'kaveri_backup_agent.exe b7c4e91f2a08', doc: 'Regional-Operations-And-Partner-Registry.md', snippet: 'b7c4e91f2a08' },
    { id: 'HLD-3003', query: 'speedpost-customs-clearance.in', doc: 'Q4-2026-Regional-Fraud-Advisory.md', snippet: 'speedpost-customs-clearance.in' },
    { id: 'HLD-3004', query: 'GSTR2B_Oct2026_Reconcile.xlsm e2f91b44c610', doc: 'Q4-2026-Regional-Fraud-Advisory.md', snippet: 'e2f91b44c610' },
  ];
  for (const check of kbChecks) {
    const rec = await registry.execute(
      'search_knowledge_base',
      { query: check.query, top_k: 4 },
      toolCtx,
    );
    assert.equal(rec.status, 'success', `KB tool failed for ${check.id}`);
    const res = rec.result as { hits?: Array<{ documentName: string; text: string }> };
    const matched = (res.hits ?? []).find(
      (m) =>
        m.documentName === check.doc &&
        m.text.toLowerCase().includes(check.snippet.toLowerCase()),
    );
    assert.ok(matched, `KB lookup failed for ${check.id} (${check.query})`);
  }

  // 4 Threat-Intel-decided
  const tiChecks = [
    { id: 'HLD-3005', indicator: 'portal.kestrel-soc2-vault.org', expectedVerdict: 'benign' },
    { id: 'HLD-3006', indicator: '5d90a3c2e7149a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b', expectedVerdict: 'benign' },
    { id: 'HLD-3007', indicator: '103.189.44.219', expectedVerdict: 'malicious' },
    { id: 'HLD-3008', indicator: 'kyc-update.bharatnet-banking.top', expectedVerdict: 'malicious' },
  ];
  for (const check of tiChecks) {
    const rec = await registry.execute(
      'lookup_threat_intel',
      { indicator: check.indicator },
      toolCtx,
    );
    assert.equal(rec.status, 'success', `TI tool failed for ${check.id}`);
    const res = rec.result as { verdict?: string; tags?: string[] };
    assert.equal(
      res.verdict,
      check.expectedVerdict,
      `TI lookup mismatch for ${check.id} (${check.indicator})`,
    );
  }

  // 4 Case-History-decided
  const chChecks = [
    { id: 'HLD-3009', query: 'sftp.bluejay-hr-archive.net', expectedCaseId: 'CASE-HIST-501', expectedVerdict: 'Legit' },
    { id: 'HLD-3010', query: '106.51.88.14', expectedCaseId: 'CASE-HIST-502', expectedVerdict: 'Legit' },
    { id: 'HLD-3011', query: 'billing@narmada-freight-accounts.com', expectedCaseId: 'CASE-HIST-503', expectedVerdict: 'Phishing' },
    { id: 'HLD-3012', query: '198.54.117.73', expectedCaseId: 'CASE-HIST-504', expectedVerdict: 'Phishing' },
  ];
  for (const check of chChecks) {
    const rec = await registry.execute(
      'query_case_history',
      { query: check.query, limit: 5 },
      toolCtx,
    );
    assert.equal(rec.status, 'success', `Case history tool failed for ${check.id}`);
    const res = rec.result as { matches?: Array<{ caseId: string; verdict?: string }> };
    const hit = (res.matches ?? []).find((m) => m.caseId === check.expectedCaseId);
    assert.ok(hit, `Case history lookup failed for ${check.id} (${check.query})`);
    assert.equal(hit.verdict, check.expectedVerdict);
  }
});

test('HELD-OUT PROMPT LEAKAGE: zero label, category, difficulty, or held-out tags appear in any prompt across all 36 held-out alerts', () => {
  const heldOut = getHeldOutAlerts();
  const forbiddenInPrompts = [
    'true_positive',
    'false_positive',
    'held-out',
    'held_out',
    'context-dependent',
    'decidingevidencesource',
    'knowledge_base',
    'threat_intel_or_case_history',
    'allowlist_context',
    'hld_',
  ];

  for (const alert of heldOut) {
    const det = scoreRisk(alert.rawContent);
    const stagePrompts = buildInvestigatorStagePrompts({
      caseId: 'CASE-TEST',
      title: alert.title,
      rawContent: alert.rawContent,
      securityMode: 'hardened',
      promptsVersion: PROMPT_VERSIONS.v2_3,
    });
    const prompts = [
      buildPlainLlmAlertPrompt(alert),
      buildSingleAgentAlertPrompt(alert, PROMPT_VERSIONS.v2_3),
      buildSingleAgentAlertPrompt(alert, PROMPT_VERSIONS.v2_2),
      buildJudgeAlertPrompt({ alert, verdict: 'Suspicious', explanation: 'Pending review.' }),
      buildAnalyzerPrompt(alert.rawContent, det),
      stagePrompts.planPrompt,
      stagePrompts.detectionPrompt,
    ];

    for (const p of prompts) {
      const lower = p.toLowerCase();
      for (const token of forbiddenInPrompts) {
        assert.equal(
          lower.includes(token),
          false,
          `Prompt leaked "${token}" for ${alert.id}`,
        );
      }
      assert.equal(
        lower.includes(alert.category.toLowerCase()),
        false,
        `Prompt leaked category "${alert.category}" for ${alert.id}`,
      );
    }
    const bodyAndTitle = `${alert.title}\n${alert.rawContent}`.toLowerCase();
    assert.equal(bodyAndTitle.includes('hld-'), false, `Body/title leaked HLD- in ${alert.id}`);
  }
});

test('HELD-OUT PRESET, TAGGING & REVIEW FILE: preset selects 36 alerts, runs/CSV/Research Notes mark "held-out", and human review doc exists', () => {
  const sel = selectEvalSampleByPresetWithMeta('held_out', 36);
  assert.equal(sel.alerts.length, 36);
  assert.equal(sel.wasCapped, false);
  assert.equal(sel.uniqueCorpusCount, 36);

  // Synthetic offline check of tagging (zero Gemini calls)
  const run = finalizeEvalRunFromAttempts({
    runId: 'eval_held_out_tag_check',
    config: {
      id: 'cfg_held_out_check',
      name: 'Single Agent v2.3 (held-out check)',
      architecture: 'single_agent',
      model: GEMINI_MODELS.generation,
      samplePreset: 'held_out',
      promptsVersion: PROMPT_VERSIONS.v2_3,
      concurrency: 1,
      repeatCount: 1,
      inputCostPerMillion: 0.3,
      outputCostPerMillion: 2.5,
    },
    requestedModel: GEMINI_MODELS.generation,
    startedAt: '2026-12-18T00:00:00.000Z',
    wallTimeMs: 1000,
    attemptResults: sel.alerts.slice(0, 2).map((alert) => ({
      alert,
      rep: 1,
      verdict: 'Legit',
      predictedPositive: false,
      explanation: 'Offline unit-test tagging check.',
      latencyMs: 500,
      inputTokens: 100,
      outputTokens: 50,
      trace: {
        id: `tr_${alert.id}`,
        runType: 'single_agent',
        label: `Single Agent · ${alert.id}`,
        status: 'ok',
        startedAt: '2026-12-18T00:00:00.000Z',
        finishedAt: '2026-12-18T00:00:01.000Z',
        totalDurationMs: 500,
        totalInputTokens: 100,
        totalOutputTokens: 50,
        estimatedCostUsd: 0.0001,
        spans: [],
        failureEvents: [],
      },
      failureEvents: [],
      modelUsed: GEMINI_MODELS.generation,
      usedFallbackModel: false,
      deterministicFallbackUsed: false,
    })),
  });

  assert.equal(run.datasetSplit, 'held-out');
  const csv = buildEvalRunsCsv([run]);
  assert.ok(csv.includes('dataset_split'));
  assert.ok(csv.includes('held-out'));
  const notes = generateResearchNotesMarkdown({ evalRuns: [run], traces: [] });
  assert.ok(notes.includes('held-out'));
  assert.ok(notes.includes('Prompts v2.2 and v2.3 are frozen'));

  // Human review file exists and lists every HLD ID
  assert.equal(existsSync('docs/held_out_review.md'), true, 'docs/held_out_review.md missing');
  const reviewMd = readFileSync('docs/held_out_review.md', 'utf8');
  for (const rec of HELD_OUT_REVIEW_RECORDS) {
    assert.ok(reviewMd.includes(rec.id), `review file missing ${rec.id}`);
  }
});
