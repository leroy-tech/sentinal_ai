import type {
  AppMode,
  EvalRunResult,
  ExecutionTrace,
  RagBenchmarkRun,
  SecurityTestMode,
  SecurityTestRun,
} from '../types/sentinel.ts';
import {
  generateResearchNotesMarkdown,
  getLatestByArchitecture,
} from '../modules/evaluation/evalMetrics.ts';
import {
  buildDefenseComparisonByEngine,
  buildSecurityAssessmentMarkdown,
} from '../modules/security/securityControls.ts';
import { STRIDE_THREAT_MODEL } from '../modules/security/strideModel.ts';
import { GEMINI_MODELS, getModelPricingConfig } from '../config/geminiModels.ts';

export interface PortfolioResultsBundle {
  exportedAt: string;
  platform: 'SentinelAI';
  appMode: AppMode;
  activeDefaultModel: string;
  selectedModel: string;
  embeddingModel: string;
  pricingAssumption: {
    model: string;
    status: 'assumed' | 'unverified';
    lastVerified: string;
    inputCostPerMillion: number | null;
    outputCostPerMillion: number | null;
    disclosure: string;
  };
  disclaimer: string;
  provenance: {
    hasRecordedDemoResults: boolean;
    hasLiveResults: boolean;
    evalRunsIncluded: number;
    securityRunsIncluded: number;
    ragBenchmarkIncluded: boolean;
  };
  evaluation: {
    latestByArchitecture: EvalRunResult[];
    allRuns: EvalRunResult[];
  };
  ragBenchmark: RagBenchmarkRun | null;
  researchNotesMarkdown: string;
  securityLab: {
    comparisonByEngine: ReturnType<typeof buildDefenseComparisonByEngine>;
    runs: SecurityTestRun[];
    assessmentMarkdown: string;
  };
}

export function buildPortfolioResultsBundle(params: {
  appMode: AppMode;
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
  ragBenchmarkRuns: RagBenchmarkRun[];
  securityTestRuns: SecurityTestRun[];
  securityMode: SecurityTestMode;
  selectedModel: string;
}): PortfolioResultsBundle {
  const {
    appMode,
    evalRuns,
    traces,
    ragBenchmarkRuns,
    securityTestRuns,
    securityMode,
    selectedModel,
  } = params;

  const latestByArchitecture = getLatestByArchitecture(evalRuns);
  const researchNotesMarkdown = generateResearchNotesMarkdown({
    evalRuns,
    traces,
    activeDefaultModel: GEMINI_MODELS.generation,
  });
  const assessmentMarkdown = buildSecurityAssessmentMarkdown({
    runs: securityTestRuns,
    strideThreats: STRIDE_THREAT_MODEL,
    activeMode: securityMode,
    selectedModel,
  });
  const pricingCfg = getModelPricingConfig(selectedModel);

  const hasRecordedDemoResults =
    evalRuns.some((r) => Boolean(r.isRecordedDemo)) ||
    securityTestRuns.some((r) => Boolean(r.isRecordedDemo)) ||
    Boolean(ragBenchmarkRuns[0]?.isRecordedDemo);

  const hasLiveResults =
    evalRuns.some((r) => !r.isRecordedDemo) ||
    securityTestRuns.some((r) => !r.isRecordedDemo);

  return {
    exportedAt: new Date().toISOString(),
    platform: 'SentinelAI',
    appMode,
    activeDefaultModel: GEMINI_MODELS.generation,
    selectedModel,
    embeddingModel: GEMINI_MODELS.embedding,
    pricingAssumption: {
      model: pricingCfg.model,
      status: pricingCfg.status,
      lastVerified: pricingCfg.lastVerified,
      inputCostPerMillion: pricingCfg.inputCostPerMillion,
      outputCostPerMillion: pricingCfg.outputCostPerMillion,
      disclosure:
        pricingCfg.status === 'assumed'
          ? `Costs estimated at assumed ${pricingCfg.model} prices (last verified ${pricingCfg.lastVerified}).`
          : `Pricing for ${pricingCfg.model} is unverified (last verified: ${pricingCfg.lastVerified}).`,
    },
    disclaimer:
      'Educational prototype. Synthetic data and simulated threat intelligence. A human analyst must verify all results.',
    provenance: {
      hasRecordedDemoResults,
      hasLiveResults,
      evalRunsIncluded: evalRuns.length,
      securityRunsIncluded: securityTestRuns.length,
      ragBenchmarkIncluded: ragBenchmarkRuns.length > 0,
    },
    evaluation: {
      latestByArchitecture,
      allRuns: evalRuns,
    },
    ragBenchmark: ragBenchmarkRuns[0] ?? null,
    researchNotesMarkdown,
    securityLab: {
      comparisonByEngine: buildDefenseComparisonByEngine(securityTestRuns),
      runs: securityTestRuns,
      assessmentMarkdown,
    },
  };
}

export function buildPortfolioResultsMarkdown(params: {
  appMode: AppMode;
  evalRuns: EvalRunResult[];
  traces: ExecutionTrace[];
  ragBenchmarkRuns: RagBenchmarkRun[];
  securityTestRuns: SecurityTestRun[];
  securityMode: SecurityTestMode;
  selectedModel: string;
}): string {
  const bundle = buildPortfolioResultsBundle(params);
  const provenanceLabel =
    bundle.provenance.hasLiveResults && !bundle.provenance.hasRecordedDemoResults
      ? 'Live Gemini execution'
      : bundle.provenance.hasRecordedDemoResults && !bundle.provenance.hasLiveResults
        ? 'Recorded demo data (zero live API calls)'
        : bundle.provenance.hasLiveResults && bundle.provenance.hasRecordedDemoResults
          ? 'Mixed (Live Gemini + Recorded demo data)'
          : 'No evaluation or security runs recorded yet';

  const ragSummary = bundle.ragBenchmark
    ? [
        '## RAG Retrieval Quality Summary',
        '',
        `- **Source**: ${bundle.ragBenchmark.isRecordedDemo ? 'Recorded demo data' : 'Live run'} · **Model**: \`${bundle.ragBenchmark.model}\` · **Embedding**: \`${GEMINI_MODELS.embedding}\``,
        '| Chunk Size | Reranking | Hit@1 | Hit@3 | MRR |',
        '| ---: | --- | ---: | ---: | ---: |',
        ...bundle.ragBenchmark.results.map(
          (r) =>
            `| ${r.chunkSize} chars | ${r.rerankMode} | ${(r.hitRateAt1 * 100).toFixed(0)}% | ${(r.hitRateAt3 * 100).toFixed(0)}% | ${r.mrr.toFixed(3)} |`,
        ),
        '',
      ].join('\n')
    : '';

  return [
    '# SentinelAI — Combined Results Export',
    '',
    `> **Notice:** ${bundle.disclaimer}`,
    '',
    `- **Exported At:** ${bundle.exportedAt}`,
    `- **Active Mode:** ${bundle.appMode === 'demo' ? 'Demo mode (Recorded demo data)' : 'Live mode'}`,
    `- **Active Default Generation Model:** \`${bundle.activeDefaultModel}\` (Configured session model: \`${bundle.selectedModel}\`; Embedding: \`${bundle.embeddingModel}\`)`,
    `- **Pricing Disclosure:** ${bundle.pricingAssumption.disclosure}`,
    `- **Data Provenance:** ${provenanceLabel}`,
    '',
    '---',
    '',
    bundle.researchNotesMarkdown.trim(),
    '',
    ragSummary,
    '---',
    '',
    bundle.securityLab.assessmentMarkdown.trim(),
    '',
  ]
    .filter((block) => block !== undefined)
    .join('\n');
}
