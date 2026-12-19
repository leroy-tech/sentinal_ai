import type {
  AppMode,
  EvalRunResult,
  ExecutionTrace,
  RagBenchmarkRun,
  SecurityTestMode,
  SecurityTestRun,
} from '../types/sentinel.ts';
import {
  buildSavedBenchmarkCostAuditSummary,
  generateResearchNotesMarkdown,
  getLatestByArchitecture,
} from '../modules/evaluation/evalMetrics.ts';
import {
  buildDefenseComparisonByEngine,
  buildSecurityAssessmentMarkdown,
} from '../modules/security/securityControls.ts';
import { STRIDE_THREAT_MODEL } from '../modules/security/strideModel.ts';
import {
  DEFAULT_PRICING_SCENARIO,
  FREE_TIER_SPEND_DISCLOSURE,
  GEMINI_MODELS,
  OUTPUT_TOKEN_RECORDING_AUDIT,
  THINKING_TOKENS_LOWER_BOUND_LABEL,
  getModelPricingConfig,
  type PricingScenarioId,
  type PricingStatus,
} from '../config/geminiModels.ts';

export interface PortfolioResultsBundle {
  exportedAt: string;
  platform: 'SentinelAI';
  appMode: AppMode;
  activeDefaultModel: string;
  selectedModel: string;
  embeddingModel: string;
  pricingAssumption: {
    model: string;
    status: PricingStatus;
    scenarioId: PricingScenarioId;
    scenarioLabel: string;
    lastVerified: string;
    inputCostPerMillion: number | null;
    outputCostPerMillion: number | null;
    lowerBoundLabel: string;
    freeTierDisclosure: string;
    outputTokenRecordingAudit: typeof OUTPUT_TOKEN_RECORDING_AUDIT;
    disclosure: string;
  };
  savedBenchmarkCostAudit: ReturnType<typeof buildSavedBenchmarkCostAuditSummary>;
  disclaimer: string;
  provenance: {
    hasRecordedDemoResults: boolean;
    hasIllustrativeSampleResults: boolean;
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
  pricingScenario?: PricingScenarioId;
}): PortfolioResultsBundle {
  const {
    appMode,
    evalRuns,
    traces,
    ragBenchmarkRuns,
    securityTestRuns,
    securityMode,
    selectedModel,
    pricingScenario = DEFAULT_PRICING_SCENARIO,
  } = params;

  const latestByArchitecture = getLatestByArchitecture(evalRuns);
  const researchNotesMarkdown = generateResearchNotesMarkdown({
    evalRuns,
    traces,
    activeDefaultModel: GEMINI_MODELS.generation,
    pricingScenario,
  });
  const assessmentMarkdown = buildSecurityAssessmentMarkdown({
    runs: securityTestRuns,
    strideThreats: STRIDE_THREAT_MODEL,
    activeMode: securityMode,
    selectedModel,
  });
  const pricingCfg = getModelPricingConfig(selectedModel, pricingScenario);

  const hasRecordedDemoResults =
    evalRuns.some((r) => Boolean(r.isRecordedDemo)) ||
    securityTestRuns.some((r) => Boolean(r.isRecordedDemo));

  const hasIllustrativeSampleResults =
    evalRuns.some((r) => Boolean(r.isIllustrativeSample)) ||
    securityTestRuns.some((r) => Boolean(r.isIllustrativeSample)) ||
    Boolean(ragBenchmarkRuns[0]?.isIllustrativeSample);

  const hasLiveResults =
    evalRuns.some((r) => !r.isRecordedDemo && !r.isIllustrativeSample) ||
    securityTestRuns.some((r) => !r.isRecordedDemo && !r.isIllustrativeSample);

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
      scenarioId: pricingCfg.scenarioId,
      scenarioLabel: pricingCfg.scenarioLabel,
      lastVerified: pricingCfg.lastVerified,
      inputCostPerMillion: pricingCfg.inputCostPerMillion,
      outputCostPerMillion: pricingCfg.outputCostPerMillion,
      lowerBoundLabel: THINKING_TOKENS_LOWER_BOUND_LABEL,
      freeTierDisclosure: FREE_TIER_SPEND_DISCLOSURE,
      outputTokenRecordingAudit: OUTPUT_TOKEN_RECORDING_AUDIT,
      disclosure:
        pricingCfg.status === 'unverified'
          ? `Pricing for ${pricingCfg.model} is unverified (last verified: ${pricingCfg.lastVerified}).`
          : `${pricingCfg.scenarioLabel} for ${pricingCfg.model} ($${pricingCfg.inputCostPerMillion?.toFixed(2)}/1M input · $${pricingCfg.outputCostPerMillion?.toFixed(2)}/1M output; ${pricingCfg.tierNote}; last verified ${pricingCfg.lastVerified}; ${THINKING_TOKENS_LOWER_BOUND_LABEL}). ${FREE_TIER_SPEND_DISCLOSURE}`,
    },
    savedBenchmarkCostAudit: buildSavedBenchmarkCostAuditSummary(),
    disclaimer:
      'Educational prototype. Synthetic data and simulated threat intelligence. A human analyst must verify all results.',
    provenance: {
      hasRecordedDemoResults,
      hasIllustrativeSampleResults,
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
  pricingScenario?: PricingScenarioId;
}): string {
  const bundle = buildPortfolioResultsBundle(params);
  const provenanceLabel =
    bundle.provenance.hasLiveResults &&
    !bundle.provenance.hasRecordedDemoResults &&
    !bundle.provenance.hasIllustrativeSampleResults
      ? 'Live Gemini execution'
      : bundle.provenance.hasRecordedDemoResults &&
          !bundle.provenance.hasLiveResults &&
          !bundle.provenance.hasIllustrativeSampleResults
        ? 'Recorded demo data (zero live API calls)'
        : bundle.provenance.hasRecordedDemoResults && bundle.provenance.hasIllustrativeSampleResults
          ? 'Recorded demo data (saved eval & security exports) + Illustrative sample (local RAG benchmark / interactive demo)'
          : bundle.provenance.hasIllustrativeSampleResults
            ? 'Illustrative sample (zero live API calls)'
            : bundle.provenance.hasLiveResults && bundle.provenance.hasRecordedDemoResults
              ? 'Mixed (Live Gemini + Recorded demo data)'
              : 'No evaluation or security runs recorded yet';

  const ragSourceLabel = bundle.ragBenchmark
    ? bundle.ragBenchmark.isRecordedDemo
      ? 'Recorded demo data'
      : bundle.ragBenchmark.isIllustrativeSample
        ? 'Illustrative sample'
        : 'Live run'
    : 'Live run';

  const ragSummary = bundle.ragBenchmark
    ? [
        '## RAG Retrieval Quality Summary',
        '',
        `- **Source**: ${ragSourceLabel} · **Model**: \`${bundle.ragBenchmark.model}\` · **Embedding**: \`${GEMINI_MODELS.embedding}\``,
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
    `- **Active Mode:** ${bundle.appMode === 'demo' ? 'Demo mode (Recorded demo exports + Illustrative workspace samples)' : 'Live mode'}`,
    `- **Active Default Generation Model:** \`${bundle.activeDefaultModel}\` (Configured session model: \`${bundle.selectedModel}\`; Embedding: \`${bundle.embeddingModel}\`)`,
    `- **Pricing Scenario & Audit:** ${bundle.pricingAssumption.disclosure}`,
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
