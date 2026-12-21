import type {
  AgentRole,
  ExecutionTrace,
  SpanKind,
  SpanStatus,
  TraceSpan,
} from '../types/sentinel.ts';

import {
  DEFAULT_PRICING_SCENARIO,
  GEMINI_MODELS,
  GEMINI_MODEL_PRICING,
  getModelPricingConfig,
  type PricingScenarioId,
  type PricingStatus,
} from '../config/geminiModels.ts';
import { TOOLS_VERSION } from './toolRegistry.ts';

export interface TokenPricing {
  model?: string;
  inputCostPerMillion: number;
  outputCostPerMillion: number;
  status?: PricingStatus | 'assumed';
  scenarioId?: PricingScenarioId;
  scenarioLabel?: string;
  lastVerified?: string;
}

const DEFAULT_PRICING_CONFIG = GEMINI_MODEL_PRICING[GEMINI_MODELS.generation];

export const DEFAULT_GEMINI_FLASH_PRICING: TokenPricing = {
  model: DEFAULT_PRICING_CONFIG.model,
  inputCostPerMillion: DEFAULT_PRICING_CONFIG.inputCostPerMillion ?? 0.30,
  outputCostPerMillion: DEFAULT_PRICING_CONFIG.outputCostPerMillion ?? 2.50,
  status: DEFAULT_PRICING_CONFIG.status,
  scenarioId: DEFAULT_PRICING_CONFIG.scenarioId,
  scenarioLabel: DEFAULT_PRICING_CONFIG.scenarioLabel,
  lastVerified: DEFAULT_PRICING_CONFIG.lastVerified,
};

export function getTokenPricingForModel(
  model?: string | null,
  scenario: PricingScenarioId = DEFAULT_PRICING_SCENARIO,
): {
  model: string;
  inputCostPerMillion: number | null;
  outputCostPerMillion: number | null;
  status: PricingStatus;
  scenarioId: PricingScenarioId;
  scenarioLabel: string;
  lastVerified: string;
  tierNote: string;
  note: string;
} {
  return getModelPricingConfig(model, scenario);
}

let idSequence = 0;

function generateId(prefix: string): string {
  idSequence += 1;
  const randomPart = Math.random().toString(36).slice(2, 8);
  return `${prefix}_${Date.now()}_${idSequence}_${randomPart}`;
}

export function calculateEstimatedCost(
  inputTokens: number,
  outputTokens: number,
  pricing: TokenPricing = DEFAULT_GEMINI_FLASH_PRICING,
): number {
  const inputCost = (Math.max(0, inputTokens) / 1_000_000) * pricing.inputCostPerMillion;
  const outputCost = (Math.max(0, outputTokens) / 1_000_000) * pricing.outputCostPerMillion;
  return Number((inputCost + outputCost).toFixed(6));
}

export function calculateCostForPricingScenario(
  inputTokens: number,
  outputTokens: number,
  model?: string | null,
  scenario: PricingScenarioId = DEFAULT_PRICING_SCENARIO,
): number | null {
  const cfg = getModelPricingConfig(model, scenario);
  if (
    cfg.status === 'unverified' ||
    cfg.inputCostPerMillion === null ||
    cfg.outputCostPerMillion === null
  ) {
    return null;
  }
  return calculateEstimatedCost(inputTokens, outputTokens, {
    inputCostPerMillion: cfg.inputCostPerMillion,
    outputCostPerMillion: cfg.outputCostPerMillion,
  });
}

export class TraceRecorder {
  private traces: Map<string, ExecutionTrace> = new Map();
  private spans: Map<string, TraceSpan> = new Map();
  private pricing: TokenPricing;

  constructor(pricing: TokenPricing = DEFAULT_GEMINI_FLASH_PRICING) {
    this.pricing = pricing;
  }

  createTrace(params: {
    label: string;
    caseId?: string;
    alertId?: string;
    toolsVersion?: string;
  }): ExecutionTrace {
    const trace: ExecutionTrace = {
      id: generateId('trace'),
      label: params.label,
      caseId: params.caseId,
      alertId: params.alertId,
      startedAt: new Date().toISOString(),
      totalDurationMs: 0,
      totalInputTokens: 0,
      totalOutputTokens: 0,
      estimatedCostUsd: 0,
      status: 'running',
      spans: [],
      toolsVersion: params.toolsVersion ?? TOOLS_VERSION,
    };
    this.traces.set(trace.id, trace);
    return trace;
  }

  startSpan(params: {
    traceId: string;
    parentSpanId?: string;
    kind: SpanKind;
    name: string;
    agent?: AgentRole;
    toolName?: string;
    promptPreview?: string;
    toolArgs?: Record<string, unknown>;
    toolsVersion?: string;
  }): TraceSpan {
    const trace = this.traces.get(params.traceId);
    if (!trace) {
      throw new Error(`Trace not found: ${params.traceId}`);
    }

    const spanToolsVersion =
      params.toolsVersion ?? (params.kind === 'tool' ? TOOLS_VERSION : undefined);
    const span: TraceSpan = {
      id: generateId('span'),
      traceId: params.traceId,
      parentSpanId: params.parentSpanId,
      kind: params.kind,
      name: params.name,
      agent: params.agent,
      toolName: params.toolName,
      startTimeMs: Date.now(),
      status: 'running',
      inputTokens: 0,
      outputTokens: 0,
      promptPreview: params.promptPreview?.slice(0, 500),
      toolArgs: params.toolArgs,
      ...(spanToolsVersion ? { toolsVersion: spanToolsVersion } : {}),
    };

    this.spans.set(span.id, span);
    trace.spans.push(span);
    return span;
  }

  finishSpan(
    spanId: string,
    updates?: {
      status?: Exclude<SpanStatus, 'running'>;
      inputTokens?: number;
      outputTokens?: number;
      outputPreview?: string;
      toolResult?: unknown;
      errorMessage?: string;
    },
  ): TraceSpan {
    const span = this.spans.get(spanId);
    if (!span) {
      throw new Error(`Span not found: ${spanId}`);
    }

    const endTimeMs = Date.now();
    span.endTimeMs = endTimeMs;
    span.durationMs = Math.max(0, endTimeMs - span.startTimeMs);
    span.status = updates?.status ?? 'ok';
    span.inputTokens = updates?.inputTokens ?? span.inputTokens;
    span.outputTokens = updates?.outputTokens ?? span.outputTokens;
    if (updates?.outputPreview !== undefined) {
      span.outputPreview = updates.outputPreview.slice(0, 500);
    }
    if (updates?.toolResult !== undefined) {
      span.toolResult = updates.toolResult;
    }
    if (updates?.errorMessage !== undefined) {
      span.errorMessage = updates.errorMessage;
    }

    this.recomputeTraceTotals(span.traceId);
    return span;
  }

  failSpan(spanId: string, error: unknown, isTimeout = false): TraceSpan {
    const message = error instanceof Error ? error.message : String(error);
    return this.finishSpan(spanId, {
      status: isTimeout ? 'timeout' : 'error',
      errorMessage: message,
    });
  }

  finishTrace(traceId: string, status?: Exclude<SpanStatus, 'running'>): ExecutionTrace {
    const trace = this.traces.get(traceId);
    if (!trace) {
      throw new Error(`Trace not found: ${traceId}`);
    }

    trace.finishedAt = new Date().toISOString();
    this.recomputeTraceTotals(traceId);

    if (status) {
      trace.status = status;
    } else {
      const hasTimeout = trace.spans.some((s) => s.status === 'timeout');
      const hasError = trace.spans.some((s) => s.status === 'error');
      trace.status = hasTimeout ? 'timeout' : hasError ? 'error' : 'ok';
    }

    return structuredClone(trace);
  }

  getTrace(traceId: string): ExecutionTrace | undefined {
    const trace = this.traces.get(traceId);
    return trace ? structuredClone(trace) : undefined;
  }

  getSpanCount(traceId: string): number {
    const trace = this.traces.get(traceId);
    return trace ? trace.spans.length : 0;
  }

  discardSpansFrom(traceId: string, startIndex: number): number {
    const trace = this.traces.get(traceId);
    if (!trace || startIndex < 0 || startIndex >= trace.spans.length) {
      return 0;
    }
    const removed = trace.spans.splice(startIndex);
    for (const span of removed) {
      this.spans.delete(span.id);
    }
    this.recomputeTraceTotals(traceId);
    return removed.length;
  }

  private recomputeTraceTotals(traceId: string): void {
    const trace = this.traces.get(traceId);
    if (!trace) return;

    let inputTokens = 0;
    let outputTokens = 0;
    let earliestStart = Number.POSITIVE_INFINITY;
    let latestEnd = 0;

    for (const span of trace.spans) {
      inputTokens += span.inputTokens;
      outputTokens += span.outputTokens;
      if (span.startTimeMs < earliestStart) {
        earliestStart = span.startTimeMs;
      }
      const end = span.endTimeMs ?? Date.now();
      if (end > latestEnd) {
        latestEnd = end;
      }
    }

    trace.totalInputTokens = inputTokens;
    trace.totalOutputTokens = outputTokens;
    trace.totalDurationMs =
      trace.spans.length > 0 && Number.isFinite(earliestStart)
        ? Math.max(0, latestEnd - earliestStart)
        : 0;
    trace.estimatedCostUsd = calculateEstimatedCost(
      inputTokens,
      outputTokens,
      this.pricing,
    );
  }
}

export function getTraceSummary(trace: ExecutionTrace): {
  spanCount: number;
  errorCount: number;
  toolCallCount: number;
  totalTokens: number;
  durationMs: number;
  estimatedCostUsd: number;
} {
  return {
    spanCount: trace.spans.length,
    errorCount: trace.spans.filter((s) => s.status === 'error' || s.status === 'timeout').length,
    toolCallCount: trace.spans.filter((s) => s.kind === 'tool').length,
    totalTokens: trace.totalInputTokens + trace.totalOutputTokens,
    durationMs: trace.totalDurationMs,
    estimatedCostUsd: trace.estimatedCostUsd,
  };
}
