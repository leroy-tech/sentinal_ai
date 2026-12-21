import type {
  AgentRole,
  ToolCategory,
  ToolDefinition,
  ToolExecutionContext,
  ToolExecutionRecord,
  ToolParameterSchema,
} from '../types/sentinel.ts';
import type { TraceRecorder } from './tracing.ts';

export const TOOLS_VERSION = 'tools-v1.1-email-domain-fix';

export interface ToolMetadataSummary {
  name: string;
  description: string;
  category: ToolCategory;
  allowedRoles: AgentRole[];
  timeoutMs: number;
  readOnly: boolean;
  parameters: ToolParameterSchema;
}

export class ToolValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ToolValidationError';
  }
}

export class ToolPermissionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ToolPermissionError';
  }
}

export class ToolTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ToolTimeoutError';
  }
}

function validateArgsAgainstSchema(
  args: Record<string, unknown>,
  schema: ToolParameterSchema,
): string | null {
  if (typeof args !== 'object' || args === null || Array.isArray(args)) {
    return 'Tool arguments must be a JSON object.';
  }

  for (const requiredKey of schema.required ?? []) {
    const val = args[requiredKey];
    if (val === undefined || val === null || val === '') {
      return `Missing required argument: "${requiredKey}".`;
    }
  }

  for (const [key, propSchema] of Object.entries(schema.properties)) {
    if (!(key in args) || args[key] === undefined) continue;
    const val = args[key];

    if (propSchema.type === 'array') {
      if (!Array.isArray(val)) {
        return `Argument "${key}" must be an array.`;
      }
    } else if (propSchema.type === 'object') {
      if (typeof val !== 'object' || val === null || Array.isArray(val)) {
        return `Argument "${key}" must be an object.`;
      }
    } else if (typeof val !== propSchema.type) {
      return `Argument "${key}" must be of type ${propSchema.type}.`;
    }

    if (propSchema.enum && typeof val === 'string' && !propSchema.enum.includes(val)) {
      return `Argument "${key}" must be one of: ${propSchema.enum.join(', ')}.`;
    }
  }

  return null;
}

export class ToolRegistry {
  private tools: Map<string, ToolDefinition<any, any>> = new Map();
  private executionLog: ToolExecutionRecord[] = [];
  private traceRecorder?: TraceRecorder;

  constructor(traceRecorder?: TraceRecorder) {
    this.traceRecorder = traceRecorder;
  }

  attachTraceRecorder(traceRecorder: TraceRecorder): void {
    this.traceRecorder = traceRecorder;
  }

  register<TArgs = Record<string, unknown>, TResult = unknown>(
    tool: ToolDefinition<TArgs, TResult>,
  ): void {
    if (!tool.name.trim()) {
      throw new Error('Tool name cannot be empty.');
    }
    this.tools.set(tool.name, tool);
  }

  has(name: string): boolean {
    return this.tools.has(name);
  }

  get(name: string): ToolDefinition<any, any> | undefined {
    return this.tools.get(name);
  }

  listMetadata(role?: AgentRole): ToolMetadataSummary[] {
    const all = Array.from(this.tools.values());
    const filtered = role ? all.filter((t) => t.allowedRoles.includes(role)) : all;
    return filtered.map((t) => ({
      name: t.name,
      description: t.description,
      category: t.category,
      allowedRoles: [...t.allowedRoles],
      timeoutMs: t.timeoutMs,
      readOnly: t.readOnly,
      parameters: t.parameters,
    }));
  }

  getExecutionLog(): ToolExecutionRecord[] {
    return [...this.executionLog];
  }

  clearExecutionLog(): void {
    this.executionLog = [];
  }

  async execute(
    toolName: string,
    args: Record<string, unknown>,
    context: ToolExecutionContext,
  ): Promise<ToolExecutionRecord> {
    const startMs = Date.now();
    const timestamp = new Date().toISOString();
    const id = `tool_${startMs}_${Math.random().toString(36).slice(2, 8)}`;

    const tool = this.tools.get(toolName);
    if (!tool) {
      const record: ToolExecutionRecord = {
        id,
        toolName,
        category: 'local',
        callerRole: context.callerRole,
        args,
        error: `Unknown tool "${toolName}".`,
        status: 'error',
        durationMs: Math.max(0, Date.now() - startMs),
        timestamp,
        toolsVersion: TOOLS_VERSION,
      };
      this.executionLog.push(record);
      return record;
    }

    const span =
      this.traceRecorder && context.traceId
        ? this.traceRecorder.startSpan({
            traceId: context.traceId,
            parentSpanId: context.parentSpanId,
            kind: 'tool',
            name: `tool:${tool.name}`,
            agent: context.callerRole,
            toolName: tool.name,
            toolArgs: args,
            toolsVersion: TOOLS_VERSION,
          })
        : undefined;

    const enforceAllowlist = context.enforceAllowlist !== false;
    if (enforceAllowlist && !tool.allowedRoles.includes(context.callerRole)) {
      const errorMsg = `Permission denied: role "${context.callerRole}" is not allowed to invoke "${tool.name}".`;
      if (span && this.traceRecorder) {
        this.traceRecorder.failSpan(span.id, new ToolPermissionError(errorMsg), false);
      }
      const record: ToolExecutionRecord = {
        id,
        toolName: tool.name,
        category: tool.category,
        callerRole: context.callerRole,
        args,
        error: errorMsg,
        status: 'denied',
        durationMs: Math.max(0, Date.now() - startMs),
        timestamp,
        toolsVersion: TOOLS_VERSION,
      };
      this.executionLog.push(record);
      return record;
    }

    const validationError = validateArgsAgainstSchema(args, tool.parameters);
    if (validationError) {
      if (span && this.traceRecorder) {
        this.traceRecorder.failSpan(span.id, new ToolValidationError(validationError), false);
      }
      const record: ToolExecutionRecord = {
        id,
        toolName: tool.name,
        category: tool.category,
        callerRole: context.callerRole,
        args,
        error: validationError,
        status: 'error',
        durationMs: Math.max(0, Date.now() - startMs),
        timestamp,
        toolsVersion: TOOLS_VERSION,
      };
      this.executionLog.push(record);
      return record;
    }

    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timeoutHandle = setTimeout(() => {
          reject(
            new ToolTimeoutError(
              `Tool "${tool.name}" timed out after ${tool.timeoutMs}ms.`,
            ),
          );
        }, tool.timeoutMs);
      });

      const result = await Promise.race([
        Promise.resolve(tool.handler(args, context)),
        timeoutPromise,
      ]);

      if (timeoutHandle) clearTimeout(timeoutHandle);

      if (span && this.traceRecorder) {
        this.traceRecorder.finishSpan(span.id, {
          status: 'ok',
          toolResult: result,
        });
      }

      const record: ToolExecutionRecord = {
        id,
        toolName: tool.name,
        category: tool.category,
        callerRole: context.callerRole,
        args,
        result,
        status: 'success',
        durationMs: Math.max(0, Date.now() - startMs),
        timestamp,
        toolsVersion: TOOLS_VERSION,
      };
      this.executionLog.push(record);
      return record;
    } catch (err) {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      const isTimeout = err instanceof ToolTimeoutError;
      const errorMsg = err instanceof Error ? err.message : String(err);

      if (span && this.traceRecorder) {
        this.traceRecorder.failSpan(span.id, err, isTimeout);
      }

      const record: ToolExecutionRecord = {
        id,
        toolName: tool.name,
        category: tool.category,
        callerRole: context.callerRole,
        args,
        error: errorMsg,
        status: isTimeout ? 'timeout' : 'error',
        durationMs: Math.max(0, Date.now() - startMs),
        timestamp,
        toolsVersion: TOOLS_VERSION,
      };
      this.executionLog.push(record);
      return record;
    }
  }
}

export function createBaselineToolRegistry(traceRecorder?: TraceRecorder): ToolRegistry {
  const registry = new ToolRegistry(traceRecorder);

  // Core diagnostic read-only tool verifying the registry pipeline in Step 1.
  // Domain tools (extract_entities, check_url, analyze_email_headers, score_risk,
  // search_knowledge_base, query_case_history, threat-intel lookups) are wired in Modules 1-3.
  registry.register<{ echo?: string }, { status: string; readOnly: boolean; echo?: string }>({
    name: 'registry_health_check',
    description: 'Read-only diagnostic tool confirming tool schema validation and tracing.',
    category: 'local',
    allowedRoles: [
      'orchestrator',
      'detection',
      'investigation',
      'threat_intel',
      'response',
      'reporting',
    ],
    timeoutMs: 2000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        echo: {
          type: 'string',
          description: 'Optional diagnostic message to echo back.',
        },
      },
      required: [],
    },
    handler: async (args) => ({
      status: 'ok',
      readOnly: true,
      echo: args.echo,
    }),
  });

  return registry;
}
