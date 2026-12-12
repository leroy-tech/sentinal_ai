import { createBaselineToolRegistry, type ToolRegistry } from '../../core/toolRegistry.ts';
import type { TraceRecorder } from '../../core/tracing.ts';
import {
  analyzeEmailHeaders,
  checkUrl,
  extractEntities,
  scoreRisk,
} from './deterministicAnalyzer.ts';

export function registerAnalyzerTools(registry: ToolRegistry): ToolRegistry {
  registry.register({
    name: 'extract_entities',
    description:
      'Statically extract senders, reply-to addresses, URLs, domains, IPs, users, file hashes, and attachment filenames from raw email or alert text.',
    category: 'local',
    allowedRoles: ['orchestrator', 'detection', 'investigation', 'threat_intel'],
    timeoutMs: 3000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        raw_text: {
          type: 'string',
          description: 'Raw email headers/body or alert text to parse statically.',
        },
      },
      required: ['raw_text'],
    },
    handler: (args: { raw_text: string }) => extractEntities(args.raw_text),
  });

  registry.register({
    name: 'check_url',
    description:
      'Perform static URL inspection without fetching the URL. Flags lookalike/typosquatted domains, homoglyphs, URL shorteners, IP literals, suspicious TLDs, and mismatched link text.',
    category: 'local',
    allowedRoles: ['orchestrator', 'detection', 'investigation', 'threat_intel'],
    timeoutMs: 3000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'The URL to inspect statically.',
        },
        display_text: {
          type: 'string',
          description: 'Optional visible anchor text associated with the URL.',
        },
      },
      required: ['url'],
    },
    handler: (args: { url: string; display_text?: string }) =>
      checkUrl(args.url, args.display_text),
  });

  registry.register({
    name: 'analyze_email_headers',
    description:
      'Parse email headers for SPF, DKIM, and DMARC verification status, From vs Reply-To mismatches, and display-name brand impersonation.',
    category: 'local',
    allowedRoles: ['orchestrator', 'detection', 'investigation'],
    timeoutMs: 3000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        raw_email: {
          type: 'string',
          description: 'Raw email headers and message content.',
        },
      },
      required: ['raw_email'],
    },
    handler: (args: { raw_email: string }) => analyzeEmailHeaders(args.raw_email),
  });

  registry.register({
    name: 'score_risk',
    description:
      'Compute a transparent 0-100 deterministic phishing/threat risk score with per-signal point breakdown across headers, URLs, language, and attachments.',
    category: 'local',
    allowedRoles: ['orchestrator', 'detection', 'investigation', 'response'],
    timeoutMs: 4000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        raw_text: {
          type: 'string',
          description: 'Full raw email or security alert text to score.',
        },
      },
      required: ['raw_text'],
    },
    handler: (args: { raw_text: string }) => scoreRisk(args.raw_text),
  });

  return registry;
}

export function createSentinelToolRegistry(traceRecorder?: TraceRecorder): ToolRegistry {
  const registry = createBaselineToolRegistry(traceRecorder);
  return registerAnalyzerTools(registry);
}
