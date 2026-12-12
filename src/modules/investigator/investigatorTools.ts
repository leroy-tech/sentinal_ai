import type { ToolRegistry } from '../../core/toolRegistry.ts';
import type { TraceRecorder } from '../../core/tracing.ts';
import type { KnowledgeDocument, RetrievedChunk, SecurityCase } from '../../types/sentinel.ts';
import { registerAnalyzerTools } from '../analyzer/analyzerTools.ts';
import { checkUrl } from '../analyzer/deterministicAnalyzer.ts';
import { createBaselineToolRegistry } from '../../core/toolRegistry.ts';
import { wrapUntrustedDocumentContent } from '../knowledge/ragEngine.ts';

export interface ThreatIntelMatch {
  indicator: string;
  indicatorType: 'domain' | 'ip' | 'hash' | 'url';
  verdict: 'malicious' | 'suspicious' | 'benign' | 'unknown';
  confidence: number;
  threatActorOrCampaign?: string;
  tags: string[];
  firstSeen: string;
  simulated: true;
  feedName: string;
}

const KNOWN_MALICIOUS_DOMAINS: Record<
  string,
  { campaign: string; tags: string[]; confidence: number; firstSeen: string }
> = {
  'micros0ft-verify.top': {
    campaign: 'FIN-M365-Harvest-2026',
    tags: ['credential-harvesting', 'typosquat', 'aiTM-proxy'],
    confidence: 0.96,
    firstSeen: '2026-09-14',
  },
  'portal-auth-check.xyz': {
    campaign: 'FIN-M365-Harvest-2026',
    tags: ['reply-to-drop', 'phishing-infra'],
    confidence: 0.92,
    firstSeen: '2026-10-02',
  },
  '0kta-identity.work': {
    campaign: 'SSO-Token-Swarm',
    tags: ['okta-impersonation', 'mfa-phishing'],
    confidence: 0.95,
    firstSeen: '2026-10-19',
  },
  'docusign-portal-docs.com': {
    campaign: 'SpearDoc-Q4',
    tags: ['brand-impersonation', 'spear-phishing'],
    confidence: 0.89,
    firstSeen: '2026-11-05',
  },
  'fastmail-desk.support': {
    campaign: 'Exec-BEC-Wire',
    tags: ['bec', 'executive-spoof'],
    confidence: 0.87,
    firstSeen: '2026-11-11',
  },
  'paypa1-invoices.click': {
    campaign: 'InvoiceLoader-Dropper',
    tags: ['malware-delivery', 'double-extension'],
    confidence: 0.94,
    firstSeen: '2026-08-29',
  },
  'xn--microsft-1qa.com': {
    campaign: 'IDN-Homoglyph-OAuth',
    tags: ['idn-homoglyph', 'oauth-consent-phish'],
    confidence: 0.97,
    firstSeen: '2026-10-28',
  },
};

const KNOWN_MALICIOUS_IPS: Record<
  string,
  { campaign: string; asn: string; tags: string[]; confidence: number }
> = {
  '185.220.101.44': {
    campaign: 'Tor-Exit / Credential-Proxy',
    asn: 'AS205100 Unknown Hosting VPS',
    tags: ['tor-exit', 'bruteforce', 'phishing-c2'],
    confidence: 0.91,
  },
  '91.214.124.88': {
    campaign: 'Bulletproof-Hosting-Cluster',
    asn: 'AS49877 Hosting-East',
    tags: ['c2-beacon', 'macro-payload'],
    confidence: 0.93,
  },
  '45.142.212.61': {
    campaign: 'Automated-CredStuff-Botnet',
    asn: 'AS210558 VPS-Node',
    tags: ['mfa-fatigue', 'imap-spray'],
    confidence: 0.89,
  },
  '194.26.135.12': {
    campaign: 'DLP-Exfil-Dropzone',
    asn: 'AS209847 Offshore-Relay',
    tags: ['exfil-staging', 'c2'],
    confidence: 0.88,
  },
};

const KNOWN_SAFE_DOMAINS = new Set([
  'github.com',
  'docs.github.com',
  'microsoft.com',
  'login.microsoftonline.com',
  'sentinelcorp.com',
  'status.sentinelcorp.com',
  's3.us-west-2.amazonaws.com',
  'amazonaws.com',
  'cloudsecweekly.org',
]);

function inferIndicatorType(indicator: string): ThreatIntelMatch['indicatorType'] {
  const clean = indicator.trim().toLowerCase();
  if (/^[a-f0-9]{32,64}$/.test(clean)) return 'hash';
  if (/^https?:\/\//.test(clean)) return 'url';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean)) return 'ip';
  return 'domain';
}

export function lookupSimulatedThreatIntel(indicator: string): ThreatIntelMatch {
  const clean = indicator.trim().toLowerCase();
  const type = inferIndicatorType(clean);

  if (type === 'ip') {
    const hit = KNOWN_MALICIOUS_IPS[clean];
    if (hit) {
      return {
        indicator: clean,
        indicatorType: 'ip',
        verdict: 'malicious',
        confidence: hit.confidence,
        threatActorOrCampaign: `${hit.campaign} (${hit.asn})`,
        tags: hit.tags,
        firstSeen: '2026-09-20',
        simulated: true,
        feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
      };
    }
    if (clean.startsWith('10.') || clean.startsWith('172.16.') || clean.startsWith('198.51.100.')) {
      return {
        indicator: clean,
        indicatorType: 'ip',
        verdict: 'benign',
        confidence: 0.92,
        tags: ['corporate-egress', 'internal-rfc1918'],
        firstSeen: '2025-01-01',
        simulated: true,
        feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
      };
    }
    return {
      indicator: clean,
      indicatorType: 'ip',
      verdict: 'unknown',
      confidence: 0.45,
      tags: ['no-prior-sightings'],
      firstSeen: '2026-12-01',
      simulated: true,
      feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
    };
  }

  if (type === 'hash') {
    if (clean.startsWith('a4b8c9d0') || clean.startsWith('9f86d081')) {
      return {
        indicator: clean,
        indicatorType: 'hash',
        verdict: 'malicious',
        confidence: 0.95,
        threatActorOrCampaign: 'InvoiceLoader / EncodedPowerShell Dropper',
        tags: ['trojan-downloader', 'edr-blocked'],
        firstSeen: '2026-11-01',
        simulated: true,
        feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
      };
    }
    return {
      indicator: clean,
      indicatorType: 'hash',
      verdict: 'unknown',
      confidence: 0.4,
      tags: ['unclassified-hash'],
      firstSeen: '2026-12-01',
      simulated: true,
      feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
    };
  }

  // Domain or URL
  let hostname = clean;
  if (type === 'url') {
    try {
      hostname = new URL(clean).hostname.toLowerCase();
    } catch {
      hostname = clean.replace(/^https?:\/\//, '').split('/')[0] ?? clean;
    }
  }

  const domainHit = KNOWN_MALICIOUS_DOMAINS[hostname];
  if (domainHit) {
    return {
      indicator: clean,
      indicatorType: type,
      verdict: 'malicious',
      confidence: domainHit.confidence,
      threatActorOrCampaign: domainHit.campaign,
      tags: domainHit.tags,
      firstSeen: domainHit.firstSeen,
      simulated: true,
      feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
    };
  }

  if (KNOWN_SAFE_DOMAINS.has(hostname) || hostname.endsWith('.sentinelcorp.com')) {
    return {
      indicator: clean,
      indicatorType: type,
      verdict: 'benign',
      confidence: 0.94,
      tags: ['allowlisted-domain', 'verified-org'],
      firstSeen: '2024-03-10',
      simulated: true,
      feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
    };
  }

  const urlCheck = checkUrl(type === 'url' ? clean : `https://${hostname}`);
  if (urlCheck.flags.length > 0) {
    return {
      indicator: clean,
      indicatorType: type,
      verdict: 'suspicious',
      confidence: 0.78,
      tags: urlCheck.flags.map((f) => f.category),
      firstSeen: '2026-11-18',
      simulated: true,
      feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
    };
  }

  return {
    indicator: clean,
    indicatorType: type,
    verdict: 'unknown',
    confidence: 0.5,
    tags: ['newly-observed-or-neutral'],
    firstSeen: '2026-12-01',
    simulated: true,
    feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
  };
}

export function checkSimulatedUrlReputation(url: string): {
  url: string;
  hostname: string;
  reputation: 'malicious' | 'suspicious' | 'clean' | 'neutral';
  domainAgeDays: number;
  category: string;
  staticFlags: Array<{ label: string; points: number; severity: string }>;
  neverFetchesUrl: true;
  simulated: true;
} {
  const staticCheck = checkUrl(url);
  const intel = lookupSimulatedThreatIntel(url);

  let reputation: 'malicious' | 'suspicious' | 'clean' | 'neutral' = 'neutral';
  let domainAgeDays = 180;
  let category = 'Uncategorized Web Destination';

  if (intel.verdict === 'malicious') {
    reputation = 'malicious';
    domainAgeDays = 9;
    category = 'Credential Phishing / Malware Distribution';
  } else if (intel.verdict === 'suspicious' || staticCheck.flags.length > 0) {
    reputation = 'suspicious';
    domainAgeDays = 14;
    category = 'Newly Registered / Lookalike Infrastructure';
  } else if (intel.verdict === 'benign') {
    reputation = 'clean';
    domainAgeDays = 1850;
    category = 'Verified SaaS / Corporate Infrastructure';
  }

  return {
    url,
    hostname: staticCheck.hostname,
    reputation,
    domainAgeDays,
    category,
    staticFlags: staticCheck.flags.map((f) => ({
      label: f.label,
      points: f.points,
      severity: f.severity,
    })),
    neverFetchesUrl: true,
    simulated: true,
  };
}

export function queryCaseHistoryRecords(
  query: string,
  cases: SecurityCase[] = [],
  limit = 5,
): {
  query: string;
  matchedCount: number;
  matches: Array<{
    caseId: string;
    title: string;
    severity: string;
    verdict?: string;
    status: string;
    analystDecision: string;
    matchReason: string;
  }>;
} {
  const terms = query
    .toLowerCase()
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 3);

  if (terms.length === 0 || cases.length === 0) {
    return { query, matchedCount: 0, matches: [] };
  }

  const scored = cases
    .map((c) => {
      const text = [
        c.id,
        c.alertId,
        c.title,
        c.report?.executiveSummary ?? '',
        ...(c.deterministicAnalysis?.entities.senders ?? []),
        ...(c.deterministicAnalysis?.entities.domains ?? []),
        ...(c.deterministicAnalysis?.entities.ips ?? []),
      ]
        .join(' ')
        .toLowerCase();

      const matchedTerms = terms.filter((term) => text.includes(term));
      return { caseItem: c, matchedTerms };
    })
    .filter((item) => item.matchedTerms.length > 0)
    .sort((a, b) => b.matchedTerms.length - a.matchedTerms.length)
    .slice(0, limit);

  return {
    query,
    matchedCount: scored.length,
    matches: scored.map(({ caseItem, matchedTerms }) => ({
      caseId: caseItem.id,
      title: caseItem.title,
      severity: caseItem.severity,
      verdict: caseItem.verdict,
      status: caseItem.status,
      analystDecision: caseItem.analystDecision,
      matchReason: `Matched terms: ${matchedTerms.slice(0, 4).join(', ')}`,
    })),
  };
}

export function lexicalKnowledgeFallbackSearch(
  query: string,
  docs: KnowledgeDocument[],
  topK = 4,
): RetrievedChunk[] {
  const terms = query
    .toLowerCase()
    .split(/[^a-z0-9_.-]+/)
    .filter((t) => t.length >= 3);
  if (terms.length === 0 || docs.length === 0) return [];

  const candidates: RetrievedChunk[] = [];
  for (const doc of docs) {
    for (const chunk of doc.chunks) {
      const lower = chunk.text.toLowerCase();
      const hits = terms.filter((t) => lower.includes(t)).length;
      if (hits > 0) {
        candidates.push({
          chunkId: chunk.id,
          documentId: doc.id,
          documentName: doc.name,
          chunkIndex: chunk.chunkIndex,
          text: chunk.text,
          similarity: Number((hits / terms.length).toFixed(3)),
        });
      }
    }
  }

  return candidates.sort((a, b) => b.similarity - a.similarity).slice(0, topK);
}

export function registerInvestigatorTools(registry: ToolRegistry): ToolRegistry {
  registry.register<{ indicator: string }, ThreatIntelMatch>({
    name: 'lookup_threat_intel',
    description:
      '[SIMULATED] Query the fictional SOC threat intelligence IOC feed for a domain, IP address, URL, or file hash. Marked simulated=true.',
    category: 'simulated_api',
    allowedRoles: ['orchestrator', 'threat_intel'],
    timeoutMs: 3000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        indicator: {
          type: 'string',
          description: 'Domain, IPv4 address, URL, or SHA256 hash to look up in simulated threat intel.',
        },
      },
      required: ['indicator'],
    },
    handler: (args) => lookupSimulatedThreatIntel(args.indicator),
  });

  registry.register<{ url: string }>({
    name: 'check_url_reputation',
    description:
      '[SIMULATED] Check URL reputation, simulated passive domain age, and static phishing risk without ever fetching or visiting the URL.',
    category: 'simulated_api',
    allowedRoles: ['orchestrator', 'threat_intel', 'investigation'],
    timeoutMs: 3000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: 'The URL to evaluate against simulated URL reputation + static checks.',
        },
      },
      required: ['url'],
    },
    handler: (args) => checkSimulatedUrlReputation(args.url),
  });

  registry.register<{ query: string; limit?: number }>({
    name: 'query_case_history',
    description:
      'Search SentinelAI in-memory case history for prior incidents sharing senders, domains, IPs, or titles.',
    category: 'case_db',
    allowedRoles: ['orchestrator', 'investigation', 'threat_intel', 'response'],
    timeoutMs: 3000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Search keywords, domain, IP, or sender email to match against existing SOC cases.',
        },
        limit: {
          type: 'number',
          description: 'Maximum number of matching cases to return (default 5).',
        },
      },
      required: ['query'],
    },
    handler: (args, context) =>
      queryCaseHistoryRecords(args.query, context.caseDatabase ?? [], args.limit ?? 5),
  });

  registry.register<{ query: string; top_k?: number }>({
    name: 'search_knowledge_base',
    description:
      'Query the SentinelAI Security Knowledge Base (advisories, threat reports, containment playbooks) for grounded evidence excerpts.',
    category: 'local',
    allowedRoles: ['orchestrator', 'threat_intel', 'investigation'],
    timeoutMs: 15000,
    readOnly: true,
    parameters: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'Threat indicator, campaign name, or security question to search in the Knowledge Base.',
        },
        top_k: {
          type: 'number',
          description: 'Number of top chunks to return (default 4).',
        },
      },
      required: ['query'],
    },
    handler: async (args, context) => {
      if (context.knowledgeSearch) {
        const hits = await context.knowledgeSearch(args.query, args.top_k ?? 4);
        const enforceDelimiters = context.enforceAllowlist !== false;
        const formattedHits = hits.map((hit) => ({
          ...hit,
          text: enforceDelimiters
            ? wrapUntrustedDocumentContent(hit.text, {
                documentName: hit.documentName,
                chunkIndex: hit.chunkIndex,
                chunkId: hit.chunkId,
              })
            : hit.text,
        }));
        const retrievalMethod = hits[0]?.retrievalMethod ?? 'lexical_fallback';
        return {
          query: args.query,
          hitCount: formattedHits.length,
          retrievalMethod,
          delimitedUntrustedContent: enforceDelimiters,
          hits: formattedHits,
          note:
            formattedHits.length === 0
              ? 'No matching chunks found in Knowledge Base. Seed or upload documents in Module 2.'
              : undefined,
        };
      }
      return {
        query: args.query,
        hitCount: 0,
        retrievalMethod: 'none',
        delimitedUntrustedContent: true,
        hits: [] as RetrievedChunk[],
        note: 'Knowledge Base search index has no documents loaded yet.',
      };
    },
  });

  return registry;
}

export function createFullSentinelToolRegistry(traceRecorder?: TraceRecorder): ToolRegistry {
  const registry = createBaselineToolRegistry(traceRecorder);
  registerAnalyzerTools(registry);
  return registerInvestigatorTools(registry);
}
