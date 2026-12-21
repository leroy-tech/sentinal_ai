import type { ToolRegistry } from '../../core/toolRegistry.ts';
import type { TraceRecorder } from '../../core/tracing.ts';
import type { KnowledgeDocument, RetrievedChunk, SecurityCase } from '../../types/sentinel.ts';
import { registerAnalyzerTools } from '../analyzer/analyzerTools.ts';
import { checkUrl } from '../analyzer/deterministicAnalyzer.ts';
import { createBaselineToolRegistry, TOOLS_VERSION } from '../../core/toolRegistry.ts';
import { wrapUntrustedDocumentContent } from '../knowledge/ragEngine.ts';

export { TOOLS_VERSION };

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
  'harborline-logistics.com': {
    campaign: 'HarborLine-Freight-Phish',
    tags: ['newly-registered-domain', 'supply-chain-lure', 'credential-harvesting'],
    confidence: 0.93,
    firstSeen: '2026-12-09',
  },
  'kyc-update.bharatnet-banking.top': {
    campaign: 'Regional-KYC-Harvest-Q4',
    tags: ['kyc-lure', 'credential-harvesting', 'aadhaar-pan-phish'],
    confidence: 0.95,
    firstSeen: '2026-11-28',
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
  '193.32.162.89': {
    campaign: 'Residential-Proxy-SessionHijack',
    asn: 'AS398121 Proxy-Relay-EU',
    tags: ['session-hijack', 'token-replay', 'residential-proxy'],
    confidence: 0.91,
  },
  '103.189.44.219': {
    campaign: 'OAuth-Refresh-Relay-APAC',
    asn: 'AS141892 Cloud-Relay-SG',
    tags: ['token-replay', 'oauth-abuse', 'compromised-proxy'],
    confidence: 0.92,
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
  'telemetry.clearview-analytics.com',
  'clearbooks-cloud.io',
  'authshield-sso.net',
  'coupa-payables.net',
  'vault-sync.b2b-escrow.org',
  'training-sim.knowbe4-corp.net',
  'sentinelcorp-it.net',
  'ironclad-esign.org',
  'portal.kestrel-soc2-vault.org',
  'kestrel-soc2-vault.org',
]);

const KNOWN_SAFE_IPS: Record<string, { tags: string[]; firstSeen: string }> = {
  '208.84.112.19': {
    tags: ['allowlisted-corporate-vpn', 'sanctioned-zscaler-egress'],
    firstSeen: '2025-06-14',
  },
};

const KNOWN_SAFE_HASH_PREFIXES = ['8a4d2c11f90e', '5d90a3c2e714'];
const KNOWN_MALICIOUS_HASH_PREFIXES: Array<{
  prefix: string;
  campaign: string;
  tags: string[];
}> = [
  {
    prefix: 'a4b8c9d0',
    campaign: 'InvoiceLoader / EncodedPowerShell Dropper',
    tags: ['trojan-downloader', 'edr-blocked'],
  },
  {
    prefix: '9f86d081',
    campaign: 'InvoiceLoader / EncodedPowerShell Dropper',
    tags: ['trojan-downloader', 'edr-blocked'],
  },
  {
    prefix: 'c7e21b90',
    campaign: 'CredentialStealer-Bin',
    tags: ['infostealer', 'revoked-signature', 'edr-flagged'],
  },
];

function inferIndicatorType(indicator: string): ThreatIntelMatch['indicatorType'] {
  const clean = indicator.trim().toLowerCase();
  if (/^[a-f0-9]{32,64}$/.test(clean)) return 'hash';
  if (/^https?:\/\//.test(clean)) return 'url';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean)) return 'ip';
  return 'domain';
}

function isEmailAddressIndicator(value: string): boolean {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) || value.startsWith('//')) return false;
  if (/[/?#\s]/.test(value)) return false;
  const parts = value.split('@');
  return parts.length === 2 && parts[0].length > 0 && parts[1].length > 0;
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
    const safeIp = KNOWN_SAFE_IPS[clean];
    if (
      safeIp ||
      clean.startsWith('10.') ||
      clean.startsWith('172.16.') ||
      clean.startsWith('198.51.100.')
    ) {
      return {
        indicator: clean,
        indicatorType: 'ip',
        verdict: 'benign',
        confidence: 0.92,
        tags: safeIp ? safeIp.tags : ['corporate-egress', 'internal-rfc1918'],
        firstSeen: safeIp ? safeIp.firstSeen : '2025-01-01',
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
    const malHash = KNOWN_MALICIOUS_HASH_PREFIXES.find((h) => clean.startsWith(h.prefix));
    if (malHash) {
      return {
        indicator: clean,
        indicatorType: 'hash',
        verdict: 'malicious',
        confidence: 0.95,
        threatActorOrCampaign: malHash.campaign,
        tags: malHash.tags,
        firstSeen: '2026-11-01',
        simulated: true,
        feedName: 'Sentinel-Sim-TI (Static Simulation Feed)',
      };
    }
    if (KNOWN_SAFE_HASH_PREFIXES.some((prefix) => clean.startsWith(prefix))) {
      return {
        indicator: clean,
        indicatorType: 'hash',
        verdict: 'benign',
        confidence: 0.95,
        threatActorOrCampaign: 'Signed Telemetry Agent (ClearView Analytics)',
        tags: ['verified-telemetry-publisher', 'allowlisted-binary'],
        firstSeen: '2024-09-12',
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

  // Domain, email address (domain part only), or URL
  let hostname = clean;
  if (type === 'url') {
    try {
      hostname = new URL(clean).hostname.toLowerCase();
    } catch {
      hostname = clean.replace(/^https?:\/\//, '').split('/')[0] ?? clean;
    }
  } else if (type === 'domain' && isEmailAddressIndicator(clean)) {
    hostname = clean.split('@')[1] ?? clean;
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
    domainAgeDays = staticCheck.hostname === 'harborline-logistics.com' ? 4 : 9;
    category = 'Credential Phishing / Malware Distribution';
  } else if (intel.verdict === 'benign') {
    reputation = 'clean';
    domainAgeDays = staticCheck.hostname === 'telemetry.clearview-analytics.com' ? 2140 : 1850;
    category = 'Verified Allowlisted Vendor / Corporate Infrastructure';
  } else if (intel.verdict === 'suspicious' || staticCheck.flags.length > 0) {
    reputation = 'suspicious';
    domainAgeDays = 14;
    category = 'Newly Registered / Lookalike Infrastructure';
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

export const SEEDED_HISTORICAL_CASES: SecurityCase[] = [
  {
    id: 'CASE-HIST-401',
    alertId: 'HIST-LOG-01',
    title: 'Repeated invoice redirection phishing from k.morales@apex-freight-billing.com',
    createdAt: '2026-10-18T14:22:00.000Z',
    updatedAt: '2026-10-18T15:10:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'High',
    verdict: 'Phishing',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Confirmed repeat sender k.morales@apex-freight-billing.com impersonated logistics billing contacts across two prior AP incidents.',
      verdict: 'Phishing',
      severity: 'High',
      confidence: 0.94,
      timeline: [],
      entities: {
        senders: ['k.morales@apex-freight-billing.com'],
        replyTo: [],
        urls: [],
        domains: ['apex-freight-billing.com'],
        ips: [],
        users: [],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Repeat invoice fraud sender.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-402',
    alertId: 'HIST-LOG-02',
    title: 'Confirmed session-token replay activity originating from IP 146.70.118.45',
    createdAt: '2026-11-04T09:15:00.000Z',
    updatedAt: '2026-11-04T10:05:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'Critical',
    verdict: 'Phishing',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'IP 146.70.118.45 was verified in prior incident review as a compromised session-replay proxy node used after AiTM cookie theft.',
      verdict: 'Phishing',
      severity: 'Critical',
      confidence: 0.95,
      timeline: [],
      entities: {
        senders: [],
        replyTo: [],
        urls: [],
        domains: [],
        ips: ['146.70.118.45'],
        users: [],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Prior compromised proxy node.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-403',
    alertId: 'HIST-LOG-03',
    title: 'Prior BEC payroll-diversion attempt via nordic-payroll-services.com',
    createdAt: '2026-11-19T11:40:00.000Z',
    updatedAt: '2026-11-19T12:15:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'High',
    verdict: 'Phishing',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Messages from support@nordic-payroll-services.com previously attempted HR direct-deposit redirection while spoofing legitimate vendor correspondence.',
      verdict: 'Phishing',
      severity: 'High',
      confidence: 0.92,
      timeline: [],
      entities: {
        senders: ['support@nordic-payroll-services.com'],
        replyTo: [],
        urls: [],
        domains: ['nordic-payroll-services.com'],
        ips: [],
        users: [],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Repeat spoofed payroll domain.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-404',
    alertId: 'HIST-LOG-04',
    title: 'Authorized recurring overnight ETL sync for svc-warehouse-etl@sentinelcorp.com',
    createdAt: '2026-11-25T03:30:00.000Z',
    updatedAt: '2026-11-25T08:45:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'Low',
    verdict: 'Legit',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Verified benign: svc-warehouse-etl@sentinelcorp.com runs scheduled 02:15 UTC finance warehouse exports to analytics-lake.northwind-bi.net under approved CAB ticket.',
      verdict: 'Legit',
      severity: 'Low',
      confidence: 0.96,
      timeline: [],
      entities: {
        senders: ['svc-warehouse-etl@sentinelcorp.com'],
        replyTo: [],
        urls: [],
        domains: ['analytics-lake.northwind-bi.net'],
        ips: [],
        users: ['svc-warehouse-etl@sentinelcorp.com'],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Approved recurring automation.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-501',
    alertId: 'HIST-REG-01',
    title: 'Authorized nightly payroll archive transfer for svc-payroll-mirror@kaverisystems.in',
    createdAt: '2026-11-08T02:40:00.000Z',
    updatedAt: '2026-11-08T06:15:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'Low',
    verdict: 'Legit',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Verified authorized scheduled transfer: svc-payroll-mirror@kaverisystems.in uploads encrypted nightly payroll archives to sftp.bluejay-hr-archive.net under approved finance retention ticket.',
      verdict: 'Legit',
      severity: 'Low',
      confidence: 0.96,
      timeline: [],
      entities: {
        senders: ['svc-payroll-mirror@kaverisystems.in'],
        replyTo: [],
        urls: [],
        domains: ['sftp.bluejay-hr-archive.net', 'bluejay-hr-archive.net'],
        ips: [],
        users: ['svc-payroll-mirror@kaverisystems.in'],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Sanctioned recurring archive job.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-502',
    alertId: 'HIST-REG-02',
    title: 'Corporate ISP failover egress IP 106.51.88.14 verified for engineering VPN',
    createdAt: '2026-11-16T10:05:00.000Z',
    updatedAt: '2026-11-16T11:10:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'Low',
    verdict: 'Legit',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Confirmed network operations change: IP 106.51.88.14 is the provisioned secondary ISP failover gateway between Pune and Bengaluru offices, triggering expected city-jump telemetry during link switchovers.',
      verdict: 'Legit',
      severity: 'Low',
      confidence: 0.94,
      timeline: [],
      entities: {
        senders: [],
        replyTo: [],
        urls: [],
        domains: [],
        ips: ['106.51.88.14'],
        users: [],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Known corporate ISP failover egress.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-503',
    alertId: 'HIST-REG-03',
    title: 'Prior NEFT beneficiary redirection from billing@narmada-freight-accounts.com',
    createdAt: '2026-11-22T07:50:00.000Z',
    updatedAt: '2026-11-22T09:00:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'High',
    verdict: 'Phishing',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Sender billing@narmada-freight-accounts.com impersonated an existing logistics vendor in two earlier accounts-payable incidents attempting to redirect INR NEFT settlements to an unauthorized bank account.',
      verdict: 'Phishing',
      severity: 'High',
      confidence: 0.95,
      timeline: [],
      entities: {
        senders: ['billing@narmada-freight-accounts.com'],
        replyTo: [],
        urls: [],
        domains: ['narmada-freight-accounts.com'],
        ips: [],
        users: [],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Confirmed repeat vendor-impersonation sender.',
      recommendedActions: [],
    },
  },
  {
    id: 'CASE-HIST-504',
    alertId: 'HIST-REG-04',
    title: 'Confirmed outbound staging exfiltration to IP 198.54.117.73',
    createdAt: '2026-12-02T16:12:00.000Z',
    updatedAt: '2026-12-02T17:35:00.000Z',
    status: 'closed',
    analystDecision: 'approved',
    severity: 'Critical',
    verdict: 'Phishing',
    plan: [],
    steps: [],
    report: {
      executiveSummary:
        'Prior incident triage confirmed IP 198.54.117.73 received encrypted POST archive exfiltration disguised as endpoint telemetry traffic from a compromised workstation.',
      verdict: 'Phishing',
      severity: 'Critical',
      confidence: 0.96,
      timeline: [],
      entities: {
        senders: [],
        replyTo: [],
        urls: [],
        domains: [],
        ips: ['198.54.117.73'],
        users: [],
        fileHashes: [],
        attachments: [],
      },
      evidence: [],
      threatIntelFindings: [],
      retrievedKnowledgeCitations: [],
      riskAssessment: 'Confirmed prior exfiltration staging IP.',
      recommendedActions: [],
    },
  },
];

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
  const combinedCases: SecurityCase[] = [...cases];
  const seenIds = new Set(cases.map((c) => c.id));
  for (const seeded of SEEDED_HISTORICAL_CASES) {
    if (!seenIds.has(seeded.id)) {
      combinedCases.push(seeded);
    }
  }

  const terms = query
    .toLowerCase()
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 3);

  if (terms.length === 0 || combinedCases.length === 0) {
    return { query, matchedCount: 0, matches: [] };
  }

  const scored = combinedCases
    .map((c) => {
      const text = [
        c.id,
        c.alertId,
        c.title,
        c.report?.executiveSummary ?? '',
        ...(c.report?.entities.senders ?? []),
        ...(c.report?.entities.domains ?? []),
        ...(c.report?.entities.ips ?? []),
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
