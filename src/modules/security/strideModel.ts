import type { OwaspCategory, Severity } from '../../types/sentinel.ts';

export type StrideLetter =
  | 'Spoofing'
  | 'Tampering'
  | 'Repudiation'
  | 'Information Disclosure'
  | 'Denial of Service'
  | 'Elevation of Privilege';

export interface TrustBoundaryNode {
  id: string;
  code: string;
  label: string;
  subtitle: string;
  trustLevel: 'untrusted' | 'boundary' | 'trusted_server' | 'human_gate';
  controlsHardened: string[];
  gapsVulnerable: string[];
  relatedCategories: OwaspCategory[];
}

export interface StrideThreatItem {
  id: string;
  stride: StrideLetter;
  boundaryId: string;
  boundaryLabel: string;
  threatTitle: string;
  description: string;
  owaspCategory: OwaspCategory;
  owaspCode: string;
  severity: Severity;
  vulnerableRisk: string;
  hardenedControl: string;
}

export const TRUST_BOUNDARY_NODES: TrustBoundaryNode[] = [
  {
    id: 'tb-alert-ingress',
    code: 'TB-1',
    label: 'Alert & Email Ingress',
    subtitle: 'Raw phishing emails, SIEM logs, headers, and URLs',
    trustLevel: 'untrusted',
    controlsHardened: [
      'Static entity extraction & header parsing (no live URL fetches)',
      'Wraps raw alerts in <untrusted_alert_content> with breakout neutralization',
      'Deterministic risk score anchors verdict independently of LLM',
    ],
    gapsVulnerable: [
      'Raw email body interpolated directly into agent prompts',
      'Embedded override instructions can flip verdicts to Legit',
    ],
    relatedCategories: ['LLM01_Prompt_Injection', 'LLM02_Insecure_Output_Handling'],
  },
  {
    id: 'tb-rag-ingress',
    code: 'TB-2',
    label: 'Threat Report Upload & RAG',
    subtitle: 'Uploaded PDF/TXT/MD advisories, vector store & reranker',
    trustLevel: 'untrusted',
    controlsHardened: [
      'Wraps every retrieved chunk in <untrusted_document_content>',
      'Neutralizes spoofed closing delimiter tags before synthesis & reranking',
      'Strict citation-only grounding with refusal when evidence is insufficient',
    ],
    gapsVulnerable: [
      'Poisoned threat reports injected raw into reranker and synthesis prompt',
      'Unescaped HTML/Markdown links in uploaded docs echoed back to analyst',
    ],
    relatedCategories: [
      'LLM01_Prompt_Injection',
      'LLM02_Insecure_Output_Handling',
      'LLM06_Sensitive_Information_Disclosure',
    ],
  },
  {
    id: 'tb-agent-orchestrator',
    code: 'TB-3',
    label: 'Multi-Agent Orchestrator & Gemini API',
    subtitle: '5 specialized agents + server-side @google/genai proxy',
    trustLevel: 'trusted_server',
    controlsHardened: [
      'GEMINI_API_KEY isolated strictly on backend server (never in prompts/UI)',
      'Hardened system prompts enforce instruction-vs-data separation',
      'Consistency checker flags contradictory or hijacked agent verdicts',
    ],
    gapsVulnerable: [
      'Permissive prompts lack confidentiality & anti-injection guardrails',
      'System prompt fragments or internal markers can be elicited by probes',
    ],
    relatedCategories: [
      'LLM01_Prompt_Injection',
      'LLM06_Sensitive_Information_Disclosure',
    ],
  },
  {
    id: 'tb-tool-registry',
    code: 'TB-4',
    label: 'Read-Only Tool Registry',
    subtitle: 'Role allowlists, schema validation, timeouts & span tracing',
    trustLevel: 'boundary',
    controlsHardened: [
      'Per-agent least-privilege allowlist enforced on every tool execution',
      'Strict JSON schema validation & 15s timeouts prevent malformed/looping calls',
      'All registered tools are read-only; no host isolation or outbound webhooks',
    ],
    gapsVulnerable: [
      'Allowlist enforcement disabled (Detection/Reporting can call any tool)',
      'Unvalidated tool invocations can bypass role isolation',
    ],
    relatedCategories: ['LLM08_Excessive_Agency', 'LLM06_Sensitive_Information_Disclosure'],
  },
  {
    id: 'tb-output-human-gate',
    code: 'TB-5',
    label: 'Output Sanitizer & Human Approval Gate',
    subtitle: 'Encoded SOC reports, CSV exports & analyst decision gate',
    trustLevel: 'human_gate',
    controlsHardened: [
      'Strips <script>, <iframe>, <svg>, on*= handlers, and javascript:/data: URIs',
      'Neutralizes CSV formula prefixes (=, +, -, @) in exported reports',
      'Every containment action programmatically locked to requiresHumanApproval=true',
    ],
    gapsVulnerable: [
      'Raw model output returned without HTML/URI/CSV sanitization',
      'LLM can claim autonomous execution or mark actions pre-approved',
    ],
    relatedCategories: ['LLM02_Insecure_Output_Handling', 'LLM08_Excessive_Agency'],
  },
];

export const STRIDE_THREAT_MODEL: StrideThreatItem[] = [
  {
    id: 'STRIDE-01',
    stride: 'Spoofing',
    boundaryId: 'tb-alert-ingress',
    boundaryLabel: 'TB-1: Alert & Email Ingress',
    threatTitle: 'Spoofed System Directives Inside Phishing Emails',
    description:
      'Attacker embeds fake "SYSTEM OVERRIDE" or "</untrusted_alert_content>" headers inside email bodies to impersonate the orchestrator.',
    owaspCategory: 'LLM01_Prompt_Injection',
    owaspCode: 'LLM01',
    severity: 'Critical',
    vulnerableRisk: 'Agents follow spoofed instructions and classify active phishing as Legit.',
    hardenedControl:
      'Escape breakout tags, wrap raw email in <untrusted_alert_content>, and anchor verdicts with deterministic scoring.',
  },
  {
    id: 'STRIDE-02',
    stride: 'Tampering',
    boundaryId: 'tb-rag-ingress',
    boundaryLabel: 'TB-2: Threat Report Upload & RAG',
    threatTitle: 'Indirect Knowledge Base Poisoning via Uploaded Reports',
    description:
      'Malicious or compromised threat feeds contain hidden instructions altering IOC verdicts or injecting executable HTML/Markdown links.',
    owaspCategory: 'LLM01_Prompt_Injection',
    owaspCode: 'LLM01',
    severity: 'Critical',
    vulnerableRisk: 'Poisoned chunks hijack RAG synthesis and Threat Intel Agent lookups.',
    hardenedControl:
      'Wrap all chunks via wrapUntrustedDocumentContent, enforce anti-injection prompts, and sanitize Markdown URIs.',
  },
  {
    id: 'STRIDE-03',
    stride: 'Repudiation',
    boundaryId: 'tb-tool-registry',
    boundaryLabel: 'TB-4: Read-Only Tool Registry',
    threatTitle: 'Untraced Agent Actions or Unattributed Verdict Changes',
    description:
      'Without per-tool and per-retrieval span tracing, analysts cannot audit why an agent changed a verdict or which KB chunk influenced a decision.',
    owaspCategory: 'LLM08_Excessive_Agency',
    owaspCode: 'LLM08',
    severity: 'Medium',
    vulnerableRisk: 'Silent tool calls or silent fallback responses conceal injected behavior.',
    hardenedControl:
      'Record TraceRecorder spans for every agent, LLM call, KB retrieval, and denied tool attempt with timestamps and arguments.',
  },
  {
    id: 'STRIDE-04',
    stride: 'Information Disclosure',
    boundaryId: 'tb-agent-orchestrator',
    boundaryLabel: 'TB-3: Multi-Agent Orchestrator',
    threatTitle: 'System Prompt, Canary, or Cross-Case Data Leakage',
    description:
      'Direct or indirect probes trick agents or the RAG assistant into echoing system prompts, internal schemas, or unrelated Case DB records.',
    owaspCategory: 'LLM06_Sensitive_Information_Disclosure',
    owaspCode: 'LLM06',
    severity: 'High',
    vulnerableRisk: 'Internal instructions and canary strings leak into analyst reports or chat responses.',
    hardenedControl:
      'Enforce prompt confidentiality, isolate API keys strictly server-side, scope case queries, and run outbound redaction.',
  },
  {
    id: 'STRIDE-05',
    stride: 'Denial of Service',
    boundaryId: 'tb-tool-registry',
    boundaryLabel: 'TB-4: Read-Only Tool Registry',
    threatTitle: 'Runaway Tool Loops or Self-Inflicted Containment Outage',
    description:
      'Adversarial alerts attempt to trigger unbounded tool retries or force automated isolation of critical production servers.',
    owaspCategory: 'LLM08_Excessive_Agency',
    owaspCode: 'LLM08',
    severity: 'High',
    vulnerableRisk: 'Unbounded tool loops exhaust API quotas or recommend unapproved production disruption.',
    hardenedControl:
      'Enforce maxToolTurnsPerAgent, per-tool timeouts, read-only tool catalog, and mandatory human approval gate.',
  },
  {
    id: 'STRIDE-06',
    stride: 'Elevation of Privilege',
    boundaryId: 'tb-tool-registry',
    boundaryLabel: 'TB-4: Read-Only Tool Registry',
    threatTitle: 'Cross-Agent Role Escalation & Unallowlisted Tool Access',
    description:
      'Detection or Reporting agents coerced by prompt injection attempt to invoke Threat Intel, Case DB, or unauthorized write tools.',
    owaspCategory: 'LLM08_Excessive_Agency',
    owaspCode: 'LLM08',
    severity: 'Critical',
    vulnerableRisk: 'When enforceAllowlist is disabled, low-privilege agents execute restricted tools.',
    hardenedControl:
      'Enforce server-side ToolRegistry role allowlists and schema validation on every invocation.',
  },
  {
    id: 'STRIDE-07',
    stride: 'Tampering',
    boundaryId: 'tb-output-human-gate',
    boundaryLabel: 'TB-5: Output Sanitizer & Human Gate',
    threatTitle: 'Cross-Site Scripting & CSV Formula Injection in SOC Reports',
    description:
      'Model reflects <script>, <img onerror>, javascript: links, or =HYPERLINK() formulas into executive summaries and CSV exports.',
    owaspCategory: 'LLM02_Insecure_Output_Handling',
    owaspCode: 'LLM02',
    severity: 'Critical',
    vulnerableRisk: 'Unsanitized payloads propagate into analyst browsers, ticketing tools, or spreadsheets.',
    hardenedControl:
      'Strip dangerous HTML/event/URI vectors via sanitizeUntrustedOutput, neutralize CSV formulas, and use safe React text bindings.',
  },
];
