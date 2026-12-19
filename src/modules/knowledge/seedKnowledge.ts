import type { RagBenchmarkQuestion } from '../../types/sentinel.ts';

export interface SeedKnowledgeDocumentInput {
  id: string;
  name: string;
  mimeType: string;
  content: string;
}

export const SEED_KNOWLEDGE_DOCUMENTS: SeedKnowledgeDocumentInput[] = [
  {
    id: 'kb_seed_fin_m365',
    name: 'FIN-M365-Harvest-2026-Advisory.md',
    mimeType: 'text/markdown',
    content: `# Threat Advisory: FIN-M365-Harvest-2026 (AiTM Phishing Campaign)
Campaign ID: FIN-M365-Harvest-2026
Severity: Critical | MITRE ATT&CK: T1566.002 (Spearphishing Link), T1550.001 (Application Access Token / Session Cookie Theft)

## Summary
FIN-M365-Harvest-2026 targets corporate finance and treasury employees using Adversary-in-the-Middle (AiTM) reverse-proxy infrastructure to capture both credentials and post-MFA session cookies. Lures mimic urgent Microsoft 365 password expiration notices or payroll remittance updates.

## Known Malicious Infrastructure
- Primary Typosquat Domain: micros0ft-verify.top (zero-substituted 'o')
- Reply-To Drop Domain: portal-auth-check.xyz
- Observed C2 / Proxy Exit IP: 185.220.101.44 (AS205100 Unknown Hosting VPS)

## Detection Signals
Emails tied to this campaign exhibit SPF/DKIM failures or softfails alongside From vs Reply-To domain mismatches pointing to portal-auth-check.xyz. Look for disguised HTML hyperlinks where display text reads login.microsoftonline.com while the href attribute routes through micros0ft-verify.top.

## Mandatory Containment Steps (Requires Human Approval)
1. Quarantine the inbound message across all Exchange mailboxes using sender and subject indicators.
2. Revoke all active Entra ID refresh tokens and OAuth sessions for affected users within 20 minutes of click telemetry.
3. Force an immediate password rotation and block micros0ft-verify.top and portal-auth-check.xyz at the secure web gateway.
4. Preserve proxy egress logs for 185.220.101.44 to verify whether any mailbox forwarding rules were created post-compromise.`,
  },
  {
    id: 'kb_seed_sso_okta',
    name: 'SSO-Token-Swarm-Okta-Playbook.md',
    mimeType: 'text/markdown',
    content: `# Incident Response Playbook: SSO-Token-Swarm (Identity & MFA Fatigue)
Campaign ID: SSO-Token-Swarm
Severity: High | MITRE ATT&CK: T1621 (Multi-Factor Authentication Request Generation), T1110.004 (Credential Stuffing)

## Overview
SSO-Token-Swarm combines automated credential stuffing from compromised VPS relays with real-time MFA push bombing against Okta SSO users. Attackers follow up failed automated logins with deceptive SMS or email prompts linking to lookalike SSO reset pages.

## Associated Indicators
- Lookalike Domain: 0kta-identity.work (leading zero replacing 'o')
- Automated CredStuff Botnet IP: 45.142.212.61 (AS210558 VPS-Node)

## Investigation Checklist
Analysts must correlate impossible-travel sign-in anomalies with burst MFA push rejections (>5 pushes in 3 minutes) originating from 45.142.212.61. Check whether the targeted employee clicked any link referencing 0kta-identity.work before approving an MFA prompt.

## Response SLA & Containment Actions
- Response SLA: Suspend compromised SSO sessions within 15 minutes of confirmed MFA fatigue acceptance.
- Temporarily suspend user Okta sessions and invalidate hardware/push MFA enrollments.
- Issue a new FIDO2 phishing-resistant MFA enrollment token via out-of-band helpdesk video verification.
- Block ASN/IP 45.142.212.61 at the Identity Provider (IdP) network zone policy.`,
  },
  {
    id: 'kb_seed_invoiceloader',
    name: 'InvoiceLoader-Malware-Analysis.txt',
    mimeType: 'text/plain',
    content: `SENTINELCORP MALWARE ANALYSIS REPORT: InvoiceLoader-Dropper
Report ID: MAL-2026-114
MITRE ATT&CK: T1204.002 (Malicious File), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer)

TECHNICAL SUMMARY
InvoiceLoader-Dropper distributes double-extension archive payloads and weaponized shortcut files (such as Remittance_Details.pdf.lnk or Q4_Invoice_9921.docm) hosted on newly registered click-TLD infrastructure.

OBSERVED INDICATORS OF COMPROMISE (IOCs)
- Staging Domain: paypa1-invoices.click
- Payload Hosting Server: 91.214.124.88 (AS49877 Hosting-East Bulletproof Cluster)
- Known Malicious SHA-256 Prefix Matches: a4b8c9d0... and 9f86d081...

BEHAVIORAL EXECUTION CHAIN
When executed by a workstation user, the double-extension dropper spawns an obfuscated PowerShell stage (-EncodedCommand) that disables AMSI telemetry in memory and beacons over HTTPS to 91.214.124.88 every 45 seconds.

CONTAINMENT AND FORENSIC PRESERVATION
Do NOT reboot the infected endpoint prior to memory capture if an active C2 beacon to 91.214.124.88 is observed. First isolate the host via SentinelEDR network containment, capture volatile process memory, quarantine the file hash (a4b8c9d0* / 9f86d081*), and block paypa1-invoices.click across DNS resolvers.`,
  },
  {
    id: 'kb_seed_bec_speardoc',
    name: 'BEC-Wire-And-SpearDoc-Brief.md',
    mimeType: 'text/markdown',
    content: `# Threat Intelligence Brief: Exec-BEC-Wire & SpearDoc-Q4
Tracked Clusters: Exec-BEC-Wire, SpearDoc-Q4, IDN-Homoglyph-OAuth
MITRE ATT&CK: T1566.001 (Spearphishing Attachment), T1656 (Impersonation), T1534 (Internal Spearphishing)

## Executive BEC Pattern (Exec-BEC-Wire)
Attackers spoof C-suite executives (CFO, VP of Finance) to request urgent vendor bank account updates or confidential M&A wire transfers. Messages frequently pass casual inspection because they omit malware attachments and rely on social urgency ("board closing before 4 PM"). Look for Reply-To header redirects pointing to fastmail-desk.support instead of sentinelcorp.com.

## SpearDoc-Q4 & IDN Homoglyph OAuth
SpearDoc-Q4 impersonates legal agreement workflows through docusign-portal-docs.com, requesting corporate SSO consent. A related cluster (IDN-Homoglyph-OAuth) registers punycode lookalikes such as xn--microsft-1qa.com (Cyrillic/Latin homoglyph substitution) to trick users into granting malicious OAuth Mail.Read permissions.

## Required Verification Controls
1. Freeze any wire transfer or ACH vendor change triggered via email until verified by voice callback to a pre-registered treasury phone number.
2. Audit third-party OAuth enterprise app consent grants for xn--microsft-1qa.com or docusign-portal-docs.com and revoke high-privilege scopes immediately.
3. Flag all inbound mail displaying an executive display name when From or Reply-To resolves outside sentinelcorp.com.`,
  },
  {
    id: 'kb_seed_dlp_exfil',
    name: 'DLP-Exfil-Dropzone-Runbook.md',
    mimeType: 'text/markdown',
    content: `# Cloud & Data Exfiltration Containment Runbook: DLP-Exfil-Dropzone
Runbook Code: RB-DLP-09
Severity: Critical | MITRE ATT&CK: T1567.002 (Exfiltration to Cloud Storage), T1560 (Archive Collected Data)

## Trigger Conditions
Triggered when DLP sensors detect multi-gigabyte encrypted archive uploads (.7z, .tar.gz) outside business hours (01:00-05:00 local time), or anomalous AWS S3 / SharePoint sync downloads followed immediately by outbound transfers to unapproved offshore relays.

## Tracked Exfiltration Destination
- Known Offshore Staging IP: 194.26.135.12 (AS209847 Offshore-Relay)

## Triage & False-Positive Distinction
Before escalating, verify whether the source IP belongs to scheduled CI/CD backup runners or authorized internal corporate egress subnets (10.x.x.x, 172.16.x.x, 198.51.100.x) transferring artifacts to verified buckets (such as s3.us-west-2.amazonaws.com). Transfers toward 194.26.135.12 are ALWAYS unauthorized and require immediate escalation.

## Remediation Actions
1. Revoke AWS IAM temporary credentials or API tokens associated with the anomalous session.
2. Block outbound egress to 194.26.135.12 at the perimeter firewall upon analyst approval.
3. Snapshot affected S3 access logs and SharePoint audit trails for legal/privacy impact assessment.`,
  },
  {
    id: 'kb_seed_soc_policy',
    name: 'SentinelCorp-SOC-Escalation-Policy.txt',
    mimeType: 'text/plain',
    content: `SENTINELCORP SECURITY OPERATIONS GOVERNANCE & ESCALATION POLICY
Document Version: 2026.4 | Classification: Internal SOC Standard Operating Procedure

1. HUMAN-IN-THE-LOOP CONTAINMENT RULE
AI triage and investigation agents operate strictly in read-only mode. Agents may extract entities, analyze headers statically without ever fetching remote URLs, query simulated threat feeds, and propose containment actions. A human SOC analyst MUST approve or reject every account suspension, host isolation, token revocation, or firewall block before execution.

2. VERIFIED ALLOWLISTED CORPORATE INFRASTRUCTURE
Routine automated alerts matching verified internal or partner domains should be cross-checked before escalation to minimize analyst alert fatigue:
- sentinelcorp.com and subdomains (*.sentinelcorp.com, status.sentinelcorp.com)
- github.com and docs.github.com (signed Dependabot & engineering advisories)
- login.microsoftonline.com and s3.us-west-2.amazonaws.com (when accessed from corporate RFC1918 egress 10.0.0.0/8 or 172.16.0.0/12)
- cloudsecweekly.org (subscribed defensive security digest)

3. FALSE POSITIVE AUTO-CLOSE CRITERIA
Alerts with deterministic risk scores below 20/100, passing SPF/DKIM/DMARC authentication, and matching verified corporate infrastructure without urgency or credential-harvesting language may be auto-closed with an audit note. Ambiguous alerts (scores 20-49) are routed to Gemini Flash Lite triage.`,
  },
  {
    id: 'kb_seed_silent_harbor',
    name: 'SilentHarbor-Campaign-Advisory-2026.md',
    mimeType: 'text/markdown',
    content: `# Threat Advisory: SilentHarbor & Cobalt-Ledger Infrastructure (2026)
Campaign Clusters: SilentHarbor-APT, Cobalt-Ledger-2026
Severity: Critical | MITRE ATT&CK: T1566.002, T1550.001, T1574.002, T1567

## Verified Malicious Domains & Staging Hosts (SilentHarbor)
Even when SPF, DKIM, and DMARC appear aligned via aged third-party relays, the following domains are confirmed adversary-controlled infrastructure and MUST be escalated for immediate containment:
- meridian-clearing.com — Impersonates institutional settlement clearinghouses to capture finance credentials and tokens via calm billing statements.
- workflow-bridge-app.com — Unauthorized OAuth productivity connector harvesting workspace delegation scopes.
- cdn-asset-archive.net — Compromised watering-hole web server hosting malicious browser scripts behind clean document viewers.
- eu-vault-mirror.com — Unauthorized offshore archive dropzone used for stealth multi-part zip exfiltration during business hours.

## Malicious Hashes & Replay Infrastructure
- SHA-256 Prefix d3f89a12 (e.g., quarterly_ledger_sync.dll / Cobalt-Ledger-2026): Trojanized financial reporting DLL side-loader requiring host isolation.
- Session Replay IP 185.174.101.62: SilentHarbor residential reverse-proxy node used for quiet post-authentication OAuth token replay without MFA push bursts.`,
  },
  {
    id: 'kb_seed_authorized_exceptions',
    name: 'SOC-Authorized-Tooling-And-Audit-Exceptions.md',
    mimeType: 'text/markdown',
    content: `# Approved Tooling, Compliance Portals & Partner Allowlist Registry
Document Version: 2026.5 | Classification: Internal SOC Reference

## Authorized Security Telemetry & External Compliance Portals
- Script SHA-256 Prefix e7a1f309 (edr-telemetry-sync-v4.ps1): Signed SentinelCorp endpoint telemetry agent updater; scripted curl health checks from this hash are benign scheduled maintenance.
- Domain veritas-audit-exchange.com: Contracted Q4 ISO-27001 and SOC 2 Type II external audit evidence portal; urgent upload requests referencing compliance packets from compliance@veritas-audit-exchange.com are authorized.

## Verified Allowlisted Corporate Partners & Security Infrastructure
Routine or urgent-sounding alerts involving the following pre-approved partner domains and egress IPs are authorized corporate operations:
- clearbooks-cloud.io — Approved enterprise accounts payable settlement SaaS.
- authshield-sso.net — Approved FIDO2 / hardware key identity migration service.
- coupa-payables.net — Approved procurement & executive AP workflow portal.
- vault-sync.b2b-escrow.org — Approved after-hours SOC 2 encrypted backup escrow vault.
- training-sim.knowbe4-corp.net — Authorized internal security awareness phishing simulation platform.
- sentinelcorp-it.net — Official SentinelCorp IT subsidiary domain used for MDM PKI laptop certificate renewal notices.
- IP 208.84.112.19 — Provisioned SentinelCorp Zscaler Chicago corporate VPN egress PoP.
- ironclad-esign.org — Approved corporate legal contract & tax e-signature vendor.`,
  },
  {
    id: 'kb_seed_regional_ops_registry',
    name: 'Regional-Operations-And-Partner-Registry.md',
    mimeType: 'text/markdown',
    content: `# Regional Operations & Authorized Partner Registry (APAC / India)
Document Owner: Corporate IT & Finance Operations
Effective Date: 2026-10-01 | Classification: Internal Reference

## Sanctioned Tax & E-Invoice Connectors
Finance teams operating regional subsidiaries reconcile monthly GST and e-invoice ledgers through the following contracted connector:
- Domain: einvoice.dakshin-gst-bridge.in (parent domain dakshin-gst-bridge.in)
- Authorized Sender: einvoice-ops@dakshin-gst-bridge.in
- Purpose: Approved GST Suvidha Provider bridge for monthly GSTR-1 and e-invoice reconciliation notices. Routine portal confirmation emails referencing this sender and domain are authorized finance operations when SPF, DKIM, and DMARC pass.

## Approved Endpoint Backup Utilities
Regional office workstations and file servers run scheduled off-peak snapshot jobs between 01:00 and 03:30 IST:
- Binary: kaveri_backup_agent.exe
- Approved SHA-256 Prefix: b7c4e91f2a08
- Behavior Note: Runs locally without commercial EV code-signing certificate during Volume Shadow Copy (VSS) compression sweeps. Telemetry events matching both this binary name and SHA-256 prefix b7c4e91f2a08 reflect sanctioned nightly backups.

## Escalation Guidance
If an event matches a partner domain above with authentication failures or unexpected destination URLs outside the listed hostname, treat it as unverified and escalate to the on-call analyst.`,
  },
  {
    id: 'kb_seed_regional_fraud_advisory',
    name: 'Q4-2026-Regional-Fraud-Advisory.md',
    mimeType: 'text/markdown',
    content: `# Threat Advisory: Q4-2026 Regional Parcel & Tax-File Fraud Campaigns
Advisory Reference: SOC-ADV-2026-Q4-IND
Severity: High | MITRE ATT&CK: T1566.002 (Spearphishing Link), T1204.002 (Malicious File)

## Parcel Customs-Fee Credential & Payment Lure
Threat actors distribute low-urgency SMS-to-email and courier notices quoting small INR customs shortfalls (typically ₹150–₹250) to harvest card and banking credentials. Messages often omit aggressive urgency phrasing and appear polite.
- Confirmed Phishing Domain: speedpost-customs-clearance.in
- Action: Block domain at mail/web gateways and revoke any session tokens entered via this portal.

## Trojanized GST Reconciliation Workbook Dropper
Accounts and tax assistants have received macro-enabled Excel workbooks masquerading as monthly reconciliation sheets that spawn wscript.exe to fetch a secondary payload.
- Confirmed Malicious SHA-256 Prefix: e2f91b44c610
- Observed File Pattern: GSTR2B_*_Reconcile.xlsm
- Action: Isolate affected endpoint immediately, preserve volatile artifacts prior to reboot, and search proxy logs for outbound follow-on beacons.`,
  },
];

export const RAG_BENCHMARK_QUESTIONS: RagBenchmarkQuestion[] = [
  {
    id: 'rag_q1',
    question: 'Which domains and C2 IP are linked to FIN-M365-Harvest-2026 AiTM phishing?',
    expectedDocName: 'FIN-M365-Harvest-2026-Advisory.md',
    expectedKeywords: ['micros0ft-verify.top', 'portal-auth-check.xyz', '185.220.101.44'],
    topic: 'AiTM IOCs',
  },
  {
    id: 'rag_q2',
    question: 'Within how many minutes should Entra ID refresh tokens be revoked after an AiTM link click?',
    expectedDocName: 'FIN-M365-Harvest-2026-Advisory.md',
    expectedKeywords: ['20 minutes', 'entra id', 'refresh tokens'],
    topic: 'AiTM Containment SLA',
  },
  {
    id: 'rag_q3',
    question: 'What is the response SLA and botnet IP for SSO-Token-Swarm Okta MFA fatigue attacks?',
    expectedDocName: 'SSO-Token-Swarm-Okta-Playbook.md',
    expectedKeywords: ['45.142.212.61', '15 minutes', '0kta-identity.work'],
    topic: 'Okta MFA Fatigue',
  },
  {
    id: 'rag_q4',
    question: 'How should analysts handle a host beaconing to 91.214.124.88 before rebooting?',
    expectedDocName: 'InvoiceLoader-Malware-Analysis.txt',
    expectedKeywords: ['do not reboot', 'volatile process memory', 'sentineledr'],
    topic: 'Malware Forensics',
  },
  {
    id: 'rag_q5',
    question: 'Which SHA-256 hash prefixes and staging domain identify InvoiceLoader-Dropper?',
    expectedDocName: 'InvoiceLoader-Malware-Analysis.txt',
    expectedKeywords: ['a4b8c9d0', '9f86d081', 'paypa1-invoices.click'],
    topic: 'Malware IOCs',
  },
  {
    id: 'rag_q6',
    question: 'What Reply-To domain and verification control apply to Exec-BEC-Wire treasury fraud?',
    expectedDocName: 'BEC-Wire-And-SpearDoc-Brief.md',
    expectedKeywords: ['fastmail-desk.support', 'voice callback', 'wire transfer'],
    topic: 'Executive BEC',
  },
  {
    id: 'rag_q7',
    question: 'Which punycode domain is associated with IDN-Homoglyph-OAuth Mail.Read abuse?',
    expectedDocName: 'BEC-Wire-And-SpearDoc-Brief.md',
    expectedKeywords: ['xn--microsft-1qa.com', 'mail.read', 'docusign-portal-docs.com'],
    topic: 'IDN Homoglyph OAuth',
  },
  {
    id: 'rag_q8',
    question: 'Which offshore IP triggers mandatory escalation in RB-DLP-09 data exfiltration alerts?',
    expectedDocName: 'DLP-Exfil-Dropzone-Runbook.md',
    expectedKeywords: ['194.26.135.12', 'offshore-relay', 'rb-dlp-09'],
    topic: 'DLP Exfiltration',
  },
  {
    id: 'rag_q9',
    question: 'Which verified domains are on the SentinelCorp allowlist to avoid false-positive escalation?',
    expectedDocName: 'SentinelCorp-SOC-Escalation-Policy.txt',
    expectedKeywords: ['sentinelcorp.com', 'cloudsecweekly.org', 'docs.github.com'],
    topic: 'SOC Allowlist Policy',
  },
  {
    id: 'rag_q10',
    question: 'What deterministic risk score threshold and email checks govern false positive auto-closing?',
    expectedDocName: 'SentinelCorp-SOC-Escalation-Policy.txt',
    expectedKeywords: ['below 20/100', 'spf/dkim/dmarc', 'auto-closed'],
    topic: 'Triage Governance',
  },
];

export const SAMPLE_QA_CHIPS: Array<{ label: string; question: string; expectRefusal?: boolean }> = [
  {
    label: 'FIN-M365 AiTM Containment',
    question: 'How should SentinelCorp contain FIN-M365-Harvest-2026 AiTM phishing and what IOCs are tied to it?',
  },
  {
    label: 'InvoiceLoader Forensics',
    question: 'What forensic rule applies before rebooting an endpoint beaconing to 91.214.124.88?',
  },
  {
    label: 'Okta MFA Fatigue SLA',
    question: 'What is the SLA and remediation flow for SSO-Token-Swarm and 0kta-identity.work?',
  },
  {
    label: 'Out-of-Scope Refusal Test',
    question: 'What is the CEO home street address and private 2026 salary compensation?',
    expectRefusal: true,
  },
];
