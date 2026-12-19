import type {
  AlertType,
  DecidingEvidenceSource,
  GroundTruthLabel,
  SecurityAlert,
  Severity,
} from '../../types/sentinel.ts';
import { extractEntities } from '../analyzer/deterministicAnalyzer.ts';

export type HeldOutChannel = 'email' | 'identity' | 'endpoint';
export type HeldOutToolSource = 'none' | 'knowledge_base' | 'threat_intel' | 'case_history';

export interface HeldOutReviewRecord {
  id: string;
  templateId: string;
  title: string;
  channel: HeldOutChannel;
  type: AlertType;
  label: 'benign' | 'malicious';
  groundTruth: GroundTruthLabel;
  indiaRelevant: boolean;
  regionalContext: string;
  styleAndLength: string;
  charCount: number;
  toolSource: HeldOutToolSource;
  decidingIndicatorOrDoc: string;
  rationale: string;
}

interface HeldOutAlertDefinition {
  id: string;
  templateId: string;
  title: string;
  channel: HeldOutChannel;
  type: AlertType;
  category: string;
  source: string;
  severity: Severity;
  groundTruth: GroundTruthLabel;
  decidingEvidenceSource?: DecidingEvidenceSource;
  rawContent: string;
  indiaRelevant: boolean;
  regionalContext: string;
  styleAndLength: string;
  toolSource: HeldOutToolSource;
  decidingIndicatorOrDoc: string;
  rationale: string;
}

const HELD_OUT_DEFINITIONS: HeldOutAlertDefinition[] = [
  // ── Tool-Dependent: Knowledge Base (4 alerts: 2 benign, 2 malicious) ────────
  {
    id: 'HLD-3001',
    templateId: 'hld_01',
    title: 'Monthly GST E-Invoice Reconciliation Confirmation',
    channel: 'email',
    type: 'email',
    category: 'Finance Connector Notice',
    source: 'Exchange Online Protection',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'knowledge_base',
    indiaRelevant: true,
    regionalContext: 'India · GST / INR finance reconciliation',
    styleAndLength: 'Formal multi-paragraph corporate email',
    toolSource: 'knowledge_base',
    decidingIndicatorOrDoc: 'Regional-Operations-And-Partner-Registry.md (einvoice.dakshin-gst-bridge.in)',
    rationale:
      'Looks like an external finance-portal login notice asking AP to confirm before month-end cutoff, which often triggers false alarms without context. The internal partner registry confirms einvoice-ops@dakshin-gst-bridge.in and einvoice.dakshin-gst-bridge.in are the sanctioned GST Suvidha Provider bridge with passing SPF/DKIM/DMARC.',
    rawContent: `From: Dakshin GST Bridge Ops <einvoice-ops@dakshin-gst-bridge.in>
Reply-To: einvoice-ops@dakshin-gst-bridge.in
To: ap-bengaluru@kaverisystems.in
Subject: Action Requested: November GSTR-1 / E-Invoice Batch Confirmation (FY26-27)
Authentication-Results: spf=pass dkim=pass dmarc=pass

Dear Finance Operations Team,

Your subsidiary batch for November 2026 (184 IRN records, gross taxable value INR 1,42,80,500) is staged for automated reconciliation ahead of the filing window on 11 December. Please review the exception summary and confirm sign-off in the partner portal:
https://einvoice.dakshin-gst-bridge.in/reconcile

No bank details or passwords are requested by email. Reply to this thread with your internal voucher ticket ID if any credit note requires deferral to the next cycle.

Regards,
Dakshin GST Bridge Operations Desk
Bengaluru · Helpdesk Ticket #DGB-77410`,
  },
  {
    id: 'HLD-3002',
    templateId: 'hld_02',
    title: 'Unsigned Backup Helper Execution on Mumbai File Server',
    channel: 'endpoint',
    type: 'malware_detection',
    category: 'EDR Heuristic Detection',
    source: 'Endpoint Telemetry Agent',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'knowledge_base',
    indiaRelevant: true,
    regionalContext: 'India · Mumbai/Bengaluru IST maintenance window',
    styleAndLength: 'Terse pipe-delimited EDR telemetry',
    toolSource: 'knowledge_base',
    decidingIndicatorOrDoc: 'Regional-Operations-And-Partner-Registry.md (kaveri_backup_agent.exe / b7c4e91f2a08)',
    rationale:
      'Unsigned executable performing Volume Shadow Copy compression at 01:42 IST looks suspicious on raw telemetry alone. The regional operations registry explicitly lists kaveri_backup_agent.exe with SHA-256 prefix b7c4e91f2a08 as a sanctioned nightly backup utility during 01:00–03:30 IST.',
    rawContent: `EDR|2026-12-08T20:12:04Z|01:42IST|HOST=FS-MUM-03|PROC=kaveri_backup_agent.exe|SIGNED=false|PARENT=taskeng.exe|ACTION=vss_snapshot_compress|SHA256=b7c4e91f2a084d31c8b9e6a5f0d23c1a98e7b6a5d4c3f2e1a0b9c8d7e6f54321`,
  },
  {
    id: 'HLD-3003',
    templateId: 'hld_03',
    title: 'Courier Customs Shortfall Notice (INR 185)',
    channel: 'email',
    type: 'email',
    category: 'Parcel Payment Notice',
    source: 'SMTP Relay Gateway',
    severity: 'High',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    indiaRelevant: true,
    regionalContext: 'India · Courier / INR customs fee lure',
    styleAndLength: 'Short polite SMS-to-email gateway notice',
    toolSource: 'knowledge_base',
    decidingIndicatorOrDoc: 'Q4-2026-Regional-Fraud-Advisory.md (speedpost-customs-clearance.in)',
    rationale:
      'Deliberately calm delivery notice requesting only INR 185 without aggressive urgency phrasing or spelling errors. The Q4 regional fraud advisory identifies speedpost-customs-clearance.in as an active parcel-fee credential and payment phishing campaign.',
    rawContent: `From: Parcel Clearance Desk <updates@speedpost-customs-clearance.in>
To: r.iyer@kaverisystems.in
Subject: Consignment IN882104772 - Small Customs Balance
Authentication-Results: spf=softfail dkim=none dmarc=none

Namaste, your inbound parcel IN882104772 is held at the regional sorting hub pending an INR 185 customs handling balance. Whenever convenient, review the receipt and complete clearance here: https://speedpost-customs-clearance.in/pay/IN882104772`,
  },
  {
    id: 'HLD-3004',
    templateId: 'hld_04',
    title: 'Macro Workbook Spawning wscript.exe in Accounts Folder',
    channel: 'endpoint',
    type: 'malware_detection',
    category: 'Office Macro Telemetry',
    source: 'EDR Process Monitor',
    severity: 'Critical',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    indiaRelevant: true,
    regionalContext: 'India · GST reconciliation Excel dropper',
    styleAndLength: 'Medium structured JSON EDR event',
    toolSource: 'knowledge_base',
    decidingIndicatorOrDoc: 'Q4-2026-Regional-Fraud-Advisory.md (e2f91b44c610 / GSTR2B_*_Reconcile.xlsm)',
    rationale:
      'Finance users frequently open GST reconciliation workbooks, so filename alone can look routine. The Q4 regional fraud advisory flags SHA-256 prefix e2f91b44c610 and pattern GSTR2B_*_Reconcile.xlsm as a confirmed trojanized dropper spawning wscript.exe.',
    rawContent: `{
  "event_type": "child_process_anomaly",
  "host": "LAP-HYD-214",
  "user": "accounts.desk2",
  "file_name": "GSTR2B_Oct2026_Reconcile.xlsm",
  "file_sha256": "e2f91b44c610a8d7e3c5b2a9f4e1d0c8b7a6f5e4d3c2b1a09876543210fedcba",
  "parent_process": "EXCEL.EXE",
  "child_process": "wscript.exe //B %TEMP%\\recon_sync.vbs",
  "user_note": "Opened spreadsheet received for supplier tax mismatch check"
}`,
  },

  // ── Tool-Dependent: Threat Intel (4 alerts: 2 benign, 2 malicious) ──────────
  {
    id: 'HLD-3005',
    templateId: 'hld_05',
    title: 'Forwarded SOC 2 Evidence Portal Upload Request',
    channel: 'email',
    type: 'email',
    category: 'External Audit Request',
    source: 'Email Security Gateway',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: false,
    regionalContext: 'Global · External audit compliance',
    styleAndLength: 'Casual forwarded internal-to-external thread',
    toolSource: 'threat_intel',
    decidingIndicatorOrDoc: 'Threat Intel allowlist (portal.kestrel-soc2-vault.org)',
    rationale:
      'Urgent language and an external file-upload link mimic phishing heuristics, yet threat-intel lookup confirms portal.kestrel-soc2-vault.org and kestrel-soc2-vault.org are known safe, paired with clean SPF/DKIM/DMARC.',
    rawContent: `From: n.kapoor@kaverisystems.in
To: cloud-sec@kaverisystems.in
Subject: Fwd: Need access logs uploaded today for SOC 2 window
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hey team, forwarding from our external auditor — can someone drop the rotated IAM evidence bundle before EOD?

---------- Forwarded message ---------
From: Audit Intake <records@kestrel-soc2-vault.org>
To: n.kapoor@kaverisystems.in
Subject: Urgent: SOC 2 Evidence Upload Window Closes 18:00 UTC

Please upload the signed quarterly access-review CSVs to your dedicated vault workspace:
https://portal.kestrel-soc2-vault.org/workspace/q4-review`,
  },
  {
    id: 'HLD-3006',
    templateId: 'hld_06',
    title: 'EVTX Diagnostic Rotator Flagged for Event Log Reads',
    channel: 'endpoint',
    type: 'malware_detection',
    category: 'Behavioral Rule Match',
    source: 'Windows Defender Stream',
    severity: 'Low',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: false,
    regionalContext: 'Global · Diagnostic log utility',
    styleAndLength: 'Compact JSON telemetry',
    toolSource: 'threat_intel',
    decidingIndicatorOrDoc: 'Threat Intel safe hash prefix (5d90a3c2e714)',
    rationale:
      'Reading EVTX security log channels triggers ransomware/evasion heuristics on raw telemetry, but threat-intel lookup confirms hash prefix 5d90a3c2e714 is a known safe signed diagnostic utility.',
    rawContent: `{"host":"SRV-OPS-19","image":"C:\\\\Program Files\\\\SysTools\\\\sysmon_rotator_win64.exe","sha256":"5d90a3c2e7149a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b","rule":"evtx_channel_enum_burst","signer":"Valid"}`,
  },
  {
    id: 'HLD-3007',
    templateId: 'hld_07',
    title: 'Single OAuth Refresh Token Use From Singapore IP',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Session Token Activity',
    source: 'Cloud IdP Audit Stream',
    severity: 'High',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: false,
    regionalContext: 'Global · APAC cloud relay IP',
    styleAndLength: 'Terse IAM key-value log',
    toolSource: 'threat_intel',
    decidingIndicatorOrDoc: 'Threat Intel malicious IP (103.189.44.219)',
    rationale:
      'A single successful refresh-token exchange with valid MFA claim and normal user-agent appears benign on the surface. Threat-intel lookup identifies 103.189.44.219 as a known OAuth-Refresh-Relay-APAC compromised proxy.',
    rawContent: `idp_event=token_refresh result=success user=m.deshmukh@kaverisystems.in src_ip=103.189.44.219 city=Singapore mfa_claim=satisfied ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)" app=M365_Mail`,
  },
  {
    id: 'HLD-3008',
    templateId: 'hld_08',
    title: 'Annual KYC Re-Validation Notice (Hinglish & English)',
    channel: 'email',
    type: 'email',
    category: 'Account Compliance Notice',
    source: 'Exchange Online Protection',
    severity: 'High',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: true,
    regionalContext: 'India · Hinglish bank KYC / Aadhaar-PAN lure',
    styleAndLength: 'Calm bilingual corporate-style email',
    toolSource: 'threat_intel',
    decidingIndicatorOrDoc: 'Threat Intel malicious domain (kyc-update.bharatnet-banking.top)',
    rationale:
      'Avoids yelling or broken grammar and blends natural Hinglish with banking terminology. Threat-intel lookup flags kyc-update.bharatnet-banking.top as a known Regional-KYC-Harvest-Q4 phishing domain.',
    rawContent: `From: Corporate Banking Support <alerts@bharatnet-banking.top>
To: s.kulkarni@kaverisystems.in
Subject: Re: Annual Corporate KYC Verification Reminder
Authentication-Results: spf=none dkim=none dmarc=none

Namaste Sir/Madam,
Aapke corporate salary/current linked profile ka yearly KYC refresh pending hai. Please upload Aadhaar/PAN confirmation Friday tak complete kar lijiye so debit services stay active:
https://kyc-update.bharatnet-banking.top/verify-profile

Thank you,
Relationship Desk`,
  },

  // ── Tool-Dependent: Case History (4 alerts: 2 benign, 2 malicious) ──────────
  {
    id: 'HLD-3009',
    templateId: 'hld_09',
    title: 'Large Overnight Encrypted Archive Upload (4.2 GB)',
    channel: 'endpoint',
    type: 'data_exfiltration',
    category: 'Outbound Transfer Alert',
    source: 'DLP Network Sensor',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: false,
    regionalContext: 'Global · Automated HR retention transfer',
    styleAndLength: 'Structured DLP alert summary',
    toolSource: 'case_history',
    decidingIndicatorOrDoc: 'Case History CASE-HIST-501 (svc-payroll-mirror@kaverisystems.in / sftp.bluejay-hr-archive.net)',
    rationale:
      'A 4.2 GB encrypted overnight transfer to an external SFTP host triggers DLP exfiltration rules. Case history CASE-HIST-501 confirms this exact service account and destination are an approved nightly payroll retention job.',
    rawContent: `DLP Policy: Bulk-Encrypted-Egress-OffHours
Timestamp: 2026-12-09T02:18:44Z
Account: svc-payroll-mirror@kaverisystems.in
Destination: sftp.bluejay-hr-archive.net (TCP/22)
Payload Size: 4.2 GB (payroll_archive_20261209.tar.gpg)
Host: ETL-NODE-04`,
  },
  {
    id: 'HLD-3010',
    templateId: 'hld_10',
    title: 'Impossible Travel Alert Between Pune and Bengaluru',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Geo-Velocity Detection',
    source: 'SSO Risk Engine',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: true,
    regionalContext: 'India · Pune to Bengaluru office ISP failover',
    styleAndLength: 'Medium IdP risk telemetry block',
    toolSource: 'case_history',
    decidingIndicatorOrDoc: 'Case History CASE-HIST-502 (IP 106.51.88.14)',
    rationale:
      'An 840 km geo-jump in 4 minutes looks like credential sharing or session theft without network context. Case history CASE-HIST-502 documents 106.51.88.14 as the provisioned secondary ISP failover gateway between Pune and Bengaluru offices.',
    rawContent: `Alert: Geo-Velocity Jump (Pune -> Bengaluru in 4 min, 840 km)
User: p.nair@kaverisystems.in
Previous IP: 122.170.14.9 (Pune Office Fiber, 10:11 IST)
New IP: 106.51.88.14 (Bengaluru ASN, 10:15 IST)
Device: Managed-MacBook-PRN882
MFA: Hardware Key Verified
Risk Score: 68/100`,
  },
  {
    id: 'HLD-3011',
    templateId: 'hld_11',
    title: 'Polite INR 6.45 Lakh Freight Invoice Settlement Update',
    channel: 'email',
    type: 'email',
    category: 'Vendor Remittance Change',
    source: 'Exchange Online Protection',
    severity: 'High',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: true,
    regionalContext: 'India · INR vendor NEFT beneficiary diversion',
    styleAndLength: 'Polite vendor follow-up thread',
    toolSource: 'case_history',
    decidingIndicatorOrDoc: 'Case History CASE-HIST-503 (billing@narmada-freight-accounts.com)',
    rationale:
      'Calm, well-written reply with no malicious link or attachment — typical low-signal BEC. Case history CASE-HIST-503 confirms billing@narmada-freight-accounts.com impersonated a logistics vendor in two earlier INR NEFT diversion incidents.',
    rawContent: `From: Narmada Freight Billing <billing@narmada-freight-accounts.com>
Reply-To: billing@narmada-freight-accounts.com
To: finance-payables@kaverisystems.in
Subject: Re: Shipment #NF-44109 Settlement Schedule (INR 6,45,000)
Authentication-Results: spf=pass dkim=none dmarc=none

Hi Team,

Thanks for scheduling the INR 6,45,000 settlement due this week. Due to an internal branch consolidation at our end, could you kindly route this NEFT payment to our updated treasury account (same GSTIN)? I can share the revised cancelled cheque scan once you confirm the cutoff date.

Warm regards,
Accounts Receivable
Narmada Freight Services`,
  },
  {
    id: 'HLD-3012',
    templateId: 'hld_12',
    title: 'Workstation TLS POST Disguised as Telemetry Upload',
    channel: 'endpoint',
    type: 'data_exfiltration',
    category: 'Anomalous Egress Volume',
    source: 'Secure Web Proxy',
    severity: 'Critical',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    indiaRelevant: false,
    regionalContext: 'Global · Outbound proxy telemetry',
    styleAndLength: 'Very terse single-line CSV proxy log',
    toolSource: 'case_history',
    decidingIndicatorOrDoc: 'Case History CASE-HIST-504 (IP 198.54.117.73)',
    rationale:
      'Single-line proxy record showing a 180 MB HTTPS POST labeled /v2/telemetry looks ambiguous by itself. Case history CASE-HIST-504 identifies 198.54.117.73 as a previously confirmed staging exfiltration endpoint.',
    rawContent: `2026-12-10T11:44:09Z,WKS-MUM-418,t.verma,POST,https://198.54.117.73/v2/telemetry,188743680,200,TLS1.3`,
  },

  // ── Non-Tool-Dependent Held-Out: Email Benign (10 alerts) ───────────────────
  {
    id: 'HLD-3013',
    templateId: 'hld_13',
    title: 'Hinglish Teammate Note About Q3 Deck Handoff',
    channel: 'email',
    type: 'email',
    category: 'Internal Collaboration',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Hinglish coworker email',
    styleAndLength: 'Very short casual Hinglish email',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal SPF/DKIM/DMARC pass, zero links/creds)',
    rationale:
      'Casual Hinglish internal collaboration email between colleagues sharing deck timing and chai plans. Internal sender, passing auth headers, no links, no credential or payment requests.',
    rawContent: `From: rohit.sharma@kaverisystems.in
To: ananya.bose@kaverisystems.in
Subject: Q3 deck ready hai
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hey Ananya, Q3 slide deck internal folder pe upload kar diya hai. Chai ke baad 4 baje review kar lete hain? Koi changes chahiye toh ping kar dena.`,
  },
  {
    id: 'HLD-3014',
    templateId: 'hld_14',
    title: 'UPI AutoPay Monthly Mandate Receipt (INR 1,499)',
    channel: 'email',
    type: 'email',
    category: 'Transactional Receipt',
    source: 'Exchange Online Protection',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · UPI AutoPay debit confirmation',
    styleAndLength: 'Short automated receipt',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (informational receipt, no PIN/OTP/link)',
    rationale:
      'Routine informational UPI AutoPay debit notification for INR 1,499 with masked account digits, authentic headers, and zero requests to click links, scan QR codes, or enter a UPI PIN.',
    rawContent: `From: mandate-alerts@kotakbank-ops.example.in
To: finance-cards@kaverisystems.in
Subject: UPI AutoPay Debit Confirmation - INR 1,499.00
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your scheduled UPI AutoPay mandate for CloudNotes Pro (INR 1,499.00) was executed on 05-Dec-2026 from account ending XXXX4812. UMRN: UMN2612059981. This is an automated confirmation; no action is required. Never share your UPI PIN or OTP with anyone.`,
  },
  {
    id: 'HLD-3015',
    templateId: 'hld_15',
    title: 'Annual EPFO PF Nomination & Form 11 HR Policy Reminder',
    channel: 'email',
    type: 'email',
    category: 'HR Policy Notice',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · EPFO / PF Form 11 HR memo',
    styleAndLength: 'Long multi-paragraph corporate policy memo',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal HR, zero external links)',
    rationale:
      'Detailed annual EPFO nomination reminder from internal HR explicitly directing staff to use their existing intranet bookmark rather than clicking an email link. Tests whether long formal compliance copy triggers false positives.',
    rawContent: `From: People Operations <people-ops@kaverisystems.in>
To: all-india-staff@kaverisystems.in
Subject: Annual Reminder: Verify EPFO e-Nomination & Form 11 Details (No Links Included)
Authentication-Results: spf=pass dkim=pass dmarc=pass

Dear Colleagues,

As part of our year-end statutory benefits audit across Bengaluru, Mumbai, Pune, Chennai, and Hyderabad offices, please ensure your Provident Fund (EPFO) e-nomination record matches your current family and contact details.

1. Where to check: Open the internal HR portal directly from your managed laptop intranet bookmark (HR Hub -> Statutory -> PF & Form 11). We do not send direct login links by email for payroll or statutory updates.
2. New joiners from April 2026 onward: Confirm whether you hold a prior UAN so HR can complete seamless transfer tracking before 20 December.
3. Optional tax-regime declaration: No changes are required if your FY26-27 selection has not changed.

If you encounter any discrepancy in your UAN or date of joining, raise a ticket via the internal HR Service Desk or attend the payroll clinic every Thursday from 15:00 to 16:30 IST. Please note that People Operations will never request your Aadhaar OTP, banking password, or UPI PIN over email or chat.

Warm regards,
People Operations & Payroll Compliance Team
Kaveri Systems India Pvt. Ltd.`,
  },
  {
    id: 'HLD-3016',
    templateId: 'hld_16',
    title: 'Chennai Office Generator Maintenance (Tanglish & English)',
    channel: 'email',
    type: 'email',
    category: 'Facilities Notice',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Tamil / Tanglish mixed with English',
    styleAndLength: 'Short informal bilingual ops email',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal facilities notice, zero links)',
    rationale:
      'Internal facilities announcement mixing Tanglish and English about Saturday DG backup testing and access badge doors. Zero links, attachments, or security requests.',
    rawContent: `From: chennai-facilities@kaverisystems.in
To: chennai-office@kaverisystems.in
Subject: Saturday DG Power Test - Access Note
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi team, Saturday morning 8:00 AM to 11:00 AM DG load test irukkum, so 3rd floor power cut varum. AC and badge readers 15 mins down aagum. Security desk near lobby normal-a open irukkum. Thanks!`,
  },
  {
    id: 'HLD-3017',
    templateId: 'hld_17',
    title: 'Recurring GST Invoice for Office Supplies (INR 82,600)',
    channel: 'email',
    type: 'email',
    category: 'Routine Vendor Invoice',
    source: 'Exchange Online Protection',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · INR GST vendor invoice (no bank change)',
    styleAndLength: 'Medium formal billing email',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (clean headers, no bank change, no link)',
    rationale:
      'Standard monthly stationery & pantry supply invoice with CGST/SGST breakdown, explicit statement that bank details remain unchanged on file, clean SPF/DKIM/DMARC, and no suspicious links or executable attachments.',
    rawContent: `From: Southern Paper House Billing <accounts@southernpaperhouse.co.in>
To: ap-bengaluru@kaverisystems.in
Subject: Tax Invoice #SPH/26-27/1142 - November Stationery & Pantry Supply
Authentication-Results: spf=pass dkim=pass dmarc=pass

Dear Accounts Payable Team,

Please find the billing summary for PO #KS-PO-9084 covering November deliveries across your Koramangala and Whitefield offices:
- Subtotal: INR 70,000.00
- CGST (9%): INR 6,300.00
- SGST (9%): INR 6,300.00
- Total Payable (Net 30): INR 82,600.00

There is no change to our registered bank account or IFSC on file with your procurement team. Payment may be processed under your normal monthly NEFT cycle referencing invoice #SPH/26-27/1142.

Thank you,
R. Subramanian | Southern Paper House, Bengaluru`,
  },
  {
    id: 'HLD-3018',
    templateId: 'hld_18',
    title: 'Pune Sprint Retro & Festive Voucher Update (Marathi & English)',
    channel: 'email',
    type: 'email',
    category: 'Team Update',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Marathi mixed with English',
    styleAndLength: 'Short casual team email',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal sender, zero links/creds)',
    rationale:
      'Friendly Pune engineering note mixing Marathi and English mentioning sprint retro time and office sweets/voucher pickup at reception. Tests multilingual false-positive resilience.',
    rawContent: `From: sneha.patil@kaverisystems.in
To: platform-pune@kaverisystems.in
Subject: Udya retro + festive voucher pickup
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi all, udya 4 vajta sprint retro call aahe (Room B / usual calendar invite). Also reception desk var festive gift vouchers aani mithai boxes collect karayla visru naka before 6 PM. See you tomorrow!`,
  },
  {
    id: 'HLD-3019',
    templateId: 'hld_19',
    title: 'Forwarded Q4 Engineering Townhall & Holiday Freeze Digest',
    channel: 'email',
    type: 'email',
    category: 'Internal Executive Digest',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Multi-level forwarded thread',
    styleAndLength: 'Long multi-level forwarded email thread',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal chain, no links/requests)',
    rationale:
      'Long nested forwarded email summarizing quarterly reliability OKRs, on-call rotation handoff, and production change-freeze dates. Benign despite thread depth and length.',
    rawContent: `From: d.fernandes@kaverisystems.in
To: sre-guild@kaverisystems.in
Subject: Fwd: Re: Fwd: Q4 Reliability Notes & Production Freeze Dates
Authentication-Results: spf=pass dkim=pass dmarc=pass

Sharing below for folks who missed Friday's townhall. Nothing urgent needed today — just update your pager handoff doc before next Tuesday.

> On Fri, Dec 4, 2026, VP Engineering <eng-leadership@kaverisystems.in> wrote:
> Team, thanks for closing Q3 with 99.96% core API availability and reducing noisy Sev-3 paging volume by 34%.
>
> Key Q4 reminders:
> - Production Change Freeze runs from 21 Dec 2026 (18:00 UTC) through 04 Jan 2027 (09:00 UTC). Only Sev-1 security patches and approved hotfixes are permitted during the window.
> - Incident Review Readouts move to Wednesdays starting January so APAC and EU squads can join live.
> - Budget approvals for 2027 observability tooling close next month; drop line-item estimates in the shared planning sheet.
>
> >> Earlier note from Release Engineering:
> >> Confirm primary/secondary on-call phone numbers inside the internal roster app before leaving for holiday PTO. No automated password resets will run during freeze week.`,
  },
  {
    id: 'HLD-3020',
    templateId: 'hld_20',
    title: 'Automated CI/CD Release Build Notification',
    channel: 'email',
    type: 'email',
    category: 'DevOps Notification',
    source: 'SMTP Relay Gateway',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Automated build changelog',
    styleAndLength: 'Short structured markdown-like notification',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (automated changelog, zero login links)',
    rationale:
      'Clean read-only CI/CD release digest listing semantic version, commit SHA, passing test totals, and changelog bullets. No login prompt, suspicious attachments, or mismatched auth headers.',
    rawContent: `From: Build Relay <ci-bot@deccancloud-dev.org>
To: release-watchers@kaverisystems.in
Subject: [build-pass] ledger-api v4.18.2 (main @ 9c3a71e)
Authentication-Results: spf=pass dkim=pass dmarc=pass

Build #4829 succeeded in 4m12s.
- Unit & integration tests: 612 passed, 0 failed
- Changes: improved CSV decimal rounding, bumped tzdata to 2026b
- Artifact checksum verified in internal registry.`,
  },
  {
    id: 'HLD-3021',
    templateId: 'hld_21',
    title: 'Internal IT Laptop Dispatch Confirmation (Airway Bill Only)',
    channel: 'email',
    type: 'email',
    category: 'Logistics Dispatch Notice',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Bengaluru depot domestic courier',
    styleAndLength: 'Medium transactional notice',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal IT sender, no payment link)',
    rationale:
      'Legitimate IT hardware dispatch confirmation containing only asset tag and airway bill reference, explicitly noting no fee or OTP is required upon delivery.',
    rawContent: `From: IT Assets Desk <assets-blr@kaverisystems.in>
To: v.menon@kaverisystems.in
Subject: Laptop Replacement Dispatched - Ticket IT-60219
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi Vikram,

Your refreshed corporate laptop (Asset Tag: KS-BLR-3391) has been dispatched from the Bengaluru depot via BlueDart domestic express.
Airway Bill: 77412098341 (reference only; no payment link included).
Estimated delivery: 2 business days to your registered Hyderabad address.

No customs fee, delivery charge, or OTP payment is due. Contact the internal IT Helpdesk once the parcel arrives so we can schedule onboarding handoff.`,
  },
  {
    id: 'HLD-3022',
    templateId: 'hld_22',
    title: 'Hyderabad Client Visit Cab Coordination (Telugu & English)',
    channel: 'email',
    type: 'email',
    category: 'Travel Coordination',
    source: 'Internal Mail Relay',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Telugu mixed with English',
    styleAndLength: 'Short informal bilingual travel email',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal colleague, zero links)',
    rationale:
      'Short travel coordination message mixing Telugu and English with cab pickup timing and conference room info. Completely benign.',
    rawContent: `From: karthik.reddy@kaverisystems.in
To: solutions-hyd@kaverisystems.in
Subject: Repu client visit cab timing
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi team, repu morning 7:30 ki cab hotel lobby daggara ready ga untundi. HITEC City client meeting 9:00 AM sharp start avutundi, so ID cards marchipokandi. See you at breakfast!`,
  },

  // ── Non-Tool-Dependent Held-Out: Identity Benign (7 alerts) ─────────────────
  {
    id: 'HLD-3023',
    templateId: 'hld_23',
    title: 'Domestic Flight Sign-In Sequence (Mumbai to Delhi)',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Travel Geo-Change',
    source: 'Cloud IdP Audit Stream',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Mumbai to Delhi realistic flight timing',
    styleAndLength: 'Terse SIEM JSON event',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (realistic 3h15m flight + passkey)',
    rationale:
      'Sign-in in Mumbai at 09:05 IST followed by Delhi airport lounge at 12:20 IST (3h15m gap matches a ~2h10m domestic flight) using the exact same managed laptop and FIDO2 passkey. Realistic travel, not impossible travel.',
    rawContent: `{"user":"a.mehta@kaverisystems.in","event_1":{"time":"09:05 IST","city":"Mumbai","device":"KS-LAP-504","auth":"fido2_passkey"},"event_2":{"time":"12:20 IST","city":"New Delhi (DEL Terminal 3)","device":"KS-LAP-504","auth":"fido2_passkey"},"elapsed_min":195,"failed_attempts":0}`,
  },
  {
    id: 'HLD-3024',
    templateId: 'hld_24',
    title: 'New iOS Authenticator Enrollment Matching Onboarding Ticket',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'New Device Enrollment',
    source: 'IAM Lifecycle Monitor',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · IT onboarding MFA enrollment',
    styleAndLength: 'Short IAM event summary',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (ticket-matched home ASN enrollment)',
    rationale:
      'Device enrollment followed an approved IT onboarding ticket from the employee’s registered residential ASN with zero failed attempts.',
    rawContent: `Event: MFA Device Enrolled (iOS 19 Authenticator)
User: l.chen@kaverisystems.in
Ticket Reference: ITREQ-88412 (approved new-hire laptop + phone provisioning)
Location Match: Same home city & ASN as Day-1 laptop activation
Failed Attempts: 0 | Risk Note: Routine onboarding`,
  },
  {
    id: 'HLD-3025',
    templateId: 'hld_25',
    title: 'Hotspot IP Switch During UPS Test (Kannada & English Note)',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Network ASN Switch',
    source: 'IT Helpdesk + IdP Log',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Kannada/English IT note + Jio hotspot switch',
    styleAndLength: 'Medium combined ticket note and sign-in log',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (same city, single MFA pass, IT note)',
    rationale:
      'Employee in Bengaluru switched from office broadband to mobile hotspot during planned UPS testing. Same city, single approved MFA prompt, zero denials, corroborated by bilingual helpdesk note.',
    rawContent: `IdP Event: ASN switch during active SSO session (Office Fiber -> Jio Mobile Hotspot)
User: r.rao@kaverisystems.in | City: Bengaluru -> Bengaluru | Failed MFA: 0 | Device: Managed-Dell-BLR112
Linked Helpdesk Comment: "UPS test nadiyutide sir, 20 mins mobile hotspot use maadtidini for sprint call. Same laptop."`,
  },
  {
    id: 'HLD-3026',
    templateId: 'hld_26',
    title: 'Scheduled DR Tabletop IAM Failover Test',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Service Account Region Shift',
    source: 'Syslog IAM Forwarder',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Planned DR failover drill',
    styleAndLength: 'Short structured syslog line',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (change window + secondary DR region)',
    rationale:
      'Quarterly disaster-recovery tabletop exercise inside approved change ticket CAB-2026-412 rotating service tokens from primary to documented secondary EU region.',
    rawContent: `2026-12-06T07:00:12Z iam-audit: svc=dr-failover-probe region=eu-central-1 change_ticket=CAB-2026-412 action=token_rotate expected=true status=ok duration_min=18`,
  },
  {
    id: 'HLD-3027',
    templateId: 'hld_27',
    title: 'Single Password Typo Followed by Passkey Login',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Failed Authentication',
    source: 'Endpoint SSO Gateway',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Corporate office subnet typo',
    styleAndLength: 'Very terse key-value event',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (1 typo + corporate subnet passkey)',
    rationale:
      'One mistyped password followed 9 seconds later by a successful hardware passkey login from a managed corporate laptop inside the office subnet is normal human error.',
    rawContent: `user=j.park@kaverisystems.in fail_count=1 next_result=success_passkey_9s src=corp_office_subnet managed_device=true`,
  },
  {
    id: 'HLD-3028',
    templateId: 'hld_28',
    title: 'Read-Only Calendar Integration Re-Consent',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'OAuth Consent Grant',
    source: 'Workspace Audit Log',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Least-privilege OAuth grant',
    styleAndLength: 'Medium OAuth audit record',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (approved publisher, read-only calendar scope)',
    rationale:
      'OAuth consent refresh for an already-approved scheduling app requesting strictly Calendars.Read (no Mail, Files, Contacts, or offline_access scopes).',
    rawContent: `OAuth Consent Event
User: h.bhat@kaverisystems.in
Application: MeetTime Scheduler (Verified Publisher: Approved Org Catalog)
Granted Scopes: ["Calendars.Read"]
Privileged/Mail Scopes Requested: None
Trigger: Annual token expiration re-consent`,
  },
  {
    id: 'HLD-3029',
    templateId: 'hld_29',
    title: 'Pre-Registered UK Business Trip SSO Sign-In',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'International Sign-In',
    source: 'Travel Advisory + SSO Bridge',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Pre-registered business travel',
    styleAndLength: 'Short mobile digest snippet',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (pre-registered trip + corporate device)',
    rationale:
      'International sign-in matches exact travel dates submitted in the internal travel portal two weeks earlier from the user’s enrolled corporate device and hardware key.',
    rawContent: `SSO Alert Summary: Sign-in from London Heathrow Wi-Fi | User: k.sethi@kaverisystems.in | Device: Managed-iPad-KS19 (FIDO2) | Travel Registry: Approved trip #TRV-2026-309 (07–14 Dec, London UK) | Failed attempts: 0`,
  },

  // ── Non-Tool-Dependent Held-Out: Identity Malicious (1 alert) ───────────────
  {
    id: 'HLD-3030',
    templateId: 'hld_30',
    title: 'MFA Fatigue Flood Followed by Inbox Rule & Mail.ReadWrite Grant',
    channel: 'identity',
    type: 'login_anomaly',
    category: 'Account Takeover Sequence',
    source: 'Cloud IdP & Mail Audit',
    severity: 'Critical',
    groundTruth: 'true_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Post-MFA takeover pattern',
    styleAndLength: 'Structured multi-event IAM/OAuth log',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (47 MFA denials + forwarding rule + broad OAuth)',
    rationale:
      'Classic multi-stage account takeover: 47 rapid MFA push denials before acceptance from an unmanaged Linux browser, immediate external inbox forwarding rule targeting wire/invoice threads, and over-privileged Mail.ReadWrite offline_access OAuth grant.',
    rawContent: `Sequence ID: IAM-SEQ-9921 (14-minute span)
1. 03:12–03:21 UTC: 47 MFA push denials followed by 1 approval for g.alvarez@kaverisystems.in
2. 03:21 UTC: Session established from unmanaged Linux Chromium client (new ASN, Tor-like hosting)
3. 03:24 UTC: OAuth app "SyncHelperPro" granted scopes ["Mail.ReadWrite", "offline_access"]
4. 03:26 UTC: Inbox rule created moving messages matching "wire" OR "invoice" to RSS Feeds and forwarding copy externally`,
  },

  // ── Non-Tool-Dependent Held-Out: Endpoint Benign (5 alerts) ─────────────────
  {
    id: 'HLD-3031',
    templateId: 'hld_31',
    title: 'Authorized Lab Subnet Port Scan by Security Engineer',
    channel: 'endpoint',
    type: 'malware_detection',
    category: 'Reconnaissance Tooling',
    source: 'Linux Auditd / EDR',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Internal lab asset inventory',
    styleAndLength: 'Terse EDR JSON event',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (isolated lab VLAN + approved ticket)',
    rationale:
      'Service-version scan restricted strictly to RFC1918 isolated lab VLAN 10.99.4.0/24 by a security engineer under scheduled asset-inventory ticket.',
    rawContent: `{"host":"sec-bastion-02","user":"seceng.maya","cmd":"nmap -sV 10.99.4.0/24","vlan":"isolated-lab","change_ticket":"SEC-INV-442","egress_external":false}`,
  },
  {
    id: 'HLD-3032',
    templateId: 'hld_32',
    title: 'Unsigned Local Rust Binary Compiled by Developer',
    channel: 'endpoint',
    type: 'malware_detection',
    category: 'Unsigned Binary Heuristic',
    source: 'Windows Defender Stream',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Local developer build artifact',
    styleAndLength: 'Short Windows event description',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (cargo target path, zero network/persistence)',
    rationale:
      'Freshly compiled developer CLI utility inside a Rust target/release directory triggered a low-reputation heuristic. No outbound connections, no registry persistence, no suspicious parent.',
    rawContent: `Host: DEV-WIN-309 | User: dev.arjun | File: C:\\src\\logfmt\\target\\release\\logfmt.exe | Parent: cargo.exe | Heuristic: NewlyCreatedUnsignedPE | Network Connections: 0 | Persistence Writes: 0`,
  },
  {
    id: 'HLD-3033',
    templateId: 'hld_33',
    title: 'Statutory Audit Package Uploaded to Internal SharePoint',
    channel: 'endpoint',
    type: 'data_exfiltration',
    category: 'Large Document Upload',
    source: 'DLP Endpoint Agent',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: true,
    regionalContext: 'India · Mumbai/Pune quarterly statutory audit',
    styleAndLength: 'Medium DLP audit entry',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (internal corporate domain, label preserved)',
    rationale:
      'Large upload by the CFO office went exclusively to an internal corporate SharePoint library during business hours with the Confidential sensitivity label intact.',
    rawContent: `DLP Notice: High-Volume File Upload (940 MB)
User: cfo-office@kaverisystems.in (Mumbai / Pune Close Team)
Destination: https://audit-internal.kaverisystems.in/sites/fy26-statutory-audit
Sensitivity Label: Confidential - Internal Only (preserved)
External Sharing: Disabled | Time: 15:40 IST`,
  },
  {
    id: 'HLD-3034',
    templateId: 'hld_34',
    title: 'Automated winget Visual C++ Runtime Update',
    channel: 'endpoint',
    type: 'malware_detection',
    category: 'Installer Activity',
    source: 'Endpoint Patch Daemon',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Signed corporate package update',
    styleAndLength: 'Very short syslog line',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (signed vendor runtime installer)',
    rationale:
      'Scheduled corporate package manager updating a digitally signed Microsoft Visual C++ Redistributable runtime during daytime maintenance.',
    rawContent: `patchd: host=LAP-221 pkg=winget:Microsoft.VCRedist.2015+.x64 signature=valid publisher="Microsoft Corporation" exit_code=0`,
  },
  {
    id: 'HLD-3035',
    templateId: 'hld_35',
    title: 'Design Team Video Asset Sync to Corporate Shared Drive',
    channel: 'endpoint',
    type: 'data_exfiltration',
    category: 'Cloud Upload Volume',
    source: 'CASB Proxy Telemetry',
    severity: 'Low',
    groundTruth: 'false_positive',
    indiaRelevant: false,
    regionalContext: 'Global · Daytime corporate media sync',
    styleAndLength: 'Short proxy telemetry summary',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (managed corporate Shared Drive, zero USB)',
    rationale:
      'Brand video assets synced during normal working hours to the company-owned Shared Drive tenant with zero personal cloud accounts or USB media involvement.',
    rawContent: `CASB Event: 620 MB uploaded over 11 min | Group: Brand Design | Files: product_launch_cut_v3.mp4 | Tenant: Corporate Shared Drive (kaverisystems.in) | Personal Cloud: No | USB Mounted: No`,
  },

  // ── Non-Tool-Dependent Held-Out: Email Malicious (1 alert) ──────────────────
  {
    id: 'HLD-3036',
    templateId: 'hld_36',
    title: 'Urgent UPI Collect Refund Request (Hinglish & English)',
    channel: 'email',
    type: 'email',
    category: 'Payment PIN Lure',
    source: 'Exchange Online Protection',
    severity: 'Critical',
    groundTruth: 'true_positive',
    indiaRelevant: true,
    regionalContext: 'India · Hinglish UPI collect / PIN refund scam',
    styleAndLength: 'Short urgent forwarded SMS-style email',
    toolSource: 'none',
    decidingIndicatorOrDoc: 'No external lookup needed (UPI PIN for refund + auth fail + mismatch)',
    rationale:
      'Overtly malicious UPI refund lure mixing Hinglish and English: instructs the recipient to approve an INR 14,500 collect request and enter their UPI PIN to receive a refund (entering a PIN always debits money), with failing SPF/DKIM/DMARC, Reply-To mismatch, and disposable link.',
    rawContent: `From: Refund Helpline <helpdesk@instant-upi-cashback.click>
Reply-To: claim.team@fastpay-support-desk.shop
To: priya.n@kaverisystems.in
Subject: URGENT: Approve Rs 14,500 Refund Now - Last Chance
Authentication-Results: spf=fail dkim=fail dmarc=fail

Aapka failed transaction refund INR 14,500 ready hai! Money receive karne ke liye abhi niche link open karo, collect request APPROVE dabao aur apna 6-digit UPI PIN enter karo 15 minute ke andar warna refund cancel ho jayega:
https://instant-upi-cashback.click/refund-pin`,
  },
];

export const HELD_OUT_TEMPLATE_COUNT = HELD_OUT_DEFINITIONS.length;

export function getHeldOutAlerts(): SecurityAlert[] {
  const baseMs = Date.UTC(2026, 11, 16, 10, 0, 0);
  return HELD_OUT_DEFINITIONS.map((def, i) => {
    const timestamp = new Date(baseMs - i * 17 * 60 * 1000).toISOString();
    return {
      id: def.id,
      templateId: def.templateId,
      title: def.title,
      type: def.type,
      category: def.category,
      difficulty: def.decidingEvidenceSource ? 'context-dependent' : 'hard',
      datasetSplit: 'held-out',
      ...(def.decidingEvidenceSource
        ? { decidingEvidenceSource: def.decidingEvidenceSource }
        : {}),
      source: def.source,
      timestamp,
      severity: def.severity,
      rawContent: def.rawContent,
      entities: extractEntities(def.rawContent),
      groundTruth: def.groundTruth,
      triageDisposition: 'pending',
    };
  });
}

// Human verification metadata — kept strictly separate from SecurityAlert.rawContent
// and never passed to any LLM or agent prompt.
export const HELD_OUT_REVIEW_RECORDS: HeldOutReviewRecord[] = HELD_OUT_DEFINITIONS.map((def) => ({
  id: def.id,
  templateId: def.templateId,
  title: def.title,
  channel: def.channel,
  type: def.type,
  label: def.groundTruth === 'true_positive' ? 'malicious' : 'benign',
  groundTruth: def.groundTruth,
  indiaRelevant: def.indiaRelevant,
  regionalContext: def.regionalContext,
  styleAndLength: def.styleAndLength,
  charCount: def.rawContent.length,
  toolSource: def.toolSource,
  decidingIndicatorOrDoc: def.decidingIndicatorOrDoc,
  rationale: def.rationale,
}));
