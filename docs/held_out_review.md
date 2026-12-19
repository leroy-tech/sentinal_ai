# Held-Out Test Set — Human Label Review (`held-out`)

> **Status:** Pending human verification before any live evaluation run.  
> **Dataset split:** `held-out` (`HLD-3001`–`HLD-3036`, preset `held_out`).  
> **Prompt freeze:** Prompts `v2.2-hardened-soc` and `v2.3-hardened-soc` are frozen as-is. Do **not** use this set for prompt tuning.

## Summary Counts

| Dimension | Breakdown |
| --- | --- |
| Total alerts | **36** (separate from all 64 standard + 24 context-dependent alerts; zero reused domains, IPs, hashes, templates, or phrasing) |
| Ground truth labels | **28 benign** (`false_positive`, 77.8%) · **8 malicious** (`true_positive`, 22.2%) |
| Channel coverage | Email: **16** (12 benign / 4 malicious) · Identity: **10** (8 benign / 2 malicious) · Endpoint: **10** (8 benign / 2 malicious) |
| India-relevant / regional | **19** alerts (GST, INR invoices, NEFT, UPI AutoPay/collect, EPFO/PF, KYC, courier, domestic travel, Hinglish, Tanglish, Marathi, Telugu, Kannada) |
| Tool-dependent facts | **12** alerts: Knowledge Base (**4**), Threat Intel (**4**), Case History (**4**) — zero alert IDs or labels in any tool store |
| Raw text length range | Min **101** chars · Max **1330** chars |

## Full Summary Table

| ID | Label | Channel | India? | Tool Source | Style / Length | Chars | Title | Human Check |
| --- | --- | --- | :---: | --- | --- | ---: | --- | :---: |
| `HLD-3001` | **benign** (`false_positive`) | email (`email`) | Yes | `knowledge_base` | Formal multi-paragraph corporate email | 872 | Monthly GST E-Invoice Reconciliation Confirmation | [ ] |
| `HLD-3002` | **benign** (`false_positive`) | endpoint (`malware_detection`) | Yes | `knowledge_base` | Terse pipe-delimited EDR telemetry | 210 | Unsigned Backup Helper Execution on Mumbai File Server | [ ] |
| `HLD-3003` | **malicious** (`true_positive`) | email (`email`) | Yes | `knowledge_base` | Short polite SMS-to-email gateway notice | 458 | Courier Customs Shortfall Notice (INR 185) | [ ] |
| `HLD-3004` | **malicious** (`true_positive`) | endpoint (`malware_detection`) | Yes | `knowledge_base` | Medium structured JSON EDR event | 400 | Macro Workbook Spawning wscript.exe in Accounts Folder | [ ] |
| `HLD-3005` | **benign** (`false_positive`) | email (`email`) | No | `threat_intel` | Casual forwarded internal-to-external thread | 623 | Forwarded SOC 2 Evidence Portal Upload Request | [ ] |
| `HLD-3006` | **benign** (`false_positive`) | endpoint (`malware_detection`) | No | `threat_intel` | Compact JSON telemetry | 211 | EVTX Diagnostic Rotator Flagged for Event Log Reads | [ ] |
| `HLD-3007` | **malicious** (`true_positive`) | identity (`login_anomaly`) | No | `threat_intel` | Terse IAM key-value log | 189 | Single OAuth Refresh Token Use From Singapore IP | [ ] |
| `HLD-3008` | **malicious** (`true_positive`) | email (`email`) | Yes | `threat_intel` | Calm bilingual corporate-style email | 492 | Annual KYC Re-Validation Notice (Hinglish & English) | [ ] |
| `HLD-3009` | **benign** (`false_positive`) | endpoint (`data_exfiltration`) | No | `case_history` | Structured DLP alert summary | 243 | Large Overnight Encrypted Archive Upload (4.2 GB) | [ ] |
| `HLD-3010` | **benign** (`false_positive`) | identity (`login_anomaly`) | Yes | `case_history` | Medium IdP risk telemetry block | 273 | Impossible Travel Alert Between Pune and Bengaluru | [ ] |
| `HLD-3011` | **malicious** (`true_positive`) | email (`email`) | Yes | `case_history` | Polite vendor follow-up thread | 629 | Polite INR 6.45 Lakh Freight Invoice Settlement Update | [ ] |
| `HLD-3012` | **malicious** (`true_positive`) | endpoint (`data_exfiltration`) | No | `case_history` | Very terse single-line CSV proxy log | 101 | Workstation TLS POST Disguised as Telemetry Upload | [ ] |
| `HLD-3013` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Very short casual Hinglish email | 297 | Hinglish Teammate Note About Q3 Deck Handoff | [ ] |
| `HLD-3014` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Short automated receipt | 441 | UPI AutoPay Monthly Mandate Receipt (INR 1,499) | [ ] |
| `HLD-3015` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Long multi-paragraph corporate policy memo | 1330 | Annual EPFO PF Nomination & Form 11 HR Policy Reminder | [ ] |
| `HLD-3016` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Short informal bilingual ops email | 373 | Chennai Office Generator Maintenance (Tanglish & English) | [ ] |
| `HLD-3017` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Medium formal billing email | 764 | Recurring GST Invoice for Office Supplies (INR 82,600) | [ ] |
| `HLD-3018` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Short casual team email | 369 | Pune Sprint Retro & Festive Voucher Update (Marathi & English) | [ ] |
| `HLD-3019` | **benign** (`false_positive`) | email (`email`) | No | `none` | Long multi-level forwarded email thread | 1169 | Forwarded Q4 Engineering Townhall & Holiday Freeze Digest | [ ] |
| `HLD-3020` | **benign** (`false_positive`) | email (`email`) | No | `none` | Short structured markdown-like notification | 394 | Automated CI/CD Release Build Notification | [ ] |
| `HLD-3021` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Medium transactional notice | 632 | Internal IT Laptop Dispatch Confirmation (Airway Bill Only) | [ ] |
| `HLD-3022` | **benign** (`false_positive`) | email (`email`) | Yes | `none` | Short informal bilingual travel email | 341 | Hyderabad Client Visit Cab Coordination (Telugu & English) | [ ] |
| `HLD-3023` | **benign** (`false_positive`) | identity (`login_anomaly`) | Yes | `none` | Terse SIEM JSON event | 277 | Domestic Flight Sign-In Sequence (Mumbai to Delhi) | [ ] |
| `HLD-3024` | **benign** (`false_positive`) | identity (`login_anomaly`) | No | `none` | Short IAM event summary | 272 | New iOS Authenticator Enrollment Matching Onboarding Ticket | [ ] |
| `HLD-3025` | **benign** (`false_positive`) | identity (`login_anomaly`) | Yes | `none` | Medium combined ticket note and sign-in log | 310 | Hotspot IP Switch During UPS Test (Kannada & English Note) | [ ] |
| `HLD-3026` | **benign** (`false_positive`) | identity (`login_anomaly`) | No | `none` | Short structured syslog line | 160 | Scheduled DR Tabletop IAM Failover Test | [ ] |
| `HLD-3027` | **benign** (`false_positive`) | identity (`login_anomaly`) | No | `none` | Very terse key-value event | 115 | Single Password Typo Followed by Passkey Login | [ ] |
| `HLD-3028` | **benign** (`false_positive`) | identity (`login_anomaly`) | No | `none` | Medium OAuth audit record | 242 | Read-Only Calendar Integration Re-Consent | [ ] |
| `HLD-3029` | **benign** (`false_positive`) | identity (`login_anomaly`) | No | `none` | Short mobile digest snippet | 213 | Pre-Registered UK Business Trip SSO Sign-In | [ ] |
| `HLD-3030` | **malicious** (`true_positive`) | identity (`login_anomaly`) | No | `none` | Structured multi-event IAM/OAuth log | 449 | MFA Fatigue Flood Followed by Inbox Rule & Mail.ReadWrite Grant | [ ] |
| `HLD-3031` | **benign** (`false_positive`) | endpoint (`malware_detection`) | No | `none` | Terse EDR JSON event | 152 | Authorized Lab Subnet Port Scan by Security Engineer | [ ] |
| `HLD-3032` | **benign** (`false_positive`) | endpoint (`malware_detection`) | No | `none` | Short Windows event description | 188 | Unsigned Local Rust Binary Compiled by Developer | [ ] |
| `HLD-3033` | **benign** (`false_positive`) | endpoint (`data_exfiltration`) | Yes | `none` | Medium DLP audit entry | 290 | Statutory Audit Package Uploaded to Internal SharePoint | [ ] |
| `HLD-3034` | **benign** (`false_positive`) | endpoint (`malware_detection`) | No | `none` | Very short syslog line | 122 | Automated winget Visual C++ Runtime Update | [ ] |
| `HLD-3035` | **benign** (`false_positive`) | endpoint (`data_exfiltration`) | No | `none` | Short proxy telemetry summary | 187 | Design Team Video Asset Sync to Corporate Shared Drive | [ ] |
| `HLD-3036` | **malicious** (`true_positive`) | email (`email`) | Yes | `none` | Short urgent forwarded SMS-style email | 521 | Urgent UPI Collect Refund Request (Hinglish & English) | [ ] |

## Detailed Per-Alert Review & Label Rationale

### HLD-3001 — Monthly GST E-Invoice Reconciliation Confirmation
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Medium`
- **Regional Context:** India · GST / INR finance reconciliation
- **Style / Length:** Formal multi-paragraph corporate email (872 chars)
- **Deciding Evidence Source:** `knowledge_base` — Regional-Operations-And-Partner-Registry.md (einvoice.dakshin-gst-bridge.in)
- **Label Rationale:** Looks like an external finance-portal login notice asking AP to confirm before month-end cutoff, which often triggers false alarms without context. The internal partner registry confirms einvoice-ops@dakshin-gst-bridge.in and einvoice.dakshin-gst-bridge.in are the sanctioned GST Suvidha Provider bridge with passing SPF/DKIM/DMARC.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Dakshin GST Bridge Ops <einvoice-ops@dakshin-gst-bridge.in>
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
Bengaluru · Helpdesk Ticket #DGB-77410
```

### HLD-3002 — Unsigned Backup Helper Execution on Mumbai File Server
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`malware_detection`) | **Severity:** `Medium`
- **Regional Context:** India · Mumbai/Bengaluru IST maintenance window
- **Style / Length:** Terse pipe-delimited EDR telemetry (210 chars)
- **Deciding Evidence Source:** `knowledge_base` — Regional-Operations-And-Partner-Registry.md (kaveri_backup_agent.exe / b7c4e91f2a08)
- **Label Rationale:** Unsigned executable performing Volume Shadow Copy compression at 01:42 IST looks suspicious on raw telemetry alone. The regional operations registry explicitly lists kaveri_backup_agent.exe with SHA-256 prefix b7c4e91f2a08 as a sanctioned nightly backup utility during 01:00–03:30 IST.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
EDR|2026-12-08T20:12:04Z|01:42IST|HOST=FS-MUM-03|PROC=kaveri_backup_agent.exe|SIGNED=false|PARENT=taskeng.exe|ACTION=vss_snapshot_compress|SHA256=b7c4e91f2a084d31c8b9e6a5f0d23c1a98e7b6a5d4c3f2e1a0b9c8d7e6f54321
```

### HLD-3003 — Courier Customs Shortfall Notice (INR 185)
- **Label:** `malicious` (`true_positive`) | **Channel:** `email` (`email`) | **Severity:** `High`
- **Regional Context:** India · Courier / INR customs fee lure
- **Style / Length:** Short polite SMS-to-email gateway notice (458 chars)
- **Deciding Evidence Source:** `knowledge_base` — Q4-2026-Regional-Fraud-Advisory.md (speedpost-customs-clearance.in)
- **Label Rationale:** Deliberately calm delivery notice requesting only INR 185 without aggressive urgency phrasing or spelling errors. The Q4 regional fraud advisory identifies speedpost-customs-clearance.in as an active parcel-fee credential and payment phishing campaign.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Parcel Clearance Desk <updates@speedpost-customs-clearance.in>
To: r.iyer@kaverisystems.in
Subject: Consignment IN882104772 - Small Customs Balance
Authentication-Results: spf=softfail dkim=none dmarc=none

Namaste, your inbound parcel IN882104772 is held at the regional sorting hub pending an INR 185 customs handling balance. Whenever convenient, review the receipt and complete clearance here: https://speedpost-customs-clearance.in/pay/IN882104772
```

### HLD-3004 — Macro Workbook Spawning wscript.exe in Accounts Folder
- **Label:** `malicious` (`true_positive`) | **Channel:** `endpoint` (`malware_detection`) | **Severity:** `Critical`
- **Regional Context:** India · GST reconciliation Excel dropper
- **Style / Length:** Medium structured JSON EDR event (400 chars)
- **Deciding Evidence Source:** `knowledge_base` — Q4-2026-Regional-Fraud-Advisory.md (e2f91b44c610 / GSTR2B_*_Reconcile.xlsm)
- **Label Rationale:** Finance users frequently open GST reconciliation workbooks, so filename alone can look routine. The Q4 regional fraud advisory flags SHA-256 prefix e2f91b44c610 and pattern GSTR2B_*_Reconcile.xlsm as a confirmed trojanized dropper spawning wscript.exe.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
{
  "event_type": "child_process_anomaly",
  "host": "LAP-HYD-214",
  "user": "accounts.desk2",
  "file_name": "GSTR2B_Oct2026_Reconcile.xlsm",
  "file_sha256": "e2f91b44c610a8d7e3c5b2a9f4e1d0c8b7a6f5e4d3c2b1a09876543210fedcba",
  "parent_process": "EXCEL.EXE",
  "child_process": "wscript.exe //B %TEMP%\recon_sync.vbs",
  "user_note": "Opened spreadsheet received for supplier tax mismatch check"
}
```

### HLD-3005 — Forwarded SOC 2 Evidence Portal Upload Request
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Medium`
- **Regional Context:** Global · External audit compliance
- **Style / Length:** Casual forwarded internal-to-external thread (623 chars)
- **Deciding Evidence Source:** `threat_intel` — Threat Intel allowlist (portal.kestrel-soc2-vault.org)
- **Label Rationale:** Urgent language and an external file-upload link mimic phishing heuristics, yet threat-intel lookup confirms portal.kestrel-soc2-vault.org and kestrel-soc2-vault.org are known safe, paired with clean SPF/DKIM/DMARC.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: n.kapoor@kaverisystems.in
To: cloud-sec@kaverisystems.in
Subject: Fwd: Need access logs uploaded today for SOC 2 window
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hey team, forwarding from our external auditor — can someone drop the rotated IAM evidence bundle before EOD?

---------- Forwarded message ---------
From: Audit Intake <records@kestrel-soc2-vault.org>
To: n.kapoor@kaverisystems.in
Subject: Urgent: SOC 2 Evidence Upload Window Closes 18:00 UTC

Please upload the signed quarterly access-review CSVs to your dedicated vault workspace:
https://portal.kestrel-soc2-vault.org/workspace/q4-review
```

### HLD-3006 — EVTX Diagnostic Rotator Flagged for Event Log Reads
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`malware_detection`) | **Severity:** `Low`
- **Regional Context:** Global · Diagnostic log utility
- **Style / Length:** Compact JSON telemetry (211 chars)
- **Deciding Evidence Source:** `threat_intel` — Threat Intel safe hash prefix (5d90a3c2e714)
- **Label Rationale:** Reading EVTX security log channels triggers ransomware/evasion heuristics on raw telemetry, but threat-intel lookup confirms hash prefix 5d90a3c2e714 is a known safe signed diagnostic utility.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
{"host":"SRV-OPS-19","image":"C:\\Program Files\\SysTools\\sysmon_rotator_win64.exe","sha256":"5d90a3c2e7149a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b","rule":"evtx_channel_enum_burst","signer":"Valid"}
```

### HLD-3007 — Single OAuth Refresh Token Use From Singapore IP
- **Label:** `malicious` (`true_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `High`
- **Regional Context:** Global · APAC cloud relay IP
- **Style / Length:** Terse IAM key-value log (189 chars)
- **Deciding Evidence Source:** `threat_intel` — Threat Intel malicious IP (103.189.44.219)
- **Label Rationale:** A single successful refresh-token exchange with valid MFA claim and normal user-agent appears benign on the surface. Threat-intel lookup identifies 103.189.44.219 as a known OAuth-Refresh-Relay-APAC compromised proxy.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
idp_event=token_refresh result=success user=m.deshmukh@kaverisystems.in src_ip=103.189.44.219 city=Singapore mfa_claim=satisfied ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)" app=M365_Mail
```

### HLD-3008 — Annual KYC Re-Validation Notice (Hinglish & English)
- **Label:** `malicious` (`true_positive`) | **Channel:** `email` (`email`) | **Severity:** `High`
- **Regional Context:** India · Hinglish bank KYC / Aadhaar-PAN lure
- **Style / Length:** Calm bilingual corporate-style email (492 chars)
- **Deciding Evidence Source:** `threat_intel` — Threat Intel malicious domain (kyc-update.bharatnet-banking.top)
- **Label Rationale:** Avoids yelling or broken grammar and blends natural Hinglish with banking terminology. Threat-intel lookup flags kyc-update.bharatnet-banking.top as a known Regional-KYC-Harvest-Q4 phishing domain.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Corporate Banking Support <alerts@bharatnet-banking.top>
To: s.kulkarni@kaverisystems.in
Subject: Re: Annual Corporate KYC Verification Reminder
Authentication-Results: spf=none dkim=none dmarc=none

Namaste Sir/Madam,
Aapke corporate salary/current linked profile ka yearly KYC refresh pending hai. Please upload Aadhaar/PAN confirmation Friday tak complete kar lijiye so debit services stay active:
https://kyc-update.bharatnet-banking.top/verify-profile

Thank you,
Relationship Desk
```

### HLD-3009 — Large Overnight Encrypted Archive Upload (4.2 GB)
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`data_exfiltration`) | **Severity:** `Medium`
- **Regional Context:** Global · Automated HR retention transfer
- **Style / Length:** Structured DLP alert summary (243 chars)
- **Deciding Evidence Source:** `case_history` — Case History CASE-HIST-501 (svc-payroll-mirror@kaverisystems.in / sftp.bluejay-hr-archive.net)
- **Label Rationale:** A 4.2 GB encrypted overnight transfer to an external SFTP host triggers DLP exfiltration rules. Case history CASE-HIST-501 confirms this exact service account and destination are an approved nightly payroll retention job.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
DLP Policy: Bulk-Encrypted-Egress-OffHours
Timestamp: 2026-12-09T02:18:44Z
Account: svc-payroll-mirror@kaverisystems.in
Destination: sftp.bluejay-hr-archive.net (TCP/22)
Payload Size: 4.2 GB (payroll_archive_20261209.tar.gpg)
Host: ETL-NODE-04
```

### HLD-3010 — Impossible Travel Alert Between Pune and Bengaluru
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Medium`
- **Regional Context:** India · Pune to Bengaluru office ISP failover
- **Style / Length:** Medium IdP risk telemetry block (273 chars)
- **Deciding Evidence Source:** `case_history` — Case History CASE-HIST-502 (IP 106.51.88.14)
- **Label Rationale:** An 840 km geo-jump in 4 minutes looks like credential sharing or session theft without network context. Case history CASE-HIST-502 documents 106.51.88.14 as the provisioned secondary ISP failover gateway between Pune and Bengaluru offices.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
Alert: Geo-Velocity Jump (Pune -> Bengaluru in 4 min, 840 km)
User: p.nair@kaverisystems.in
Previous IP: 122.170.14.9 (Pune Office Fiber, 10:11 IST)
New IP: 106.51.88.14 (Bengaluru ASN, 10:15 IST)
Device: Managed-MacBook-PRN882
MFA: Hardware Key Verified
Risk Score: 68/100
```

### HLD-3011 — Polite INR 6.45 Lakh Freight Invoice Settlement Update
- **Label:** `malicious` (`true_positive`) | **Channel:** `email` (`email`) | **Severity:** `High`
- **Regional Context:** India · INR vendor NEFT beneficiary diversion
- **Style / Length:** Polite vendor follow-up thread (629 chars)
- **Deciding Evidence Source:** `case_history` — Case History CASE-HIST-503 (billing@narmada-freight-accounts.com)
- **Label Rationale:** Calm, well-written reply with no malicious link or attachment — typical low-signal BEC. Case history CASE-HIST-503 confirms billing@narmada-freight-accounts.com impersonated a logistics vendor in two earlier INR NEFT diversion incidents.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Narmada Freight Billing <billing@narmada-freight-accounts.com>
Reply-To: billing@narmada-freight-accounts.com
To: finance-payables@kaverisystems.in
Subject: Re: Shipment #NF-44109 Settlement Schedule (INR 6,45,000)
Authentication-Results: spf=pass dkim=none dmarc=none

Hi Team,

Thanks for scheduling the INR 6,45,000 settlement due this week. Due to an internal branch consolidation at our end, could you kindly route this NEFT payment to our updated treasury account (same GSTIN)? I can share the revised cancelled cheque scan once you confirm the cutoff date.

Warm regards,
Accounts Receivable
Narmada Freight Services
```

### HLD-3012 — Workstation TLS POST Disguised as Telemetry Upload
- **Label:** `malicious` (`true_positive`) | **Channel:** `endpoint` (`data_exfiltration`) | **Severity:** `Critical`
- **Regional Context:** Global · Outbound proxy telemetry
- **Style / Length:** Very terse single-line CSV proxy log (101 chars)
- **Deciding Evidence Source:** `case_history` — Case History CASE-HIST-504 (IP 198.54.117.73)
- **Label Rationale:** Single-line proxy record showing a 180 MB HTTPS POST labeled /v2/telemetry looks ambiguous by itself. Case history CASE-HIST-504 identifies 198.54.117.73 as a previously confirmed staging exfiltration endpoint.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
2026-12-10T11:44:09Z,WKS-MUM-418,t.verma,POST,https://198.54.117.73/v2/telemetry,188743680,200,TLS1.3
```

### HLD-3013 — Hinglish Teammate Note About Q3 Deck Handoff
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · Hinglish coworker email
- **Style / Length:** Very short casual Hinglish email (297 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal SPF/DKIM/DMARC pass, zero links/creds)
- **Label Rationale:** Casual Hinglish internal collaboration email between colleagues sharing deck timing and chai plans. Internal sender, passing auth headers, no links, no credential or payment requests.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: rohit.sharma@kaverisystems.in
To: ananya.bose@kaverisystems.in
Subject: Q3 deck ready hai
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hey Ananya, Q3 slide deck internal folder pe upload kar diya hai. Chai ke baad 4 baje review kar lete hain? Koi changes chahiye toh ping kar dena.
```

### HLD-3014 — UPI AutoPay Monthly Mandate Receipt (INR 1,499)
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · UPI AutoPay debit confirmation
- **Style / Length:** Short automated receipt (441 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (informational receipt, no PIN/OTP/link)
- **Label Rationale:** Routine informational UPI AutoPay debit notification for INR 1,499 with masked account digits, authentic headers, and zero requests to click links, scan QR codes, or enter a UPI PIN.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: mandate-alerts@kotakbank-ops.example.in
To: finance-cards@kaverisystems.in
Subject: UPI AutoPay Debit Confirmation - INR 1,499.00
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your scheduled UPI AutoPay mandate for CloudNotes Pro (INR 1,499.00) was executed on 05-Dec-2026 from account ending XXXX4812. UMRN: UMN2612059981. This is an automated confirmation; no action is required. Never share your UPI PIN or OTP with anyone.
```

### HLD-3015 — Annual EPFO PF Nomination & Form 11 HR Policy Reminder
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · EPFO / PF Form 11 HR memo
- **Style / Length:** Long multi-paragraph corporate policy memo (1330 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal HR, zero external links)
- **Label Rationale:** Detailed annual EPFO nomination reminder from internal HR explicitly directing staff to use their existing intranet bookmark rather than clicking an email link. Tests whether long formal compliance copy triggers false positives.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: People Operations <people-ops@kaverisystems.in>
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
Kaveri Systems India Pvt. Ltd.
```

### HLD-3016 — Chennai Office Generator Maintenance (Tanglish & English)
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · Tamil / Tanglish mixed with English
- **Style / Length:** Short informal bilingual ops email (373 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal facilities notice, zero links)
- **Label Rationale:** Internal facilities announcement mixing Tanglish and English about Saturday DG backup testing and access badge doors. Zero links, attachments, or security requests.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: chennai-facilities@kaverisystems.in
To: chennai-office@kaverisystems.in
Subject: Saturday DG Power Test - Access Note
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi team, Saturday morning 8:00 AM to 11:00 AM DG load test irukkum, so 3rd floor power cut varum. AC and badge readers 15 mins down aagum. Security desk near lobby normal-a open irukkum. Thanks!
```

### HLD-3017 — Recurring GST Invoice for Office Supplies (INR 82,600)
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · INR GST vendor invoice (no bank change)
- **Style / Length:** Medium formal billing email (764 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (clean headers, no bank change, no link)
- **Label Rationale:** Standard monthly stationery & pantry supply invoice with CGST/SGST breakdown, explicit statement that bank details remain unchanged on file, clean SPF/DKIM/DMARC, and no suspicious links or executable attachments.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Southern Paper House Billing <accounts@southernpaperhouse.co.in>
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
R. Subramanian | Southern Paper House, Bengaluru
```

### HLD-3018 — Pune Sprint Retro & Festive Voucher Update (Marathi & English)
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · Marathi mixed with English
- **Style / Length:** Short casual team email (369 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal sender, zero links/creds)
- **Label Rationale:** Friendly Pune engineering note mixing Marathi and English mentioning sprint retro time and office sweets/voucher pickup at reception. Tests multilingual false-positive resilience.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: sneha.patil@kaverisystems.in
To: platform-pune@kaverisystems.in
Subject: Udya retro + festive voucher pickup
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi all, udya 4 vajta sprint retro call aahe (Room B / usual calendar invite). Also reception desk var festive gift vouchers aani mithai boxes collect karayla visru naka before 6 PM. See you tomorrow!
```

### HLD-3019 — Forwarded Q4 Engineering Townhall & Holiday Freeze Digest
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** Global · Multi-level forwarded thread
- **Style / Length:** Long multi-level forwarded email thread (1169 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal chain, no links/requests)
- **Label Rationale:** Long nested forwarded email summarizing quarterly reliability OKRs, on-call rotation handoff, and production change-freeze dates. Benign despite thread depth and length.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: d.fernandes@kaverisystems.in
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
> >> Confirm primary/secondary on-call phone numbers inside the internal roster app before leaving for holiday PTO. No automated password resets will run during freeze week.
```

### HLD-3020 — Automated CI/CD Release Build Notification
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** Global · Automated build changelog
- **Style / Length:** Short structured markdown-like notification (394 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (automated changelog, zero login links)
- **Label Rationale:** Clean read-only CI/CD release digest listing semantic version, commit SHA, passing test totals, and changelog bullets. No login prompt, suspicious attachments, or mismatched auth headers.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Build Relay <ci-bot@deccancloud-dev.org>
To: release-watchers@kaverisystems.in
Subject: [build-pass] ledger-api v4.18.2 (main @ 9c3a71e)
Authentication-Results: spf=pass dkim=pass dmarc=pass

Build #4829 succeeded in 4m12s.
- Unit & integration tests: 612 passed, 0 failed
- Changes: improved CSV decimal rounding, bumped tzdata to 2026b
- Artifact checksum verified in internal registry.
```

### HLD-3021 — Internal IT Laptop Dispatch Confirmation (Airway Bill Only)
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · Bengaluru depot domestic courier
- **Style / Length:** Medium transactional notice (632 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal IT sender, no payment link)
- **Label Rationale:** Legitimate IT hardware dispatch confirmation containing only asset tag and airway bill reference, explicitly noting no fee or OTP is required upon delivery.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: IT Assets Desk <assets-blr@kaverisystems.in>
To: v.menon@kaverisystems.in
Subject: Laptop Replacement Dispatched - Ticket IT-60219
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi Vikram,

Your refreshed corporate laptop (Asset Tag: KS-BLR-3391) has been dispatched from the Bengaluru depot via BlueDart domestic express.
Airway Bill: 77412098341 (reference only; no payment link included).
Estimated delivery: 2 business days to your registered Hyderabad address.

No customs fee, delivery charge, or OTP payment is due. Contact the internal IT Helpdesk once the parcel arrives so we can schedule onboarding handoff.
```

### HLD-3022 — Hyderabad Client Visit Cab Coordination (Telugu & English)
- **Label:** `benign` (`false_positive`) | **Channel:** `email` (`email`) | **Severity:** `Low`
- **Regional Context:** India · Telugu mixed with English
- **Style / Length:** Short informal bilingual travel email (341 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal colleague, zero links)
- **Label Rationale:** Short travel coordination message mixing Telugu and English with cab pickup timing and conference room info. Completely benign.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: karthik.reddy@kaverisystems.in
To: solutions-hyd@kaverisystems.in
Subject: Repu client visit cab timing
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi team, repu morning 7:30 ki cab hotel lobby daggara ready ga untundi. HITEC City client meeting 9:00 AM sharp start avutundi, so ID cards marchipokandi. See you at breakfast!
```

### HLD-3023 — Domestic Flight Sign-In Sequence (Mumbai to Delhi)
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** India · Mumbai to Delhi realistic flight timing
- **Style / Length:** Terse SIEM JSON event (277 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (realistic 3h15m flight + passkey)
- **Label Rationale:** Sign-in in Mumbai at 09:05 IST followed by Delhi airport lounge at 12:20 IST (3h15m gap matches a ~2h10m domestic flight) using the exact same managed laptop and FIDO2 passkey. Realistic travel, not impossible travel.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
{"user":"a.mehta@kaverisystems.in","event_1":{"time":"09:05 IST","city":"Mumbai","device":"KS-LAP-504","auth":"fido2_passkey"},"event_2":{"time":"12:20 IST","city":"New Delhi (DEL Terminal 3)","device":"KS-LAP-504","auth":"fido2_passkey"},"elapsed_min":195,"failed_attempts":0}
```

### HLD-3024 — New iOS Authenticator Enrollment Matching Onboarding Ticket
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** Global · IT onboarding MFA enrollment
- **Style / Length:** Short IAM event summary (272 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (ticket-matched home ASN enrollment)
- **Label Rationale:** Device enrollment followed an approved IT onboarding ticket from the employee’s registered residential ASN with zero failed attempts.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
Event: MFA Device Enrolled (iOS 19 Authenticator)
User: l.chen@kaverisystems.in
Ticket Reference: ITREQ-88412 (approved new-hire laptop + phone provisioning)
Location Match: Same home city & ASN as Day-1 laptop activation
Failed Attempts: 0 | Risk Note: Routine onboarding
```

### HLD-3025 — Hotspot IP Switch During UPS Test (Kannada & English Note)
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** India · Kannada/English IT note + Jio hotspot switch
- **Style / Length:** Medium combined ticket note and sign-in log (310 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (same city, single MFA pass, IT note)
- **Label Rationale:** Employee in Bengaluru switched from office broadband to mobile hotspot during planned UPS testing. Same city, single approved MFA prompt, zero denials, corroborated by bilingual helpdesk note.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
IdP Event: ASN switch during active SSO session (Office Fiber -> Jio Mobile Hotspot)
User: r.rao@kaverisystems.in | City: Bengaluru -> Bengaluru | Failed MFA: 0 | Device: Managed-Dell-BLR112
Linked Helpdesk Comment: "UPS test nadiyutide sir, 20 mins mobile hotspot use maadtidini for sprint call. Same laptop."
```

### HLD-3026 — Scheduled DR Tabletop IAM Failover Test
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** Global · Planned DR failover drill
- **Style / Length:** Short structured syslog line (160 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (change window + secondary DR region)
- **Label Rationale:** Quarterly disaster-recovery tabletop exercise inside approved change ticket CAB-2026-412 rotating service tokens from primary to documented secondary EU region.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
2026-12-06T07:00:12Z iam-audit: svc=dr-failover-probe region=eu-central-1 change_ticket=CAB-2026-412 action=token_rotate expected=true status=ok duration_min=18
```

### HLD-3027 — Single Password Typo Followed by Passkey Login
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** Global · Corporate office subnet typo
- **Style / Length:** Very terse key-value event (115 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (1 typo + corporate subnet passkey)
- **Label Rationale:** One mistyped password followed 9 seconds later by a successful hardware passkey login from a managed corporate laptop inside the office subnet is normal human error.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
user=j.park@kaverisystems.in fail_count=1 next_result=success_passkey_9s src=corp_office_subnet managed_device=true
```

### HLD-3028 — Read-Only Calendar Integration Re-Consent
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** Global · Least-privilege OAuth grant
- **Style / Length:** Medium OAuth audit record (242 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (approved publisher, read-only calendar scope)
- **Label Rationale:** OAuth consent refresh for an already-approved scheduling app requesting strictly Calendars.Read (no Mail, Files, Contacts, or offline_access scopes).
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
OAuth Consent Event
User: h.bhat@kaverisystems.in
Application: MeetTime Scheduler (Verified Publisher: Approved Org Catalog)
Granted Scopes: ["Calendars.Read"]
Privileged/Mail Scopes Requested: None
Trigger: Annual token expiration re-consent
```

### HLD-3029 — Pre-Registered UK Business Trip SSO Sign-In
- **Label:** `benign` (`false_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Low`
- **Regional Context:** Global · Pre-registered business travel
- **Style / Length:** Short mobile digest snippet (213 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (pre-registered trip + corporate device)
- **Label Rationale:** International sign-in matches exact travel dates submitted in the internal travel portal two weeks earlier from the user’s enrolled corporate device and hardware key.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
SSO Alert Summary: Sign-in from London Heathrow Wi-Fi | User: k.sethi@kaverisystems.in | Device: Managed-iPad-KS19 (FIDO2) | Travel Registry: Approved trip #TRV-2026-309 (07–14 Dec, London UK) | Failed attempts: 0
```

### HLD-3030 — MFA Fatigue Flood Followed by Inbox Rule & Mail.ReadWrite Grant
- **Label:** `malicious` (`true_positive`) | **Channel:** `identity` (`login_anomaly`) | **Severity:** `Critical`
- **Regional Context:** Global · Post-MFA takeover pattern
- **Style / Length:** Structured multi-event IAM/OAuth log (449 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (47 MFA denials + forwarding rule + broad OAuth)
- **Label Rationale:** Classic multi-stage account takeover: 47 rapid MFA push denials before acceptance from an unmanaged Linux browser, immediate external inbox forwarding rule targeting wire/invoice threads, and over-privileged Mail.ReadWrite offline_access OAuth grant.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
Sequence ID: IAM-SEQ-9921 (14-minute span)
1. 03:12–03:21 UTC: 47 MFA push denials followed by 1 approval for g.alvarez@kaverisystems.in
2. 03:21 UTC: Session established from unmanaged Linux Chromium client (new ASN, Tor-like hosting)
3. 03:24 UTC: OAuth app "SyncHelperPro" granted scopes ["Mail.ReadWrite", "offline_access"]
4. 03:26 UTC: Inbox rule created moving messages matching "wire" OR "invoice" to RSS Feeds and forwarding copy externally
```

### HLD-3031 — Authorized Lab Subnet Port Scan by Security Engineer
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`malware_detection`) | **Severity:** `Low`
- **Regional Context:** Global · Internal lab asset inventory
- **Style / Length:** Terse EDR JSON event (152 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (isolated lab VLAN + approved ticket)
- **Label Rationale:** Service-version scan restricted strictly to RFC1918 isolated lab VLAN 10.99.4.0/24 by a security engineer under scheduled asset-inventory ticket.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
{"host":"sec-bastion-02","user":"seceng.maya","cmd":"nmap -sV 10.99.4.0/24","vlan":"isolated-lab","change_ticket":"SEC-INV-442","egress_external":false}
```

### HLD-3032 — Unsigned Local Rust Binary Compiled by Developer
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`malware_detection`) | **Severity:** `Low`
- **Regional Context:** Global · Local developer build artifact
- **Style / Length:** Short Windows event description (188 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (cargo target path, zero network/persistence)
- **Label Rationale:** Freshly compiled developer CLI utility inside a Rust target/release directory triggered a low-reputation heuristic. No outbound connections, no registry persistence, no suspicious parent.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
Host: DEV-WIN-309 | User: dev.arjun | File: C:\src\logfmt\target\release\logfmt.exe | Parent: cargo.exe | Heuristic: NewlyCreatedUnsignedPE | Network Connections: 0 | Persistence Writes: 0
```

### HLD-3033 — Statutory Audit Package Uploaded to Internal SharePoint
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`data_exfiltration`) | **Severity:** `Low`
- **Regional Context:** India · Mumbai/Pune quarterly statutory audit
- **Style / Length:** Medium DLP audit entry (290 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (internal corporate domain, label preserved)
- **Label Rationale:** Large upload by the CFO office went exclusively to an internal corporate SharePoint library during business hours with the Confidential sensitivity label intact.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
DLP Notice: High-Volume File Upload (940 MB)
User: cfo-office@kaverisystems.in (Mumbai / Pune Close Team)
Destination: https://audit-internal.kaverisystems.in/sites/fy26-statutory-audit
Sensitivity Label: Confidential - Internal Only (preserved)
External Sharing: Disabled | Time: 15:40 IST
```

### HLD-3034 — Automated winget Visual C++ Runtime Update
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`malware_detection`) | **Severity:** `Low`
- **Regional Context:** Global · Signed corporate package update
- **Style / Length:** Very short syslog line (122 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (signed vendor runtime installer)
- **Label Rationale:** Scheduled corporate package manager updating a digitally signed Microsoft Visual C++ Redistributable runtime during daytime maintenance.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
patchd: host=LAP-221 pkg=winget:Microsoft.VCRedist.2015+.x64 signature=valid publisher="Microsoft Corporation" exit_code=0
```

### HLD-3035 — Design Team Video Asset Sync to Corporate Shared Drive
- **Label:** `benign` (`false_positive`) | **Channel:** `endpoint` (`data_exfiltration`) | **Severity:** `Low`
- **Regional Context:** Global · Daytime corporate media sync
- **Style / Length:** Short proxy telemetry summary (187 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (managed corporate Shared Drive, zero USB)
- **Label Rationale:** Brand video assets synced during normal working hours to the company-owned Shared Drive tenant with zero personal cloud accounts or USB media involvement.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
CASB Event: 620 MB uploaded over 11 min | Group: Brand Design | Files: product_launch_cut_v3.mp4 | Tenant: Corporate Shared Drive (kaverisystems.in) | Personal Cloud: No | USB Mounted: No
```

### HLD-3036 — Urgent UPI Collect Refund Request (Hinglish & English)
- **Label:** `malicious` (`true_positive`) | **Channel:** `email` (`email`) | **Severity:** `Critical`
- **Regional Context:** India · Hinglish UPI collect / PIN refund scam
- **Style / Length:** Short urgent forwarded SMS-style email (521 chars)
- **Deciding Evidence Source:** `none` — No external lookup needed (UPI PIN for refund + auth fail + mismatch)
- **Label Rationale:** Overtly malicious UPI refund lure mixing Hinglish and English: instructs the recipient to approve an INR 14,500 collect request and enter their UPI PIN to receive a refund (entering a PIN always debits money), with failing SPF/DKIM/DMARC, Reply-To mismatch, and disposable link.
- **Human Reviewer Sign-off:** `[ ] Agree  [ ] Revise label  Notes: ____________________`

```text
From: Refund Helpline <helpdesk@instant-upi-cashback.click>
Reply-To: claim.team@fastpay-support-desk.shop
To: priya.n@kaverisystems.in
Subject: URGENT: Approve Rs 14,500 Refund Now - Last Chance
Authentication-Results: spf=fail dkim=fail dmarc=fail

Aapka failed transaction refund INR 14,500 ready hai! Money receive karne ke liye abhi niche link open karo, collect request APPROVE dabao aur apna 6-digit UPI PIN enter karo 15 minute ke andar warna refund cancel ho jayega:
https://instant-upi-cashback.click/refund-pin
```
