import type {
  AlertDifficulty,
  AlertType,
  GroundTruthLabel,
  SecurityAlert,
  Severity,
} from '../../types/sentinel';
import { extractEntities } from '../analyzer/deterministicAnalyzer';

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
];

const DEPTS = ['Finance', 'Engineering', 'People Ops', 'Legal', 'Sales', 'Procurement'];

const EXT_IPS = [
  '185.220.101.44',
  '91.214.124.88',
  '45.142.212.61',
  '194.26.135.12',
  '103.149.93.19',
  '176.123.7.211',
];

const CORP_IPS = ['10.24.18.42', '10.24.19.105', '172.16.40.18', '198.51.100.22'];

const ALERT_TEMPLATES: AlertTemplate[] = [
  // 1. Credential Harvesting (Phishing - Easy)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, ip, _ts) => ({
      title: `M365 Password Expiry Phish targeting ${user}`,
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
  // 2. Credential Harvesting (Phishing - Medium, Okta lookalike + shortener)
  {
    type: 'email',
    category: 'Credential Harvesting',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Okta SSO Re-Authentication Lure for ${user}`,
      rawContent: `From: Okta Identity Desk <sso-notice@0kta-identity.work>
Reply-To: okta-reset@0kta-identity.work
To: ${user}@sentinelcorp.com
Subject: Action Required: New device MFA sync required (#OKT-${1000 + idx})
Authentication-Results: spf=softfail dkim=fail dmarc=fail

A new iOS device attempted to register MFA on your SentinelCorp SSO profile.
If this was not you, confirm your credentials immediately via our secure link: https://bit.ly/3ssoCheck${idx}`,
    }),
  },
  // 3. Spear-Phishing (Hard - subtle domain mimicry, partial auth pass)
  {
    type: 'email',
    category: 'Spear-Phishing',
    difficulty: 'hard',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Proofpoint Email Security',
    build: (idx, user, dept, _ip, _ts) => ({
      title: `Targeted DocuSign ${dept} Agreement Lure`,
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
  // 4. Business Email Compromise (BEC - Medium)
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
  // 5. BEC Gift Card / Payroll Redirect (Hard - clean headers, social engineering only)
  {
    type: 'email',
    category: 'Business Email Compromise',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'true_positive',
    source: 'M365 Defender Mail Gateway',
    build: (idx, user, _dept, _ip, _ts) => ({
      title: `Payroll Direct Deposit Change Request (${user})`,
      rawContent: `From: ${user.replace('.', ' ')} <${user}.hr@gmail.com>
Reply-To: ${user}.hr@gmail.com
To: payroll@sentinelcorp.com
Subject: Quick update to my direct deposit routing before Friday run
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello Payroll team,
I recently switched banks and need to update my bank routing details before this week's cycle (#PR-${idx}). Could you please update my account or send the form? Thanks!`,
    }),
  },
  // 6. Malware Delivery (Email attachment - Easy)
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
  // 7. Malware Detection (Macro Document - Medium)
  {
    type: 'malware_detection',
    category: 'Malware Delivery',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Microsoft Defender for Endpoint',
    build: (idx, user, dept, ip, _ts) => ({
      title: `Suspicious XLSM Macro Execution by ${user}`,
      rawContent: `Alert: Office macro spawned child script interpreter
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Attachment: Q4_Budget_Adjustment_${idx}.xlsm
Process: EXCEL.EXE -> powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA
Outbound Connection Attempt: http://${ip}/stage2/payload.bin
SHA256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a${String(idx).padStart(2, '0')}`,
    }),
  },
  // 8. Login Anomaly (True Positive - Impossible Travel + MFA Fatigue)
  {
    type: 'login_anomaly',
    category: 'Account Takeover',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Okta Identity Threat Protection',
    build: (idx, user, _dept, ip, ts) => ({
      title: `Impossible Travel & MFA Fatigue for ${user}`,
      rawContent: `Event: Impossible travel sign-in followed by 11 denied MFA pushes and 1 approval
Target-User: ${user}@sentinelcorp.com
Timestamp: ${ts}
Previous Login: San Francisco, US (10.24.18.42) 14 minutes prior
Anomalous IP: ${ip} (ASN: Unknown Hosting VPS, Bucharest RO)
Session Risk: High · Legacy IMAP auth attempted (#LOG-${idx})`,
    }),
  },
  // 9. URL Click (True Positive - Homoglyph / Phishing Link Click)
  {
    type: 'url_click',
    category: 'Phishing Click',
    difficulty: 'medium',
    severity: 'High',
    groundTruth: 'true_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, dept, ip, ts) => ({
      title: `User ${user} clicked lookalike credential URL`,
      rawContent: `Web Proxy Alert: Blocked/Flagged credential form POST
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Clicked URL: https://xn--microsft-1qa.com/oauth2/authorize?rid=${idx}
Referrer: webmail-preview
Destination IP: ${ip}`,
    }),
  },
  // 10. Data Exfiltration (True Positive)
  {
    type: 'data_exfiltration',
    category: 'Cloud Exfiltration',
    difficulty: 'hard',
    severity: 'Critical',
    groundTruth: 'true_positive',
    source: 'Netskope Cloud DLP',
    build: (idx, user, dept, ip, ts) => ({
      title: `Large Unencrypted Archive Upload by ${user}`,
      rawContent: `DLP Policy Alert: High-volume external transfer outside approved egress
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Volume: 4.8 GB (customer_records_export_${idx}.zip)
Destination: http://${ip}:8443/upload
User-Agent: curl/8.4.0 · Off-hours transfer at 02:14 UTC`,
    }),
  },
  // 11. Benign Internal Mail (False Positive / Legit - Easy)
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
  // 12. Benign Newsletter (False Positive Trap - Hard)
  {
    type: 'email',
    category: 'Benign Newsletter',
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
  // 13. Benign Automated SaaS Notification (Legit - Easy)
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
  // 14. Benign Login Anomaly (False Positive - Corporate VPN Roaming - Medium)
  {
    type: 'login_anomaly',
    category: 'False Positive Alert',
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
  // 15. Benign URL Click (False Positive - Approved Shortlink / Docs - Hard)
  {
    type: 'url_click',
    category: 'False Positive Alert',
    difficulty: 'hard',
    severity: 'Medium',
    groundTruth: 'false_positive',
    source: 'Zscaler Secure Web Gateway',
    build: (idx, user, dept, _ip, ts) => ({
      title: `Security Awareness Training or Internal Portal Click (${user})`,
      rawContent: `Web Proxy Log: External marketing redirect followed by ${user}
Target-User: ${user}@sentinelcorp.com
Department: ${dept}
Timestamp: ${ts}
Clicked URL: https://docs.github.com/en/authentication/securing-your-account-${idx}
Category: Software Documentation · Allowed`,
    }),
  },
  // 16. Benign Data Transfer (False Positive - Scheduled Nightly Backup - Medium)
  {
    type: 'data_exfiltration',
    category: 'False Positive Alert',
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
];

export function generateSampleAlerts(count = 120): SecurityAlert[] {
  const safeCount = Math.max(50, Math.min(200, Math.round(count)));
  const nowMs = Date.now();
  const alerts: SecurityAlert[] = [];

  for (let i = 0; i < safeCount; i += 1) {
    const template = ALERT_TEMPLATES[i % ALERT_TEMPLATES.length];
    const user = USERS[i % USERS.length];
    const dept = DEPTS[i % DEPTS.length];
    const ip = EXT_IPS[i % EXT_IPS.length];
    const timestamp = new Date(nowMs - i * 7 * 60 * 1000).toISOString();
    const { title, rawContent } = template.build(i + 1, user, dept, ip, timestamp);

    alerts.push({
      id: `ALT-${String(1001 + i)}`,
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
    });
  }

  return alerts;
}
