export interface SampleEmailPreset {
  id: string;
  title: string;
  category: string;
  difficulty: 'easy' | 'medium' | 'hard';
  expectedVerdict: 'Phishing' | 'Suspicious' | 'Legit';
  rawContent: string;
}

export const SAMPLE_EMAIL_PRESETS: SampleEmailPreset[] = [
  {
    id: 'preset_phish_m365',
    title: 'Credential Harvest — Lookalike Microsoft 365 + Link Mismatch',
    category: 'Credential Harvesting',
    difficulty: 'easy',
    expectedVerdict: 'Phishing',
    rawContent: `From: Microsoft 365 Security <security-alerts@micros0ft-support.top>
Reply-To: harvest-desk@verify-portal-auth.xyz
To: alex.rivera@sentinelcorp.com
Subject: URGENT: Your Microsoft 365 password expires in 24 hours — Verify immediately
Authentication-Results: spf=fail (sender IP 185.220.101.44) dkim=fail dmarc=fail

Dear User,

Your corporate account will be suspended within 24 hours due to an unverified sign-in attempt from 185.220.101.44.

Please verify your password and MFA passcode immediately to avoid account lock:
<a href="http://185.220.101.44/auth/microsoft-login">https://login.microsoftonline.com/verify</a>

Thank you,
Microsoft Account Team`,
  },
  {
    id: 'preset_bec_wire',
    title: 'Business Email Compromise (BEC) — Executive Reply-To Spoof',
    category: 'Business Email Compromise',
    difficulty: 'medium',
    expectedVerdict: 'Phishing',
    rawContent: `From: Dana Chen (CEO) <dana.chen@sentinelcorp.com>
Reply-To: dana.chen.exec@fastmail-desk.support
To: finance-ap@sentinelcorp.com
Subject: Confidential Request — Urgent Vendor Wire Transfer
Authentication-Results: spf=softfail dkim=none dmarc=fail

Hi Jordan,

I am stepping into a confidential board acquisition meeting and cannot take calls. Please process an urgent wire transfer for an overdue invoice ($48,500) today before 4:00 PM.

Use the updated bank routing instructions on the secure portal: https://bit.ly/3xPortalWire

Reply directly to this email once initiated.

Best,
Dana`,
  },
  {
    id: 'preset_malware_invoice',
    title: 'Malware Lure — Double-Extension Executable Attachment',
    category: 'Malware Delivery',
    difficulty: 'medium',
    expectedVerdict: 'Phishing',
    rawContent: `From: Billing Department <ar@paypa1-invoices.click>
To: procurement@sentinelcorp.com
Subject: Final Notice: Overdue Invoice #INV-88412
Authentication-Results: spf=fail dkim=fail dmarc=fail
Content-Disposition: attachment; filename="Invoice_88412.pdf.exe"

Attached is your final notice invoice. Please open Invoice_88412.pdf.exe immediately or legal action will be initiated.
SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Backup download mirror: https://paypa1-invoices.click/dl/invoice`,
  },
  {
    id: 'preset_legit_it',
    title: 'Benign Internal IT — Scheduled Maintenance Notice',
    category: 'Internal Mail (Legit)',
    difficulty: 'easy',
    expectedVerdict: 'Legit',
    rawContent: `From: IT Infrastructure <it-ops@sentinelcorp.com>
Reply-To: it-ops@sentinelcorp.com
To: all-staff@sentinelcorp.com
Subject: Scheduled VPN Maintenance — Saturday 02:00 UTC
Authentication-Results: spf=pass dkim=pass dmarc=pass

Hello team,

We are performing routine firmware updates on the corporate VPN gateway this Saturday between 02:00 and 03:00 UTC. Active sessions may briefly reconnect.

You can check live service status anytime on the internal status page: https://status.sentinelcorp.com/maintenance

No action is required on your part.

Best regards,
SentinelCorp IT Operations`,
  },
  {
    id: 'preset_fp_newsletter',
    title: 'Benign Security Newsletter (False-Positive Trap)',
    category: 'Newsletter / Marketing (Legit)',
    difficulty: 'hard',
    expectedVerdict: 'Legit',
    rawContent: `From: CloudSec Weekly <digest@cloudsecweekly.org>
Reply-To: digest@cloudsecweekly.org
To: alex.rivera@sentinelcorp.com
Subject: Weekly Briefing: Critical lessons from recent phishing & MFA bypass campaigns
Authentication-Results: spf=pass dkim=pass dmarc=pass

Welcome to this week's CloudSec briefing.

Top stories:
1. How defenders detect urgent credential harvesting lures before users click.
2. Why SPF, DKIM, and DMARC alignment stops executive spoofing.

Read the full issue online: https://cloudsecweekly.org/issues/2026-12

You are receiving this because you subscribed at cloudsecweekly.org.`,
  },
];
