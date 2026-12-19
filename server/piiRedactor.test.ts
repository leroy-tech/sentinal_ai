import test from 'node:test';
import assert from 'node:assert/strict';
import { createPiiVault, getPiiRedactionStats, scrubPiiAndSecrets } from './piiRedactor.ts';
import { extractEntities, scoreRisk } from '../src/modules/analyzer/deterministicAnalyzer.ts';

test('PII redactor replaces names, email local-parts, phone numbers, and usernames with stable tokens', () => {
  const vault = createPiiVault();
  const sample = [
    'From: "Elena Kovacs" <elena.kovacs@sentinelcorp.com>',
    'Reply-To: "Marcus Chen" <marcus.chen@external-audit.example>',
    'Hi Elena Kovacs,',
    'Please call me at +1 (415) 555-0192 or 415-555-0192 regarding CORP\\ekovacs and svc-backup-01.',
    'Follow up with elena.kovacs@sentinelcorp.com and Elena Kovacs tomorrow.',
    'Regards,',
    'Alex Rivera',
  ].join('\n');

  const first = vault.redactText(sample, { enabled: true });
  assert.equal(first.redacted, true);
  assert.ok(first.redactionCount >= 6);

  // Raw PII must be absent
  assert.ok(!first.text.includes('Elena Kovacs'));
  assert.ok(!first.text.includes('Marcus Chen'));
  assert.ok(!first.text.includes('Alex Rivera'));
  assert.ok(!first.text.includes('elena.kovacs@'));
  assert.ok(!first.text.includes('marcus.chen@'));
  assert.ok(!first.text.includes('555-0192'));
  assert.ok(!first.text.includes('CORP\\ekovacs'));
  assert.ok(!first.text.includes('svc-backup-01'));

  // Email domains must remain verbatim
  assert.ok(first.text.includes('@sentinelcorp.com'));
  assert.ok(first.text.includes('@external-audit.example'));

  // Stability: repeated phone & email local-part reuse the SAME token
  const second = vault.redactText(
    'Contact elena.kovacs@sentinelcorp.com or (415) 555-0192 and Elena Kovacs.',
    { enabled: true },
  );
  const firstEmailToken = first.text.match(/EMAIL_LOCAL_\d+(?=@sentinelcorp\.com)/)?.[0];
  const secondEmailToken = second.text.match(/EMAIL_LOCAL_\d+(?=@sentinelcorp\.com)/)?.[0];
  assert.ok(firstEmailToken);
  assert.equal(firstEmailToken, secondEmailToken);

  const firstPhoneToken = first.text.match(/\[PHONE_\d+\]/)?.[0];
  const secondPhoneToken = second.text.match(/\[PHONE_\d+\]/)?.[0];
  assert.ok(firstPhoneToken);
  assert.equal(firstPhoneToken, secondPhoneToken);

  const firstPersonToken = first.text.match(/\[PERSON_1\]/)?.[0];
  assert.ok(firstPersonToken);
  assert.ok(second.text.includes(firstPersonToken));

  // Stats expose counts only — never raw PII or reverse token mapping
  const stats = vault.getStats();
  const serialized = JSON.stringify(stats);
  assert.ok(!serialized.includes('Elena'));
  assert.ok(!serialized.includes('elena.kovacs'));
  assert.ok(!serialized.includes('5550192'));
  assert.ok(stats.activeTokenCount > 0);
});

test('PII redactor preserves domains, URLs, IPs, and file hashes verbatim and does not change deterministic indicator extraction', () => {
  const vault = createPiiVault();
  const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const md5 = 'd41d8cd98f00b204e9800998ecf8427e';
  const alertText = [
    'From: "Sarah Jenkins" <sarah.jenkins@micros0ft-verify.top>',
    'Reply-To: "Payroll Desk" <billing.ops@evil-redirect.click>',
    'Authentication-Results: mx.sentinelcorp.com; spf=fail; dkim=fail; dmarc=fail',
    'Subject: Urgent wire transfer — verify your password immediately',
    '',
    'Hi Jordan Miller,',
    'Please review https://micros0ft-verify.top/auth/reset?ref=9918 and compare IP 185.220.101.42.',
    `Attachment: invoice_2026.pdf.exe (SHA256: ${sha256}, MD5: ${md5})`,
    'Call +1 (212) 555-0148 or check DOMAIN\\jmiller for account status.',
    'Best regards,',
    'Sarah Jenkins',
  ].join('\n');

  const redacted = vault.redactText(alertText, { enabled: true });

  // Indicators must stay untouched inside redacted text
  assert.ok(redacted.text.includes('https://micros0ft-verify.top/auth/reset?ref=9918'));
  assert.ok(redacted.text.includes('185.220.101.42'));
  assert.ok(redacted.text.includes(sha256));
  assert.ok(redacted.text.includes(md5));
  assert.ok(redacted.text.includes('micros0ft-verify.top'));
  assert.ok(redacted.text.includes('evil-redirect.click'));
  assert.ok(redacted.text.includes('invoice_2026.pdf.exe'));

  // Deterministic indicator extraction and risk scoring must match exactly
  const rawEntities = extractEntities(alertText);
  const redactedEntities = extractEntities(redacted.text);
  assert.deepEqual(redactedEntities.urls, rawEntities.urls);
  assert.deepEqual(redactedEntities.domains, rawEntities.domains);
  assert.deepEqual(redactedEntities.ips, rawEntities.ips);
  assert.deepEqual(redactedEntities.fileHashes, rawEntities.fileHashes);
  assert.deepEqual(redactedEntities.attachments, rawEntities.attachments);

  const rawRisk = scoreRisk(alertText);
  const redactedRisk = scoreRisk(redacted.text);
  assert.equal(redactedRisk.riskScore, rawRisk.riskScore);
  assert.equal(redactedRisk.emailAuth.spf, rawRisk.emailAuth.spf);
  assert.equal(redactedRisk.emailAuth.dkim, rawRisk.emailAuth.dkim);
  assert.equal(redactedRisk.emailAuth.dmarc, rawRisk.emailAuth.dmarc);
  assert.equal(
    redactedRisk.emailAuth.fromReplyToMismatch,
    rawRisk.emailAuth.fromReplyToMismatch,
  );
  assert.deepEqual(
    redactedRisk.signals.map((s) => s.id),
    rawRisk.signals.map((s) => s.id),
  );
});

test('PII redactor preserves display-name brand impersonation signals', () => {
  const vault = createPiiVault();
  const spoofAlert = [
    'From: "Microsoft 365 Support" <alert.sender@random-domain.xyz>',
    'Subject: Urgent: verify your password within 24 hours',
  ].join('\n');

  const redacted = vault.redactText(spoofAlert, { enabled: true });
  const rawRisk = scoreRisk(spoofAlert);
  const redactedRisk = scoreRisk(redacted.text);

  assert.ok(rawRisk.signals.some((s) => s.id === 'display_spoof_microsoft'));
  assert.ok(redactedRisk.signals.some((s) => s.id === 'display_spoof_microsoft'));
  assert.equal(redactedRisk.riskScore, rawRisk.riskScore);
  assert.ok(!redacted.text.includes('alert.sender@'));
  assert.ok(redacted.text.includes('@random-domain.xyz'));
});

test('PII redactor respects toggleable enabled flag and scrubPiiAndSecrets strips keys and PII', () => {
  const vault = createPiiVault();
  const text = 'Hi Jane Doe, email jane.doe@corp.example or call 415-555-0199.';

  const disabled = vault.redactText(text, { enabled: false });
  assert.equal(disabled.redacted, false);
  assert.equal(disabled.text, text);

  const secretAndPii =
    'Analyst John Smith key=AIzaSyTESTFAKEKEY0123456789ABCDEF email john.smith@corp.example phone 415-555-0101';
  const scrubbed = scrubPiiAndSecrets(secretAndPii);
  assert.ok(!scrubbed.includes('AIzaSyTESTFAKEKEY'));
  assert.ok(!scrubbed.includes('john.smith@'));
  assert.ok(!scrubbed.includes('415-555-0101'));
  assert.ok(scrubbed.includes('@corp.example'));

  const statsSerialized = JSON.stringify(getPiiRedactionStats());
  assert.ok(!statsSerialized.includes('reverseMap'));
  assert.ok(!statsSerialized.includes('forwardMaps'));
});
