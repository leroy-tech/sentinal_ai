import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeEmailHeaders,
  checkUrl,
  extractEntities,
  scoreRisk,
} from './deterministicAnalyzer';
import { createAnalyzerEnabledRegistry } from './analyzerTestHelper';
import { SAMPLE_EMAIL_PRESETS } from './sampleEmails';

test('extractEntities extracts senders, URLs, IPs, hashes, and attachments statically', () => {
  const sample = SAMPLE_EMAIL_PRESETS[2].rawContent;
  const entities = extractEntities(sample);

  assert.ok(entities.senders.includes('ar@paypa1-invoices.click'));
  assert.ok(entities.domains.includes('paypa1-invoices.click'));
  assert.ok(entities.attachments.includes('Invoice_88412.pdf.exe'));
  assert.ok(
    entities.fileHashes.includes(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    ),
  );
});

test('checkUrl flags homoglyphs, lookalikes, IP URLs, shorteners, suspicious TLDs, and link mismatches', () => {
  const homoglyph = checkUrl('https://xn--microsft-1qa.com/login');
  assert.ok(homoglyph.flags.some((f) => f.category === 'domain_lookalike'));

  const typosquat = checkUrl('https://paypa1-security.xyz/auth');
  assert.ok(typosquat.flags.some((f) => f.category === 'domain_lookalike'));
  assert.ok(typosquat.flags.some((f) => f.category === 'suspicious_tld'));

  const ipMismatch = checkUrl(
    'http://185.220.101.44/auth/microsoft-login',
    'https://login.microsoftonline.com/verify',
  );
  assert.ok(ipMismatch.flags.some((f) => f.category === 'ip_url'));
  const mismatchFlag = ipMismatch.flags.find((f) => f.category === 'link_mismatch');
  assert.ok(mismatchFlag);
  assert.ok(mismatchFlag.description.includes('185.220.101.44'));

  const shortener = checkUrl('https://bit.ly/3xPortalWire');
  assert.ok(shortener.flags.some((f) => f.category === 'url_shortener'));

  const clean = checkUrl('https://status.sentinelcorp.com/maintenance');
  assert.equal(clean.flags.length, 0);

  const officialMsft = checkUrl('https://login.microsoftonline.com/verify');
  assert.equal(officialMsft.flags.length, 0);
});

test('analyzeEmailHeaders parses SPF/DKIM/DMARC and Reply-To mismatch', () => {
  const bec = SAMPLE_EMAIL_PRESETS[1].rawContent;
  const res = analyzeEmailHeaders(bec);

  assert.equal(res.emailAuth.spf, 'softfail');
  assert.equal(res.emailAuth.dmarc, 'fail');
  assert.equal(res.emailAuth.fromReplyToMismatch, true);
  assert.ok(res.signals.some((s) => s.category === 'reply_to_mismatch'));
});

test('scoreRisk differentiates phishing/BEC/malware from benign internal mail', () => {
  const phish = scoreRisk(SAMPLE_EMAIL_PRESETS[0].rawContent);
  assert.ok(phish.riskScore >= 70, `Expected phishing score >= 70, got ${phish.riskScore}`);

  const bec = scoreRisk(SAMPLE_EMAIL_PRESETS[1].rawContent);
  assert.ok(bec.riskScore >= 50, `Expected BEC score >= 50, got ${bec.riskScore}`);

  const malware = scoreRisk(SAMPLE_EMAIL_PRESETS[2].rawContent);
  assert.ok(malware.riskScore >= 70, `Expected malware score >= 70, got ${malware.riskScore}`);

  const legitIt = scoreRisk(SAMPLE_EMAIL_PRESETS[3].rawContent);
  assert.ok(legitIt.riskScore <= 15, `Expected legit IT score <= 15, got ${legitIt.riskScore}`);

  const legitNewsletter = scoreRisk(SAMPLE_EMAIL_PRESETS[4].rawContent);
  assert.ok(
    legitNewsletter.riskScore <= 20,
    `Expected legit newsletter score <= 20, got ${legitNewsletter.riskScore}`,
  );
});

test('Analyzer tools execute cleanly through ToolRegistry with role allowlists and tracing', async () => {
  const { registry, recorder } = createAnalyzerEnabledRegistry();
  const trace = recorder.createTrace({ label: 'Analyzer tool test' });

  const entitiesRes = await registry.execute(
    'extract_entities',
    { raw_text: SAMPLE_EMAIL_PRESETS[0].rawContent },
    { callerRole: 'detection', traceId: trace.id },
  );
  assert.equal(entitiesRes.status, 'success');

  const urlRes = await registry.execute(
    'check_url',
    { url: 'https://bit.ly/3xPortalWire' },
    { callerRole: 'investigation', traceId: trace.id },
  );
  assert.equal(urlRes.status, 'success');

  const deniedRes = await registry.execute(
    'score_risk',
    { raw_text: 'test' },
    { callerRole: 'reporting', traceId: trace.id },
  );
  assert.equal(deniedRes.status, 'denied');

  const finished = recorder.finishTrace(trace.id);
  assert.equal(finished.spans.length, 3);
});
