import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  appendAuditEntry,
  exportAuditLogJson,
  readAuditEntries,
} from './auditLog.ts';

test('Append-only audit log preserves earlier entries and scrubs secrets and raw PII', () => {
  const prev = process.env.SENTINEL_AUDIT_LOG_FILE;
  const tmpFile = path.join(os.tmpdir(), `sentinel-audit-test-${Date.now()}-${Math.random()}.jsonl`);
  process.env.SENTINEL_AUDIT_LOG_FILE = tmpFile;

  try {
    appendAuditEntry({
      eventType: 'investigation',
      alertId: 'ALT-9001',
      caseId: 'CASE-1001',
      model: 'gemini-3.5-flash-lite',
      promptVersion: 'v2.3-hardened-soc',
      toolsCalled: ['analyze_url', 'lookup_ioc_reputation'],
      verdict: 'Phishing',
      routingDecision: 'containment_approval',
      analystDecision: 'pending',
      reason: 'Hi Elena Kovacs, email elena.kovacs@corp.example phone 415-555-0192 key=AIzaSyTESTFAKEKEY0123456789ABCDEF',
      piiRedacted: true,
    });

    appendAuditEntry({
      eventType: 'analyst_feedback',
      alertId: 'ALT-9001',
      caseId: 'CASE-1001',
      model: 'gemini-3.5-flash-lite',
      promptVersion: 'v2.3-hardened-soc',
      toolsCalled: ['analyze_url'],
      verdict: 'Phishing',
      routingDecision: 'feedback_disagreement',
      analystDecision: 'verdict_incorrect',
      reason: 'False positive for domain corp.example',
      piiRedacted: true,
    });

    const rawFile = fs.readFileSync(tmpFile, 'utf-8');
    const lines = rawFile.trim().split('\n');
    assert.equal(lines.length, 2);

    // Ensure no raw PII or secrets hit disk
    assert.ok(!rawFile.includes('AIzaSyTESTFAKEKEY'));
    assert.ok(!rawFile.includes('Elena Kovacs'));
    assert.ok(!rawFile.includes('elena.kovacs@'));
    assert.ok(!rawFile.includes('415-555-0192'));
    assert.ok(rawFile.includes('@corp.example'));

    // Read filtering works
    const feedbackOnly = readAuditEntries({ eventType: 'analyst_feedback' });
    assert.equal(feedbackOnly.length, 1);
    assert.equal(feedbackOnly[0].analystDecision, 'verdict_incorrect');

    const all = readAuditEntries({ alertId: 'ALT-9001' });
    assert.equal(all.length, 2);

    // Export bundle preserves append-only order and policy disclosure
    const exported = exportAuditLogJson();
    assert.equal(exported.appendOnly, true);
    assert.equal(exported.totalEntries, 2);
    assert.equal(exported.entries.length, 2);
    assert.equal(exported.entries[0].eventType, 'investigation');
    assert.equal(exported.entries[1].eventType, 'analyst_feedback');
  } finally {
    if (prev === undefined) delete process.env.SENTINEL_AUDIT_LOG_FILE;
    else process.env.SENTINEL_AUDIT_LOG_FILE = prev;
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
});
