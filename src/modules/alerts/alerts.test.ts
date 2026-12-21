import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALERT_TEMPLATE_COUNT,
  generateSampleAlerts,
  generateSampleAlertsWithMeta,
} from './sampleAlertGenerator';
import { importLabelledAlerts, SAMPLE_CSV_TEMPLATE } from './alertCsvImporter';
import { applyRuleTriageBatch } from './triageEngine';

test('generateSampleAlerts builds >= 60 distinct scenarios and >= 100 varied realistic alerts with labels and difficulties', () => {
  assert.ok(
    ALERT_TEMPLATE_COUNT >= 60,
    `Expected >= 60 unique alert scenarios, got ${ALERT_TEMPLATE_COUNT}`,
  );
  const alerts = generateSampleAlerts(120);
  assert.equal(alerts.length, 120);

  const uniqueTitles = new Set(alerts.slice(0, ALERT_TEMPLATE_COUNT).map((a) => a.title));
  assert.ok(
    uniqueTitles.size >= 60,
    `Expected >= 60 unique alert titles in first cycle, got ${uniqueTitles.size}`,
  );

  const types = new Set(alerts.map((a) => a.type));
  assert.ok(types.has('email'));
  assert.ok(types.has('login_anomaly'));
  assert.ok(types.has('malware_detection'));
  assert.ok(types.has('url_click'));
  assert.ok(types.has('data_exfiltration'));

  const labels = new Set(alerts.map((a) => a.groundTruth));
  assert.ok(labels.has('true_positive'));
  assert.ok(labels.has('false_positive'));

  const difficulties = new Set(alerts.map((a) => a.difficulty));
  assert.ok(difficulties.has('easy'));
  assert.ok(difficulties.has('medium'));
  assert.ok(difficulties.has('hard'));

  const hardAlerts = alerts.slice(0, ALERT_TEMPLATE_COUNT).filter((a) => a.difficulty === 'hard');
  assert.ok(hardAlerts.length >= 24, `Expected >= 24 hard templates, got ${hardAlerts.length}`);
  assert.ok(hardAlerts.some((a) => a.category.includes('BEC No-Link')));
  assert.ok(hardAlerts.some((a) => a.category.includes('Spear-Phishing')));
  assert.ok(hardAlerts.some((a) => a.category.includes('Legit-Domain Credential Harvest')));
  assert.ok(hardAlerts.some((a) => a.category.includes('Compromised Internal')));
  assert.ok(hardAlerts.some((a) => a.category.includes('Multilingual')));
  assert.ok(hardAlerts.some((a) => a.groundTruth === 'false_positive' && /urgent|final|overdue|critical/i.test(a.rawContent)));

  assert.ok(alerts.every((a) => a.category.length > 0 && a.rawContent.length > 20));
});

test('importLabelledAlerts parses multiline quoted CSV and JSON datasets with validation', () => {
  const csvRes = importLabelledAlerts(SAMPLE_CSV_TEMPLATE, 'csv');
  assert.equal(csvRes.ok, true);
  if (csvRes.ok) {
    assert.equal(csvRes.alerts.length, 2);
    assert.equal(csvRes.alerts[0].id, 'EMAIL-901');
    assert.equal(csvRes.alerts[0].groundTruth, 'true_positive');
    assert.equal(csvRes.alerts[1].groundTruth, 'false_positive');
  }

  const jsonPayload = JSON.stringify([
    {
      id: 'JSON-1',
      title: 'Suspicious Payroll Spoof',
      type: 'email',
      category: 'BEC',
      difficulty: 'hard',
      label: 'phishing',
      rawContent: 'From: CEO <ceo@gmail.com>\nSubject: Urgent wire transfer needed',
    },
  ]);
  const jsonRes = importLabelledAlerts(jsonPayload, 'json');
  assert.equal(jsonRes.ok, true);
  if (jsonRes.ok) {
    assert.equal(jsonRes.alerts[0].groundTruth, 'true_positive');
    assert.equal(jsonRes.alerts[0].difficulty, 'hard');
  }

  const badCsv = importLabelledAlerts('id,title\n1,MissingContent', 'csv');
  assert.equal(badCsv.ok, false);

  const badJson = importLabelledAlerts('{invalid', 'json');
  assert.equal(badJson.ok, false);
});

test('applyRuleTriageBatch separates high-confidence phishing, benign auto-closed, and ambiguous alerts', () => {
  const alerts = generateSampleAlerts(64);
  const { updatedAlerts, ambiguousAlertIds } = applyRuleTriageBatch(alerts);

  assert.equal(updatedAlerts.length, 64);
  const dispositions = new Set(updatedAlerts.map((a) => a.triageDisposition));
  assert.ok(dispositions.has('full_investigation'));
  assert.ok(dispositions.has('auto_closed'));
  assert.ok(dispositions.has('escalated'));
  assert.ok(ambiguousAlertIds.length > 0);

  // Ambiguous alerts flagged for LLM review must never default to auto_closed
  const ambiguousSet = new Set(ambiguousAlertIds);
  for (const alert of updatedAlerts) {
    if (ambiguousSet.has(alert.id)) {
      assert.notEqual(
        alert.triageDisposition,
        'auto_closed',
        `Ambiguous alert ${alert.id} (${alert.title}) should not be auto_closed by rules`,
      );
    }
  }

  const docusignSpearPhish = updatedAlerts.find((a) => a.title.includes('DocuSign'));
  assert.ok(docusignSpearPhish);
  assert.notEqual(docusignSpearPhish.triageDisposition, 'auto_closed');

  const homoglyphClick = updatedAlerts.find((a) => a.type === 'url_click' && a.rawContent.includes('xn--'));
  assert.ok(homoglyphClick);
  assert.notEqual(homoglyphClick.triageDisposition, 'auto_closed');
  assert.ok((homoglyphClick.triageRuleScore ?? 0) >= 45);
});

test('BUG 2 regression: generateSampleAlerts defaults to unique templates without wrapping and requires opt-in for reuse', () => {
  const unique64 = generateSampleAlerts(64);
  assert.equal(unique64.length, 64);
  assert.equal(new Set(unique64.map((a) => a.templateId)).size, 64);
  assert.equal(unique64.some((a) => a.isTemplateReuse), false);

  const defaultCall = generateSampleAlerts();
  assert.equal(defaultCall.length, ALERT_TEMPLATE_COUNT);
  assert.equal(new Set(defaultCall.map((a) => a.templateId)).size, ALERT_TEMPLATE_COUNT);

  const noticed: string[] = [];
  const capped = generateSampleAlertsWithMeta(120, { onNotice: (msg) => noticed.push(msg) });
  assert.equal(capped.alerts.length, 64);
  assert.equal(capped.wasCapped, true);
  assert.equal(capped.reusedCount, 0);
  assert.equal(capped.notice, 'Only 64 unique templates available; requested 120.');
  assert.deepEqual(noticed, ['Only 64 unique templates available; requested 120.']);
  assert.equal(generateSampleAlerts(120).length, 64);

  const reused = generateSampleAlertsWithMeta(120, { allowTemplateReuse: true });
  assert.equal(reused.alerts.length, 120);
  assert.equal(reused.wasCapped, false);
  assert.equal(reused.reusedCount, 56);
  const flagged = reused.alerts.filter((a) => a.isTemplateReuse === true);
  assert.equal(flagged.length, 56);
  const uniqueTemplateIds = new Set(unique64.map((a) => a.templateId));
  for (const item of flagged) {
    assert.ok(item.sourceTemplateId && uniqueTemplateIds.has(item.sourceTemplateId));
  }

  // Label distribution per unique template must remain unchanged
  const labelByTemplate = new Map(unique64.map((a) => [a.templateId, a.groundTruth]));
  const tpCount = unique64.filter((a) => a.groundTruth === 'true_positive').length;
  const fpCount = unique64.filter((a) => a.groundTruth === 'false_positive').length;
  assert.equal(tpCount, 34);
  assert.equal(fpCount, 30);
  for (const item of flagged) {
    assert.equal(item.groundTruth, labelByTemplate.get(item.sourceTemplateId));
  }
});
