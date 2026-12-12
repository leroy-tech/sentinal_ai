import test from 'node:test';
import assert from 'node:assert/strict';
import { ALERT_TEMPLATE_COUNT, generateSampleAlerts } from './sampleAlertGenerator';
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
