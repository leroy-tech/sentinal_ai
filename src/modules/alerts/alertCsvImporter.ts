import type {
  AlertDifficulty,
  AlertType,
  GroundTruthLabel,
  SecurityAlert,
  Severity,
} from '../../types/sentinel';
import { extractEntities, riskScoreToSeverity, scoreRisk } from '../analyzer/deterministicAnalyzer';

function parseGroundTruth(raw: unknown): GroundTruthLabel {
  const val = String(raw ?? '').trim().toLowerCase();
  if (
    val === 'true_positive' ||
    val === 'tp' ||
    val === 'phishing' ||
    val === 'malicious' ||
    val === 'spam' ||
    val === '1' ||
    val === 'true'
  ) {
    return 'true_positive';
  }
  return 'false_positive';
}

function parseAlertType(raw: unknown): AlertType {
  const val = String(raw ?? '').trim().toLowerCase();
  if (val === 'login_anomaly' || val === 'login' || val === 'auth') return 'login_anomaly';
  if (val === 'malware_detection' || val === 'malware' || val === 'edr') return 'malware_detection';
  if (val === 'url_click' || val === 'url') return 'url_click';
  if (val === 'data_exfiltration' || val === 'exfiltration' || val === 'dlp') {
    return 'data_exfiltration';
  }
  return 'email';
}

function parseDifficulty(raw: unknown): AlertDifficulty {
  const val = String(raw ?? '').trim().toLowerCase();
  if (val === 'hard') return 'hard';
  if (val === 'medium') return 'medium';
  return 'easy';
}

function parseSeverity(raw: unknown, fallbackScore: number): Severity {
  const val = String(raw ?? '').trim().toLowerCase();
  if (val === 'critical') return 'Critical';
  if (val === 'high') return 'High';
  if (val === 'medium') return 'Medium';
  if (val === 'low') return 'Low';
  return riskScoreToSeverity(fallbackScore);
}

/**
 * RFC-4180 compliant CSV parser handling quoted commas, escaped quotes (""), and multiline cells.
 */
export function parseCsvRows(csvText: string): string[][] {
  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let inQuotes = false;

  const normalized = csvText.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    const next = normalized[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        currentField += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        currentField += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      currentRow.push(currentField.trim());
      currentField = '';
    } else if (ch === '\n') {
      currentRow.push(currentField.trim());
      if (currentRow.some((cell) => cell.length > 0)) {
        rows.push(currentRow);
      }
      currentRow = [];
      currentField = '';
    } else {
      currentField += ch;
    }
  }

  if (currentField.length > 0 || currentRow.length > 0) {
    currentRow.push(currentField.trim());
    if (currentRow.some((cell) => cell.length > 0)) {
      rows.push(currentRow);
    }
  }

  return rows;
}

function normalizeImportedRecord(
  obj: Record<string, unknown>,
  index: number,
): SecurityAlert | null {
  const rawContent = String(
    obj.rawContent ?? obj.raw_content ?? obj.body ?? obj.text ?? obj.email ?? obj.content ?? '',
  ).trim();

  if (!rawContent) {
    return null;
  }

  const deterministic = scoreRisk(rawContent);
  const id =
    typeof obj.id === 'string' && obj.id.trim()
      ? obj.id.trim()
      : `IMP-${Date.now().toString().slice(-4)}-${index + 1}`;
  const title =
    typeof obj.title === 'string' && obj.title.trim()
      ? obj.title.trim()
      : typeof obj.subject === 'string' && obj.subject.trim()
        ? obj.subject.trim()
        : `Imported Alert #${index + 1}`;

  return {
    id,
    title,
    type: parseAlertType(obj.type ?? obj.alert_type),
    category:
      typeof obj.category === 'string' && obj.category.trim()
        ? obj.category.trim()
        : 'Imported Labelled Sample',
    difficulty: parseDifficulty(obj.difficulty),
    source:
      typeof obj.source === 'string' && obj.source.trim()
        ? obj.source.trim()
        : 'User CSV/JSON Import',
    timestamp:
      typeof obj.timestamp === 'string' && obj.timestamp.trim()
        ? obj.timestamp.trim()
        : new Date().toISOString(),
    severity: parseSeverity(obj.severity, deterministic.riskScore),
    rawContent,
    entities: extractEntities(rawContent),
    groundTruth: parseGroundTruth(
      obj.groundTruth ?? obj.ground_truth ?? obj.label ?? obj.is_phishing,
    ),
    triageDisposition: 'pending',
  };
}

export function importLabelledAlerts(
  rawText: string,
  format: 'auto' | 'csv' | 'json' = 'auto',
): { ok: true; alerts: SecurityAlert[] } | { ok: false; error: string } {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { ok: false, error: 'Import file is empty.' };
  }

  const detectedFormat =
    format === 'auto'
      ? trimmed.startsWith('{') || trimmed.startsWith('[')
        ? 'json'
        : 'csv'
      : format;

  if (detectedFormat === 'json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { ok: false, error: 'Invalid JSON syntax in imported alert dataset.' };
    }

    const items = Array.isArray(parsed)
      ? parsed
      : typeof parsed === 'object' &&
          parsed !== null &&
          Array.isArray((parsed as Record<string, unknown>).alerts)
        ? ((parsed as Record<string, unknown>).alerts as unknown[])
        : null;

    if (!items) {
      return {
        ok: false,
        error: 'JSON import must be an array of alert objects or { "alerts": [...] }.',
      };
    }

    const alerts: SecurityAlert[] = [];
    items.forEach((item, idx) => {
      if (typeof item === 'object' && item !== null) {
        const normalized = normalizeImportedRecord(item as Record<string, unknown>, idx);
        if (normalized) alerts.push(normalized);
      }
    });

    if (alerts.length === 0) {
      return {
        ok: false,
        error: 'No valid alert records found (each record needs rawContent, body, or text).',
      };
    }
    return { ok: true, alerts };
  }

  // CSV path
  const rows = parseCsvRows(trimmed);
  if (rows.length < 2) {
    return {
      ok: false,
      error: 'CSV must include a header row and at least one data row.',
    };
  }

  const headers = rows[0].map((h) => h.toLowerCase().trim());
  const hasContentColumn = headers.some((h) =>
    ['rawcontent', 'raw_content', 'body', 'text', 'email', 'content'].includes(h),
  );
  if (!hasContentColumn) {
    return {
      ok: false,
      error: 'CSV header must include a content column (raw_content, rawContent, body, text, or email).',
    };
  }

  const alerts: SecurityAlert[] = [];
  for (let r = 1; r < rows.length; r += 1) {
    const row = rows[r];
    const obj: Record<string, unknown> = {};
    headers.forEach((header, colIdx) => {
      obj[header] = row[colIdx] ?? '';
    });
    const normalized = normalizeImportedRecord(obj, r - 1);
    if (normalized) alerts.push(normalized);
  }

  if (alerts.length === 0) {
    return { ok: false, error: 'CSV contained no rows with non-empty email/alert content.' };
  }

  return { ok: true, alerts };
}

export const SAMPLE_CSV_TEMPLATE = `id,title,type,category,difficulty,ground_truth,source,raw_content
EMAIL-901,"Credential Phish Example",email,"Credential Harvesting",easy,true_positive,"M365 Gateway","From: Helpdesk <help@micros0ft-reset.top>
Reply-To: steal@evil.xyz
Authentication-Results: spf=fail dkim=fail dmarc=fail
Subject: Urgent password verification
Verify your password at http://185.220.101.44/login"
EMAIL-902,"Benign Team Update",email,"Internal Mail",easy,false_positive,"M365 Gateway","From: Engineering <eng@sentinelcorp.com>
Authentication-Results: spf=pass dkim=pass dmarc=pass
Subject: Weekly sprint notes
No action needed. View notes at https://intranet.sentinelcorp.com/sprint"`;
