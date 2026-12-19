import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AuditEventType, AuditLogEntry } from '../src/types/sentinel.ts';
import { scrubPiiAndSecrets } from './piiRedactor.ts';

const ALLOWED_EVENT_TYPES = new Set<AuditEventType>([
  'analysis',
  'triage',
  'investigation',
  'evaluation',
  'knowledge_query',
  'security_lab',
  'analyst_decision',
  'analyst_feedback',
  'health_check',
]);

const MAX_STRING_FIELD_LEN = 400;
const MAX_REASON_LEN = 600;
const MAX_TOOLS_COUNT = 50;
const MAX_READ_LIMIT = 500;

export interface AppendAuditEntryInput {
  eventType?: AuditEventType;
  alertId?: string;
  caseId?: string;
  model?: string;
  promptVersion?: string;
  toolsCalled?: string[];
  verdict?: string;
  routingDecision?: string;
  analystDecision?: string;
  reason?: string;
  piiRedacted?: boolean;
  executionOrigin?: string;
  timestamp?: string;
}

function isWithinDirectory(candidatePath: string, rootDir: string): boolean {
  const resolvedCandidate = path.resolve(candidatePath);
  const resolvedRoot = path.resolve(rootDir);
  if (resolvedCandidate === resolvedRoot) return true;
  const withSep = resolvedRoot.endsWith(path.sep) ? resolvedRoot : `${resolvedRoot}${path.sep}`;
  return resolvedCandidate.startsWith(withSep);
}

export function getAuditLogFilePath(): string {
  const custom = process.env.SENTINEL_AUDIT_LOG_FILE?.trim();
  const defaultPath = path.resolve(process.cwd(), '.sentinel-audit-log.jsonl');
  if (!custom) return defaultPath;

  const resolved = path.resolve(custom);
  if (isWithinDirectory(resolved, process.cwd()) || isWithinDirectory(resolved, os.tmpdir())) {
    return resolved;
  }
  throw new Error('SENTINEL_AUDIT_LOG_FILE must reside inside the workspace or system temp directory.');
}

function sanitizeField(raw: unknown, fallback = 'unknown', maxLen = MAX_STRING_FIELD_LEN): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  return scrubPiiAndSecrets(trimmed).slice(0, maxLen);
}

function sanitizeOptionalField(raw: unknown, maxLen = MAX_STRING_FIELD_LEN): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  return scrubPiiAndSecrets(trimmed).slice(0, maxLen);
}

function normalizeEventType(raw: unknown): AuditEventType {
  if (typeof raw === 'string' && ALLOWED_EVENT_TYPES.has(raw as AuditEventType)) {
    return raw as AuditEventType;
  }
  return 'analysis';
}

function buildAuditEntry(input: AppendAuditEntryInput): AuditLogEntry {
  const timestamp =
    typeof input.timestamp === 'string' && !Number.isNaN(Date.parse(input.timestamp))
      ? new Date(input.timestamp).toISOString()
      : new Date().toISOString();

  const toolsCalled = Array.isArray(input.toolsCalled)
    ? input.toolsCalled
        .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
        .slice(0, MAX_TOOLS_COUNT)
        .map((t) => sanitizeField(t, 'tool', 80))
    : [];

  const entry: AuditLogEntry = {
    id: `AUD-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp,
    eventType: normalizeEventType(input.eventType),
    alertId: sanitizeField(input.alertId, 'N/A', 80),
    model: sanitizeField(input.model, 'N/A', 100),
    promptVersion: sanitizeField(input.promptVersion, 'N/A', 64),
    toolsCalled,
    verdict: sanitizeField(input.verdict, 'N/A', 64),
    routingDecision: sanitizeField(input.routingDecision, 'N/A', 120),
    analystDecision: sanitizeField(input.analystDecision, 'pending', 64),
    piiRedacted: Boolean(input.piiRedacted),
  };

  const caseId = sanitizeOptionalField(input.caseId, 80);
  if (caseId) entry.caseId = caseId;

  const reason = sanitizeOptionalField(input.reason, MAX_REASON_LEN);
  if (reason) entry.reason = reason;

  const executionOrigin = sanitizeOptionalField(input.executionOrigin, 64);
  if (executionOrigin) entry.executionOrigin = executionOrigin;

  return entry;
}

/**
 * Append-only write to JSONL audit log. Never modifies or deletes prior lines.
 * All fields are scrubbed of secrets and raw PII before persisting.
 */
export function appendAuditEntry(input: AppendAuditEntryInput): AuditLogEntry {
  const filePath = getAuditLogFilePath();
  const entry = buildAuditEntry(input);
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  fs.appendFileSync(filePath, `${JSON.stringify(entry)}\n`, { encoding: 'utf-8', flag: 'a' });
  return entry;
}

export interface ReadAuditOptions {
  limit?: number;
  alertId?: string;
  eventType?: string;
}

export function readAuditEntries(options?: ReadAuditOptions): AuditLogEntry[] {
  const filePath = getAuditLogFilePath();
  if (!fs.existsSync(filePath)) return [];

  const limit =
    typeof options?.limit === 'number' && Number.isFinite(options.limit)
      ? Math.max(1, Math.min(MAX_READ_LIMIT, Math.round(options.limit)))
      : 200;

  const alertFilter = options?.alertId?.trim().toLowerCase();
  const eventFilter = options?.eventType?.trim().toLowerCase();

  let raw = '';
  try {
    raw = fs.readFileSync(filePath, 'utf-8');
  } catch {
    return [];
  }

  const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
  const parsed: AuditLogEntry[] = [];

  for (let i = lines.length - 1; i >= 0; i -= 1) {
    try {
      const item = JSON.parse(lines[i]) as AuditLogEntry;
      if (!item || typeof item !== 'object' || typeof item.id !== 'string') continue;
      if (alertFilter && !String(item.alertId ?? '').toLowerCase().includes(alertFilter)) continue;
      if (eventFilter && String(item.eventType ?? '').toLowerCase() !== eventFilter) continue;
      parsed.push(item);
      if (parsed.length >= limit) break;
    } catch {
      // Skip malformed trailing line safely without breaking audit reads
    }
  }

  return parsed;
}

export interface AuditLogExportBundle {
  exportedAt: string;
  format: 'sentinelai-audit-log-v1';
  appendOnly: true;
  privacyPolicy: string;
  totalEntries: number;
  entries: AuditLogEntry[];
}

export function exportAuditLogJson(): AuditLogExportBundle {
  const filePath = getAuditLogFilePath();
  const entries: AuditLogEntry[] = [];
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath, 'utf-8');
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const item = JSON.parse(line) as AuditLogEntry;
        if (item && typeof item === 'object' && typeof item.id === 'string') {
          entries.push(item);
        }
      } catch {
        // Ignore corrupted line
      }
    }
  }

  return {
    exportedAt: new Date().toISOString(),
    format: 'sentinelai-audit-log-v1',
    appendOnly: true,
    privacyPolicy: 'Append-only audit log. Secrets and raw PII are scrubbed prior to storage; token mappings are never persisted.',
    totalEntries: entries.length,
    entries,
  };
}
