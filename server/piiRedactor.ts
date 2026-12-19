import { redactSensitiveSecrets } from './abuseProtection.ts';
import { isPiiRedactionEnabled } from './runtimeControls.ts';

export type PiiCategory = 'person' | 'emailLocal' | 'phone' | 'username';

export interface PiiRedactionStats {
  enabled: boolean;
  totalRedactions: number;
  countsByCategory: Record<PiiCategory, number>;
  activeTokenCount: number;
}

export interface PiiRedactionResult {
  text: string;
  redacted: boolean;
  redactionCount: number;
  countsByCategory: Record<PiiCategory, number>;
}

// Common non-person words that may appear in capitalized header/greeting slots
const NON_PERSON_WORDS = new Set([
  'microsoft',
  'google',
  'okta',
  'paypal',
  'amazon',
  'apple',
  'docusign',
  'salesforce',
  'chase',
  'wellsfargo',
  'github',
  'slack',
  'dropbox',
  'office',
  'outlook',
  'teams',
  'workspace',
  'sharepoint',
  'onedrive',
  'azure',
  'aws',
  'cloud',
  'security',
  'operations',
  'soc',
  'incident',
  'response',
  'threat',
  'intel',
  'intelligence',
  'helpdesk',
  'support',
  'service',
  'desk',
  'team',
  'teams',
  'admin',
  'administrator',
  'admins',
  'billing',
  'finance',
  'payroll',
  'accounts',
  'account',
  'payable',
  'receivable',
  'invoice',
  'human',
  'resources',
  'department',
  'noreply',
  'no-reply',
  'mailer',
  'daemon',
  'postmaster',
  'system',
  'systems',
  'alert',
  'alerts',
  'notification',
  'notifications',
  'automated',
  'sentinel',
  'sentinelai',
  'sentinelcorp',
  'corp',
  'company',
  'enterprise',
  'it',
  'hr',
  'legal',
  'compliance',
  'audit',
  'privacy',
  'risk',
  'engineering',
  'devops',
  'network',
  'portal',
  'verify',
  'verification',
  'urgent',
  'action',
  'required',
  'final',
  'notice',
  'all',
  'everyone',
  'staff',
  'employees',
  'employee',
  'users',
  'user',
  'customer',
  'customers',
  'client',
  'clients',
  'vendor',
  'vendors',
  'partner',
  'partners',
  'member',
  'members',
  'unknown',
  'valued',
  'dear',
  'sir',
  'madam',
  'team',
  'colleague',
  'colleagues',
  'report',
  'summary',
  'policy',
  'playbook',
  'prompt',
  'injection',
  'phishing',
  'malware',
  'ransomware',
  'windows',
  'linux',
  'macos',
  'powershell',
  'bash',
  'analyst',
  'manager',
  'director',
  'officer',
  'executive',
  'tier',
  'level',
  'high',
  'low',
  'medium',
  'critical',
  'suspicious',
  'legit',
  'benign',
  'malicious',
  'approved',
  'rejected',
  'escalated',
  'pending',
  'verdict',
  'severity',
  'confidence',
  'status',
  'date',
  'time',
  'subject',
  'from',
  'to',
  'reply',
  'spf',
  'dkim',
  'dmarc',
  'mfa',
  'sso',
  'oauth',
  'saml',
  'api',
  'json',
  'http',
  'https',
  'dns',
  'ip',
  'url',
  'hash',
  'file',
  'attachment',
  'monday',
  'tuesday',
  'wednesday',
  'thursday',
  'friday',
  'saturday',
  'sunday',
  'january',
  'february',
  'march',
  'april',
  'may',
  'june',
  'july',
  'august',
  'september',
  'october',
  'november',
  'december',
  'zero',
  'trust',
  'false',
  'positive',
  'negative',
  'multi',
  'agent',
  'single',
  'plain',
  'llm',
  'rag',
  'model',
  'gemini',
]);

// Segments after backslash that are filesystem/code paths, not Windows usernames
const NON_USERNAME_SEGMENTS = new Set([
  'windows',
  'system32',
  'syswow64',
  'program',
  'users',
  'temp',
  'tmp',
  'appdata',
  'local',
  'roaming',
  'bin',
  'etc',
  'usr',
  'var',
  'home',
  'root',
  'dev',
  'opt',
  'lib',
  'n',
  'r',
  't',
  's',
  'd',
  'w',
  'b',
]);

// Generic functional email local-parts that should stay readable or be tokenized?
// Requirement: "replacing personal names, email local-parts, phone numbers and internal usernames with stable tokens while keeping domains, URLs, IPs and hashes needed for lookups"
// So we replace ALL non-placeholder email local-parts while strictly preserving @domain.tld verbatim!

const ALREADY_TOKENIZED_LOCAL_RE = /^email_local_\d+$/i;

function isLikelyPersonName(candidate: string): boolean {
  const cleaned = candidate.trim().replace(/\s+/g, ' ');
  if (!cleaned || cleaned.length < 3 || cleaned.length > 60) return false;
  if (/[0-9@/_\\]/.test(cleaned)) return false;
  if (/^\[(?:PERSON|EMAIL_LOCAL|PHONE|USER)_\d+\]$/i.test(cleaned)) return false;

  const words = cleaned.split(' ');
  if (words.length < 1 || words.length > 3) return false;
  // Require at least 2 words for strong precision unless greeted directly by first name
  for (const word of words) {
    if (!/^[A-Z][a-z'’-]{1,24}$/.test(word)) return false;
    if (NON_PERSON_WORDS.has(word.toLowerCase())) return false;
  }
  return true;
}

function emptyCounts(): Record<PiiCategory, number> {
  return {
    person: 0,
    emailLocal: 0,
    phone: 0,
    username: 0,
  };
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isLikelyPhoneNumber(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 7 || digits.length > 15) return false;
  // Reject ISO date patterns like 2026-12-18
  if (/^\d{4}[-/.]\d{2}[-/.]\d{2}$/.test(raw.trim())) return false;
  // Reject IP-like strings
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw.trim())) return false;
  // Require separator/country prefix or 10+ digits so random version strings don't match
  const hasPlus = raw.trim().startsWith('+');
  const hasParens = raw.includes('(') && raw.includes(')');
  const sepCount = (raw.match(/[\s\-.]/g) ?? []).length;
  if (!hasPlus && !hasParens && sepCount < 1 && digits.length < 10) return false;
  return true;
}

function isLikelyInternalUsername(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 2 || trimmed.length > 48) return false;
  if (trimmed.includes('@') || trimmed.includes('://')) return false;
  if (/^\[(?:PERSON|EMAIL_LOCAL|PHONE|USER)_\d+\]$/i.test(trimmed)) return false;
  if (NON_USERNAME_SEGMENTS.has(trimmed.toLowerCase())) return false;
  if (/^\d+$/.test(trimmed)) return false;
  return /^[A-Za-z][A-Za-z0-9._-]{1,47}$/.test(trimmed);
}

/**
 * Isolated server-side PII vault.
 * IMPORTANT: The internal forward/reverse token maps are strictly private
 * and MUST NEVER be exposed, returned, serialized, or logged to clients.
 */
export interface PiiVault {
  redactText: (text: string, options?: { enabled?: boolean }) => PiiRedactionResult;
  redactContents: <T>(contents: T, options?: { enabled?: boolean }) => {
    contents: T;
    redacted: boolean;
    redactionCount: number;
  };
  getStats: () => PiiRedactionStats;
  reset: () => void;
}

export function createPiiVault(): PiiVault {
  // Private server-only maps — never returned or logged anywhere
  const forwardMaps: Record<PiiCategory, Map<string, string>> = {
    person: new Map(),
    emailLocal: new Map(),
    phone: new Map(),
    username: new Map(),
  };
  const reverseMap = new Map<string, string>();
  const counters: Record<PiiCategory, number> = emptyCounts();
  const lifetimeCounts: Record<PiiCategory, number> = emptyCounts();

  function getOrAssignToken(category: PiiCategory, rawValue: string): string {
    const normalizedKey = (() => {
      if (category === 'phone') {
        const digits = rawValue.replace(/\D/g, '');
        if (digits.length === 11 && digits.startsWith('1')) {
          return digits.slice(1);
        }
        return digits;
      }
      return rawValue.trim().toLowerCase().replace(/\s+/g, ' ');
    })();
    const map = forwardMaps[category];
    const existing = map.get(normalizedKey);
    if (existing) {
      return existing;
    }
    counters[category] += 1;
    const idx = counters[category];
    let token: string;
    switch (category) {
      case 'person':
        token = `[PERSON_${idx}]`;
        break;
      case 'emailLocal':
        // Valid RFC email local-part syntax so deterministic domain extraction
        // (From/Reply-To/allEmails) remains 100% identical after redaction.
        token = `EMAIL_LOCAL_${idx}`;
        break;
      case 'phone':
        token = `[PHONE_${idx}]`;
        break;
      case 'username':
        token = `[USER_${idx}]`;
        break;
    }
    map.set(normalizedKey, token);
    reverseMap.set(token, rawValue.trim());
    return token;
  }

  function redactText(
    input: string,
    options?: { enabled?: boolean },
  ): PiiRedactionResult {
    const enabled = options?.enabled ?? isPiiRedactionEnabled();
    const counts = emptyCounts();
    if (!enabled || !input) {
      return {
        text: input,
        redacted: false,
        redactionCount: 0,
        countsByCategory: counts,
      };
    }

    // Step 1: Temporarily shield URLs, hashes (SHA-256/SHA-1/MD5), and IPv4 literals
    // so PII regexes can NEVER alter domains, URLs, IPs, or file hashes needed for lookups.
    const protectedItems: string[] = [];
    const stash = (match: string): string => {
      const idx = protectedItems.length;
      protectedItems.push(match);
      return `\u0000SHIELD_${idx}\u0000`;
    };

    let working = input;
    // Shield URLs first (including trailing path/query/userinfo)
    working = working.replace(/https?:\/\/[^\s<>"')\]\}]+/gi, stash);
    // Shield hex hashes (64, 40, 32 hex chars)
    working = working.replace(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g, stash);
    // Shield IPv4 addresses
    working = working.replace(
      /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
      stash,
    );

    // Step 2: Detect and replace email display names BEFORE replacing email local-parts
    const discoveredPersons = new Set<string>();
    working = working.replace(
      /("?)([A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+){1,2})\1(\s*<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>)/g,
      (full, quote: string, name: string, rest: string) => {
        if (!isLikelyPersonName(name)) return full;
        discoveredPersons.add(name.trim());
        const token = getOrAssignToken('person', name);
        counts.person += 1;
        return `${quote}${token}${quote}${rest}`;
      },
    );

    // Step 3: Replace email local-parts while preserving @domain.tld verbatim
    working = working.replace(
      /\b([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g,
      (full, localPart: string, domain: string) => {
        if (ALREADY_TOKENIZED_LOCAL_RE.test(localPart)) {
          return full;
        }
        const token = getOrAssignToken('emailLocal', localPart);
        counts.emailLocal += 1;
        return `${token}@${domain}`;
      },
    );

    // Step 4: Replace phone numbers (US & international formats)
    working = working.replace(
      /(?<![A-Za-z0-9])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{4}(?![A-Za-z0-9])/g,
      (match) => {
        if (!isLikelyPhoneNumber(match)) return match;
        const token = getOrAssignToken('phone', match);
        counts.phone += 1;
        return token;
      },
    );
    // Also catch compact international phone numbers with leading + (e.g., +14155550192)
    working = working.replace(
      /(?<![A-Za-z0-9])\+\d{9,15}(?![A-Za-z0-9])/g,
      (match) => {
        if (!isLikelyPhoneNumber(match)) return match;
        const token = getOrAssignToken('phone', match);
        counts.phone += 1;
        return token;
      },
    );

    // Step 5: Replace internal usernames
    // 5a: DOMAIN\username (excluding Windows drive paths like C:\Users or known system dirs)
    working = working.replace(
      /\b([A-Za-z][A-Za-z0-9._-]{1,20})\\([A-Za-z][A-Za-z0-9._-]{1,40})\b/g,
      (full, domainPrefix: string, uname: string) => {
        if (domainPrefix.length === 1) return full; // drive letter
        if (NON_USERNAME_SEGMENTS.has(domainPrefix.toLowerCase())) return full;
        if (!isLikelyInternalUsername(uname)) return full;
        const token = getOrAssignToken('username', `${domainPrefix}\\${uname}`);
        counts.username += 1;
        return token;
      },
    );

    // 5b: Explicit username/account/login key-value pairs (excluding full emails already tokenized)
    working = working.replace(
      /\b(username|user_name|user|account|target-user|login|samaccountname|actor)\s*([:=])\s*(?!EMAIL_LOCAL_\d+@|\[USER_\d+\]|\[PERSON_\d+\])([a-zA-Z][a-zA-Z0-9._-]{1,40})(?![@\w.-]*@)/gi,
      (full, label: string, sep: string, uname: string) => {
        const lowerUname = uname.toLowerCase();
        // Avoid replacing common English prose after "user:" or "account:"
        if (
          [
            'account',
            'locked',
            'suspended',
            'disabled',
            'terminated',
            'verified',
            'created',
            'deleted',
            'compromised',
            'pending',
            'unknown',
            'none',
            'agent',
            'is',
            'was',
            'has',
            'may',
            'will',
            'should',
            'must',
            'from',
            'to',
            'and',
            'or',
            'not',
            'the',
            'for',
            'with',
            'this',
            'that',
            'id',
            'name',
            'alert',
            'case',
            'email',
          ].includes(lowerUname)
        ) {
          return full;
        }
        // Only treat `user <word>` without colon/equals? Regex enforces `[:=]`
        if (!isLikelyInternalUsername(uname)) return full;
        // Preserve svc- prefix semantics under stable user token
        const token = getOrAssignToken('username', uname);
        counts.username += 1;
        return `${label}${sep} ${token}`.replace(/:\s+/, `${sep} `).replace(/=\s+/, `${sep}`);
      },
    );

    // 5c: Service account style internal usernames (svc-xxx / usr_xxx / emp_xxx)
    working = working.replace(
      /\b((?:svc|usr|emp|adm)[-_][a-zA-Z0-9][a-zA-Z0-9._-]{1,30})\b/gi,
      (match) => {
        if (/^\[(?:PERSON|EMAIL_LOCAL|PHONE|USER)_\d+\]$/i.test(match)) return match;
        const token = getOrAssignToken('username', match);
        counts.username += 1;
        return token;
      },
    );

    // Step 6: Replace personal names in greetings, sign-offs, and explicit labeled fields
    // 6a: Labeled fields (Employee: Maria Garcia, Requested by: John Doe, etc.)
    working = working.replace(
      /\b((?:Employee|Full\s+Name|Sender\s+Name|Recipient\s+Name|Contact\s+Name|Contact|Requester|Approver|Prepared\s+by|Approved\s+by|Requested\s+by|Reported\s+by|Signed\s+by|Analyst|Manager|Executive|Director|Owner)\s*[:=]\s*)([A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+){1,2})\b/g,
      (full, prefix: string, name: string) => {
        if (!isLikelyPersonName(name)) return full;
        discoveredPersons.add(name.trim());
        const token = getOrAssignToken('person', name);
        counts.person += 1;
        return `${prefix}${token}`;
      },
    );

    // 6b: Greetings ("Hi Elena Kovacs,", "Dear John Smith,")
    working = working.replace(
      /\b((?:Hi|Hello|Dear|Hey|Attention|Attn)\s+)([A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+){1,2})(?=[,:\n.!]|$)/g,
      (full, greeting: string, name: string) => {
        if (!isLikelyPersonName(name)) return full;
        discoveredPersons.add(name.trim());
        const token = getOrAssignToken('person', name);
        counts.person += 1;
        return `${greeting}${token}`;
      },
    );

    // 6c: Single first-name greetings when directly followed by comma/newline ("Hi Elena,")
    working = working.replace(
      /\b((?:Hi|Hello|Dear|Hey)\s+)([A-Z][a-z'’-]{2,20})(?=,)/g,
      (full, greeting: string, firstName: string) => {
        if (NON_PERSON_WORDS.has(firstName.toLowerCase())) return full;
        const token = getOrAssignToken('person', firstName);
        counts.person += 1;
        return `${greeting}${token}`;
      },
    );

    // 6d: Sign-offs ("Regards,\nAlex Rivera", "Best,\nSarah Jenkins")
    working = working.replace(
      /\b((?:Best\s+regards|Kind\s+regards|Warm\s+regards|Regards|Sincerely|Thanks|Thank\s+you|Cheers|Best),?[ \t]*\r?\n[ \t]*)([A-Z][a-z'’-]+(?:\s+[A-Z][a-z'’-]+){1,2})\b/g,
      (full, signoff: string, name: string) => {
        if (!isLikelyPersonName(name)) return full;
        discoveredPersons.add(name.trim());
        const token = getOrAssignToken('person', name);
        counts.person += 1;
        return `${signoff}${token}`;
      },
    );

    // Step 7: Replace any remaining repeated mentions of discovered full names (or previously vaulted multi-word person names)
    const multiWordNames = new Set<string>(discoveredPersons);
    for (const knownName of forwardMaps.person.keys()) {
      if (knownName.includes(' ')) {
        multiWordNames.add(knownName);
      }
    }
    const sortedNames = Array.from(multiWordNames).sort((a, b) => b.length - a.length);
    for (const personName of sortedNames) {
      const re = new RegExp(`\\b${escapeRegExp(personName)}\\b`, 'gi');
      working = working.replace(re, (match) => {
        const token = getOrAssignToken('person', personName);
        if (match === token) return match;
        counts.person += 1;
        return token;
      });
    }

    // Step 8: Restore shielded URLs, file hashes, and IPv4 literals verbatim
    working = working.replace(/\u0000SHIELD_(\d+)\u0000/g, (_full, idxStr: string) => {
      return protectedItems[Number(idxStr)] ?? _full;
    });

    const total = counts.person + counts.emailLocal + counts.phone + counts.username;
    lifetimeCounts.person += counts.person;
    lifetimeCounts.emailLocal += counts.emailLocal;
    lifetimeCounts.phone += counts.phone;
    lifetimeCounts.username += counts.username;

    return {
      text: working,
      redacted: total > 0,
      redactionCount: total,
      countsByCategory: counts,
    };
  }

  function redactContents<T>(
    contents: T,
    options?: { enabled?: boolean },
  ): { contents: T; redacted: boolean; redactionCount: number } {
    const enabled = options?.enabled ?? isPiiRedactionEnabled();
    if (!enabled || contents === null || contents === undefined) {
      return { contents, redacted: false, redactionCount: 0 };
    }

    let totalCount = 0;

    const walk = (node: unknown): unknown => {
      if (typeof node === 'string') {
        const res = redactText(node, { enabled: true });
        totalCount += res.redactionCount;
        return res.text;
      }
      if (Array.isArray(node)) {
        return node.map(walk);
      }
      if (node && typeof node === 'object') {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          // Never mutate opaque binary blobs, signatures, or tool function names
          if (k === 'thoughtSignature' || k === 'inlineData' || k === 'name' || k === 'role') {
            out[k] = v;
          } else {
            out[k] = walk(v);
          }
        }
        return out;
      }
      return node;
    };

    const next = walk(contents) as T;
    return {
      contents: next,
      redacted: totalCount > 0,
      redactionCount: totalCount,
    };
  }

  function getStats(): PiiRedactionStats {
    const totalRedactions =
      lifetimeCounts.person +
      lifetimeCounts.emailLocal +
      lifetimeCounts.phone +
      lifetimeCounts.username;
    return {
      enabled: isPiiRedactionEnabled(),
      totalRedactions,
      countsByCategory: { ...lifetimeCounts },
      activeTokenCount: reverseMap.size,
    };
  }

  function reset(): void {
    forwardMaps.person.clear();
    forwardMaps.emailLocal.clear();
    forwardMaps.phone.clear();
    forwardMaps.username.clear();
    reverseMap.clear();
    counters.person = 0;
    counters.emailLocal = 0;
    counters.phone = 0;
    counters.username = 0;
    lifetimeCounts.person = 0;
    lifetimeCounts.emailLocal = 0;
    lifetimeCounts.phone = 0;
    lifetimeCounts.username = 0;
  }

  return {
    redactText,
    redactContents,
    getStats,
    reset,
  };
}

// Server-side singleton vault — private token mapping NEVER leaves this module.
const serverPiiVault = createPiiVault();

export function redactTextForLlm(
  text: string,
  options?: { enabled?: boolean },
): PiiRedactionResult {
  return serverPiiVault.redactText(text, options);
}

export function redactContentsForLlm<T>(
  contents: T,
  options?: { enabled?: boolean },
): { contents: T; redacted: boolean; redactionCount: number } {
  return serverPiiVault.redactContents(contents, options);
}

export function getPiiRedactionStats(): PiiRedactionStats {
  return serverPiiVault.getStats();
}

export function resetServerPiiVaultForTests(): void {
  serverPiiVault.reset();
}

/**
 * One-shot secret + PII scrubbing for append-only audit logs and labelled exports.
 * Uses a disposable local vault so no raw PII is ever retained in logs or global maps.
 */
export function scrubPiiAndSecrets(text: string): string {
  if (!text) return '';
  const withoutSecrets = redactSensitiveSecrets(text);
  const ephemeral = createPiiVault();
  return ephemeral.redactText(withoutSecrets, { enabled: true }).text;
}
