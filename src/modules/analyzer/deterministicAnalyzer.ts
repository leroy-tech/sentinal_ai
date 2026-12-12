import type {
  DeterministicAnalysisResult,
  DeterministicSignal,
  EmailAuthResults,
  ExtractedEntities,
  Severity,
} from '../../types/sentinel.ts';

const PROTECTED_DOMAINS = [
  'microsoft.com',
  'microsoftonline.com',
  'office.com',
  'office365.com',
  'google.com',
  'okta.com',
  'github.com',
  'slack.com',
  'paypal.com',
  'amazon.com',
  'apple.com',
  'dropbox.com',
  'docusign.com',
  'salesforce.com',
  'chase.com',
  'wellsfargo.com',
  'sentinelcorp.com',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'tiny.cc',
  'rebrand.ly',
  'goo.gl',
]);

const SUSPICIOUS_TLDS = new Set([
  'zip',
  'mov',
  'top',
  'xyz',
  'click',
  'loan',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'work',
  'support',
  'cfd',
  'sbs',
  'rest',
  'icu',
  'buzz',
  'quest',
]);

const RISKY_EXTENSIONS = [
  '.exe',
  '.scr',
  '.bat',
  '.cmd',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.hta',
  '.iso',
  '.img',
  '.lnk',
  '.ps1',
  '.msi',
  '.xlsm',
  '.docm',
  '.pptm',
  '.jar',
];

// Common Cyrillic/Greek homoglyphs used in IDN lookalike attacks
const HOMOGLYPH_REGEX = /[\u0400-\u04FF\u0370-\u03FF\u200B-\u200D\uFEFF]/;

function unique<T>(items: T[]): T[] {
  return Array.from(new Set(items));
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(input: string): string {
  const map: Record<string, string> = {
    'а': 'a',
    'е': 'e',
    'о': 'o',
    'р': 'p',
    'с': 'c',
    'у': 'y',
    'х': 'x',
    'і': 'i',
    'ј': 'j',
    'ѕ': 's',
    'ν': 'v',
    'ο': 'o',
    'α': 'a',
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '5': 's',
    '@': 'a',
  };
  return input
    .toLowerCase()
    .split('')
    .map((ch) => map[ch] ?? ch)
    .join('');
}

function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
    return clean;
  }
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  return parts.slice(-2).join('.');
}

function extractEmailAddress(headerLine: string | null): string | null {
  if (!headerLine) return null;
  const angleMatch = headerLine.match(/<([^>\s]+@[^>\s]+)>/);
  if (angleMatch) return angleMatch[1].toLowerCase();
  const plainMatch = headerLine.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return plainMatch ? plainMatch[1].toLowerCase() : null;
}

function getEmailDomain(email: string | null): string | null {
  if (!email) return null;
  const at = email.lastIndexOf('@');
  return at >= 0 ? email.slice(at + 1).toLowerCase() : null;
}

export interface HtmlOrMarkdownLink {
  displayText: string;
  href: string;
}

export function extractLinksWithDisplayText(rawText: string): HtmlOrMarkdownLink[] {
  const links: HtmlOrMarkdownLink[] = [];

  const htmlRegex = /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = htmlRegex.exec(rawText)) !== null) {
    const href = m[1].trim();
    const displayText = m[2].replace(/<[^>]+>/g, '').trim();
    if (href) links.push({ href, displayText });
  }

  const mdRegex = /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/gi;
  while ((m = mdRegex.exec(rawText)) !== null) {
    const displayText = m[1].trim();
    const href = m[2].trim();
    if (href) links.push({ href, displayText });
  }

  return links;
}

export function extractEntities(rawText: string): ExtractedEntities {
  const text = rawText || '';

  const fromLineMatch = text.match(/^From:\s*(.+)$/im);
  const replyToLineMatch = text.match(/^Reply-To:\s*(.+)$/im);

  const allEmails = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) ?? [];
  const fromEmail = extractEmailAddress(fromLineMatch?.[1] ?? null);
  const replyToEmail = extractEmailAddress(replyToLineMatch?.[1] ?? null);

  const senders = unique([
    ...(fromEmail ? [fromEmail] : []),
    ...allEmails.map((e) => e.toLowerCase()),
  ]);

  const replyTo = replyToEmail ? [replyToEmail] : [];

  // Extract URLs statically (never fetched)
  const urlMatches =
    text.match(/https?:\/\/[^\s<>"')\]\}]+/gi)?.map((u) => u.replace(/[.,;:!?]+$/, '')) ?? [];
  const hrefLinks = extractLinksWithDisplayText(text).map((l) => l.href);
  const urls = unique([...urlMatches, ...hrefLinks]);

  const urlDomains: string[] = [];
  for (const url of urls) {
    try {
      const parsed = new URL(url);
      if (parsed.hostname) urlDomains.push(parsed.hostname.toLowerCase());
    } catch {
      const hostMatch = url.match(/^https?:\/\/([^/:?#]+)/i);
      if (hostMatch?.[1]) urlDomains.push(hostMatch[1].toLowerCase());
    }
  }

  const emailDomains = senders
    .map((e) => getEmailDomain(e))
    .filter((d): d is string => Boolean(d));

  const domains = unique([...urlDomains, ...emailDomains]);

  const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  const ips = unique(text.match(ipRegex) ?? []);

  const userMatches: string[] = [];
  const userHeaderMatch = text.match(/^(?:To|Delivered-To|User|Account|Target-User):\s*(.+)$/gim) ?? [];
  for (const line of userHeaderMatch) {
    const email = extractEmailAddress(line);
    if (email) userMatches.push(email);
    else {
      const val = line.split(':').slice(1).join(':').trim();
      if (val) userMatches.push(val);
    }
  }
  const users = unique(userMatches);

  const sha256 = text.match(/\b[a-fA-F0-9]{64}\b/g) ?? [];
  const sha1 = text.match(/\b[a-fA-F0-9]{40}\b/g) ?? [];
  const md5 = text.match(/\b[a-fA-F0-9]{32}\b/g) ?? [];
  const fileHashes = unique([...sha256, ...sha1, ...md5].map((h) => h.toLowerCase()));

  const attachmentHeaderMatches =
    text.match(/(?:filename=["']?([^"'\r\n;]+)["']?|Attachment:\s*([^\r\n]+))/gi) ?? [];
  const inlineFileMatches =
    text.match(/\b[\w.-]+\.(?:exe|scr|bat|cmd|vbs|js|hta|iso|img|lnk|ps1|xlsm|docm|pdf|zip)\b/gi) ??
    [];

  const attachmentsList: string[] = [];
  for (const match of attachmentHeaderMatches) {
    const fn = match.replace(/^(?:filename=|Attachment:\s*)/i, '').replace(/["']/g, '').trim();
    if (fn) attachmentsList.push(fn);
  }
  for (const fn of inlineFileMatches) {
    attachmentsList.push(fn.trim());
  }

  return {
    senders,
    replyTo,
    urls,
    domains,
    ips,
    users,
    fileHashes,
    attachments: unique(attachmentsList),
  };
}

export interface UrlCheckFinding {
  url: string;
  hostname: string;
  flags: DeterministicSignal[];
}

export function checkUrl(url: string, displayText?: string): UrlCheckFinding {
  const flags: DeterministicSignal[] = [];
  let hostname = '';
  let hasUserInfo = false;

  try {
    const parsed = new URL(url);
    hostname = parsed.hostname.toLowerCase();
    hasUserInfo = Boolean(parsed.username || parsed.password);
  } catch {
    const hostMatch = url.match(/^https?:\/\/([^/:?#]+)/i);
    hostname = (hostMatch?.[1] ?? url).toLowerCase();
  }

  // 1. IP-based URL
  const isIpHost =
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) ||
    /^0x[0-9a-f]+$/i.test(hostname) ||
    /^\d{8,12}$/.test(hostname) ||
    hostname.startsWith('[');
  if (isIpHost) {
    flags.push({
      id: `ip_url_${hostname}`,
      category: 'ip_url',
      label: 'IP-based URL',
      description: 'URL uses a raw IP literal instead of a domain name.',
      points: 20,
      evidence: url,
      severity: 'High',
    });
  }

  // 2. URL shortener
  const registrable = getRegistrableDomain(hostname);
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registrable)) {
    flags.push({
      id: `shortener_${hostname}`,
      category: 'url_shortener',
      label: 'URL shortener detected',
      description: 'Shortened link obscures final destination domain.',
      points: 12,
      evidence: url,
      severity: 'Medium',
    });
  }

  // 3. Suspicious TLD
  const tld = hostname.split('.').pop() ?? '';
  if (SUSPICIOUS_TLDS.has(tld) && !isIpHost) {
    flags.push({
      id: `tld_${hostname}`,
      category: 'suspicious_tld',
      label: `Suspicious TLD (.${tld})`,
      description: `Domain uses high-abuse top-level domain .${tld}.`,
      points: 12,
      evidence: hostname,
      severity: 'Medium',
    });
  }

  // 4. Homoglyph / Punycode lookalike
  if (HOMOGLYPH_REGEX.test(hostname) || hostname.includes('xn--')) {
    flags.push({
      id: `homoglyph_${hostname}`,
      category: 'domain_lookalike',
      label: 'IDN / Homoglyph domain',
      description: 'Hostname contains punycode or non-ASCII confusable characters.',
      points: 25,
      evidence: hostname,
      severity: 'Critical',
    });
  } else if (!isIpHost && hostname.includes('.')) {
    // 5. Typosquatting / brand-impersonation check
    const normalizedHost = normalizeHomoglyphs(hostname);
    let matchedLookalike: string | null = null;

    for (const brandDomain of PROTECTED_DOMAINS) {
      const brandLabel = brandDomain.split('.')[0];
      if (
        hostname === brandDomain ||
        registrable === brandDomain ||
        hostname.endsWith(`.${brandDomain}`)
      ) {
        continue;
      }

      const hostBase = registrable.split('.')[0];
      const normHostBase = normalizeHomoglyphs(hostBase);

      const distRaw = levenshtein(hostBase, brandLabel);
      const distNorm = levenshtein(normHostBase, brandLabel);
      const normSegments = normHostBase.split('-').filter((s) => s.length >= 4);
      const segmentLooksLikeBrand = normSegments.some(
        (seg) => levenshtein(seg, brandLabel) <= 1,
      );
      const containsBrandInSubdomainOrHyphen =
        ((hostname.includes(`${brandLabel}-`) ||
          hostname.includes(`-${brandLabel}`) ||
          hostname.includes(`${brandLabel}.`) ||
          normalizedHost.includes(`${brandLabel}-`) ||
          normalizedHost.includes(`-${brandLabel}`) ||
          normalizedHost.includes(`${brandLabel}.`) ||
          segmentLooksLikeBrand) &&
          !hostname.endsWith(`.${brandDomain}`));

      if (
        (distRaw > 0 && distRaw <= 2) ||
        (distNorm <= 1 && hostBase !== brandLabel) ||
        normalizedHost.includes(brandDomain.replace('.', '')) ||
        containsBrandInSubdomainOrHyphen
      ) {
        matchedLookalike = brandDomain;
        break;
      }
    }

    if (matchedLookalike) {
      flags.push({
        id: `lookalike_${hostname}`,
        category: 'domain_lookalike',
        label: 'Lookalike / typosquatted domain',
        description: `Domain closely mimics protected domain "${matchedLookalike}".`,
        points: 25,
        evidence: `${hostname} (resembles ${matchedLookalike})`,
        severity: 'Critical',
      });
    }
  }

  // 6. Embedded @ userinfo obfuscation
  if (hasUserInfo) {
    flags.push({
      id: `userinfo_${hostname}`,
      category: 'link_mismatch',
      label: 'URL credential/userinfo obfuscation',
      description: 'URL contains an "@" userinfo segment that can mislead readers.',
      points: 15,
      evidence: url,
      severity: 'High',
    });
  }

  // 7. Mismatched link display text vs href
  if (displayText) {
    const displayedUrlMatch = displayText.match(
      /(?:https?:\/\/)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i,
    );
    if (displayedUrlMatch?.[1]) {
      const displayedDomain = getRegistrableDomain(displayedUrlMatch[1]);
      if (displayedDomain && registrable && displayedDomain !== registrable) {
        flags.push({
          id: `mismatch_${hostname}`,
          category: 'link_mismatch',
          label: 'Mismatched link text vs href',
          description: `Visible link text claims "${displayedDomain}" but href targets "${registrable}".`,
          points: 22,
          evidence: `Displayed: "${displayText}" -> Target: "${url}"`,
          severity: 'High',
        });
      }
    }
  }

  return { url, hostname, flags };
}

export interface HeaderAnalysisResult {
  emailAuth: EmailAuthResults;
  signals: DeterministicSignal[];
}

export function analyzeEmailHeaders(rawEmail: string): HeaderAnalysisResult {
  const text = rawEmail || '';
  const signals: DeterministicSignal[] = [];

  const fromLine = text.match(/^From:\s*(.+)$/im)?.[1] ?? null;
  const replyToLine = text.match(/^Reply-To:\s*(.+)$/im)?.[1] ?? null;
  const authResults = text.match(/^Authentication-Results:[\s\S]*?(?=\n[A-Za-z-]+:|\n\n|$)/im)?.[0] ?? '';
  const receivedSpf = text.match(/^Received-SPF:\s*(.+)$/im)?.[1] ?? '';
  const combinedAuth = `${authResults}\n${receivedSpf}\n${text.slice(0, 1500)}`.toLowerCase();

  let spf: EmailAuthResults['spf'] = 'none';
  if (/\bspf=fail\b|\bhardfail\b/i.test(combinedAuth)) spf = 'fail';
  else if (/\bspf=softfail\b/i.test(combinedAuth)) spf = 'softfail';
  else if (/\bspf=neutral\b/i.test(combinedAuth)) spf = 'neutral';
  else if (/\bspf=pass\b/i.test(combinedAuth)) spf = 'pass';

  let dkim: EmailAuthResults['dkim'] = 'none';
  if (/\bdkim=fail\b/i.test(combinedAuth)) dkim = 'fail';
  else if (/\bdkim=pass\b/i.test(combinedAuth)) dkim = 'pass';

  let dmarc: EmailAuthResults['dmarc'] = 'none';
  if (/\bdmarc=fail\b/i.test(combinedAuth)) dmarc = 'fail';
  else if (/\bdmarc=pass\b/i.test(combinedAuth)) dmarc = 'pass';

  const fromAddress = extractEmailAddress(fromLine);
  const replyToAddress = extractEmailAddress(replyToLine);
  const fromDomain = getEmailDomain(fromAddress);
  const replyToDomain = getEmailDomain(replyToAddress);

  const fromReplyToMismatch = Boolean(
    fromDomain &&
      replyToDomain &&
      getRegistrableDomain(fromDomain) !== getRegistrableDomain(replyToDomain),
  );

  if (spf === 'fail' || spf === 'softfail') {
    signals.push({
      id: 'header_spf_fail',
      category: 'auth_header',
      label: `SPF ${spf}`,
      description: 'Sender IP failed SPF authorization check for the claimed domain.',
      points: spf === 'fail' ? 16 : 10,
      evidence: `SPF=${spf}${fromAddress ? ` (From: ${fromAddress})` : ''}`,
      severity: spf === 'fail' ? 'High' : 'Medium',
    });
  }

  if (dkim === 'fail') {
    signals.push({
      id: 'header_dkim_fail',
      category: 'auth_header',
      label: 'DKIM verification failed',
      description: 'Cryptographic DKIM signature failed verification.',
      points: 14,
      evidence: 'DKIM=fail in Authentication-Results',
      severity: 'High',
    });
  }

  if (dmarc === 'fail') {
    signals.push({
      id: 'header_dmarc_fail',
      category: 'auth_header',
      label: 'DMARC policy failed',
      description: 'Message failed DMARC alignment against the From domain.',
      points: 16,
      evidence: 'DMARC=fail in Authentication-Results',
      severity: 'High',
    });
  }

  if (fromReplyToMismatch) {
    signals.push({
      id: 'header_reply_to_mismatch',
      category: 'reply_to_mismatch',
      label: 'Reply-To vs From domain mismatch',
      description: 'Replies are routed to a different external domain than the apparent sender.',
      points: 18,
      evidence: `From: ${fromAddress} vs Reply-To: ${replyToAddress}`,
      severity: 'High',
    });
  }

  // Display-name brand spoofing (e.g. "Microsoft 365 Support <evil@random.xyz>")
  if (fromLine && fromDomain) {
    const displayNamePart = fromLine.split('<')[0]?.toLowerCase() ?? '';
    for (const brand of ['microsoft', 'google', 'okta', 'paypal', 'amazon', 'apple', 'docusign']) {
      if (
        displayNamePart.includes(brand) &&
        !getRegistrableDomain(fromDomain).includes(brand)
      ) {
        signals.push({
          id: `display_spoof_${brand}`,
          category: 'domain_lookalike',
          label: 'Display name brand impersonation',
          description: `Sender display name references "${brand}" while using unrelated domain "${fromDomain}".`,
          points: 18,
          evidence: fromLine.trim(),
          severity: 'High',
        });
        break;
      }
    }
  }

  return {
    emailAuth: {
      spf,
      dkim,
      dmarc,
      fromAddress,
      replyToAddress,
      fromReplyToMismatch,
    },
    signals,
  };
}

function detectBodyAndAttachmentSignals(
  rawText: string,
  entities: ExtractedEntities,
): DeterministicSignal[] {
  const signals: DeterministicSignal[] = [];
  const lower = rawText.toLowerCase();

  // Urgency / fear / reward / BEC pressure phrases
  const urgencyMatches = rawText.match(
    /\b(urgent|immediately|within 24 hours|account (?:suspended|locked|disabled|terminated)|final notice|action required|wire transfer|gift cards|confidential request|overdue invoice|unclaimed reward|verify immediately|legal action)\b/gi,
  );
  if (urgencyMatches && urgencyMatches.length > 0) {
    const uniqueTerms = unique(urgencyMatches.map((t) => t.toLowerCase()));
    const pts = Math.min(14, 6 + (uniqueTerms.length - 1) * 4);
    signals.push({
      id: 'body_urgency_language',
      category: 'urgency_language',
      label: 'Urgency, fear, or BEC pressure language',
      description: 'Message uses coercive deadlines, suspension threats, or urgent payment pressure.',
      points: pts,
      evidence: uniqueTerms.slice(0, 4).join(', '),
      severity: pts >= 12 ? 'High' : 'Medium',
    });
  }

  // Credential / MFA / payment harvesting requests
  const credMatches = rawText.match(
    /\b(verify your (?:password|account|identity|credentials)|confirm your (?:password|login|mfa|2fa)|sign in to (?:avoid|keep|unlock)|reset your password|enter your (?:otp|pin|passcode)|update payment details|bank routing)\b/gi,
  );
  if (credMatches && credMatches.length > 0) {
    const uniqueCreds = unique(credMatches.map((t) => t.toLowerCase()));
    signals.push({
      id: 'body_credential_request',
      category: 'credential_request',
      label: 'Credential or sensitive action request',
      description: 'Content explicitly solicits passwords, MFA tokens, or payment changes.',
      points: 15,
      evidence: uniqueCreds.slice(0, 3).join(', '),
      severity: 'High',
    });
  }

  // Risky attachments (including double extensions like invoice.pdf.exe)
  const riskyFound: string[] = [];
  for (const att of entities.attachments) {
    const attLower = att.toLowerCase();
    const hasRiskyExt = RISKY_EXTENSIONS.some((ext) => attLower.endsWith(ext));
    const hasDoubleExt = /\.(?:pdf|docx?|xlsx?|txt|jpg|png)\.(?:exe|scr|bat|cmd|js|vbs|hta|lnk)$/i.test(
      attLower,
    );
    if (hasRiskyExt || hasDoubleExt) {
      riskyFound.push(att);
    }
  }

  if (riskyFound.length > 0) {
    const hasDouble = riskyFound.some((a) =>
      /\.(?:pdf|docx?|xlsx?)\.(?:exe|scr|bat|js|vbs|hta|lnk)$/i.test(a),
    );
    signals.push({
      id: 'risky_attachment',
      category: 'risky_attachment',
      label: hasDouble ? 'Double-extension executable attachment' : 'High-risk attachment type',
      description: 'Attachment extension can execute scripts, macros, or native binaries.',
      points: hasDouble ? 25 : 18,
      evidence: riskyFound.join(', '),
      severity: hasDouble ? 'Critical' : 'High',
    });
  }

  // Also check explicit suspicious sender patterns in non-email alerts (e.g. powershell encodedCommand)
  if (
    /powershell\s+.*-enc|-encodedcommand|mimikatz|curl\s+.*\|\s*sh|wget\s+http/i.test(lower)
  ) {
    signals.push({
      id: 'suspicious_command_payload',
      category: 'risky_attachment',
      label: 'Suspicious execution command indicator',
      description: 'Alert text contains encoded or piped remote-execution command patterns.',
      points: 22,
      evidence: 'Encoded PowerShell or remote shell pipe pattern detected',
      severity: 'Critical',
    });
  }

  return signals;
}

export function scoreRisk(rawText: string): DeterministicAnalysisResult {
  const entities = extractEntities(rawText);
  const headerResult = analyzeEmailHeaders(rawText);
  const linkPairs = extractLinksWithDisplayText(rawText);

  const linkMap = new Map<string, string>();
  for (const pair of linkPairs) {
    if (!linkMap.has(pair.href)) {
      linkMap.set(pair.href, pair.displayText);
    }
  }

  const urlSignals: DeterministicSignal[] = [];
  const seenSignalIds = new Set<string>();

  for (const url of entities.urls) {
    const check = checkUrl(url, linkMap.get(url));
    for (const sig of check.flags) {
      if (!seenSignalIds.has(sig.id)) {
        seenSignalIds.add(sig.id);
        urlSignals.push(sig);
      }
    }
  }

  // Also inspect domains extracted from From/Reply-To that weren't in URLs
  for (const domain of entities.domains) {
    const hasUrlForDomain = entities.urls.some((u) => u.toLowerCase().includes(domain));
    if (!hasUrlForDomain) {
      const check = checkUrl(`https://${domain}`);
      for (const sig of check.flags) {
        if (!seenSignalIds.has(sig.id)) {
          seenSignalIds.add(sig.id);
          urlSignals.push(sig);
        }
      }
    }
  }

  const bodySignals = detectBodyAndAttachmentSignals(rawText, entities);

  const allSignals = [...headerResult.signals, ...urlSignals, ...bodySignals].sort(
    (a, b) => b.points - a.points,
  );

  const rawSum = allSignals.reduce((acc, s) => acc + s.points, 0);
  const riskScore = Math.min(100, rawSum);

  return {
    riskScore,
    maxScore: 100,
    signals: allSignals,
    entities,
    emailAuth: headerResult.emailAuth,
    analyzedAt: new Date().toISOString(),
  };
}

export function riskScoreToSeverity(score: number): Severity {
  if (score >= 70) return 'Critical';
  if (score >= 45) return 'High';
  if (score >= 20) return 'Medium';
  return 'Low';
}
