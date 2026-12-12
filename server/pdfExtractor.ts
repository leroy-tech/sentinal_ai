import { inflateSync } from 'node:zlib';

function decodePdfLiteralString(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const next = raw[i + 1];
    if (!next) break;
    i += 1;
    if (next === 'n') out += '\n';
    else if (next === 'r') out += ' ';
    else if (next === 't') out += ' ';
    else if (next === 'b' || next === 'f') out += '';
    else if (next === '(' || next === ')' || next === '\\') out += next;
    else if (/[0-7]/.test(next)) {
      const octal = raw.slice(i, i + 3).match(/^[0-7]{1,3}/)?.[0] ?? next;
      i += octal.length - 1;
      const code = parseInt(octal, 8);
      if (code >= 32 && code < 127) {
        out += String.fromCharCode(code);
      }
    } else {
      out += next;
    }
  }
  return out;
}

function extractTextTokensFromStream(streamText: string): string[] {
  const parts: string[] = [];

  // Extract inside BT ... ET blocks first when present
  const btBlocks = streamText.match(/BT[\s\S]*?ET/g);
  const targets = btBlocks && btBlocks.length > 0 ? btBlocks : [streamText];

  for (const block of targets) {
    // Match TJ arrays: [(abc) -20 (def)] TJ
    const tjArrayRegex = /\[((?:[^[\]]|\([^)]*\))*)\]\s*TJ/g;
    let arrayMatch: RegExpExecArray | null;
    while ((arrayMatch = tjArrayRegex.exec(block)) !== null) {
      const inner = arrayMatch[1];
      const strRegex = /\(((?:\\.|[^\\()])*)\)/g;
      let strMatch: RegExpExecArray | null;
      let line = '';
      while ((strMatch = strRegex.exec(inner)) !== null) {
        line += decodePdfLiteralString(strMatch[1]);
      }
      if (line.trim()) parts.push(line.trim());
    }

    // Match Tj / ' / " single literal strings: (text) Tj
    const singleTjRegex = /\(((?:\\.|[^\\()])*)\)\s*(?:Tj|'|")/g;
    let singleMatch: RegExpExecArray | null;
    while ((singleMatch = singleTjRegex.exec(block)) !== null) {
      const decoded = decodePdfLiteralString(singleMatch[1]).trim();
      if (decoded) parts.push(decoded);
    }
  }

  return parts;
}

export function extractPdfTextDeterministic(pdfBuffer: Buffer): string {
  const latin1 = pdfBuffer.toString('latin1');
  const collected: string[] = [];

  const streamRegex = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let match: RegExpExecArray | null;

  while ((match = streamRegex.exec(latin1)) !== null) {
    const rawStream = Buffer.from(match[1], 'latin1');
    let textCandidate = '';

    // Check if stream header uses FlateDecode or looks zlib-compressed (0x78)
    const headerSlice = latin1.slice(Math.max(0, match.index - 220), match.index);
    const isFlate = /\/FlateDecode/.test(headerSlice) || rawStream[0] === 0x78;

    if (isFlate) {
      try {
        textCandidate = inflateSync(rawStream).toString('latin1');
      } catch {
        textCandidate = rawStream.toString('latin1');
      }
    } else {
      textCandidate = rawStream.toString('latin1');
    }

    const tokens = extractTextTokensFromStream(textCandidate);
    if (tokens.length > 0) {
      collected.push(tokens.join(' '));
    }
  }

  if (collected.length === 0) {
    // Fallback: scan uncompressed PDF literal strings directly
    const directTokens = extractTextTokensFromStream(latin1);
    if (directTokens.length > 0) {
      collected.push(directTokens.join(' '));
    }
  }

  return collected
    .join('\n\n')
    .replace(/[^\x09\x0A\x0D\x20-\x7E]/g, ' ')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}
