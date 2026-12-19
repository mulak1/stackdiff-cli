/**
 * Deterministic root-DNS TXT / SPF / DMARC vendor signature matcher,
 * terminal sanitizer, and RFC 4180 CSV helpers.
 * Loads vendor signatures from the open top-level `signatures.json` registry.
 */
import fs from 'node:fs';

const RAW_REGISTRY = JSON.parse(
  fs.readFileSync(new URL('../signatures.json', import.meta.url), 'utf8')
);

export const VENDOR_SIGNATURES = Object.freeze(
  (RAW_REGISTRY.signatures || []).map((entry, idx) => {
    if (!entry || typeof entry !== 'object') {
      throw new Error(`Invalid signature entry at index ${idx}`);
    }
    if (typeof entry.id !== 'string' || !entry.id.trim()) {
      throw new Error(`Missing signature id at index ${idx}`);
    }
    if (typeof entry.pattern !== 'string' || !entry.pattern.trim()) {
      throw new Error(`Missing or empty regex pattern for signature "${entry.id}"`);
    }
    return Object.freeze({
      id: entry.id.trim(),
      name: String(entry.name || entry.id).trim(),
      category: String(entry.category || 'SaaS').trim(),
      confidence: entry.confidence || 'verification_token',
      pattern: new RegExp(entry.pattern, 'i'),
    });
  })
);

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const PRIVATE_SUFFIXES = ['.local', '.localhost', '.internal', '.lan', '.home', '.arpa'];
// Strip ANSI CSI/OSC escape sequences, C0/C1 control chars, and BiDi overrides.
const ANSI_ESCAPE_RE = /\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])/g;
const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g;

export function sanitizeTerminalText(value) {
  return String(value ?? '')
    .replace(ANSI_ESCAPE_RE, '')
    .replace(CONTROL_AND_BIDI_RE, '');
}

/**
 * Normalize and validate a user-supplied domain or URL.
 * Rejects IP literals, private/local suffixes, credentials, and invalid hostnames.
 */
export function normalizeDomain(rawInput) {
  if (typeof rawInput !== 'string') return null;
  let candidate = rawInput.trim().toLowerCase();
  if (!candidate || candidate.length > 2048) return null;

  if (/[\s@]/.test(candidate)) return null;

  if (candidate.startsWith('http://') || candidate.startsWith('https://')) {
    try {
      const parsed = new URL(candidate);
      if (parsed.username || parsed.password) return null;
      candidate = parsed.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    candidate = candidate.split('/')[0].split('?')[0].split('#')[0];
  }

  candidate = candidate.replace(/\.+$/, '').replace(/^www\./, '');
  if (!candidate || candidate.length > 253) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(candidate) || candidate.includes(':')) return null;
  if (candidate === 'localhost' || PRIVATE_SUFFIXES.some((s) => candidate.endsWith(s))) return null;
  if (!DOMAIN_RE.test(candidate)) return null;
  return candidate;
}

/**
 * Decode an array of raw DNS TXT strings into matched vendors, AI vendors, and proofs.
 */
export function decodeTxtRecords(txtRecords, dmarcRecords = []) {
  const cleanTxt = Array.isArray(txtRecords)
    ? txtRecords.map((r) => sanitizeTerminalText(String(r || '').replace(/^"|"$/g, '').trim())).filter(Boolean)
    : [];
  const cleanDmarc = Array.isArray(dmarcRecords)
    ? dmarcRecords.map((r) => sanitizeTerminalText(String(r || '').replace(/^"|"$/g, '').trim())).filter(Boolean)
    : [];

  const matched = [];
  const proofs = {};

  for (const sig of VENDOR_SIGNATURES) {
    const hit = cleanTxt.find((line) => sig.pattern.test(line));
    if (hit) {
      matched.push({ id: sig.id, name: sig.name, category: sig.category, confidence: sig.confidence });
      proofs[sig.id] = hit.length > 140 ? `${hit.slice(0, 137)}...` : hit;
    }
  }

  const spfRecord = cleanTxt.find((line) => /^v=spf1\b/i.test(line)) || null;
  const dmarcRecord = cleanDmarc.find((line) => /^v=DMARC1\b/i.test(line)) || null;
  const dmarcPolicyMatch = dmarcRecord ? dmarcRecord.match(/\bp=(none|quarantine|reject)\b/i) : null;

  return {
    txtCount: cleanTxt.length,
    vendors: matched,
    aiVendors: matched.filter((v) => v.category === 'AI'),
    proofs,
    spfPresent: Boolean(spfRecord),
    dmarcPolicy: dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : 'none_found',
  };
}

/**
 * Parse one RFC 4180 CSV line (handles quoted commas and escaped "" quotes).
 */
export function parseCsvLine(line) {
  const cols = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      cols.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cols.push(current.trim());
  return cols;
}

/**
 * Extract domain column values from CSV text (strips UTF-8 BOM, supports quoted fields).
 */
export function extractDomainsFromCsv(csvText) {
  const stripped = String(csvText || '').replace(/^\uFEFF/, '');
  const lines = stripped.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return [];
  const firstCols = parseCsvLine(lines[0]).map((c) => c.toLowerCase());
  const domainColIdx = firstCols.findIndex((c) => c === 'domain' || c === 'website' || c === 'company_domain');
  const startRow = domainColIdx >= 0 ? 1 : 0;
  const colIdx = domainColIdx >= 0 ? domainColIdx : 0;

  const out = [];
  for (let i = startRow; i < lines.length; i += 1) {
    const cols = parseCsvLine(lines[i]);
    const raw = (cols[colIdx] || '').trim();
    if (raw) out.push(raw);
  }
  return out;
}

/**
 * Escape a CSV cell safely and neutralize spreadsheet formula injection (=, +, -, @, tab, CR, LF).
 */
export function safeCsvCell(value) {
  let str = String(value ?? '');
  if (/^[\t\r\n]|^\s*[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}
