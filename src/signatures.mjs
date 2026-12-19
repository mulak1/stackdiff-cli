/**
 * Deterministic root-DNS TXT / SPF / DMARC vendor signature matcher,
 * terminal sanitizer, and RFC 4180 CSV helpers.
 * Zero external dependencies.
 */

export const VENDOR_SIGNATURES = Object.freeze([
  { id: 'openai_enterprise', name: 'OpenAI Enterprise', category: 'AI', pattern: /openai-domain-verification=/i },
  { id: 'anthropic_enterprise', name: 'Anthropic Claude', category: 'AI', pattern: /anthropic-domain-verification/i },
  { id: 'perplexity_enterprise', name: 'Perplexity Enterprise', category: 'AI', pattern: /perplexity-domain-verification/i },
  { id: 'okta', name: 'Okta', category: 'SSO', pattern: /okta-verification=|amazonses.*okta/i },
  { id: 'snowflake', name: 'Snowflake', category: 'Data', pattern: /snowflake-domain-verification/i },
  { id: 'vanta', name: 'Vanta', category: 'Security', pattern: /vanta-domain-verification=/i },
  { id: 'drata', name: 'Drata', category: 'Security', pattern: /drata-domain-verification=/i },
  { id: 'salesforce', name: 'Salesforce', category: 'CRM', pattern: /_spf\.salesforce\.com|pardot\d+=/i },
  { id: 'hubspot', name: 'HubSpot', category: 'CRM', pattern: /hubspot-developer-verification=|include:\d+\.spf\d+\.hubspotemail\.net/i },
  { id: 'stripe', name: 'Stripe', category: 'Billing', pattern: /stripe-verification=/i },
  { id: 'atlassian', name: 'Atlassian', category: 'Productivity', pattern: /atlassian-domain-verification=/i },
  { id: 'google_workspace', name: 'Google Workspace', category: 'Productivity', pattern: /google-site-verification=|include:_spf\.google\.com/i },
  { id: 'microsoft_365', name: 'Microsoft 365', category: 'Productivity', pattern: /\bMS=ms\d+|include:spf\.protection\.outlook\.com/i },
  { id: 'notion', name: 'Notion', category: 'Productivity', pattern: /notion-domain-verification=/i },
  { id: 'slack', name: 'Slack', category: 'Collaboration', pattern: /slack-domain-verification=/i },
  { id: 'figma', name: 'Figma', category: 'Design', pattern: /figma-domain-verification=/i },
  { id: 'linear', name: 'Linear', category: 'Engineering', pattern: /linear-domain-verification=/i },
  { id: 'datadog', name: 'Datadog', category: 'Observability', pattern: /datadog-domain-verification=/i },
  { id: 'zendesk', name: 'Zendesk', category: 'Support', pattern: /mail\.zendesk\.com|zendeskverification=/i },
  { id: 'intercom', name: 'Intercom', category: 'Support', pattern: /intercom-domain-verification=/i },
  { id: 'rippling', name: 'Rippling', category: 'HRIS', pattern: /rippling-domain-verification=/i },
  { id: 'sendgrid', name: 'SendGrid', category: 'Email', pattern: /include:sendgrid\.net/i },
  { id: 'postmark', name: 'Postmark', category: 'Email', pattern: /spf\.mtasv\.net/i },
  { id: 'aws_ses', name: 'Amazon SES', category: 'Email', pattern: /include:amazonses\.com/i },
  { id: 'docusign', name: 'DocuSign', category: 'Legal', pattern: /docusign=/i },
  { id: 'miro', name: 'Miro', category: 'Collaboration', pattern: /miro-verification=/i },
  { id: 'canva', name: 'Canva', category: 'Design', pattern: /canva-site-verification=/i },
  { id: 'cursor', name: 'Cursor', category: 'AI', pattern: /cursor-domain-verification/i },
]);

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
  if (!candidate || candidate.length > 253) return null;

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
      matched.push({ id: sig.id, name: sig.name, category: sig.category });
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
