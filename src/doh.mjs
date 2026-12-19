/**
 * Live RFC 8484 DNS-over-HTTPS (DoH) resolver for root TXT and _dmarc TXT records.
 * Uses Cloudflare public DoH JSON endpoint by default (zero API keys required).
 */
import { decodeTxtRecords, normalizeDomain } from './signatures.mjs';

export const DEFAULT_DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

function validateDohEndpoint(rawEndpoint) {
  let parsed;
  try {
    parsed = new URL(String(rawEndpoint || ''));
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;
  if (!normalizeDomain(parsed.hostname)) return null;
  parsed.search = '';
  parsed.hash = '';
  return parsed;
}

async function fetchTxtRecords(name, fetchImpl, dohUrl, timeoutMs, allowNxdomain = false) {
  const reqUrl = new URL(dohUrl.toString());
  reqUrl.searchParams.set('name', name);
  reqUrl.searchParams.set('type', 'TXT');

  const resp = await fetchImpl(reqUrl.toString(), {
    method: 'GET',
    headers: { Accept: 'application/dns-json' },
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) {
    throw new Error(`DoH HTTP ${resp.status} for ${name}`);
  }
  const data = await resp.json();
  if (!data || typeof data !== 'object' || typeof data.Status !== 'number') {
    throw new Error(`Malformed DoH JSON for ${name}`);
  }
  if (data.Status === 3 && allowNxdomain) {
    return [];
  }
  if (data.Status !== 0) {
    throw new Error(`DoH DNS error status ${data.Status} for ${name}`);
  }
  const answers = Array.isArray(data.Answer) ? data.Answer : [];
  return answers
    .filter((a) => a && Number(a.type) === 16 && typeof a.data === 'string')
    .map((a) => a.data.replace(/"\s+"/g, '').replace(/^"|"$/g, '').trim())
    .filter(Boolean);
}

/**
 * Resolve a domain's root TXT and _dmarc TXT records via RFC 8484 DoH and decode vendor signals.
 */
export async function xrayDomain(rawDomain, opts = {}) {
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    return {
      ok: false,
      domain: String(rawDomain || ''),
      error: 'Invalid or disallowed domain name.',
    };
  }

  const dohUrl = validateDohEndpoint(opts.dohEndpoint || DEFAULT_DOH_ENDPOINT);
  if (!dohUrl) {
    return {
      ok: false,
      domain,
      error: 'Invalid or disallowed DoH endpoint (must be public HTTPS URL).',
    };
  }

  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const timeoutMs =
    Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
      ? Math.min(opts.timeoutMs, 30000)
      : 8000;

  try {
    let dmarcError = false;
    const [rootTxt, dmarcTxt] = await Promise.all([
      fetchTxtRecords(domain, fetchImpl, dohUrl, timeoutMs, false),
      fetchTxtRecords(`_dmarc.${domain}`, fetchImpl, dohUrl, timeoutMs, true).catch(() => {
        dmarcError = true;
        return [];
      }),
    ]);

    const decoded = decodeTxtRecords(rootTxt, dmarcTxt);
    if (dmarcError) {
      decoded.dmarcPolicy = 'lookup_error';
    }
    return {
      ok: true,
      domain,
      scannedAtUtc: new Date().toISOString(),
      ...decoded,
      hostedApiUrl: `https://stackdiffdns.io/api/stackdiff/clay-feed?domain=${encodeURIComponent(domain)}`,
      profileUrl: `https://stackdiffdns.io/?domain=${encodeURIComponent(domain)}#xray`,
    };
  } catch (err) {
    return {
      ok: false,
      domain,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
