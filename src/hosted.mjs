/**
 * Hosted StackDiffDNS Clay Feed & Historical Stack-Change Diff client.
 * Queries https://stackdiffdns.io/api/stackdiff/clay-feed (free single-domain
 * lookups up to 30 req/min, or Pro weekly_diffs & segment feeds with license key).
 */
import { normalizeDomain } from './signatures.mjs';

export const HOSTED_CLAY_FEED_URL = 'https://stackdiffdns.io/api/stackdiff/clay-feed';
const SAFE_HEADER_TOKEN_RE = /^[\x21-\x7e]{1,256}$/;

/**
 * Fetch hosted StackDiffDNS enrichment or Pro weekly stack-change diffs.
 */
export async function fetchHostedDiffs(opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const timeoutMs =
    Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
      ? Math.min(opts.timeoutMs, 30000)
      : 10000;

  const url = new URL(HOSTED_CLAY_FEED_URL);
  const licenseKey = String(opts.licenseKey || '').trim();

  if (licenseKey && !SAFE_HEADER_TOKEN_RE.test(licenseKey)) {
    return { ok: false, error: 'Invalid license key format.' };
  }

  if (opts.domain) {
    const cleanDomain = normalizeDomain(opts.domain);
    if (!cleanDomain) {
      return { ok: false, error: 'Invalid or disallowed domain name.' };
    }
    url.searchParams.set('domain', cleanDomain);
  } else if (!licenseKey) {
    return {
      ok: false,
      error:
        'Provide a domain for free live Clay JSON, or set a Pro license key (STACKDIFF_LICENSE_KEY) for full weekly stack-change diffs.',
    };
  }

  if (opts.vendor !== undefined && opts.vendor !== null && String(opts.vendor).trim() !== '') {
    const cleanVendor = String(opts.vendor).trim().toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 64);
    if (!cleanVendor) {
      return { ok: false, error: 'Invalid vendor ID filter.' };
    }
    url.searchParams.set('vendor', cleanVendor);
  }

  const headers = { Accept: 'application/json' };
  if (licenseKey) {
    headers['X-ExactBaseline-License'] = licenseKey;
  }

  try {
    const resp = await fetchImpl(url.toString(), {
      method: 'GET',
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await resp.text();
    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      return { ok: false, status: resp.status, error: `Non-JSON response (HTTP ${resp.status})` };
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { ok: false, status: resp.status, error: 'Malformed JSON payload from hosted API.' };
    }
    if (!resp.ok || payload.ok === false) {
      return {
        ok: false,
        status: resp.status,
        error: String(payload.error || `Hosted API HTTP ${resp.status}`),
      };
    }
    return payload;
  } catch (err) {
    let msg = err instanceof Error ? err.message : String(err);
    if (licenseKey) msg = msg.replaceAll(licenseKey, '[REDACTED]');
    return { ok: false, error: msg };
  }
}
