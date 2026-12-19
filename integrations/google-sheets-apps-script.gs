/**
 * StackDiffDNS Custom Formulas for Google Sheets (Extensions -> Apps Script).
 * Calls the ungated StackDiffDNS Clay HTTP API (up to 30 req/min free).
 * Hosted Pro feeds & $29 Verified CSVs: https://stackdiffdns.io/
 */

function normalizeSheetDomain_(rawInput) {
  var s = String(rawInput || '').trim().toLowerCase();
  if (!s || s.length > 2048 || /[\s@]/.test(s)) return null;
  s = s.replace(/^https?:\/\//, '').split(/[/?#:]/)[0].replace(/\.+$/, '').replace(/^www\./, '');
  if (!s || s.length > 240) return null;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(s)) return null;
  return s;
}

function fetchStackDiff_(domain) {
  var clean = normalizeSheetDomain_(domain);
  if (!clean) return null;

  var cache = CacheService.getScriptCache();
  var cacheKey = 'sd:' + clean;
  try {
    var cached = cache.get(cacheKey);
    if (cached) {
      var cachedObj = JSON.parse(cached);
      if (cachedObj && cachedObj.ok === true) return cachedObj;
    }
  } catch (e) {
    // Ignore corrupted cache entry and re-fetch
  }

  var url = 'https://stackdiffdns.io/api/stackdiff/clay-feed?domain=' + encodeURIComponent(clean);
  try {
    var resp = UrlFetchApp.fetch(url, {
      muteHttpExceptions: true,
      followRedirects: false,
      headers: { Accept: 'application/json' },
    });
    if (resp.getResponseCode() !== 200) return null;
    var text = resp.getContentText();
    var parsed = JSON.parse(text);
    if (!parsed || parsed.ok !== true) return null;
    if (text.length < 100000) {
      cache.put(cacheKey, text, 21600); // 6-hour cache for valid responses only
    }
    return parsed;
  } catch (e) {
    return null;
  }
}

/**
 * Returns comma-separated verified enterprise AI vendors (e.g. "openai_enterprise, anthropic_enterprise").
 * @param {string} domain Company domain (e.g. "brex.com")
 * @return {string}
 * @customfunction
 */
function STACKDIFF_AI(domain) {
  var data = fetchStackDiff_(domain);
  if (!data || !data.ok) return 'Lookup error';
  return (data.aiVendors || []).join(', ') || 'None in root TXT';
}

/**
 * Returns comma-separated list of all verified SaaS/AI/SSO vendors from root DNS TXT records.
 * @param {string} domain Company domain (e.g. "brex.com")
 * @return {string}
 * @customfunction
 */
function STACKDIFF_VENDORS(domain) {
  var data = fetchStackDiff_(domain);
  if (!data || !data.ok) return 'Lookup error';
  return (data.vendors || []).join(', ') || 'None in root TXT';
}
