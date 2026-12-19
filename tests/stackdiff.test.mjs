import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {
  decodeTxtRecords,
  extractDomainsFromCsv,
  normalizeDomain,
  safeCsvCell,
  sanitizeTerminalText,
} from '../src/signatures.mjs';
import { xrayDomain } from '../src/doh.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/stackdiff.mjs');
const RECIPE_PATH = path.resolve(__dirname, '../clay/clay-http-api-recipe.json');
const PKG_PATH = path.resolve(__dirname, '../package.json');

test('normalizeDomain validates public domains and rejects private, IP, and credentialed inputs', () => {
  assert.equal(normalizeDomain('https://www.Brex.com/pricing?x=1'), 'brex.com');
  assert.equal(normalizeDomain('  STRIpe.com.  '), 'stripe.com');
  assert.equal(normalizeDomain('localhost'), null);
  assert.equal(normalizeDomain('internal.local'), null);
  assert.equal(normalizeDomain('127.0.0.1'), null);
  assert.equal(normalizeDomain('169.254.169.254'), null);
  assert.equal(normalizeDomain('https://user:pass@brex.com'), null);
  assert.equal(normalizeDomain('not a domain'), null);
  assert.equal(normalizeDomain(''), null);
});

test('decodeTxtRecords detects AI, SSO, security, SPF, DMARC and strips ANSI/control escapes', () => {
  const decoded = decodeTxtRecords(
    [
      '"v=spf1 include:_spf.google.com include:sendgrid.net ~all"',
      '"openai-domain-verification=dv-abc123\x1b]52;c;evil\x07\x1b[31m"',
      '"anthropic-domain-verification-xyz987"',
      '"okta-verification=okt-555"',
      '"vanta-domain-verification=vnt-999"',
    ],
    ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"']
  );

  assert.equal(decoded.txtCount, 5);
  assert.equal(decoded.spfPresent, true);
  assert.equal(decoded.dmarcPolicy, 'reject');
  assert.deepEqual(
    decoded.aiVendors.map((v) => v.id),
    ['openai_enterprise', 'anthropic_enterprise']
  );
  assert.ok(decoded.vendors.some((v) => v.id === 'okta'));
  assert.ok(decoded.vendors.some((v) => v.id === 'vanta'));
  assert.ok(decoded.vendors.some((v) => v.id === 'sendgrid'));
  assert.equal(decoded.proofs.openai_enterprise, 'openai-domain-verification=dv-abc123');
  assert.equal(sanitizeTerminalText('a\x1b[2Jb\u202ec'), 'abc');
});

test('safeCsvCell neutralizes spreadsheet formula injection including leading whitespace/newlines', () => {
  assert.equal(safeCsvCell('=CMD()'), "'=CMD()");
  assert.equal(safeCsvCell('+1+2'), "'+1+2");
  assert.equal(safeCsvCell('-SUM(A1)'), "'-SUM(A1)");
  assert.equal(safeCsvCell('@evil'), "'@evil");
  assert.equal(safeCsvCell('\n=CMD()'), "\"'\n=CMD()\"");
  assert.equal(safeCsvCell('  =CMD()'), "'  =CMD()");
  assert.equal(safeCsvCell('a, "b"'), '"a, ""b"""');
});

test('extractDomainsFromCsv handles UTF-8 BOM, quoted commas, and headerless lists', () => {
  const bomCsv = '\uFEFFcompany,domain,notes\n"Acme, Inc.",acme.com,"Tier ""A"""\nBeta Corp,beta.io,ok\n';
  assert.deepEqual(extractDomainsFromCsv(bomCsv), ['acme.com', 'beta.io']);

  const headerless = 'brex.com\nstripe.com\n';
  assert.deepEqual(extractDomainsFromCsv(headerless), ['brex.com', 'stripe.com']);
  assert.deepEqual(extractDomainsFromCsv(''), []);
});

test('xrayDomain resolves mocked RFC 8484 DoH JSON, validates RCODEs, and blocks unsafe dohEndpoint', async () => {
  const mockFetch = async (url, init) => {
    assert.equal(init.redirect, 'error');
    if (String(url).includes('_dmarc.')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          Status: 0,
          Answer: [{ type: 16, data: '"v=DMARC1; " "p=quarantine;"' }],
        }),
      };
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({
        Status: 0,
        Answer: [
          { type: 16, data: '"openai-domain-verification=dv-test-token"' },
          { type: 16, data: '"v=spf1 include:_spf.google.com ~all"' },
        ],
      }),
    };
  };

  const res = await xrayDomain('brex.com', { fetchImpl: mockFetch });
  assert.equal(res.ok, true);
  assert.equal(res.domain, 'brex.com');
  assert.equal(res.dmarcPolicy, 'quarantine');
  assert.equal(res.aiVendors.length, 1);
  assert.equal(res.aiVendors[0].id, 'openai_enterprise');
  assert.equal(res.hostedApiUrl, 'https://stackdiffdns.io/api/stackdiff/clay-feed?domain=brex.com');

  // NXDOMAIN (Status 3) and SERVFAIL (Status 2) must fail closed
  const nxFetch = async () => ({ ok: true, status: 200, json: async () => ({ Status: 3 }) });
  const nxRes = await xrayDomain('nonexistent-xyz-test.io', { fetchImpl: nxFetch });
  assert.equal(nxRes.ok, false);
  assert.match(nxRes.error, /status 3/i);

  // _dmarc NXDOMAIN (Status 3 with allowNxdomain=true) resolves cleanly to none_found
  const dmarcNxFetch = async (url) => {
    if (String(url).includes('_dmarc.')) return { ok: true, status: 200, json: async () => ({ Status: 3 }) };
    return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
  };
  const dmarcNxRes = await xrayDomain('brex.com', { fetchImpl: dmarcNxFetch });
  assert.equal(dmarcNxRes.ok, true);
  assert.equal(dmarcNxRes.dmarcPolicy, 'none_found');

  // Transient _dmarc failure surfaces lookup_error instead of none_found
  const dmarcErrFetch = async (url) => {
    if (String(url).includes('_dmarc.')) return { ok: false, status: 503, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
  };
  const dmarcErrRes = await xrayDomain('brex.com', { fetchImpl: dmarcErrFetch });
  assert.equal(dmarcErrRes.ok, true);
  assert.equal(dmarcErrRes.dmarcPolicy, 'lookup_error');

  // Reject unsafe dohEndpoint (non-HTTPS, private/IP HTTPS, credentialed HTTPS)
  for (const badUrl of [
    'http://127.0.0.1/dns-query',
    'https://127.0.0.1/dns-query',
    'https://user:pass@cloudflare-dns.com/dns-query',
  ]) {
    const badDoh = await xrayDomain('brex.com', { dohEndpoint: badUrl });
    assert.equal(badDoh.ok, false);
    assert.match(badDoh.error, /disallowed DoH endpoint/i);
  }

  const badDomain = await xrayDomain('127.0.0.1', { fetchImpl: mockFetch });
  assert.equal(badDomain.ok, false);
});

test('CLI supports --help, --version, --clay single source of truth, and rejects malformed --csv/--out flags', () => {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf8'));
  const helpOut = execFileSync(process.execPath, [BIN_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /stackdiffdns\.io/);

  const verOut = execFileSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(verOut, pkg.version);

  const clayOut = execFileSync(process.execPath, [BIN_PATH, '--clay'], { encoding: 'utf8' });
  const recipeFile = fs.readFileSync(RECIPE_PATH, 'utf8');
  assert.equal(clayOut, recipeFile);
  const parsed = JSON.parse(clayOut);
  assert.equal(parsed.method, 'GET');
  assert.equal(parsed.endpoint, 'https://stackdiffdns.io/api/stackdiff/clay-feed?domain={{Domain}}');
  assert.equal(parsed.fieldMappings.txt_record_count, '{{response.txtRecordCount}}');

  const missingCsv = spawnSync(process.execPath, [BIN_PATH, '--csv', '--out', 'out.csv'], { encoding: 'utf8' });
  assert.equal(missingCsv.status, 1);

  const missingOut = spawnSync(process.execPath, [BIN_PATH, '--csv', 'nonexistent.csv', '--out'], { encoding: 'utf8' });
  assert.equal(missingOut.status, 1);

  const badDomainExit = spawnSync(process.execPath, [BIN_PATH, '127.0.0.1', '--json'], { encoding: 'utf8' });
  assert.equal(badDomainExit.status, 1);
});
