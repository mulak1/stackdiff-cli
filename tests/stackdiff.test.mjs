import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import {
  VENDOR_SIGNATURES,
  decodeTxtRecords,
  extractDomainsFromCsv,
  normalizeDomain,
  safeCsvCell,
  sanitizeTerminalText,
} from '../src/signatures.mjs';
import { xrayDomain } from '../src/doh.mjs';
import { fetchHostedDiffs } from '../src/hosted.mjs';
import { handleMcpMessage } from '../src/mcp.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/stackdiff.mjs');
const RECIPE_PATH = path.resolve(__dirname, '../clay/clay-http-api-recipe.json');
const N8N_PATH = path.resolve(__dirname, '../integrations/n8n-stackdiff-enrichment-workflow.json');
const PKG_PATH = path.resolve(__dirname, '../package.json');

test('open signatures.json registry loads cleanly with unique IDs and valid confidence tiers', () => {
  assert.ok(VENDOR_SIGNATURES.length >= 25);
  const ids = new Set();
  for (const sig of VENDOR_SIGNATURES) {
    assert.ok(sig.id && !ids.has(sig.id), `Duplicate or empty signature ID: ${sig.id}`);
    ids.add(sig.id);
    assert.ok(['infrastructure', 'verification_token'].includes(sig.confidence));
    assert.ok(sig.pattern instanceof RegExp);
    assert.notEqual(sig.pattern.source, '(?:)');
  }
});

test('normalizeDomain validates public domains and rejects private, IP, and credentialed inputs', () => {
  assert.equal(normalizeDomain('https://www.Brex.com/pricing?x=1'), 'brex.com');
  assert.equal(normalizeDomain(`https://brex.com/${'a'.repeat(300)}`), 'brex.com');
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
  assert.ok(decoded.vendors.some((v) => v.id === 'google_workspace' && v.confidence === 'infrastructure'));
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

  // Root NXDOMAIN fails closed
  const nxFetch = async () => ({ ok: true, status: 200, json: async () => ({ Status: 3 }) });
  const nxRes = await xrayDomain('nonexistent-xyz-test.io', { fetchImpl: nxFetch });
  assert.equal(nxRes.ok, false);
  assert.match(nxRes.error, /status 3/i);

  // _dmarc NXDOMAIN resolves cleanly to none_found
  const dmarcNxFetch = async (url) => {
    if (String(url).includes('_dmarc.')) return { ok: true, status: 200, json: async () => ({ Status: 3 }) };
    return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
  };
  const dmarcNxRes = await xrayDomain('brex.com', { fetchImpl: dmarcNxFetch });
  assert.equal(dmarcNxRes.ok, true);
  assert.equal(dmarcNxRes.dmarcPolicy, 'none_found');

  // Transient _dmarc failure surfaces lookup_error
  const dmarcErrFetch = async (url) => {
    if (String(url).includes('_dmarc.')) return { ok: false, status: 503, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
  };
  const dmarcErrRes = await xrayDomain('brex.com', { fetchImpl: dmarcErrFetch });
  assert.equal(dmarcErrRes.ok, true);
  assert.equal(dmarcErrRes.dmarcPolicy, 'lookup_error');

  // Reject unsafe dohEndpoint (cleartext public HTTP, private IP HTTPS, credentialed HTTPS)
  for (const badUrl of [
    'http://cloudflare-dns.com/dns-query',
    'https://127.0.0.1/dns-query',
    'https://user:pass@cloudflare-dns.com/dns-query',
  ]) {
    const badDoh = await xrayDomain('brex.com', { dohEndpoint: badUrl });
    assert.equal(badDoh.ok, false);
    assert.match(badDoh.error, /disallowed DoH endpoint/i);
  }
});

test('fetchHostedDiffs handles single-domain lookups, Pro weekly_diffs, and missing-input errors', async () => {
  const noArgs = await fetchHostedDiffs({});
  assert.equal(noArgs.ok, false);
  assert.match(noArgs.error, /Provide a domain/i);

  const mockFetch = async (url, init) => {
    assert.equal(init.redirect, 'error');
    if (init.headers['X-ExactBaseline-License']) {
      assert.match(String(url), /vendor=openai_enterprise/);
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ ok: true, mode: 'clay_pro_segment_feed', weekly_diffs: [{ domain: 'brex.com' }] }),
      };
    }
    assert.match(String(url), /domain=brex\.com/);
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ ok: true, domain: 'brex.com', aiVendors: ['openai_enterprise'] }),
    };
  };

  const freeRes = await fetchHostedDiffs({ domain: 'brex.com', fetchImpl: mockFetch });
  assert.equal(freeRes.ok, true);
  assert.deepEqual(freeRes.aiVendors, ['openai_enterprise']);

  const proRes = await fetchHostedDiffs({
    vendor: 'openai_enterprise',
    licenseKey: 'EBPRO-TEST',
    fetchImpl: mockFetch,
  });
  assert.equal(proRes.ok, true);
  assert.equal(proRes.weekly_diffs.length, 1);

  // Reject CRLF/control-char license keys without calling fetchImpl or echoing key
  let called = false;
  const badKeyRes = await fetchHostedDiffs({
    domain: 'brex.com',
    licenseKey: 'EBPRO-BAD\r\nX-Injected: 1',
    fetchImpl: async () => { called = true; throw new Error('should not run'); },
  });
  assert.equal(badKeyRes.ok, false);
  assert.equal(called, false);
  assert.doesNotMatch(badKeyRes.error, /EBPRO-BAD/);

  // Reject invalid vendor filter, invalid domain, non-JSON 502, and array JSON payloads
  const badVendor = await fetchHostedDiffs({ domain: 'brex.com', vendor: '---', fetchImpl: mockFetch });
  assert.equal(badVendor.ok, false);
  const badDom = await fetchHostedDiffs({ domain: '127.0.0.1', fetchImpl: mockFetch });
  assert.equal(badDom.ok, false);
  const nonJson = await fetchHostedDiffs({
    domain: 'brex.com',
    fetchImpl: async () => ({ ok: false, status: 502, text: async () => '<html>Bad Gateway</html>' }),
  });
  assert.equal(nonJson.ok, false);
  const arrayJson = await fetchHostedDiffs({
    domain: 'brex.com',
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => '[]' }),
  });
  assert.equal(arrayJson.ok, false);
});

test('MCP JSON-RPC 2.0 handler serves initialize, tools/list, tools/call, and rejects invalid requests', async () => {
  const initResp = await handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }, { version: '1.1.0' });
  assert.equal(initResp.result.serverInfo.name, 'stackdiff-cli');

  const pingResp = await handleMcpMessage({ jsonrpc: '2.0', id: 10, method: 'ping' });
  assert.deepEqual(pingResp.result, {});

  const listResp = await handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(listResp.result.tools.length, 2);

  const callResp = await handleMcpMessage(
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'stackdiff_xray_domain', arguments: { domain: 'brex.com' } } },
    { xrayDomain: async (d) => ({ ok: true, domain: d, aiVendors: [] }) }
  );
  assert.equal(callResp.result.isError, false);
  assert.match(callResp.result.content[0].text, /brex\.com/);

  const hostedCall = await handleMcpMessage(
    { jsonrpc: '2.0', id: 31, method: 'tools/call', params: { name: 'stackdiff_hosted_feed', arguments: { domain: 'brex.com' } } },
    { fetchHostedDiffs: async () => ({ ok: false, error: 'upstream 503' }) }
  );
  assert.equal(hostedCall.result.isError, true);

  // Notifications without id must not emit responses
  assert.equal(await handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  assert.equal(await handleMcpMessage({ jsonrpc: '2.0', method: 'initialize' }), null);

  // Schema & protocol error codes (-32600 invalid envelope, -32602 invalid params / unknown tool)
  const invalidEnv = await handleMcpMessage({ jsonrpc: '1.0', id: 40, method: 'ping' });
  assert.equal(invalidEnv.error.code, -32600);

  const arrayArgs = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 41,
    method: 'tools/call',
    params: { name: 'stackdiff_xray_domain', arguments: ['brex.com'] },
  });
  assert.equal(arrayArgs.error.code, -32602);

  const nonStringDomain = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 42,
    method: 'tools/call',
    params: { name: 'stackdiff_xray_domain', arguments: { domain: 123 } },
  });
  assert.equal(nonStringDomain.error.code, -32602);

  const badResp = await handleMcpMessage({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'unknown' } });
  assert.equal(badResp.error.code, -32602);
});

test('CLI flags, single-source-of-truth Clay recipe, n8n workflow, and --mcp stdio framing work end-to-end', () => {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf8'));
  const helpOut = execFileSync(process.execPath, [BIN_PATH, '--help'], { encoding: 'utf8' });
  assert.match(helpOut, /--diffs/);
  assert.match(helpOut, /--mcp/);

  const verOut = execFileSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(verOut, pkg.version);

  const clayOut = execFileSync(process.execPath, [BIN_PATH, '--clay'], { encoding: 'utf8' });
  assert.equal(clayOut, fs.readFileSync(RECIPE_PATH, 'utf8'));

  const n8n = JSON.parse(fs.readFileSync(N8N_PATH, 'utf8'));
  assert.ok(Array.isArray(n8n.nodes) && n8n.nodes.length >= 4);

  const missingCsv = spawnSync(process.execPath, [BIN_PATH, '--csv', '--out', 'out.csv'], { encoding: 'utf8' });
  assert.equal(missingCsv.status, 1);

  const missingDiffs = spawnSync(process.execPath, [BIN_PATH, '--diffs'], {
    encoding: 'utf8',
    env: { ...process.env, STACKDIFF_LICENSE_KEY: '' },
  });
  assert.equal(missingDiffs.status, 1);

  // End-to-end stdio MCP framing test (initialize + malformed JSON -> -32700)
  const mcpProc = spawnSync(process.execPath, [BIN_PATH, '--mcp'], {
    input: '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\nnot-json\n',
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(mcpProc.status, 0);
  const outLines = mcpProc.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(outLines.length, 2);
  const initOut = outLines.find((m) => m.id === 1);
  const parseErrOut = outLines.find((m) => m.error?.code === -32700);
  assert.equal(initOut?.result?.serverInfo?.name, 'stackdiff-cli');
  assert.ok(parseErrOut);
});
