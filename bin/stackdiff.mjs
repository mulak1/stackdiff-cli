#!/usr/bin/env node
/**
 * stackdiff-cli: Deterministic DNS TXT technographic X-Ray CLI, hosted diff client,
 * and zero-dependency MCP stdio server.
 * Hosted Clay HTTP API & 150+ enterprise profiles: https://stackdiffdns.io
 */
import fs from 'node:fs';
import { xrayDomain } from '../src/doh.mjs';
import { fetchHostedDiffs } from '../src/hosted.mjs';
import { startMcpServer } from '../src/mcp.mjs';
import { extractDomainsFromCsv, safeCsvCell, sanitizeTerminalText } from '../src/signatures.mjs';

const PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const VERSION = PKG.version || '1.1.0';

function printHelp() {
  console.log(`stackdiff-cli v${VERSION} (https://stackdiffdns.io)

Deterministic root-DNS TXT technographic lookup via RFC 8484 DNS-over-HTTPS,
hosted StackDiffDNS weekly stack-change diffs, and MCP stdio server.

Usage:
  stackdiff <domain>                         Inspect one domain (formatted table)
  stackdiff <domain> --json                  Output machine-readable JSON
  stackdiff <domain> --diffs                 Fetch hosted StackDiffDNS Clay JSON
  stackdiff --diffs [--vendor <id>]          Fetch Pro weekly diffs (set STACKDIFF_LICENSE_KEY)
  stackdiff --csv <in.csv> [--out out.csv]   Batch enrich a CSV of domains
  stackdiff --clay                           Print ready-to-paste Clay HTTP API config
  stackdiff --mcp                            Start zero-dep stdio MCP server (Claude/Cursor)
  stackdiff --version | --help               Show version or help

Hosted Clay HTTP API (free single-domain lookup):
  GET https://stackdiffdns.io/api/stackdiff/clay-feed?domain={{Domain}}

Bulk Verified Corporate CSV ($29) & Pro Clay API ($49/mo):
  https://stackdiffdns.io/`);
}

function printClayRecipe() {
  const recipePath = new URL('../clay/clay-http-api-recipe.json', import.meta.url);
  process.stdout.write(fs.readFileSync(recipePath, 'utf8'));
}

function readFlagValue(args, flagName) {
  const idx = args.indexOf(flagName);
  if (idx < 0) return { present: false, value: '' };
  const val = args[idx + 1] || '';
  if (!val || val.startsWith('-')) {
    console.error(`Missing value after ${flagName}`);
    process.exit(1);
  }
  return { present: true, value: val };
}

async function runBatchCsv(csvPath, outPath) {
  let raw;
  try {
    raw = fs.readFileSync(csvPath, 'utf8');
  } catch (err) {
    console.error(`Unable to read CSV file ${sanitizeTerminalText(csvPath)}: ${sanitizeTerminalText(err.message)}`);
    process.exit(1);
  }
  const domains = extractDomainsFromCsv(raw);
  if (domains.length === 0) {
    console.error('No domains found in CSV.');
    process.exit(1);
  }

  const concurrency = 4;
  const results = new Array(domains.length);
  let cursor = 0;
  let completed = 0;

  async function worker() {
    while (cursor < domains.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await xrayDomain(domains[idx]);
      completed += 1;
      process.stderr.write(`\rScanned ${completed}/${domains.length} domains...`);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, domains.length) }, () => worker()));
  process.stderr.write('\n');

  const header = 'domain,ok,ai_vendors,all_vendors,vendor_count,txt_count,spf_present,dmarc_policy,error';
  const rows = [header];
  for (const r of results) {
    rows.push(
      [
        safeCsvCell(r.domain),
        safeCsvCell(r.ok),
        safeCsvCell((r.aiVendors || []).map((v) => v.name).join('; ')),
        safeCsvCell((r.vendors || []).map((v) => v.name).join('; ')),
        safeCsvCell((r.vendors || []).length),
        safeCsvCell(r.txtCount ?? 0),
        safeCsvCell(Boolean(r.spfPresent)),
        safeCsvCell(r.dmarcPolicy || ''),
        safeCsvCell(r.error || ''),
      ].join(',')
    );
  }
  const csvOut = `${rows.join('\n')}\n`;
  if (outPath) {
    fs.writeFileSync(outPath, csvOut, 'utf8');
    console.log(`Wrote ${results.length} enriched rows to ${sanitizeTerminalText(outPath)}`);
    console.log('Need weekly stack-change diffs or pre-indexed enterprise CSVs? https://stackdiffdns.io/');
  } else {
    process.stdout.write(csvOut);
  }
}

function printTable(result) {
  if (!result.ok) {
    console.error(`Error scanning ${sanitizeTerminalText(result.domain)}: ${sanitizeTerminalText(result.error)}`);
    process.exit(1);
  }
  console.log(`\nStackDiffDNS X-Ray: ${sanitizeTerminalText(result.domain)}`);
  console.log(`TXT records: ${result.txtCount} | SPF: ${result.spfPresent ? 'Yes' : 'No'} | DMARC: ${result.dmarcPolicy}`);
  console.log(`AI Vendors (${result.aiVendors.length}): ${result.aiVendors.map((v) => v.name).join(', ') || 'None in root TXT'}`);
  console.log(`All Verified Vendors (${result.vendors.length}):`);
  if (result.vendors.length === 0) {
    console.log('  (No matched vendor tokens in root TXT)');
  } else {
    for (const v of result.vendors) {
      console.log(`  - [${v.category} | ${v.confidence}] ${v.name} -> ${sanitizeTerminalText(result.proofs[v.id])}`);
    }
  }
  console.log(`\nClay HTTP API: ${result.hostedApiUrl}`);
  console.log(`Web X-Ray:     ${result.profileUrl}\n`);
}

function findPositionalDomain(args) {
  const valueFlags = new Set(['--csv', '--out', '--vendor', '--license']);
  for (let i = 0; i < args.length; i += 1) {
    if (valueFlags.has(args[i])) {
      i += 1;
      continue;
    }
    if (!args[i].startsWith('-')) return args[i];
  }
  return '';
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printHelp();
    return;
  }
  if (args.includes('--version') || args.includes('-v')) {
    console.log(VERSION);
    return;
  }
  if (args.includes('--clay')) {
    printClayRecipe();
    return;
  }
  if (args.includes('--mcp')) {
    startMcpServer(VERSION);
    return;
  }

  const csvFlag = readFlagValue(args, '--csv');
  if (csvFlag.present) {
    const outFlag = readFlagValue(args, '--out');
    await runBatchCsv(csvFlag.value, outFlag.value);
    return;
  }

  if (args.includes('--diffs')) {
    const domainArg = findPositionalDomain(args);
    const vendorFlag = readFlagValue(args, '--vendor');
    const licenseFlag = readFlagValue(args, '--license');
    const licenseKey = licenseFlag.value || process.env.STACKDIFF_LICENSE_KEY || '';
    const res = await fetchHostedDiffs({
      domain: domainArg || undefined,
      vendor: vendorFlag.value || undefined,
      licenseKey,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  const jsonMode = args.includes('--json');
  const domainArg = findPositionalDomain(args);
  if (!domainArg) {
    printHelp();
    process.exit(1);
  }

  const result = await xrayDomain(domainArg);
  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) process.exit(1);
    return;
  }
  printTable(result);
}

main().catch((err) => {
  console.error(sanitizeTerminalText(err instanceof Error ? err.message : String(err)));
  process.exit(1);
});
