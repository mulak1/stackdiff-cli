#!/usr/bin/env node
/**
 * stackdiff-cli: Deterministic DNS TXT technographic X-Ray CLI & Clay helper.
 * Hosted Clay HTTP API & 150+ enterprise profiles: https://stackdiffdns.io
 */
import fs from 'node:fs';
import { xrayDomain } from '../src/doh.mjs';
import { extractDomainsFromCsv, safeCsvCell, sanitizeTerminalText } from '../src/signatures.mjs';

const PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const VERSION = PKG.version || '1.0.0';

function printHelp() {
  console.log(`stackdiff-cli v${VERSION} (https://stackdiffdns.io)

Deterministic root-DNS TXT technographic lookup via RFC 8484 DNS-over-HTTPS.
Detect OpenAI Enterprise, Anthropic Claude, Perplexity, Okta, Snowflake, Vanta,
Salesforce, HubSpot, SPF, and DMARC with zero API keys.

Usage:
  stackdiff <domain>                       Inspect one domain (formatted table)
  stackdiff <domain> --json                Output machine-readable JSON
  stackdiff --csv <in.csv> [--out out.csv] Batch enrich a CSV of domains
  stackdiff --clay                         Print ready-to-paste Clay HTTP API config
  stackdiff --version | --help             Show version or help

Hosted Clay HTTP API (free single-domain lookup):
  GET https://stackdiffdns.io/api/stackdiff/clay-feed?domain={{Domain}}

Bulk Verified Corporate CSV ($29) & Pro Clay API ($49/mo):
  https://stackdiffdns.io/`);
}

function printClayRecipe() {
  const recipePath = new URL('../clay/clay-http-api-recipe.json', import.meta.url);
  process.stdout.write(fs.readFileSync(recipePath, 'utf8'));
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
      console.log(`  - [${v.category}] ${v.name} -> ${sanitizeTerminalText(result.proofs[v.id])}`);
    }
  }
  console.log(`\nClay HTTP API: ${result.hostedApiUrl}`);
  console.log(`Web X-Ray:     ${result.profileUrl}\n`);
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

  const csvIdx = args.indexOf('--csv');
  if (csvIdx >= 0) {
    const csvPath = args[csvIdx + 1];
    if (!csvPath || csvPath.startsWith('-')) {
      console.error('Missing file path after --csv');
      process.exit(1);
    }
    const outIdx = args.indexOf('--out');
    let outPath = '';
    if (outIdx >= 0) {
      outPath = args[outIdx + 1] || '';
      if (!outPath || outPath.startsWith('-')) {
        console.error('Missing file path after --out');
        process.exit(1);
      }
    }
    await runBatchCsv(csvPath, outPath);
    return;
  }

  const jsonMode = args.includes('--json');
  const domainArg = args.find((a) => !a.startsWith('-'));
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
