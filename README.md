# stackdiff-cli

Zero-dependency RFC 8484 DNS-over-HTTPS (DoH) CLI, open [`signatures.json`](./signatures.json) registry, stdio MCP server, and Clay / n8n / Google Sheets enrichment templates for RevOps and GTM Engineers.

Detect verified enterprise **OpenAI**, **Anthropic Claude**, **Perplexity**, **Cursor**, **Okta**, **Snowflake**, **Vanta**, **Drata**, **Rippling**, **Salesforce**, **HubSpot**, **SPF**, and **DMARC** signals directly from public root-DNS TXT records, with zero API keys and zero frontend scraping.

Powered by **[StackDiffDNS](https://stackdiffdns.io/)**.

## Quickstart (1-Line `npx` or Local CLI)

Requires Node.js 18+ (zero external npm dependencies).

```bash
# Run directly with npx (no clone needed)
npx github:mulak1/stackdiff-cli brex.com

# Machine-readable JSON output
npx github:mulak1/stackdiff-cli brex.com --json

# Hosted StackDiffDNS Clay JSON & weekly stack-change diffs
npx github:mulak1/stackdiff-cli brex.com --diffs
STACKDIFF_LICENSE_KEY=EBPRO-... npx github:mulak1/stackdiff-cli --diffs --vendor openai_enterprise

# Batch enrich a CSV of domains (RFC 4180 + formula-injection safe)
npx github:mulak1/stackdiff-cli --csv domains.csv --out enriched.csv

# Print the ready-to-paste Clay HTTP API configuration
npx github:mulak1/stackdiff-cli --clay
```

## Open `signatures.json` Registry

All vendor fingerprints live in top-level [`signatures.json`](./signatures.json) with explicit `confidence` tiers (`infrastructure` for active SPF/mail routing vs `verification_token` for onboarding ownership TXT records). See [`CONTRIBUTING.md`](./CONTRIBUTING.md) to PR new enterprise SaaS or AI vendor signatures.

## RevOps & GTM Integrations

### 1. Clay HTTP API Template (Zero BuiltWith Credits)
Add an **HTTP API** column in Clay:
- **Method**: `GET`
- **Endpoint**: `https://stackdiffdns.io/api/stackdiff/clay-feed?domain={{Domain}}`
- **Headers**: `Accept: application/json`

See [`clay/clay-http-api-recipe.json`](./clay/clay-http-api-recipe.json), [`clay/clay-formulas.md`](./clay/clay-formulas.md) (`has_openai`, `has_claude`, `has_enterprise_ai`, `verified_stack_csv`, `verified_vendor_count`), and the full [Clay Waterfall Alternative Benchmark](https://stackdiffdns.io/compare/clay-waterfall-enrichment-alternative).

### 2. n8n Workflow JSON
Import [`integrations/n8n-stackdiff-enrichment-workflow.json`](./integrations/n8n-stackdiff-enrichment-workflow.json) directly into n8n to enrich incoming leads via `https://stackdiffdns.io/api/stackdiff/clay-feed` and branch on enterprise AI adoption (`aiVendors.length > 0`).

### 3. Google Sheets Custom Formulas
Paste [`integrations/google-sheets-apps-script.gs`](./integrations/google-sheets-apps-script.gs) into **Extensions -> Apps Script** to unlock `=STACKDIFF_AI("brex.com")` and `=STACKDIFF_VENDORS("brex.com")` with built-in 6-hour caching.

### 4. MCP Server for Claude Desktop & Cursor (`--mcp`)
Add `stackdiff-cli` as a zero-dependency stdio MCP server exposing `stackdiff_xray_domain` and `stackdiff_hosted_feed`:

```json
{
  "mcpServers": {
    "stackdiffdns": {
      "command": "npx",
      "args": ["-y", "github:mulak1/stackdiff-cli", "--mcp"]
    }
  }
}
```

## Hosted Scale & Verified Corporate Datasets

Use this CLI for ad-hoc terminal lookups, local scripts, and AI agent workflows. When you need pre-indexed enterprise segments, weekly stack-change diffs, or 120 req/min Clay throughput:

- **Live Web DNS X-Ray**: [https://stackdiffdns.io/](https://stackdiffdns.io/)
- **150 Verified Enterprise Company Profiles**: [https://stackdiffdns.io/stack](https://stackdiffdns.io/stack)
- **Clay vs BuiltWith / Wappalyzer Guides**: [https://stackdiffdns.io/blog](https://stackdiffdns.io/blog)
- **Verified Corporate Segment CSV Pass ($29 one-time)** and **Pro Clay HTTP API Feed ($49/mo)**: [https://stackdiffdns.io/](https://stackdiffdns.io/)

## Running Tests

```bash
npm test
```

## License

MIT
