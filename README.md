# stackdiff-cli

Zero-dependency RFC 8484 DNS-over-HTTPS (DoH) CLI and Clay HTTP API enrichment template for RevOps and GTM Engineers.

Detect verified enterprise **OpenAI**, **Anthropic Claude**, **Perplexity**, **Okta**, **Snowflake**, **Vanta**, **Drata**, **Rippling**, **Salesforce**, **HubSpot**, **SPF**, and **DMARC** signals directly from public root-DNS TXT records, with zero API keys and zero frontend scraping.

Powered by **[StackDiffDNS](https://stackdiffdns.io/)**.

## Why Root-DNS TXT Technographics?

Frontend script scrapers (BuiltWith, Wappalyzer) only see public marketing website tags. Internal enterprise tools like OpenAI Enterprise, Anthropic Claude, Okta SSO, Vanta, and Rippling never appear in homepage HTML, but IT teams must publish root-DNS TXT verification tokens to claim corporate domains.

| Signal Type | Frontend Script Scrapers | Root-DNS TXT (StackDiffDNS) |
| :--- | :--- | :--- |
| OpenAI / Claude / Perplexity Enterprise | Invisible (no frontend tag) | Verified TXT ownership token |
| Okta / Vanta / Drata / Rippling | Invisible or guessed | Verified TXT ownership token |
| Cost per 1,000 Clay enrichments | 1,000 to 4,000 Clay credits | Free single-domain API (30 req/min) or $49/mo Pro |
| Auditability | Opaque vendor black box | Exact raw TXT record proof |

## Quickstart (CLI)

Requires Node.js 18+ (zero external npm dependencies).

```bash
git clone https://github.com/mulak1/stackdiff-cli.git
cd stackdiff-cli

# Inspect a single company domain
node bin/stackdiff.mjs brex.com

# Machine-readable JSON output
node bin/stackdiff.mjs brex.com --json

# Batch enrich a CSV of domains (formula-injection safe)
node bin/stackdiff.mjs --csv domains.csv --out enriched.csv

# Print the ready-to-paste Clay HTTP API configuration
node bin/stackdiff.mjs --clay
```

## Clay HTTP API Template (No BuiltWith Credits Required)

Drop StackDiffDNS straight into any Clay table using an **HTTP API** enrichment column:

- **Method**: `GET`
- **Endpoint**: `https://stackdiffdns.io/api/stackdiff/clay-feed?domain={{Domain}}`
- **Headers**: `Accept: application/json`

See [`clay/clay-http-api-recipe.json`](./clay/clay-http-api-recipe.json) and [`clay/clay-formulas.md`](./clay/clay-formulas.md) for copy-paste Clay column formulas (`has_openai`, `has_claude`, `has_enterprise_ai`, `verified_stack_csv`, `verified_vendor_count`).

## Hosted Scale & Verified Corporate Datasets

Use this CLI for ad-hoc terminal lookups and local scripts. When you need pre-indexed enterprise segments, weekly stack-change diffs, or higher Clay throughput:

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
