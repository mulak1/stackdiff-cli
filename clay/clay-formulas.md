# Clay HTTP API Enrichment Formulas for StackDiffDNS

Replace expensive multi-provider BuiltWith / Wappalyzer waterfalls with one deterministic root-DNS TXT lookup via StackDiffDNS.

## 1. Add the HTTP API Column in Clay

1. Click **Add enrichment** and select **HTTP API**.
2. Set **Method** to `GET`.
3. Set **Endpoint** to:
   ```text
   https://stackdiffdns.io/api/stackdiff/clay-feed?domain={{Domain}}
   ```
4. Set **Headers** to `Accept: application/json`.
5. No API key is needed for single-domain enrichment (up to 30 requests/min). For high-volume tables (120 requests/min) or full corporate segment feeds, add header `X-ExactBaseline-License: EBPRO-...` from [stackdiffdns.io](https://stackdiffdns.io/).

### Sample Live Response (`GET /api/stackdiff/clay-feed?domain=brex.com`)

```json
{
  "ok": true,
  "domain": "brex.com",
  "queriedAtUtc": "2026-12-19T05:20:00.000Z",
  "txtRecordCount": 49,
  "vendors": ["openai_enterprise", "anthropic_enterprise", "stripe", "atlassian"],
  "aiVendors": ["openai_enterprise", "anthropic_enterprise"],
  "vendorDetails": [
    { "id": "openai_enterprise", "name": "OpenAI Enterprise", "category": "AI", "proof": "openai-domain-verification=..." }
  ],
  "mode": "clay_single_domain_preview",
  "powered_by": "StackDiffDNS (https://stackdiffdns.io)"
}
```

Note: The hosted Clay API flattens `vendors` and `aiVendors` to string ID arrays for frictionless Clay formulas, while `vendorDetails` contains full `{ id, name, category, proof }` objects.

## 2. Extract Clean Columns with Clay Formulas

Assuming your HTTP API column is named `StackDiff`:

### Detect OpenAI Enterprise Adoption (`has_openai`)
```javascript
({{StackDiff.aiVendors}} || []).includes("openai_enterprise")
```

### Detect Anthropic Claude Adoption (`has_claude`)
```javascript
({{StackDiff.aiVendors}} || []).includes("anthropic_enterprise")
```

### Detect Any Enterprise AI Deployment (`has_enterprise_ai`)
```javascript
({{StackDiff.aiVendors}} || []).length > 0
```

### Comma-Separated Verified Vendors (`verified_stack_csv`)
```javascript
({{StackDiff.vendors}} || []).join(", ")
```

### Verified Vendor Count (`verified_vendor_count`)
```javascript
({{StackDiff.vendors}} || []).length
```

## 3. Why DNS TXT Beats Frontend Script Scrapers in Clay

Frontend tag scrapers (BuiltWith, Wappalyzer) only inspect public marketing HTML. Internal enterprise tools like OpenAI Enterprise, Anthropic Claude, Perplexity Enterprise, Okta SSO, Vanta, and Rippling never inject frontend JavaScript into a company homepage, but they require IT administrators to publish root-DNS TXT ownership records.

For full benchmarks and verified examples across 150 enterprise domains, visit [stackdiffdns.io/stack](https://stackdiffdns.io/stack) and [stackdiffdns.io/compare/clay-waterfall-enrichment-alternative](https://stackdiffdns.io/compare/clay-waterfall-enrichment-alternative).
