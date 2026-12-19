# Contributing Vendor Signatures to `signatures.json`

`stackdiff-cli` maintains an open, auditable registry of root-DNS `TXT`, `SPF`, and `DMARC` vendor fingerprints in [`signatures.json`](./signatures.json). Community PRs for new enterprise SaaS, AI, SSO, security, and GTM tools are welcome.

## Signature Entry Format

Each entry in `signatures.json` follows this schema:

```json
{
  "id": "vendor_slug",
  "name": "Vendor Display Name",
  "category": "AI",
  "confidence": "verification_token",
  "pattern": "vendor-domain-verification="
}
```

### Confidence Levels
- `infrastructure`: Active operational records (SPF `include:...`, mail routing, DMARC) that strongly indicate live production usage.
- `verification_token`: Domain ownership `TXT` tokens required during enterprise onboarding/SSO setup.

## PR Checklist
1. Verify the token exists on at least 2 real public enterprise domains using `dig +short TXT <domain>`.
2. Keep the regex linear-time (no nested quantifiers) and case-insensitive safe.
3. Run `npm test` to confirm all signature registry and unit tests pass.
