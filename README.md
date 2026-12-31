# shopify-scripttag-audit

**Shopify March 1, 2027 ScriptTag Shutdown Audit CLI** - zero-dependency passive scanner for Node.js 18+ that detects legacy `asyncLoad` ScriptTag injections on public Shopify storefronts and maps them to Theme App Embeds, Shopify Web Pixels, or GraphQL cleanup actions.

[![Node >=18](https://img.shields.io/badge/node-%3E%3D18-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

> **New Empirical Report:** Read the [**614-Store US Shopify ScriptTag Benchmark (March 1, 2027)**](./BENCHMARK-MARCH-2027.md) - 44.8% of live US Shopify stores still expose `asyncLoad` blocks, 39.3% carry at least one dying third-party ScriptTag (4.11 avg per affected store), and 86.3% of affected stores score CRITICAL/HIGH risk. 100% anonymized aggregate data.

## Why March 1, 2027 Matters

Shopify is deprecating legacy ScriptTag injection on storefronts on **March 1, 2027**. Any app still loading JavaScript through Shopify's `asyncLoad` array risks silently breaking after the shutdown:

- Onsite email/SMS capture forms and pop-ups stop firing (Klaviyo, Attentive, Postscript, Privy, Omnisend).
- Reviews, loyalty launchers, live chat bubbles, and BNPL messaging disappear (Yotpo, Judge.me, Okendo, Smile.io, Gorgias, Klarna).
- Paid social, heatmap, and attribution pixels lose conversion data (Meta, TikTok, Hotjar, Triple Whale, Elevar).
- Uninstalled apps often leave behind "ghost" ScriptTags that slow storefronts and bloat migration checklists.

`shopify-scripttag-audit` inspects a storefront's public homepage passively, parses Shopify's `asyncLoad` script array (including escaped `\/` and `\u0026` variants), filters first-party Shopify CDN/telemetry hosts, classifies **56 major Shopify app vendors**, and generates ready-to-share **JSON, CSV, Markdown, and PDF** audit reports.

## Quickstart

Run directly with `npx` (zero install, zero external dependencies):

```bash
npx github:carthagesys/shopify-scripttag-audit example-store.com
```

Custom output directory:

```bash
npx github:carthagesys/shopify-scripttag-audit example-store.com --out ./audit-report
```

Print JSON to stdout without writing files:

```bash
npx github:carthagesys/shopify-scripttag-audit example-store.com --no-files
```

Or clone and run locally:

```bash
git clone https://github.com/carthagesys/shopify-scripttag-audit.git
cd shopify-scripttag-audit
node bin/cli.mjs example-store.com --out ./audit-report
node --test tests/scanner.test.mjs
```

## CLI Options

| Flag | Description |
| :--- | :--- |
| `<store.com>` | Target Shopify storefront domain or URL (positional argument) |
| `--domain <store>` | Alternative named flag for the target storefront |
| `--out <dir>` | Output directory for `report.json`, `report.csv`, `report.md`, and `report.pdf` (default: `./scripttag-audit-<domain>`) |
| `--timeout <ms>` | Total DNS + HTTP timeout budget in milliseconds (default: `10000`) |
| `--json` | Print full JSON report payload to stdout |
| `--no-files` | Skip writing report files (implies `--json`) |
| `-v, --version` | Print CLI version and exit |
| `-h, --help` | Print usage help and exit |

## Sample Output

### Terminal Summary

```text
Shopify ScriptTag Shutdown Audit (2027-03-01)
Target:           example-store.com
Final URL:        https://example-store.com/
Shopify Detected: Yes (high confidence)
HTTP Status:      200 (284ms, 1 redirects)

Summary:
  asyncLoad URLs found:         4
  First-party Shopify filtered: 1
  Third-party at risk:          3
  Mapped vendors:               2
  Unmapped scripts:             1

At-Risk Third-Party Scripts:
  - [HIGH] Klaviyo (static.klaviyo.com) -> Enable Theme App Embed Block
  - [HIGH] TikTok (analytics.tiktok.com) -> Migrate to Shopify Web Pixel
  - [HIGH] Unknown Third-Party (legacy-widget.example.net) -> Unmapped Third-Party Script - Audit Owner & Delete if Orphaned

Reports Written:
  JSON: ./scripttag-audit-example-store.com/report.json
  CSV:  ./scripttag-audit-example-store.com/report.csv
  MD:   ./scripttag-audit-example-store.com/report.md
  PDF:  ./scripttag-audit-example-store.com/report.pdf (1842 bytes)
```

### Generated Files (`JSON / CSV / MD / PDF`)

- **`report.json`**: Full structured audit payload including Shopify detection signals (`x-shopid`, `myshopifyDomain`, `themeId`), redirect chain, filtered first-party hosts, mapped vendor actions, and risk counts.
- **`report.csv`**: Spreadsheet-safe CSV (neutralizes formula-injection prefixes `=`, `+`, `-`, `@`, tab, CR) with vendor, category, risk level, host, migration action, notes, and full script URL.
- **`report.md`**: Executive summary table, third-party findings table, filtered first-party list, and GraphQL Admin API cleanup snippet.
- **`report.pdf`**: Valid `%PDF-1.4` report generated with zero dependencies (built-in pure-JS PDF writer; automatically upgrades to styled layouts if `pdf-lib` is installed in the host project).

### Sample JSON Excerpt

```json
{
  "schemaVersion": "1.0.0",
  "deadline": "2027-03-01",
  "targetDomain": "example-store.com",
  "shopify": {
    "isShopify": true,
    "confidence": "high",
    "signals": ["header:x-shopid", "html:cdn.shopify.com", "html:Shopify.shop"]
  },
  "summary": {
    "totalAsyncLoadUrls": 4,
    "firstPartyFilteredCount": 1,
    "thirdPartyAtRiskCount": 3,
    "mappedCount": 2,
    "unmappedCount": 1
  }
}
```

## All 56 Mapped Shopify App Vendors

Every detected third-party `asyncLoad` script is matched against 56 built-in vendor rules:

| # | Vendor | Category | Risk | Recommended March 1 Action |
| ---: | :--- | :--- | :--- | :--- |
| 1 | Klaviyo | Email/SMS & Onsite Forms | high | Enable Theme App Embed Block |
| 2 | Yotpo Loyalty (Swell) | Loyalty & Rewards | high | Enable Theme App Embed Block |
| 3 | Yotpo | Reviews & UGC | high | Enable Theme App Embed Block |
| 4 | Judge.me | Reviews | high | Enable Theme App Embed Block |
| 5 | Privy | Pop-ups & Email Capture | high | Enable Theme App Embed Block |
| 6 | Loox | Photo Reviews | high | Enable Theme App Embed Block |
| 7 | ReCharge | Subscriptions | high | Enable Theme App Embed Block |
| 8 | Gorgias | Helpdesk & Live Chat | high | Enable Theme App Embed Block |
| 9 | Tidio | Live Chat & Chatbots | high | Enable Theme App Embed Block |
| 10 | Zendesk | Support Widget | medium | Enable Theme App Embed Block |
| 11 | Smile.io | Loyalty & Rewards | high | Enable Theme App Embed Block |
| 12 | Attentive | SMS Marketing | high | Enable Theme App Embed Block |
| 13 | Postscript | SMS Marketing | high | Enable Theme App Embed Block |
| 14 | Stamped.io | Reviews & Loyalty | high | Enable Theme App Embed Block |
| 15 | Okendo | Reviews & UGC | high | Enable Theme App Embed Block |
| 16 | Hotjar | Heatmaps & Session Replay | medium | Migrate to Shopify Web Pixel |
| 17 | Microsoft Clarity | Heatmaps & Session Replay | medium | Migrate to Shopify Web Pixel |
| 18 | Meta/Facebook | Paid Social Pixel | high | Migrate to Shopify Web Pixel |
| 19 | TikTok | Paid Social Pixel | high | Migrate to Shopify Web Pixel |
| 20 | Pinterest | Paid Social Pixel | medium | Migrate to Shopify Web Pixel |
| 21 | Snapchat | Paid Social Pixel | medium | Migrate to Shopify Web Pixel |
| 22 | Omnisend | Email/SMS & Forms | high | Enable Theme App Embed Block |
| 23 | Justuno | Pop-ups & CRO | high | Enable Theme App Embed Block |
| 24 | OptiMonk | Pop-ups & Personalization | high | Enable Theme App Embed Block |
| 25 | Lucky Orange | Heatmaps & Session Replay | medium | Migrate to Shopify Web Pixel |
| 26 | Triple Whale | Attribution & Analytics | high | Migrate to Shopify Web Pixel |
| 27 | PageFly | Page Builder | medium | Check App Dashboard or Delete Ghost ScriptTag via GraphQL scriptTagDelete |
| 28 | Shogun | Page Builder | medium | Check App Dashboard or Delete Ghost ScriptTag via GraphQL scriptTagDelete |
| 29 | Mailchimp | Email Marketing | medium | Enable Theme App Embed Block |
| 30 | HubSpot | CRM & Analytics | medium | Migrate to Shopify Web Pixel |
| 31 | Reviews.io | Reviews | high | Enable Theme App Embed Block |
| 32 | Trustpilot | Reviews & Trust Badges | medium | Enable Theme App Embed Block |
| 33 | LoyaltyLion | Loyalty & Rewards | high | Enable Theme App Embed Block |
| 34 | Nosto | Personalization & Recommendations | high | Enable Theme App Embed Block |
| 35 | Criteo | Retargeting Pixel | medium | Migrate to Shopify Web Pixel |
| 36 | Google Analytics / GTM | Analytics & Tag Manager | high | Migrate to Shopify Web Pixel |
| 37 | Reddit Pixel | Paid Social Pixel | medium | Migrate to Shopify Web Pixel |
| 38 | Bing UET | Paid Search Pixel | medium | Migrate to Shopify Web Pixel |
| 39 | X / Twitter Pixel | Paid Social Pixel | low | Migrate to Shopify Web Pixel |
| 40 | Rebuy | Upsells & Merchandising | high | Enable Theme App Embed Block |
| 41 | Intercom | Support & Live Chat | medium | Enable Theme App Embed Block |
| 42 | LiveChat | Live Chat | medium | Enable Theme App Embed Block |
| 43 | Kustomer | Support Widget | medium | Enable Theme App Embed Block |
| 44 | Junip | Reviews | high | Enable Theme App Embed Block |
| 45 | Bold Commerce | Upsells & Options | medium | Check App Dashboard or Delete Ghost ScriptTag via GraphQL scriptTagDelete |
| 46 | Elevar | Server-Side Tracking | high | Migrate to Shopify Web Pixel |
| 47 | Northbeam | Attribution & Analytics | high | Migrate to Shopify Web Pixel |
| 48 | Route | Shipping Protection | high | Enable Theme App Embed Block |
| 49 | Afterpay / Clearpay | BNPL Messaging | medium | Enable Theme App Embed Block |
| 50 | Klarna | BNPL Messaging | medium | Enable Theme App Embed Block |
| 51 | Sezzle | BNPL Messaging | medium | Enable Theme App Embed Block |
| 52 | PushOwl / Brevo | Web Push & Email | medium | Enable Theme App Embed Block |
| 53 | Swym | Wishlist | high | Enable Theme App Embed Block |
| 54 | Vitals | All-in-One App Suite | high | Enable Theme App Embed Block |
| 55 | Hextom | Banners & Merchandising | medium | Check App Dashboard or Delete Ghost ScriptTag via GraphQL scriptTagDelete |
| 56 | HulkApps | Storefront Utility Suite | medium | Check App Dashboard or Delete Ghost ScriptTag via GraphQL scriptTagDelete |

Any host not matched above is flagged honestly as **Unknown Third-Party** so you can verify ownership inside Shopify Admin or remove orphaned scripts via GraphQL.

## Passive Safety & Anti-SSRF Design

`shopify-scripttag-audit` is designed to be safe to run from developer laptops and CI pipelines:

- **Strictly passive public HTTP GET only**: Zero mutations, zero cookie storage (`set-cookie` headers are stripped), zero authwall/CAPTCHA bypasses. Password-protected stores and bot-challenge pages halt cleanly with a structured reason.
- **Anti-SSRF DNS validation & socket pinning**: Every initial request and redirect hop (max 5) resolves DNS and rejects loopback, RFC1918 private, CGNAT, link-local/cloud metadata (`169.254.169.254`), multicast, IPv6 ULA/link-local, IPv4-mapped IPv6, and internal suffixes (`.localhost`, `.local`, `.internal`, `.home.arpa`). Sockets pin directly to the validated IP to prevent DNS rebinding.
- **Bounded resources**: 10s default timeout budget and 5 MB response cap (including decompression bomb protection).
- **Spreadsheet formula safety**: CSV output neutralizes leading `=`, `+`, `-`, `@`, tab, and CR characters.

## Ghost ScriptTag Cleanup (Shopify Admin GraphQL API)

Public HTML scanning detects storefront `asyncLoad` ScriptTags. For admin-only, checkout-only, unpublished, or ghost ScriptTags left by uninstalled apps, run a read-only query and delete orphans via Shopify's Admin GraphQL API:

```graphql
query ListScriptTags {
  scriptTags(first: 50) {
    edges {
      node { id src displayScope createdAt updatedAt }
    }
  }
}

mutation DeleteGhostScriptTag($id: ID!) {
  scriptTagDelete(id: $id) {
    deletedScriptTagId
    userErrors { field message }
  }
}
```

## Programmatic Usage

```js
import { scanShopifyStore, renderReports } from 'shopify-scripttag-audit';

const report = await scanShopifyStore('example-store.com', { timeoutMs: 10_000 });
console.log(report.summary);

await renderReports(report, './audit-out');
```

## License

MIT License. Copyright (c) 2026 [Carthage Systems](https://www.carthagesystems.com).

---

Need a done-for-you migration audit instead of DIY?

- [Single-store `$99` full remediation audit & cleanup plan](https://buy.polar.sh/polar_cl_7tIfHKMjMh4t6B2wlTxG34QeiQELLwd2A5GqS2E7Kxb) (includes verified Theme App Embed / Web Pixel remediation checklist and ghost ScriptTag cleanup guide)
- [Agency 5-store wholesale pack (`$249`)](https://buy.polar.sh/polar_cl_CeztRPrufzsfqj6gF2zOPbnBiZcH78VbcY7Et3kphSK) for Shopify agencies auditing client portfolios
- Built by [Carthage Systems](https://www.carthagesystems.com)
