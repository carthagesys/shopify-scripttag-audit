# US Shopify ScriptTag Shutdown Benchmark (March 1, 2027)

**Published:** December 31, 2026
**Author:** [Carthage Systems](https://www.carthagesystems.com)
**Dataset:** 5,393 US storefront candidates checked -> **614 live US Shopify stores confirmed** (100% anonymized aggregate data; zero individual merchant domains listed)
**Tooling:** Reproduce on any storefront with [`shopify-scripttag-audit`](https://github.com/carthagesys/shopify-scripttag-audit)

---

## Executive Summary

Shopify is shutting down legacy storefront **ScriptTag injection** (`asyncLoad`) on **March 1, 2027**. To measure real-world exposure across active US direct-to-consumer brands rather than relying on anecdotes, we ran a strictly passive public HTTP GET and DNS benchmark against **5,393 US candidate storefronts**, confirming **614 live US Shopify stores**.

Key findings:

- **44.8% (275 of 614)** confirmed US Shopify stores still expose an injected `asyncLoad` (`var urls = [...]`) loader block on their public homepage.
- **39.3% (241 of 614)** carry at least one **third-party** ScriptTag at risk after strictly filtering out Shopify first-party CDN/telemetry hosts and the store's own root domain. That represents **87.6% (241 of 275)** of stores with an `asyncLoad` block.
- Affected stores average **4.11 third-party ScriptTags per storefront** (approximately 991 total at-risk third-party script injections across the 241 affected stores).
- **86.3% of affected stores (208 of 241)** score **CRITICAL** (154 stores, 63.9%) or **HIGH** (54 stores, 22.4%) risk, representing **33.9% of all 614 US Shopify stores** checked.
- Subscription, reviews, social proof, email/SMS, upsell, and affiliate integrations dominate the tail: **Recharge (57 stores)**, **Instafeed (45)**, **Yotpo (43)**, **Klaviyo (37)**, and **Mailchimp (31)** lead the detected vendors.

Even brands that migrated their main widgets to Theme App Extensions frequently leave orphaned "ghost" ScriptTags behind from uninstalled or partially migrated apps. Those dead entries inflate `asyncLoad` counts and make pre-deadline triage harder without an explicit inventory.

---

## Methodology & Safety Guardrails

This benchmark is strictly passive and observational:

1. **Candidate Sourcing (US Entities):** Public US commercial/retail company lists, including US SEC EDGAR Form D retailing and consumer filings (2014 to 2026) and US consumer/retail company directories. Non-US currency markers, non-US ccTLDs, and entity-to-storefront brand mismatches were filtered out before finalizing the cohort.
2. **Passive Public HTTP GET Only:** Each homepage was fetched with a standard public HTTP GET request using anti-SSRF DNS validation and socket pinning (blocking loopback, RFC1918 private, CGNAT, link-local/cloud metadata `169.254.169.254`, multicast, and IPv6 ULA/link-local addresses, and pinning the socket directly to the validated IP while honoring Node's `opts.all` lookup contract).
3. **Zero Bypasses & Zero Cookie Storage:** No headless browsers, no JavaScript execution, no raw `Set-Cookie` persistence, no login flows, and no CAPTCHA/challenge/429 bypasses.
4. **Shopify Confirmation:** Storefronts were confirmed as Shopify using public response headers and HTML markers (for example `x-shopid`, `cdn.shopify.com`, `Shopify.shop`, `shopify-features`, `monorail-edge.shopifysvc.com`, or `function asyncLoad()`).
5. **First-Party CDN & Self-Host Filtering:** Before counting `dying_script_count`, every URL inside `function asyncLoad() { var urls = [...]; }` was canonicalized, deduplicated, and filtered to exclude:
   - Shopify first-party hosts: `cdn.shopify.com`, `shop.app`, `monorail-edge.shopifysvc.com`, `shopifycloud.com`, `shopify.com` (the open-source CLI additionally filters `cdn.shopifycdn.net`, `otlp-http-production.shopifysvc.com`, and `shopifysvc.com`).
   - Any script hosted on the storefront's own root domain.
6. **Anonymization:** This report publishes aggregate counts, percentages, DNS MX distributions, and vendor frequencies only. No individual merchant domains, company names, or contact details are disclosed.

---

## Aggregate Scan Funnel

| Metric | Count | Share / Notes |
| :--- | ---: | :--- |
| Total candidate US storefronts checked | 5,393 | Passive public HTTP GET with anti-SSRF socket pinning |
| HTTP 200 responses | 3,919 | 72.7% of checked domains |
| HTTP 429 responses | 11 | 0.2% of checked domains (not bypassed) |
| Confirmed live US Shopify storefronts | 614 | 15.7% of HTTP 200 responses (11.4% of all checked) |
| Rejected: non-US currency / storefront markers | 176 | Excluded prior to final US cohort |
| Rejected: entity / storefront brand mismatch | 76 | Excluded prior to final US cohort |
| Storefronts with `asyncLoad` `var urls = [...]` block | 275 | 44.8% of 614 confirmed US Shopify stores |
| Affected stores (`dying_script_count >= 1`) | 241 | 39.3% of 614 stores (87.6% of `asyncLoad` stores) |
| Stores with `asyncLoad` only (0 third-party after filter) | 34 | 12.4% of `asyncLoad` stores |
| Skipped for missing DNS MX record | 0 | 100% of affected stores resolve live MX records |
| Average dying third-party ScriptTags per affected store | 4.11 | ~991 total third-party ScriptTag entries across 241 stores |

### Affected Cohort Source Mix (n = 241)

| Source Bucket | Affected Stores | Share |
| :--- | ---: | ---: |
| SEC EDGAR Form D (Retailing / Consumer, 2014-2026) | 227 | 94.2% |
| Existing US retail/ecommerce dataset | 12 | 5.0% |
| YC Consumer / Retail (US) | 2 | 0.8% |

---

## Risk Tier Distribution (n = 241 Affected Stores)

Risk tiers in the benchmark reflect both the total count of deduplicated third-party `asyncLoad` scripts and whether a revenue- or conversion-critical app vendor (such as subscriptions, reviews, email/SMS, upsells, or support widgets) was detected:

| Risk Tier | Definition | Affected Stores | Share of Affected (241) | Share of All US Shopify (614) |
| :--- | :--- | ---: | ---: | ---: |
| **CRITICAL** | `count >= 5`, or `count >= 3` with critical vendor | 154 | 63.9% | 25.1% |
| **HIGH** | `count >= 3`, or `count >= 1` with critical vendor | 54 | 22.4% | 8.8% |
| **MEDIUM** | `count == 2` (no critical vendor flag) | 7 | 2.9% | 1.1% |
| **LOW** | `count == 1` (no critical vendor flag) | 26 | 10.8% | 4.2% |
| **Total Affected** | **`dying_script_count >= 1`** | **241** | **100.0%** | **39.3%** |

> Over **1 in 3 live US Shopify stores (208 of 614, 33.9%)** fall into the **CRITICAL** or **HIGH** risk tiers based on public homepage inspection alone. Because `asyncLoad` only exposes storefront ScriptTags rendered on the homepage, actual exposure including product/cart/checkout-scoped or admin-registered ghost ScriptTags may be higher.

---

## Top Detected Third-Party ScriptTag Vendors

Below are the top 20 vendors detected across the **241 affected US Shopify stores** (ranked by distinct affected stores; a single store may carry multiple vendors, so shares sum to more than 100%).

| Rank | Vendor / Script Signature | Affected Stores | Share of Affected (241) | Share of All US Shopify (614) | Typical March 1 Migration Path |
| ---: | :--- | ---: | ---: | ---: | :--- |
| 1 | Recharge | 57 | 23.7% | 9.3% | Enable Theme App Embed / App Blocks |
| 2 | Instafeed | 45 | 18.7% | 7.3% | Enable Theme App Embed / App Block |
| 3 | Yotpo | 43 | 17.8% | 7.0% | Enable Theme App Embed / App Blocks |
| 4 | Klaviyo | 37 | 15.4% | 6.0% | Enable Theme App Embed Block |
| 5 | Mailchimp | 31 | 12.9% | 5.0% | Enable Theme App Embed Block |
| 6 | ShareASale | 27 | 11.2% | 4.4% | Migrate to Shopify Web Pixel or Delete |
| 7 | Rebuy | 25 | 10.4% | 4.1% | Enable Theme App Embed Block |
| 8 | Attentive | 22 | 9.1% | 3.6% | Enable Theme App Embed Block |
| 9 | Gorgias | 21 | 8.7% | 3.4% | Enable Theme App Embed Block |
| 10 | 9gtb | 20 | 8.3% | 3.3% | Audit App Owner / Delete if Orphaned |
| 11 | POWR | 19 | 7.9% | 3.1% | Enable Theme App Embed or Replace Block |
| 12 | Rise.ai | 17 | 7.1% | 2.8% | Enable Theme App Embed Block |
| 13 | Redo | 13 | 5.4% | 2.1% | Enable Theme App Embed Block |
| 14 | awin-shopify-integration-code | 12 | 5.0% | 2.0% | Migrate to Shopify Web Pixel or Delete |
| 15 | GovX ID | 11 | 4.6% | 1.8% | Enable Theme App Embed / Cart Extension |
| 16 | HubSpot | 11 | 4.6% | 1.8% | Migrate to Shopify Web Pixel |
| 17 | HulkApps | 11 | 4.6% | 1.8% | Check App Dashboard or Delete Ghost ScriptTag |
| 18 | Nice-team | 9 | 3.7% | 1.5% | Audit App Owner / Delete if Orphaned |
| 19 | Privy | 8 | 3.3% | 1.3% | Enable Theme App Embed Block |
| 20 | NoFraud | 8 | 3.3% | 1.3% | Check App Dashboard / Fraud Integration |

*Note: Ranks 15 through 17 are tied at 11 stores each, and ranks 19 through 20 are tied at 8 stores each. Vendor labels reflect the public script URL signatures detected inside `asyncLoad` arrays.*

---

## Email Infrastructure Breakdown (DNS MX, n = 241 Affected Stores)

To understand the operational profile of affected US merchants (for example, enterprise email security gateways vs. standard SMB stacks), we classified primary DNS MX records for all 241 affected domains:

| MX Provider | Affected Stores | Share |
| :--- | ---: | ---: |
| Google Workspace | 164 | 68.0% |
| Microsoft 365 | 52 | 21.6% |
| Other | 10 | 4.1% |
| Proofpoint | 8 | 3.3% |
| Mimecast | 4 | 1.7% |
| Barracuda | 2 | 0.8% |
| GoDaddy | 1 | 0.4% |
| **Total** | **241** | **100.0%** |

---

## March 1, 2027 Remediation Playbook

If your storefront shows third-party entries inside `asyncLoad`, follow this four-step sequence well before March 1, 2027:

### Step 1: Run a Baseline Passive Scan
Run the zero-dependency CLI against your production domain (and staging theme URL if public) to capture every `asyncLoad` script without modifying your store:

```bash
npx github:carthagesys/shopify-scripttag-audit your-store.com --out ./audit-report
```

This writes `report.json`, `report.csv` (spreadsheet-safe), `report.md`, and `report.pdf` classifying 56 major Shopify app vendors and flagging unmapped hosts.

### Step 2: Classify Each Script Into One of Three Buckets
1. **Storefront UI / Widgets -> Theme App Embed Block:** Reviews, loyalty launchers, live chat, subscriptions, pop-ups, and upsells (for example Recharge, Yotpo, Klaviyo, Rebuy, Attentive, Gorgias, Rise.ai, Privy, Instafeed). Confirm the modern app embed is toggled on under **Online Store > Themes > Customize > App embeds**, then disable or remove the legacy script loader in the app dashboard.
2. **Tracking / Attribution / Affiliate Pixels -> Shopify Web Pixel:** Marketing, analytics, CRM, and affiliate pixels (for example ShareASale, Awin, HubSpot, Meta, TikTok, GA4/GTM, Triple Whale, Elevar). Migrate to **Settings > Customer events** (Web Pixels API) so checkout and storefront conversion events survive.
3. **Orphaned / Ghost ScriptTags -> Delete via GraphQL:** If an app was uninstalled months or years ago, its ScriptTag often lingers until explicitly removed.

### Step 3: Inventory & Delete Ghost ScriptTags (Shopify Admin GraphQL API)
Public homepage scanning only observes scripts injected into the homepage HTML. Use Shopify's Admin GraphQL API with read/write ScriptTag scope (or a custom admin app) to inspect the complete list across every `displayScope` and remove confirmed orphans on a staging copy or during a verified maintenance window:

```graphql
# 1. Read-only inventory of all registered ScriptTags
query ListScriptTags($after: String) {
  scriptTags(first: 50, after: $after) {
    pageInfo {
      hasNextPage
      endCursor
    }
    edges {
      node {
        id
        src
        displayScope
        cache
        createdAt
        updatedAt
      }
    }
  }
}

# 2. Delete a confirmed orphaned / ghost ScriptTag
mutation DeleteGhostScriptTag($id: ID!) {
  scriptTagDelete(id: $id) {
    deletedScriptTagId
    userErrors {
      field
      message
    }
  }
}
```

### Step 4: Re-Scan & QA Key Flows
After enabling Theme App Embeds, migrating Web Pixels, and deleting orphaned ScriptTags:
- Re-run `npx github:carthagesys/shopify-scripttag-audit your-store.com --no-files` to confirm third-party `asyncLoad` entries dropped to zero.
- Verify no duplicate widgets render (common when both a Theme App Embed and a legacy ScriptTag fire simultaneously).
- Fire a test event through your email/SMS capture form, subscription selector, chat launcher, and Web Pixel debugger.

---

## Known Limitations

- **Homepage-Only Observation:** Passive GET scanning evaluates the storefront homepage. Scripts scoped solely to product pages, cart drawers, order status pages, or checkout will not appear in homepage `asyncLoad` arrays and must be checked via Shopify Admin GraphQL (`scriptTags`).
- **Point-in-Time Snapshot:** Data reflects a single passive snapshot generated on December 31, 2026. Merchants actively migrating between January and February 2027 will show lower counts over time.
- **No Uninstalled vs. Active Distinction:** Passive HTML cannot prove whether a vendor is still paying/active or merely left a ghost ScriptTag after uninstall. Ownership must be confirmed inside Shopify Admin.
- **Strict Non-Bypass:** The 11 domains returning HTTP 429 and any challenge-gated pages were skipped rather than retried aggressively or routed through browsers.

---

## Run the Free Scanner Yourself

`shopify-scripttag-audit` is MIT-licensed, zero-dependency, and works on Node.js 18+:

```bash
npx github:carthagesys/shopify-scripttag-audit your-store.com
```

Full docs, vendor list, and anti-SSRF details: [github.com/carthagesys/shopify-scripttag-audit](https://github.com/carthagesys/shopify-scripttag-audit)

---

Need a done-for-you remediation audit instead of handling it in-house?

- [Single-store `$99` full remediation audit & cleanup plan](https://buy.polar.sh/polar_cl_7tIfHKMjMh4t6B2wlTxG34QeiQELLwd2A5GqS2E7Kxb) (Theme App Embed / Web Pixel checklist plus GraphQL ghost ScriptTag cleanup guide)
- [Agency 5-store wholesale pack (`$249`)](https://buy.polar.sh/polar_cl_CeztRPrufzsfqj6gF2zOPbnBiZcH78VbcY7Et3kphSK) for Shopify agencies auditing client portfolios
- Built by [Carthage Systems](https://www.carthagesystems.com)
