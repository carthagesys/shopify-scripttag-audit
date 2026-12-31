/**
 * Shopify March 1, 2027 ScriptTag Shutdown passive storefront scanner.
 *
 * Strictly passive public HTTP GET only:
 * - Anti-SSRF DNS validation and socket pinning (honors opts.all)
 * - Redirect re-validation (max 5 redirects), 10s default timeout
 * - Zero cookie storage, zero authwall/CAPTCHA bypass, zero mutations
 * - Zero em dashes (U+2014) in code or generated deliverables
 *
 * Zero external npm dependencies (Node 18+).
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { createRequire } from 'node:module';
import {
    isBlockedIp,
    isBlockedHostname,
    normalizeTarget,
    resolveAndValidateHost,
} from './ssrf.mjs';

export { isBlockedIp, isBlockedHostname, normalizeTarget, resolveAndValidateHost };

export const DEADLINE_DATE = '2027-03-01';
export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_REDIRECTS = 5;
export const MAX_BODY_BYTES = 5 * 1024 * 1024;
const USER_AGENT = 'CarthageScriptTagAudit/1.0 (+https://carthagesystems.com; passive-public-scan)';

export const MIGRATION_ACTIONS = Object.freeze({
    THEME_APP_EMBED: 'Enable Theme App Embed Block',
    WEB_PIXEL: 'Migrate to Shopify Web Pixel',
    DASHBOARD_OR_DELETE: 'Check App Dashboard or Delete Ghost ScriptTag via GraphQL scriptTagDelete',
    UNMAPPED: 'Unmapped Third-Party Script - Audit Owner & Delete if Orphaned',
});

export const FIRST_PARTY_SHOPIFY_HOSTS = Object.freeze([
    'cdn.shopify.com',
    'shop.app',
    'monorail-edge.shopifysvc.com',
    'shopifycloud.com',
    'shopify.com',
    'cdn.shopifycdn.net',
    'otlp-http-production.shopifysvc.com',
    'shopifysvc.com',
]);

export const VENDOR_RULES = Object.freeze([
    {
        vendor: 'Klaviyo',
        category: 'Email/SMS & Onsite Forms',
        hosts: ['static.klaviyo.com', 'static-tracking.klaviyo.com', 'a.klaviyo.com', 'klaviyo.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Klaviyo app embed in Online Store > Themes > Customize > App embeds to keep signup forms and onsite tracking active.',
    },
    {
        vendor: 'Yotpo Loyalty (Swell)',
        category: 'Loyalty & Rewards',
        hosts: ['cdn-loyalty.yotpo.com', 'swellrewards.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Yotpo Loyalty app embed and replace legacy Swell launcher scripts.',
    },
    {
        vendor: 'Yotpo',
        category: 'Reviews & UGC',
        hosts: ['staticw2.yotpo.com', 'cdn-widgetsrepository.yotpo.com', 'yotpo.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Switch Yotpo reviews and star ratings to Theme App Extension blocks and enable the Yotpo app embed.',
    },
    {
        vendor: 'Judge.me',
        category: 'Reviews',
        hosts: ['cdn.judge.me', 'judge.me'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Judge.me core app embed in Theme Editor and verify review widgets use app blocks.',
    },
    {
        vendor: 'Privy',
        category: 'Pop-ups & Email Capture',
        hosts: ['widget.privy.com', 'privy.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Privy app embed block so pop-ups, banners, and spin-to-win campaigns continue rendering.',
    },
    {
        vendor: 'Loox',
        category: 'Photo Reviews',
        hosts: ['loox.io'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Loox app embed in Theme Editor and migrate star/review widgets to app blocks.',
    },
    {
        vendor: 'ReCharge',
        category: 'Subscriptions',
        hosts: ['static.rechargecdn.com', 'rechargepayments.com', 'rechargeapps.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Upgrade to the Recharge Theme App Embed and verify subscription widget rendering on PDP and cart.',
    },
    {
        vendor: 'Gorgias',
        category: 'Helpdesk & Live Chat',
        hosts: ['config.gorgias.chat', 'gorgias.chat', 'gorgias.io'],
        pathIncludes: ['gorgias'],
        pathHosts: ['storage.googleapis.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Gorgias Chat app embed in Theme Editor to prevent the support bubble from disappearing.',
    },
    {
        vendor: 'Tidio',
        category: 'Live Chat & Chatbots',
        hosts: ['code.tidio.co', 'tidio.co', 'tidiochat.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Tidio app embed in Theme Editor and confirm chat widget visibility on desktop and mobile.',
    },
    {
        vendor: 'Zendesk',
        category: 'Support Widget',
        hosts: ['static.zdassets.com', 'ekr.zdassets.com', 'zendesk.com', 'zopim.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Zendesk Web Widget app embed or move snippet to theme.liquid if using a standalone Zendesk account.',
    },
    {
        vendor: 'Smile.io',
        category: 'Loyalty & Rewards',
        hosts: ['js.smile.io', 'platform.smile.io', 'smile.io', 'sweettooth.io'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Smile.io app embed in Theme Editor so the loyalty launcher and points widgets stay live.',
    },
    {
        vendor: 'Attentive',
        category: 'SMS Marketing',
        hosts: ['cdn.attn.tv', 'attn.tv', 'attentivemobile.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Attentive app embed in Theme Editor for sign-up units and migrate conversion events to Web Pixel.',
    },
    {
        vendor: 'Postscript',
        category: 'SMS Marketing',
        hosts: ['sdk.postscript.io', 'postscript.io'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Postscript app embed block in Theme Editor to preserve SMS pop-ups and onsite tracking.',
    },
    {
        vendor: 'Stamped.io',
        category: 'Reviews & Loyalty',
        hosts: ['cdn1.stamped.io', 'stamped.io'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Stamped.io app embed and migrate legacy Liquid/ScriptTag review badges to Theme App Blocks.',
    },
    {
        vendor: 'Okendo',
        category: 'Reviews & UGC',
        hosts: ['cdn-static.okendo.io', 'd3hw6dc1ow8pp2.cloudfront.net', 'okendo.io'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Okendo Reviews app embed and confirm PDP rating and review widgets use app blocks.',
    },
    {
        vendor: 'Hotjar',
        category: 'Heatmaps & Session Replay',
        hosts: ['static.hotjar.com', 'hotjar.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Replace ScriptTag injection with a Custom Web Pixel or GTM/Customer Events integration respecting consent.',
    },
    {
        vendor: 'Microsoft Clarity',
        category: 'Heatmaps & Session Replay',
        hosts: ['clarity.ms'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Install the official Clarity Web Pixel / Customer Events integration and remove legacy ScriptTag.',
    },
    {
        vendor: 'Meta/Facebook',
        category: 'Paid Social Pixel',
        hosts: ['connect.facebook.net', 'facebook.net'],
        pathIncludes: ['fbevents'],
        pathHosts: ['facebook.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'high',
        notes: 'Migrate tracking to the official Facebook & Instagram Shopify sales channel Web Pixel and verify Event Match Quality.',
    },
    {
        vendor: 'TikTok',
        category: 'Paid Social Pixel',
        hosts: ['analytics.tiktok.com', 'tiktok.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'high',
        notes: 'Migrate to the official TikTok Shopify channel Web Pixel and remove duplicate legacy ScriptTags.',
    },
    {
        vendor: 'Pinterest',
        category: 'Paid Social Pixel',
        hosts: ['s.pinimg.com', 'ct.pinterest.com', 'pinterest.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Use the official Pinterest Shopify app Web Pixel in Settings > Customer events.',
    },
    {
        vendor: 'Snapchat',
        category: 'Paid Social Pixel',
        hosts: ['sc-static.net', 'snapchat.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Migrate Snap Pixel tracking to the official Snapchat Ads Shopify app Web Pixel.',
    },
    {
        vendor: 'Omnisend',
        category: 'Email/SMS & Forms',
        hosts: ['omnisnippet1.com', 'omnisend.com', 'soundestlink.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Omnisend app embed in Theme Editor and confirm forms and browse-abandonment tracking fire.',
    },
    {
        vendor: 'Justuno',
        category: 'Pop-ups & CRO',
        hosts: ['cdn.justuno.com', 'justuno.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Justuno app embed in Theme Editor to keep onsite promotions active after March 1, 2027.',
    },
    {
        vendor: 'OptiMonk',
        category: 'Pop-ups & Personalization',
        hosts: ['onsite.optimonk.com', 'optimonk.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the OptiMonk app embed in Theme Editor and confirm campaign triggers.',
    },
    {
        vendor: 'Lucky Orange',
        category: 'Heatmaps & Session Replay',
        hosts: ['tools.luckyorange.com', 'luckyorange.com', 'luckyorange.net'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Switch Lucky Orange to its Shopify Web Pixel / Theme App Embed flow from the app dashboard.',
    },
    {
        vendor: 'Triple Whale',
        category: 'Attribution & Analytics',
        hosts: ['api.config-security.com', 'conf.config-security.com', 'triplewhale.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'high',
        notes: 'Enable the Triple Pixel via Shopify Customer Events (Web Pixel) and confirm orders attribute properly.',
    },
    {
        vendor: 'PageFly',
        category: 'Page Builder',
        hosts: ['cdn.pagefly.io', 'pagefly.io'],
        action: MIGRATION_ACTIONS.DASHBOARD_OR_DELETE,
        riskLevel: 'medium',
        notes: 'Open PageFly dashboard to confirm current asset loading method; delete orphaned ScriptTag if no longer used.',
    },
    {
        vendor: 'Shogun',
        category: 'Page Builder',
        hosts: ['lib.getshogun.com', 'getshogun.com'],
        action: MIGRATION_ACTIONS.DASHBOARD_OR_DELETE,
        riskLevel: 'medium',
        notes: 'Check Shogun app settings for legacy ScriptTag usage and remove ghost ScriptTags via GraphQL if uninstalled.',
    },
    {
        vendor: 'Mailchimp',
        category: 'Email Marketing',
        hosts: ['chimpstatic.com', 'list-manage.com', 'mailchimp.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Mailchimp app embed in Theme Editor for connected-site pop-ups and forms.',
    },
    {
        vendor: 'HubSpot',
        category: 'CRM & Analytics',
        hosts: ['js.hs-scripts.com', 'js-na1.hs-scripts.com', 'js-eu1.hs-scripts.com', 'js.hs-analytics.net', 'hs-banner.com', 'hsforms.net', 'hubspot.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Migrate HubSpot tracking code to a Custom Web Pixel in Shopify Customer events and check cookie banner setup.',
    },
    {
        vendor: 'Reviews.io',
        category: 'Reviews',
        hosts: ['widget.reviews.io', 'reviews.io', 'reviews.co.uk'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Reviews.io app embed and migrate rating snippets to Theme App Blocks.',
    },
    {
        vendor: 'Trustpilot',
        category: 'Reviews & Trust Badges',
        hosts: ['widget.trustpilot.com', 'trustpilot.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Trustpilot app embed or add TrustBox widgets through Theme App Blocks.',
    },
    {
        vendor: 'LoyaltyLion',
        category: 'Loyalty & Rewards',
        hosts: ['sdk.loyaltylion.net', 'loyaltylion.net', 'loyaltylion.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the LoyaltyLion app embed in Theme Editor and verify customer account integration.',
    },
    {
        vendor: 'Nosto',
        category: 'Personalization & Recommendations',
        hosts: ['connect.nosto.com', 'nosto.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Nosto app embed and confirm recommendation slots render via Theme App Blocks.',
    },
    {
        vendor: 'Criteo',
        category: 'Retargeting Pixel',
        hosts: ['dynamic.criteo.com', 'static.criteo.net', 'criteo.com', 'criteo.net'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Move Criteo OneTag tracking to a Shopify Custom Web Pixel and verify event deduplication.',
    },
    {
        vendor: 'Google Analytics / GTM',
        category: 'Analytics & Tag Manager',
        hosts: ['googletagmanager.com', 'google-analytics.com', 'googleadservices.com', 'doubleclick.net'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'high',
        notes: 'Use the official Google & YouTube Shopify app Web Pixel or a Custom Web Pixel for GTM/GA4/Ads events.',
    },
    {
        vendor: 'Reddit Pixel',
        category: 'Paid Social Pixel',
        hosts: ['redditstatic.com', 'alb.reddit.com', 'ads.reddit.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Migrate Reddit conversion pixel to a Shopify Custom Web Pixel in Settings > Customer events.',
    },
    {
        vendor: 'Bing UET',
        category: 'Paid Search Pixel',
        hosts: ['bat.bing.com', 'bing.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'medium',
        notes: 'Migrate Microsoft Advertising UET tag to the official Microsoft Channel app Web Pixel or Custom Web Pixel.',
    },
    {
        vendor: 'X / Twitter Pixel',
        category: 'Paid Social Pixel',
        hosts: ['static.ads-twitter.com', 'ads-twitter.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'low',
        notes: 'Move X Ads pixel events to a Shopify Custom Web Pixel in Settings > Customer events.',
    },
    {
        vendor: 'Rebuy',
        category: 'Upsells & Merchandising',
        hosts: ['cdn.rebuyengine.com', 'rebuyengine.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Rebuy Personalization Engine app embed to keep Smart Cart and cross-sell widgets live.',
    },
    {
        vendor: 'Intercom',
        category: 'Support & Live Chat',
        hosts: ['widget.intercom.io', 'intercom.io', 'intercomcdn.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Intercom app embed or configure through Customer Events / theme layout.',
    },
    {
        vendor: 'LiveChat',
        category: 'Live Chat',
        hosts: ['cdn.livechatinc.com', 'livechatinc.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the LiveChat app embed in Theme Editor and test live chat launcher.',
    },
    {
        vendor: 'Kustomer',
        category: 'Support Widget',
        hosts: ['cdn.kustomerapp.com', 'kustomerapp.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Kustomer chat app embed and remove legacy ScriptTag.',
    },
    {
        vendor: 'Junip',
        category: 'Reviews',
        hosts: ['static.juniphq.com', 'juniphq.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Junip app embed and verify product review blocks in Theme Editor.',
    },
    {
        vendor: 'Bold Commerce',
        category: 'Upsells & Options',
        hosts: ['static.boldcommerce.com', 'boldcommerce.com', 'boldapps.net'],
        action: MIGRATION_ACTIONS.DASHBOARD_OR_DELETE,
        riskLevel: 'medium',
        notes: 'Check Bold app dashboard for modern app block support; delete orphaned ScriptTags via GraphQL scriptTagDelete.',
    },
    {
        vendor: 'Elevar',
        category: 'Server-Side Tracking',
        hosts: ['shopify-gtm-suite.getelevar.com', 'getelevar.com'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'high',
        notes: 'Confirm Elevar uses its Shopify Web Pixel integration in Settings > Customer events.',
    },
    {
        vendor: 'Northbeam',
        category: 'Attribution & Analytics',
        hosts: ['j.northbeam.io', 'northbeam.io'],
        action: MIGRATION_ACTIONS.WEB_PIXEL,
        riskLevel: 'high',
        notes: 'Migrate Northbeam pixel to Shopify Web Pixel via Customer events.',
    },
    {
        vendor: 'Route',
        category: 'Shipping Protection',
        hosts: ['cdn.route.com', 'route.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Route app embed and verify cart/checkout protection widget rendering.',
    },
    {
        vendor: 'Afterpay / Clearpay',
        category: 'BNPL Messaging',
        hosts: ['js.afterpay.com', 'static.afterpay.com', 'afterpay.com', 'clearpay.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Afterpay/Clearpay On-Site Messaging app embed or Theme App Block.',
    },
    {
        vendor: 'Klarna',
        category: 'BNPL Messaging',
        hosts: ['x.klarnacdn.net', 'klarnacdn.net', 'klarna.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Klarna On-Site Messaging app embed and verify installment callouts on PDP.',
    },
    {
        vendor: 'Sezzle',
        category: 'BNPL Messaging',
        hosts: ['widget.sezzle.com', 'sezzle.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the Sezzle Widget app embed in Theme Editor.',
    },
    {
        vendor: 'PushOwl / Brevo',
        category: 'Web Push & Email',
        hosts: ['pushowl.com', 'brevo.com', 'sendinblue.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'medium',
        notes: 'Enable the PushOwl/Brevo app embed in Theme Editor to maintain web push opt-in prompts.',
    },
    {
        vendor: 'Swym',
        category: 'Wishlist',
        hosts: ['swymrelay.com', 'getswym.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Swym Wishlist Plus app embed and migrate wishlist buttons to app blocks.',
    },
    {
        vendor: 'Vitals',
        category: 'All-in-One App Suite',
        hosts: ['vitals.co', 'getvitals.com'],
        action: MIGRATION_ACTIONS.THEME_APP_EMBED,
        riskLevel: 'high',
        notes: 'Enable the Vitals app embed in Theme Editor so active modules remain injected.',
    },
    {
        vendor: 'Hextom',
        category: 'Banners & Merchandising',
        hosts: ['hextom.com'],
        action: MIGRATION_ACTIONS.DASHBOARD_OR_DELETE,
        riskLevel: 'medium',
        notes: 'Check Hextom app dashboard to switch to Theme App Embed, or delete ghost ScriptTag if uninstalled.',
    },
    {
        vendor: 'HulkApps',
        category: 'Storefront Utility Suite',
        hosts: ['hulkapps.com'],
        action: MIGRATION_ACTIONS.DASHBOARD_OR_DELETE,
        riskLevel: 'medium',
        notes: 'Verify active HulkApps modules inside app dashboard and delete orphaned ScriptTags via GraphQL.',
    },
]);

/**
 * Remove any U+2014 em dashes from arbitrary text.
 */
export function stripEmDashes(value) {
    return String(value ?? '').replace(/[ \t]*\u2014[ \t]*/g, ' - ').replace(/[ \t]{2,}/g, ' ').trim();
}

function hostMatchesSuffix(host, suffix) {
    const cleanHost = String(host || '').toLowerCase().replace(/\.$/, '');
    const cleanSuffix = String(suffix || '').toLowerCase().replace(/\.$/, '');
    if (!cleanHost || !cleanSuffix) return false;
    return cleanHost === cleanSuffix || cleanHost.endsWith(`.${cleanSuffix}`);
}

/**
 * Normalize a raw script URL (handles protocol-relative URLs and whitespace).
 */
export function normalizeScriptUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return null;
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;
    const candidate = trimmed.startsWith('//') ? `https:${trimmed}` : trimmed;
    let parsed;
    try {
        parsed = new URL(candidate);
    } catch {
        return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.href;
}

/**
 * Return true if URL belongs to Shopify first-party CDN/telemetry hosts.
 */
export function isFirstPartyShopifyUrl(rawUrl) {
    const normalized = normalizeScriptUrl(rawUrl);
    if (!normalized) return false;
    let hostname;
    try {
        hostname = new URL(normalized).hostname.toLowerCase();
    } catch {
        return false;
    }
    return FIRST_PARTY_SHOPIFY_HOSTS.some((suffix) => hostMatchesSuffix(hostname, suffix));
}

/**
 * Classify a third-party ScriptTag URL against the vendor playbook.
 */
export function classifyVendor(rawUrl) {
    const normalized = normalizeScriptUrl(rawUrl);
    let host = '';
    let pathAndQuery = '';
    if (normalized) {
        const parsed = new URL(normalized);
        host = parsed.hostname.toLowerCase().replace(/\.$/, '');
        pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    } else {
        host = String(rawUrl || '').toLowerCase();
    }

    for (const rule of VENDOR_RULES) {
        const hostHit = rule.hosts.some((suffix) => hostMatchesSuffix(host, suffix));
        const pathHostHit = Array.isArray(rule.pathHosts)
            && Array.isArray(rule.pathIncludes)
            && rule.pathHosts.some((suffix) => hostMatchesSuffix(host, suffix))
            && rule.pathIncludes.some((frag) => pathAndQuery.includes(frag));

        if (hostHit || pathHostHit) {
            return {
                mapped: true,
                vendor: rule.vendor,
                category: rule.category,
                riskLevel: rule.riskLevel,
                migrationAction: rule.action,
                migrationNotes: stripEmDashes(rule.notes),
                host,
                normalizedUrl: normalized || String(rawUrl || ''),
                rawUrl: String(rawUrl || ''),
            };
        }
    }

    return {
        mapped: false,
        vendor: 'Unknown Third-Party',
        category: 'Unmapped Script',
        riskLevel: 'high',
        migrationAction: MIGRATION_ACTIONS.UNMAPPED,
        migrationNotes: 'Host did not match known Shopify vendor rules. Identify owner via Shopify Admin > Apps or network payload, migrate if active, or delete via GraphQL scriptTagDelete.',
        host,
        normalizedUrl: normalized || String(rawUrl || ''),
        rawUrl: String(rawUrl || ''),
    };
}

function decodeJsStringLiteral(content) {
    let out = '';
    for (let i = 0; i < content.length; i += 1) {
        const ch = content[i];
        if (ch !== '\\' || i + 1 >= content.length) {
            out += ch;
            continue;
        }
        const next = content[i + 1];
        i += 1;
        if (next === '/') out += '/';
        else if (next === '\\') out += '\\';
        else if (next === '"') out += '"';
        else if (next === "'") out += "'";
        else if (next === '`') out += '`';
        else if (next === 'n') out += '\n';
        else if (next === 'r') out += '\r';
        else if (next === 't') out += '\t';
        else if (next === 'b') out += '\b';
        else if (next === 'f') out += '\f';
        else if (next === 'v') out += '\v';
        else if (next === 'x' && i + 2 < content.length) {
            const hex = content.slice(i + 1, i + 3);
            if (/^[0-9a-fA-F]{2}$/.test(hex)) {
                out += String.fromCharCode(parseInt(hex, 16));
                i += 2;
            } else {
                out += `x`;
            }
        } else if (next === 'u') {
            if (content[i + 1] === '{') {
                const closeIdx = content.indexOf('}', i + 2);
                if (closeIdx > i + 2) {
                    const hex = content.slice(i + 2, closeIdx);
                    if (/^[0-9a-fA-F]+$/.test(hex)) {
                        const cp = parseInt(hex, 16);
                        if (cp <= 0x10ffff) {
                            out += String.fromCodePoint(cp);
                            i = closeIdx;
                            continue;
                        }
                    }
                }
                out += 'u';
            } else if (i + 4 < content.length) {
                const hex = content.slice(i + 1, i + 5);
                if (/^[0-9a-fA-F]{4}$/.test(hex)) {
                    out += String.fromCharCode(parseInt(hex, 16));
                    i += 4;
                } else {
                    out += 'u';
                }
            } else {
                out += 'u';
            }
        } else if (next === '\r' && content[i + 1] === '\n') {
            i += 1; // line continuation
        } else if (next === '\n') {
            // line continuation
        } else {
            out += next;
        }
    }
    return out;
}

/**
 * Parse a JS array literal starting at openBracketIdx, returning extracted string items.
 */
function parseJsStringArrayLiteral(source, openBracketIdx) {
    if (source[openBracketIdx] !== '[') return [];
    const items = [];
    let i = openBracketIdx + 1;
    const len = source.length;

    while (i < len) {
        const ch = source[i];
        // Skip whitespace
        if (/\s/.test(ch) || ch === ',') {
            i += 1;
            continue;
        }
        // Skip single-line comments
        if (ch === '/' && source[i + 1] === '/') {
            const nl = source.indexOf('\n', i + 2);
            if (nl === -1) break;
            i = nl + 1;
            continue;
        }
        // Skip block comments
        if (ch === '/' && source[i + 1] === '*') {
            const close = source.indexOf('*/', i + 2);
            if (close === -1) break;
            i = close + 2;
            continue;
        }
        if (ch === ']') {
            break;
        }
        if (ch === '"' || ch === "'" || ch === '`') {
            const quote = ch;
            i += 1;
            let raw = '';
            let closed = false;
            while (i < len) {
                const c = source[i];
                if (c === '\\' && i + 1 < len) {
                    raw += c + source[i + 1];
                    i += 2;
                    continue;
                }
                if (c === quote) {
                    closed = true;
                    i += 1;
                    break;
                }
                raw += c;
                i += 1;
            }
            if (closed) {
                items.push(decodeJsStringLiteral(raw));
            }
            continue;
        }
        // Unexpected non-string token; advance defensively
        i += 1;
    }
    return items;
}

function extractUrlsArraysFromJs(jsSource) {
    const found = [];
    const declRegex = /(?:(?:var|let|const)\s+)?\burls\s*=\s*\[/g;
    let match;
    while ((match = declRegex.exec(jsSource)) !== null) {
        const openIdx = jsSource.indexOf('[', match.index);
        if (openIdx === -1) continue;
        const arrItems = parseJsStringArrayLiteral(jsSource, openIdx);
        for (const item of arrItems) {
            const normalized = normalizeScriptUrl(item);
            if (normalized) {
                found.push({ rawUrl: item.trim(), normalizedUrl: normalized });
            }
        }
    }
    return found;
}

function extractScriptTagBodies(html) {
    const bodies = [];
    const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
    let match;
    while ((match = scriptRegex.exec(html)) !== null) {
        const body = match[1] || '';
        if (body.trim()) bodies.push(body);
    }
    return bodies;
}

/**
 * Extract Shopify asyncLoad `var urls = [...]` entries from HTML or raw JS.
 * Supports minified, escaped (\/, \u0026), single-quoted, double-quoted, and multiline variants.
 * Returns deduplicated array of normalized URL strings.
 */
export function extractAsyncLoadUrls(htmlOrJs, options = {}) {
    const { includeDetails = false } = options;
    const input = typeof htmlOrJs === 'string' ? htmlOrJs : '';
    if (!input.trim()) return includeDetails ? { urls: [], entries: [], matchedBlock: false } : [];

    const hasHtmlTags = /<script\b/i.test(input) || /<html\b/i.test(input);
    const collected = [];
    let matchedBlock = false;

    if (hasHtmlTags) {
        const scripts = extractScriptTagBodies(input);
        const asyncScripts = scripts.filter((body) => /\basyncLoad\b/.test(body));
        const targets = asyncScripts.length > 0
            ? asyncScripts
            : scripts.filter((body) => /\burls\s*=\s*\[/.test(body) && /createElement\s*\(\s*['"]script['"]\s*\)/.test(body) && /\.async\b/.test(body));

        for (const body of targets) {
            const entries = extractUrlsArraysFromJs(body);
            if (entries.length > 0 || asyncScripts.length > 0) matchedBlock = true;
            collected.push(...entries);
        }
    } else {
        const entries = extractUrlsArraysFromJs(input);
        if (entries.length > 0) matchedBlock = true;
        collected.push(...entries);
    }

    const seen = new Set();
    const dedupedEntries = [];
    for (const entry of collected) {
        if (seen.has(entry.normalizedUrl)) continue;
        seen.add(entry.normalizedUrl);
        dedupedEntries.push(entry);
    }

    const urls = dedupedEntries.map((e) => e.normalizedUrl);
    if (includeDetails) {
        return { urls, entries: dedupedEntries, matchedBlock };
    }
    return urls;
}

/**
 * Detect Shopify storefront confirmation signals from HTML and lowercase headers.
 */
export function detectShopifySignals(html, headers = {}) {
    const lowerHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
        lowerHeaders[String(k).toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
    }

    const signals = [];
    const text = typeof html === 'string' ? html : '';

    if (lowerHeaders['x-shopid']) signals.push('header:x-shopid');
    if (lowerHeaders['x-shopify-stage']) signals.push('header:x-shopify-stage');
    if (lowerHeaders['x-sorting-hat-shopid']) signals.push('header:x-sorting-hat-shopid');
    if (lowerHeaders['x-shopify-shop-api-call-limit']) signals.push('header:x-shopify-shop-api-call-limit');
    if (/shopify/i.test(lowerHeaders['powered-by'] || '')) signals.push('header:powered-by-shopify');

    if (/cdn\.shopify\.com/i.test(text)) signals.push('html:cdn.shopify.com');
    if (/Shopify\.shop\s*=/i.test(text)) signals.push('html:Shopify.shop');
    if (/Shopify\.theme\s*=/i.test(text)) signals.push('html:Shopify.theme');
    if (/window\.Shopify\b/i.test(text)) signals.push('html:window.Shopify');
    if (/function\s+asyncLoad\s*\(/i.test(text)) signals.push('html:asyncLoad');
    if (/shopify-digital-wallet/i.test(text)) signals.push('html:shopify-digital-wallet');

    const shopId = lowerHeaders['x-shopid'] || lowerHeaders['x-sorting-hat-shopid'] || null;
    const myshopifyMatch = text.match(/Shopify\.shop\s*=\s*["']([a-z0-9-]+\.myshopify\.com)["']/i);
    const themeIdMatch = text.match(/Shopify\.theme\s*=\s*\{[^}]*["']?id["']?\s*:\s*(\d+)/i);
    const usesAppEmbeds = /cdn\.shopify\.com\/extensions\//i.test(text);
    const usesWebPixels = /web-pixels-manager|webPixelsManagerAPI/i.test(text);

    const headerSignalCount = signals.filter((s) => s.startsWith('header:')).length;
    const htmlSignalCount = signals.filter((s) => s.startsWith('html:')).length;
    const isShopify = headerSignalCount > 0 || htmlSignalCount >= 2;
    const confidence = headerSignalCount > 0 && htmlSignalCount >= 1
        ? 'high'
        : isShopify
            ? 'medium'
            : 'none';

    return {
        isShopify,
        confidence,
        signals,
        shopId,
        myshopifyDomain: myshopifyMatch ? myshopifyMatch[1].toLowerCase() : null,
        themeId: themeIdMatch ? themeIdMatch[1] : null,
        informational: {
            usesAppEmbeds,
            usesWebPixels,
        },
    };
}

function decompressBody(buffer, contentEncoding) {
    const encoding = String(contentEncoding || '').toLowerCase().trim();
    const opts = { maxOutputLength: MAX_BODY_BYTES };
    if (!encoding || encoding === 'identity') return buffer;
    if (encoding === 'gzip' || encoding === 'x-gzip') return zlib.gunzipSync(buffer, opts);
    if (encoding === 'deflate') return zlib.inflateSync(buffer, opts);
    if (encoding === 'br') return zlib.brotliDecompressSync(buffer, opts);
    return buffer;
}

function requestOncePinned(parsedUrl, pinned, timeoutMs) {
    return new Promise((resolve, reject) => {
        const isHttps = parsedUrl.protocol === 'https:';
        const transport = isHttps ? https : http;
        const req = transport.request({
            protocol: parsedUrl.protocol,
            hostname: parsedUrl.hostname,
            port: parsedUrl.port ? Number(parsedUrl.port) : (isHttps ? 443 : 80),
            path: `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`,
            method: 'GET',
            headers: {
                'User-Agent': USER_AGENT,
                Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1',
                'Accept-Language': 'en-US,en;q=0.9',
                'Accept-Encoding': 'gzip, deflate, br',
                Connection: 'close',
            },
            // Anti-SSRF socket pinning: honor opts.all for Node DNS lookup contract
            lookup: (_host, opts, cb) => (
                opts?.all
                    ? cb(null, [{ address: pinned.address, family: pinned.family }])
                    : cb(null, pinned.address, pinned.family)
            ),
            servername: isHttps ? parsedUrl.hostname : undefined,
        }, (res) => {
            const chunks = [];
            let received = 0;
            let tooLarge = false;

            res.on('data', (chunk) => {
                received += chunk.length;
                if (received > MAX_BODY_BYTES) {
                    tooLarge = true;
                    req.destroy();
                    return;
                }
                chunks.push(chunk);
            });

            res.on('end', () => {
                if (tooLarge) {
                    reject(new Error(`Response exceeded ${MAX_BODY_BYTES} byte limit`));
                    return;
                }
                const rawBuf = Buffer.concat(chunks);
                let decodedBuf = rawBuf;
                try {
                    decodedBuf = decompressBody(rawBuf, res.headers['content-encoding']);
                } catch {
                    decodedBuf = rawBuf;
                }
                // Intentionally omit raw set-cookie header from stored output
                const sanitizedHeaders = { ...res.headers };
                delete sanitizedHeaders['set-cookie'];
                resolve({
                    statusCode: res.statusCode || 0,
                    headers: sanitizedHeaders,
                    body: decodedBuf.toString('utf8'),
                });
            });

            res.on('error', reject);
        });

        req.setTimeout(timeoutMs, () => {
            req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
        });

        req.on('error', reject);
        req.end();
    });
}

function detectAuthwallOrChallenge(statusCode, finalUrl, html) {
    if (statusCode === 401 || statusCode === 403) return `http_${statusCode}_blocked`;
    if (statusCode === 429) return 'http_429_rate_limited';
    if (/\/password(?:\?|$)/i.test(finalUrl)) return 'shopify_password_protected';
    const sample = String(html || '').slice(0, 12_000).toLowerCase();
    if (
        sample.includes('cf-challenge')
        || sample.includes('challenge-platform')
        || sample.includes('verify you are human')
        || sample.includes('hcaptcha')
        || sample.includes('g-recaptcha')
        || sample.includes('enter store using password')
    ) {
        if (sample.includes('enter store using password')) return 'shopify_password_protected';
        return 'challenge_or_captcha_gate';
    }
    return null;
}

/**
 * Strictly passive HTTP GET with DNS anti-SSRF validation, socket pinning,
 * redirect re-validation, and timeout budget.
 */
export async function passiveFetch(rawTarget, options = {}) {
    const {
        timeoutMs = DEFAULT_TIMEOUT_MS,
        maxRedirects = MAX_REDIRECTS,
        lookupFn,
        allowLocalhostForTests = false,
    } = options;

    const normalized = normalizeTarget(rawTarget);
    if (!normalized.ok) {
        const err = new Error(normalized.error);
        err.code = normalized.blocked ? 'SSRF_BLOCKED' : 'INVALID_TARGET';
        throw err;
    }

    const startTime = Date.now();
    let currentUrl = new URL(normalized.url);
    const redirectChain = [];

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        const remainingMs = timeoutMs - (Date.now() - startTime);
        if (remainingMs <= 0) {
            throw new Error(`Total request timeout exceeded (${timeoutMs}ms)`);
        }

        const pinned = await Promise.race([
            resolveAndValidateHost(currentUrl.hostname, { lookupFn, allowLocalhostForTests }),
            new Promise((_, reject) => {
                const t = setTimeout(() => reject(new Error(`DNS timeout after ${remainingMs}ms`)), remainingMs);
                t.unref?.();
            }),
        ]);

        if (!pinned.ok) {
            const err = new Error(pinned.error);
            err.code = pinned.blocked ? 'SSRF_BLOCKED' : 'DNS_ERROR';
            throw err;
        }

        const fetchRemaining = Math.max(100, timeoutMs - (Date.now() - startTime));
        const res = await requestOncePinned(currentUrl, pinned, fetchRemaining);

        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
            if (hop >= maxRedirects) {
                throw new Error(`Exceeded redirect limit (${maxRedirects})`);
            }
            const nextRaw = new URL(res.headers.location, currentUrl.href).href;
            const nextNorm = normalizeTarget(nextRaw);
            if (!nextNorm.ok) {
                const err = new Error(`Blocked redirect target: ${nextNorm.error}`);
                err.code = nextNorm.blocked ? 'SSRF_BLOCKED' : 'INVALID_REDIRECT';
                throw err;
            }
            redirectChain.push({ from: currentUrl.href, to: nextNorm.url, status: res.statusCode });
            currentUrl = new URL(nextNorm.url);
            continue;
        }

        return {
            statusCode: res.statusCode,
            headers: res.headers,
            body: res.body,
            finalUrl: currentUrl.href,
            redirectChain,
            responseTimeMs: Date.now() - startTime,
            pinnedAddress: pinned.address,
        };
    }

    throw new Error(`Exceeded redirect limit (${maxRedirects})`);
}

function normalizeDisplayDomain(rawDomain) {
    const cleaned = String(rawDomain || '')
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .split('/')[0]
        .split('?')[0]
        .replace(/:\d+$/, '');
    return cleaned || String(rawDomain || '').trim();
}

/**
 * Scan a public Shopify storefront passively and build the structured audit report object.
 */
export async function scanShopifyStore(rawDomain, options = {}) {
    const scannedAt = new Date().toISOString();
    const displayDomain = normalizeDisplayDomain(rawDomain);
    const fetchResult = await passiveFetch(rawDomain, options);
    const gate = detectAuthwallOrChallenge(fetchResult.statusCode, fetchResult.finalUrl, fetchResult.body);
    const shopify = detectShopifySignals(fetchResult.body, fetchResult.headers);

    const extracted = gate
        ? { urls: [], entries: [], matchedBlock: false }
        : extractAsyncLoadUrls(fetchResult.body, { includeDetails: true });

    const firstPartyFiltered = [];
    const thirdPartyScripts = [];

    for (const entry of extracted.entries) {
        if (isFirstPartyShopifyUrl(entry.normalizedUrl)) {
            let host = '';
            try {
                host = new URL(entry.normalizedUrl).hostname.toLowerCase();
            } catch {
                host = '';
            }
            firstPartyFiltered.push({
                rawUrl: entry.rawUrl,
                normalizedUrl: entry.normalizedUrl,
                host,
                reason: 'shopify_first_party_cdn_or_telemetry',
            });
            continue;
        }
        thirdPartyScripts.push(classifyVendor(entry.normalizedUrl));
    }

    const byAction = {
        [MIGRATION_ACTIONS.THEME_APP_EMBED]: 0,
        [MIGRATION_ACTIONS.WEB_PIXEL]: 0,
        [MIGRATION_ACTIONS.DASHBOARD_OR_DELETE]: 0,
        [MIGRATION_ACTIONS.UNMAPPED]: 0,
    };
    const riskSummary = { high: 0, medium: 0, low: 0 };
    let mappedCount = 0;
    let unmappedCount = 0;

    for (const item of thirdPartyScripts) {
        if (item.mapped) mappedCount += 1;
        else unmappedCount += 1;
        byAction[item.migrationAction] = (byAction[item.migrationAction] || 0) + 1;
        riskSummary[item.riskLevel] = (riskSummary[item.riskLevel] || 0) + 1;
    }

    return {
        schemaVersion: '1.0.0',
        generatedBy: 'Carthage Systems Passive ScriptTag Scanner',
        deadline: DEADLINE_DATE,
        scannedAt,
        targetDomain: displayDomain,
        finalUrl: fetchResult.finalUrl,
        fetch: {
            statusCode: fetchResult.statusCode,
            responseTimeMs: fetchResult.responseTimeMs,
            redirectCount: fetchResult.redirectChain.length,
            redirects: fetchResult.redirectChain,
            blockedReason: gate,
        },
        shopify,
        asyncLoadDetected: extracted.matchedBlock,
        summary: {
            totalAsyncLoadUrls: extracted.entries.length,
            firstPartyFilteredCount: firstPartyFiltered.length,
            thirdPartyAtRiskCount: thirdPartyScripts.length,
            mappedCount,
            unmappedCount,
            byAction,
            riskSummary,
        },
        thirdPartyScripts,
        firstPartyFiltered,
        scopeNote: 'Strictly passive public storefront HTML check. Admin-only, checkout-only, password-gated, or unpublished ScriptTags require optional read-only Shopify Admin GraphQL scriptTags verification.',
    };
}

/**
 * Neutralize spreadsheet formula injection vectors (=, +, -, @, tab, CR).
 */
export function sanitizeCsvFormula(value) {
    const clean = String(value ?? '')
        .replace(/[ \t]*\u2014[ \t]*/g, ' - ')
        .replace(/\r?\n/g, ' ');
    if (/^[=+\-@\t\r]/.test(clean) || /^\s+[=+\-@]/.test(clean)) {
        return `'${clean}`;
    }
    return clean;
}

export function csvCell(value) {
    const safe = sanitizeCsvFormula(value).replace(/"/g, '""');
    return `"${safe}"`;
}

export function buildCsvReport(report) {
    const headers = [
        'domain',
        'scanned_at',
        'deadline',
        'vendor',
        'category',
        'risk_level',
        'mapped',
        'host',
        'migration_action',
        'migration_notes',
        'url',
    ];
    const lines = [headers.join(',')];
    for (const s of report.thirdPartyScripts || []) {
        lines.push([
            report.targetDomain,
            report.scannedAt,
            report.deadline || DEADLINE_DATE,
            s.vendor,
            s.category,
            s.riskLevel,
            s.mapped ? 'yes' : 'no',
            s.host,
            s.migrationAction,
            s.migrationNotes,
            s.normalizedUrl,
        ].map(csvCell).join(','));
    }
    return `${lines.join('\n')}\n`;
}

export function buildMarkdownReport(report) {
    const lines = [
        `# Shopify ScriptTag Shutdown Audit: ${stripEmDashes(report.targetDomain)}`,
        '',
        `- **Prepared by:** Carthage Systems (Passive Public Audit)`,
        `- **Target Domain:** ${stripEmDashes(report.targetDomain)}`,
        `- **Final URL:** ${report.finalUrl}`,
        `- **Scanned At:** ${report.scannedAt}`,
        `- **Shopify Shutdown Deadline:** ${report.deadline || DEADLINE_DATE}`,
        `- **Shopify Detected:** ${report.shopify.isShopify ? `Yes (${report.shopify.confidence} confidence)` : 'No'}`,
        `- **Shopify Signals:** ${report.shopify.signals.length > 0 ? report.shopify.signals.join(', ') : 'None'}`,
        `- **HTTP Status:** ${report.fetch.statusCode} (${report.fetch.responseTimeMs}ms, ${report.fetch.redirectCount} redirects)`,
    ];

    if (report.fetch.blockedReason) {
        lines.push(`- **Access Notice:** Passive scan halted cleanly due to \`${report.fetch.blockedReason}\`. No bypass attempted.`);
    }

    lines.push(
        '',
        '## Executive Summary',
        '',
        '| Metric | Count |',
        '| :--- | ---: |',
        `| Total \`asyncLoad\` URLs Found | ${report.summary.totalAsyncLoadUrls} |`,
        `| First-Party Shopify URLs Filtered | ${report.summary.firstPartyFilteredCount} |`,
        `| Third-Party ScriptTag URLs At Risk | ${report.summary.thirdPartyAtRiskCount} |`,
        `| Mapped Vendors | ${report.summary.mappedCount} |`,
        `| Unmapped Third-Party Scripts | ${report.summary.unmappedCount} |`,
        '',
        '### Actions Breakdown',
        '',
    );

    for (const [action, count] of Object.entries(report.summary.byAction || {})) {
        lines.push(`- **${stripEmDashes(action)}:** ${count}`);
    }

    lines.push('', '## Third-Party ScriptTag Findings', '');
    if ((report.thirdPartyScripts || []).length === 0) {
        lines.push('No third-party `asyncLoad` ScriptTag URLs were detected on the scanned public homepage.');
    } else {
        lines.push('| Vendor | Risk | Host | Recommended March 1 Action | Script URL |');
        lines.push('| :--- | :--- | :--- | :--- | :--- |');
        for (const s of report.thirdPartyScripts) {
            const safeUrl = String(s.normalizedUrl || '').replace(/\|/g, '%7C');
            lines.push(`| ${stripEmDashes(s.vendor)} | ${s.riskLevel} | ${s.host} | ${stripEmDashes(s.migrationAction)} | ${safeUrl} |`);
        }
    }

    if ((report.firstPartyFiltered || []).length > 0) {
        lines.push('', '## Filtered First-Party Shopify URLs', '');
        for (const fp of report.firstPartyFiltered) {
            lines.push(`- \`${fp.host}\`: ${fp.normalizedUrl}`);
        }
    }

    lines.push(
        '',
        '## Ghost ScriptTag Cleanup Reference (GraphQL Admin API)',
        '',
        'For uninstalled apps leaving behind ghost ScriptTags, inspect and remove with read/write Admin API credentials:',
        '',
        '```graphql',
        'query ListScriptTags {',
        '  scriptTags(first: 50) {',
        '    edges {',
        '      node { id src displayScope createdAt updatedAt }',
        '    }',
        '  }',
        '}',
        '',
        'mutation DeleteGhostScriptTag($id: ID!) {',
        '  scriptTagDelete(id: $id) {',
        '    deletedScriptTagId',
        '    userErrors { field message }',
        '  }',
        '}',
        '```',
        '',
        '## Scope & Passive Safety Note',
        '',
        stripEmDashes(report.scopeNote),
        '',
    );

    return lines.join('\n');
}

function toPdfAscii(text) {
    return stripEmDashes(String(text ?? ''))
        .replace(/[\u2018\u2019]/g, "'")
        .replace(/[\u201C\u201D]/g, '"')
        .replace(/\u2013/g, '-')
        .replace(/\u2026/g, '...')
        .replace(/[^\x20-\x7E]/g, ' ');
}

function wrapText(text, maxChars) {
    const clean = toPdfAscii(text);
    if (clean.length <= maxChars) return [clean];
    const words = clean.split(/\s+/);
    const lines = [];
    let current = '';
    for (const w of words) {
        if (!current) {
            if (w.length > maxChars) {
                for (let i = 0; i < w.length; i += maxChars) {
                    lines.push(w.slice(i, i + maxChars));
                }
            } else {
                current = w;
            }
            continue;
        }
        if (current.length + 1 + w.length <= maxChars) {
            current += ` ${w}`;
        } else {
            lines.push(current);
            if (w.length > maxChars) {
                for (let i = 0; i < w.length; i += maxChars) {
                    lines.push(w.slice(i, i + maxChars));
                }
                current = '';
            } else {
                current = w;
            }
        }
    }
    if (current) lines.push(current);
    return lines;
}

function escapePdfString(str) {
    return toPdfAscii(str)
        .replace(/\\/g, '\\\\')
        .replace(/\(/g, '\\(')
        .replace(/\)/g, '\\)');
}

/**
 * Pure-JS minimal valid %PDF-1.4 fallback generator (zero external dependencies).
 */
export function buildMinimalPdfFallback(report) {
    const textLines = [
        `Carthage Systems - Shopify ScriptTag Shutdown Audit`,
        `Domain: ${report.targetDomain}`,
        `Final URL: ${report.finalUrl}`,
        `Scanned At: ${report.scannedAt}`,
        `Deadline: ${report.deadline || DEADLINE_DATE}`,
        `Shopify Detected: ${report.shopify.isShopify ? `Yes (${report.shopify.confidence})` : 'No'}`,
        `HTTP Status: ${report.fetch.statusCode} | asyncLoad Detected: ${report.asyncLoadDetected ? 'Yes' : 'No'}`,
        ``,
        `Summary:`,
        `  Total asyncLoad URLs: ${report.summary.totalAsyncLoadUrls}`,
        `  First-Party Filtered: ${report.summary.firstPartyFilteredCount}`,
        `  Third-Party At Risk:  ${report.summary.thirdPartyAtRiskCount}`,
        `  Mapped Vendors:       ${report.summary.mappedCount}`,
        `  Unmapped Scripts:     ${report.summary.unmappedCount}`,
        ``,
        `Findings:`,
    ];

    if ((report.thirdPartyScripts || []).length === 0) {
        textLines.push(`  No third-party asyncLoad ScriptTag URLs detected on homepage.`);
    } else {
        for (const s of report.thirdPartyScripts) {
            textLines.push(`  - [${s.riskLevel.toUpperCase()}] ${s.vendor} (${s.host})`);
            for (const l of wrapText(`    Action: ${s.migrationAction}`, 88)) textLines.push(l);
            for (const l of wrapText(`    URL: ${s.normalizedUrl}`, 88)) textLines.push(l);
        }
    }

    textLines.push('');
    for (const l of wrapText(`Note: ${report.scopeNote}`, 88)) textLines.push(l);

    const linesPerPage = 52;
    const pages = [];
    for (let i = 0; i < textLines.length; i += linesPerPage) {
        pages.push(textLines.slice(i, i + linesPerPage));
    }

    const objects = [];
    const addObj = (body) => {
        objects.push(body);
        return objects.length; // 1-based object number
    };

    const fontObjNum = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
    const pagesPlaceholderIdx = objects.length;
    const pagesObjNum = addObj(''); // filled after creating page objects

    const pageObjNums = [];
    for (const pageLines of pages) {
        const streamLines = [
            'BT',
            '/F1 9 Tf',
            '42 752 Td',
            '13 TL',
        ];
        for (let idx = 0; idx < pageLines.length; idx += 1) {
            const esc = escapePdfString(pageLines[idx]);
            streamLines.push(idx === 0 ? `(${esc}) Tj` : `T* (${esc}) Tj`);
        }
        streamLines.push('ET');
        const stream = streamLines.join('\n');
        const contentObjNum = addObj(`<< /Length ${Buffer.byteLength(stream, 'ascii')} >>\nstream\n${stream}\nendstream`);
        const pageObjNum = addObj(
            `<< /Type /Page /Parent ${pagesObjNum} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${fontObjNum} 0 R >> >> /Contents ${contentObjNum} 0 R >>`,
        );
        pageObjNums.push(pageObjNum);
    }

    objects[pagesPlaceholderIdx] = `<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pageObjNums.length} >>`;
    const catalogObjNum = addObj(`<< /Type /Catalog /Pages ${pagesObjNum} 0 R >>`);

    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    for (let i = 0; i < objects.length; i += 1) {
        offsets.push(Buffer.byteLength(pdf, 'ascii'));
        pdf += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
    }
    const xrefOffset = Buffer.byteLength(pdf, 'ascii');
    pdf += `xref\n0 ${objects.length + 1}\n`;
    pdf += '0000000000 65535 f \n';
    for (let i = 1; i <= objects.length; i += 1) {
        pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogObjNum} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    return Buffer.from(pdf, 'ascii');
}

async function loadPdfLib() {
    const req = createRequire(import.meta.url);
    try {
        const mod = req('pdf-lib');
        if (mod?.PDFDocument && mod?.StandardFonts && mod?.rgb) return mod;
    } catch {
        // Optional dependency not installed; use built-in pure-JS %PDF-1.4 fallback
    }
    try {
        const esm = await import('pdf-lib');
        if (esm?.PDFDocument && esm?.StandardFonts && esm?.rgb) return esm;
    } catch {
        // Optional dependency not installed; use built-in pure-JS %PDF-1.4 fallback
    }
    return null;
}

export async function buildPdfReport(report, options = {}) {
    if (options.forceFallback) {
        return buildMinimalPdfFallback(report);
    }

    const pdfLib = await loadPdfLib();
    if (!pdfLib) {
        return buildMinimalPdfFallback(report);
    }

    const { PDFDocument, StandardFonts, rgb } = pdfLib;
    const doc = await PDFDocument.create();
    doc.setTitle(toPdfAscii(`Shopify ScriptTag Shutdown Audit - ${report.targetDomain}`));
    doc.setAuthor('Carthage Systems');
    doc.setSubject(`March 1, 2027 ScriptTag Deprecation Passive Audit`);

    const fontRegular = await doc.embedFont(StandardFonts.Helvetica);
    const fontBold = await doc.embedFont(StandardFonts.HelveticaBold);

    const PAGE_W = 612;
    const PAGE_H = 792;
    const MARGIN = 40;
    const CONTENT_W = PAGE_W - MARGIN * 2;

    const colors = {
        navy: rgb(0.08, 0.14, 0.25),
        teal: rgb(0.05, 0.48, 0.56),
        slate: rgb(0.32, 0.37, 0.45),
        lightBg: rgb(0.95, 0.96, 0.98),
        border: rgb(0.84, 0.87, 0.91),
        white: rgb(1, 1, 1),
        ink: rgb(0.11, 0.14, 0.19),
        high: rgb(0.76, 0.18, 0.18),
        medium: rgb(0.76, 0.46, 0.08),
        low: rgb(0.14, 0.5, 0.3),
    };

    const pages = [];
    let page = doc.addPage([PAGE_W, PAGE_H]);
    pages.push(page);
    let y = PAGE_H - MARGIN;

    const ensureSpace = (needed) => {
        if (y - needed < MARGIN + 26) {
            page = doc.addPage([PAGE_W, PAGE_H]);
            pages.push(page);
            y = PAGE_H - MARGIN;
        }
    };

    // Header Banner
    page.drawRectangle({ x: 0, y: PAGE_H - 92, width: PAGE_W, height: 92, color: colors.navy });
    page.drawText('CARTHAGE SYSTEMS', { x: MARGIN, y: PAGE_H - 34, size: 9, font: fontBold, color: colors.teal });
    page.drawText('Shopify ScriptTag Shutdown Audit', { x: MARGIN, y: PAGE_H - 56, size: 20, font: fontBold, color: colors.white });
    page.drawText(toPdfAscii(`Target: ${report.targetDomain}   |   Deadline: ${report.deadline || DEADLINE_DATE}   |   Scanned: ${report.scannedAt.slice(0, 10)}`), {
        x: MARGIN,
        y: PAGE_H - 76,
        size: 9,
        font: fontRegular,
        color: rgb(0.82, 0.87, 0.93),
    });

    y = PAGE_H - 116;

    // KPI Cards
    const cards = [
        { label: 'asyncLoad URLs', value: String(report.summary.totalAsyncLoadUrls), color: colors.ink },
        { label: '1P Filtered', value: String(report.summary.firstPartyFilteredCount), color: colors.teal },
        { label: '3P At Risk', value: String(report.summary.thirdPartyAtRiskCount), color: report.summary.thirdPartyAtRiskCount > 0 ? colors.high : colors.low },
        { label: 'Unmapped', value: String(report.summary.unmappedCount), color: report.summary.unmappedCount > 0 ? colors.medium : colors.low },
    ];
    const cardGap = 10;
    const cardW = (CONTENT_W - cardGap * 3) / 4;
    const cardH = 54;
    cards.forEach((card, i) => {
        const cx = MARGIN + i * (cardW + cardGap);
        page.drawRectangle({
            x: cx,
            y: y - cardH,
            width: cardW,
            height: cardH,
            color: colors.lightBg,
            borderColor: colors.border,
            borderWidth: 0.75,
        });
        page.drawText(card.value, { x: cx + 12, y: y - 28, size: 20, font: fontBold, color: card.color });
        page.drawText(toPdfAscii(card.label), { x: cx + 12, y: y - 44, size: 8.5, font: fontRegular, color: colors.slate });
    });

    y -= cardH + 18;

    // Metadata box
    page.drawText('Storefront Detection Summary', { x: MARGIN, y, size: 11, font: fontBold, color: colors.navy });
    y -= 15;
    const metaLines = [
        `Shopify Detected: ${report.shopify.isShopify ? `Yes (${report.shopify.confidence} confidence)` : 'No'} | Signals: ${report.shopify.signals.join(', ') || 'None'}`,
        `Final URL: ${report.finalUrl} | HTTP ${report.fetch.statusCode} (${report.fetch.responseTimeMs}ms, ${report.fetch.redirectCount} redirects)`,
    ];
    if (report.fetch.blockedReason) {
        metaLines.push(`Access Notice: Passive scan stopped cleanly (${report.fetch.blockedReason}). No bypass attempted.`);
    }
    for (const ml of metaLines) {
        for (const wLine of wrapText(ml, 100)) {
            ensureSpace(14);
            page.drawText(wLine, { x: MARGIN, y, size: 8.5, font: fontRegular, color: colors.slate });
            y -= 12;
        }
    }

    y -= 10;

    // Findings section
    ensureSpace(32);
    page.drawText('Third-Party ScriptTag Remediation Plan', { x: MARGIN, y, size: 11.5, font: fontBold, color: colors.navy });
    y -= 16;

    if ((report.thirdPartyScripts || []).length === 0) {
        page.drawRectangle({
            x: MARGIN,
            y: y - 34,
            width: CONTENT_W,
            height: 34,
            color: colors.lightBg,
            borderColor: colors.border,
            borderWidth: 0.75,
        });
        page.drawText('No third-party asyncLoad ScriptTag URLs were detected on the scanned public homepage.', {
            x: MARGIN + 12,
            y: y - 21,
            size: 9,
            font: fontRegular,
            color: colors.ink,
        });
        y -= 48;
    } else {
        for (const item of report.thirdPartyScripts) {
            const actionLines = wrapText(`Action: ${item.migrationAction}`, 96);
            const noteLines = wrapText(item.migrationNotes, 98);
            const urlLines = wrapText(`URL: ${item.normalizedUrl}`, 102);
            const blockH = 26 + (actionLines.length + noteLines.length + urlLines.length) * 10.5 + 8;

            ensureSpace(blockH + 8);
            page.drawRectangle({
                x: MARGIN,
                y: y - blockH,
                width: CONTENT_W,
                height: blockH,
                color: colors.lightBg,
                borderColor: colors.border,
                borderWidth: 0.6,
            });
            const badgeColor = item.riskLevel === 'high' ? colors.high : item.riskLevel === 'medium' ? colors.medium : colors.low;
            page.drawRectangle({ x: MARGIN, y: y - blockH, width: 4, height: blockH, color: badgeColor });

            let ty = y - 14;
            page.drawText(toPdfAscii(`${item.vendor} (${item.category})`), { x: MARGIN + 12, y: ty, size: 9.5, font: fontBold, color: colors.ink });
            page.drawText(toPdfAscii(`RISK: ${item.riskLevel.toUpperCase()}  |  ${item.host}`), {
                x: MARGIN + 290,
                y: ty,
                size: 7.5,
                font: fontBold,
                color: badgeColor,
            });
            ty -= 12;
            for (const l of actionLines) {
                page.drawText(l, { x: MARGIN + 12, y: ty, size: 8.2, font: fontBold, color: colors.teal });
                ty -= 10.5;
            }
            for (const l of noteLines) {
                page.drawText(l, { x: MARGIN + 12, y: ty, size: 7.8, font: fontRegular, color: colors.slate });
                ty -= 10.5;
            }
            for (const l of urlLines) {
                page.drawText(l, { x: MARGIN + 12, y: ty, size: 7.3, font: fontRegular, color: colors.slate });
                ty -= 10.5;
            }
            y -= blockH + 8;
        }
    }

    // GraphQL Cleanup note
    ensureSpace(88);
    y -= 6;
    page.drawText('Ghost ScriptTag Cleanup (Optional Admin GraphQL API)', { x: MARGIN, y, size: 10, font: fontBold, color: colors.navy });
    y -= 13;
    const gqlLines = [
        'query { scriptTags(first: 50) { edges { node { id src displayScope } } } }',
        'mutation($id: ID!) { scriptTagDelete(id: $id) { deletedScriptTagId userErrors { message } } }',
    ];
    for (const gl of gqlLines) {
        page.drawText(gl, { x: MARGIN + 8, y, size: 7.8, font: fontRegular, color: colors.ink });
        y -= 11;
    }

    y -= 8;
    for (const l of wrapText(report.scopeNote, 102)) {
        ensureSpace(12);
        page.drawText(l, { x: MARGIN, y, size: 7.5, font: fontRegular, color: colors.slate });
        y -= 10;
    }

    // Footer with page numbers
    pages.forEach((p, idx) => {
        p.drawLine({
            start: { x: MARGIN, y: 28 },
            end: { x: PAGE_W - MARGIN, y: 28 },
            thickness: 0.5,
            color: colors.border,
        });
        p.drawText(toPdfAscii(`Carthage Systems Passive Audit  |  ${report.targetDomain}  |  Deadline ${report.deadline || DEADLINE_DATE}`), {
            x: MARGIN,
            y: 16,
            size: 7.5,
            font: fontRegular,
            color: colors.slate,
        });
        p.drawText(`Page ${idx + 1} of ${pages.length}`, {
            x: PAGE_W - MARGIN - 54,
            y: 16,
            size: 7.5,
            font: fontRegular,
            color: colors.slate,
        });
    });

    const bytes = await doc.save();
    return Buffer.from(bytes);
}

/**
 * Render and persist report.json, report.csv, report.md, and report.pdf to outDir.
 */
export async function renderReports(report, outDir, options = {}) {
    await fs.mkdir(outDir, { recursive: true });
    const jsonPath = path.join(outDir, 'report.json');
    const csvPath = path.join(outDir, 'report.csv');
    const mdPath = path.join(outDir, 'report.md');
    const pdfPath = path.join(outDir, 'report.pdf');

    const jsonContent = `${JSON.stringify(report, null, 2)}\n`;
    const csvContent = buildCsvReport(report);
    const mdContent = buildMarkdownReport(report);
    const pdfBuffer = await buildPdfReport(report, options);

    await Promise.all([
        fs.writeFile(jsonPath, jsonContent, 'utf8'),
        fs.writeFile(csvPath, csvContent, 'utf8'),
        fs.writeFile(mdPath, mdContent, 'utf8'),
        fs.writeFile(pdfPath, pdfBuffer),
    ]);

    return { jsonPath, csvPath, mdPath, pdfPath, pdfBytes: pdfBuffer.length };
}
