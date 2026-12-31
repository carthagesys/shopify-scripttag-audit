#!/usr/bin/env node
/**
 * CLI entrypoint for shopify-scripttag-audit.
 *
 * Usage:
 *   npx github:carthagesys/shopify-scripttag-audit <store.com> [--out <dir>] [--timeout <ms>]
 *   npx github:carthagesys/shopify-scripttag-audit --domain <store.com> [--out <dir>] [--json] [--no-files]
 */

import path from 'node:path';
import fs from 'node:fs/promises';
import {
    DEADLINE_DATE,
    DEFAULT_TIMEOUT_MS,
    VENDOR_RULES,
    scanShopifyStore,
    renderReports,
    stripEmDashes,
} from '../lib/scanner.mjs';

const PKG_URL = new URL('../package.json', import.meta.url);

async function readVersion() {
    try {
        const raw = await fs.readFile(PKG_URL, 'utf8');
        return JSON.parse(raw).version || '1.0.0';
    } catch {
        return '1.0.0';
    }
}

function printHelp(version) {
    console.log([
        `shopify-scripttag-audit v${version}`,
        'Zero-dependency passive CLI to audit Shopify storefronts for legacy asyncLoad',
        `ScriptTags ahead of the ${DEADLINE_DATE} shutdown (${VENDOR_RULES.length} mapped vendors).`,
        '',
        'Usage:',
        '  shopify-scripttag-audit <store.com> [options]',
        '  shopify-scripttag-audit --domain <store.com> [options]',
        '',
        'Options:',
        '  --domain <store>    Target Shopify storefront domain or URL',
        '  --out <dir>         Output directory for JSON/CSV/MD/PDF reports',
        '                      (default: ./scripttag-audit-<domain>)',
        '  --timeout <ms>      HTTP/DNS timeout budget in ms (default: 10000)',
        '  --json              Print full JSON report to stdout',
        '  --no-files          Skip writing report files (implies --json)',
        '  -v, --version       Print version and exit',
        '  -h, --help          Show this help message and exit',
        '',
        'Examples:',
        '  npx github:carthagesys/shopify-scripttag-audit example-store.com',
        '  npx github:carthagesys/shopify-scripttag-audit example-store.com --out ./audit',
        '  npx github:carthagesys/shopify-scripttag-audit example-store.com --no-files',
        '',
    ].join('\n'));
}

function parseCliArgs(argv) {
    const args = {
        domain: '',
        out: '',
        timeoutMs: DEFAULT_TIMEOUT_MS,
        json: false,
        noFiles: false,
        help: false,
        version: false,
    };

    for (let i = 0; i < argv.length; i += 1) {
        const token = argv[i];
        if (token === '--help' || token === '-h') args.help = true;
        else if (token === '--version' || token === '-v') args.version = true;
        else if (token === '--json') args.json = true;
        else if (token === '--no-files') {
            args.noFiles = true;
            args.json = true;
        } else if (token === '--domain' && argv[i + 1]) args.domain = argv[++i];
        else if (token.startsWith('--domain=')) args.domain = token.slice('--domain='.length);
        else if (token === '--out' && argv[i + 1]) args.out = argv[++i];
        else if (token.startsWith('--out=')) args.out = token.slice('--out='.length);
        else if (token === '--timeout' && argv[i + 1]) args.timeoutMs = Number(argv[++i]) || DEFAULT_TIMEOUT_MS;
        else if (token.startsWith('--timeout=')) args.timeoutMs = Number(token.slice('--timeout='.length)) || DEFAULT_TIMEOUT_MS;
        else if (!token.startsWith('-') && !args.domain) args.domain = token;
        else if (token.startsWith('-')) {
            throw new Error(`Unknown option: ${token}`);
        }
    }

    return args;
}

function safeFolderSlug(domain) {
    return String(domain || 'store')
        .toLowerCase()
        .replace(/[^a-z0-9.-]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '') || 'store';
}

function printSummary(report, files) {
    const lines = [
        `Shopify ScriptTag Shutdown Audit (${report.deadline})`,
        `Target:           ${report.targetDomain}`,
        `Final URL:        ${report.finalUrl}`,
        `Shopify Detected: ${report.shopify.isShopify ? `Yes (${report.shopify.confidence} confidence)` : 'No'}`,
        `HTTP Status:      ${report.fetch.statusCode} (${report.fetch.responseTimeMs}ms, ${report.fetch.redirectCount} redirects)`,
    ];

    if (report.fetch.blockedReason) {
        lines.push(`Access Notice:    Stopped cleanly due to ${report.fetch.blockedReason} (no bypass attempted)`);
    }

    lines.push(
        '',
        'Summary:',
        `  asyncLoad URLs found:         ${report.summary.totalAsyncLoadUrls}`,
        `  First-party Shopify filtered: ${report.summary.firstPartyFilteredCount}`,
        `  Third-party at risk:          ${report.summary.thirdPartyAtRiskCount}`,
        `  Mapped vendors:               ${report.summary.mappedCount}`,
        `  Unmapped scripts:             ${report.summary.unmappedCount}`,
    );

    if (report.thirdPartyScripts.length > 0) {
        lines.push('', 'At-Risk Third-Party Scripts:');
        for (const s of report.thirdPartyScripts) {
            lines.push(`  - [${s.riskLevel.toUpperCase()}] ${s.vendor} (${s.host}) -> ${s.migrationAction}`);
        }
    } else {
        lines.push('', 'No third-party asyncLoad ScriptTag URLs detected on the public homepage.');
    }

    if (files) {
        lines.push(
            '',
            'Reports Written:',
            `  JSON: ${files.jsonPath}`,
            `  CSV:  ${files.csvPath}`,
            `  MD:   ${files.mdPath}`,
            `  PDF:  ${files.pdfPath} (${files.pdfBytes} bytes)`,
        );
    }

    console.log(lines.join('\n').replace(/[ \t]*\u2014[ \t]*/g, ' - '));
}

async function main() {
    const version = await readVersion();
    const args = parseCliArgs(process.argv.slice(2));

    if (args.version) {
        console.log(version);
        return;
    }

    if (args.help || !args.domain) {
        printHelp(version);
        process.exit(args.help ? 0 : 1);
    }

    const report = await scanShopifyStore(args.domain, { timeoutMs: args.timeoutMs });

    let files = null;
    if (!args.noFiles) {
        const outDir = path.resolve(args.out || `./scripttag-audit-${safeFolderSlug(report.targetDomain)}`);
        files = await renderReports(report, outDir);
    }

    if (args.json) {
        console.log(JSON.stringify({ ok: true, report, files }, null, 2));
        return;
    }

    printSummary(report, files);
}

main().catch((err) => {
    console.error(JSON.stringify({
        ok: false,
        code: err?.code || 'SCAN_ERROR',
        error: stripEmDashes(err?.message || String(err)),
    }));
    process.exit(1);
});
