import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
    VENDOR_RULES,
    MIGRATION_ACTIONS,
    extractAsyncLoadUrls,
    classifyVendor,
    isFirstPartyShopifyUrl,
    detectShopifySignals,
    sanitizeCsvFormula,
    csvCell,
    buildMinimalPdfFallback,
    buildPdfReport,
    renderReports,
    isBlockedIp,
    isBlockedHostname,
    passiveFetch,
    scanShopifyStore,
} from '../lib/scanner.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_FILE = path.join(REPO_ROOT, 'bin', 'cli.mjs');

test('extractAsyncLoadUrls parses minified escaped Shopify asyncLoad arrays', () => {
    const html = `<!doctype html><html><head>
    <script>(function(){function asyncLoad(){var urls=["https:\\/\\/static.klaviyo.com\\/onsite\\/js\\/klaviyo.js?company_id=ABC\\u0026shop=test.myshopify.com","https:\\/\\/cdn.judge.me\\/loader.js","https:\\/\\/cdn.shopify.com\\/s\\/files\\/1\\/test.js"];for(var i=0;i<urls.length;i++){var s=document.createElement('script');s.type='text/javascript';s.async=true;s.src=urls[i];var x=document.getElementsByTagName('script')[0];x.parentNode.insertBefore(s,x);}}window.addEventListener('load',asyncLoad,false);})();</script>
    </head><body></body></html>`;

    const urls = extractAsyncLoadUrls(html);
    assert.deepEqual(urls, [
        'https://static.klaviyo.com/onsite/js/klaviyo.js?company_id=ABC&shop=test.myshopify.com',
        'https://cdn.judge.me/loader.js',
        'https://cdn.shopify.com/s/files/1/test.js',
    ]);
});

test('extractAsyncLoadUrls supports single-quoted, double-quoted, multiline, comments, trailing commas, and protocol-relative URLs', () => {
    const snippet = `
    function asyncLoad() {
      var urls = [
        // legacy review widget
        'https://staticw2.yotpo.com/abc/widget.js',
        "https://widget.privy.com/assets/widget.js?a=1,2", /* comma inside URL */
        "//loox.io/widget/1234/loox.1234.js",
        'https:\\x2f\\x2fsdk.postscript.io\\x2fsdk.bundle.js',
      ];
      return urls;
    }`;

    const urls = extractAsyncLoadUrls(snippet);
    assert.deepEqual(urls, [
        'https://staticw2.yotpo.com/abc/widget.js',
        'https://widget.privy.com/assets/widget.js?a=1,2',
        'https://loox.io/widget/1234/loox.1234.js',
        'https://sdk.postscript.io/sdk.bundle.js',
    ]);
});

test('extractAsyncLoadUrls deduplicates URLs and ignores unrelated var urls in full HTML', () => {
    const html = `<html><body>
      <script>var urls = ["https://unrelated.example.com/gallery.js"];</script>
      <script>
        function asyncLoad() {
          var urls = [
            "https://cdn.attn.tv/brand/dtag.js",
            "https://cdn.attn.tv/brand/dtag.js"
          ];
        }
      </script>
    </body></html>`;

    assert.deepEqual(extractAsyncLoadUrls(html), ['https://cdn.attn.tv/brand/dtag.js']);
});

test('isFirstPartyShopifyUrl filters Shopify first-party hosts and preserves third-party hosts', () => {
    const firstParty = [
        'https://cdn.shopify.com/s/files/1/0001/script.js',
        'https://shop.app/checkouts/internal/preloads.js',
        'https://sub.shop.app/widget.js',
        'https://monorail-edge.shopifysvc.com/v1/produce',
        'https://cdn.shopifycloud.com/web-pixels-manager/wpm.js',
        'https://shopifycloud.com/some/asset.js',
        'https://checkout.shopify.com/assets/app.js',
        'https://shopify.com/s/asset.js',
    ];
    for (const url of firstParty) {
        assert.equal(isFirstPartyShopifyUrl(url), true, `Expected first-party: ${url}`);
    }

    const thirdParty = [
        'https://static.klaviyo.com/onsite/js/klaviyo.js?host=cdn.shopify.com',
        'https://notshopify.com/pixel.js',
        'https://evil-shop.app/app.js',
        'https://analytics.tiktok.com/i18n/pixel/events.js',
        'https://app.randomvendor.io/script.js',
    ];
    for (const url of thirdParty) {
        assert.equal(isFirstPartyShopifyUrl(url), false, `Expected third-party: ${url}`);
    }
});

test('VENDOR_RULES covers 56 major Shopify apps and maps exact March 1 actions', () => {
    assert.equal(VENDOR_RULES.length, 56, `Expected 56 vendor rules, got ${VENDOR_RULES.length}`);

    const samples = [
        ['https://static.klaviyo.com/onsite/js/klaviyo.js', 'Klaviyo', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://staticw2.yotpo.com/key/widget.js', 'Yotpo', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn-loyalty.yotpo.com/loader/abc.js', 'Yotpo Loyalty (Swell)', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.judge.me/loader.js', 'Judge.me', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://widget.privy.com/assets/widget.js', 'Privy', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://loox.io/widget/123/loox.js', 'Loox', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://static.rechargecdn.com/assets/js/widget.min.js', 'ReCharge', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://config.gorgias.chat/gorgias-chat-bundle.js', 'Gorgias', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://storage.googleapis.com/gorgias-chat-production/loader.js', 'Gorgias', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://code.tidio.co/abc123.js', 'Tidio', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://static.zdassets.com/ekr/snippet.js', 'Zendesk', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://js.smile.io/v1/smile-shopify.js', 'Smile.io', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.attn.tv/store/dtag.js', 'Attentive', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://sdk.postscript.io/sdk.bundle.js', 'Postscript', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn1.stamped.io/files/widget.min.js', 'Stamped.io', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://d3hw6dc1ow8pp2.cloudfront.net/reviewsWidget.min.js', 'Okendo', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://static.hotjar.com/c/hotjar-1234.js', 'Hotjar', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://www.clarity.ms/tag/xyz', 'Microsoft Clarity', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://connect.facebook.net/en_US/fbevents.js', 'Meta/Facebook', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://analytics.tiktok.com/i18n/pixel/events.js', 'TikTok', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://s.pinimg.com/ct/core.js', 'Pinterest', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://sc-static.net/scevent.min.js', 'Snapchat', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://omnisnippet1.com/inshop/launcher-v2.js', 'Omnisend', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.justuno.com/vck.js', 'Justuno', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://onsite.optimonk.com/script.js', 'OptiMonk', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://tools.luckyorange.com/core/lo.js', 'Lucky Orange', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://api.config-security.com/event', 'Triple Whale', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://cdn.pagefly.io/pagefly/core/helper.js', 'PageFly', MIGRATION_ACTIONS.DASHBOARD_OR_DELETE],
        ['https://lib.getshogun.com/lazysizes.min.js', 'Shogun', MIGRATION_ACTIONS.DASHBOARD_OR_DELETE],
        ['https://chimpstatic.com/mcjs-connected/js/users/abc.js', 'Mailchimp', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://js.hs-scripts.com/123456.js', 'HubSpot', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://widget.reviews.io/polaris/build.js', 'Reviews.io', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://widget.trustpilot.com/bootstrap/v5/tp.widget.bootstrap.min.js', 'Trustpilot', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://sdk.loyaltylion.net/static/2/loader.js', 'LoyaltyLion', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://connect.nosto.com/include/abc', 'Nosto', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://dynamic.criteo.com/js/ld/ld.js', 'Criteo', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://www.googletagmanager.com/gtm.js?id=GTM-123', 'Google Analytics / GTM', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://www.redditstatic.com/ads/pixel.js', 'Reddit Pixel', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://bat.bing.com/bat.js', 'Bing UET', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://static.ads-twitter.com/uwt.js', 'X / Twitter Pixel', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://cdn.rebuyengine.com/onsite/js/rebuy.js', 'Rebuy', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://widget.intercom.io/widget/abc', 'Intercom', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.livechatinc.com/tracking.js', 'LiveChat', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.kustomerapp.com/chat-web/widget.js', 'Kustomer', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://static.juniphq.com/widget.js', 'Junip', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://static.boldcommerce.com/app.js', 'Bold Commerce', MIGRATION_ACTIONS.DASHBOARD_OR_DELETE],
        ['https://shopify-gtm-suite.getelevar.com/configs/abc.js', 'Elevar', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://j.northbeam.io/ota-sp/abc.js', 'Northbeam', MIGRATION_ACTIONS.WEB_PIXEL],
        ['https://cdn.route.com/widget.js', 'Route', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://js.afterpay.com/afterpay-1.x.js', 'Afterpay / Clearpay', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://x.klarnacdn.net/kp/lib/v1/api.js', 'Klarna', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://widget.sezzle.com/v1/javascript/price-widget', 'Sezzle', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.pushowl.com/latest/sdks/pushowl-shopify.js', 'PushOwl / Brevo', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://swymrelay.com/code/swym.js', 'Swym', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://vitals.co/script.js', 'Vitals', MIGRATION_ACTIONS.THEME_APP_EMBED],
        ['https://cdn.hextom.com/js/bar.js', 'Hextom', MIGRATION_ACTIONS.DASHBOARD_OR_DELETE],
        ['https://cdn.hulkapps.com/app.js', 'HulkApps', MIGRATION_ACTIONS.DASHBOARD_OR_DELETE],
    ];

    for (const [url, expectedVendor, expectedAction] of samples) {
        const res = classifyVendor(url);
        assert.equal(res.mapped, true, `Expected mapped vendor for ${url}`);
        assert.equal(res.vendor, expectedVendor, `Vendor mismatch for ${url}`);
        assert.equal(res.migrationAction, expectedAction, `Action mismatch for ${url}`);
    }
});

test('classifyVendor handles unknown third-party scripts honestly', () => {
    const res = classifyVendor('https://cdn.mystery-widget-99.example/inject.js?shop=demo');
    assert.equal(res.mapped, false);
    assert.equal(res.vendor, 'Unknown Third-Party');
    assert.equal(res.migrationAction, 'Unmapped Third-Party Script - Audit Owner & Delete if Orphaned');
    assert.equal(res.host, 'cdn.mystery-widget-99.example');
});

test('detectShopifySignals recognizes headers and HTML markers', () => {
    const detected = detectShopifySignals(
        '<script>window.Shopify={};Shopify.shop="demo-store.myshopify.com";Shopify.theme={id:123456};function asyncLoad(){}</script><link href="https://cdn.shopify.com/app.css">',
        { 'x-shopid': '987654321', 'x-shopify-stage': 'production' },
    );
    assert.equal(detected.isShopify, true);
    assert.equal(detected.confidence, 'high');
    assert.equal(detected.shopId, '987654321');
    assert.equal(detected.myshopifyDomain, 'demo-store.myshopify.com');
    assert.equal(detected.themeId, '123456');

    const nonShopify = detectShopifySignals('<html><body>Hello world</body></html>', { server: 'nginx' });
    assert.equal(nonShopify.isShopify, false);
    assert.equal(nonShopify.confidence, 'none');
});

test('CSV formula sanitization neutralizes injection payloads', () => {
    assert.equal(sanitizeCsvFormula('=CMD|"/C calc"!A0'), "'=CMD|\"/C calc\"!A0");
    assert.equal(sanitizeCsvFormula('+1+2'), "'+1+2");
    assert.equal(sanitizeCsvFormula('-100'), "'-100");
    assert.equal(sanitizeCsvFormula('@SUM(A1:A2)'), "'@SUM(A1:A2)");
    assert.equal(sanitizeCsvFormula('\t=1'), "'\t=1");
    assert.equal(sanitizeCsvFormula('  =HYPERLINK("http://x")'), "'  =HYPERLINK(\"http://x\")");
    assert.equal(csvCell('=1+1'), `"'=1+1"`);
    assert.equal(csvCell('Normal\u2014Value'), '"Normal - Value"');
});

test('Anti-SSRF blocks private, loopback, link-local, metadata, IPv6, and internal hostnames', async () => {
    const blockedIps = [
        '127.0.0.1',
        '127.255.255.254',
        '10.0.0.1',
        '172.16.0.1',
        '172.31.255.255',
        '192.168.1.1',
        '169.254.169.254',
        '0.0.0.0',
        '100.64.0.1',
        '::1',
        '::',
        '::ffff:127.0.0.1',
        '::ffff:169.254.169.254',
        'fc00::1',
        'fd00:ec2::254',
        'fe80::1',
    ];
    for (const ip of blockedIps) {
        assert.equal(isBlockedIp(ip), true, `Expected blocked IP: ${ip}`);
    }
    assert.equal(isBlockedIp('23.227.38.65'), false);
    assert.equal(isBlockedIp('93.184.216.34'), false);

    assert.equal(isBlockedHostname('localhost'), true);
    assert.equal(isBlockedHostname('metadata.google.internal'), true);
    assert.equal(isBlockedHostname('printer.local'), true);
    assert.equal(isBlockedHostname('example-shop.com'), false);

    await assert.rejects(
        () => passiveFetch('http://169.254.169.254/latest/meta-data/'),
        (err) => err.code === 'SSRF_BLOCKED',
    );
    await assert.rejects(
        () => passiveFetch('file:///etc/passwd'),
        (err) => err.code === 'SSRF_BLOCKED',
    );
    await assert.rejects(
        () => passiveFetch('https://rebind.example.com/', {
            lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        }),
        (err) => err.code === 'SSRF_BLOCKED',
    );
});

test('PDF generator emits valid zero-dependency %PDF-1.4 and renderReports writes all 4 outputs', async () => {
    const sampleReport = {
        schemaVersion: '1.0.0',
        deadline: '2027-03-01',
        scannedAt: '2026-12-31T13:00:00.000Z',
        targetDomain: 'sample-store.example',
        finalUrl: 'https://sample-store.example/',
        fetch: { statusCode: 200, responseTimeMs: 120, redirectCount: 0, redirects: [], blockedReason: null },
        shopify: { isShopify: true, confidence: 'high', signals: ['header:x-shopid', 'html:cdn.shopify.com'], shopId: '123', myshopifyDomain: 'sample-store.myshopify.com', themeId: '456' },
        asyncLoadDetected: true,
        summary: {
            totalAsyncLoadUrls: 3,
            firstPartyFilteredCount: 1,
            thirdPartyAtRiskCount: 2,
            mappedCount: 1,
            unmappedCount: 1,
            byAction: {
                [MIGRATION_ACTIONS.THEME_APP_EMBED]: 1,
                [MIGRATION_ACTIONS.WEB_PIXEL]: 0,
                [MIGRATION_ACTIONS.DASHBOARD_OR_DELETE]: 0,
                [MIGRATION_ACTIONS.UNMAPPED]: 1,
            },
            riskSummary: { high: 2, medium: 0, low: 0 },
        },
        thirdPartyScripts: [
            classifyVendor('https://static.klaviyo.com/onsite/js/klaviyo.js'),
            classifyVendor('https://mystery.example.org/legacy.js'),
        ],
        firstPartyFiltered: [
            { rawUrl: 'https://cdn.shopify.com/x.js', normalizedUrl: 'https://cdn.shopify.com/x.js', host: 'cdn.shopify.com', reason: 'shopify_first_party_cdn_or_telemetry' },
        ],
        scopeNote: 'Strictly passive public storefront HTML check.',
    };

    const pdfBuf = await buildPdfReport(sampleReport);
    assert.ok(Buffer.isBuffer(pdfBuf) && pdfBuf.length > 300);
    assert.ok(pdfBuf.subarray(0, 5).toString('ascii').startsWith('%PDF-'));
    assert.ok(pdfBuf.toString('latin1').includes('%%EOF'));

    const fallbackBuf = buildMinimalPdfFallback(sampleReport);
    assert.ok(Buffer.isBuffer(fallbackBuf) && fallbackBuf.length > 300);
    assert.ok(fallbackBuf.subarray(0, 8).toString('ascii').startsWith('%PDF-1.4'));
    assert.ok(fallbackBuf.toString('ascii').includes('xref'));
    assert.ok(fallbackBuf.toString('ascii').includes('%%EOF'));
    assert.equal(fallbackBuf.toString('utf8').includes('\u2014'), false);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'scripttag-audit-test-'));
    try {
        const files = await renderReports(sampleReport, tmpDir);
        for (const p of [files.jsonPath, files.csvPath, files.mdPath, files.pdfPath]) {
            const stat = await fs.stat(p);
            assert.ok(stat.size > 0, `Expected non-empty output: ${p}`);
        }
        const csvText = await fs.readFile(files.csvPath, 'utf8');
        const mdText = await fs.readFile(files.mdPath, 'utf8');
        assert.equal(csvText.includes('\u2014'), false);
        assert.equal(mdText.includes('\u2014'), false);
        assert.equal(csvText.includes('Klaviyo'), true);
        assert.equal(mdText.includes('Unmapped Third-Party Script - Audit Owner & Delete if Orphaned'), true);
    } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
    }
});

test('scanShopifyStore runs end-to-end against local mock Shopify storefront (test-only localhost)', async () => {
    const server = http.createServer((req, res) => {
        if (req.url === '/redirect') {
            res.writeHead(302, { Location: '/' });
            res.end();
            return;
        }
        res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'x-shopid': '555000111',
            'x-shopify-stage': 'production',
            'set-cookie': 'shopify_secret_test=should_not_persist',
        });
        res.end(`<!doctype html><html><head>
          <script>window.Shopify={};Shopify.shop="mock.myshopify.com";</script>
          <script>function asyncLoad(){var urls=["https:\\/\\/cdn.shopify.com\\/s\\/files\\/1\\/fp.js","https:\\/\\/cdn.judge.me\\/loader.js","https:\\/\\/analytics.tiktok.com\\/i18n\\/pixel\\/events.js","https:\\/\\/ghost-app.example.net\\/old.js"];}</script>
        </head><body></body></html>`);
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
        const report = await scanShopifyStore(`http://127.0.0.1:${port}/redirect`, { allowLocalhostForTests: true });
        assert.equal(report.shopify.isShopify, true);
        assert.equal(report.fetch.redirectCount, 1);
        assert.equal(report.summary.totalAsyncLoadUrls, 4);
        assert.equal(report.summary.firstPartyFilteredCount, 1);
        assert.equal(report.summary.thirdPartyAtRiskCount, 3);
        assert.equal(report.summary.mappedCount, 2);
        assert.equal(report.summary.unmappedCount, 1);
        assert.equal(JSON.stringify(report).includes('should_not_persist'), false);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('CLI supports --help, --version, and rejects missing target cleanly', async () => {
    const helpRes = await execFileAsync(process.execPath, [CLI_FILE, '--help']);
    assert.equal(helpRes.stdout.includes('shopify-scripttag-audit'), true);
    assert.equal(helpRes.stdout.includes('2027-03-01'), true);
    assert.equal(helpRes.stdout.includes('56 mapped vendors'), true);

    const verRes = await execFileAsync(process.execPath, [CLI_FILE, '--version']);
    assert.match(verRes.stdout.trim(), /^\d+\.\d+\.\d+$/);

    await assert.rejects(
        () => execFileAsync(process.execPath, [CLI_FILE, 'http://127.0.0.1:1/']),
        (err) => err.code === 1 && err.stderr.includes('SSRF_BLOCKED'),
    );
});

test('Zero U+2014 em dashes across source, tests, docs, and manifest', async () => {
    const files = [
        'package.json',
        'LICENSE',
        'bin/cli.mjs',
        'lib/ssrf.mjs',
        'lib/scanner.mjs',
        'tests/scanner.test.mjs',
        'README.md',
    ];
    for (const rel of files) {
        const content = await fs.readFile(path.join(REPO_ROOT, rel), 'utf8');
        assert.equal(content.includes('\u2014'), false, `Found forbidden U+2014 em dash in ${rel}`);
    }
});
