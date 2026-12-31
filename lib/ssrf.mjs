import dns from 'node:dns/promises';
import net from 'node:net';

const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa'];

function ipv4ToInt(ip) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return null;
    }
    return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

const BLOCKED_IPV4_CIDRS = [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
].map(([addr, prefix]) => {
    const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
    return { network: (ipv4ToInt(addr) & mask) >>> 0, mask };
});

function expandIpv6(ip) {
    const zoneIdx = ip.indexOf('%');
    const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;
    if (clean.includes('.')) {
        const lastColon = clean.lastIndexOf(':');
        const ipv4Part = clean.slice(lastColon + 1);
        const ipv4Int = ipv4ToInt(ipv4Part);
        if (ipv4Int === null) return null;
        const hi = ((ipv4Int >>> 16) & 0xffff).toString(16);
        const lo = (ipv4Int & 0xffff).toString(16);
        return expandIpv6(`${clean.slice(0, lastColon)}:${hi}:${lo}`);
    }
    const halves = clean.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
    const groups = [...left, ...Array(missing).fill('0'), ...right];
    if (groups.length !== 8) return null;
    const parsed = groups.map((g) => parseInt(g, 16));
    if (parsed.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
    return parsed;
}

export function isBlockedIp(rawIp) {
    if (!rawIp || typeof rawIp !== 'string') return true;
    const ip = rawIp.trim().replace(/^\[|\]$/g, '');
    const version = net.isIP(ip);
    if (version === 4) {
        const val = ipv4ToInt(ip);
        if (val === null) return true;
        return BLOCKED_IPV4_CIDRS.some(({ network, mask }) => ((val & mask) >>> 0) === network);
    }
    if (version === 6) {
        const groups = expandIpv6(ip);
        if (!groups) return true;
        const allZeroPrefix = groups.slice(0, 7).every((g) => g === 0);
        if (allZeroPrefix && (groups[7] === 0 || groups[7] === 1)) return true;
        if (
            groups[0] === 0 && groups[1] === 0 && groups[2] === 0 &&
            groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff
        ) {
            const a = (groups[6] >>> 8) & 0xff;
            const b = groups[6] & 0xff;
            const c = (groups[7] >>> 8) & 0xff;
            const d = groups[7] & 0xff;
            return isBlockedIp(`${a}.${b}.${c}.${d}`);
        }
        if ((groups[0] & 0xfe00) === 0xfc00) return true;
        if ((groups[0] & 0xffc0) === 0xfe80) return true;
        if ((groups[0] & 0xff00) === 0xff00) return true;
        return false;
    }
    return true;
}

export function isBlockedHostname(rawHost) {
    if (!rawHost || typeof rawHost !== 'string') return true;
    const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!host || host === 'localhost') return true;
    return BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

export function normalizeTarget(rawInput) {
    if (typeof rawInput !== 'string') {
        return { ok: false, blocked: false, error: 'Target must be a non-empty string.' };
    }
    const trimmed = rawInput.trim();
    if (!trimmed) {
        return { ok: false, blocked: false, error: 'Target must be a non-empty string.' };
    }
    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const candidate = hasScheme ? trimmed : `https://${trimmed}`;
    let parsed;
    try {
        parsed = new URL(candidate);
    } catch {
        return { ok: false, blocked: false, error: `Invalid URL or domain: ${trimmed}` };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { ok: false, blocked: true, error: `Blocked scheme: ${parsed.protocol}` };
    }
    if (parsed.username || parsed.password) {
        return { ok: false, blocked: true, error: 'Blocked target containing URL credentials.' };
    }
    const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!hostname) {
        return { ok: false, blocked: false, error: 'Missing hostname.' };
    }
    return {
        ok: true,
        url: parsed.href,
        protocol: parsed.protocol,
        hostname,
        port: parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80),
        origin: parsed.origin,
    };
}

export async function resolveAndValidateHost(hostname, options = {}) {
    const { lookupFn = dns.lookup, allowLocalhostForTests = false } = options;
    const cleanHost = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!cleanHost) {
        return { ok: false, blocked: true, error: 'Empty hostname.' };
    }

    if (!allowLocalhostForTests && isBlockedHostname(cleanHost)) {
        return { ok: false, blocked: true, error: `Blocked internal hostname: ${cleanHost}` };
    }

    const literalVersion = net.isIP(cleanHost);
    if (literalVersion > 0) {
        if (!allowLocalhostForTests && isBlockedIp(cleanHost)) {
            return { ok: false, blocked: true, error: `Blocked restricted IP address: ${cleanHost}` };
        }
        return { ok: true, address: cleanHost, family: literalVersion };
    }

    let records;
    try {
        records = await lookupFn(cleanHost, { all: true, verbatim: false });
    } catch (err) {
        if (lookupFn === dns.lookup && !allowLocalhostForTests) {
            const fallback = [];
            try {
                const v4 = await dns.resolve4(cleanHost);
                for (const address of v4) fallback.push({ address, family: 4 });
            } catch { /* ignore */ }
            try {
                const v6 = await dns.resolve6(cleanHost);
                for (const address of v6) fallback.push({ address, family: 6 });
            } catch { /* ignore */ }
            if (fallback.length > 0) {
                records = fallback;
            } else {
                return { ok: false, blocked: false, error: `DNS lookup failed for ${cleanHost}: ${err?.code || err?.message || 'unknown error'}` };
            }
        } else {
            return { ok: false, blocked: false, error: `DNS lookup failed for ${cleanHost}: ${err?.code || err?.message || 'unknown error'}` };
        }
    }
    if (!Array.isArray(records) || records.length === 0) {
        return { ok: false, blocked: false, error: `No DNS records found for ${cleanHost}.` };
    }

    for (const rec of records) {
        if (!allowLocalhostForTests && isBlockedIp(rec.address)) {
            return { ok: false, blocked: true, error: `Blocked restricted resolved IP for ${cleanHost}.` };
        }
    }

    const chosen = records.find((r) => r.family === 4) || records[0];
    return { ok: true, address: chosen.address, family: chosen.family || net.isIP(chosen.address) };
}
