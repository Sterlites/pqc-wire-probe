/**
 * Minimal Zero-Dependency RFC 6890 / SSRF IP Guard for pqc-wire-probe
 *
 * Blocks loopback, RFC 1918 private networks, link-local / cloud metadata,
 * RFC 6890 protocol/documentation ranges (192.0.0.0/24, 192.0.2.0/24),
 * multicast, and private/mapped IPv6 ranges while permitting public IPv4 space
 * (including 192.0.66.0/24).
 */
import * as dns from 'node:dns';
import net from 'node:net';
export class SsrfBlockedError extends Error {
    statusCode = 403;
    constructor(message) {
        super(message);
        this.name = 'SsrfBlockedError';
    }
}
const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    'metadata',
    '169.254.169.254',
]);
export function isBlockedIpv4(ip) {
    const parts = ip.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return true;
    }
    const [a, b, c] = parts;
    // 0.0.0.0/8 ("this" network)
    if (a === 0)
        return true;
    // 10.0.0.0/8 (RFC1918 private)
    if (a === 10)
        return true;
    // 100.64.0.0/10 (Carrier-grade NAT)
    if (a === 100 && b >= 64 && b <= 127)
        return true;
    // 127.0.0.0/8 (Loopback)
    if (a === 127)
        return true;
    // 169.254.0.0/16 (Link-local & cloud instance metadata)
    if (a === 169 && b === 254)
        return true;
    // 172.16.0.0/12 (RFC1918 private)
    if (a === 172 && b >= 16 && b <= 31)
        return true;
    // 192.0.0.0/24 (IETF Protocol Assignments) or 192.0.2.0/24 (TEST-NET-1) — never block public 192.0.x.0/24 (e.g. 192.0.66.0/24)
    if (a === 192 && b === 0 && (c === 0 || c === 2))
        return true;
    // 192.88.99.0/24 (6to4 relay anycast)
    if (a === 192 && b === 88 && c === 99)
        return true;
    // 192.168.0.0/16 (RFC1918 private)
    if (a === 192 && b === 168)
        return true;
    // 198.18.0.0/15 (Benchmarking)
    if (a === 198 && (b === 18 || b === 19))
        return true;
    // 198.51.100.0/24 (TEST-NET-2) & 203.0.113.0/24 (TEST-NET-3)
    if (a === 198 && b === 51 && c === 100)
        return true;
    if (a === 203 && b === 0 && c === 113)
        return true;
    // 224.0.0.0/4+ (Multicast & Reserved)
    if (a >= 224)
        return true;
    return false;
}
export function isBlockedIp(rawIp) {
    const cleanIp = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
    const version = net.isIP(cleanIp);
    if (version === 4) {
        return isBlockedIpv4(cleanIp);
    }
    if (version === 6) {
        if (cleanIp === '::' || cleanIp === '::1')
            return true;
        // IPv4-mapped IPv6 addresses (dotted "::ffff:127.0.0.1", WHATWG hex "::ffff:7f00:1", or expanded "0:0:0:0:0:ffff:...")
        const mappedPrefix = cleanIp.startsWith('::ffff:')
            ? '::ffff:'
            : cleanIp.startsWith('0:0:0:0:0:ffff:')
                ? '0:0:0:0:0:ffff:'
                : null;
        if (mappedPrefix) {
            const mapped = cleanIp.slice(mappedPrefix.length);
            if (net.isIPv4(mapped))
                return isBlockedIpv4(mapped);
            const hexGroups = mapped.split(':');
            if (hexGroups.length === 2) {
                const hi = parseInt(hexGroups[0], 16);
                const lo = parseInt(hexGroups[1], 16);
                if (!Number.isNaN(hi) && !Number.isNaN(lo) && hi >= 0 && hi <= 0xffff && lo >= 0 && lo <= 0xffff) {
                    const decodedIpv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
                    return isBlockedIpv4(decodedIpv4);
                }
            }
            return true;
        }
        // NAT64 IPv4-embedded prefix (64:ff9b::/96 & 64:ff9b:1::/48) & 6to4 (2002::/16) — fail closed
        if (cleanIp.startsWith('64:ff9b:') || cleanIp.startsWith('2002:')) {
            return true;
        }
        // Discard-only (100::/64) and documentation (2001:db8::/32)
        if (cleanIp.startsWith('100::') || cleanIp.startsWith('2001:db8:')) {
            return true;
        }
        // Unique local addresses (fc00::/7)
        if (/^f[cd][0-9a-f]{2}:/.test(cleanIp) || cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) {
            return true;
        }
        // Link-local (fe80::/10)
        if (/^fe[89ab][0-9a-f]:/.test(cleanIp))
            return true;
        // Multicast (ff00::/8)
        if (cleanIp.startsWith('ff'))
            return true;
        return false;
    }
    return false;
}
/**
 * Socket-level DNS lookup hook blocking DNS rebinding onto loopback/private/metadata IPs
 * at connection establishment time.
 */
export function ssrfSafeLookup(hostname, options, callback) {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? {} : (options || {});
    const cleanHost = (hostname || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
    if (!cleanHost ||
        BLOCKED_HOSTNAMES.has(cleanHost) ||
        cleanHost.endsWith('.localhost') ||
        cleanHost.endsWith('.local') ||
        cleanHost.endsWith('.internal') ||
        cleanHost.endsWith('.arpa')) {
        cb(new SsrfBlockedError(`Target hostname '${cleanHost || hostname}' is blocked by SSRF policy`), '');
        return;
    }
    const ipVersion = net.isIP(cleanHost);
    if (ipVersion !== 0) {
        if (isBlockedIp(cleanHost)) {
            cb(new SsrfBlockedError(`Target IP '${cleanHost}' belongs to a restricted network range`), '');
            return;
        }
        if (opts.all) {
            cb(null, [{ address: cleanHost, family: ipVersion }]);
        }
        else {
            cb(null, cleanHost, ipVersion);
        }
        return;
    }
    dns.lookup(cleanHost, { ...opts, verbatim: true }, (err, address, family) => {
        if (err) {
            cb(err, address, family);
            return;
        }
        if (Array.isArray(address)) {
            for (const entry of address) {
                if (isBlockedIp(entry.address)) {
                    cb(new SsrfBlockedError(`Resolved IP '${entry.address}' for '${cleanHost}' is restricted`), []);
                    return;
                }
            }
            cb(null, address);
            return;
        }
        if (typeof address === 'string' && isBlockedIp(address)) {
            cb(new SsrfBlockedError(`Resolved IP '${address}' for '${cleanHost}' is restricted`), '');
            return;
        }
        cb(null, address, family);
    });
}
