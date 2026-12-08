/**
 * Minimal Zero-Dependency RFC 6890 / SSRF IP Guard for pqc-wire-probe
 *
 * Blocks loopback, RFC 1918 private networks, link-local / cloud metadata,
 * RFC 6890 protocol/documentation ranges (192.0.0.0/24, 192.0.2.0/24),
 * multicast, and private/mapped IPv6 ranges while permitting public IPv4 space
 * (including 192.0.66.0/24).
 */
import * as dns from 'node:dns';
export declare class SsrfBlockedError extends Error {
    readonly statusCode = 403;
    constructor(message: string);
}
export declare function isBlockedIpv4(ip: string): boolean;
export declare function isBlockedIp(rawIp: string): boolean;
/**
 * Socket-level DNS lookup hook blocking DNS rebinding onto loopback/private/metadata IPs
 * at connection establishment time.
 */
export declare function ssrfSafeLookup(hostname: string, options: dns.LookupOptions | ((err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void), callback?: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void): void;
