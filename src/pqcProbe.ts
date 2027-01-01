/**
 * Post-Quantum Cryptography (PQC) & EO 14412 Crypto-Agility Probe
 *
 * Pure-Node RFC 8446 TLS 1.3 named-group wire probe supporting dual execution profiles:
 *   - mode: 'live'  (default, fast parallel <= 1,400ms budget for interactive endpoints)
 *   - mode: 'deep'  (batch observatory CLI: adds classical latency-delta benchmarking & TLS 1.0/1.1 checks)
 *
 * Detects:
 *   - Standardized NIST FIPS 203 hybrid & pure ML-KEM groups (0x11ec, 0x11eb, 0x11ed, 0x0200-0x0202)
 *   - Deprecated/stale pre-standard drafts (0x6399 X25519Kyber768Draft00, 0xfe31)
 *   - Genuine RFC 8446 HelloRetryRequest (HRR) via Chrome-aligned dual key_share ClientHello
 *   - Middlebox / TCP fragmentation intolerance (>1,460-byte PQC ClientHello failure with classical fallback)
 *   - TLS 1.2 cipher Forward Secrecy posture (ecdhe_pfs vs. rsa_no_pfs) and legacy TLS 1.0/1.1 acceptance
 *   - Confidentiality (Key Exchange / HNDL) vs. Authentication (WebPKI Certificate Signatures) split
 *   - Edge/CDN vs. Origin TLS termination attribution (zero extra network calls)
 *   - Deterministic, auditable scoreBreakdown array
 */

import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import dns from 'node:dns';
import { ssrfSafeLookup, SsrfBlockedError } from './ipGuard.js';

export type PqcStatus =
  | 'quantum_safe_transport'
  | 'hybrid_transition'
  | 'classical_only'
  | 'legacy_critical'
  | 'probe_inconclusive';

export type HndlRiskLevel = 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL' | 'UNKNOWN';

export type PqcComplianceTier = 'fips_203' | 'draft_kyber' | 'classical_only' | 'unknown';

export type Tls12PfsPosture = 'ecdhe_pfs' | 'rsa_no_pfs' | 'disabled' | 'unknown';

export type TerminationLayer = 'edge_cdn' | 'origin' | 'unknown';

export type PqcProbeMode = 'live' | 'deep';

export interface PqcScoreBreakdownItem {
  factor: string;
  delta: number;
  detail: string;
}

export interface PqcAttributionHints {
  cdnProvider?: string | null;
  hostingProvider?: string | null;
  headers?: Record<string, string | number | string[] | null | undefined> | null;
  serverTech?: string[] | null;
  issuer?: string | null;
}

export interface PqcRemediationPatch {
  provider: 'nginx' | 'cloudflare' | 'aws' | 'caddy';
  label: string;
  description: string;
  snippet: string;
}

export interface PqcRedirectTargetSummary {
  host: string;
  pqcScore: number | null;
  grade: string;
  negotiatedProtocol: string;
  negotiatedGroup: string | null;
  negotiatedGroupCode: string | null;
  complianceTier: PqcComplianceTier;
  terminationLayer?: string;
  terminationProvider?: string | null;
  apexSplitGap: boolean; // true when one side of the root<->www/redirect pair supports FIPS 203 and the other does not
  relationship?: 'redirect_target' | 'root_domain';
}

export interface PqcReadinessResult {
  host: string;
  probedAt: string;
  probeDurationMs: number;
  probeMode?: PqcProbeMode;
  status: PqcStatus;
  statusLabel: string;
  pqcScore: number | null;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' | 'N/A';
  hndlRisk: HndlRiskLevel;
  complianceTier?: PqcComplianceTier;
  probeInconclusive?: boolean;
  scoreUnavailableReason?: 'certificate_unavailable' | 'tls12_unavailable';
  probeError?: string | null;
  negotiatedProtocol?: 'TLSv1.3' | 'TLSv1.2' | null;
  tls13Supported: boolean;
  tls12FallbackAllowed: boolean | null;
  tls12Cipher?: string | null;
  tls12PfsPosture?: Tls12PfsPosture;
  tls10Supported?: boolean | null;
  tls11Supported?: boolean | null;
  negotiatedGroup: string | null;
  negotiatedGroupCode: string | null;
  pqcKeyExchangeSupported: boolean;
  nistStandard: string | null;
  hrrDetected?: boolean;
  hrrRequestedGroup?: string | null;
  middleboxIntolerance?: boolean;
  middleboxFailureReason?: string | null;
  wireFallbackUsed?: boolean;
  pqcHandshakeMs?: number | null;
  classicalHandshakeMs?: number | null;
  handshakeLatencyDeltaMs?: number | null;
  terminationLayer?: TerminationLayer;
  terminationProvider?: string | null;
  keyExchangeVsAuth?: {
    keyExchangeStatus: 'fips_203_protected' | 'draft_pqc' | 'classical_vulnerable' | 'unknown';
    keyExchangeDetail: string;
    authStatus: 'classical_webpki' | 'unknown';
    authDetail: string;
  };
  scoreBreakdown?: PqcScoreBreakdownItem[];
  certificate: {
    valid: boolean | null;
    protocol: string | null;
    cipher: string | null;
    issuer: string | null;
    keyAlgorithm: string | null;
    keyBits: number | null;
    signatureAlgorithm?: string | null;
    validTo?: string | null;
    daysRemaining: number | null;
    quantumSignatureNote: string;
  };
  executiveVerdict: {
    headline: string;
    hndlExposure: string;
    regulatoryAlignment: string;
    recommendedAction: string;
  };
  remediationPatches: PqcRemediationPatch[];
  redirectTargetPqc?: PqcRedirectTargetSummary;
  requestedHost?: string;
  requestedHostUnreachable?: boolean;
  primaryFallbackReason?: string;
}

export const HRR_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
  'hex'
);

export interface NamedGroupMeta {
  name: string;
  pqc: boolean;
  standard: string | null;
  complianceTier: PqcComplianceTier;
  hybridDraft?: boolean;
}

export const NAMED_GROUPS: Record<number, NamedGroupMeta> = {
  // Standardized NIST FIPS 203 Hybrid Groups (IANA TLS Supported Groups)
  0x11ec: {
    name: 'X25519MLKEM768',
    pqc: true,
    standard: 'NIST FIPS 203 (ML-KEM-768 + X25519)',
    complianceTier: 'fips_203',
  },
  0x11eb: {
    name: 'SecP256r1MLKEM768',
    pqc: true,
    standard: 'NIST FIPS 203 (ML-KEM-768 + P-256)',
    complianceTier: 'fips_203',
  },
  0x11ed: {
    name: 'SecP384r1MLKEM1024',
    pqc: true,
    standard: 'NIST FIPS 203 (ML-KEM-1024 + P-384)',
    complianceTier: 'fips_203',
  },
  // Pure ML-KEM Groups (IANA TLS Supported Groups 0x0200-0x0202)
  0x0200: {
    name: 'MLKEM512',
    pqc: true,
    standard: 'NIST FIPS 203 (Pure ML-KEM-512)',
    complianceTier: 'fips_203',
  },
  0x0201: {
    name: 'MLKEM768',
    pqc: true,
    standard: 'NIST FIPS 203 (Pure ML-KEM-768)',
    complianceTier: 'fips_203',
  },
  0x0202: {
    name: 'MLKEM1024',
    pqc: true,
    standard: 'NIST FIPS 203 (Pure ML-KEM-1024)',
    complianceTier: 'fips_203',
  },
  // Deprecated / Pre-Standard Draft Kyber Groups
  0x6399: {
    name: 'X25519Kyber768Draft00',
    pqc: true,
    standard: 'IETF Draft Kyber768 (Pre-FIPS 203 — Deprecated)',
    complianceTier: 'draft_kyber',
    hybridDraft: true,
  },
  0xfe31: {
    name: 'SecP256r1Kyber768Draft00',
    pqc: true,
    standard: 'IETF Draft Kyber768 P-256 (Pre-FIPS 203 — Deprecated)',
    complianceTier: 'draft_kyber',
    hybridDraft: true,
  },
  // Classical ECDHE Groups
  0x001d: { name: 'x25519', pqc: false, standard: null, complianceTier: 'classical_only' },
  0x0017: { name: 'secp256r1', pqc: false, standard: null, complianceTier: 'classical_only' },
  0x0018: { name: 'secp384r1', pqc: false, standard: null, complianceTier: 'classical_only' },
  0x0019: { name: 'secp521r1', pqc: false, standard: null, complianceTier: 'classical_only' },
  0x001e: { name: 'x448', pqc: false, standard: null, complianceTier: 'classical_only' },
};

const OFFERED_PQC_GROUPS = [
  0x11ec, // X25519MLKEM768
  0x11eb, // SecP256r1MLKEM768
  0x11ed, // SecP384r1MLKEM1024
  0x0201, // MLKEM768
  0x0202, // MLKEM1024
  0x0200, // MLKEM512
  0x6399, // X25519Kyber768Draft00 (stale draft detection)
  0x001d, // x25519
  0x0017, // secp256r1
  0x0018, // secp384r1
];

const OFFERED_CLASSICAL_GROUPS = [0x001d, 0x0017, 0x0018];

/**
 * Generates a syntactically valid FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes):
 * 768 12-bit polynomial coefficients strictly < q (3329) packed into 1,152 bytes + 32-byte rho seed.
 * Strict TLS 1.3 FIPS 203 implementations (OpenSSL 3.5+, BoringSSL, Go 1.24+) validate that
 * every 12-bit coefficient is in [0, 3328] before encapsulating.
 */
function buildValidMlKem768EncapKey(): Buffer {
  const buf = Buffer.alloc(1184);
  const rand = crypto.randomBytes(768 * 2 + 32);
  let outPos = 0;
  for (let i = 0; i < 768; i += 2) {
    const c0 = rand.readUInt16LE(i * 2) % 3329;
    const c1 = rand.readUInt16LE((i + 1) * 2) % 3329;
    buf[outPos++] = c0 & 0xff;
    buf[outPos++] = ((c0 >> 8) & 0x0f) | ((c1 & 0x0f) << 4);
    buf[outPos++] = (c1 >> 4) & 0xff;
  }
  rand.copy(buf, 1152, 768 * 2, 768 * 2 + 32);
  return buf;
}

/**
 * Generates a real 32-byte X25519 public key for the TLS 1.3 key_share extension.
 */
function buildX25519PublicKey(): Buffer {
  try {
    const { publicKey } = crypto.generateKeyPairSync('x25519');
    const der = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
    return der.subarray(der.length - 32);
  } catch {
    return crypto.randomBytes(32);
  }
}

/**
 * IPv4-first SSRF-safe DNS lookup for serverless environments (e.g., AWS Lambda / Vercel)
 * where outbound IPv6 is unavailable and verbatim AAAA-first lookups fail with ENETUNREACH.
 * Falls back to IPv6 only when no IPv4 A record exists (never bypassing SSRF blocks).
 */
export function pqcIpv4FirstLookup(
  hostname: string,
  options:
    | dns.LookupOptions
    | ((err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void),
  callback?: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
): void {
  const cb = typeof options === 'function' ? options : callback!;
  const opts: dns.LookupOptions = typeof options === 'function' ? {} : options || {};

  ssrfSafeLookup(hostname, { ...opts, family: 4 }, (err4, addr4, fam4) => {
    if (!err4 && addr4 && (!Array.isArray(addr4) || addr4.length > 0)) {
      cb(null, addr4, fam4);
      return;
    }
    if (err4 instanceof SsrfBlockedError) {
      cb(err4, '' as unknown as string, 4);
      return;
    }
    // Only fall back to IPv6 when no IPv4 A record is available
    ssrfSafeLookup(hostname, { ...opts, family: 6 }, (err6, addr6, fam6) => {
      if (!err6 && addr6 && (!Array.isArray(addr6) || addr6.length > 0)) {
        cb(null, addr6, fam6);
        return;
      }
      cb(err4 || err6, '' as unknown as string, 4);
    });
  });
}

export type ClientHelloKeyShareMode = 'pqc_and_x25519' | 'classical_only' | 'none';

/**
 * Builds an RFC 8446 TLS 1.3 ClientHello.
 * - 'pqc_and_x25519' (default): Chrome-aligned ClientHello carrying both an X25519MLKEM768 (1,216 B)
 *   key share and an X25519 (32 B) key share so both PQC and classical servers complete in 1-RTT
 *   without artificial HelloRetryRequests, while exercising >1,460-byte multi-segment TCP framing.
 * - 'classical_only': Compact (~250 B) classical-only ClientHello carrying only X25519 key share
 *   used for middlebox intolerance verification and classical latency benchmarking.
 * - 'none': Empty key_share list (RFC 8446 HRR trigger).
 */
export function buildTls13PqcClientHello(
  hostname: string,
  groups: number[] = OFFERED_PQC_GROUPS,
  keyShareMode: ClientHelloKeyShareMode = 'pqc_and_x25519'
): Buffer {
  const random = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(32);
  const cipherSuites = Buffer.from([0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
  const compMethods = Buffer.from([0x01, 0x00]);

  const extensions: Buffer[] = [];
  const pushExt = (type: number, body: Buffer) => {
    const hdr = Buffer.alloc(4);
    hdr.writeUInt16BE(type, 0);
    hdr.writeUInt16BE(body.length, 2);
    extensions.push(hdr, body);
  };

  // SNI (0x0000)
  const hostBuf = Buffer.from(hostname, 'ascii');
  const sniBody = Buffer.alloc(5 + hostBuf.length);
  sniBody.writeUInt16BE(3 + hostBuf.length, 0);
  sniBody.writeUInt8(0x00, 2);
  sniBody.writeUInt16BE(hostBuf.length, 3);
  hostBuf.copy(sniBody, 5);
  pushExt(0x0000, sniBody);

  // ALPN (0x0010): h2, http/1.1 (prevents strict CDN/HTTP2 frontends from rejecting raw ClientHello)
  pushExt(
    0x0010,
    Buffer.from([
      0x00, 0x0c,
      0x02, 0x68, 0x32,
      0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31,
    ])
  );

  // supported_versions (0x002b): TLS 1.3 (0x0304)
  pushExt(0x002b, Buffer.from([0x02, 0x03, 0x04]));

  // supported_groups (0x000a)
  const grpBuf = Buffer.alloc(2 + groups.length * 2);
  grpBuf.writeUInt16BE(groups.length * 2, 0);
  groups.forEach((g, i) => grpBuf.writeUInt16BE(g, 2 + i * 2));
  pushExt(0x000a, grpBuf);

  // signature_algorithms (0x000d) — includes FIPS ECDSA P-256/P-384/P-521, RSA-PSS, and RSA-PKCS1
  pushExt(
    0x000d,
    Buffer.from([
      0x00, 0x12,
      0x04, 0x03, 0x05, 0x03, 0x06, 0x03,
      0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
      0x04, 0x01, 0x05, 0x01, 0x06, 0x01,
    ])
  );

  // key_share (0x0033)
  const keyShareEntries: Buffer[] = [];
  const pushKeyShare = (groupId: number, keyData: Buffer) => {
    const entryHdr = Buffer.alloc(4);
    entryHdr.writeUInt16BE(groupId, 0);
    entryHdr.writeUInt16BE(keyData.length, 2);
    keyShareEntries.push(entryHdr, keyData);
  };

  if (keyShareMode === 'pqc_and_x25519') {
    const x25519Pub = buildX25519PublicKey();
    const mlkemPub = buildValidMlKem768EncapKey();
    // IETF draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 key_exchange = ML-KEM-768 ek (1184 B) || X25519 pub (32 B)
    pushKeyShare(0x11ec, Buffer.concat([mlkemPub, x25519Pub]));
    pushKeyShare(0x001d, x25519Pub);
  } else if (keyShareMode === 'classical_only') {
    pushKeyShare(0x001d, buildX25519PublicKey());
  }

  const ksEntriesBuf = Buffer.concat(keyShareEntries);
  const ksBody = Buffer.alloc(2 + ksEntriesBuf.length);
  ksBody.writeUInt16BE(ksEntriesBuf.length, 0);
  ksEntriesBuf.copy(ksBody, 2);
  pushExt(0x0033, ksBody);

  // RFC 7685 padding extension (0x0015): align Chrome-like PQC ClientHello > 1,460 B MSS
  // so multi-segment TCP fragmentation middlebox intolerance is genuinely exercised.
  if (keyShareMode === 'pqc_and_x25519') {
    const preLen = 5 + 4 + 2 + 32 + 1 + sessionId.length + 2 + cipherSuites.length + compMethods.length + 2 +
      extensions.reduce((s, b) => s + b.length, 0);
    const targetLen = 1536;
    if (preLen + 4 < targetLen) {
      const padBytes = targetLen - preLen - 4;
      pushExt(0x0015, Buffer.alloc(padBytes, 0x00));
    }
  }

  const extBuf = Buffer.concat(extensions);
  const chBody = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    Buffer.from([0x00, cipherSuites.length]),
    cipherSuites,
    compMethods,
    Buffer.from([(extBuf.length >> 8) & 0xff, extBuf.length & 0xff]),
    extBuf,
  ]);

  const hsHdr = Buffer.alloc(4);
  hsHdr.writeUInt8(0x01, 0);
  hsHdr.writeUInt8((chBody.length >> 16) & 0xff, 1);
  hsHdr.writeUInt16BE(chBody.length & 0xffff, 2);
  const hsMsg = Buffer.concat([hsHdr, chBody]);

  const recHdr = Buffer.alloc(5);
  recHdr.writeUInt8(0x16, 0);
  recHdr.writeUInt16BE(0x0301, 1);
  recHdr.writeUInt16BE(hsMsg.length, 3);
  return Buffer.concat([recHdr, hsMsg]);
}

export interface WireGroupProbe {
  tls13Supported: boolean;
  negotiatedProtocol?: 'TLSv1.3' | 'TLSv1.2' | null;
  selectedGroup: number | null;
  selectedCipherSuite?: number | null;
  isHrr: boolean;
  reachable: boolean;
  tlsAlertCode?: number | null;
  handshakeMs?: number | null;
  errorReason?: string;
}

export function parseServerHelloGroup(buf: Buffer): WireGroupProbe | null {
  if (buf.length < 5) return null;
  if (buf[0] === 0x15) {
    // TLS Alert record: [0x15, ver_hi, ver_lo, len_hi, len_lo, level, description]
    const alertDesc = buf.length >= 7 ? buf[6] : null;
    return {
      tls13Supported: false,
      selectedGroup: null,
      isHrr: false,
      reachable: true,
      tlsAlertCode: alertDesc,
      errorReason: alertDesc !== null ? `tls_alert_${alertDesc}` : 'tls_alert',
    };
  }
  if (buf[0] !== 0x16) {
    return { tls13Supported: false, selectedGroup: null, isHrr: false, reachable: true, errorReason: 'non_tls_response' };
  }
  const recLen = buf.readUInt16BE(3);
  if (buf.length < 5 + recLen) return null;

  const hsType = buf[5];
  if (hsType !== 0x02) {
    return { tls13Supported: false, selectedGroup: null, isHrr: false, reachable: true };
  }
  const serverVersion = buf.length >= 11 ? buf.readUInt16BE(9) : 0;
  const isHrr = buf.subarray(11, 43).equals(HRR_RANDOM);
  let pos = 43;
  if (pos >= 5 + recLen) {
    return {
      tls13Supported: false,
      negotiatedProtocol: serverVersion === 0x0303 ? 'TLSv1.2' : null,
      selectedGroup: null,
      isHrr,
      reachable: true,
    };
  }
  pos += 1 + buf[pos];
  const selectedCipherSuite = pos + 2 <= 5 + recLen ? buf.readUInt16BE(pos) : null;
  pos += 3;
  if (pos + 2 > 5 + recLen) {
    return {
      tls13Supported: false,
      negotiatedProtocol: serverVersion === 0x0303 ? 'TLSv1.2' : null,
      selectedGroup: null,
      selectedCipherSuite,
      isHrr,
      reachable: true,
    };
  }

  const extLen = buf.readUInt16BE(pos);
  pos += 2;
  const extEnd = Math.min(pos + extLen, 5 + recLen);

  let tls13Supported = false;
  let selectedGroup: number | null = null;
  while (pos + 4 <= extEnd) {
    const et = buf.readUInt16BE(pos);
    const el = buf.readUInt16BE(pos + 2);
    pos += 4;
    if (et === 0x002b && el >= 2 && buf.readUInt16BE(pos) === 0x0304) {
      tls13Supported = true;
    }
    if (et === 0x0033 && el >= 2) {
      selectedGroup = buf.readUInt16BE(pos);
    }
    pos += el;
  }

  const negotiatedProtocol: 'TLSv1.3' | 'TLSv1.2' | null = tls13Supported
    ? 'TLSv1.3'
    : serverVersion === 0x0303
      ? 'TLSv1.2'
      : null;

  return { tls13Supported, negotiatedProtocol, selectedGroup, selectedCipherSuite, isHrr, reachable: true };
}

function probeWireGroupSingle(
  host: string,
  timeoutMs: number,
  groups: number[],
  keyShareMode: ClientHelloKeyShareMode,
  port: number = 443
): Promise<WireGroupProbe> {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    let settled = false;
    let sock: net.Socket | null = null;
    const finish = (val: WireGroupProbe) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock?.destroy();
      } catch {
        // ignore
      }
      resolve({ ...val, handshakeMs: Date.now() - startedAt });
    };

    const timer = setTimeout(
      () =>
        finish({
          tls13Supported: false,
          selectedGroup: null,
          isHrr: false,
          reachable: false,
          errorReason: 'wire_probe_timeout',
        }),
      timeoutMs
    );

    try {
      sock = net.connect({ host, port, lookup: pqcIpv4FirstLookup }, () => {
        try {
          sock?.write(buildTls13PqcClientHello(host, groups, keyShareMode));
        } catch (writeErr: any) {
          finish({
            tls13Supported: false,
            selectedGroup: null,
            isHrr: false,
            reachable: false,
            errorReason: writeErr?.code || 'wire_write_error',
          });
        }
      });

      let acc = Buffer.alloc(0);
      sock.on('data', (chunk) => {
        acc = Buffer.concat([acc, chunk]);
        const parsed = parseServerHelloGroup(acc);
        if (parsed) finish(parsed);
        else if (acc.length > 16384)
          finish({
            tls13Supported: false,
            selectedGroup: null,
            isHrr: false,
            reachable: true,
            errorReason: 'oversized_server_hello',
          });
      });
      sock.on('error', (err: any) =>
        finish({
          tls13Supported: false,
          selectedGroup: null,
          isHrr: false,
          reachable: false,
          errorReason: err?.code || err?.message || 'socket_error',
        })
      );
      sock.on('end', () =>
        finish({
          tls13Supported: false,
          selectedGroup: null,
          isHrr: false,
          reachable: false,
          errorReason: 'socket_closed_before_server_hello',
        })
      );
      sock.setTimeout(timeoutMs, () =>
        finish({
          tls13Supported: false,
          selectedGroup: null,
          isHrr: false,
          reachable: false,
          errorReason: 'socket_timeout',
        })
      );
    } catch (err: any) {
      finish({
        tls13Supported: false,
        selectedGroup: null,
        isHrr: false,
        reachable: false,
        errorReason: err?.code || err?.message || 'connect_exception',
      });
    }
  });
}

export interface WireProbeWithFallbackResult {
  wireProbe: WireGroupProbe;
  middleboxIntolerance: boolean;
  middleboxFailureReason: string | null;
  pqcHandshakeMs: number | null;
  classicalHandshakeMs: number | null;
}

/**
 * Evaluates a PQC wire probe result and determines whether a classical-only fallback probe
 * indicates middlebox / TCP fragmentation intolerance. Exported for deterministic unit testing.
 */
export function shouldRetryClassicalAfterPqcFailure(pqcAttempt: WireGroupProbe): boolean {
  if (pqcAttempt.tls13Supported) return false;
  if (pqcAttempt.negotiatedProtocol === 'TLSv1.2') return false;
  return (
    !pqcAttempt.reachable ||
    (pqcAttempt.tlsAlertCode !== undefined && pqcAttempt.tlsAlertCode !== null) ||
    Boolean(pqcAttempt.errorReason)
  );
}

export function evaluateMiddleboxIntolerance(
  pqcAttempt: WireGroupProbe,
  classicalFallback: WireGroupProbe | null
): WireProbeWithFallbackResult {
  const pqcFailed = shouldRetryClassicalAfterPqcFailure(pqcAttempt);

  if (pqcFailed && classicalFallback && classicalFallback.reachable && classicalFallback.tls13Supported) {
    return {
      wireProbe: classicalFallback,
      middleboxIntolerance: true,
      middleboxFailureReason: pqcAttempt.errorReason || 'pqc_clienthello_rejected',
      pqcHandshakeMs: pqcAttempt.handshakeMs ?? null,
      classicalHandshakeMs: classicalFallback.handshakeMs ?? null,
    };
  }

  if (pqcFailed && classicalFallback && classicalFallback.reachable && classicalFallback.negotiatedProtocol === 'TLSv1.2') {
    return {
      wireProbe: classicalFallback,
      middleboxIntolerance: false,
      middleboxFailureReason: null,
      pqcHandshakeMs: pqcAttempt.handshakeMs ?? null,
      classicalHandshakeMs: classicalFallback.handshakeMs ?? null,
    };
  }

  return {
    wireProbe: pqcAttempt,
    middleboxIntolerance: false,
    middleboxFailureReason: null,
    pqcHandshakeMs: pqcAttempt.handshakeMs ?? null,
    classicalHandshakeMs: classicalFallback?.handshakeMs ?? null,
  };
}

export interface LiveSubProbeBudgets {
  wireAttempt1Ms: number;
  wireRetryCapMs: number;
  wireRetryMarginMs: number;
  certTimeoutMs: number;
  tls12TimeoutMs: number;
  lastResortMarginMs: number;
}

/**
 * Computes strictly bounded live-mode sub-probe timeouts so Promise.all always settles
 * inside timeoutMs with clean headroom before any outer withTimeout guard fires.
 */
export function computeLiveSubProbeBudgets(timeoutMs: number): LiveSubProbeBudgets {
  const safeTimeout = Math.max(600, Math.floor(timeoutMs));
  return {
    wireAttempt1Ms: Math.max(450, Math.floor(safeTimeout * 0.50)),
    wireRetryCapMs: 450,
    wireRetryMarginMs: 80,
    certTimeoutMs: Math.floor(safeTimeout * 0.80),
    tls12TimeoutMs: Math.floor(safeTimeout * 0.76),
    lastResortMarginMs: 60,
  };
}

/**
 * Determines whether a PQC probe had zero reachability proof across all three probes
 * (raw TLS 1.3 wire probe, native cert handshake, and TLS 1.2 fallback probe).
 */
export function isProbeResultInconclusive(
  wireReachable: boolean,
  certReachable: boolean,
  tls12Allowed: boolean | null
): boolean {
  return !wireReachable && !certReachable && tls12Allowed !== true;
}

async function probeWirePqcWithMiddleboxCheck(
  host: string,
  timeoutMs: number,
  mode: PqcProbeMode,
  port: number = 443
): Promise<WireProbeWithFallbackResult> {
  const startedAt = Date.now();
  const liveBudgets = computeLiveSubProbeBudgets(timeoutMs);
  const primaryBudget = mode === 'live' ? liveBudgets.wireAttempt1Ms : Math.max(timeoutMs, 4500);
  const pqcAttempt = await probeWireGroupSingle(host, primaryBudget, OFFERED_PQC_GROUPS, 'pqc_and_x25519', port);

  const pqcFailed = shouldRetryClassicalAfterPqcFailure(pqcAttempt);

  if (pqcFailed) {
    const elapsed = Date.now() - startedAt;
    const retryBudget =
      mode === 'deep'
        ? Math.max(3500, Math.min(timeoutMs, 4500))
        : Math.min(Math.max(0, timeoutMs - elapsed - liveBudgets.wireRetryMarginMs), liveBudgets.wireRetryCapMs);

    if (retryBudget >= 200) {
      const classicalFallback = await probeWireGroupSingle(
        host,
        retryBudget,
        OFFERED_CLASSICAL_GROUPS,
        'classical_only',
        port
      );
      return evaluateMiddleboxIntolerance(pqcAttempt, classicalFallback);
    }
  }

  if (mode === 'deep' && pqcAttempt.reachable && pqcAttempt.tls13Supported) {
    const classicalBench = await probeWireGroupSingle(
      host,
      Math.max(3000, Math.min(timeoutMs, 4500)),
      OFFERED_CLASSICAL_GROUPS,
      'classical_only',
      port
    );
    return {
      wireProbe: pqcAttempt,
      middleboxIntolerance: false,
      middleboxFailureReason: null,
      pqcHandshakeMs: pqcAttempt.handshakeMs ?? null,
      classicalHandshakeMs: classicalBench.reachable ? (classicalBench.handshakeMs ?? null) : null,
    };
  }

  return evaluateMiddleboxIntolerance(pqcAttempt, null);
}

interface CertCryptoDetails {
  valid: boolean | null;
  protocol: string | null;
  cipher: string | null;
  issuer: string | null;
  keyAlgorithm: string | null;
  keyBits: number | null;
  signatureAlgorithm: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  reachable: boolean;
  errorReason?: string;
}

function extractCertSignatureAlgorithm(cert: any, keyAlgorithm: string | null): string | null {
  try {
    if (cert?.raw && Buffer.isBuffer(cert.raw)) {
      const x509 = new crypto.X509Certificate(cert.raw);
      // Node's X509Certificate doesn't expose sigAlg directly on all versions, check publicKey + fallback
      const pkType = x509.publicKey?.asymmetricKeyType;
      if (pkType === 'ec') return 'ECDSA-SHA256/384 (Classical WebPKI)';
      if (pkType === 'rsa') return 'RSA-SHA256 (Classical WebPKI)';
      if (pkType === 'ed25519' || pkType === 'ed448') return `${pkType.toUpperCase()} (Classical WebPKI)`;
    }
  } catch {
    // ignore and fall back to keyAlgorithm inference
  }
  if (!keyAlgorithm) return null;
  if (/ECDSA/i.test(keyAlgorithm)) return 'ECDSA (Classical WebPKI)';
  if (/RSA/i.test(keyAlgorithm)) return 'RSA-SHA256 (Classical WebPKI)';
  return `${keyAlgorithm} (Classical WebPKI)`;
}

const TRANSIENT_PROBE_ERRORS = new Set([
  'cert_probe_timeout', 'tls_socket_timeout', 'ETIMEDOUT', 'ECONNRESET', 'ECONNABORTED', 'EPIPE', 'EAI_AGAIN',
]);

function probeCertCryptoDetails(host: string, timeoutMs: number, port: number = 443): Promise<CertCryptoDetails> {
  const makeEmpty = (errorReason?: string): CertCryptoDetails => ({
    valid: null,
    protocol: null,
    cipher: null,
    issuer: null,
    keyAlgorithm: null,
    keyBits: null,
    signatureAlgorithm: null,
    validTo: null,
    daysRemaining: null,
    reachable: false,
    errorReason,
  });

  return new Promise((resolve) => {
    let settled = false;
    let socket: tls.TLSSocket | null = null;
    const finish = (val: CertCryptoDetails) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve(val);
    };

    const timer = setTimeout(() => finish(makeEmpty('cert_probe_timeout')), timeoutMs);

    try {
      socket = tls.connect(
        {
          host,
          port,
          servername: host,
          lookup: pqcIpv4FirstLookup,
          rejectUnauthorized: false,
        },
        () => {
          try {
            const cert = socket?.getPeerCertificate(true);
            const protocol = socket?.getProtocol() || null;
            const cipherInfo = socket?.getCipher();
            const cipher = cipherInfo ? cipherInfo.name : null;
            const authorized = Boolean(socket?.authorized);
            const validToDate = cert?.valid_to ? new Date(cert.valid_to) : null;
            const validTo =
              validToDate && !Number.isNaN(validToDate.getTime()) ? validToDate.toISOString() : null;
            const daysRemaining =
              validToDate && !Number.isNaN(validToDate.getTime())
                ? Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
                : null;
            const isExpired = daysRemaining !== null && daysRemaining < 0;
            const issuer = cert?.issuer?.O
              ? String(cert.issuer.O)
              : cert?.issuer?.CN
                ? String(cert.issuer.CN)
                : null;

            const asn1Curve = (cert as any)?.asn1Curve as string | undefined;
            const bits = typeof (cert as any)?.bits === 'number' ? (cert as any).bits : null;
            let keyAlgorithm: string | null = null;
            if (asn1Curve) {
              keyAlgorithm = `ECDSA (${asn1Curve})`;
            } else if (bits) {
              keyAlgorithm = `RSA-${bits}`;
            }

            finish({
              valid: authorized && !isExpired,
              protocol,
              cipher,
              issuer,
              keyAlgorithm,
              keyBits: bits,
              signatureAlgorithm: extractCertSignatureAlgorithm(cert, keyAlgorithm),
              validTo,
              daysRemaining,
              reachable: true,
            });
          } catch (parseErr: any) {
            finish(makeEmpty(parseErr?.message || 'cert_parse_error'));
          }
        }
      );
      socket.on('error', (err: any) => finish(makeEmpty(err?.code || err?.message || 'tls_socket_error')));
      socket.setTimeout(timeoutMs, () => finish(makeEmpty('tls_socket_timeout')));
    } catch (err: any) {
      finish(makeEmpty(err?.code || err?.message || 'tls_connect_exception'));
    }
  });
}

export interface Tls12ProbeResult {
  allowed: boolean | null;
  cipher: string | null;
  pfsPosture: Tls12PfsPosture;
}

/**
 * Classifies a negotiated TLS 1.2 cipher suite into ecdhe_pfs vs. rsa_no_pfs.
 * OpenSSL names PFS suites with ECDHE- or DHE- (or TLS_ECDHE_ / TLS_DHE_);
 * static RSA suites appear as AES128-GCM-SHA256, AES256-SHA, DES-CBC3-SHA, or TLS_RSA_*.
 */
export function classifyTls12CipherPfs(allowed: boolean | null, cipher: string | null): Tls12PfsPosture {
  if (allowed === false) return 'disabled';
  if (allowed === null || !cipher) return 'unknown';
  const upper = cipher.toUpperCase();
  if (upper.includes('ECDHE') || upper.includes('DHE')) {
    return 'ecdhe_pfs';
  }
  return 'rsa_no_pfs';
}

async function probeTls12Fallback(host: string, timeoutMs: number, port: number): Promise<Tls12ProbeResult> {
  const deadline = Date.now() + timeoutMs;
  const first = await tryTls12Fallback(host, timeoutMs, port);
  const remaining = deadline - Date.now();
  // A dropped connection says nothing about protocol support. Retry at most
  // once inside this sub-probe's original budget, never after a TLS decision.
  return first.retryable && remaining >= 100 ? tryTls12Fallback(host, remaining, port) : first;
}

function tryTls12Fallback(host: string, timeoutMs: number, port: number): Promise<Tls12ProbeResult & { retryable?: boolean }> {
  return new Promise((resolve) => {
    let settled = false;
    let socket: tls.TLSSocket | null = null;
    const finish = (val: Tls12ProbeResult & { retryable?: boolean }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve(val);
    };

    const timer = setTimeout(() => finish({ allowed: null, cipher: null, pfsPosture: 'unknown' }), timeoutMs);

    try {
      socket = tls.connect(
        {
          host,
          port,
          servername: host,
          lookup: pqcIpv4FirstLookup,
          minVersion: 'TLSv1.2',
          maxVersion: 'TLSv1.2',
          rejectUnauthorized: false,
        },
        () => {
          const proto = socket?.getProtocol();
          const cipherName = socket?.getCipher()?.name || null;
          const allowed = proto === 'TLSv1.2' ? true : null;
          finish({
            allowed,
            cipher: allowed ? cipherName : null,
            pfsPosture: classifyTls12CipherPfs(allowed, allowed ? cipherName : null),
          });
        }
      );
      socket.on('error', (error: NodeJS.ErrnoException) => {
        // Only a peer protocol-version alert establishes a refusal. A generic
        // handshake failure can also mean no shared cipher or a transient reset.
        if (error.code === 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION') {
          finish({ allowed: false, cipher: null, pfsPosture: 'disabled' });
        } else {
          finish({ allowed: null, cipher: null, pfsPosture: 'unknown', retryable: TRANSIENT_PROBE_ERRORS.has(error.code ?? '') });
        }
      });
      socket.setTimeout(timeoutMs, () => finish({ allowed: null, cipher: null, pfsPosture: 'unknown' }));
    } catch {
      finish({ allowed: null, cipher: null, pfsPosture: 'unknown' });
    }
  });
}

function probeLegacyTlsVersion(
  host: string,
  version: 'TLSv1' | 'TLSv1.1',
  timeoutMs: number,
  port: number = 443
): Promise<boolean | null> {
  return new Promise((resolve) => {
    let settled = false;
    let socket: tls.TLSSocket | null = null;
    const finish = (val: boolean | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve(val);
    };

    const timer = setTimeout(() => finish(null), timeoutMs);

    try {
      socket = tls.connect(
        {
          host,
          port,
          servername: host,
          lookup: pqcIpv4FirstLookup,
          minVersion: version,
          maxVersion: version,
          ciphers: 'DEFAULT:@SECLEVEL=0',
          rejectUnauthorized: false,
        },
        () => {
          const proto = socket?.getProtocol();
          finish(proto === version);
        }
      );
      socket.on('error', () => finish(false));
      socket.setTimeout(timeoutMs, () => finish(null));
    } catch {
      finish(false);
    }
  });
}

/**
 * Classifies TLS termination layer (edge_cdn vs. origin vs. unknown) and provider
 * purely from existing HTTP/CDN/hosting/issuer signals (zero extra network calls).
 */
export function classifyTerminationAttribution(hints?: PqcAttributionHints | null): {
  terminationLayer: TerminationLayer;
  terminationProvider: string | null;
} {
  if (!hints) return { terminationLayer: 'unknown', terminationProvider: null };

  const rawHeaders = hints.headers || {};
  const headerKeys = Object.keys(rawHeaders).map((k) => k.toLowerCase());
  const getHeader = (name: string): string => {
    const entry = Object.entries(rawHeaders).find(([k]) => k.toLowerCase() === name);
    if (!entry || entry[1] === undefined) return '';
    return Array.isArray(entry[1]) ? entry[1].join(', ') : String(entry[1]);
  };

  const serverHdr = getHeader('server').toLowerCase();
  const viaHdr = getHeader('via').toLowerCase();
  const cdn = String(hints.cdnProvider || '').trim();
  const hosting = String(hints.hostingProvider || '').trim();
  const techList = (hints.serverTech || []).map((t) => String(t).toLowerCase());
  const issuer = String(hints.issuer || '').toLowerCase();

  const servedByHdr = getHeader('x-served-by').toLowerCase();
  const poweredByHdr = getHeader('x-powered-by').toLowerCase();

  // 1. Explicit CDN / Edge headers, detected CDN provider, or CDN ASN/hosting attribution
  if (
    headerKeys.includes('cf-ray') ||
    headerKeys.includes('cf-cache-status') ||
    serverHdr.includes('cloudflare') ||
    /cloudflare/i.test(cdn) ||
    /cloudflare/i.test(hosting)
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Cloudflare' };
  }
  if (headerKeys.includes('x-vercel-id') || serverHdr.includes('vercel') || /vercel/i.test(cdn) || /vercel/i.test(hosting)) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Vercel Edge' };
  }
  if (headerKeys.includes('x-nf-request-id') || serverHdr.includes('netlify') || /netlify/i.test(cdn) || /netlify/i.test(hosting)) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Netlify Edge' };
  }
  if (
    headerKeys.includes('x-fastly-request-id') ||
    headerKeys.includes('fastly-restarts') ||
    servedByHdr.includes('cache-') ||
    /fastly/i.test(cdn) ||
    /fastly/i.test(hosting)
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Fastly' };
  }
  if (
    headerKeys.includes('x-amz-cf-id') ||
    headerKeys.includes('x-amz-cf-pop') ||
    serverHdr.includes('cloudfront') ||
    /cloudfront/i.test(cdn) ||
    /cloudfront/i.test(hosting) ||
    viaHdr.includes('cloudfront')
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'AWS CloudFront' };
  }
  if (
    headerKeys.includes('x-akamai-transformed') ||
    headerKeys.includes('akamai-grn') ||
    headerKeys.includes('x-akamai-request-id') ||
    headerKeys.includes('x-check-cacheable') ||
    serverHdr.includes('akamaighost') ||
    serverHdr.includes('akamai') ||
    viaHdr.includes('akamai') ||
    /akamai/i.test(cdn) ||
    /akamai/i.test(hosting)
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Akamai' };
  }
  if (
    headerKeys.includes('x-hacker') ||
    headerKeys.includes('x-nananana') ||
    (headerKeys.includes('x-rq') && headerKeys.includes('x-ac')) ||
    poweredByHdr.includes('wp vip') ||
    /automattic|wordpress vip/i.test(cdn) ||
    /automattic|wordpress vip/i.test(hosting)
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Automattic / WordPress VIP' };
  }
  if (
    serverHdr === 'gws' ||
    serverHdr === 'esf' ||
    serverHdr === 'sffe' ||
    serverHdr === 'gfe' ||
    serverHdr === 'ghs' ||
    serverHdr.includes('scaffolding') ||
    viaHdr.includes('google') ||
    /google cloud cdn|google edge/i.test(cdn) ||
    /google cloud cdn|google edge/i.test(hosting)
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Google Edge' };
  }
  if (
    headerKeys.includes('x-azure-ref') ||
    headerKeys.includes('x-fd-healthprobe') ||
    /azure front door/i.test(cdn) ||
    /azure front door/i.test(hosting)
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Azure Front Door' };
  }
  if (
    /imperva|incapsula/i.test(cdn) ||
    /imperva|incapsula/i.test(hosting) ||
    headerKeys.includes('x-iinfo')
  ) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Imperva' };
  }
  if (/sucuri/i.test(cdn) || /sucuri/i.test(hosting) || headerKeys.includes('x-sucuri-id')) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Sucuri' };
  }
  if (/edgecast|edgio|verizon digital media/i.test(cdn) || /edgecast|edgio/i.test(hosting)) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Edgecast / Edgio' };
  }
  if (cdn && !/^unknown|none$/i.test(cdn)) {
    return { terminationLayer: 'edge_cdn', terminationProvider: cdn };
  }

  // 2. Direct Origin indicators (Nginx, Apache, Caddy, Envoy, IIS, AWS ALB, Direct Hosting)
  const originServerMatch =
    serverHdr.includes('nginx') ? 'Nginx Origin' :
    serverHdr.includes('apache') ? 'Apache Origin' :
    serverHdr.includes('caddy') ? 'Caddy Origin' :
    serverHdr.includes('envoy') ? 'Envoy Origin' :
    serverHdr.includes('microsoft-iis') ? 'IIS Origin' :
    serverHdr.includes('awselb') ? 'AWS ALB Origin' :
    techList.find((t) => /nginx|apache|caddy|envoy|iis|openresty|litespeed/.test(t)) || null;

  if (originServerMatch) {
    return {
      terminationLayer: 'origin',
      terminationProvider: hosting && !/^unknown$/i.test(hosting) ? `${originServerMatch} (${hosting})` : originServerMatch,
    };
  }
  if (hosting && !/^unknown|none$/i.test(hosting)) {
    return { terminationLayer: 'origin', terminationProvider: hosting };
  }
  // Weak issuer-only fallback when no HTTP hints exist (e.g. pure wire probe)
  if (issuer.includes('cloudflare')) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Cloudflare' };
  }
  if (issuer.includes('fastly')) {
    return { terminationLayer: 'edge_cdn', terminationProvider: 'Fastly' };
  }
  if (issuer.includes('google trust services') && !hints.headers) {
    return { terminationLayer: 'unknown', terminationProvider: null };
  }

  return { terminationLayer: 'unknown', terminationProvider: null };
}

/**
 * Enriches an existing PqcReadinessResult with Edge/CDN vs. Origin attribution
 * from already-collected HTTP/DNS/CDN signals without any network I/O.
 */
/**
 * Reconciles primary (requested host) and secondary (HTTP redirect target) PQC probe results.
 * - If primary is unreachable/inconclusive, falls back cleanly to a reachable redirect target.
 * - If primary IS reachable (including legacy_critical), preserves primary as the authoritative
 *   score for the requested host (matching /pqc-index & openssl s_client) and attaches the
 *   redirect target telemetry under `redirectTargetPqc` with `apexSplitGap`.
 */
/**
 * Returns the bare root hostname for a `www.<domain>` host when valid (at least one dot after `www.`),
 * or null for non-`www.` hosts and invalid bare TLDs (e.g., `www.com`).
 */
export function extractBareRootForWww(hostname: string | null | undefined): string | null {
  const clean = String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!clean.startsWith('www.')) return null;
  const bare = clean.slice(4);
  if (!bare || !bare.includes('.') || bare.startsWith('.') || bare.endsWith('.')) return null;
  return bare;
}

export function reconcileRedirectPqcResult(
  primary: PqcReadinessResult | null,
  redirectProbe: PqcReadinessResult | null,
  requestedHost?: string,
  finalHost?: string,
  relationship: 'redirect_target' | 'root_domain' = 'redirect_target'
): PqcReadinessResult | null {
  const primaryUnreachable = !primary || primary.status === 'probe_inconclusive' || primary.probeInconclusive === true;
  const redirectReachable = Boolean(
    redirectProbe && redirectProbe.status !== 'probe_inconclusive' && redirectProbe.probeInconclusive !== true
  );

  if (primaryUnreachable) {
    if (redirectReachable && redirectProbe) {
      const fallbackHost = redirectProbe.host || finalHost || requestedHost || '';
      const origHost = primary?.host || requestedHost || '';
      const fallbackReason =
        primary?.probeError || (primary === null ? 'primary_probe_timeout' : 'primary_probe_inconclusive');
      return {
        ...redirectProbe,
        host: fallbackHost,
        ...(origHost && origHost.toLowerCase() !== fallbackHost.toLowerCase()
          ? {
              requestedHost: origHost,
              requestedHostUnreachable: true,
              primaryFallbackReason: fallbackReason,
            }
          : {}),
      };
    }
    return primary;
  }

  const normalizedPrimary: PqcReadinessResult = {
    ...primary,
    host: primary.host || requestedHost || '',
  };

  if (!redirectReachable || !redirectProbe) {
    return normalizedPrimary;
  }

  const targetHost = redirectProbe.host || finalHost || '';
  if (!targetHost || targetHost.toLowerCase() === normalizedPrimary.host.toLowerCase()) {
    return normalizedPrimary;
  }

  const negotiatedProtocol =
    redirectProbe.negotiatedProtocol ||
    redirectProbe.certificate?.protocol ||
    (redirectProbe.tls13Supported ? 'TLSv1.3' : redirectProbe.tls12FallbackAllowed ? 'TLSv1.2' : 'Unknown');

  const apexSplitGap =
    Boolean(normalizedPrimary.pqcKeyExchangeSupported) !== Boolean(redirectProbe.pqcKeyExchangeSupported);

  return {
    ...normalizedPrimary,
    redirectTargetPqc: {
      host: targetHost,
      pqcScore: typeof redirectProbe.pqcScore === 'number' ? redirectProbe.pqcScore : null,
      grade: redirectProbe.grade || 'N/A',
      negotiatedProtocol,
      negotiatedGroup: redirectProbe.negotiatedGroup ?? null,
      negotiatedGroupCode: redirectProbe.negotiatedGroupCode ?? null,
      complianceTier: redirectProbe.complianceTier || 'unknown',
      terminationLayer: redirectProbe.terminationLayer,
      terminationProvider: redirectProbe.terminationProvider ?? null,
      apexSplitGap,
      relationship,
    },
  };
}

export function enrichPqcAttribution(
  result: PqcReadinessResult | null,
  hints?: PqcAttributionHints | null
): PqcReadinessResult | null {
  if (!result) return null;
  const attr = classifyTerminationAttribution({
    ...hints,
    issuer: hints?.issuer ?? result.certificate?.issuer ?? null,
  });
  return {
    ...result,
    terminationLayer: attr.terminationLayer,
    terminationProvider: attr.terminationProvider,
  };
}

export interface ScoreBreakdownInput {
  certValid: boolean;
  tls13Supported: boolean;
  pqcKeyExchangeSupported: boolean;
  complianceTier: PqcComplianceTier;
  negotiatedGroup: string | null;
  tls12FallbackAllowed: boolean | null;
  tls12PfsPosture: Tls12PfsPosture;
  keyAlgorithm: string | null;
  middleboxIntolerance: boolean;
  tls10Supported?: boolean | null;
  tls11Supported?: boolean | null;
}

/**
 * Deterministic, auditable PQC scoring rubric (0-100).
 * Every earned point and penalty is emitted in scoreBreakdown for researcher transparency.
 */
export function computePqcScoreBreakdown(input: ScoreBreakdownInput): {
  pqcScore: number;
  scoreBreakdown: PqcScoreBreakdownItem[];
} {
  const breakdown: PqcScoreBreakdownItem[] = [];
  let rawScore = 0;

  if (input.certValid) {
    rawScore += 20;
    breakdown.push({ factor: 'Valid WebPKI Certificate', delta: 20, detail: 'Trusted, unexpired CA-signed certificate chain' });
  } else {
    breakdown.push({ factor: 'Valid WebPKI Certificate', delta: 0, detail: 'Certificate invalid, expired, or unverified' });
  }

  if (input.tls13Supported) {
    rawScore += 20;
    breakdown.push({ factor: 'TLS 1.3 Transport', delta: 20, detail: 'RFC 8446 TLS 1.3 handshake verified' });
  } else {
    breakdown.push({ factor: 'TLS 1.3 Transport', delta: 0, detail: 'TLS 1.3 not negotiated' });
  }

  if (input.pqcKeyExchangeSupported && input.complianceTier === 'fips_203') {
    rawScore += 45;
    breakdown.push({
      factor: 'NIST FIPS 203 Key Exchange',
      delta: 45,
      detail: `Negotiated ${input.negotiatedGroup || 'ML-KEM'} hybrid/pure PQC group`,
    });
  } else if (input.pqcKeyExchangeSupported && input.complianceTier === 'draft_kyber') {
    rawScore += 35;
    breakdown.push({
      factor: 'Pre-Standard Kyber Draft',
      delta: 35,
      detail: `Negotiated stale draft ${input.negotiatedGroup || 'Kyber768Draft00'} (-10 vs. FIPS 203)`,
    });
  } else {
    breakdown.push({
      factor: 'Post-Quantum Key Exchange',
      delta: 0,
      detail: `Classical-only (${input.negotiatedGroup || 'ECDHE/RSA'}) — exposed to HNDL`,
    });
  }

  if (input.tls12FallbackAllowed === false) {
    rawScore += 10;
    breakdown.push({ factor: 'TLS 1.2 Downgrade Disabled', delta: 10, detail: 'TLS 1.3-only transport enforced' });
  } else if (input.tls12FallbackAllowed === true && input.tls12PfsPosture === 'rsa_no_pfs') {
    rawScore -= 5;
    breakdown.push({
      factor: 'Non-PFS TLS 1.2 Cipher',
      delta: -5,
      detail: 'TLS 1.2 fallback negotiates static RSA without Forward Secrecy',
    });
  } else if (input.tls12FallbackAllowed === true && input.pqcKeyExchangeSupported) {
    rawScore += 4;
    breakdown.push({
      factor: 'TLS 1.2 Fallback (ECDHE PFS)',
      delta: 4,
      detail: 'TLS 1.2 open with ECDHE Forward Secrecy (disable TLS 1.2 for +6)',
    });
  } else if (input.tls12FallbackAllowed === true) {
    breakdown.push({
      factor: 'TLS 1.2 Fallback Open',
      delta: 0,
      detail: 'Legacy TLS 1.2 downgrade remains enabled',
    });
  }

  if (input.keyAlgorithm && /ECDSA|RSA-4096/i.test(input.keyAlgorithm)) {
    rawScore += 5;
    breakdown.push({
      factor: 'Modern Leaf Key Strength',
      delta: 5,
      detail: `${input.keyAlgorithm} certificate key`,
    });
  } else if (input.keyAlgorithm) {
    breakdown.push({
      factor: 'Leaf Key Strength',
      delta: 0,
      detail: `${input.keyAlgorithm} (ECDSA or RSA-4096 recommended for +5)`,
    });
  }

  if (input.middleboxIntolerance) {
    rawScore -= 10;
    breakdown.push({
      factor: 'PQC Middlebox Intolerance',
      delta: -10,
      detail: 'Rejected multi-segment >1,460 B PQC ClientHello while accepting classical ClientHello',
    });
  }

  if (input.tls10Supported === true || input.tls11Supported === true) {
    const versions = [input.tls10Supported ? 'TLS 1.0' : null, input.tls11Supported ? 'TLS 1.1' : null]
      .filter(Boolean)
      .join(' / ');
    // Informational warning only (0 score delta) to guarantee 100% deterministic score parity between live and deep modes
    breakdown.push({
      factor: 'Deprecated Legacy Protocol (Informational)',
      delta: 0,
      detail: `Deep probe observed deprecated ${versions} acceptance (RFC 8996 warning; 0 score impact for live/deep parity)`,
    });
  }

  const pqcScore = Math.max(0, Math.min(100, rawScore));
  return { pqcScore, scoreBreakdown: breakdown };
}

export function buildPqcRemediationPatches(): PqcRemediationPatch[] {
  return [
    {
      provider: 'nginx',
      label: 'Nginx (OpenSSL 3.5+)',
      description: 'Enable NIST FIPS 203 X25519MLKEM768 hybrid key exchange and enforce TLS 1.3.',
      snippet: [
        '# nginx.conf (requires OpenSSL 3.5+ or BoringSSL)',
        'ssl_protocols TLSv1.3;',
        'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;',
        'ssl_prefer_server_ciphers off;',
        'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
      ].join('\n'),
    },
    {
      provider: 'cloudflare',
      label: 'Cloudflare Edge',
      description: 'Enforce TLS 1.3 so Post-Quantum X25519MLKEM768 hybrid key agreement is mandatory.',
      snippet: [
        '# Cloudflare API — Enforce TLS 1.3 (X25519MLKEM768 is active on Cloudflare TLS 1.3 edges)',
        'curl -X PATCH "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/settings/min_tls_version" \\',
        '  -H "Authorization: Bearer $CF_API_TOKEN" \\',
        '  -H "Content-Type: application/json" \\',
        '  --data \'{"value":"1.3"}\'',
      ].join('\n'),
    },
    {
      provider: 'aws',
      label: 'AWS CloudFront / ALB',
      description: 'Attach the TLSv1.3_2025 security policy supporting hybrid ML-KEM key exchange.',
      snippet: [
        '# Terraform — AWS CloudFront / ALB PQC-ready TLS 1.3 policy',
        'viewer_certificate {',
        '  acm_certificate_arn      = var.acm_cert_arn',
        '  ssl_support_method       = "sni-only"',
        '  minimum_protocol_version = "TLSv1.3_2025"',
        '}',
      ].join('\n'),
    },
    {
      provider: 'caddy',
      label: 'Caddy (Go 1.24+)',
      description: 'Go 1.24+ enables X25519MLKEM768 by default when TLS 1.3 is enforced.',
      snippet: [
        '# Caddyfile (Caddy built with Go 1.24+ negotiates X25519MLKEM768 automatically)',
        'example.com {',
        '  tls {',
        '    protocols tls1.3',
        '  }',
        '  header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
        '}',
      ].join('\n'),
    },
  ];
}

export async function probePqcReadiness(
  host: string,
  options?: {
    timeoutMs?: number;
    mode?: PqcProbeMode;
    attributionHints?: PqcAttributionHints | null;
    port?: number;
  }
): Promise<PqcReadinessResult> {
  const startedAt = Date.now();
  const rawHostPort = host.replace(/^https?:\/\//i, '').split('/')[0].trim();
  const hostPortParts = rawHostPort.split(':');
  const cleanHost = (hostPortParts[0] || '').trim().toLowerCase();
  const parsedInlinePort = hostPortParts.length === 2 ? Number(hostPortParts[1]) : NaN;
  const port =
    typeof options?.port === 'number' && Number.isInteger(options.port) && options.port > 0 && options.port <= 65535
      ? options.port
      : Number.isInteger(parsedInlinePort) && parsedInlinePort > 0 && parsedInlinePort <= 65535
        ? parsedInlinePort
        : 443;
  const mode: PqcProbeMode = options?.mode ?? 'live';
  const timeoutMs = options?.timeoutMs ?? (mode === 'live' ? 1350 : 4500);

  const liveBudgets = computeLiveSubProbeBudgets(timeoutMs);
  const certTimeout = mode === 'live' ? liveBudgets.certTimeoutMs : timeoutMs;
  const tls12Timeout = mode === 'live' ? liveBudgets.tls12TimeoutMs : Math.min(timeoutMs, 4000);

  const [wireResult, initialCertDetails, tls12Res, tls10Supported, tls11Supported] = await Promise.all([
    probeWirePqcWithMiddleboxCheck(cleanHost, timeoutMs, mode, port),
    probeCertCryptoDetails(cleanHost, certTimeout, port),
    probeTls12Fallback(cleanHost, tls12Timeout, port),
    mode === 'deep' ? probeLegacyTlsVersion(cleanHost, 'TLSv1', Math.min(timeoutMs, 2000), port) : Promise.resolve(null),
    mode === 'deep' ? probeLegacyTlsVersion(cleanHost, 'TLSv1.1', Math.min(timeoutMs, 2000), port) : Promise.resolve(null),
  ]);

  const { wireProbe, middleboxIntolerance, pqcHandshakeMs, classicalHandshakeMs } = wireResult;
  let middleboxFailureReason = wireResult.middleboxFailureReason;
  let certDetails = initialCertDetails;

  // The wire handshake can succeed before the independent certificate check times out.
  // Retry a transient collection failure once, never a completed invalid certificate.
  const rawWireParsed = Boolean(wireProbe.reachable && (wireProbe.tls13Supported || wireProbe.negotiatedProtocol === 'TLSv1.2'));
  if (!certDetails.reachable && (!rawWireParsed || TRANSIENT_PROBE_ERRORS.has(certDetails.errorReason ?? ''))) {
    // Preserve the existing deep native fallback when neither handshake completed.
    const remainingBudget = mode === 'deep' && !rawWireParsed
      ? 3500
      : timeoutMs - (Date.now() - startedAt) - liveBudgets.lastResortMarginMs;
    if (remainingBudget >= (rawWireParsed ? 100 : 250)) {
      const retryCert = await probeCertCryptoDetails(cleanHost, Math.min(remainingBudget, 3500), port);
      if (retryCert.reachable) {
        certDetails = retryCert;
      }
    }
  }

  const wireFallbackUsed = Boolean(!rawWireParsed && certDetails.reachable);
  if (wireFallbackUsed && !middleboxFailureReason && wireProbe.errorReason) {
    middleboxFailureReason = wireProbe.errorReason;
  }

  const handshakeLatencyDeltaMs =
    typeof pqcHandshakeMs === 'number' && typeof classicalHandshakeMs === 'number' && !middleboxIntolerance
      ? pqcHandshakeMs - classicalHandshakeMs
      : null;

  const groupMeta = wireProbe.selectedGroup ? NAMED_GROUPS[wireProbe.selectedGroup] : undefined;
  const tls13Supported = wireProbe.tls13Supported || certDetails.protocol === 'TLSv1.3';
  const isTls12Downgrade =
    !tls13Supported &&
    (wireProbe.negotiatedProtocol === 'TLSv1.2' ||
      certDetails.protocol === 'TLSv1.2' ||
      tls12Res.allowed === true);
  const negotiatedProtocol: 'TLSv1.3' | 'TLSv1.2' | null = tls13Supported
    ? 'TLSv1.3'
    : isTls12Downgrade
      ? 'TLSv1.2'
      : null;

  const tls12ClassicalGroupLabel =
    tls12Res.pfsPosture === 'ecdhe_pfs'
      ? 'ECDHE (TLS 1.2)'
      : tls12Res.pfsPosture === 'rsa_no_pfs'
        ? 'RSA (TLS 1.2 No-PFS)'
        : 'Classical (TLS 1.2)';

  const negotiatedGroup =
    groupMeta?.name ||
    (wireProbe.selectedGroup ? `0x${wireProbe.selectedGroup.toString(16)}` : null) ||
    (wireFallbackUsed && tls13Supported ? 'TLS 1.3 Classical (Fallback)' : null) ||
    (isTls12Downgrade ? tls12ClassicalGroupLabel : null);
  const negotiatedGroupCode = wireProbe.selectedGroup
    ? `0x${wireProbe.selectedGroup.toString(16).padStart(4, '0')}`
    : null;
  const pqcKeyExchangeSupported = Boolean(groupMeta?.pqc);
  const complianceTier: PqcComplianceTier =
    groupMeta?.complianceTier ??
    (wireProbe.selectedGroup || isTls12Downgrade || (wireFallbackUsed && tls13Supported) ? 'classical_only' : 'unknown');
  const isDraftHybrid = complianceTier === 'draft_kyber';
  const hrrDetected = Boolean(wireProbe.isHrr);
  const hrrRequestedGroup = hrrDetected ? negotiatedGroup : null;

  const probeInconclusive = isProbeResultInconclusive(
    wireProbe.reachable,
    certDetails.reachable,
    tls12Res.allowed
  );
  const probeError = probeInconclusive
    ? wireProbe.errorReason || certDetails.errorReason || 'probe_unreachable'
    : null;

  // Keep the observed exchange even if an independent scoring input is missing.
  const certificateUnavailable = !probeInconclusive && certDetails.valid === null;
  const tls12Unavailable = !probeInconclusive && tls12Res.pfsPosture === 'unknown';
  const { pqcScore, scoreBreakdown } = probeInconclusive || certificateUnavailable || tls12Unavailable
    ? { pqcScore: null as number | null, scoreBreakdown: [] as PqcScoreBreakdownItem[] }
    : computePqcScoreBreakdown({
        certValid: certDetails.valid === true,
        tls13Supported,
        pqcKeyExchangeSupported,
        complianceTier,
        negotiatedGroup,
        tls12FallbackAllowed: tls12Res.allowed,
        tls12PfsPosture: tls12Res.pfsPosture,
        keyAlgorithm: certDetails.keyAlgorithm,
        middleboxIntolerance,
        tls10Supported,
        tls11Supported,
      });

  const grade: PqcReadinessResult['grade'] = probeInconclusive || pqcScore === null
    ? 'N/A'
    : pqcScore >= 95
      ? 'A+'
      : pqcScore >= 85
        ? 'A'
        : pqcScore >= 70
          ? 'B'
          : pqcScore >= 55
            ? 'C'
            : pqcScore >= 40
              ? 'D'
              : 'F';

  let status: PqcStatus;
  let statusLabel: string;
  let hndlRisk: HndlRiskLevel;

  const certWarningSuffix = certificateUnavailable ? ' · Certificate unverified' : certDetails.valid === false ? ' · Cert Warning' : '';

  if (probeInconclusive) {
    status = 'probe_inconclusive';
    statusLabel = 'Probe Inconclusive — Retry Recommended';
    hndlRisk = 'UNKNOWN';
  } else if (!tls13Supported) {
    status = 'legacy_critical';
    statusLabel = 'Legacy Transport — Urgent Upgrade';
    hndlRisk = 'CRITICAL';
  } else if (pqcKeyExchangeSupported && !isDraftHybrid) {
    // Never misclassify an observed FIPS 203 hybrid key exchange as legacy_critical due to X.509 cert warnings
    status = 'quantum_safe_transport';
    statusLabel = `Quantum-Safe Transport (FIPS 203${certWarningSuffix})`;
    hndlRisk = tls12Unavailable ? 'UNKNOWN' : tls12Res.allowed ? 'MODERATE' : 'LOW';
  } else if (pqcKeyExchangeSupported && isDraftHybrid) {
    status = 'hybrid_transition';
    statusLabel = `Stale Kyber Draft — Upgrade to FIPS 203${certWarningSuffix}`;
    hndlRisk = 'MODERATE';
  } else if (certDetails.valid === false) {
    status = 'legacy_critical';
    statusLabel = 'Classical TLS — Certificate Validation Failure';
    hndlRisk = 'CRITICAL';
  } else {
    status = 'classical_only';
    statusLabel = middleboxIntolerance
      ? 'Classical-Only (PQC Middlebox Intolerant)'
      : 'Classical-Only — HNDL Exposed';
    hndlRisk = 'HIGH';
  }

  const nonPfsSuffix =
    tls12Res.pfsPosture === 'rsa_no_pfs'
      ? ' Additionally, TLS 1.2 fallback negotiates non-PFS static RSA key exchange.'
      : '';
  const middleboxSuffix = middleboxIntolerance
    ? ` Middlebox intolerance detected: endpoint failed on the multi-segment (>1,460 B) PQC ClientHello (${middleboxFailureReason || 'reset'}) while succeeding on classical ClientHello.`
    : '';

  const executiveVerdict =
    status === 'quantum_safe_transport'
      ? {
          headline: `Negotiates ${negotiatedGroup} (${negotiatedGroupCode || 'FIPS 203'}) over TLS 1.3`,
          hndlExposure: tls12Res.allowed
            ? `TLS 1.3 key exchange is protected against Harvest-Now-Decrypt-Later (HNDL) today, while legacy TLS 1.2 fallback (${tls12Res.pfsPosture === 'rsa_no_pfs' ? 'non-PFS RSA' : 'ECDHE PFS'}) remains open.${nonPfsSuffix}`
            : 'Transport key exchange is protected against Harvest-Now-Decrypt-Later (HNDL) interception with TLS 1.3 enforced.',
          regulatoryAlignment:
            'Aligned with the Dec 2026 ONCD/NSA/CISA Post-Quantum transport mandate and EO 14412 key-agreement phase (FIPS 203); certificate authentication signatures remain classical WebPKI pending CA ML-DSA (FIPS 204) rollout.',
          recommendedAction:
            tls12Res.pfsPosture === 'rsa_no_pfs'
              ? 'Immediately disable non-PFS RSA cipher suites on TLS 1.2 (or enforce TLS 1.3 only) and track CA support for FIPS 204 (ML-DSA) certificates.'
              : tls12Res.allowed
                ? 'Deprecate TLS 1.2 fallback on high-sensitivity endpoints and track CA support for FIPS 204 (ML-DSA) certificates.'
                : 'Maintain automated crypto-agility monitoring and plan certificate migration to NIST FIPS 204 (ML-DSA) as CAs enable issuance.',
        }
      : status === 'hybrid_transition'
        ? {
            headline: `Negotiates stale draft ${negotiatedGroup} (${negotiatedGroupCode || '0x6399'}) — upgrade to NIST FIPS 203`,
            hndlExposure: `Pre-standard Kyber draft hybrid key agreement mitigates HNDL today, but is deprecated and incompatible with finalized NIST FIPS 203 clients.${nonPfsSuffix}`,
            regulatoryAlignment:
              'Partially aligned with EO 14412; update edge TLS stack from stale Kyber draft to standardized X25519MLKEM768 (0x11ec / FIPS 203).',
            recommendedAction:
              'Upgrade edge proxy/CDN TLS library to negotiate standardized X25519MLKEM768 (0x11ec) and restrict TLS 1.2 fallback.',
          }
        : status === 'classical_only'
          ? {
              headline: middleboxIntolerance
                ? `PQC Middlebox Intolerance — falls back to classical ${negotiatedGroup || 'ECDHE'}`
                : `Classical ${negotiatedGroup || 'ECDHE/RSA'} only — vulnerable to Harvest-Now-Decrypt-Later`,
              hndlExposure: `High HNDL risk: classical key exchange leaves recorded sessions decryptable by future quantum attacks.${middleboxSuffix}${nonPfsSuffix}`,
              regulatoryAlignment:
                'Behind the Dec 2026 ONCD/NSA/CISA joint advisory and Executive Order 14412 accelerated FIPS 203 migration guidance.',
              recommendedAction: middleboxIntolerance
                ? 'Inspect inline firewall/WAF/load-balancer MTU & ClientHello inspection rules that drop >1,460 B PQC ClientHellos, then enable X25519MLKEM768.'
                : 'Enable hybrid X25519MLKEM768 (0x11ec) key exchange on your CDN/reverse proxy immediately using the stack-specific PQC patch below.',
            }
          : status === 'probe_inconclusive'
            ? {
                headline: 'TLS 1.3 PQC wire probe inconclusive — origin timed out or closed connection',
                hndlExposure:
                  'Inconclusive: direct TCP/TLS 1.3 probe could not complete within the latency budget; this does not indicate a broken certificate or missing TLS 1.3.',
                regulatoryAlignment: 'Verification pending — retry the probe or check port 443 firewall/rate-limit rules.',
                recommendedAction: 'Re-run the PQC probe to confirm X25519MLKEM768 negotiation directly on port 443.',
              }
            : {
                headline: 'Missing valid TLS 1.3 transport — critical cryptographic exposure',
                hndlExposure: `Critical exposure: endpoint lacks valid TLS 1.3, preventing Post-Quantum key exchange entirely.${nonPfsSuffix}`,
                regulatoryAlignment:
                  'Non-compliant with baseline federal and enterprise cryptographic standards (EO 14412 / NIST IR 8547).',
                recommendedAction:
                  'Install a valid CA-signed certificate, enforce TLS 1.3, and enable X25519MLKEM768 hybrid key exchange.',
              };

  if (tls12Unavailable) {
    if (status === 'quantum_safe_transport') {
      executiveVerdict.hndlExposure = 'The TLS 1.3 exchange was verified. TLS 1.2 fallback remains unverified.';
    }
    executiveVerdict.regulatoryAlignment = 'TLS 1.2 fallback could not be verified. The PQC score is unavailable.';
    executiveVerdict.recommendedAction = 'Retry the probe to complete the TLS 1.2 check.';
  }
  if (certificateUnavailable) {
    executiveVerdict.regulatoryAlignment = 'Certificate authentication could not be verified. The PQC score is unavailable.';
    executiveVerdict.recommendedAction = 'Retry the probe to complete the certificate check.';
  }

  const attribution = classifyTerminationAttribution({
    ...options?.attributionHints,
    issuer: options?.attributionHints?.issuer ?? certDetails.issuer,
  });

  const keyExchangeVsAuth: PqcReadinessResult['keyExchangeVsAuth'] = {
    keyExchangeStatus: probeInconclusive
      ? 'unknown'
      : complianceTier === 'fips_203'
        ? 'fips_203_protected'
        : complianceTier === 'draft_kyber'
          ? 'draft_pqc'
          : 'classical_vulnerable',
    keyExchangeDetail: probeInconclusive
      ? 'Wire handshake did not complete'
      : complianceTier === 'fips_203'
        ? `${negotiatedGroup} (${negotiatedGroupCode}) defends confidentiality against HNDL today`
        : complianceTier === 'draft_kyber'
          ? `${negotiatedGroup} (${negotiatedGroupCode}) uses deprecated draft parameters`
          : `${negotiatedGroup || 'Classical ECDHE/RSA'} lacks post-quantum confidentiality`,
    authStatus: certDetails.keyAlgorithm ? 'classical_webpki' : 'unknown',
    authDetail: certDetails.keyAlgorithm
      ? `${certDetails.keyAlgorithm} leaf cert (${certDetails.issuer || 'WebPKI CA'}) — classical signature awaiting FIPS 204 ML-DSA`
      : 'Certificate authentication algorithm not observed',
  };

  return {
    host: cleanHost,
    probedAt: new Date().toISOString(),
    probeDurationMs: Date.now() - startedAt,
    probeMode: mode,
    status,
    statusLabel,
    pqcScore,
    grade,
    hndlRisk,
    complianceTier,
    ...(probeInconclusive ? { probeInconclusive: true, probeError } : {}),
    ...(certificateUnavailable ? { scoreUnavailableReason: 'certificate_unavailable' as const } :
      tls12Unavailable ? { scoreUnavailableReason: 'tls12_unavailable' as const } : {}),
    negotiatedProtocol,
    tls13Supported,
    tls12FallbackAllowed: tls12Res.allowed,
    tls12Cipher: tls12Res.cipher,
    tls12PfsPosture: tls12Res.pfsPosture,
    ...(mode === 'deep' ? { tls10Supported, tls11Supported } : {}),
    negotiatedGroup,
    negotiatedGroupCode,
    pqcKeyExchangeSupported,
    nistStandard: groupMeta?.standard || null,
    hrrDetected,
    hrrRequestedGroup,
    middleboxIntolerance,
    middleboxFailureReason,
    ...(wireFallbackUsed ? { wireFallbackUsed: true } : {}),
    pqcHandshakeMs,
    classicalHandshakeMs,
    handshakeLatencyDeltaMs,
    terminationLayer: attribution.terminationLayer,
    terminationProvider: attribution.terminationProvider,
    keyExchangeVsAuth,
    scoreBreakdown,
    certificate: {
      valid: probeInconclusive ? null : certDetails.valid,
      protocol: certificateUnavailable ? null : certDetails.protocol || (tls13Supported ? 'TLSv1.3' : null),
      cipher: certDetails.cipher,
      issuer: certDetails.issuer,
      keyAlgorithm: certDetails.keyAlgorithm,
      keyBits: certDetails.keyBits,
      signatureAlgorithm: certDetails.signatureAlgorithm,
      validTo: certDetails.validTo,
      daysRemaining: certDetails.daysRemaining,
      quantumSignatureNote:
        'Public WebPKI certificates currently use classical RSA/ECDSA signatures; NIST FIPS 204 (ML-DSA) WebPKI migration is targeted for 2027–2035.',
    },
    executiveVerdict,
    remediationPatches: buildPqcRemediationPatches(),
  };
}
