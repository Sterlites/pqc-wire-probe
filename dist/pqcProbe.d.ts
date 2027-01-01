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
import dns from 'node:dns';
export type PqcStatus = 'quantum_safe_transport' | 'hybrid_transition' | 'classical_only' | 'legacy_critical' | 'probe_inconclusive';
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
    apexSplitGap: boolean;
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
export declare const HRR_RANDOM: Buffer<ArrayBuffer>;
export interface NamedGroupMeta {
    name: string;
    pqc: boolean;
    standard: string | null;
    complianceTier: PqcComplianceTier;
    hybridDraft?: boolean;
}
export declare const NAMED_GROUPS: Record<number, NamedGroupMeta>;
/**
 * IPv4-first SSRF-safe DNS lookup for serverless environments (e.g., AWS Lambda / Vercel)
 * where outbound IPv6 is unavailable and verbatim AAAA-first lookups fail with ENETUNREACH.
 * Falls back to IPv6 only when no IPv4 A record exists (never bypassing SSRF blocks).
 */
export declare function pqcIpv4FirstLookup(hostname: string, options: dns.LookupOptions | ((err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void), callback?: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void): void;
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
export declare function buildTls13PqcClientHello(hostname: string, groups?: number[], keyShareMode?: ClientHelloKeyShareMode): Buffer;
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
export declare function parseServerHelloGroup(buf: Buffer): WireGroupProbe | null;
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
export declare function shouldRetryClassicalAfterPqcFailure(pqcAttempt: WireGroupProbe): boolean;
export declare function evaluateMiddleboxIntolerance(pqcAttempt: WireGroupProbe, classicalFallback: WireGroupProbe | null): WireProbeWithFallbackResult;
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
export declare function computeLiveSubProbeBudgets(timeoutMs: number): LiveSubProbeBudgets;
/**
 * Determines whether a PQC probe had zero reachability proof across all three probes
 * (raw TLS 1.3 wire probe, native cert handshake, and TLS 1.2 fallback probe).
 */
export declare function isProbeResultInconclusive(wireReachable: boolean, certReachable: boolean, tls12Allowed: boolean | null): boolean;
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
export declare function classifyTls12CipherPfs(allowed: boolean | null, cipher: string | null): Tls12PfsPosture;
/**
 * Classifies TLS termination layer (edge_cdn vs. origin vs. unknown) and provider
 * purely from existing HTTP/CDN/hosting/issuer signals (zero extra network calls).
 */
export declare function classifyTerminationAttribution(hints?: PqcAttributionHints | null): {
    terminationLayer: TerminationLayer;
    terminationProvider: string | null;
};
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
export declare function extractBareRootForWww(hostname: string | null | undefined): string | null;
export declare function reconcileRedirectPqcResult(primary: PqcReadinessResult | null, redirectProbe: PqcReadinessResult | null, requestedHost?: string, finalHost?: string, relationship?: 'redirect_target' | 'root_domain'): PqcReadinessResult | null;
export declare function enrichPqcAttribution(result: PqcReadinessResult | null, hints?: PqcAttributionHints | null): PqcReadinessResult | null;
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
export declare function computePqcScoreBreakdown(input: ScoreBreakdownInput): {
    pqcScore: number;
    scoreBreakdown: PqcScoreBreakdownItem[];
};
export declare function buildPqcRemediationPatches(): PqcRemediationPatch[];
export declare function probePqcReadiness(host: string, options?: {
    timeoutMs?: number;
    mode?: PqcProbeMode;
    attributionHints?: PqcAttributionHints | null;
    port?: number;
}): Promise<PqcReadinessResult>;
