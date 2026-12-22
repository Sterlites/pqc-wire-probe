# pqc-wire-probe

Zero-dependency pure-Node.js (`>= 20.0.0`) RFC 8446 TLS 1.3 Post-Quantum Cryptography (NIST FIPS 203 ML-KEM) wire probe, live-parity verifier, batch observatory CLI, and CC0 dataset.

Live public observatory: **https://siteforensic.tech/pqc-index**

## Empirical Baseline Findings (`116`-Domain Snapshot)

Automatically computed from `data/pqc-index.json` (snapshot `2026-12-14T23:49:00.287Z`, probe `2.5.0-rfc8446-fips203`):

| Metric | Measured Result |
| --- | --- |
| Scored domains | **116 / 116** (0 unreachable) |
| NIST FIPS 203 (`X25519MLKEM768`) adoption | **69%** (80 / 116) |
| Edge/CDN inheritance among FIPS 203 hosts | **78%** (62 / 80 via `edge_cdn`; Cloudflare alone: 22 / 80, 28%) |
| TLS 1.2-only hosts (no TLS 1.3) | **22** (19%), including **2** non-PFS RSA hosts (`stanford.edu`, `energy.gov`) |
| TLS 1.2 downgrade fallback enabled | **100%** |
| Apex-to-WWW Split-Edge Gaps detected | **28** (bare apex non-PQC while canonical `www.` negotiates FIPS 203) |

## Measured Throughput & Compute Profile

Measured on US-egress GitHub Actions `ubuntu-latest` (`--concurrency 4 --per-host-delay 150 --mode deep`):

| Benchmark | Measured Value |
| --- | --- |
| Throughput | **10.79 domains/sec** |
| Per-host latency (p50 / p95) | **128 ms** p50 / **360 ms** p95 |
| CPU cost | **27.3 ms** CPU/domain (**273 CPU-sec** per 10,000 domains) |
| Peak memory (RSS) | **97 MB** |
| Probe error rate | **0.0%** (58 / 58 scored; 10 / 10 native `tls.connect` live-parity pass) |

## Quick Start / CLI Usage

No `npm install` is required on Node.js 20+:

```bash
git clone https://github.com/Sterlites/pqc-wire-probe.git
cd pqc-wire-probe

# Standard fast probe (live mode, <= 1,400 ms budget)
node bin/pqc-probe.mjs cloudflare.com

# Deep probe (classical latency-delta + informational TLS 1.0/1.1 warning telemetry)
node bin/pqc-probe.mjs whitehouse.gov --deep

# Machine-readable JSON output
node bin/pqc-probe.mjs stripe.com --json
```

### Sample CLI Output

```text
$ node bin/pqc-probe.mjs cloudflare.com

PQC Wire Probe — cloudflare.com
========================================
  Status:           Quantum-Safe Transport (FIPS 203) [quantum_safe_transport]
  Score / Grade:    94/100 (A) | HNDL Risk: MODERATE
  Compliance Tier:  NIST FIPS 203 (Standardized ML-KEM)
  Mode / Duration:  live (151 ms)

Transport & Key Exchange (RFC 8446)
  Protocol:         TLSv1.3
  Negotiated Group: X25519MLKEM768 (0x11ec)
  NIST Standard:    NIST FIPS 203 (ML-KEM-768 + X25519)
  HRR Detected:     No
  Middlebox Issue:  No

Legacy Fallback & Attribution
  TLS 1.2 Fallback: Allowed | PFS: ecdhe_pfs (ECDHE-ECDSA-AES128-GCM-SHA256)
  TLS Termination:  edge_cdn (Cloudflare)
```

By contrast, a TLS 1.2-only non-PFS RSA host such as `energy.gov` reports `0/100 (F) | HNDL Risk: CRITICAL | Negotiated Group: RSA (TLS 1.2 No-PFS) | PFS: rsa_no_pfs (AES256-GCM-SHA384)`.

## Programmatic ESM API

Import directly from a local clone:

```js
import { probePqcReadiness, enrichPqcAttribution } from './dist/index.js';

const result = await probePqcReadiness('cloudflare.com', {
  mode: 'live',      // 'live' | 'deep'
  timeoutMs: 1400,
});

console.log({
  host: result.host,
  score: result.pqcScore,
  grade: result.grade,
  group: result.negotiatedGroup,
  code: result.negotiatedGroupCode,
  tier: result.complianceTier,
  hndlRisk: result.hndlRisk,
});
```

Or install directly from GitHub in another Node.js project:

```bash
npm install github:Sterlites/pqc-wire-probe
```

## Architecture & Wire Methodology

`pqc-wire-probe` constructs raw RFC 8446 TLS 1.3 `ClientHello` frames over `node:net` sockets without relying on local OpenSSL binaries, native bindings, or third-party npm packages:

- **Chrome-Aligned Dual Key-Share `ClientHello` (`> 1,460 B`):** Advertises NIST FIPS 203 hybrid and pure ML-KEM named groups (`0x11ec` `X25519MLKEM768`, `0x11eb` `SecP256r1MLKEM768`, `0x11ed` `SecP384r1MLKEM1024`, `0x0200–0x0202` pure ML-KEM) alongside stale pre-standard Kyber drafts (`0x6399`, `0xfe31`) and classical ECDHE (`X25519`, `secp256r1`, `secp384r1`).
- **TCP MSS Fragmentation & Middlebox Intolerance Detection:** Because a hybrid ML-KEM-768 key share (`1,216 B`) pushes the `ClientHello` past a standard 1,460-byte TCP segment (`~1,536 B`), legacy middleboxes and firewalls can drop, reset, or alert on the handshake. When the PQC `ClientHello` fails (TLS alert, timeout, reset, or EOF) while a compact classical `ClientHello` succeeds, the probe flags `middleboxIntolerance: true`.
- **RFC 8446 HelloRetryRequest (HRR) Detection:** Detects the RFC 8446 HRR magic `ServerHello.random` (`CF 21 AD 74 ...`) and records `hrrRequestedGroup`.
- **TLS 1.2 Forward Secrecy & Legacy Protocol Telemetry:** Audits TLS 1.2 fallback ciphers (`ecdhe_pfs` vs. `rsa_no_pfs`) and, in `--deep` mode, records informational TLS 1.0/1.1 acceptance and PQC vs. classical handshake latency delta while preserving **100% deterministic score parity** between `live` and `deep` modes.
- **RFC 6890 Socket-Level IP Guard:** `src/ipGuard.ts` enforces DNS-rebinding-safe lookups blocking RFC 1918, loopback, link-local/metadata, and RFC 6890 documentation ranges (`192.0.0.0/24`, `192.0.2.0/24`) without over-blocking adjacent public IPv4 space (e.g., `192.0.66.0/24`).

## Native `tls.connect` 10-Domain Parity Verification

Verify that raw wire-probe parsing, protocol classification, and `live`/`deep` scoring match Node's native `tls.connect` ground truth across a 10-domain matrix (`cloudflare.com`, `netlify.com`, `stripe.com`, `whitehouse.gov`, `nasa.gov`, `harvard.edu`, `mit.edu`, `stanford.edu`, `google.com`, and `nonexistent99999.invalid`):

```bash
npm run verify:live-parity
```

Run the offline unit test suite (zero dependencies):

```bash
npm test
```

## Independent Verification with OpenSSL 3.5+

Every probe result can be independently verified on any host with OpenSSL 3.5+:

```bash
openssl s_client -connect cloudflare.com:443 -servername cloudflare.com \
  -tls1_3 -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null \
  | grep -E "Protocol|Cipher|Server Temp Key|Peer signature"
```

## Batch Observatory CLI & CC0 Dataset

The `data/` directory contains the latest snapshot of the 116-domain Post-Quantum Readiness Observatory (`data/pqc-index.json`) and seed list (`data/seed-domains.csv`), dedicated to the public domain under **CC0 1.0 Universal** (see `DATA-LICENSE`).

Re-run or extend the batch audit locally:

```bash
node scripts/batch-audit.mjs \
  --input data/seed-domains.csv \
  --out data/pqc-index.json \
  --concurrency 4 \
  --mode deep \
  --per-host-delay 150 \
  --resume
```

### Dataset Schema (`data/pqc-index.json`)

- **Top-level fields:** `version`, `probeVersion` (`2.5.0-rfc8446-fips203`), `license`, `generatedAt`, `methodology`, `policyReference`, `summary` (`totalDomains`, `scoredDomains`, `unreachableCount`, `fips203ReadyCount`, `fips203ReadyPct`, `hndlExposedCount`, `hndlExposedPct`, `tls12FallbackCount`, `tls12FallbackPct`, `avgPqcScore`), `categories`, `entries`.
- **Per-domain entry fields:** `domain`, `probedHost?`, `name`, `category`, `probeStatus`, `probeVersion`, `negotiatedProtocol`, `status`, `complianceTier`, `pqcScore` (`number | null`), `grade`, `hndlRisk`, `negotiatedGroup`, `negotiatedGroupCode`, `nistStandard`, `pqcKeyExchangeSupported`, `tls13Supported`, `tls12FallbackAllowed`, `tls12Cipher`, `tls12PfsPosture`, `tls10Supported?`, `tls11Supported?`, `hrrDetected`, `middleboxIntolerance`, `pqcHandshakeMs`, `classicalHandshakeMs`, `handshakeLatencyDeltaMs`, `terminationLayer`, `terminationProvider`, `keyAlgorithm`, `signatureAlgorithm`, `issuer`, `previousKeyExchange`, `lastChangedAt`, `statusChanged`.

## Licensing

- **Code (`src/`, `dist/`, `bin/`, `scripts/`, `tests/`):** MIT License (`LICENSE`)
- **Dataset (`data/`):** CC0 1.0 Universal Public Domain Dedication (`DATA-LICENSE`)
- **Package Version:** `2.5.0` (Probe `2.5.0-rfc8446-fips203`)

## Repository Status

<!-- REPO-STATUS:START -->
<!-- Auto-generated by GitHub Actions on 2026-12-22 13:48 UTC -->

### Repository Overview

| Metric | Value |
| :--- | :--- |
| **Repository** | `Sterlites/pqc-wire-probe` |
| **Default Branch** | `main` |
| **Total Commits** | 13 |
| **Tracked Files** | 21 files (7 top-level directories) |
| **Latest Commit** | `9198a89` — Add GitHub Actions workflow to update README (2026-12-22) |
| **Last Updated** | 2026-12-22 13:48 UTC |

### File Composition

| Type | Files | Share |
| :--- | ---: | ---: |
| TypeScript | 6 | 30.0% |
| MJS | 4 | 20.0% |
| JSON | 3 | 15.0% |
| JavaScript | 3 | 15.0% |
| No extension | 2 | 10.0% |
| YAML | 1 | 5.0% |
| CSV | 1 | 5.0% |

### Recent Commits

| Commit | Message | Author | Date |
| :--- | :--- | :--- | :--- |
| `9198a89` | Add GitHub Actions workflow to update README | Rohit Dwivedi (RDx) | 2026-12-22 |
| `5a80a05` | chore(sync): update pqc-wire-probe and CC0 observatory dataset | github-actions[bot] | 2026-12-22 |
| `00d4a77` | chore(sync): update pqc-wire-probe and CC0 observatory dataset | github-actions[bot] | 2026-12-22 |
| `26be43e` | chore(sync): update pqc-wire-probe and CC0 observatory dataset | github-actions[bot] | 2026-12-14 |
| `4551852` | chore(sync): update pqc-wire-probe and CC0 observatory dataset | github-actions[bot] | 2026-12-09 |

<details>
<summary><strong>Repository Structure</strong></summary>

```text
├── .github/
│   ├── workflows/
├── bin/
│   ├── pqc-probe.mjs
├── data/
│   ├── pqc-index.json
│   ├── seed-domains.csv
├── dist/
│   ├── index.d.ts
│   ├── index.js
│   ├── ipGuard.d.ts
│   ├── ipGuard.js
│   ├── pqcProbe.d.ts
│   ├── pqcProbe.js
├── scripts/
│   ├── batch-audit.mjs
│   ├── verify-live-parity.mjs
├── src/
│   ├── index.ts
│   ├── ipGuard.ts
│   ├── pqcProbe.ts
├── tests/
│   ├── pqc-probe.test.mjs
├── DATA-LICENSE
├── LICENSE
├── README.md
├── package.json
└── tsconfig.json
```

</details>
<!-- REPO-STATUS:END -->
