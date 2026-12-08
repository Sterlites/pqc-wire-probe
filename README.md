# pqc-wire-probe

Zero-dependency pure-Node.js (`>= 20.0.0`) RFC 8446 TLS 1.3 Post-Quantum Cryptography (NIST FIPS 203 ML-KEM) wire probe, live-parity verifier, batch observatory CLI, and CC0 dataset.

Live public observatory: **https://siteforensic.tech/pqc-index**

## Architecture & Wire Methodology

`pqc-wire-probe` constructs raw RFC 8446 TLS 1.3 `ClientHello` frames over `node:net` sockets without relying on local OpenSSL binaries, native bindings, or third-party npm packages:

- **Chrome-Aligned Dual Key-Share `ClientHello` (`> 1,460 B`):** Advertises NIST FIPS 203 hybrid and pure ML-KEM named groups (`0x11ec` `X25519MLKEM768`, `0x11eb` `SecP256r1MLKEM768`, `0x11ed` `SecP384r1MLKEM1024`, `0x0200–0x0202` pure ML-KEM) alongside stale pre-standard Kyber drafts (`0x6399`, `0xfe31`) and classical ECDHE (`X25519`, `secp256r1`, `secp384r1`).
- **TCP MSS Fragmentation & Middlebox Intolerance Detection:** Because a hybrid ML-KEM-768 key share (`1,216 B`) pushes the `ClientHello` past a standard 1,460-byte TCP segment (`~1,536 B`), legacy middleboxes and firewalls can drop, reset, or alert on the handshake. When the PQC `ClientHello` fails (TLS alert, timeout, reset, or EOF) while a compact classical `ClientHello` succeeds, the probe flags `middleboxIntolerance: true`.
- **RFC 8446 HelloRetryRequest (HRR) Detection:** Detects the RFC 8446 HRR magic `ServerHello.random` (`CF 21 AD 74 ...`) and records `hrrRequestedGroup`.
- **TLS 1.2 Forward Secrecy & Legacy Protocol Telemetry:** Audits TLS 1.2 fallback ciphers (`ecdhe_pfs` vs. `rsa_no_pfs`) and, in `--deep` mode, records informational TLS 1.0/1.1 acceptance and PQC vs. classical handshake latency delta while preserving **100% deterministic score parity** between `live` and `deep` modes.
- **RFC 6890 Socket-Level IP Guard:** `src/ipGuard.ts` enforces DNS-rebinding-safe lookups blocking RFC 1918, loopback, link-local/metadata, and RFC 6890 documentation ranges (`192.0.0.0/24`, `192.0.2.0/24`) while permitting public `192.0.66.0/24` space.

## CLI Usage

No `npm install` is required when running from this repository on Node.js 20+:

```bash
# Standard fast probe (live mode, <= 1,400 ms budget)
node bin/pqc-probe.mjs cloudflare.com

# Deep probe (classical latency-delta + informational TLS 1.0/1.1 warning telemetry)
node bin/pqc-probe.mjs whitehouse.gov --deep

# Machine-readable JSON output
node bin/pqc-probe.mjs stripe.com --json
```

## Programmatic ESM API

```js
import { probePqcReadiness, enrichPqcAttribution } from 'pqc-wire-probe';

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

The `data/` directory contains the latest snapshot of the 58-domain Post-Quantum Readiness Observatory (`data/pqc-index.json`) and seed list (`data/seed-domains.csv`), dedicated to the public domain under **CC0 1.0 Universal** (see `DATA-LICENSE`).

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
