#!/usr/bin/env node
/**
 * Automated Live-Parity PQC Engine Verifier
 *
 * Compares pqc-wire-probe (probePqcReadiness) (live + deep modes) against Node's native
 * tls.connect ground truth across a diverse 10-domain matrix so wire-probe regressions,
 * false SSRF/unreachable blocks, protocol mismatches, or live/deep score drift are caught
 * automatically before publishing data/pqc-index.json.
 *
 * Usage:
 *   npm run verify:live-parity
 */

import tls from 'node:tls';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { probePqcReadiness, enrichPqcAttribution } from '../dist/index.js';
import { fetchHeadAttributionHeaders } from './batch-audit.mjs';

const TEST_MATRIX = [
  { host: 'cloudflare.com', expectCdn: true },
  { host: 'netlify.com', expectCdn: true },
  { host: 'stripe.com', expectCdn: false },
  { host: 'whitehouse.gov', expectCdn: false },
  { host: 'nasa.gov', expectCdn: false },
  { host: 'harvard.edu', expectCdn: false },
  { host: 'mit.edu', expectCdn: false },
  { host: 'stanford.edu', expectCdn: false },
  { host: 'google.com', expectCdn: false },
  { host: 'nonexistent99999.invalid', expectInvalid: true },
];

function nativeTlsGroundTruth(host, timeoutMs = 4500) {
  return new Promise((resolve) => {
    let settled = false;
    let sock = null;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { sock?.destroy(); } catch { /* ignore */ }
      resolve(val);
    };
    const timer = setTimeout(() => finish({ reachable: false, protocol: null, issuer: null, error: 'timeout' }), timeoutMs);
    try {
      sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false }, () => {
        const cert = sock.getPeerCertificate(true);
        const issuer = cert?.issuer?.O ? String(cert.issuer.O) : cert?.issuer?.CN ? String(cert.issuer.CN) : null;
        finish({
          reachable: true,
          protocol: sock.getProtocol() || null,
          cipher: sock.getCipher()?.name || null,
          issuer,
        });
      });
      sock.on('error', (err) => finish({ reachable: false, protocol: null, issuer: null, error: err?.code || err?.message }));
      sock.setTimeout(timeoutMs, () => finish({ reachable: false, protocol: null, issuer: null, error: 'socket_timeout' }));
    } catch (err) {
      finish({ reachable: false, protocol: null, issuer: null, error: err?.message || 'exception' });
    }
  });
}

const budgets = { live: 1350, deep: 4500 };

function describeScore(result) {
  const cert = result.certificate;
  const validity = cert?.valid === true ? 'valid' : cert?.valid === false ? 'invalid' : 'unverified';
  const fallback = result.middleboxIntolerance ? 'middlebox' : result.wireFallbackUsed ? 'native' : 'none';
  return `${result.pqcScore ?? 'N/A'} ${result.grade} [${result.negotiatedGroup}, ${fallback}, ${result.negotiatedProtocol}, cert=${validity}, key=${cert?.keyAlgorithm ?? 'unknown'}, TLS1.2=${result.tls12PfsPosture}]`;
}

export async function verifyScoreParity(host, live, deep, probe = probePqcReadiness) {
  const failures = [];
  // Recheck only an incomplete observation, in isolation with its original budget.
  // Never retry a completed score mismatch or accept a different transport as a recovery.
  async function complete(result, mode) {
    if (result.scoreUnavailableReason !== 'certificate_unavailable') return result;
    console.warn(`[verify-pqc-live-parity] ${host}: ${mode} certificate unavailable, retrying once.`);
    const retry = await probe(host, { mode, timeoutMs: budgets[mode] });
    if (retry.probeInconclusive || !Number.isFinite(retry.pqcScore) ||
        retry.negotiatedProtocol !== result.negotiatedProtocol || retry.negotiatedGroup !== result.negotiatedGroup) {
      failures.push(`${mode} certificate retry failed or transport changed (${describeScore(result)} -> ${describeScore(retry)})`);
    }
    return retry;
  }

  const liveRes = await complete(live, 'live');
  const deepRes = await complete(deep, 'deep');
  if (!liveRes.probeInconclusive && !deepRes.probeInconclusive) {
    if (!Number.isFinite(liveRes.pqcScore) || !Number.isFinite(deepRes.pqcScore) ||
        liveRes.pqcScore !== deepRes.pqcScore || liveRes.grade !== deepRes.grade) {
      failures.push(`live/deep score drift (live=${describeScore(liveRes)}, deep=${describeScore(deepRes)})`);
    }
  }
  return { liveRes, deepRes, failures };
}

async function main() {
  // 0. Detect sandbox TLS-intercepting proxy and exit 0 cleanly with a clear warning
  const proxyProbe = await nativeTlsGroundTruth('cloudflare.com', 3500);
  if (proxyProbe.reachable && /google cloud managed service/i.test(String(proxyProbe.issuer || ''))) {
    console.warn(
      '[verify-pqc-live-parity] WARNING: Detected TLS-intercepting sandbox proxy (issuer: Google Cloud Managed Service). Skipping live-parity assertions; run from a direct-egress host or GitHub Actions.'
    );
    process.exit(0);
  }

  const rows = [];
  const failures = [];

  for (const item of TEST_MATRIX) {
    const { host, expectCdn, expectInvalid } = item;
    if (expectInvalid) {
      const [liveRes, deepRes] = await Promise.all([
        probePqcReadiness(host, { mode: 'live', timeoutMs: 1350 }),
        probePqcReadiness(host, { mode: 'deep', timeoutMs: 3000 }),
      ]);
      const ok = Boolean(liveRes.probeInconclusive) && Boolean(deepRes.probeInconclusive);
      rows.push({
        host,
        nativeProto: 'INVALID',
        liveProto: liveRes.probeInconclusive ? 'UNREACHABLE' : String(liveRes.negotiatedProtocol),
        liveScore: liveRes.probeInconclusive ? 'N/A' : liveRes.pqcScore,
        deepScore: deepRes.probeInconclusive ? 'N/A' : deepRes.pqcScore,
        edge: 'n/a',
        pass: ok ? 'PASS' : 'FAIL',
      });
      if (!ok) {
        failures.push(`${host}: expected probeInconclusive=true for invalid host`);
      }
      continue;
    }

    const [nativeTruth, liveResRaw, deepResRaw, headHeaders] = await Promise.all([
      nativeTlsGroundTruth(host, 5000),
      probePqcReadiness(host, { mode: 'live', timeoutMs: budgets.live }),
      probePqcReadiness(host, { mode: 'deep', timeoutMs: budgets.deep }),
      fetchHeadAttributionHeaders(host, 2500),
    ]);

    const pair = await verifyScoreParity(host, liveResRaw, deepResRaw);
    const liveRes = enrichPqcAttribution(pair.liveRes, { headers: headHeaders }) || pair.liveRes;
    const deepRes = enrichPqcAttribution(pair.deepRes, { headers: headHeaders }) || pair.deepRes;
    const hostFailures = pair.failures;

    // 1. Zero false unreachables: any host reachable via native tls.connect must NOT be inconclusive in deep mode
    if (nativeTruth.reachable && deepRes.probeInconclusive) {
      hostFailures.push(`false unreachable (native tls.connect succeeded with ${nativeTruth.protocol})`);
    }

    // 2. Protocol parity: negotiated TLS version matches native tls.connect
    if (nativeTruth.reachable && nativeTruth.protocol && deepRes.negotiatedProtocol) {
      if (nativeTruth.protocol !== deepRes.negotiatedProtocol) {
        hostFailures.push(`protocol mismatch (native=${nativeTruth.protocol}, deep=${deepRes.negotiatedProtocol})`);
      }
    }

    // 3. Report transport diagnostics alongside the independently checked scores.
    const liveGroup = liveRes.negotiatedGroup || (liveRes.probeInconclusive ? 'N/A' : 'Unknown');
    const deepGroup = deepRes.negotiatedGroup || (deepRes.probeInconclusive ? 'N/A' : 'Unknown');
    const liveFallback = liveRes.middleboxIntolerance
      ? `fallback:${liveRes.middleboxFailureReason || 'unknown'}`
      : liveRes.wireFallbackUsed
        ? 'wire_fallback'
        : 'none';
    const deepFallback = deepRes.middleboxIntolerance
      ? `fallback:${deepRes.middleboxFailureReason || 'unknown'}`
      : deepRes.wireFallbackUsed
        ? 'wire_fallback'
        : 'none';

    // 4. Attribution sanity on known CDNs
    if (expectCdn && deepRes.terminationLayer !== 'edge_cdn') {
      hostFailures.push(`expected terminationLayer='edge_cdn', got '${deepRes.terminationLayer}'`);
    }

    rows.push({
      host,
      nativeProto: nativeTruth.reachable ? nativeTruth.protocol : 'UNREACHABLE',
      liveProto: liveRes.probeInconclusive ? 'TIMEOUT' : (liveRes.negotiatedProtocol || 'Unknown'),
      liveScore: liveRes.pqcScore == null ? 'N/A' : `${liveRes.pqcScore} (${liveRes.grade})`,
      deepScore: deepRes.pqcScore == null ? 'N/A' : `${deepRes.pqcScore} (${deepRes.grade})`,
      liveGroup,
      deepGroup,
      liveFallback,
      deepFallback,
      edge: deepRes.terminationProvider ? `${deepRes.terminationLayer}:${deepRes.terminationProvider}` : deepRes.terminationLayer,
      pass: hostFailures.length === 0 ? 'PASS' : 'FAIL',
    });

    for (const f of hostFailures) {
      failures.push(`${host}: ${f}`);
    }
  }

  console.log('\n=== PQC Live-Parity Verification Matrix ===');
  console.table(rows);

  if (failures.length > 0) {
    console.error('\n[verify-pqc-live-parity] FAILED:');
    for (const f of failures) {
      console.error(`  ✗ ${f}`);
    }
    process.exit(1);
  }

  console.log('[verify-pqc-live-parity] ALL LIVE-PARITY ASSERTIONS PASSED.');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error('[verify-pqc-live-parity] Fatal error:', err);
    process.exit(1);
  });
}
