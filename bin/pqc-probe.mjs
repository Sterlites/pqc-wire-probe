#!/usr/bin/env node
/**
 * pqc-wire-probe CLI (Zero Dependencies — Node.js >= 20)
 *
 * Usage:
 *   pqc-wire-probe <domain> [--deep] [--json]
 *   pqc-wire-probe --help
 *   pqc-wire-probe --version
 */

import { probePqcReadiness, enrichPqcAttribution, PQC_PROBE_VERSION } from '../dist/index.js';

const PKG_VERSION = '2.5.0';
const DEFAULT_UA = 'pqc-wire-probe/2.5.0 (+https://siteforensic.tech/pqc-index)';

function printHelp() {
  console.log(`pqc-wire-probe v${PKG_VERSION} (probe ${PQC_PROBE_VERSION || '2.5.0-rfc8446-fips203'})

Pure-Node RFC 8446 TLS 1.3 Post-Quantum Cryptography (NIST FIPS 203 ML-KEM) wire probe.

Usage:
  pqc-wire-probe <domain> [options]

Options:
  --deep        Run deep audit mode (classical latency-delta + TLS 1.0/1.1 warning telemetry)
  --json        Emit machine-readable JSON to stdout
  -h, --help    Show this help message
  -v, --version Show version information

Examples:
  pqc-wire-probe cloudflare.com
  pqc-wire-probe whitehouse.gov --deep
  pqc-wire-probe stripe.com --json
`);
}

function normalizeHost(raw) {
  return String(raw || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .toLowerCase();
}

async function fetchHeadHeaders(host, timeoutMs = 2500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`https://${host}/`, {
      method: 'HEAD',
      redirect: 'manual',
      headers: { 'User-Agent': DEFAULT_UA },
      signal: controller.signal,
    });
    const out = {};
    resp.headers.forEach((val, key) => {
      out[key.toLowerCase()] = val;
    });
    return out;
  } catch {
    return {};
  } finally {
    clearTimeout(timer);
  }
}

function formatReport(res) {
  const lines = [];
  const tierMap = {
    fips_203: 'NIST FIPS 203 (Standardized ML-KEM)',
    draft_kyber: 'Stale Pre-Standard Kyber Draft',
    classical_only: 'Classical ECDHE Only (HNDL Exposed)',
    unknown: 'Unknown / Inconclusive',
  };

  lines.push('');
  lines.push(`PQC Wire Probe — ${res.host}`);
  lines.push('='.repeat(Math.max(40, 17 + res.host.length)));
  lines.push(`  Status:           ${res.statusLabel} [${res.status}]`);
  lines.push(`  Score / Grade:    ${res.probeInconclusive || res.pqcScore == null ? 'N/A' : `${res.pqcScore}/100 (${res.grade})`} | HNDL Risk: ${res.hndlRisk}`);
  lines.push(`  Compliance Tier:  ${tierMap[res.complianceTier || 'unknown'] || res.complianceTier}`);
  lines.push(`  Mode / Duration:  ${res.probeMode || 'live'} (${res.probeDurationMs} ms)`);
  lines.push('');
  lines.push('Transport & Key Exchange (RFC 8446)');
  lines.push(`  Protocol:         ${res.negotiatedProtocol || (res.tls13Supported ? 'TLSv1.3' : 'Unknown')}`);
  lines.push(
    `  Negotiated Group: ${res.negotiatedGroup || 'Unknown'}${res.negotiatedGroupCode ? ` (${res.negotiatedGroupCode})` : ''}`
  );
  if (res.nistStandard) {
    lines.push(`  NIST Standard:    ${res.nistStandard}`);
  }
  lines.push(`  HRR Detected:     ${res.hrrDetected ? `Yes (requested ${res.hrrRequestedGroup || 'retry'})` : 'No'}`);
  lines.push(
    `  Middlebox Issue:  ${res.middleboxIntolerance ? `Yes (${res.middleboxFailureReason || 'PQC ClientHello dropped'})` : 'No'}`
  );
  if (res.wireFallbackUsed) {
    lines.push('  Wire Fallback:    Used native tls.connect verification');
  }
  if (typeof res.pqcHandshakeMs === 'number' || typeof res.classicalHandshakeMs === 'number') {
    const pqcMs = typeof res.pqcHandshakeMs === 'number' ? `${res.pqcHandshakeMs} ms` : 'n/a';
    const clsMs = typeof res.classicalHandshakeMs === 'number' ? `${res.classicalHandshakeMs} ms` : 'n/a';
    const delta = typeof res.handshakeLatencyDeltaMs === 'number'
      ? ` (${res.handshakeLatencyDeltaMs >= 0 ? '+' : ''}${res.handshakeLatencyDeltaMs} ms delta)`
      : '';
    lines.push(`  Handshake Timing: PQC ${pqcMs} | Classical ${clsMs}${delta}`);
  }

  lines.push('');
  lines.push('Legacy Fallback & Attribution');
  lines.push(
    `  TLS 1.2 Fallback: ${res.tls12FallbackAllowed === null ? 'Unknown' : res.tls12FallbackAllowed ? 'Allowed' : 'Disabled'} | PFS: ${res.tls12PfsPosture || 'unknown'}${res.tls12Cipher ? ` (${res.tls12Cipher})` : ''}`
  );
  if (typeof res.tls10Supported === 'boolean' || typeof res.tls11Supported === 'boolean') {
    lines.push(
      `  Legacy TLS 1.0/1.1: TLS 1.0=${res.tls10Supported ? 'SUPPORTED (warning)' : 'disabled'} | TLS 1.1=${res.tls11Supported ? 'SUPPORTED (warning)' : 'disabled'}`
    );
  }
  const edgeLabel = res.terminationProvider
    ? `${res.terminationLayer} (${res.terminationProvider})`
    : (res.terminationLayer || 'unknown');
  lines.push(`  TLS Termination:  ${edgeLabel}`);

  if (res.certificate) {
    lines.push('');
    lines.push('WebPKI Certificate (Authentication)');
    lines.push(`  Issuer:           ${res.certificate.issuer || 'Unknown'}`);
    lines.push(
      `  Public Key:       ${res.certificate.keyAlgorithm || 'Unknown'}${res.certificate.keyBits ? ` ${res.certificate.keyBits}-bit` : ''}${res.certificate.signatureAlgorithm ? ` | Sig: ${res.certificate.signatureAlgorithm}` : ''}`
    );
    if (res.certificate.daysRemaining !== null && res.certificate.daysRemaining !== undefined) {
      lines.push(`  Days Remaining:   ${res.certificate.daysRemaining}`);
    }
  }

  if (Array.isArray(res.scoreBreakdown) && res.scoreBreakdown.length > 0) {
    lines.push('');
    lines.push('Deterministic Score Breakdown');
    for (const item of res.scoreBreakdown) {
      const sign = item.delta > 0 ? `+${item.delta}` : String(item.delta);
      lines.push(`  [${sign.padStart(4)}] ${item.factor}: ${item.detail}`);
    }
  }

  lines.push('');
  lines.push('Independent OpenSSL 3.5+ Verification');
  lines.push(
    `  openssl s_client -connect ${res.host}:443 -servername ${res.host} -tls1_3 -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null | grep -E "Protocol|Cipher|Server Temp Key|Peer signature"`
  );
  lines.push('');
  return lines.join('\n');
}

async function main() {
  const args = process.argv.slice(2);
  let target = null;
  let deep = false;
  let jsonOut = false;

  for (const arg of args) {
    if (arg === '-h' || arg === '--help') {
      printHelp();
      process.exit(0);
    } else if (arg === '-v' || arg === '--version') {
      console.log(`pqc-wire-probe v${PKG_VERSION} (probe ${PQC_PROBE_VERSION || '2.5.0-rfc8446-fips203'})`);
      process.exit(0);
    } else if (arg === '--deep') {
      deep = true;
    } else if (arg === '--json') {
      jsonOut = true;
    } else if (!arg.startsWith('-') && !target) {
      target = normalizeHost(arg);
    }
  }

  if (!target || !target.includes('.')) {
    console.error('Error: Please provide a valid domain name (e.g. pqc-wire-probe cloudflare.com).');
    console.error('Run "pqc-wire-probe --help" for usage.');
    process.exit(1);
  }

  const mode = deep ? 'deep' : 'live';
  const timeoutMs = deep ? 4500 : 1400;

  const [rawRes, headHeaders] = await Promise.all([
    probePqcReadiness(target, { mode, timeoutMs }),
    fetchHeadHeaders(target, 2500),
  ]);

  const enriched = enrichPqcAttribution(rawRes, { headers: headHeaders }) || rawRes;

  if (jsonOut) {
    console.log(JSON.stringify(enriched, null, 2));
  } else {
    console.log(formatReport(enriched));
  }
}

main().catch((err) => {
  console.error(`[pqc-wire-probe] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
