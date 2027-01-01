#!/usr/bin/env node
/**
 * State of Post-Quantum Readiness Observatory — Resumable, Polite Batch-Audit CLI
 *
 * Reuses SiteForensic's pure-Node RFC 8446 TLS 1.3 NIST FIPS 203 wire probe (probePqcReadiness)
 * with bounded concurrency, per-host pacing, checkpoint/resume support, longitudinal drift tracking,
 * proxy-artifact protection, and end-of-run throughput / f(dollars) cost-modeling telemetry.
 *
 * Flags:
 *   --input <domains.csv|txt>   Curated CSV (domain,name,category) or newline-delimited domains
 *   --out <path>                Output JSON path (default: data/pqc-index.json)
 *   --concurrency <n>           Max concurrent probes (default: 4)
 *   --mode <live|deep>          Probe depth profile (default: deep)
 *   --resume                    Skip domains already completed in checkpoint / existing output
 *   --per-host-delay <ms>       Polite delay between worker tasks in ms (default: 150)
 *   --allow-proxy               Override proxy-artifact write guard (never use for production data)
 *
 * Usage:
 *   node scripts/batch-audit.mjs \
 *     --input data/seed-domains.csv --out data/pqc-index.json \
 *     --concurrency 4 --mode deep --per-host-delay 150 --resume
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DEFAULT_INPUT_FILE = path.join(ROOT, 'data', 'seed-domains.csv');
const DEFAULT_OUT_FILE = path.join(ROOT, 'data', 'pqc-index.json');
export const CURRENT_PROBE_VERSION = '2.5.0-rfc8446-fips203';
const AGENT_UA =
  'Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)';

export const CURATED_DOMAINS = [
  // Cloud & Edge Infrastructure
  { domain: 'cloudflare.com', name: 'Cloudflare', category: 'Cloud & Edge' },
  { domain: 'netlify.com', name: 'Netlify', category: 'Cloud & Edge' },
  { domain: 'vercel.com', name: 'Vercel', category: 'Cloud & Edge' },
  { domain: 'fastly.com', name: 'Fastly', category: 'Cloud & Edge' },
  { domain: 'github.com', name: 'GitHub', category: 'Cloud & Edge' },

  // Frontier AI & Developer Tools
  { domain: 'openai.com', name: 'OpenAI', category: 'Frontier AI & DevTools' },
  { domain: 'anthropic.com', name: 'Anthropic', category: 'Frontier AI & DevTools' },
  { domain: 'huggingface.co', name: 'Hugging Face', category: 'Frontier AI & DevTools' },
  { domain: 'linear.app', name: 'Linear', category: 'Frontier AI & DevTools' },

  // Fintech & Enterprise SaaS
  { domain: 'stripe.com', name: 'Stripe', category: 'Fintech & SaaS' },
  { domain: 'coinbase.com', name: 'Coinbase', category: 'Fintech & SaaS' },
  { domain: 'shopify.com', name: 'Shopify', category: 'Fintech & SaaS' },
  { domain: 'figma.com', name: 'Figma', category: 'Fintech & SaaS' },
  { domain: 'notion.so', name: 'Notion', category: 'Fintech & SaaS' },

  // Tech Ecosystems & Policy
  { domain: 'producthunt.com', name: 'Product Hunt', category: 'Tech Ecosystems' },
  { domain: 'intro.co', name: 'Intro.co', category: 'Tech Ecosystems' },
  { domain: 'noexcuses.tech', name: 'No Excuses Fund', category: 'Tech Ecosystems' },
  { domain: 'ycombinator.com', name: 'Y Combinator', category: 'Tech Ecosystems' },
  { domain: 'cisa.gov', name: 'CISA (U.S. Gov)', category: 'Tech Ecosystems' },

  // Global Platforms
  { domain: 'google.com', name: 'Google', category: 'Global Platforms' },
  { domain: 'apple.com', name: 'Apple', category: 'Global Platforms' },
  { domain: 'microsoft.com', name: 'Microsoft', category: 'Global Platforms' },
  { domain: 'amazon.com', name: 'Amazon', category: 'Global Platforms' },
  { domain: 'wikipedia.org', name: 'Wikipedia', category: 'Global Platforms' },
];

export function parseCliArgs(argv) {
  const opts = {
    input: null,
    out: DEFAULT_OUT_FILE,
    concurrency: 4,
    mode: 'deep',
    resume: false,
    force: false,
    perHostDelayMs: 150,
    viaApiUrl: null,
    allowProxy: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--resume') {
      opts.resume = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--allow-proxy') {
      opts.allowProxy = true;
    } else if (arg.startsWith('--input=')) {
      opts.input = arg.slice('--input='.length);
    } else if (arg === '--input' && argv[i + 1]) {
      opts.input = argv[++i];
    } else if (arg.startsWith('--out=')) {
      opts.out = path.resolve(argv[i].slice('--out='.length));
    } else if (arg === '--out' && argv[i + 1]) {
      opts.out = path.resolve(argv[++i]);
    } else if (arg.startsWith('--concurrency=')) {
      opts.concurrency = Math.max(1, Math.min(32, Number(arg.slice('--concurrency='.length)) || 4));
    } else if (arg === '--concurrency' && argv[i + 1]) {
      opts.concurrency = Math.max(1, Math.min(32, Number(argv[++i]) || 4));
    } else if (arg.startsWith('--mode=')) {
      opts.mode = arg.slice('--mode='.length) === 'live' ? 'live' : 'deep';
    } else if (arg === '--mode' && argv[i + 1]) {
      opts.mode = argv[++i] === 'live' ? 'live' : 'deep';
    } else if (arg.startsWith('--per-host-delay=')) {
      opts.perHostDelayMs = Math.max(0, Number(arg.slice('--per-host-delay='.length)) || 0);
    } else if (arg === '--per-host-delay' && argv[i + 1]) {
      opts.perHostDelayMs = Math.max(0, Number(argv[++i]) || 0);
    } else if (arg.startsWith('--via-api=')) {
      opts.viaApiUrl = arg.slice('--via-api='.length);
    }
  }
  return opts;
}

/**
 * Parses either a CSV file (domain,name,category) or plain newline-delimited domain list (.txt).
 */
export function parseDomainInput(rawText) {
  const lines = String(rawText || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  if (lines.length === 0) return [];

  const firstLower = lines[0].toLowerCase();
  const hasHeader = firstLower.startsWith('domain,') || firstLower === 'domain';
  const dataLines = hasHeader ? lines.slice(1) : lines;

  const seen = new Set();
  const items = [];
  for (const line of dataLines) {
    const parts = line.split(',').map((p) => p.trim().replace(/^"|"$/g, ''));
    const domain = (parts[0] || '')
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .split(':')[0]
      .toLowerCase();
    if (!domain || !domain.includes('.') || seen.has(domain)) continue;
    seen.add(domain);
    items.push({
      domain,
      name: parts[1] || domain,
      category: parts[2] || 'General Web',
    });
  }
  return items;
}

/**
 * Computes longitudinal drift metadata by comparing a newly scanned entry against
 * a prior snapshot entry for the same domain.
 */
export function computeDriftFields(prevEntry, newEntry, nowIso) {
  if (!prevEntry) {
    return {
      previousKeyExchange: null,
      lastChangedAt: null,
      statusChanged: false,
    };
  }
  const prevGroup = prevEntry.negotiatedGroup || null;
  const currGroup = newEntry.negotiatedGroup || null;
  const changed = Boolean(prevGroup && currGroup && prevGroup !== currGroup) || prevEntry.status !== newEntry.status;

  if (changed) {
    return {
      previousKeyExchange: prevGroup,
      lastChangedAt: nowIso,
      statusChanged: true,
    };
  }

  return {
    previousKeyExchange: prevEntry.previousKeyExchange || null,
    lastChangedAt: prevEntry.lastChangedAt || null,
    statusChanged: false,
  };
}

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'nhs.uk', 'mod.uk',
  'com.au', 'gov.au', 'edu.au', 'org.au', 'net.au',
  'co.jp', 'go.jp', 'ac.jp', 'or.jp', 'ne.jp',
  'com.br', 'gov.br', 'org.br', 'edu.br',
  'co.in', 'gov.in', 'nic.in', 'ac.in', 'org.in',
  'co.nz', 'govt.nz', 'ac.nz',
  'com.sg', 'gov.sg', 'edu.sg',
  'co.za', 'gov.za', 'ac.za',
  'com.mx', 'gob.mx', 'edu.mx',
  'gc.ca', 'gov.ca',
]);

export function extractRegistrableDomain(hostname) {
  const clean = String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

/**
 * Extracts a canonical redirect target hostname if and only if Location points to a distinct
 * hostname under the same registrable domain (e.g., irs.gov -> www.irs.gov).
 */
export function extractSameRegistrableRedirectHost(originDomain, locationHeader) {
  if (!originDomain || !locationHeader) return null;
  const cleanOrigin = String(originDomain).trim().toLowerCase().replace(/\.+$/, '');
  const rawLoc = Array.isArray(locationHeader) ? locationHeader[0] : String(locationHeader);
  const trimmedLoc = rawLoc.trim();
  if (!trimmedLoc) return null;
  try {
    const resolved = new URL(trimmedLoc, `https://${cleanOrigin}/`);
    if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') return null;
    const targetHost = resolved.hostname.toLowerCase().replace(/\.+$/, '');
    if (!targetHost || targetHost === cleanOrigin) return null;
    const isWwwPair = targetHost === `www.${cleanOrigin}` || cleanOrigin === `www.${targetHost}`;
    if (!isWwwPair && extractRegistrableDomain(targetHost) !== extractRegistrableDomain(cleanOrigin)) return null;
    return targetHost;
  } catch {
    return null;
  }
}

export function buildRedirectTargetPqcSummary(primaryRes, redirectRes, redirectHost) {
  if (!primaryRes || !redirectRes || isProbeUnreachable(redirectRes)) return null;
  const host = String(redirectRes.host || redirectHost || '').trim().toLowerCase();
  if (!host) return null;
  const negotiatedProtocol =
    redirectRes.negotiatedProtocol ||
    redirectRes.certificate?.protocol ||
    (redirectRes.tls13Supported ? 'TLSv1.3' : redirectRes.tls12FallbackAllowed ? 'TLSv1.2' : 'Unknown');
  const apexSplitGap =
    !primaryRes.pqcKeyExchangeSupported && Boolean(redirectRes.pqcKeyExchangeSupported);

  return {
    host,
    pqcScore: typeof redirectRes.pqcScore === 'number' ? redirectRes.pqcScore : null,
    grade: redirectRes.grade || 'N/A',
    negotiatedProtocol,
    negotiatedGroup: redirectRes.negotiatedGroup ?? null,
    negotiatedGroupCode: redirectRes.negotiatedGroupCode ?? null,
    complianceTier: redirectRes.complianceTier || 'unknown',
    terminationLayer: redirectRes.terminationLayer || 'unknown',
    terminationProvider: redirectRes.terminationProvider ?? null,
    apexSplitGap,
  };
}

export function shouldSkipOnResume(existingEntry, currentProbeVersion = CURRENT_PROBE_VERSION) {
  if (!existingEntry) return false;
  if (existingEntry.probeStatus === 'unreachable' || existingEntry.status === 'probe_inconclusive') return false;
  if (existingEntry.pqcScore === null || existingEntry.pqcScore === undefined) return false;
  if (!existingEntry.probeVersion || existingEntry.probeVersion !== currentProbeVersion) return false;
  if (existingEntry.dualEndpointChecked !== true) return false;
  return true;
}

export function isProbeUnreachable(res) {
  if (!res) return true;
  if (res.probeInconclusive === true || res.status === 'probe_inconclusive') return true;
  const hasAnyProtocol = Boolean(res.tls13Supported || res.tls12FallbackAllowed === true || res.negotiatedProtocol);
  const hasAnyCert = Boolean(res.certificate?.valid || res.certificate?.issuer || res.certificate?.keyAlgorithm);
  return !hasAnyProtocol && !hasAnyCert;
}

// A failed probe records elapsed time for each attempt without a handshake delta.
// Older observations store both kinds of duration under the handshake keys.
export function publicProbeTimings(raw, status) {
  if (status === 'awaiting_result') return {};
  if (status === 'inconclusive') {
    const duration = ms => Number.isFinite(ms) && ms >= 0 ? ms : undefined;
    return {
      pqcAttemptDurationMs: duration(raw?.pqcAttemptDurationMs ?? raw?.pqcHandshakeMs),
      classicalAttemptDurationMs: duration(raw?.classicalAttemptDurationMs ?? raw?.classicalHandshakeMs),
    };
  }
  return {
    pqcHandshakeMs: Number.isFinite(raw?.pqcHandshakeMs) ? raw.pqcHandshakeMs : null,
    classicalHandshakeMs: Number.isFinite(raw?.classicalHandshakeMs) ? raw.classicalHandshakeMs : null,
    handshakeLatencyDeltaMs: Number.isFinite(raw?.handshakeLatencyDeltaMs) ? raw.handshakeLatencyDeltaMs : null,
  };
}

export function normalizePqcEntry(
  item,
  res,
  prevEntry = null,
  nowIso = new Date().toISOString(),
  probedHost = null
) {
  const unreachable = isProbeUnreachable(res);
  const hasScore = !unreachable && Number.isFinite(res?.pqcScore);
  const base = {
    domain: item.domain,
    ...(probedHost && probedHost !== item.domain ? { probedHost } : {}),
    name: item.name,
    category: item.category,
    probeStatus: unreachable ? 'unreachable' : 'ok',
    probeVersion: CURRENT_PROBE_VERSION,
    observedAt: unreachable ? null : nowIso,
    negotiatedProtocol: unreachable ? null : (res?.negotiatedProtocol || (res?.tls13Supported ? 'TLSv1.3' : res?.tls12FallbackAllowed ? 'TLSv1.2' : null)),
    status: unreachable ? 'probe_inconclusive' : (res?.status || 'legacy_critical'),
    statusLabel: unreachable ? 'Unreachable / Timed Out' : (res?.statusLabel || 'Probe Unavailable'),
    complianceTier: unreachable
      ? 'unknown'
      : (res?.complianceTier || (res?.status === 'quantum_safe_transport' ? 'fips_203' : 'unknown')),
    pqcScore: hasScore ? res.pqcScore : null,
    grade: hasScore ? (res?.grade || 'F') : 'N/A',
    ...(!unreachable && res?.scoreUnavailableReason ? { scoreUnavailableReason: res.scoreUnavailableReason } : {}),
    hndlRisk: unreachable ? 'UNKNOWN' : (res?.hndlRisk || 'CRITICAL'),
    negotiatedGroup: unreachable ? 'Unknown' : (res?.negotiatedGroup || 'Unknown'),
    negotiatedGroupCode: unreachable ? null : (res?.negotiatedGroupCode || null),
    nistStandard: unreachable ? null : (res?.nistStandard || null),
    pqcKeyExchangeSupported: unreachable ? false : Boolean(res?.pqcKeyExchangeSupported),
    tls13Supported: unreachable ? false : Boolean(res?.tls13Supported),
    tls12FallbackAllowed: unreachable ? null : (typeof res?.tls12FallbackAllowed === 'boolean' ? res.tls12FallbackAllowed : null),
    tls12Cipher: unreachable ? null : (res?.tls12Cipher || null),
    tls12PfsPosture: unreachable ? 'unknown' : (res?.tls12PfsPosture || 'unknown'),
    ...(typeof res?.tls10Supported === 'boolean' ? { tls10Supported: res.tls10Supported } : {}),
    ...(typeof res?.tls11Supported === 'boolean' ? { tls11Supported: res.tls11Supported } : {}),
    hrrDetected: unreachable ? false : Boolean(res?.hrrDetected),
    hrrRequestedGroup: unreachable ? null : (res?.hrrRequestedGroup || null),
    middleboxIntolerance: unreachable ? false : Boolean(res?.middleboxIntolerance),
    middleboxFailureReason: unreachable ? null : (res?.middleboxFailureReason || null),
    ...(res?.wireFallbackUsed ? { wireFallbackUsed: true } : {}),
    ...publicProbeTimings(res, unreachable ? 'inconclusive' : 'measured'),
    terminationLayer: unreachable ? 'unknown' : (res?.terminationLayer || 'unknown'),
    terminationProvider: unreachable ? null : (res?.terminationProvider || null),
    keyAlgorithm: unreachable ? null : (res?.certificate?.keyAlgorithm || null),
    signatureAlgorithm: unreachable ? null : (res?.certificate?.signatureAlgorithm || null),
    issuer: unreachable ? null : (res?.certificate?.issuer || null),
    probeDurationMs: typeof res?.probeDurationMs === 'number' ? res.probeDurationMs : 0,
    dualEndpointChecked: true,
    ...(res?.redirectTargetPqc ? { redirectTargetPqc: res.redirectTargetPqc } : {}),
  };

  const drift = computeDriftFields(prevEntry, base, nowIso);
  return { ...base, ...drift };
}

export function computeBatchTelemetry({ durationsMs, totalAttempted, errorCount, middleboxIntolerantCount, wallClockMs, cpuMicros, peakRssBytes }) {
  const sorted = [...durationsMs].filter((d) => typeof d === 'number' && Number.isFinite(d)).sort((a, b) => a - b);
  const percentile = (p) => {
    if (sorted.length === 0) return 0;
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
    return Math.round(sorted[idx]);
  };
  const domainsScanned = totalAttempted - errorCount;
  const elapsedSec = Math.max(0.001, wallClockMs / 1000);
  const domainsPerSec = Number((domainsScanned / elapsedSec).toFixed(2));
  const errorRate = totalAttempted > 0 ? Number(((errorCount / totalAttempted) * 100).toFixed(2)) : 0;
  const cpuSecPerDomain = domainsScanned > 0 ? (cpuMicros / 1_000_000) / domainsScanned : 0;
  const estimatedCpuSecPer10k = Math.round(cpuSecPerDomain * 10000);
  const estimatedPeakRssMb = Math.round(peakRssBytes / (1024 * 1024));

  return {
    domainsScanned,
    totalAttempted,
    errorCount,
    errorRate,
    domainsPerSec,
    p50Ms: percentile(50),
    p95Ms: percentile(95),
    middleboxIntolerantCount,
    estimatedCpuSecPer10k,
    estimatedPeakRssMb,
  };
}

async function runWithConcurrency(items, limit, delayMs, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  async function next() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx], idx);
      if (delayMs > 0 && cursor < items.length) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => next()));
  return results;
}

async function probeViaApi(apiUrl, item, prevEntry, nowIso) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 35000);
  try {
    const resp = await fetch(apiUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': AGENT_UA,
      },
      body: JSON.stringify({ url: `https://${item.domain}` }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const json = await resp.json();
    const pqc = json?.analysis_results?.pqc_readiness;
    if (!pqc || (typeof pqc.pqcScore !== 'number' && !['certificate_unavailable', 'tls12_unavailable'].includes(pqc.scoreUnavailableReason))) {
      throw new Error('Missing pqc_readiness in API response');
    }
    return normalizePqcEntry(item, pqc, prevEntry, nowIso);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Lightweight parallel HTTP HEAD fetch (redirect: 'manual', <=2,500ms) used to enrich
 * Edge/CDN vs. Origin TLS termination attribution in /pqc-index without slowing down batch runs.
 */
export async function fetchHeadAttributionHeaders(host, timeoutMs = 2500, protocol = 'https') {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${protocol}://${host}/`, {
      method: 'HEAD',
      redirect: 'manual',
      headers: { 'User-Agent': AGENT_UA },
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

async function readJsonSafe(filePath) {
  try {
    const raw = await fs.readFile(filePath, 'utf-8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const startedAt = Date.now();
  const cpuStart = process.cpuUsage();
  const nowIso = new Date().toISOString();

  // Load target domain list
  let targetDomains = CURATED_DOMAINS;
  const resolvedInput = opts.input ? path.resolve(opts.input) : DEFAULT_INPUT_FILE;
  if (opts.input || (await fs.access(resolvedInput).then(() => true).catch(() => false))) {
    const rawInput = await fs.readFile(resolvedInput, 'utf-8');
    targetDomains = parseDomainInput(rawInput);
    if (targetDomains.length === 0) {
      throw new Error(`No valid domains found in ${resolvedInput}`);
    }
  }

  // Load prior snapshot for longitudinal drift detection
  const priorDataset = await readJsonSafe(opts.out);
  const priorByDomain = new Map();
  if (Array.isArray(priorDataset?.entries)) {
    for (const e of priorDataset.entries) {
      if (e?.domain) priorByDomain.set(e.domain.toLowerCase(), e);
    }
  }

  // Checkpoint / resume support (automatically re-probes stale probeVersion or unreachable rows; --force rescans all)
  const checkpointPath = `${opts.out}.checkpoint.json`;
  const completedByDomain = new Map();
  if (opts.resume && !opts.force) {
    const ckpt = await readJsonSafe(checkpointPath);
    const sourceEntries = Array.isArray(ckpt?.entries)
      ? ckpt.entries
      : Array.from(priorByDomain.values());
    let skippedStale = 0;
    for (const e of sourceEntries) {
      if (!e?.domain) continue;
      if (shouldSkipOnResume(e, CURRENT_PROBE_VERSION)) {
        completedByDomain.set(e.domain.toLowerCase(), e);
      } else {
        skippedStale++;
      }
    }
    console.log(
      `[batch-audit] Resuming: keeping ${completedByDomain.size} fresh (${CURRENT_PROBE_VERSION}) entries, refreshing ${skippedStale} stale/unreachable entries.`
    );
  }

  const pendingDomains = targetDomains.filter((item) => !completedByDomain.has(item.domain));
  console.log(
    `[batch-audit] Target=${targetDomains.length} | Pending=${pendingDomains.length} | Mode=${opts.mode} | Concurrency=${opts.concurrency} | Delay=${opts.perHostDelayMs}ms`
  );

  let probeFn;
  if (opts.viaApiUrl) {
    probeFn = (item) => probeViaApi(opts.viaApiUrl, item, priorByDomain.get(item.domain) || null, nowIso);
  } else {
    const { probePqcReadiness, enrichPqcAttribution } = await import('../dist/index.js');
    probeFn = async (item) => {
      const baseTimeout = opts.mode === 'live' ? 1350 : 4500;
      let probedHost = item.domain;
      let [res, headHeaders] = await Promise.all([
        probePqcReadiness(item.domain, { mode: opts.mode, timeoutMs: baseTimeout }),
        fetchHeadAttributionHeaders(item.domain, 2500),
      ]);
      // If apex host is completely unreachable/timed out, retry once with www.<domain>
      if (isProbeUnreachable(res) && !item.domain.startsWith('www.')) {
        const wwwHost = `www.${item.domain}`;
        await new Promise((r) => setTimeout(r, 200));
        const [wwwRes, wwwHeaders] = await Promise.all([
          probePqcReadiness(wwwHost, {
            mode: opts.mode,
            timeoutMs: opts.mode === 'live' ? 1350 : 5000,
          }),
          fetchHeadAttributionHeaders(wwwHost, 2500),
        ]);
        if (!isProbeUnreachable(wwwRes)) {
          res = wwwRes;
          headHeaders = wwwHeaders;
          probedHost = wwwHost;
        }
      }
      if (!isProbeUnreachable(res)) {
        res = enrichPqcAttribution(res, { headers: headHeaders }) || res;
      }

      // Dual-endpoint parity: detect same-registrable-domain canonical redirect targets (e.g., irs.gov -> www.irs.gov)
      if (!isProbeUnreachable(res) && probedHost === item.domain) {
        let redirectHost = extractSameRegistrableRedirectHost(item.domain, headHeaders?.location);
        if (!redirectHost) {
          const httpHeaders = await fetchHeadAttributionHeaders(item.domain, 2000, 'http');
          redirectHost = extractSameRegistrableRedirectHost(item.domain, httpHeaders?.location);
        }

        if (redirectHost) {
          const [redirectResRaw, redirectHeaders] = await Promise.all([
            probePqcReadiness(redirectHost, { mode: opts.mode, timeoutMs: baseTimeout }),
            fetchHeadAttributionHeaders(redirectHost, 2500),
          ]);
          if (!isProbeUnreachable(redirectResRaw)) {
            const redirectRes = enrichPqcAttribution(redirectResRaw, { headers: redirectHeaders }) || redirectResRaw;
            const summary = buildRedirectTargetPqcSummary(res, redirectRes, redirectHost);
            if (summary) {
              res = { ...res, redirectTargetPqc: summary };
            }
          }
        } else if (!res.pqcKeyExchangeSupported && !item.domain.startsWith('www.')) {
          // Safety net for legacy/WAF apex hosts that block HEAD: probe www.<domain> directly and
          // attach redirectTargetPqc only when www.<domain> is reachable and passes FIPS 203.
          const wwwCandidate = `www.${item.domain}`;
          const [wwwResRaw, wwwHeaders] = await Promise.all([
            probePqcReadiness(wwwCandidate, { mode: opts.mode, timeoutMs: baseTimeout }),
            fetchHeadAttributionHeaders(wwwCandidate, 2500),
          ]);
          if (!isProbeUnreachable(wwwResRaw) && wwwResRaw.pqcKeyExchangeSupported === true) {
            const wwwRes = enrichPqcAttribution(wwwResRaw, { headers: wwwHeaders }) || wwwResRaw;
            const summary = buildRedirectTargetPqcSummary(res, wwwRes, wwwCandidate);
            if (summary) {
              res = { ...res, redirectTargetPqc: summary };
            }
          }
        }
      }

      return normalizePqcEntry(item, res, priorByDomain.get(item.domain) || null, nowIso, probedHost);
    };
  }

  const durationsMs = [];
  let errorCount = 0;
  let flushedCount = 0;

  await runWithConcurrency(pendingDomains, opts.concurrency, opts.perHostDelayMs, async (item) => {
    try {
      const entry = await probeFn(item);
      completedByDomain.set(item.domain, entry);
      durationsMs.push(entry.probeDurationMs);
      flushedCount++;
      const scoreDisp = entry.pqcScore === null ? 'N/A' : String(entry.pqcScore).padStart(3);
      const hostNote = entry.probedHost ? ` (via ${entry.probedHost})` : '';
      const edgeDisp = entry.terminationProvider ? `${entry.terminationLayer}:${entry.terminationProvider}` : entry.terminationLayer;
      console.log(
        `  ${entry.probeStatus === 'unreachable' ? '!' : '✓'} ${(entry.domain + hostNote).padEnd(28)} | ${scoreDisp} (${entry.grade.padEnd(3)}) | ${(entry.negotiatedGroup || 'Unknown').padEnd(20)} | ${(edgeDisp || 'unknown').padEnd(22)} | ${entry.issuer || 'N/A'}`
      );
      if (flushedCount % 10 === 0) {
        await fs.mkdir(path.dirname(checkpointPath), { recursive: true });
        await fs.writeFile(
          checkpointPath,
          JSON.stringify({ updatedAt: new Date().toISOString(), entries: Array.from(completedByDomain.values()) }, null, 2),
          'utf-8'
        );
      }
      return entry;
    } catch (err) {
      errorCount++;
      console.warn(`  ✗ ${item.domain}: ${err instanceof Error ? err.message : String(err)}`);
      return null;
    }
  });

  const entries = targetDomains
    .map((item) => completedByDomain.get(item.domain))
    .filter(Boolean);

  if (entries.length === 0) {
    throw new Error('Zero domains succeeded during PQC index generation.');
  }

  // Proxy-artifact protection: refuse to overwrite production dataset with sandbox/corporate proxy artifacts
  const proxyArtifacts = entries.filter((e) =>
    /google cloud managed service/i.test(String(e.issuer || ''))
  );
  if (proxyArtifacts.length > Math.floor(entries.length * 0.5) && !opts.allowProxy) {
    throw new Error(
      `Refusing to overwrite ${opts.out}: detected TLS-intercepting proxy issuer on ${proxyArtifacts.length}/${entries.length} domains. Run from a direct-egress host.`
    );
  }

  entries.sort((a, b) => {
    const sa = typeof a.pqcScore === 'number' ? a.pqcScore : -1;
    const sb = typeof b.pqcScore === 'number' ? b.pqcScore : -1;
    return sb - sa || a.domain.localeCompare(b.domain);
  });

  const total = entries.length;
  const scoredEntries = entries.filter((e) => e.probeStatus !== 'unreachable' && typeof e.pqcScore === 'number');
  const unreachableCount = total - scoredEntries.length;
  const denom = Math.max(1, scoredEntries.length);
  const fips203ReadyCount = scoredEntries.filter((e) => e.status === 'quantum_safe_transport').length;
  const hndlExposedCount = scoredEntries.filter((e) => e.hndlRisk === 'HIGH' || e.hndlRisk === 'CRITICAL').length;
  const tls12FallbackCount = scoredEntries.filter((e) => e.tls12FallbackAllowed === true).length;
  const middleboxIntolerantCount = scoredEntries.filter((e) => e.middleboxIntolerance === true).length;
  const apexSplitGapCount = scoredEntries.filter((e) => e.redirectTargetPqc?.apexSplitGap === true).length;
  const avgScore = scoredEntries.length > 0
    ? Math.round(scoredEntries.reduce((acc, e) => acc + e.pqcScore, 0) / denom)
    : 0;

  const categorySet = new Set(['All']);
  for (const e of entries) categorySet.add(e.category);

  const payload = {
    version: '2026.12',
    probeVersion: CURRENT_PROBE_VERSION,
    license: 'CC0 1.0 Universal (Public Domain Dedication)',
    generatedAt: nowIso,
    methodology:
      'Live RFC 8446 TLS 1.3 Chrome-aligned dual key-share wire probe (NIST FIPS 203 ML-KEM + stale Kyber draft detection), HRR/middlebox intolerance check, TLS 1.2 PFS audit, and certificate key inspection via SiteForensic PQC Engine.',
    policyReference:
      'Dec 2, 2026 ONCD/NSA/CISA Joint Statement & Executive Order 14412 (Dec 31, 2030 PQC Transition)',
    summary: {
      totalDomains: total,
      scoredDomains: scoredEntries.length,
      unreachableCount,
      fips203ReadyCount,
      fips203ReadyPct: scoredEntries.length > 0 ? Math.round((fips203ReadyCount / denom) * 100) : 0,
      hndlExposedCount,
      hndlExposedPct: scoredEntries.length > 0 ? Math.round((hndlExposedCount / denom) * 100) : 0,
      tls12FallbackCount,
      tls12FallbackPct: scoredEntries.length > 0 ? Math.round((tls12FallbackCount / denom) * 100) : 0,
      apexSplitGapCount,
      avgPqcScore: avgScore,
    },
    categories: Array.from(categorySet),
    entries,
  };

  let finalPayload = payload;

  await fs.mkdir(path.dirname(opts.out), { recursive: true });
  await fs.writeFile(opts.out, JSON.stringify(finalPayload, null, 2) + '\n', 'utf-8');
  await fs.rm(checkpointPath, { force: true }).catch(() => {});

  const cpuUsed = process.cpuUsage(cpuStart);
  const telemetry = computeBatchTelemetry({
    durationsMs,
    totalAttempted: pendingDomains.length,
    errorCount,
    middleboxIntolerantCount,
    wallClockMs: Date.now() - startedAt,
    cpuMicros: cpuUsed.user + cpuUsed.system,
    peakRssBytes: process.memoryUsage().rss,
  });

  console.log(`[batch-audit] Wrote ${total} domains to ${opts.out} in ${Date.now() - startedAt}ms`);
  console.log('[batch-audit] Summary:', JSON.stringify(payload.summary));
  console.log('[batch-audit] Telemetry (f(dollars) modeling):', JSON.stringify(telemetry));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error('[batch-audit] Fatal error:', err.message || err);
    process.exit(1);
  });
}
