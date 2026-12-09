import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildTls13PqcClientHello,
  parseServerHelloGroup,
  shouldRetryClassicalAfterPqcFailure,
  evaluateMiddleboxIntolerance,
  classifyTls12CipherPfs,
  classifyTerminationAttribution,
  enrichPqcAttribution,
  computePqcScoreBreakdown,
  isBlockedIpv4,
  isBlockedIp,
  NAMED_GROUPS,
  HRR_RANDOM,
  PQC_PROBE_VERSION,
} from '../dist/index.js';
import {
  parseDomainInput,
  shouldSkipOnResume,
  normalizePqcEntry,
  CURRENT_PROBE_VERSION,
} from '../scripts/batch-audit.mjs';

function buildSyntheticServerHello(groupId, { isHrr = false, tls12Downgrade = false } = {}) {
  const random = isHrr ? Buffer.from(HRR_RANDOM) : Buffer.alloc(32, 0x42);
  const sessionId = Buffer.alloc(32, 0x11);
  const cipher = tls12Downgrade ? Buffer.from([0xc0, 0x2f]) : Buffer.from([0x13, 0x01]);
  const comp = Buffer.from([0x00]);

  let exts = Buffer.alloc(0);
  if (!tls12Downgrade) {
    const extSupportedVersions = Buffer.from([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    const extKeyShare = Buffer.alloc(6);
    extKeyShare.writeUInt16BE(0x0033, 0);
    extKeyShare.writeUInt16BE(2, 2);
    extKeyShare.writeUInt16BE(groupId, 4);
    exts = Buffer.concat([extSupportedVersions, extKeyShare]);
  }
  const extLen = Buffer.alloc(2);
  extLen.writeUInt16BE(exts.length, 0);

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    cipher,
    comp,
    extLen,
    exts,
  ]);

  const hsHdr = Buffer.alloc(4);
  hsHdr.writeUInt8(0x02, 0);
  hsHdr.writeUInt8((body.length >> 16) & 0xff, 1);
  hsHdr.writeUInt16BE(body.length & 0xffff, 2);

  const hsMsg = Buffer.concat([hsHdr, body]);
  const recHdr = Buffer.alloc(5);
  recHdr.writeUInt8(0x16, 0);
  recHdr.writeUInt16BE(0x0303, 1);
  recHdr.writeUInt16BE(hsMsg.length, 3);

  return Buffer.concat([recHdr, hsMsg]);
}

test('pqc-wire-probe standalone test suite (zero dependencies)', async (t) => {
  await t.test('exports matching probe version metadata', () => {
    assert.ok(PQC_PROBE_VERSION.includes('rfc8446-fips203'));
    assert.equal(PQC_PROBE_VERSION, CURRENT_PROBE_VERSION);
  });

  await t.test('builds >1,460 B Chrome-aligned PQC ClientHello and compact classical ClientHello', () => {
    const pqcCh = buildTls13PqcClientHello('example.com', undefined, 'pqc_and_x25519');
    const classicalCh = buildTls13PqcClientHello('example.com', [0x001d, 0x0017], 'classical_only');
    assert.ok(pqcCh.length > 1460, `Expected multi-segment PQC ClientHello > 1460 B, got ${pqcCh.length}`);
    assert.ok(classicalCh.length < 350, `Expected compact classical ClientHello < 350 B, got ${classicalCh.length}`);
  });

  await t.test('parses IANA named-group codepoints (0x11ec, 0x11eb, 0x11ed, 0x0201, 0x6399)', () => {
    const cases = [
      { code: 0x11ec, name: 'X25519MLKEM768', tier: 'fips_203' },
      { code: 0x11eb, name: 'SecP256r1MLKEM768', tier: 'fips_203' },
      { code: 0x11ed, name: 'SecP384r1MLKEM1024', tier: 'fips_203' },
      { code: 0x0201, name: 'MLKEM768', tier: 'fips_203' },
      { code: 0x6399, name: 'X25519Kyber768Draft00', tier: 'draft_kyber' },
    ];
    for (const c of cases) {
      const parsed = parseServerHelloGroup(buildSyntheticServerHello(c.code));
      assert.ok(parsed, `Must parse ServerHello for 0x${c.code.toString(16)}`);
      assert.equal(parsed.tls13Supported, true);
      assert.equal(parsed.selectedGroup, c.code);
      assert.equal(parsed.isHrr, false);
      assert.equal(NAMED_GROUPS[c.code].name, c.name);
      assert.equal(NAMED_GROUPS[c.code].complianceTier, c.tier);
    }
  });

  await t.test('detects RFC 8446 HRR, TLS alerts, and silent-drop middlebox intolerance retry', () => {
    const hrr = parseServerHelloGroup(buildSyntheticServerHello(0x11eb, { isHrr: true }));
    assert.ok(hrr);
    assert.equal(hrr.isHrr, true);
    assert.equal(hrr.selectedGroup, 0x11eb);

    const alert = parseServerHelloGroup(Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]));
    assert.ok(alert);
    assert.equal(alert.tlsAlertCode, 40);
    assert.equal(shouldRetryClassicalAfterPqcFailure(alert), true);

    const silentTimeout = {
      tls13Supported: false,
      selectedGroup: null,
      isHrr: false,
      handshakeMs: 4500,
      errorReason: 'timeout',
    };
    assert.equal(shouldRetryClassicalAfterPqcFailure(silentTimeout), true);

    const classicalSuccess = {
      reachable: true,
      tls13Supported: true,
      selectedGroup: 0x001d,
      isHrr: false,
      handshakeMs: 120,
    };
    const mb = evaluateMiddleboxIntolerance(silentTimeout, classicalSuccess);
    assert.equal(mb.middleboxIntolerance, true);
    assert.equal(mb.middleboxFailureReason, 'timeout');
  });

  await t.test('classifies TLS 1.2 downgrade ServerHello and Forward Secrecy posture', () => {
    const tls12Hello = parseServerHelloGroup(buildSyntheticServerHello(0x001d, { tls12Downgrade: true }));
    assert.ok(tls12Hello);
    assert.equal(tls12Hello.tls13Supported, false);
    assert.equal(tls12Hello.negotiatedProtocol, 'TLSv1.2');

    assert.equal(classifyTls12CipherPfs(true, 'ECDHE-RSA-AES128-GCM-SHA256'), 'ecdhe_pfs');
    assert.equal(classifyTls12CipherPfs(true, 'AES256-GCM-SHA384'), 'rsa_no_pfs');
    assert.equal(classifyTls12CipherPfs(false, null), 'disabled');
  });

  await t.test('enforces strict live vs. deep score parity (TLS 1.0/1.1 is informational 0-delta)', () => {
    const baseInput = {
      tls13Supported: true,
      pqcSupported: true,
      complianceTier: 'fips_203',
      tls12FallbackAllowed: true,
      tls12PfsPosture: 'ecdhe_pfs',
      certValid: true,
      hrrDetected: false,
      middleboxIntolerance: false,
    };
    const liveScore = computePqcScoreBreakdown({ ...baseInput, tls10Supported: null, tls11Supported: null });
    const deepScore = computePqcScoreBreakdown({ ...baseInput, tls10Supported: true, tls11Supported: true });
    assert.equal(liveScore.pqcScore, deepScore.pqcScore);
    const legacyEntry = deepScore.scoreBreakdown.find((b) => /deprecated legacy protocol/i.test(b.factor));
    assert.ok(legacyEntry, 'Deep mode breakdown should record informational TLS 1.0/1.1 warning');
    assert.equal(legacyEntry.delta, 0);
  });

  await t.test('ipGuard allows public 192.0.66.x while blocking RFC 6890 / RFC 1918 / loopback / private IPv6', () => {
    // Public Automattic / WordPress VIP range must be allowed
    assert.equal(isBlockedIpv4('192.0.66.51'), false);
    assert.equal(isBlockedIpv4('192.0.66.108'), false);
    assert.equal(isBlockedIpv4('192.0.66.20'), false);
    assert.equal(isBlockedIp('1.1.1.1'), false);

    // RFC 6890 reserved, RFC 1918 private, loopback, metadata, and private IPv6 must be blocked
    for (const ip of [
      '192.0.0.1',
      '192.0.2.1',
      '192.168.1.1',
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '169.254.169.254',
      '::1',
      'fc00::1',
      'fe80::1',
    ]) {
      assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
    }
  });

  await t.test('enrichPqcAttribution recognizes major Edge/CDN providers from HTTP HEAD headers', () => {
    const cf = classifyTerminationAttribution({ headers: { server: 'cloudflare', 'cf-ray': 'abc-LAX' } });
    assert.equal(cf.terminationLayer, 'edge_cdn');
    assert.equal(cf.terminationProvider, 'Cloudflare');

    const vip = classifyTerminationAttribution({ headers: { 'x-powered-by': 'WP VIP' } });
    assert.equal(vip.terminationLayer, 'edge_cdn');
    assert.match(String(vip.terminationProvider), /WordPress VIP|Automattic/i);

    const mockResult = {
      host: 'example.com',
      probedAt: new Date().toISOString(),
      probeDurationMs: 100,
      status: 'quantum_safe_transport',
      statusLabel: 'Quantum-Safe Transport (FIPS 203)',
      pqcScore: 94,
      grade: 'A',
      hndlRisk: 'MODERATE',
      tls13Supported: true,
      tls12FallbackAllowed: true,
      negotiatedGroup: 'X25519MLKEM768',
      negotiatedGroupCode: '0x11ec',
      pqcKeyExchangeSupported: true,
      nistStandard: 'NIST FIPS 203 (ML-KEM-768 + X25519)',
      terminationLayer: 'unknown',
      terminationProvider: null,
      certificate: {
        valid: true,
        protocol: 'TLSv1.3',
        cipher: 'TLS_AES_256_GCM_SHA384',
        issuer: 'DigiCert Inc',
        keyAlgorithm: 'ECDSA',
        keyBits: 256,
        daysRemaining: 90,
        quantumSignatureNote: 'Classical WebPKI signature',
      },
      executiveVerdict: {
        headline: 'Test',
        hndlExposure: 'Low',
        regulatoryAlignment: 'Aligned',
        recommendedAction: 'Monitor',
      },
    };
    const enriched = enrichPqcAttribution(mockResult, { headers: { server: 'Netlify', 'x-nf-request-id': '123' } });
    assert.equal(enriched.terminationLayer, 'edge_cdn');
    assert.equal(enriched.terminationProvider, 'Netlify Edge');
  });

  await t.test('batch-audit helpers parse CSV, refresh stale resume entries, and mark unreachable rows null', () => {
    const parsed = parseDomainInput('domain,name,category\ncloudflare.com,Cloudflare,Cloud & Edge\n');
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].domain, 'cloudflare.com');

    assert.equal(shouldSkipOnResume({ probeStatus: 'ok', pqcScore: 94, probeVersion: '2.0.0-old' }), false);
    assert.equal(shouldSkipOnResume({ probeStatus: 'ok', pqcScore: 94, probeVersion: CURRENT_PROBE_VERSION }), false);
    assert.equal(shouldSkipOnResume({ probeStatus: 'ok', pqcScore: 94, probeVersion: CURRENT_PROBE_VERSION, dualEndpointChecked: true }), true);

    const unreachable = normalizePqcEntry(
      { domain: 'offline.invalid', name: 'Offline', category: 'Test' },
      { probeInconclusive: true, status: 'probe_inconclusive' }
    );
    assert.equal(unreachable.probeStatus, 'unreachable');
    assert.equal(unreachable.pqcScore, null);
    assert.equal(unreachable.grade, 'N/A');
  });
});
