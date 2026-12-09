// B16 — Sunucunun kendi anahtarları P-256 / RSA 2048 dışında: istemci CA'sı ve
// sunucu CA'sı EC P-384, Config API sertifikası RSA 3072.
//
// Yalnızca böyle kurulmuş bir host'a karşı koşar (host'un .env'inde
// CLIENT_CA_CURVE=P-384, SERVER_CA_CURVE=P-384, SERVER_CERT_KEY=rsa-3072, BOŞ
// veriyle ilk açılış: ayarlar yalnızca anahtar üretilirken okunur). Başka bir
// host'ta kendini atlar ve nedenini yazar.
//
// Ne kanıtlanır:
//  - kurulum raporu (/api/v1/setup/certificates) türleri doğru söyler;
//  - Config API portu RSA 3072 yaprağı SHA-384 ile imzalı sunar (C1: RSA ≥ 3072
//    → SHA384withRSA); kurtarma kapısı P-256 yaprağı sunar (Android 7.0 TLS'te
//    yalnız P-256 konuşur) ve onu P-384 sunucu CA'sı ecdsa-with-SHA384 ile imzalar;
//  - telefon P-384 istemci CA'sının SHA-384 ile imzaladığı sertifikayla kayıt olur
//    (kütüphane verilen zinciri imzasıyla denetler) ve mTLS isteği geçer.
// Aynı host'a karşı 01 (Config API'den başlama), 12 (kayıt, mTLS, iptal) ve B10
// (süresi dolmuş sertifika kurtarma kapısından yenilenir) de koşturulur: planın
// E22 / E23 maddeleri bunlarla karşılanır.
const tls = require('tls');
const { execFileSync } = require('child_process');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

/**
 * Portun sunduğu yaprak ve (varsa) bir üstü, openssl'in okuduğu haliyle. Güven
 * denetimi kapalı: bağlantı yalnızca sunulan zinciri okumak için açılır, üzerinden
 * hiçbir veri gönderilmez (zincirin kendisi sınanıyor; pinleri telefon denetler).
 */
function servedChain(port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: env.LAN_IP, port, rejectUnauthorized: false }, () => {
      const leaf = socket.getPeerCertificate(true);
      const issuer = leaf.issuerCertificate && leaf.issuerCertificate !== leaf ? leaf.issuerCertificate : null;
      socket.end();
      resolve({ leaf: describe(leaf.raw), issuer: issuer ? describe(issuer.raw) : null });
    });
    socket.setTimeout(15_000, () => socket.destroy(new Error(`${port}: zaman aşımı`)));
    socket.on('error', reject);
  });
}

function describe(der) {
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  const text = execFileSync('openssl', ['x509', '-noout', '-text'], { input: pem, encoding: 'utf8' });
  const signature = (text.match(/Signature Algorithm: *(\S+)/) || [])[1];
  const rsaBits = (text.match(/Public-Key: *\((\d+) bit\)/) || [])[1];
  const curve = (text.match(/ASN1 OID: *(\S+)/) || [])[1];
  const subject = (text.match(/Subject: *(.*)/) || [])[1];
  return { signature, rsaBits: rsaBits && Number(rsaBits), curve, subject, text };
}

function check(report, id) {
  return (report.checks || []).find((c) => c.id === id) || {};
}

test('Sunucunun P-384 otoriteleri ve RSA 3072 sertifikası: zincirler ve telefonla kayıt + mTLS', async ({ app, dashboard }, testInfo) => {
  test.setTimeout(10 * 60 * 1000);
  const report = (await hostApi.api('/api/v1/setup/certificates')).json || {};
  const kinds = {
    configApi: check(report, 'config_api_cert').keyKind,
    backup: check(report, 'config_api_backup_key').keyKind,
    clientCa: check(report, 'client_ca').keyKind,
    serverCa: check(report, 'server_ca').keyKind,
  };
  test.skip(
    kinds.clientCa !== 'EC P-384' || kinds.serverCa !== 'EC P-384' || kinds.configApi !== 'RSA 3072',
    `Bu host P-384 / RSA 3072 ile kurulmamış (${JSON.stringify(kinds)}). E2E_HOST_DIR'i ` +
      'CLIENT_CA_CURVE=P-384, SERVER_CA_CURVE=P-384, SERVER_CERT_KEY=rsa-3072 ile boş veriden açılmış bir host\'a çevir.',
  );
  const clientId = `b16-${Date.now()}`;
  let token;

  try {
    await test.step('Sunucu: kurulum raporu anahtar türlerini söyler', async () => {
      await attachText(testInfo, 'anahtar türleri (setup/certificates)', JSON.stringify(kinds, null, 2));
      expect(kinds).toEqual({ configApi: 'RSA 3072', backup: 'RSA 3072', clientCa: 'EC P-384', serverCa: 'EC P-384' });
    });

    await test.step('Config API portu: RSA 3072 yaprak, SHA-384 ile imzalı', async () => {
      const chain = await servedChain(env.CONFIG_API_PORT);
      await attachText(testInfo, `Config API (${env.CONFIG_API_PORT}) yaprağı`, chain.leaf.text);
      expect(chain.leaf.rsaBits).toBe(3072);
      expect(chain.leaf.signature).toBe('sha384WithRSAEncryption');
    });

    await test.step('Kurtarma kapısı: P-256 yaprak, P-384 sunucu CA\'sı ecdsa-with-SHA384 ile imzalar', async () => {
      const chain = await servedChain(env.RECOVERY_PORT);
      await attachText(testInfo, `kurtarma kapısı (${env.RECOVERY_PORT}) zinciri`, `${chain.leaf.text}\n----\n${chain.issuer ? chain.issuer.text : '(üst sertifika sunulmadı)'}`);
      expect(chain.leaf.curve).toBe('prime256v1');
      expect(chain.leaf.signature).toBe('ecdsa-with-SHA384');
      expect(chain.issuer, 'kapı CA sertifikasını da sunar').not.toBeNull();
      expect(chain.issuer.curve).toBe('secp384r1');
    });

    await test.step('Web: kayıt token\'ı üretilir', async () => {
      token = await dashboard.generateEnrollmentToken(env.MTLS_API, clientId);
      expect(token).toMatch(/^[A-Za-z0-9_-]{32,}$/);
    });

    await test.step('Mobil: P-384 istemci CA\'sının imzaladığı sertifikayla kayıt olunur', async () => {
      await app.openMtls();
      const status = await app.enroll(token);
      expect(status).toContain(`Kayıt başarılı — CN=PinVault Client: ${clientId}`);
      await app.snap('P-384 CA ile kayıt başarılı');
    });

    await test.step('Mobil: sertifikayla mTLS bağlantısı geçer', async () => {
      const status = await app.expectMtls(true);
      expect(status).toContain('HTTP 200');
      await app.snap('mTLS bağlantısı başarılı');
    });

    await test.step('Web: sertifika etkin olarak listelenir', async () => {
      await dashboard.expectClientCert(env.MTLS_API, clientId, { revoked: false });
      await dashboard.snap('P-384 CA\'nın verdiği sertifika etkin');
    });

    await test.step('Mobil: kayıt silinir', async () => {
      expect(await app.unenroll()).toContain('Kayıt silindi');
    });
  } finally {
    await hostApi.retireClientIdentity(clientId);
  }
});
