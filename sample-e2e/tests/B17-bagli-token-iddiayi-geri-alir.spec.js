// B17 — Telefon, kendisine bağlanmış token'la, kimliğini iddia etmiş başka bir kaydı geri alır (güvenlik incelemesi 2026-12-12, F2).
//
// Bağsız bir kayıt token'ı olan biri, bu telefonun cihaz kimliğini (ANDROID_ID) yazarak
// önce kaydolursa: o kaydın sertifikası mTLS'te "X-Device-Id: <telefon>" diyerek
// telefonun host listesini alabiliyordu; telefonun kendisi ise, yöneticinin kendisine
// bağladığı token'la gelse bile 409 device_already_enrolled alıp hiç kaydolamıyordu.
// Artık cihaza bağlı token iddiayı geri alır: telefon kaydolur, iddia eden sertifika
// telefonun adına konuşamaz (403), denetim kaydı device_claim_displaced yazar.
//
// "Saldırgan" bir terminal: CSR'yi openssl üretir, kaydı ve mTLS isteğini curl gönderir.
// mTLS'te forcePass'in yalnız kanıtlı sertifikaya gitmesi birim testlerinde
// (AttestationRoutesTest) gösteriliyor; örnek uygulama atestasyonu TLS bloğunda yapıyor.
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const run = Date.now().toString(36);

/** Saldırganın anahtarı, CSR'si ve (kayıttan sonra) sertifika zinciri; geçici dizinde. */
function attackerKit() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'b17-'));
  execFileSync('sh', ['-c', 'openssl ecparam -name prime256v1 -genkey -noout -out k.pem 2>/dev/null && ' +
    'openssl req -new -key k.pem -subj /CN=device -outform DER -out c.der 2>/dev/null'], { cwd: dir });
  return { dir, csr: fs.readFileSync(path.join(dir, 'c.der')).toString('base64') };
}

function curl(args) {
  const out = execFileSync('curl', ['-sk', '-w', '\nHTTP %{http_code}', ...args], { encoding: 'utf8' });
  return { status: Number((out.match(/HTTP (\d+)$/) || [])[1]), text: out.replace(/\nHTTP \d+$/, '') };
}

test('Mobil+Terminal: bağsız kayıtla telefonun kimliğini iddia eden sertifika, telefon bağlı token\'la kaydolunca telefonun adına konuşamaz', async ({
  app,
  dashboard,
}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  const attacker = `b17-iddia-${run}`;
  const real = `b17-telefon-${run}`;
  let deviceId;
  const kit = attackerKit();
  const asAttacker = (deviceHeader) => curl([
    '--cert', path.join(kit.dir, 'chain.pem'), '--key', path.join(kit.dir, 'k.pem'),
    '-H', `X-Device-Id: ${deviceHeader}`,
    `https://${env.LAN_IP}:${env.MTLS_API_PORT}/api/v1/certificate-config`,
  ]);

  try {
    await test.step('Hazırlık: telefonun cihaz kimliği okunur; bu kimliği tutan eski kayıtlar kaldırılır, telefon kayıtsız', async () => {
      await app.relaunch();
      await app.waitReady();
      await app.openVault();
      deviceId = app.deviceId();
      await app.backToMain();
      for (const c of await hostApi.clientCerts()) {
        if (!c.revoked && (c.deviceUid === deviceId || c.id === deviceId)) await hostApi.retireClientIdentity(c.id);
      }
      await hostApi.forgetRevokedIdentitiesOf(deviceId);
      await app.openMtls();
      if (!app.enrollState().includes('Kayıtlı değil')) await app.unenroll();
      expect(app.enrollState()).toContain('Kayıtlı değil');
    });

    await test.step('Web+Terminal: bağsız token üretilir; "saldırgan" telefonun cihaz kimliğini yazarak önce kaydolur', async () => {
      const token = await dashboard.generateEnrollmentToken(env.MTLS_API, attacker, { deviceUid: null });
      const r = curl(['-X', 'POST', `https://${env.LAN_IP}:${env.CONFIG_API_PORT}/api/v1/client-certs/enroll`,
        '-H', 'Content-Type: application/json', '-H', 'X-PinVault-Features: p12password,csr',
        '--data', JSON.stringify({ token, deviceUid: deviceId, csr: kit.csr })]);
      await attachText(testInfo, 'Bağsız token, deviceUid = telefonun kimliği', `HTTP ${r.status}\n${r.text.slice(0, 200)}…`);
      expect(r.status).toBe(200);
      // The answer is JSON: { clientId, chain: [leaf PEM, CA PEM, …], … }.
      fs.writeFileSync(path.join(kit.dir, 'chain.pem'), JSON.parse(r.text).chain.join('\n'));
      expect((await hostApi.clientCerts()).find((c) => c.id === attacker).deviceUid).toBe(deviceId);
    });

    await test.step('Terminal: iddia, kimse kanıtlamadıkça geçerli — saldırganın sertifikası "X-Device-Id: <telefon>" ile config alır (tasarım: SECURE_OPERATIONS "Proven device ids")', async () => {
      const r = asAttacker(deviceId);
      await attachText(testInfo, 'mTLS, saldırganın sertifikası, X-Device-Id = telefon (geri alınmadan önce)', `HTTP ${r.status}\n${r.text.slice(0, 200)}`);
      expect(r.status).toBe(200);
    });

    await test.step('Web+Mobil: telefona bağlı token üretilir; telefon onunla kaydolur (eskiden 409 device_already_enrolled)', async () => {
      const token = await dashboard.generateEnrollmentToken(env.MTLS_API, real, { deviceUid: deviceId });
      const status = await app.enroll(token);
      await app.snap('bağlı token ile kayıt: iddia geri alındı');
      await attachText(testInfo, 'Telefonun kaydı', status);
      expect(app.enrollState()).not.toContain('Kayıtlı değil');
      const certs = await hostApi.clientCerts();
      expect(certs.find((c) => c.id === real).deviceUid).toBe(deviceId);
      expect(certs.find((c) => c.id === attacker).deviceUid ?? null).toBe(null);
      const entries = ((await hostApi.auditLog({ limit: 30, action: 'device_claim_displaced' })).entries || []);
      await attachText(testInfo, 'Denetim kaydı: device_claim_displaced', entries.map((e) => e.summary).join('\n'));
      expect(entries.some((e) => (e.summary || '').includes(attacker))).toBe(true);
    });

    await test.step('Terminal+Mobil: saldırganın sertifikası artık telefonun adına konuşamaz (403); telefonun mTLS bağlantısı geçer', async () => {
      const r = asAttacker(deviceId);
      await attachText(testInfo, 'mTLS, saldırganın sertifikası, X-Device-Id = telefon (geri alındıktan sonra)', `HTTP ${r.status}\n${r.text}`);
      expect(r.status).toBe(403);
      expect(r.text).toContain('device_identity_mismatch');
      await app.expectMtls(true);
      await app.snap('telefonun mTLS bağlantısı geçiyor');
    });
  } finally {
    await app.openMtls().catch(() => {});
    if (!app.enrollState().includes('Kayıtlı değil')) await app.unenroll().catch(() => {});
    await hostApi.retireClientIdentity(real).catch(() => {});
    await hostApi.retireClientIdentity(attacker).catch(() => {});
    fs.rmSync(kit.dir, { recursive: true, force: true });
  }
});
