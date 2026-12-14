// B18 — Sunucu, telefonun cihaz kimliğini sertifikasına bağlı saymayınca uygulama bunu bir kez duyar, hiçbir şey silinmez (GitHub issue #6).
//
// Telefon bağsız bir token'la kaydolur: sunucu cihaz kimliğini (Android: ANDROID_ID,
// iOS: identifierForVendor) yalnızca "iddia" olarak yazar. Sonra cihaza bağlı bir
// token'la başka bir kayıt gelir (yönetici bağlı token'ı yanlış kayda vermiş) ve
// kimliği alır (device_claim_displaced). Telefonun sertifikası geçerli kalır ama
// hiçbir cihaza bağlı değildir: mTLS Config API, cihaz kimliği taşıyan her isteği
// (açılıştaki cihaz anahtarı kaydı, vault indirmeleri) 403 device_identity_mismatch
// ile geri çevirir.
//
// Eskiden uygulama bunu hiç duymuyordu: yenileme NOT_NEEDED, enroll "zaten kayıtlı",
// cihaz elle unenroll edilene kadar vault dosyası alamıyordu. Artık kütüphane
// ClientCertRenewal(DEVICE_ID_NOT_BOUND) olayını sertifika başına bir kez verir;
// kayıt silinmez, vault dosyaları silinmez, config mTLS'ten gelmeye devam eder.
// Çözüm yöneticide: kimliği alan kaydı iptal eder, telefona bağlı yeni token verir.
//
// "Diğer kayıt" bir terminal: CSR'yi openssl üretir, kaydı curl gönderir.
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const run = Date.now().toString(36);
const NOT_BOUND = 'DEVICE_ID_NOT_BOUND';

/** Diğer kaydın anahtarı ve CSR'si; geçici dizinde. */
function otherKit() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'b18-'));
  execFileSync('sh', ['-c', 'openssl ecparam -name prime256v1 -genkey -noout -out k.pem 2>/dev/null && ' +
    'openssl req -new -key k.pem -subj /CN=device -outform DER -out c.der 2>/dev/null'], { cwd: dir });
  return { dir, csr: fs.readFileSync(path.join(dir, 'c.der')).toString('base64') };
}

function curl(args) {
  const out = execFileSync('curl', ['-sk', '-w', '\nHTTP %{http_code}', ...args], { encoding: 'utf8' });
  return { status: Number((out.match(/HTTP (\d+)$/) || [])[1]), text: out.replace(/\nHTTP \d+$/, '') };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const count = (text, fragment) => text.split(fragment).length - 1;

test('Mobil+Terminal: cihaz kimliği başka bir kayda geçince uygulama DEVICE_ID_NOT_BOUND duyar, bir kez; kayıt ve config yerinde kalır; telefona bağlı yeni token\'la düzelir', async ({
  app,
  dashboard,
}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  const phone = `b18-telefon-${run}`;
  const other = `b18-diger-${run}`;
  const phoneAgain = `b18-telefon2-${run}`;
  let deviceId;
  const kit = otherKit();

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

    await test.step('Web+Mobil: bağsız token\'la kayıt; açılışta mTLS\'e cihaz anahtarı kaydı geçer, olay yok', async () => {
      const token = await dashboard.generateEnrollmentToken(env.MTLS_API, phone, { deviceUid: null });
      const status = await app.enroll(token);
      await attachText(testInfo, 'Telefonun bağsız kaydı', status);
      expect(app.enrollState()).not.toContain('Kayıtlı değil');
      const row = (await hostApi.clientCerts()).find((c) => c.id === phone);
      expect(row.deviceUid).toBe(deviceId);

      // Kayıtlı açılış: kilitli dosyalar ve cihaz anahtarı kaydı mTLS bloğuna da gider.
      await app.relaunch();
      await app.waitReady();
      await sleep(8000);
      const log = app.eventLog();
      await attachText(testInfo, 'Olay listesi (kimlik telefonda)', log);
      expect(log).not.toContain(NOT_BOUND);
    });

    await test.step('Terminal: telefona bağlı token başka bir kayda verilir; o kayıt cihaz kimliğini telefonun kaydından alır', async () => {
      const token = await dashboard.generateEnrollmentToken(env.MTLS_API, other, { deviceUid: deviceId });
      const r = curl(['-X', 'POST', `https://${env.LAN_IP}:${env.CONFIG_API_PORT}/api/v1/client-certs/enroll`,
        '-H', 'Content-Type: application/json', '-H', 'X-PinVault-Features: p12password,csr',
        '--data', JSON.stringify({ token, deviceUid: deviceId, csr: kit.csr })]);
      await attachText(testInfo, 'Bağlı token, başka kayıt', `HTTP ${r.status}\n${r.text.slice(0, 200)}…`);
      expect(r.status).toBe(200);
      const certs = await hostApi.clientCerts();
      expect(certs.find((c) => c.id === other).deviceUid).toBe(deviceId);
      expect(certs.find((c) => c.id === phone).deviceUid ?? null).toBe(null);
      expect(certs.find((c) => c.id === phone).revoked).toBeFalsy();
      const entries = ((await hostApi.auditLog({ limit: 30, action: 'device_claim_displaced' })).entries || []);
      expect(entries.some((e) => (e.summary || '').includes(phone))).toBe(true);
    });

    await test.step('Mobil: açılışta DEVICE_ID_NOT_BOUND olayı bir kez gelir; iptal satırı yok, kayıt silinmedi, config mTLS\'ten geliyor', async () => {
      await app.relaunch();
      await app.waitReady();
      const log = await app.waitForEvent(NOT_BOUND, 60_000);
      // Açılıştan sonraki istekler de (vault eşitlemesi, tekrar anahtar kaydı) aynı
      // yanıtı alabilir: olay sertifika başına bir kez.
      await sleep(10_000);
      const later = app.eventLog();
      await app.snap('DEVICE_ID_NOT_BOUND olayı');
      await attachText(testInfo, 'Olay listesi (kimlik başka kayıtta)', later);
      expect(log).toContain(env.MTLS_API);
      expect(count(later, NOT_BOUND)).toBe(1);
      expect(later).not.toContain('kaydını iptal etti');
      await app.openMtls();
      expect(app.enrollState()).not.toContain('Kayıtlı değil');
      await app.expectMtls(true);
      await app.snap('kayıt yerinde, mTLS bağlantısı geçiyor');
    });

    await test.step('Web+Mobil: yönetici kimliği alan kaydı iptal eder, telefona bağlı yeni token verir; telefon yeniden kaydolur, olay bir daha gelmez', async () => {
      await hostApi.retireClientIdentity(other);
      await hostApi.retireClientIdentity(phone);
      const token = await dashboard.generateEnrollmentToken(env.MTLS_API, phoneAgain, { deviceUid: deviceId });
      await app.openMtls();
      await app.unenroll();
      const status = await app.enroll(token);
      await attachText(testInfo, 'Telefonun bağlı token\'la yeni kaydı', status);
      expect(app.enrollState()).not.toContain('Kayıtlı değil');
      expect((await hostApi.clientCerts()).find((c) => c.id === phoneAgain).deviceUid).toBe(deviceId);

      await app.relaunch();
      await app.waitReady();
      await sleep(10_000);
      const log = app.eventLog();
      await attachText(testInfo, 'Olay listesi (yeni kayıttan sonra)', log);
      expect(log).not.toContain(NOT_BOUND);
      await app.openMtls();
      await app.expectMtls(true);
    });
  } finally {
    await app.openMtls().catch(() => {});
    if (!app.enrollState().includes('Kayıtlı değil')) await app.unenroll().catch(() => {});
    for (const id of [phone, other, phoneAgain]) await hostApi.retireClientIdentity(id).catch(() => {});
    fs.rmSync(kit.dir, { recursive: true, force: true });
  }
});
