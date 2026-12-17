// Web ↔ Mobil (mTLS): dashboard'da tek kullanımlık token üretilir, cihaz onunla
// kayıt olur ve sertifika dashboard'da görünür. mTLS bağlantısı sertifikayla
// geçer; dashboard'da sertifika iptal edilince aynı bağlantı reddedilir.
const { test, expect } = require('../lib/fixtures');
const hostApi = require('../lib/hostApi');
const { attachText } = require('../lib/evidence');
const env = require('../lib/env');

test('mTLS: web\'de üretilen token\'la telefon kayıt olur ve bağlanır; sertifika web\'de iptal edilince bağlantı reddedilir', async ({
  app,
  dashboard,
}, testInfo) => {
  const clientId = `e2e-${Date.now()}`;
  // Sunucu istemci sertifikasının CN'ini "PinVault Client: <istemci kimliği>" diye üretir.
  const cn = `CN=PinVault Client: ${clientId}`;
  let token;

  try {
    await test.step('Mobil: kayıtlı değil, mTLS bağlantısı reddedilir', async () => {
      await app.openMtls();
      expect(app.enrollState()).toContain('Kayıtlı değil');
      const status = await app.mtlsTest();
      expect(status).toContain('mTLS bağlantısı reddedildi');
      await app.snap('sertifikasız mTLS reddedildi');
    });

    await test.step('Web: kayıt token\'ı üretilir', async () => {
      token = await dashboard.generateEnrollmentToken(env.MTLS_API, clientId);
      expect(token).toMatch(/^[A-Za-z0-9_-]{32,}$/);
      await dashboard.snapTokenList(env.MTLS_API, `kayıt token'ı üretildi: ${clientId} bekliyor`, [{ clientId, status: 'Bekliyor' }]);
    });

    await test.step('Mobil: token ile kayıt olunur', async () => {
      const status = await app.enroll(token);
      expect(status).toContain(`Kayıt başarılı — ${cn}`);
      expect(app.enrollState()).toContain(cn);
      await app.snap('kayıt başarılı');
    });

    await test.step('Web: sertifika etkin olarak listelenir', async () => {
      await dashboard.expectClientCert(env.MTLS_API, clientId, { revoked: false });
      await dashboard.snap('istemci sertifikası etkin');
    });

    await test.step('Mobil: sertifikayla mTLS bağlantısı geçer', async () => {
      const status = await app.expectMtls(true);
      expect(status).toContain('HTTP 200');
      await app.snap('mTLS bağlantısı başarılı');
    });

    // 2026-12-17: adı bir cihaz kimliği olan sertifika o cihazı kanıtlamış sayılır. Telefon
    // "e2e-…" adıyla kayıtlıyken telefonun cihaz kimliği başka bir kimliğe AD olarak verilirse
    // o kimlik telefonun yerine geçerdi; sunucu "bir cihaz, tek etkin kimlik" kuralına yalnızca
    // öbür yönden bakıyordu.
    await test.step('Sunucu: telefonun cihaz kimliği başka bir kimliğe ad olarak verilemiyor (409)', async () => {
      const mine = (await hostApi.clientCerts()).find((c) => c.id === clientId) || {};
      const deviceUid = mine.deviceUid;
      const made = await hostApi.api('/api/v1/client-certs/generate', {
        method: 'POST', body: { clientId: deviceUid }, headers: { 'X-PinVault-Features': 'p12password' },
      });
      const after = (await hostApi.clientCerts()).find((c) => c.id === deviceUid);
      await attachText(
        testInfo,
        'Telefonun cihaz kimliğiyle sertifika üretme denemesi',
        [
          `telefonun kaydı: kimlik ${clientId}, cihaz ${deviceUid || '(yok)'}`,
          `POST /api/v1/client-certs/generate {"clientId":"${deviceUid}"} → HTTP ${made.status} ${made.text.trim().slice(0, 260)}`,
          `sunucuda "${deviceUid}" adlı kimlik: ${after ? 'VAR' : 'yok'}`,
        ].join('\n'),
      );
      expect(deviceUid, 'kayıt telefonun cihaz kimliğini taşımalı').toBeTruthy();
      expect(made.status).toBe(409);
      expect(made.json.error).toBe('device_already_enrolled');
      expect(made.json.heldBy).toBe(clientId);
      expect(after).toBeFalsy();
    });

    await test.step('Web: sertifika iptal edilir', async () => {
      await dashboard.revokeClientCert(env.MTLS_API, clientId);
      await dashboard.expectClientCert(env.MTLS_API, clientId, { revoked: true });
      await dashboard.snap('sertifika iptal edildi');
    });

    await test.step('Mobil: iptal edilen sertifikayla mTLS bağlantısı reddedilir', async () => {
      const status = await app.expectMtls(false);
      await app.snap('iptal sonrası reddedildi');
      // El sıkışma geçer (sertifika istemci CA\'sından ve süresi dolmamış); sunucu
      // iptali her istekte uygular: 403 reenroll_required. Uygulama bunu ret gösteriyor.
      expect(status).toContain('kimlik iptal edilmiş');
    });

    await test.step('Mobil: kayıt silinir', async () => {
      expect(await app.unenroll()).toContain('Kayıt silindi');
      expect(app.enrollState()).toContain('Kayıtlı değil');
      await app.snap('kayıt silindi');
    });
  } finally {
    // Yarıda kalan koşu sunucuda etkin bir test sertifikası bırakmasın.
    // İptal + unut: token telefona bağlı, kimlik cihazı kanıtlıyor (bkz. retireClientIdentity).
    await hostApi.retireClientIdentity(clientId);
  }
});
