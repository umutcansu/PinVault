// X03 — Canlı iptal zinciri ve yeniden doğuş (revocation cascade + rebirth).
//
// Kayıtlı ve bağlantı havuzu sıcak olan çalışan bir cihazın kimliği web'den
// iptal edilince hem bir sonraki mTLS isteği hem de Vault indirmesi (mTLS ve TLS)
// uygulama yeniden başlatılmadan anında reddediliyor (403 reenroll_required / 401).
// Yönetici "Kimliği unut" dedikten sonra eski sertifika reddedilmeye devam ediyor;
// cihaz yeni token'la sıfırdan kayıt olup hem mTLS'i hem Vault'u yeniden açıyor.
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const hostApi = require('../lib/hostApi');
const secureVault = require('../lib/secureVault');
const env = require('../lib/env');

const E2E_KEY = env.VAULT_KEYS.e2e;
const FLAGS_KEY = env.VAULT_KEYS.flags;

test('X03 — Canlı iptal ve yeniden doğuş: çalışan uygulamada iptal anında mTLS + Vault keser; "Kimliği unut" sonrası yeni token ile dirilir', async ({
  app,
  device,
  dashboard,
}, testInfo) => {
  test.setTimeout(15 * 60 * 1000);
  const stamp = Date.now();
  const sv = { clientId: `x03-ilk-${stamp}` };
  const secondClientId = `x03-yeni-${stamp}`;
  const secretBody = `x03-e2e-gizli-${stamp}`;
  const flagsBody = `x03-tls-token-${stamp}`;
  let deviceId;
  let flagsToken1;

  try {
    await test.step('Hazırlık: cihaz mTLS\'e kayıt olur, E2E anahtarı kaydolur, mTLS + Vault (mTLS ve TLS) çalışır', async () => {
      await secureVault.prepare({ app, device, dashboard }, sv, { screenLock: true });

      await app.openMtls();
      expect(await app.expectMtls(true)).toContain('HTTP 200');
      await app.snap('canlı mTLS bağlantısı sıcak ve başarılı');
      await app.backToMain();

      await app.openVault();
      deviceId = app.deviceId();
      expect(hostApi.devicePublicKeyPem(deviceId, env.VAULT_API)).toContain('BEGIN PUBLIC KEY');
      expect(hostApi.devicePublicKeyPem(deviceId, env.SECURE_VAULT_API)).toContain('BEGIN PUBLIC KEY');

      await dashboard.uploadVaultText(env.SECURE_VAULT_API, E2E_KEY, secretBody, {
        policy: 'token_mtls',
        encryption: 'end_to_end',
      });
      const e2eToken1 = await dashboard.generateVaultToken(env.SECURE_VAULT_API, E2E_KEY, deviceId);
      await app.saveVaultToken(e2eToken1, E2E_KEY);
      const fetch1 = await app.fetchVault(E2E_KEY);
      expect(fetch1).toContain('indirildi');
      expect(fetch1).toContain('cihaz anahtarıyla çözüldü');
      const unlock1 = await app.unlockVault(E2E_KEY);
      expect(unlock1).toContain('açıldı');
      expect(unlock1).toContain(secretBody);
      await app.backToMain();

      await dashboard.uploadVaultText(env.VAULT_API, FLAGS_KEY, flagsBody, {
        policy: 'token',
        encryption: 'end_to_end',
      });
      flagsToken1 = await dashboard.generateVaultToken(env.VAULT_API, FLAGS_KEY, deviceId);
      const tlsRes = await hostApi.rawVaultDownload(FLAGS_KEY, deviceId, { token: flagsToken1 });
      expect(tlsRes.status).toBe(200);
    });

    await test.step('Web → Mobil: uygulama açıkken kimlik iptal edilir → mTLS ve Vault anında reddedilir', async () => {
      await dashboard.revokeClientCert(env.MTLS_API, sv.clientId);
      await dashboard.expectClientCert(env.MTLS_API, sv.clientId, { revoked: true });
      await dashboard.snap(`iptal edildi: ${sv.clientId}`);

      await app.openMtls();
      const mtlsRefused = await app.expectMtls(false);
      expect(mtlsRefused).toContain('mTLS bağlantısı reddedildi');
      expect(mtlsRefused).toContain('kimlik iptal edilmiş');
      await app.snap('iptal sonrası mTLS anında reddedildi');
      await app.backToMain();

      await app.openVault();
      const vaultRefused = await app.fetchVault(E2E_KEY);
      expect(vaultRefused).toContain('indirilemedi');
      expect(vaultRefused).toMatch(/403|401/);
      await app.snap('iptal sonrası mTLS vault indirmesi reddedildi');
      await app.backToMain();

      // TLS dinleyicisindeki token politikası da iptal edilen cihazın token'ı aynı
      // işlemde iptal edildiği için 401 "Invalid or revoked token" ile reddeder
      // (kimlik doğrulamasız TLS çağrısına hangi cihazın iptal olduğu sızdırılmaz).
      const tlsRefused = await hostApi.rawVaultDownload(FLAGS_KEY, deviceId, { token: flagsToken1 });
      await attachText(
        testInfo,
        'İptal sonrası TLS Vault yanıtı',
        `HTTP ${tlsRefused.status} ${tlsRefused.body.toString('utf8')}`,
      );
      expect(tlsRefused.status).toBe(401);
      expect(tlsRefused.body.toString('utf8')).toMatch(/revoked|invalid/i);
    });

    await test.step('Web → Mobil: "Kimliği unut" → eski sertifika hâlâ reddedilir; cihaz yeni token ile dirilir', async () => {
      await dashboard.forgetClientIdentity(env.MTLS_API, sv.clientId);
      await dashboard.snap(`kimlik unutuldu: ${sv.clientId}`);

      await app.openMtls();
      const stillRefused = await app.expectMtls(false);
      expect(stillRefused).toContain('mTLS bağlantısı reddedildi');

      // Telefondaki eski sertifikayı temizle ve yeni token'la sıfırdan kayıt ol.
      expect(await app.unenroll()).toContain('Kayıt silindi');
      const token2 = await dashboard.generateEnrollmentToken(env.MTLS_API, secondClientId, { deviceUid: deviceId });
      const enroll2 = await app.enroll(token2);
      expect(enroll2).toContain(`Kayıt başarılı — CN=PinVault Client: ${secondClientId}`);
      await app.backToMain();

      // Yeni kimlikle E2E anahtarı ve gizli dosyalar için TLS modunu yeniden uygula.
      await app.openSettings();
      expect(await app.applyMode('TLS')).toContain('Hazır — config v');
      await app.backToMain();

      await app.openMtls();
      expect(await app.expectMtls(true)).toContain('HTTP 200');
      await app.snap(`yeniden doğuş: ${secondClientId} mTLS başarılı`);
      await app.backToMain();

      const e2eToken2 = await dashboard.generateVaultToken(env.SECURE_VAULT_API, E2E_KEY, deviceId);
      await app.openVault();
      await app.saveVaultToken(e2eToken2, E2E_KEY);
      const fetch2 = await app.fetchVault(E2E_KEY);
      expect(fetch2).toContain('indirildi');
      const unlock2 = await app.unlockVault(E2E_KEY);
      expect(unlock2).toContain('açıldı');
      expect(unlock2).toContain(secretBody);
      await app.snap('yeniden doğuş sonrası vault açıldı');
      await app.backToMain();

      const flagsToken2 = await dashboard.generateVaultToken(env.VAULT_API, FLAGS_KEY, deviceId);
      const tlsRecovered = await hostApi.rawVaultDownload(FLAGS_KEY, deviceId, { token: flagsToken2 });
      expect(tlsRecovered.status).toBe(200);
    });
  } finally {
    await hostApi.deleteVaultFile(env.SECURE_VAULT_API, E2E_KEY).catch(() => {});
    await hostApi.deleteVaultFile(env.VAULT_API, FLAGS_KEY).catch(() => {});
    await hostApi.retireClientIdentity(secondClientId).catch(() => {});
    await secureVault.cleanup({ device }, sv);
  }
});
