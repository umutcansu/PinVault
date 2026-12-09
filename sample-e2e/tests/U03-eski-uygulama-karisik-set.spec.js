// U03 — Sahadaki eski uygulama (yayınlanmış 2.16.0) karışık bir anahtar setine
// ne yapıyor.
//
// P-256'dan çıkış ve ileride kuantum sonrası imza, anahtar setine yeni türde
// anahtarlar koyacak. Sahada uzun süre 2.16.0 ve öncesiyle derlenmiş uygulamalar
// kalacak. Bu senaryo onların sınırını telefonda gösterir:
//   1. Set {birincil, yedek, P-384} → eski uygulama UYGULAR: P-384 bir EC
//      anahtarı, 2.16.0 onu tanır (P-384 imza anahtarına geçişin ilk adımı bu
//      yüzden sahayı bozmaz).
//   2. Set {birincil, yedek, RSA} → eski uygulama seti VE onu taşıyan config
//      cevabını reddeder; yürürlükteki set kalır, saklı config ile pinli bağlantı
//      sürer. Yeni kütüphane (S07) aynı seti tanımadığı anahtarı atlayarak uygular.
//      Sonuç: EC olmayan bir anahtar, eski uygulamalar sahadayken bir sete
//      konmamalı (CRYPTO_INVENTORY "What a key is"; sunucu böyle bir seti zaten
//      kendisi yayınlamaz).
//
// Uygulama v2.16.0 etiketinden ve Maven Central'daki 2.16.0 kütüphanesiyle
// derlenir (lib/oldRelease.js), ana host değerleriyle. Set, laboratuvar vekili
// tarafından kurtarma anahtarıyla (recovery-1) imzalı olarak cevaba eklenir (S07 /
// G09 düzeneği). Emülatörde koşar (iptables DNAT); sonunda güncel uygulama geri
// kurulur.
const crypto = require('crypto');
const path = require('path');
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const proxy = require('../lib/proxy');
const hostApi = require('../lib/hostApi');
const offlineKeys = require('../lib/offlineKeys');
const oldRelease = require('../lib/oldRelease');
const clientBuild = require('../lib/clientBuild');
const env = require('../lib/env');

const RELEASE_TAG = process.env.E2E_U03_RELEASE_TAG || 'v2.16.0';
const b64 = (buf) => Buffer.from(buf).toString('base64');
const spkiOf = (key) => b64(key.export({ type: 'spki', format: 'der' }));

test('Sürüm: yayınlanmış 2.16.0 uygulaması P-384 anahtarlı seti uyguluyor, RSA anahtarlı seti ve cevabını reddediyor; saklı config ile pinli bağlantı sürüyor', async ({
  app,
  device,
}, testInfo) => {
  test.skip(!device.isEmulator(), 'iptables DNAT yalnızca emülatörde (root) kurulabilir');
  test.skip(env.PLATFORM === 'ios', 'iOS\'ta etiketten derleme yok');
  test.setTimeout(20 * 60 * 1000);

  const backup = offlineKeys.ensure('backup-1');
  const recovery = offlineKeys.ensure('recovery-1');
  const p384 = spkiOf(crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey);
  const rsa = spkiOf(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey);
  const seen = [];
  let mitm;
  let primary;
  let installed = false;

  try {
    await test.step(`Terminal+Mobil: uygulama ${RELEASE_TAG} etiketinden, Maven Central'daki kütüphaneyle derlenip temiz kurulur; Hazır (anahtar seti v0)`, async () => {
      const old = oldRelease.buildApk(env.PROPS_FILE, { ref: RELEASE_TAG, libraryFromRoot: true });
      device.uninstallApp();
      const out = device.installApp(old.file);
      installed = true;
      await attachText(
        testInfo,
        `Eski uygulama: sample-client ${old.ref} (${old.commit}) + PinVault ${old.version} (Maven Central)`,
        [
          `$ ./gradlew assembleDebug -Ppinvault.localPath= -Ppinvault.version=${old.version} -PsampleHostProps=${path.basename(env.PROPS_FILE)}`,
          old.built ? old.log.trim().split('\n').slice(-2).join('\n') : '(daha önce derlenmişti)',
          old.dependency,
          `$ adb uninstall ${env.APP_ID}; adb install -r -t ${path.basename(old.file)}`,
          String(out).trim(),
        ].join('\n'),
      );
      expect(old.dependency).toContain(`io.github.umutcansu:pinvault:${old.version}`);
      primary = await hostApi.signingKeyInfo();
      mitm = await proxy.start({ identity: 'trusted' });
      device.redirectTcp(env.LAN_IP, env.CONFIG_API_PORT, env.PROXY_PORT);
      app.launchFresh();
      const ready = await app.waitReady();
      await app.snap(`eski uygulama (${old.version}): Hazır, anahtar seti v0`);
      expect(SampleApp.signingOf(ready).keySetVersion).toBe(0);
    });

    await test.step('1. Set v1: {birincil, yedek, P-384} → eski uygulama seti uyguluyor (P-384 bir EC anahtarı)', async () => {
      const set = offlineKeys.keySet({ version: 1, keys: [primary.publicKey, backup.pub, p384], signers: [recovery] });
      mitm.setMutate(proxy.injectKeySet(set, seen));
      const status = await app.refreshConfig();
      await app.snap('eski uygulama: P-384 anahtarlı set uygulandı');
      const sig = SampleApp.signingOf(status);
      await attachText(testInfo, 'Eski uygulamanın cevabı (set: birincil P-256, yedek P-256, P-384)', status);
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(sig.keySetVersion).toBe(1);
      expect(sig.trusted).toBe(3);
    });

    await test.step('2. Set v2: {birincil, yedek, RSA} → eski uygulama seti ve cevabı reddediyor; v1 yürürlükte', async () => {
      const set = offlineKeys.keySet({ version: 2, keys: [primary.publicKey, backup.pub, rsa], signers: [recovery] });
      mitm.setMutate(proxy.injectKeySet(set, seen));
      const status = await app.refreshConfig();
      await app.snap('eski uygulama: RSA anahtarlı set reddedildi, config yenilenemedi');
      await attachText(
        testInfo,
        'Eski uygulamanın cevabı (set: birincil, yedek, RSA 2048)',
        [status, '', 'Aynı seti yeni kütüphane RSA anahtarını atlayarak uygular (S07).'].join('\n'),
      );
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('not an EC public key');
      expect(SampleApp.signingOf(status).keySetVersion).toBe(1);
    });

    await test.step('Mobil: reddedilen setten sonra saklı config ile pinli istek sürüyor', async () => {
      const pinned = await app.testLibraryClient();
      await app.snap(`eski uygulama: ${TARGET_HOST} pinli istek başarılı`);
      expect(pinned).toContain('Pinned bağlantı başarılı');
    });
  } finally {
    device.clearNetRules();
    if (mitm) await mitm.stop();
    if (installed) {
      device.uninstallApp();
      clientBuild.buildAndInstall(device, env.PROPS_FILE);
    }
    try {
      app.launchFresh();
      await app.waitReady();
    } catch (e) {
      console.warn(`[U03] temizlikte uygulama açılamadı: ${e.message}`);
    }
  }
});
