// S07 — Anahtar setinde kütüphanenin tanımadığı türde bir anahtar.
//
// Kütüphane 2.17.1'e kadar, anahtar setinde EC olmayan tek bir anahtar görünce
// setin tamamını ve onunla gelen config cevabını reddediyordu: sunucu ileride
// yeni türde bir imza anahtarı yayınladığı gün sahadaki uygulamalar pin
// güncellemesi alamaz olurdu. Artık tanımadığı türdeki anahtarı ATLIYOR (o
// anahtar hiçbir şeyi imzalamış sayılmaz), seti reddetmiyor; anahtar olmayan
// bir girdi ise seti yine reddettiriyor. Kural üç platformda aynı
// (CRYPTO_INVENTORY.md → "What a key is").
//
// Sunucu bu türde bir seti kendisi yayınlamaz (denetleyemediği anahtarı
// iletmez); seti laboratuvar vekili, kurtarma anahtarıyla (recovery-1) imzalı
// olarak cevaba ekler — G09'daki düzenek:
//
//   1. {birincil, yedek, RSA, henüz bilinmeyen bir tür} → set uygulanıyor,
//      telefon yalnız tanıdığı iki anahtara güveniyor, config iniyor.
//   2. {birincil, RSA} ve "2 imza gerekli" → tanınan anahtar yetmiyor: set ve
//      cevap reddediliyor, yürürlükteki set kalıyor.
//   3. Sıkıştırılmış noktalı bir anahtar (anahtar değil) → set reddediliyor.
//
// Emülatörde koşar (iptables DNAT). Ana host'a dokunmaz; uygulanan set senaryo
// sonunda uygulama verisiyle birlikte silinir.
const crypto = require('crypto');
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const proxy = require('../lib/proxy');
const hostApi = require('../lib/hostApi');
const offlineKeys = require('../lib/offlineKeys');
const env = require('../lib/env');

const b64 = (buf) => Buffer.from(buf).toString('base64');

/** Yapısı sağlam, algoritma kimliğini hiçbir kütüphanenin tanımadığı bir anahtar (SubjectPublicKeyInfo). */
function keyOfAKindNobodyKnows() {
  const algorithm = Buffer.from('300B0609608648016503040312', 'hex');
  const key = Buffer.concat([Buffer.from([0x03, 0x41, 0x00]), crypto.randomBytes(64)]);
  return b64(Buffer.concat([Buffer.from([0x30, algorithm.length + key.length]), algorithm, key]));
}

/** P-256 anahtarı, noktası sıkıştırılmış: eğri adını taşıyor ama hiçbir platformun okuduğu bir anahtar değil. */
function compressedP256() {
  const spki = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'der' });
  const point = spki.subarray(spki.length - 65);
  const short = Buffer.concat([Buffer.from([0x02 + (point[64] & 1)]), point.subarray(1, 33)]);
  return b64(Buffer.concat([Buffer.from([0x30, 0x39]), spki.subarray(2, 23), Buffer.from([0x03, 0x22, 0x00]), short]));
}

test('İmza katmanı: anahtar setindeki tanınmayan türde anahtar atlanıyor, set uygulanıyor; tanınan anahtar yetmezse ya da girdi anahtar değilse set reddediliyor', async ({
  app,
  device,
  run,
}, testInfo) => {
  test.skip(!device.isEmulator(), 'iptables DNAT yalnızca emülatörde (root) kurulabilir');
  test.setTimeout(10 * 60 * 1000);

  const backup = offlineKeys.ensure('backup-1');
  const recovery = offlineKeys.ensure('recovery-1');
  const rsa = b64(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }));
  const future = keyOfAKindNobodyKnows();
  const seen = [];
  let mitm;
  let primary;

  try {
    await test.step('Hazırlık: vekil sunucunun kendi TLS anahtarıyla araya girer, henüz bir şey değiştirmiyor → telefon gömülü anahtarlarla (anahtar seti v0) Hazır', async () => {
      primary = await hostApi.signingKeyInfo();
      mitm = await proxy.start({ identity: 'trusted' });
      device.redirectTcp(env.LAN_IP, env.CONFIG_API_PORT, env.PROXY_PORT);
      app.relaunch();
      const ready = await app.waitReady();
      const sig = SampleApp.signingOf(ready);
      expect(sig.keySetVersion).toBe(0);
      expect(sig.trusted).toBe(2);
      expect(run.signing.recoveryKeyId).toBe(recovery.keyId);
    });

    await test.step('1. Set v1: {birincil, yedek, RSA, bilinmeyen bir tür} → uygulanıyor; telefon yalnız tanıdığı iki anahtara güveniyor', async () => {
      const set = offlineKeys.keySet({ version: 1, keys: [primary.publicKey, backup.pub, rsa, future], signers: [recovery] });
      mitm.setMutate(proxy.injectKeySet(set, seen));
      const status = await app.refreshConfig();
      await app.snap('tanınmayan türde iki anahtar taşıyan set uygulandı: v1, iki güvenilen anahtar');
      const sig = SampleApp.signingOf(status);
      await attachText(
        testInfo,
        'Tanınmayan türde anahtar taşıyan set (kurtarma anahtarıyla imzalı)',
        [
          `payload    : ${set.payload.slice(0, 70)}…`,
          `listelenen : 4 anahtar — ana host birincil (EC P-256), backup-1 (EC P-256), RSA 2048, algoritma kimliği bilinmeyen bir anahtar`,
          `set imzası : keyId ${set.signatures[0].keyId.slice(0, 16)}… (recovery-1)`,
          '',
          'TELEFONUN CEVABI',
          status.split('\n').filter((l) => /Config|İmza|imzalayan/.test(l)).join('\n'),
        ].join('\n'),
      );
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(sig.keySetVersion).toBe(1);
      expect(sig.trusted, 'tanınmayan iki anahtar güvenilen sayılmıyor').toBe(2);
      expect(sig.signedBy).toEqual([primary.keyId.slice(0, 12)]);
    });

    await test.step('Mobil: Depolama — anahtar seti v1; güvenilenler yalnız iki EC anahtarı; pinli istek başarılı', async () => {
      await app.openStorage();
      const detail = SampleApp.signingDetailOf(await app.storageText());
      await app.snap('Depolama: anahtar seti v1, tanınan iki anahtar');
      await attachText(testInfo, 'Depolama (PinVault.signingStatus)', detail.text);
      expect(detail.keySetVersion).toBe(1);
      expect(new Set(detail.trusted)).toEqual(new Set([primary.keyId, backup.keyId]));
      await app.backToMain();
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
    });

    await test.step('2. Set v2: {birincil, RSA}, "2 imza gerekli" → tanınan tek anahtar yetmiyor: set ve cevap reddediliyor, v1 yürürlükte', async () => {
      const set = offlineKeys.keySet({ version: 2, keys: [primary.publicKey, rsa], signers: [recovery], requiredSignatures: 2 });
      mitm.setMutate(proxy.injectKeySet(set, seen));
      const status = await app.refreshConfig();
      await app.snap('iki imza isteyen ama tek tanınan anahtarı olan set: config yenilenemedi');
      await attachText(testInfo, 'Telefonun cevabı', status);
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('it requires 2 signatures but lists only 1 key(s) this library verifies with');
      expect(SampleApp.signingOf(status).keySetVersion).toBe(1);
    });

    await test.step('3. Set v3: {birincil, sıkıştırılmış noktalı bir "anahtar"} → anahtar olmayan girdi seti reddettiriyor, v1 yürürlükte', async () => {
      const bad = compressedP256();
      const set = offlineKeys.keySet({ version: 3, keys: [primary.publicKey, bad], signers: [recovery] });
      mitm.setMutate(proxy.injectKeySet(set, seen));
      const status = await app.refreshConfig();
      await app.snap('anahtar olmayan girdi taşıyan set: config yenilenemedi');
      await attachText(testInfo, 'Telefonun cevabı', status);
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('Signing-key set rejected — not a public key');
      expect(SampleApp.signingOf(status).keySetVersion).toBe(1);
    });

    await test.step('Mobil: reddedilen setlerden sonra saklı config ile pinli istek sürüyor', async () => {
      const pinned = await app.testLibraryClient();
      await app.snap(`reddedilen setlerden sonra: ${TARGET_HOST} pinli istek başarılı`);
      expect(pinned).toContain('Pinned bağlantı başarılı');
    });

    await test.step('Terminal: yönlendirme kaldırılır → doğrudan sunucuyla Hazır; uygulanan set v1 kalıcı', async () => {
      device.clearNetRules();
      await mitm.stop();
      mitm = null;
      app.relaunch();
      const ready = await app.waitReady();
      expect(SampleApp.signingOf(ready).keySetVersion).toBe(1);
    });
  } finally {
    device.clearNetRules();
    if (mitm) await mitm.stop();
    // Uygulanan set cihazda kalıcı; verisi silinmiş açılış onu da siler.
    try {
      app.launchFresh();
      await app.waitReady();
    } catch (e) {
      console.warn(`[S07] temizlikte uygulama açılamadı: ${e.message}`);
    }
  }
});
