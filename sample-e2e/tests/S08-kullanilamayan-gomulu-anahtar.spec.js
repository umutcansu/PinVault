// S08 — Uygulamaya gömülü imza anahtarlarından biri kütüphanenin doğrulayamadığı türde.
//
// Eskiden böyle bir anahtar sessizce atlanır, ama "kaç imza gerekli" denetimi
// yazılan anahtar sayısına bakardı: iki anahtar (biri RSA) ve "2 imza gerekli"
// ile derlenen uygulama açılır, sonra hiçbir config'i kabul etmezdi — neden
// olduğunu söylemeden. Artık başlarken söylüyor: gereken imza sayısı kadar
// kullanılabilir anahtar yoksa uygulama başlamıyor ve kaç anahtarın
// kullanılabildiğini yazıyor. Kullanılabilir anahtar yetiyorsa diğer anahtar
// yalnızca hiçbir şeyi imzalamış sayılmıyor.
//
// Ana host'a karşı koşar; sonunda uygulama ana host değerleriyle yeniden
// derlenip kurulur.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const PROPS = path.join(env.LOCAL_DIR, 'sample-host-s08.properties');

function withKeys(props, keys, required) {
  return props
    .replace(/^host\.signingPublicKey=.*$/m, `host.signingPublicKey=${keys[0]}`)
    .replace(/^host\.signingPublicKeys=.*$/m, `host.signingPublicKeys=${keys.join(',')}`)
    .replace(/^host\.requiredSignatures=.*$/m, `host.requiredSignatures=${required}`);
}

test('İmza katmanı: gömülü anahtarlardan biri RSA — 2 imza istenirse uygulama nedenini söyleyerek başlamıyor; 1 imza yetiyorsa RSA anahtarı yok sayılıyor', async ({
  app,
  device,
}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  const props = fs.readFileSync(env.PROPS_FILE, 'utf8');
  const primary = (await hostApi.signingKeyInfo()).publicKey;
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  try {
    await test.step('Terminal+Mobil: {sunucunun anahtarı, RSA} ve "2 imza gerekli" ile derlenen uygulama başlamıyor, kaç anahtarın kullanılabildiğini söylüyor', async () => {
      fs.writeFileSync(PROPS, withKeys(props, [primary, rsa], 2));
      clientBuild.buildAndInstall(device, PROPS);
      app.launchFresh();
      const status = await app.waitInitFailed();
      await app.snap('kullanılabilir anahtar yetmiyor: başlatılamadı');
      await attachText(testInfo, 'Telefondaki durum kutusu', status);
      expect(status).toContain('PinVault başlatılamadı');
      expect(status).toContain('requiredSignatures(2)');
      expect(status).toContain('1 of the 2 configured');
    });

    await test.step('Terminal+Mobil: aynı anahtarlar, "1 imza gerekli" → uygulama hazır; güvenilen tek anahtar sunucununki', async () => {
      fs.writeFileSync(PROPS, withKeys(props, [primary, rsa], 1));
      clientBuild.buildAndInstall(device, PROPS);
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('RSA anahtarı yok sayıldı: hazır');
      expect(status).toMatch(/Hazır — config v\d+/);
      expect(SampleApp.signingOf(status).trusted).toBe(1);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
    });
  } finally {
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
    try {
      app.launchFresh();
      await app.waitReady();
    } catch (e) {
      console.warn(`[S08] temizlikte uygulama açılamadı: ${e.message}`);
    }
  }
});
