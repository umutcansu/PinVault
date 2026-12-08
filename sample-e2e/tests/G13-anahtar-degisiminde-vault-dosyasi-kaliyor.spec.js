// G13 — İmza anahtarı değişince telefonda saklı vault dosyası silinmiyor.
//
// Saklı bir vault dosyası her okunuşta, o an güvenilen anahtarlarla yeniden
// doğrulanır ve yanında yalnız indirildiği andaki imzaları taşır. Eskiden bu
// yüzden imza anahtarı değişip eski anahtar emekli edildiğinde bütün saklı
// dosyalar silinirdi (çevrimdışı cihaz dosyasız kalırdı). Artık sunucu, cihazın
// elindeki sürüm için "değişmedi" (304) derken dosyanın imzalarını yeniden
// gönderiyor; cihaz bunları kendi kopyası için doğrulayıp kaydındakilerin
// yanına ekliyor. Böylece eski anahtar emekli olmadan kopya yeni anahtarın
// imzasını da taşıyor.
//
// Senaryo (yeni anahtar P-384):
//   1. Uygulama iki anahtara güvenir (eski + yeni). Dosya eski anahtarın
//      imzasıyla iner.
//   2. Sunucu yeni anahtarla imzalamaya başlar. "Değişmedi" cevabı yeni imzayı
//      taşır (yalnız bunu okuyabildiğini söyleyen istemciye); telefon eşitler.
//   3. Eski anahtar emekli edilir: uygulama yalnız yeni anahtara güvenen
//      sürümle, verisi silinmeden güncellenir. Sunucu KAPALIYKEN dosya yerinde
//      ve okunuyor.
//
// Geçici test sunucusunda çalışır; sonunda sunucunun anahtar dosyası eski haline
// döner ve uygulama ana host değerleriyle yeniden derlenip kurulur.
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText, redact } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const signingKey = require('../lib/freshSigningKey');
const env = require('../lib/env');

const BOTH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-g13-iki-anahtar.properties');
const NEW_ONLY_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-g13-yeni-anahtar.properties');
const KEY = env.VAULT_KEYS.flags;

function withSigningKeys(props, keys) {
  return props
    .replace(/^host\.signingPublicKey=.*$/m, `host.signingPublicKey=${keys[0]}`)
    .replace(/^host\.signingPublicKeys=.*$/m, `host.signingPublicKeys=${keys.join(',')}`);
}

function propLine(props, key) {
  return (props.split('\n').find((l) => l.startsWith(`${key}=`)) || '').slice(key.length + 1).trim();
}

const sha256Hex = (text) => crypto.createHash('sha256').update(text).digest('hex');

/**
 * Config API portuna laboratuvar isteği (cihaz uçları yönetim portunda değil):
 * sunucunun kendinden imzalı sertifikası burada doğrulanmaz — sınanan şey
 * cevabın başlıkları, bağlantının kimliği değil.
 */
function configApiGet(pathname, headers) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      { host: '127.0.0.1', port: fresh.PORTS.https, path: pathname, headers, rejectUnauthorized: false },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
      },
    );
    req.on('error', reject);
  });
}

test('Web+Mobil: imza anahtarı değişir, eski anahtar emekli edilir; telefonda saklı vault dosyası silinmiyor ve sunucu kapalıyken okunuyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(40 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const originalKeyFile = signingKey.current();
  const next = signingKey.newKey('secp384r1');
  const content = `{"g13":"rotasyon","run":"${Date.now()}"}`;
  let oldKey;
  let props;
  let version;
  let stopped = false;

  try {
    await test.step('Terminal: uygulama iki imza anahtarına güvenecek şekilde derlenip kurulur (sunucunun şimdiki anahtarı + yeni P-384 anahtar)', async () => {
      props = fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS);
      oldKey = propLine(props, 'host.signingPublicKey');
      expect(oldKey).toBe(await signingKey.served());
      fs.writeFileSync(BOTH_PROPS, withSigningKeys(props, [oldKey, next.publicKey]));
      clientBuild.buildAndInstall(device, BOTH_PROPS);
      app.launchFresh();
      expect(await app.waitReady()).toMatch(/Hazır — config v\d+/);
    });

    await test.step('Web+Mobil: dosya yüklenir; telefon indirir (eski anahtarın imzasıyla)', async () => {
      version = await dashboard.uploadVaultText(env.VAULT_API, KEY, content, { policy: 'public' });
      await app.openVault();
      const status = await app.fetchVault(KEY);
      await app.snap('dosya indi, eski anahtarın imzası doğrulandı');
      expect(status).toContain(`${KEY} v${version} indirildi`);
      expect(status).toContain('imza doğrulandı');
      await app.backToMain();
    });

    await test.step('Sunucu: yeni anahtarla imzalamaya başlar; "değişmedi" cevabı dosyanın yeni imzasını taşıyor', async () => {
      await signingKey.swap(next.file);
      expect(await signingKey.served()).toBe(next.publicKey);
      expect(signingKey.curveOf(next.publicKey)).toBe('secp384r1');

      const path304 = `/api/v1/vault/${KEY}?version=${version}`;
      const asking = await configApiGet(path304, { 'X-PinVault-Features': 'keykinds' });
      const older = await configApiGet(path304, { 'X-PinVault-Features': 'redelivery,multisig,keyset' });
      const signature = asking.headers['x-vault-signature'];
      const canonical = `pinvault-vault-file:v1:${KEY}:${version}:${sha256Hex(content)}`;
      const valid = !!signature && crypto.verify(
        'sha256', Buffer.from(canonical, 'utf8'),
        { key: signingKey.publicKeyOf(next.publicKey), dsaEncoding: 'der' }, Buffer.from(signature, 'base64'),
      );
      await attachText(
        testInfo,
        '"Değişmedi" cevabı (GET …/vault/<dosya>?version=<cihazdaki sürüm>)',
        [
          `X-PinVault-Features: keykinds          → HTTP ${asking.status}, X-Vault-Signature: ${signature ? redact(signature, 20) : 'yok'}`,
          `imza yeni anahtarla doğrulanıyor mu     : ${valid}`,
          `X-PinVault-Features: (eski istemci)    → HTTP ${older.status}, X-Vault-Signature: ${older.headers['x-vault-signature'] ? 'var' : 'yok'}`,
          '',
          `imzalanan metin: ${canonical}`,
        ].join('\n'),
      );
      expect(asking.status).toBe(304);
      expect(valid, 'yeni anahtarın imzası 304 ile geliyor').toBe(true);
      expect(older.status).toBe(304);
      expect(older.headers['x-vault-signature'], 'bunu okumayan istemciye imza gönderilmez').toBeUndefined();
    });

    await test.step('Mobil: yeni anahtarla imzalı config kabul ediliyor; dosya eşitlenir ("güncel") — yeni imza kayda eklendi', async () => {
      const refreshed = await app.refreshConfig();
      expect(refreshed).toMatch(/Yeni config uygulandı|Config güncel/);
      await app.openVault();
      const status = await app.fetchVault(KEY);
      await app.snap('dosya güncel: sunucu "değişmedi" dedi');
      expect(status).toContain(`${KEY} güncel (v${version})`);
      await app.backToMain();
    });

    await test.step('Terminal: eski anahtar emekli — uygulama yalnız yeni anahtara güvenen sürümle güncellenir (veri silinmeden); sunucu kapatılır', async () => {
      fs.writeFileSync(NEW_ONLY_PROPS, withSigningKeys(props, [next.publicKey]));
      clientBuild.buildAndInstall(device, NEW_ONLY_PROPS);
      fresh.compose(['stop']);
      stopped = true;
      app.relaunch();
      const status = await app.waitReady();
      await app.snap('güncellenen uygulama, sunucu kapalı: saklı config ile hazır');
      expect(status).toMatch(/Hazır — config v\d+/);
    });

    await test.step('Mobil: saklı dosya yerinde ve okunuyor (sunucuya gidilemez; yalnız yeni anahtarın imzasıyla doğrulandı)', async () => {
      await app.openVault();
      const info = await app.vaultInfo(KEY);
      await app.snap('eski anahtar emekli, sunucu kapalı: dosya okunuyor');
      await attachText(testInfo, 'Telefondaki "Bilgi"', info);
      expect(info).toContain('saklı: var');
      expect(info).toContain(`sürüm: v${version}`);
      expect(info).toContain(content);
      await app.backToMain();
    });
  } finally {
    if (stopped) {
      fresh.compose(['up', '-d']);
      await fresh.waitHealthy().catch(() => {});
    }
    await signingKey.swap(originalKeyFile).catch(() => {});
    await dashboard.page.close().catch(() => {});
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
    app.launchFresh();
    expect(await app.waitReady()).toMatch(/Hazır — config v\d+/);
  }
});
