// E15: config sunucusunun kendi sertifikasının süresini AYNI anahtarla uzatma.
// Sertifika kendinden imzalı ve bir yıl geçerli; telefon süresi geçmiş
// sertifikayı pin doğru olsa da reddeder. "Yedek Anahtara Geç" bunu bir kez
// çözer ama yedeği harcar: yeni yedeğin pin'i dağıtılmış uygulamalarda yoktur,
// ikinci yıl uygulama güncellemesi ister. "Süresini Uzat (aynı anahtar)"
// sertifikayı aynı anahtarla yeniden imzalar: pin anahtara bağlı olduğu için
// değişmez, saklı yedek de olduğu gibi kalır.
//
// Geçici test sunucusunda çalışır (bkz. E03, E10). Sonunda uygulama ana host
// değerleriyle yeniden derlenip kurulur.
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const FRESH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh.properties');
const BACKUP_FILE = path.join(fresh.DIR, 'data/certs/demo-server.backup.jks');

test('Sunucu: sertifikanın süresi aynı anahtarla uzatılınca pin\'ler ve yedek değişmiyor, aynı uygulama bağlanıyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(25 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  let apkPins;
  let before;
  let backupBefore;

  try {
    await test.step('Terminal: uygulama geçici test sunucusunun değerleriyle derlenip kurulur', async () => {
      fs.writeFileSync(FRESH_PROPS, fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS));
      apkPins = fresh.hostPins().slice(0, 2);
      before = await hostApi.servedCert(fresh.PORTS.https, 'localhost');
      backupBefore = fs.existsSync(BACKUP_FILE) ? fs.readFileSync(BACKUP_FILE) : null;
      clientBuild.buildAndInstall(device, FRESH_PROPS);
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('uygulama geçici sunucuya bağlı');
      expect(status).toMatch(/Hazır — config v\d+/);
      expect(before.pin).toBe(apkPins[0]);
    });

    let toast;
    let shownUntil;
    await test.step('Web: "Bootstrap Pin" sekmesi → "Süresini Uzat (aynı anahtar)"', async () => {
      const pinsBefore = await dashboard.bootstrapPins('default-tls');
      const untilBefore = await dashboard.bootstrapValidUntil('default-tls');
      await dashboard.snap('uzatmadan önce: pin\'ler ve bitiş tarihi');
      toast = await dashboard.renewBootstrapCert('default-tls');
      const pinsAfter = await dashboard.bootstrapPins('default-tls');
      shownUntil = await dashboard.bootstrapValidUntil('default-tls');
      await dashboard.snap('uzatmadan sonra: pin\'ler aynı, bitiş tarihi ileride');
      await attachText(
        testInfo,
        'Bootstrap sekmesi: önce / sonra',
        [
          `önce : ${pinsBefore.join(' | ')}  (bitiş ${untilBefore})`,
          `sonra: ${pinsAfter.join(' | ')}  (bitiş ${shownUntil})`,
          `onay : ${dashboard.lastDialog()}`,
          `toast: ${toast}`,
        ].join('\n'),
      );
      expect(pinsAfter).toEqual(pinsBefore);
      expect(pinsAfter.slice(0, 2)).toEqual(apkPins);
      // Tam an karşılaştırılır: taze sunucuda sertifika bugün üretildiği için
      // uzatılmışın bitişi aynı güne düşebilir (yalnızca saati ileride).
      expect(untilBefore).not.toBeNull();
      expect(Date.parse(shownUntil)).toBeGreaterThan(Date.parse(untilBefore));
      await expect(dashboard.page.getByText(shownUntil.slice(0, 10))).toBeVisible();
    });

    await test.step('Terminal: sunucu yeniden başlatılır; aynı anahtar, yeni sertifika', async () => {
      fresh.compose(['restart']);
      await fresh.waitHealthy();
      fresh.provision();
      const after = await hostApi.servedCert(fresh.PORTS.https, 'localhost');
      const backupAfter = fs.existsSync(BACKUP_FILE) ? fs.readFileSync(BACKUP_FILE) : null;
      await attachText(
        testInfo,
        `:${fresh.PORTS.https} sunulan sertifika: önce / sonra`,
        [
          `önce : pin ${before.pin}, seri ${before.serial}, bitiş ${new Date(before.validToMs).toISOString()}`,
          `sonra: pin ${after.pin}, seri ${after.serial}, bitiş ${new Date(after.validToMs).toISOString()}`,
          `data/certs/demo-server.backup.jks: ${backupAfter && backupBefore && backupAfter.equals(backupBefore) ? 'değişmedi' : 'DEĞİŞTİ ya da yok'}`,
          '',
          'Pin anahtarın özeti: sertifika yenilendi, anahtar ve pin aynı kaldı; yedek harcanmadı.',
        ].join('\n'),
      );
      expect(after.pin).toBe(before.pin);
      expect(after.serial).not.toBe(before.serial);
      expect(after.validToMs).toBeGreaterThan(before.validToMs);
      // Sertifika saniye hassasiyetinde: panelin gösterdiği an ile sunulan aynı.
      expect(Math.abs(after.validToMs - Date.parse(shownUntil))).toBeLessThan(1000);
      if (backupBefore) expect(backupAfter.equals(backupBefore)).toBe(true);
    });

    await test.step('Mobil: aynı uygulama (yeniden derlenmeden) sıfırdan başlatılıyor ve bağlanıyor', async () => {
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('yeniden derlenmeyen uygulama uzatılmış sertifikaya bağlandı');
      await attachText(testInfo, 'Telefondaki durum (uygulama verisi silinip açıldı)', status);
      expect(status).toMatch(/Hazır — config v\d+/);
    });
  } finally {
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
  }
});
