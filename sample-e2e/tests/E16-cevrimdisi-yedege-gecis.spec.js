// E16: Config API sertifikasının ÇEVRİMDIŞI yedeğine geçiş. Sunucudaki yedek
// anahtar asıl anahtarla aynı dizinde durur: sunucunun diski ele geçirilirse
// ikisi birlikte gider. Çevrimdışı yedeğin anahtarı sunucuya hiç girmez (kasada
// durur); pin'i uygulamaya diğer ikisiyle birlikte gömülür. Disk ele
// geçirildiğinde kasadaki .p12 panelden yüklenir, sunucu sertifikayı o anahtarla
// yeniden üretir ve yeni bir sunucu yedeği hazırlar; eski asıl pin ve eski
// sunucu yedeği listeden çıkar. Uygulama yeniden derlenmeden bağlanır.
//
// Anahtar, "sunucu olmayan makine" yerine geçen geçici bir dizinde
// offline-keygen.sh tls ile üretilir (betik sunucu kurulumunun yanında çalışmaz).
// Geçici test sunucusunda çalışır (bkz. E10, E15). Sonunda uygulama ana host
// değerleriyle yeniden derlenip kurulur.
const fs = require('fs');
const os = require('os');
const tls = require('tls');
const crypto = require('crypto');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const FRESH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh.properties');
const BACKUP_FILE = path.join(fresh.DIR, 'data/certs/demo-server.backup.jks');
const KEYGEN = path.join(__dirname, '../../sample-host/scripts/offline-keygen.sh');
const PASSPHRASE = 'kasa-parolasi-e16-2026';

/** "Sunucu olmayan makine": betiğin bir kopyası boş bir dizinde, anahtarlar onun altında. */
function makeOfflineKey(name) {
  const machine = fs.mkdtempSync(path.join(os.tmpdir(), 'pinvault-offline-'));
  fs.mkdirSync(path.join(machine, 'scripts'));
  const script = path.join(machine, 'scripts', 'offline-keygen.sh');
  fs.copyFileSync(KEYGEN, script);
  const passFile = path.join(machine, 'parola.txt');
  fs.writeFileSync(passFile, `${PASSPHRASE}\n`, { mode: 0o600 });
  const keysDir = path.join(machine, 'keys');
  const out = execFileSync('bash', [script, 'tls', name], {
    cwd: machine,
    encoding: 'utf8',
    env: { ...process.env, OFFLINE_KEYS_DIR: keysDir, OFFLINE_KEY_PASSPHRASE_FILE: passFile },
  });
  return {
    machine,
    out,
    p12: path.join(keysDir, `${name}.p12`),
    pin: fs.readFileSync(path.join(keysDir, `${name}.pin`), 'utf8').trim(),
  };
}

test('Sunucu: disk ele geçirilince çevrimdışı yedeğe geçiliyor, aynı uygulama bağlanmaya devam ediyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(25 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  let key;
  let before;

  try {
    await test.step('Terminal (sunucu olmayan makine): offline-keygen.sh tls ile çevrimdışı yedek anahtar', async () => {
      key = makeOfflineKey('config-yedek-1');
      await attachText(
        testInfo,
        'offline-keygen.sh tls config-yedek-1',
        [
          key.out.replace(key.machine, '<çevrimdışı makine>'),
          `dosyalar: ${fs.readdirSync(path.dirname(key.p12)).join(', ')}`,
          `.p12 izinleri: ${(fs.statSync(key.p12).mode & 0o777).toString(8)}`,
        ].join('\n'),
      );
      expect(key.pin).toMatch(/^[A-Za-z0-9+/]{43}=$/);
      expect(fs.statSync(key.p12).mode & 0o077).toBe(0);
    });

    await test.step('Web: bir sertifika otoritesinin pin\'i çevrimdışı yedek olarak eklenmez (backup_is_ca)', async () => {
      // İnceleme 2026-12-03: uygulama bootstrap pin'lerini sunulan zincir boyunca eşler; bir
      // CA'nın pin'i "yedek" olsaydı o CA'nın bu adres için verdiği her sertifika kabul edilirdi.
      const root = tls.rootCertificates.map((pem) => new crypto.X509Certificate(pem)).find((c) => c.subject.includes('ISRG Root X1'));
      expect(root, 'ISRG Root X1 Node\'un kök listesinde').toBeTruthy();
      const caPin = crypto.createHash('sha256').update(root.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
      const before = await dashboard.offlinePins('default-tls');
      const toast = await dashboard.addOfflinePin('default-tls', caPin);
      await attachText(testInfo, 'CA pin\'i reddedildi', [`pin: ${caPin} (ISRG Root X1)`, `toast: ${toast}`].join('\n'));
      expect(toast).toMatch(/sertifika otoritesi|certificate authority/i);
      expect(toast).toContain('ISRG Root X1');
      expect(await dashboard.offlinePins('default-tls')).toEqual(before);
    });

    await test.step('Web: "Bootstrap Pin" → Çevrimdışı Yedekler → pin eklenir', async () => {
      const pinsBefore = (await dashboard.serverTlsPins('default-tls')).pins;
      const toast = await dashboard.addOfflinePin('default-tls', key.pin);
      const offline = await dashboard.offlinePins('default-tls');
      const pinsAfter = (await dashboard.serverTlsPins('default-tls')).pins;
      await dashboard.snapCard('#bootstrap-offline-card', 'çevrimdışı yedekler: pin eklendi');
      await attachText(
        testInfo,
        'Bootstrap pin\'leri: önce / sonra',
        [`önce : ${pinsBefore.join(' | ')}`, `sonra: ${pinsAfter.join(' | ')}`, `toast: ${toast}`].join('\n'),
      );
      expect(offline).toEqual([key.pin]);
      expect(pinsAfter).toEqual([...pinsBefore.slice(0, 2), key.pin]);
    });

    await test.step('Terminal: uygulama üç pin\'le (asıl, sunucu yedeği, çevrimdışı yedek) derlenip kurulur', async () => {
      const props = fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS);
      fs.writeFileSync(FRESH_PROPS, props);
      before = await hostApi.servedCert(fresh.PORTS.https, 'localhost');
      clientBuild.buildAndInstall(device, FRESH_PROPS);
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('uygulama geçici sunucuya bağlı');
      await attachText(testInfo, 'Uygulamaya gömülen başlangıç pin\'leri', props.split('\n').filter((l) => l.startsWith('host.bootstrapPin')).join('\n'));
      expect(props).toContain(`host.bootstrapPinsOffline=${key.pin}`);
      expect(status).toMatch(/Hazır — config v\d+/);
    });

    let oldPins;
    let newPins;
    await test.step('Web: "Çevrimdışı Yedeğe Geç" — kasadaki .p12 ve parolası yüklenir', async () => {
      oldPins = (await dashboard.serverTlsPins('default-tls')).pins;
      const backupBefore = fs.readFileSync(BACKUP_FILE);
      const result = await dashboard.rotateToOffline('default-tls', key.p12, PASSPHRASE);
      newPins = (await dashboard.serverTlsPins('default-tls')).pins;
      await expect(dashboard.page.locator('.hash-box span').first()).toContainText(key.pin, { timeout: 20_000 });
      const offlineAfter = await dashboard.offlinePins('default-tls');
      await dashboard.snap('çevrimdışı yedeğe geçildi: yeni pin\'ler');
      await attachText(
        testInfo,
        'rotate-to-offline',
        [
          `önce : ${oldPins.join(' | ')}`,
          `sonra: ${newPins.join(' | ')}`,
          `onay : ${dashboard.lastDialog()}`,
          `HTTP ${result.status}, toast: ${result.toast}`,
          `data/certs/demo-server.backup.jks: ${backupBefore.equals(fs.readFileSync(BACKUP_FILE)) ? 'DEĞİŞMEDİ' : 'yeni yedek'}`,
        ].join('\n'),
      );
      expect(result.status).toBe(200);
      expect(newPins[0]).toBe(key.pin);
      expect(newPins).not.toContain(oldPins[0]);
      expect(newPins).not.toContain(oldPins[1]);
      expect(offlineAfter).toEqual([]);
      expect(backupBefore.equals(fs.readFileSync(BACKUP_FILE))).toBe(false);
    });

    await test.step('Terminal: sunucu yeniden başlatılır; sertifikayı kasadaki anahtar sunuyor', async () => {
      fresh.compose(['restart']);
      await fresh.waitHealthy();
      fresh.provision();
      let after;
      await expect
        .poll(async () => {
          after = await hostApi.servedCert(fresh.PORTS.https, 'localhost').catch(() => null);
          return after && after.pin;
        }, { timeout: 60_000, intervals: [1000, 2000] })
        .toBe(key.pin);
      await expect.poll(() => device.epochMs(), { timeout: 30_000, intervals: [1000] }).toBeGreaterThan(after.validFromMs + 1000);
      await attachText(
        testInfo,
        `:${fresh.PORTS.https} sunulan sertifika: önce / sonra`,
        [
          `önce : pin ${before.pin}, seri ${before.serial}`,
          `sonra: pin ${after.pin}, seri ${after.serial}, bitiş ${new Date(after.validToMs).toISOString()}`,
          '',
          'Sunulan anahtar, uygulamanın çevrimdışı yedek olarak taşıdığı pin\'e ait.',
        ].join('\n'),
      );
    });

    await test.step('Mobil: aynı uygulama (yeniden derlenmeden) sıfırdan başlatılıyor ve bağlanıyor', async () => {
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('yeniden derlenmeyen uygulama çevrimdışı yedekle bağlandı');
      await attachText(testInfo, 'Telefondaki durum (uygulama verisi silinip açıldı)', status);
      expect(status).toMatch(/Hazır — config v\d+/);
    });
  } finally {
    if (key) fs.rmSync(key.machine, { recursive: true, force: true });
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
  }
});
