// I10 — iOS: anahtar seti kaydı silinince saklı vault dosyası silinmiyor (güvenlik incelemesi 2026-12-12, F4).
//
// Uygulama bir anahtar setini uyguladığında sürümünü Keychain'de ayrıca hatırlar (taban).
// Setin kendi kaydı (uygulama kabındaki dosya) silinir ya da eski bir yedekten geri gelirse
// set tabanın altında kalır ve hiçbir imza doğrulanmaz. iOS bu durumda saklı vault
// dosyasını açılmaya çalışıldığında "kurcalanmış" sayıp SİLİYORDU; Android "şu an
// denetlenemiyor" deyip saklıyordu. Artık iOS da saklıyor (VaultFileGuardTests).
//
// Örnek uygulama, kütüphane başlamadan dosya açamıyor (set tabanın altındayken başlangıç
// reddediliyor), o yüzden silme yolunu buradan tetikleyemiyoruz: bu senaryo, böyle bir
// kesintiden sonra dosyanın yerinde kaldığını ve set geri gelince sunucudan yeniden
// indirilmeden okunduğunu gösteriyor.
//
// Geçici test sunucusunda, iOS simülatöründe koşar. Sonunda ortam .env'e döner ve ana
// host için derlenen uygulama geri kurulur.
const fs = require('fs');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const fresh = require('../lib/freshHost');
const env = require('../lib/env');
const lab = require('../lib/signingLab');

const KEY_SET_FILE = 'shared_prefs/pinvault_secure_signing_keys.xml';
const KEY = env.VAULT_KEYS.flags;

test.skip(({ device }) => device.platform !== 'ios', 'Yalnızca iOS: Android bu durumda dosyayı zaten saklıyordu (VaultFileGuardTest, G14)');

test('Mobil+Sunucu: iOS — anahtar seti tabanın altındayken saklı vault dosyası silinmiyor; set geri gelince okunuyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(30 * 60 * 1000);
  await fresh.ensure();
  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const content = `{"i10":"taban","run":"${Date.now()}"}`;
  let setup;
  let N;
  let version;

  try {
    await test.step('Terminal+Mobil: bu test için derlenen uygulama (kurtarma anahtarı gömülü) Hazır', async () => {
      setup = await lab.setup(device, testInfo);
      app.launchFresh();
      await app.waitReady();
    });

    await test.step('Sunucu+Mobil: set vN yüklenir ve uygulanır; vault dosyası yüklenir, telefon indirir', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: kurtarma anahtarının public key\'i', { RECOVERY_PUBLIC_KEYS: setup.keys.recovery.pub });
      const scope = await lab.configApiScope();
      N = await lab.nextKeySetVersion();
      const file = lab.labFile(`i10-keyset-v${N}.json`);
      await lab.op(testInfo, `signing-keys.sh keyset: v${N}`, {
        display: `./scripts/signing-keys.sh keyset -v ${N} -k server -s ${lab.KEYS.recovery} -a ${scope} -o ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['keyset', '-v', String(N), '-k', 'server', '-s', lab.KEYS.recovery, '-a', scope, '-o', file.rel],
      });
      expect(await lab.op(testInfo, `signing-keys.sh upload: set v${N}`, {
        display: `./scripts/signing-keys.sh upload ${file.rel}`, file: './scripts/signing-keys.sh', args: ['upload', file.rel],
      })).toContain('HTTP 200');
      expect(SampleApp.signingOf(await app.refreshConfig()).keySetVersion).toBe(N);

      version = await dashboard.uploadVaultText(env.VAULT_API, KEY, content, { policy: 'public' });
      await app.openVault();
      const status = await app.fetchVault(KEY);
      expect(status).toContain(`${KEY} v${version} indirildi`);
      await app.backToMain();
    });

    await test.step('Terminal: uygulama kapatılır, anahtar seti kaydı silinir (Keychain tabanı kalır), Config API kesilir', async () => {
      device.stopApp();
      const path = device.appPath(env.APP_ID, KEY_SET_FILE);
      const existed = fs.existsSync(path);
      fs.rmSync(path, { force: true });
      device.blockTcp(env.LAN_IP, fresh.PORTS.https, 'reject');
      await attachText(testInfo, 'Anahtar seti kaydı silindi; Config API kesik', `$ rm "${path}"\n(dosya vardı: ${existed ? 'evet' : 'hayır'})\n${env.LAN_IP}:${fresh.PORTS.https} REJECT`);
    });

    await test.step('Mobil: açılış anahtar seti yüzünden başarısız (vault düğmeleri kapalı: başlamamış kütüphane dosya açmaz)', async () => {
      app.relaunch();
      expect(await app.waitInitFailed()).toContain('signing-key set');
      await app.snap('set tabanın altında: başlatılamadı');
    });

    await test.step('Terminal+Mobil: Config API açılır; set geri gelir; dosya yeniden indirilmeden okunuyor', async () => {
      device.clearNetRules();
      app.relaunch();
      expect(SampleApp.signingOf(await app.waitReady()).keySetVersion).toBe(N);
      device.blockTcp(env.LAN_IP, fresh.PORTS.https, 'reject');
      await app.openVault();
      const info = await app.vaultInfo(KEY);
      await app.snap('set geri geldi: dosya yerinde');
      await attachText(testInfo, 'Telefondaki "Bilgi" (set geri geldikten sonra, sunucu kesik)', info);
      expect(info).toContain('saklı: var');
      expect(info).toContain(`sürüm: v${version}`);
      expect(info).toContain(content);
      await app.backToMain();
    });
  } finally {
    device.clearNetRules();
    await dashboard.page.close().catch(() => {});
    await attachText(testInfo, 'Geri dönüş', `$ ./scripts/env-override.sh reset\n${await lab.resetEnv({ force: true })}`);
    await lab.restoreMain(device, app, testInfo);
  }
});
