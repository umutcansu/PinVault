// G14 — telefondaki imza anahtarı seti kaydı silinince.
//
// Uygulama bir anahtar setini (kurtarma anahtarıyla imzalı, "şu imza
// anahtarlarına güven" listesi) uyguladığında bunun sürümünü ayrıca hatırlar
// (taban). Setin kendi kaydı silinirse — uygulamanın depolamasına yazabilen
// biri, ya da eski bir yedek — "set yok" uygulamaya gömülü anahtarlar demek
// olurdu: tam olarak setin iptal ettiği anahtarlar. Bu yüzden set yeniden
// gelene kadar hiçbir config doğrulanmaz, saklı config de kullanılmaz (silinmez).
//
// Önceden iOS bu durumda saklı config'i yüklü bırakıyor ve sunucuya
// ulaşılamayınca "saklı config yok" diyordu; Android "anahtar seti kayıtta yok"
// diyordu. Şimdi ikisi de aynı: neden açıkça söyleniyor, sunucu aynı seti
// gönderince saklı config geri yükleniyor ve uygulama Hazır oluyor.
//
// Geçici test sunucusunda çalışır (setler sunucuda yalnızca eklenir).
const fs = require('fs');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const fresh = require('../lib/freshHost');
const env = require('../lib/env');
const lab = require('../lib/signingLab');

/** Anahtar seti deposunun dosyası (Android: shared_prefs/…xml; iOS: Application Support/pinvault/…plist). */
const KEY_SET_FILE = 'shared_prefs/pinvault_secure_signing_keys.xml';

function wipeKeySetRecord(device) {
  device.stopApp();
  if (env.PLATFORM === 'ios') {
    const file = device.appPath(env.APP_ID, KEY_SET_FILE);
    const existed = fs.existsSync(file);
    fs.rmSync(file, { force: true });
    return `$ rm "${file.replace(env.HOME || process.env.HOME, '~')}"\n(dosya vardı: ${existed ? 'evet' : 'hayır'})`;
  }
  const abs = `/data/data/${env.APP_ID}/${KEY_SET_FILE}`;
  const before = device.rootShell(`ls ${abs} 2>&1 || true`).trim();
  device.rootShell(`rm -f ${abs}`);
  return `$ adb shell su 0 rm -f ${abs}\n(önce: ${before})`;
}

test('Mobil+Sunucu: anahtar seti kaydı silinince saklı config kullanılmıyor, neden söyleniyor; set geri gelince Hazır', async ({
  device,
}, testInfo) => {
  test.skip(!device.isEmulator(), 'Config API portu ve uygulama verisi yalnızca emülatörde/simülatörde değiştirilebilir');
  test.setTimeout(30 * 60 * 1000);
  const app = new SampleApp(device, testInfo);
  let setup;
  let N;

  try {
    await test.step('Terminal+Mobil: bu test için derlenen uygulama (kurtarma anahtarı gömülü) Hazır, anahtar seti v0', async () => {
      setup = await lab.setup(device, testInfo);
      app.launchFresh();
      const ready = await app.waitReady();
      await app.snap('anahtar seti v0');
      expect(SampleApp.signingOf(ready).keySetVersion).toBe(0);
    });

    await test.step('Sunucu: kurtarma anahtarı ayarlanır, set vN = {sunucunun imzalayıcıları} yüklenir', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: kurtarma anahtarının public key\'i', {
        RECOVERY_PUBLIC_KEYS: setup.keys.recovery.pub,
      });
      const scope = await lab.configApiScope();
      N = await lab.nextKeySetVersion();
      const file = lab.labFile(`g14-keyset-v${N}.json`);
      await lab.op(testInfo, `signing-keys.sh keyset: v${N}`, {
        display: `./scripts/signing-keys.sh keyset -v ${N} -k server -s ${lab.KEYS.recovery} -a ${scope} -o ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['keyset', '-v', String(N), '-k', 'server', '-s', lab.KEYS.recovery, '-a', scope, '-o', file.rel],
      });
      const out = await lab.op(testInfo, `signing-keys.sh upload: set v${N}`, {
        display: `./scripts/signing-keys.sh upload ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['upload', file.rel],
      });
      expect(out).toContain('HTTP 200');
    });

    await test.step('Mobil: config yenilenir → set uygulandı', async () => {
      const status = await app.refreshConfig();
      await app.snap(`anahtar seti v${N} uygulandı`);
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(SampleApp.signingOf(status).keySetVersion).toBe(N);
    });

    await test.step('Terminal: uygulama kapatılır, anahtar seti kaydı silinir, Config API portu kesilir', async () => {
      const removed = wipeKeySetRecord(device);
      device.blockTcp(env.LAN_IP, fresh.PORTS.https, 'reject');
      await attachText(testInfo, 'Anahtar seti kaydı silindi; Config API kesik', `${removed}\n\n${env.LAN_IP}:${fresh.PORTS.https} REJECT`);
    });

    await test.step('Mobil: açılış başarısız; neden "anahtar seti", saklı config kullanılmıyor', async () => {
      app.relaunch();
      const status = await app.waitInitFailed();
      await app.snap('anahtar seti kaydı yok + Config API kesik: başlatılamadı');
      await attachText(
        testInfo,
        'Telefondaki hata',
        [
          status,
          '',
          'Önceden iOS burada "No stored config and backend unreachable" diyordu ve saklı',
          'config\'i istemcilerde yüklü bırakıyordu (silinmiş bir setin yerine gömülü anahtarlar).',
        ].join('\n'),
      );
      expect(status).toContain('signing-key set');
      expect(status).not.toContain('No stored config');
    });

    await test.step('Terminal+Mobil: Config API açılır, uygulama yeniden açılır → sunucu seti yeniden gönderir, Hazır', async () => {
      device.clearNetRules();
      app.relaunch();
      const status = await app.waitReady();
      await app.snap(`set v${N} geri geldi: Hazır`);
      expect(SampleApp.signingOf(status).keySetVersion).toBe(N);
    });
  } finally {
    device.clearNetRules();
    await test.step('Sunucu+Terminal: geçici test sunucusunun ortamı sıfırlanır; ana host için derlenen uygulama geri kurulur', async () => {
      await attachText(testInfo, 'Geri dönüş', `$ ./scripts/env-override.sh reset\n${await lab.resetEnv({ force: true })}`);
      await lab.restoreMain(device, app, testInfo);
    });
  }
});
