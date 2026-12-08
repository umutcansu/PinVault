// F07: açılışta config isteğinin deneme sayısı (PinVaultConfig.maxRetryCount)
// gerçekten uygulanıyor.
//
// Saklı config varken Config API'ye ulaşılamazsa açılış, saklı config'le Hazır
// olmadan önce sunucuyu birkaç kez dener; denemeler arasında 2 sn, 4 sn, …
// bekler. Önceden bu sayı iki platformda da Config API bloklarına ulaşmıyordu:
// Android her blok için 3 yazıyordu, iOS değeri hiç geçirmiyordu. Şimdi 1–10
// arasında uygulanıyor. Senaryo aynı uygulamayı 1 ve 3 denemeyle açar: 3
// denemeli açılış, aradaki iki bekleme (2 + 4 = 6 sn) kadar uzun sürmeli.
//
// Config API portu "reject" ile kesilir: her deneme hemen başarısız olur, süre
// yalnızca bekleme aralıklarından gelir.
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const env = require('../lib/env');

test('Mobil: Config API kesikken açılış maxRetryCount kadar dener, sonra saklı config\'le Hazır', async ({ app, device }, testInfo) => {
  test.skip(!device.isEmulator(), 'Config API portu yalnızca emülatörde/simülatörde kesilebilir');
  test.setTimeout(12 * 60 * 1000);

  const version = SampleApp.hostVersion(app.status(), TARGET_HOST);
  const timings = {};

  /** Config API kesikken uygulamayı açar; Hazır olana kadar geçen süre (ms). */
  async function offlineStart(retries) {
    device.blockTcp(env.LAN_IP, env.CONFIG_API_PORT, 'reject');
    try {
      const started = Date.now();
      app.relaunch();
      const status = await app.waitReady();
      const ms = Date.now() - started;
      await app.snap(`maxRetryCount ${retries}, Config API kesik: saklı config'le Hazır (${(ms / 1000).toFixed(1)} sn)`);
      expect(SampleApp.hostVersion(status, TARGET_HOST)).toBe(version);
      return ms;
    } finally {
      device.clearNetRules();
    }
  }

  async function setRetries(retries) {
    await app.openSettings();
    const result = await app.setMaxRetry(retries);
    await app.snapResult(`deneme sayısı ${retries}`);
    expect(result).toContain(`Deneme sayısı: ${retries}`);
    expect(result).toMatch(/Hazır — config v\d+/);
    await app.backToMain();
  }

  try {
    for (const retries of [1, 3]) {
      await test.step(`Mobil: deneme sayısı ${retries}; Config API kesikken yeniden açılış`, async () => {
        await setRetries(retries);
        timings[retries] = await offlineStart(retries);
      });
    }

    await test.step('Karşılaştırma: 3 denemeli açılış iki bekleme (2 + 4 sn) kadar uzun', async () => {
      const extra = timings[3] - timings[1];
      await attachText(
        testInfo,
        'Açılış süreleri (Config API "reject" ile kesik)',
        [
          `maxRetryCount 1: ${(timings[1] / 1000).toFixed(1)} sn (tek deneme, bekleme yok)`,
          `maxRetryCount 3: ${(timings[3] / 1000).toFixed(1)} sn (üç deneme, 2 + 4 sn bekleme)`,
          `fark: ${(extra / 1000).toFixed(1)} sn`,
          '',
          'Önceden bu ayar Config API bloklarına ulaşmıyordu: iki açılış da 3 denemeyle,',
          'aynı sürede biterdi.',
        ].join('\n'),
      );
      expect(extra, 'iki bekleme (6 sn) kadar fark').toBeGreaterThanOrEqual(5_000);
      expect(extra, 'üç denemeden fazlası değil').toBeLessThan(15_000);
    });
  } finally {
    device.clearNetRules();
    // Varsayılana dön.
    await setRetries(3).catch(() => {});
  }
});
