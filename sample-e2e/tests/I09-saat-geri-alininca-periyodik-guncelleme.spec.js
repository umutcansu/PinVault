// I09 — iOS: saat geri alınınca periyodik güncelleme durmuyor; vakti geçmiş
// güncelleme uygulama öne gelince çalışıyor.
//
// Saati ileri kalmış bir telefonda periyodik güncelleme çalışır; sonra saat
// düzelir. Kütüphanenin gözünde son çalışma artık "gelecekte"dir. 2.15.1'de
// zamanlayıcı her bakışta "bir periyot daha bekle" diyor ve bunu hatırlamıyordu:
// saat eski noktayı geçene kadar (burada 1 saat) hiçbir güncelleme çalışmıyordu.
// Doğrusu: bekleme düzeltilmiş saatten bir kez yeniden başlar, sonraki
// güncelleme en çok bir periyot (15 dk) gecikir.
//
// Simülatörde döngünün 15 dakikalık zamanlayıcısı beklenmez: uygulamanın saati
// control.json ile kaydırılır (kütüphanenin duvar saati) ve uygulama arka plana
// alınıp öne getirilir — vakti geçmiş güncellemeyi 2.15.1'den beri bu an çalıştırıyor.
// "Şimdi çalıştır" bildirimi yalnızca saat ilerideyken yapılan ilk çalışma için
// kullanılır; sonraki güncellemeler hiçbir düğmeye ya da bildirime bağlı değildir.
//
// Kanıt: kütüphanenin günlüğü (log show: "Fetching config update", "Config
// updated", "App became active and the periodic update is overdue") ve
// istekte görünen pin sürümü. Olay listesindeki "[config] UPDATED v<n>" etiketi
// config'in en yüksek host sürümüdür; hedef host o değilse değişmez, bu yüzden
// çalışmanın kanıtı günlükten okunur.
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { sleep } = require('../lib/device');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const AHEAD_S = 60 * 60; // saat 1 saat ileride
const PERIOD_PLUS_MARGIN_S = 16 * 60; // örnek uygulamanın periyodu 15 dk

test.skip(({ device }) => device.platform !== 'ios', 'Yalnızca iOS: uygulama içi zamanlayıcı (Android\'de WorkManager kendi saatini tutar: 11 ve A27)');

test('iOS: saat ileriyken çalışan güncellemeden sonra saat düzelince sonraki güncelleme bir periyot içinde, düğmeye basmadan geliyor', async ({
  app,
  device,
  dashboard,
  run,
}, testInfo) => {
  test.setTimeout(8 * 60 * 1000);
  const tasks = () => (device.report(env.APP_ID) || {}).scheduledTasks || [];
  const FETCH = /Fetching config update/;
  const UPDATED = /Config updated: \d+ → \d+/;
  const OVERDUE = /App became active and the periodic update is overdue/;
  const libraryLog = () => device.logcat({ match: /Fetching config update|Config updated|Config is already current|periodic|E2E: clock offset/ });
  let v0;
  let shifted = 0;
  const shift = (seconds) => {
    device.shiftClock(seconds);
    shifted += seconds;
  };

  try {
    await test.step('Mobil: periyodik iş planlı (ENQUEUED)', async () => {
      await expect.poll(() => tasks().filter((t) => t.state === 'ENQUEUED').length, { timeout: 30_000 }).toBe(1);
    });

    await test.step('Web: yedek pin eklenir (sürüm +1)', async () => {
      await dashboard.openHost(TARGET_HOST);
      v0 = await dashboard.version();
      await dashboard.setPins(TARGET_HOST, [...run.goodPins, hostApi.randomPin()]);
      await expect.poll(() => dashboard.version()).toBe(v0 + 1);
    });

    await test.step('Mobil: saat 1 saat ilerideyken periyodik güncelleme çalışır (son çalışma "gelecekte" kalacak)', async () => {
      device.clearLogcat();
      shift(AHEAD_S);
      device.runScheduledJobs(env.APP_ID);
      await expect.poll(() => device.logcat({ match: UPDATED }), { timeout: 60_000, intervals: [2000] }).toMatch(UPDATED);
      await expect.poll(() => tasks().filter((t) => t.state === 'ENQUEUED').length, { timeout: 20_000 }).toBe(1);
      await app.snap('saat 1 saat ileride — periyodik güncelleme çalıştı');
      await attachText(testInfo, 'Saat ilerideyken çalışan güncelleme', [
        device.clockText(),
        '',
        'log show (kütüphane):',
        libraryLog(),
      ].join('\n'));
    });

    await test.step('Mobil: saat düzeltilir; Web\'de bir pin daha değişir (sürüm +2)', async () => {
      shift(-AHEAD_S);
      await dashboard.setPins(TARGET_HOST, [...run.goodPins, hostApi.randomPin()]);
      await expect.poll(() => dashboard.version()).toBe(v0 + 2);
    });

    await test.step('Mobil: uygulama öne gelir — henüz vakti gelmedi, güncelleme çalışmaz', async () => {
      await sleep(1500);
      device.clearLogcat();
      device.backgroundAndReturn(env.APP_ID);
      await sleep(6000);
      const log = device.logcat({ match: FETCH });
      await attachText(testInfo, 'Saat düzeldi, uygulama öne geldi', [device.clockText(), '', 'log show — config isteği:', log || '(satır yok: güncelleme çalışmadı)'].join('\n'));
      expect(log).not.toMatch(FETCH);
      await app.snap('saat düzeldi, uygulama öne geldi — vakti gelmedi');
    });

    await test.step('Mobil: bir periyot (16 dk) sonra uygulama öne gelince güncelleme düğmeye basmadan çalışır', async () => {
      device.clearLogcat();
      shift(PERIOD_PLUS_MARGIN_S);
      device.backgroundAndReturn(env.APP_ID);
      await expect.poll(() => device.logcat({ match: UPDATED }), { timeout: 60_000, intervals: [2000] }).toMatch(UPDATED);
      await app.snap('düzeltilmiş saatten bir periyot sonra güncelleme geldi — düğmeye basılmadı');
      await attachText(testInfo, 'Saat düzeldikten bir periyot sonra', [
        `Saat ilerideyken son çalışma: Mac saati +${AHEAD_S} sn; şimdi: Mac saati +${PERIOD_PLUS_MARGIN_S} sn`,
        '(son çalışma hâlâ "gelecekte": eski kod saat onu geçene kadar beklerdi)',
        '',
        'log show (kütüphane):',
        libraryLog(),
      ].join('\n'));
      expect(device.logcat({ match: OVERDUE })).toMatch(OVERDUE);
    });

    await test.step('Mobil: istek yeni config ile yapılıyor', async () => {
      // Olay satırındaki sürüm config'in en yüksek host sürümüdür (hedef host o değilse onunki değil).
      const cfg = await hostApi.getConfig();
      const label = Math.max(...cfg.pins.map((p) => Number(p.version) || 0));
      expect(cfg.pins.find((p) => p.hostname === TARGET_HOST)?.version).toBe(v0 + 2);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      await app.waitForEvent(`[✓] ${TARGET_HOST}  pin v${label}`);
      await app.snap(`istek yeni config ile başarılı (${TARGET_HOST} v${v0 + 2})`);
    });
  } finally {
    if (shifted) {
      try {
        device.shiftClock(-shifted);
      } catch {
        /* uygulama kapalıysa sonraki açılışta sıfırdan yazılır */
      }
    }
    if (v0 !== undefined) await dashboard.setPins(TARGET_HOST, run.goodPins).catch(() => {});
  }
});
