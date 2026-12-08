// F04: zorunlu güncelleme + Config API'ye ulaşılamıyor → açılış başarısız; açılış
// sürerken alınmış istemci de kapalı kalıyor.
//
// Açılış saklı config'i önce istemcilere yükler, sonra sunucuya gider. Saklı config
// "zorunlu güncelleme" işaretliyse ve sunucuya ulaşılamazsa açılış başarısız
// (ForceUpdateFailedException) — F01. Ama o arada alınmış bir istemci iOS'ta saklı
// config'le el sıkışmaya devam ediyordu: uygulamaya "devam etme" denen config ile.
// Şimdi iki platformda da reddedilen config istemcilerden çekiliyor; sunucu config'i
// onaylayınca geri yükleniyor.
//
// Sunucuyu durdurmak yerine yalnızca Config API portu kesilir: hedef host açık kalır,
// böylece istemcinin reddi gerçekten pin config'inden gelir, bağlantı kurulamamasından değil.
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

/** Config genelindeki forceUpdate bayrağını yazar (F01'deki gibi). */
async function setGlobalForce(value) {
  const cfg = await hostApi.getConfig();
  const res = await hostApi.api('/api/v1/certificate-config', {
    method: 'PUT',
    body: { version: 0, pins: cfg.pins, forceUpdate: value },
  });
  if (res.status !== 200) throw new Error(`forceUpdate yazılamadı: HTTP ${res.status} ${res.text}`);
}

test('Mobil+Sunucu: zorunlu güncelleme + Config API kesik → açılış başarısız, açılışta alınan istemci de kapalı', async ({
  app,
  device,
}, testInfo) => {
  test.skip(!device.isEmulator(), 'Config API portu yalnızca emülatörde/simülatörde kesilebilir');
  test.setTimeout(12 * 60 * 1000);

  let version;
  try {
    await test.step('Sunucu+Mobil: config "zorunlu güncelleme" işaretli alınır', async () => {
      version = SampleApp.hostVersion(app.status(), TARGET_HOST);
      await setGlobalForce(true);
      const status = await app.refreshConfig();
      await app.snap('zorunlu güncelleme işaretli config alındı');
      expect(status).toContain('Yeni config uygulandı');
    });

    await test.step('Mobil: Ayarlar → "Açılışta tut"', async () => {
      await app.openSettings();
      const result = await app.holdClientAtStart();
      await app.snapResult('bir sonraki açılışta istemci tutulacak');
      expect(result).toContain('istemci tutulacak');
      await app.backToMain();
    });

    await test.step(`Terminal: telefondan Config API portu (${env.CONFIG_API_PORT}) kesilir; hedef host açık`, async () => {
      device.blockTcp(env.LAN_IP, env.CONFIG_API_PORT, 'reject');
      await attachText(
        testInfo,
        'Ağ kuralı',
        [`${env.LAN_IP}:${env.CONFIG_API_PORT} REJECT`, '', device.describeNetRules('filter')].join('\n'),
      );
    });

    await test.step('Mobil: uygulama yeniden açılır → başlatılamıyor (zorunlu güncelleme)', async () => {
      app.relaunch();
      const status = await app.waitInitFailed();
      await app.snap('zorunlu güncelleme + Config API kesik: başlatılamadı');
      expect(status).toContain('Force update required but backend unreachable');
    });

    await test.step('Mobil: açılış sürerken alınmış istemci de reddediliyor', async () => {
      await app.openSettings();
      const result = await app.probeHeldClient();
      await app.snapResult('açılışta alınan istemci reddedildi');
      await attachText(
        testInfo,
        'Açılış sürerken alınmış istemciyle hedefe istek',
        [
          result,
          '',
          'Bu istemci saklı config yüklenince alındı; açılış "zorunlu güncelleme" yüzünden',
          'başarısız olunca config istemcilerden çekildi. Önceden iOS\'ta bu istek geçiyordu.',
        ].join('\n'),
      );
      expect(result, 'açılışta bir istemci tutulmuş olmalı').not.toContain('Tutulan istemci yok');
      expect(result).toContain('Tutulan istemci reddedildi');
      expect(result).toContain('No pins configured');
      expect(result).not.toContain('Tutulan istemci bağlandı');
      await app.backToMain();
    });

    await test.step('Terminal+Mobil: Config API açılır, uygulama yeniden açılır → Hazır', async () => {
      device.clearNetRules();
      app.relaunch();
      const status = await app.waitReady();
      await app.snap('Config API döndü: Hazır');
      expect(SampleApp.hostVersion(status, TARGET_HOST)).toBe(version);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
    });
  } finally {
    device.clearNetRules();
    await setGlobalForce(false).catch(() => {});
  }
});
