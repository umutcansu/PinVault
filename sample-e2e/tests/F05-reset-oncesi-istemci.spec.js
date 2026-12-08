// F05: reset() öncesinde alınmış istemci reset'ten sonra kapalı kalıyor.
//
// Belge "reset sonrası daha önce alınmış istemciler TLS'i reddeder" diyor. Android'de
// bu istemcinin pin kurtarması config'i yeniden çekip pinlemeyi geri getiriyordu:
// uygulama sıfırladığını sanırken eski istemci sunucuya bağlanmaya devam ediyordu.
// Şimdi iki platformda da böyle bir istemci kapalı kalıyor, kurtarması config
// çekmiyor (ConfigApiClient.retire()). Yeniden başlatılan PinVault'tan alınan yeni
// istemci normal çalışıyor; eski istemci yine kapalı.
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const { sleep } = require('../lib/device');
const configRequests = require('../lib/configRequests');
const env = require('../lib/env');

test('Mobil+Sunucu: reset öncesi alınan istemci reset sonrası kapalı kalıyor ve config çekmiyor', async ({ app }, testInfo) => {
  test.setTimeout(8 * 60 * 1000);

  await test.step('Mobil: başlangıçta hazır, pinli istek geçiyor', async () => {
    expect(SampleApp.hostVersion(app.status(), TARGET_HOST)).toBeGreaterThan(0);
    expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
    await app.snap('başlangıç: Hazır');
  });

  await test.step('Mobil: Ayarlar → "İstemciyi tut" (şimdiki kurulumdan bir istemci saklanır)', async () => {
    await app.openSettings();
    const result = await app.holdClient();
    await app.snapResult('istemci tutuldu');
    expect(result).toContain('İstemci tutuldu');
    // Tutulan istemci şu an çalışıyor: karşılaştırma için.
    const before = await app.probeHeldClient();
    expect(before).toContain('Tutulan istemci bağlandı');
  });

  await test.step('Mobil: Ayarlar → "Sıfırla"', async () => {
    const result = await app.resetAndProbe();
    await app.snapResult('PinVault sıfırlandı');
    expect(result).toContain('PinVault sıfırlandı');
    expect(result).not.toContain('İSTEK GEÇTİ');
  });

  await test.step('Mobil+Sunucu: tutulan istemciyle istek reddediliyor, sunucuya config isteği gelmiyor', async () => {
    const mark = Date.now() - 500;
    const result = await app.probeHeldClient();
    await app.snapResult('reset sonrası tutulan istemci reddedildi');
    // Kayıt satırı isteğin bitişinde yazılıyor; geç gelen bir kurtarma isteği de görülsün.
    await sleep(3000);
    const requests = configRequests.since(mark);
    await attachText(
      testInfo,
      'reset() sonrası, reset öncesinde alınmış istemci',
      [
        result,
        '',
        `Sunucunun Config API kaydında bu adımdaki config istekleri (${env.CONTAINER}): ${requests.length}`,
        ...requests,
        '',
        'Önceden Android\'de bu istemcinin pin kurtarması config\'i yeniden çekiyor ve istek',
        'geçiyordu. Şimdi kurtarma "PinVault was reset" diyip hiçbir şey çekmiyor.',
      ].join('\n'),
    );
    expect(result).toContain('Tutulan istemci reddedildi');
    expect(result).not.toContain('Tutulan istemci bağlandı');
    expect(requests, 'reset sonrası kurtarma config çekmemeli').toHaveLength(0);
  });

  await test.step('Mobil: "Sıfırla ve başlat" → Hazır; eski istemci yine kapalı, yeni istemci çalışıyor', async () => {
    const restarted = await app.restart();
    expect(restarted).toMatch(/Hazır — config v\d+/);
    const held = await app.probeHeldClient();
    await app.snapResult('yeniden başlatıldı: eski istemci kapalı');
    await attachText(testInfo, 'Yeniden başlatmadan sonra eski istemci', held);
    expect(held).toContain('Tutulan istemci reddedildi');
    await app.backToMain();
    expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
    await app.snap('yeni istemci çalışıyor');
  });
});
