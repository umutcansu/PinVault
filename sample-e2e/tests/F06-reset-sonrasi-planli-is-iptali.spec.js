// F06: PinVault başlatılmamışken (reset sonrası) periyodik güncelleme iptal edilebiliyor.
//
// Planlı iş PinVault'tan bağımsız yaşar: reset() ve başarısız bir açılış onu
// silmez (köprüler ikinci start'tan önce reset çağırdığı için silmemeli de).
// Ama uygulama onu iptal edebilmeli. Önceden Android'de cancelPeriodicUpdates()
// başlatılmamışken hata fırlatıyordu, iOS'ta sessizce hiçbir şey yapmıyordu:
// iş planlı kalıyor ve her turda "başlatılmadı" diye dinleyiciye düşüyordu.
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');

test('Mobil: reset sonrası planlı güncelleme yerinde kalıyor ve iptal edilebiliyor', async ({ app }, testInfo) => {
  test.setTimeout(8 * 60 * 1000);

  try {
    await test.step('Mobil: Ayarlar → "İşi planla" → periyodik güncelleme planlı', async () => {
      await app.openSettings();
      const result = await app.scheduleWork();
      await app.snapResult('periyodik güncelleme planlandı');
      expect(result).toMatch(/ENQUEUED|RUNNING/i);
    });

    await test.step('Mobil: "Sıfırla" → PinVault başlatılmamış; planlı iş yerinde', async () => {
      const reset = await app.resetAndProbe();
      expect(reset).toContain('PinVault sıfırlandı');
      const work = await app.workInfo();
      await app.snapResult('reset sonrası planlı iş duruyor');
      await attachText(testInfo, 'reset() sonrası planlı işler', work);
      expect(work).toMatch(/ENQUEUED|RUNNING/i);
    });

    await test.step('Mobil: "İşi iptal" başlatılmamışken de çalışıyor', async () => {
      const cancelled = await app.cancelWork();
      await app.snapResult('başlatılmamışken iptal edildi');
      await attachText(
        testInfo,
        'cancelPeriodicUpdates() — PinVault başlatılmamışken',
        [
          cancelled,
          '',
          'Önceden Android\'de bu çağrı "PinVault not initialized" hatası fırlatıyordu,',
          'iOS\'ta hiçbir şey yapmıyordu (iş planlı kalıyordu).',
        ].join('\n'),
      );
      expect(cancelled).toContain('iptal edildi');
      expect(cancelled).toMatch(/CANCELLED/i);
      expect(cancelled).not.toMatch(/ENQUEUED|RUNNING/i);
    });
  } finally {
    // Sonraki senaryolar için: PinVault'u yeniden başlat (uygulama açılışta planlar).
    await app.restart().catch(() => {});
    await app.backToMain().catch(() => {});
  }
});
