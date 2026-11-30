// X02 — Kirli state yaşam döngüsü (fazlar arasında uygulama ya da sunucu sıfırlanmadan).
//
// Aynı çalışan uygulama ve aynı canlı sunucu veritabanı üzerinde 6 ardışık
// yaşam döngüsü fazı tek kesintisiz oturumda koşar:
//   Faz 1: Pin rotasyonu (yedek pin ekleme → telefon v+1 alır)
//   Faz 2: Yanlış pinler → telefon reddeder ve pin_mismatch kaydeder → düzelt → otomatik kurtarma
//   Faz 3: Anlık görüntüden (snapshot) pin geri alma → sürüm artar (asla düşmez), telefon günceller
//   Faz 4: Force update AÇIK → telefon aynı sürümü yeniden uygular → KAPALI → normal güncelleme
//   Faz 5: Vault politika değişimi (public → token → public) — config ve pinler bozulmaz
//   Faz 6: Host container geçici olarak durdurulur → telefon saklı şifreli config ile açılıp bağlanır → host geri başlatılır
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const hostApi = require('../lib/hostApi');
const hostControl = require('../lib/hostControl');
const env = require('../lib/env');

const VAULT_KEY = env.VAULT_KEYS.flags;

test('X02 — Kirli state yaşam döngüsü: rotasyon → uyuşmazlık/kurtarma → snapshot geri alma → force → vault politika → offline önbellek', async ({
  app,
  dashboard,
  run,
}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  const backupPin = hostApi.randomPin();
  const vaultBody = `x02-kirli-state-${Date.now()}`;
  let v0;
  let vaultVersion;

  try {
    await test.step('Faz 1: Pin rotasyonu — yedek pin eklenir, telefon v+1 alır ve bağlanır', async () => {
      await dashboard.openHost(TARGET_HOST);
      v0 = await dashboard.version();
      expect(SampleApp.hostVersion(app.status(), TARGET_HOST)).toBe(v0);

      await dashboard.setPins(TARGET_HOST, [...run.goodPins, backupPin]);
      await expect.poll(() => dashboard.version(), { timeout: 20_000 }).toBe(v0 + 1);

      const status = await app.refreshConfig();
      expect(status).toContain('Yeni config uygulandı');
      expect(SampleApp.hostVersion(status, TARGET_HOST)).toBe(v0 + 1);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      await app.snap(`Faz 1: yedek pin ile v${v0 + 1}`);
    });

    await test.step('Faz 2: Yanlış pinler → uyuşmazlık kaydı → düzeltme → elle yenilemeden otomatik kurtarma', async () => {
      const startedAt = Date.now() - 5000;
      await dashboard.setPins(TARGET_HOST, [hostApi.randomPin(), hostApi.randomPin()]);
      await expect.poll(() => dashboard.version(), { timeout: 20_000 }).toBe(v0 + 2);

      const badCfgStatus = await app.refreshConfig();
      expect(SampleApp.hostVersion(badCfgStatus, TARGET_HOST)).toBe(v0 + 2);

      const failed = await app.testLibraryClient();
      expect(failed).toContain('Bağlantı başarısız');
      await app.waitForEvent(`[✗ UYUŞMAZLIK] ${TARGET_HOST}`);
      await dashboard.expectLatestConnection(run.model, { status: 'pin_mismatch' });
      const freshMismatch = (await hostApi.connectionHistory(TARGET_HOST)).filter(
        (e) => e.deviceModel === run.model && e.status === 'pin_mismatch' && Date.parse(e.timestamp) >= startedAt,
      );
      expect(freshMismatch.length).toBeGreaterThan(0);

      await dashboard.setPins(TARGET_HOST, run.goodPins);
      await expect.poll(() => dashboard.version(), { timeout: 20_000 }).toBe(v0 + 3);

      // Elle yenilemeden doğrudan pinli istek: otomatik kurtarma yeni config'i çekip isteği tekrarlar.
      const recovered = await app.testLibraryClient();
      expect(recovered).toContain('Pinned bağlantı başarılı');
      await app.waitForEvent(`[config] UPDATED v${v0 + 3}`);
      await app.snap(`Faz 2: otomatik kurtarma v${v0 + 3}`);
    });

    await test.step('Faz 3: Snapshot geri alma — v+1 setine dönüş sürümü v+4 yapar (asla düşmez)', async () => {
      await dashboard.openHost(TARGET_HOST);
      const restoreBtn = dashboard.page.locator(`#pin-versions-card [data-action="restoreHostPins"][data-arg2="${v0 + 1}"]`);
      await expect(restoreBtn).toBeVisible({ timeout: 20_000 });

      const response = dashboard.page.waitForResponse(
        (r) => r.url().includes('/api/v1/pin-snapshots/') && r.url().includes('/restore') && r.request().method() === 'POST',
        { timeout: 30_000 },
      );
      await restoreBtn.click();
      const res = await response;
      expect(res.status()).toBe(200);
      expect(JSON.parse(await res.text()).restored).toBe(true);

      await expect.poll(() => dashboard.version(), { timeout: 20_000 }).toBe(v0 + 4);
      const viewed = await dashboard.viewedPins(TARGET_HOST);
      expect(viewed).toContain(backupPin);

      const status = await app.refreshConfig();
      expect(status).toContain('Yeni config uygulandı');
      expect(SampleApp.hostVersion(status, TARGET_HOST)).toBe(v0 + 4);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      await app.snap(`Faz 3: snapshot geri alma ile v${v0 + 4}`);
    });

    await test.step('Faz 4: Force update AÇIK → yeniden uygular → Force update KAPALI → normal güncelleme', async () => {
      await dashboard.openHost(TARGET_HOST);
      await dashboard.setForce(TARGET_HOST, true);
      expect(await dashboard.version()).toBe(v0 + 4);

      const forced = await app.refreshConfig();
      expect(forced).toContain('Yeni config uygulandı');
      expect(SampleApp.hostVersion(forced, TARGET_HOST)).toBe(v0 + 4);

      await dashboard.setForce(TARGET_HOST, false);
      const normal = await app.refreshConfig();
      expect(normal).toContain('Config güncel');
      expect(SampleApp.hostVersion(normal, TARGET_HOST)).toBe(v0 + 4);
      await app.snap('Faz 4: force update aç/kapa sonrası normal durum');
    });

    await test.step('Faz 5: Vault politika değişimi (public → token → public) — config ve pinler sağlam kalır', async () => {
      vaultVersion = await dashboard.uploadVaultText(env.VAULT_API, VAULT_KEY, vaultBody, { policy: 'public' });
      await app.openVault();
      const s1 = await app.fetchVault(VAULT_KEY);
      expect(s1).toContain(`${VAULT_KEY} v${vaultVersion} indirildi`);
      expect(s1).toContain(vaultBody);

      await dashboard.setVaultPolicy(env.VAULT_API, VAULT_KEY, { policy: 'token', encryption: 'plain' });
      const s2 = await app.fetchVault(VAULT_KEY);
      expect(s2).toContain(`${VAULT_KEY} indirilemedi`);
      expect(s2).toContain('401');

      await dashboard.setVaultPolicy(env.VAULT_API, VAULT_KEY, { policy: 'public', encryption: 'plain' });
      await app.vaultClear(VAULT_KEY);
      const s3 = await app.fetchVault(VAULT_KEY);
      expect(s3).toContain(`${VAULT_KEY} v${vaultVersion + 2} indirildi`);
      expect(s3).toContain(vaultBody);
      await app.backToMain();

      expect(SampleApp.hostVersion(app.status(), TARGET_HOST)).toBe(v0 + 4);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      await app.snap('Faz 5: vault politika geçişi sonrası config/pin sağlam');
    });

    await test.step('Faz 6: Host container durdurulur → telefon saklı config ile açılıp bağlanır → host yeniden başlatılır', async () => {
      await hostControl.stop();
      await attachText(testInfo, 'Host durduruldu (Faz 6)', await hostControl.describeState());

      app.relaunch();
      const offlineStatus = await app.waitReady();
      expect(SampleApp.hostVersion(offlineStatus, TARGET_HOST)).toBe(v0 + 4);
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      await app.snap(`Faz 6: host kapalıyken saklı v${v0 + 4} ile bağlantı`);

      await hostControl.start();
      await dashboard.reload();
      await attachText(testInfo, 'Host yeniden başlatıldı', await hostControl.describeState());
      expect(hostControl.isRunning()).toBe(true);
      expect(await app.refreshConfig()).toContain('Config güncel');
    });
  } finally {
    await hostControl.ensureUp().catch(() => {});
    await hostApi.deleteVaultFile(env.VAULT_API, VAULT_KEY).catch(() => {});
  }
});
