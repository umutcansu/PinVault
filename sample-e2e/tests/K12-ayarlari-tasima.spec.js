// K12 — Ayarları taşı: dışa aktar, dosyayı değiştir, içe aktar.
//
// Kurulum Sihirbazının 1 · Sunucu adımındaki "Ayarları Taşı" kartı:
//
//   • "Dışa aktar" bir JSON dosyası indirir: sunucu ayarları, Config API'ler,
//     pin'ler, güven kökleri, host listeleri, vault erişim kuralları ve
//     atestasyon politikası. Dosyada gizli değer yok (API anahtarı, anahtar /
//     sertifika metni yok); kimin indirdiği denetim kaydında (settings_exported).
//   • "İçe aktar…" seçilen dosyanın bu sunucuda NE DEĞİŞTİRECEĞİNİ tablo olarak
//     gösterir, "Uygula" ve onay penceresinden sonra yazar.
//   • Değişen host'un pin'leri bu sunucunun BİR SONRAKİ sürümü olarak yayımlanır
//     (dosyadaki sürüm numarası kullanılmaz); dosyada olmayan host silinmez;
//     sunucuda olmayan Config API durdurulmuş olarak oluşur (port dinlenmez).
//   • Bozuk dosya ve başka biçim sürümü anlaşılır bir hatayla reddedilir.
//   • Aynı dosya ikinci kez seçilince "hiçbir şeyi değiştirmiyor" der.
//
// Geçici test sunucusunda koşar (ana host'un pin'lerine dokunulmaz). Cihaz
// gerekmez: E2E_FRESH_PORT_BASE ile yerel bir `gradlew run` sunucusuna karşı da
// çalışır (memory: "Panel E2E on a local server").
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const hostApi = require('../lib/hostApi');
const fs = require('fs');

const API = 'default-tls';
const HOST_MOVED = 'k12-degisen.sample';
const HOST_KEPT = 'k12-kalan.sample';
const HOST_NEW = 'k12-yeni.sample';
const NEW_API = 'k12-tasinan';

async function scopeConfig(id = API) {
  const res = await fresh.api(`/api/v1/config/${id}`);
  expect(res.status, res.text).toBe(200);
  return res.json;
}

async function publish(pins) {
  const config = await scopeConfig();
  const others = (config.pins || []).filter((p) => !p.hostname.startsWith('k12-'));
  const res = await fresh.api(`/api/v1/config/${API}/update`, {
    method: 'POST', body: { ...config, pins: [...others, ...pins] },
  });
  expect(res.status, res.text).toBe(200);
}

function hostOf(config, name) {
  return (config.pins || []).find((p) => p.hostname === name);
}

test('Web: "Ayarları Taşı" — dışa aktarılan dosyada gizli değer yok; içe aktarma farkı gösterip onayla yazıyor, pin sürümü ilerliyor, hiçbir şey silinmiyor', async ({
  browser,
}, testInfo) => {
  test.setTimeout(10 * 60 * 1000);
  await fresh.ensure();
  const pinsOld = [hostApi.randomPin(), hostApi.randomPin()];
  const pinsNew = [hostApi.randomPin(), hostApi.randomPin()];
  const pinsKept = [hostApi.randomPin(), hostApi.randomPin()];
  const pinsAdded = [hostApi.randomPin(), hostApi.randomPin()];
  await publish([
    { hostname: HOST_MOVED, sha256: pinsOld, version: 1 },
    { hostname: HOST_KEPT, sha256: pinsKept, version: 1 },
  ]);
  const before = await scopeConfig();
  const movedVersion = hostOf(before, HOST_MOVED).version;
  const settingsBefore = (await fresh.api('/api/v1/server-settings')).json;
  const ttl = settingsBefore.settings.find((s) => s.key === 'CONFIG_TTL_SECONDS');

  const dashboard = await fresh.openDashboard(browser, testInfo);
  const page = dashboard.page;
  const card = page.locator('#settings-transfer-card');
  const preview = page.locator('#settings-transfer-preview');
  let exported;

  try {
    await test.step('Web: Kurulum Sihirbazı → "Ayarları Taşı" kartı; "Dışa aktar" bir dosya indiriyor', async () => {
      await page.click('#nav-setup');
      await expect(card).toBeVisible({ timeout: 30_000 });
      await expect(card).toContainText('Parolalar, anahtarlar, sertifikalar');
      await dashboard.snapElement('Ayarları Taşı kartı: ne girer, ne girmez, içe aktarma yalnızca ekler', '#settings-transfer-card');
      const download = page.waitForEvent('download', { timeout: 30_000 });
      await card.locator('#settings-export-btn').click();
      const file = await download;
      expect(file.suggestedFilename()).toMatch(/^pinvault-settings-\d{8}-\d{6}\.json$/);
      const text = fs.readFileSync(await file.path(), 'utf8');
      exported = JSON.parse(text);
      expect(exported.format).toBe('pinvault-settings');
      expect(exported.formatVersion).toBe(1);
      const scope = exported.configApis.find((a) => a.id === API);
      expect(scope.pins.map((p) => p.hostname)).toEqual(expect.arrayContaining([HOST_MOVED, HOST_KEPT]));
      // Gizli değer yok: yönetici anahtarı, PEM bloğu, vault içeriği alanı.
      expect(text).not.toContain(fresh.apiKey());
      expect(text).not.toContain('BEGIN');
      expect(text).not.toMatch(/"content"|"p12|password|secret"\s*:/i);
      await attachText(testInfo, `İndirilen dosya: ${file.suggestedFilename()}`, text.slice(0, 4000));
    });

    await test.step('Sunucu: dışa aktarma denetim kaydında (settings_exported)', async () => {
      const audit = await fresh.api('/api/v1/audit-log?action=settings_exported&limit=5');
      expect(audit.status, audit.text).toBe(200);
      const items = audit.json.items || audit.json.entries || audit.json;
      expect(JSON.stringify(items)).toContain('settings_exported');
    });

    // Dosya başka bir sunucudan gelmiş gibi değiştirilir: bir host'un pin'leri
    // yenilenir (dosyadaki sürüm 99), yeni bir host ve yeni bir Config API eklenir,
    // HOST_KEPT dosyadan çıkarılır (silinmemeli), bir ayar değişir.
    const edited = JSON.parse(JSON.stringify(exported || {}));
    const scope = (edited.configApis || []).find((a) => a.id === API) || { pins: [] };
    scope.pins = scope.pins.filter((p) => p.hostname !== HOST_KEPT).map((p) =>
      p.hostname === HOST_MOVED ? { ...p, sha256: pinsNew, version: 99 } : p);
    scope.pins.push({ hostname: HOST_NEW, sha256: pinsAdded, version: 42, forceUpdate: false, mtls: false });
    const newPort = fresh.PORTS ? fresh.PORTS.http + 90 : 6840;
    (edited.configApis || []).push({ id: NEW_API, port: newPort, mode: 'tls', vaultEnabled: true,
      pins: [{ hostname: 'k12-ikinci.sample', sha256: pinsAdded, version: 1 }] });
    edited.serverSettings = { values: { ...((edited.serverSettings || {}).values || {}), CONFIG_TTL_SECONDS: '43200' } };
    const editedPath = testInfo.outputPath('k12-duzenlenmis.json');
    fs.writeFileSync(editedPath, JSON.stringify(edited, null, 2));

    await test.step('Web: bozuk dosya ve başka biçim sürümü anlaşılır bir hatayla reddediliyor', async () => {
      const broken = testInfo.outputPath('k12-bozuk.json');
      fs.writeFileSync(broken, '{ bu json değil');
      await page.setInputFiles('#settings-import-file', broken);
      await expect(page.locator('#settings-import-error')).toContainText('Bu dosya içe aktarılamaz', { timeout: 20_000 });
      const future = testInfo.outputPath('k12-surum2.json');
      fs.writeFileSync(future, JSON.stringify({ ...edited, formatVersion: 2 }));
      await page.setInputFiles('#settings-import-file', future);
      await expect(page.locator('#settings-import-error')).toContainText('version 1', { timeout: 20_000 });
      await dashboard.snapElement('başka biçim sürümü: "Bu dosya içe aktarılamaz … this server reads version 1"', '#settings-transfer-card');
      const res = await fresh.api('/api/v1/settings/import', { method: 'POST', rawBody: JSON.stringify({ ...edited, formatVersion: 2 }) });
      expect(res.status).toBe(400);
      expect(res.json.error).toBe('unsupported_format_version');
    });

    await test.step('Web: düzenlenmiş dosya seçilince fark tablosu: değişen pin, yeni host, yeni Config API, ayar', async () => {
      await page.setInputFiles('#settings-import-file', editedPath);
      const table = page.locator('#settings-import-diff');
      await expect(table).toBeVisible({ timeout: 30_000 });
      await expect(table).toContainText(HOST_MOVED);
      await expect(table).toContainText(`(v${movedVersion + 1})`);
      await expect(table).toContainText(HOST_NEW);
      await expect(table).toContainText(NEW_API);
      await expect(table).not.toContainText(HOST_KEPT);
      if (ttl.locked) await expect(page.locator('#settings-import-skipped')).toContainText('CONFIG_TTL_SECONDS');
      else if (ttl.saved !== '43200') await expect(table).toContainText('CONFIG_TTL_SECONDS');
      await expect(page.locator('#settings-import-apply')).toBeEnabled();
      expect(hostOf(await scopeConfig(), HOST_MOVED).sha256).toEqual(pinsOld);   // önizleme hiçbir şey yazmaz
      await dashboard.snapElement('içe aktarma önizlemesi: "Bu dosya bu sunucuda şunları değiştirecek"', '#settings-transfer-card');
    });

    await test.step('Web: "Uygula" → onay penceresi → yazıldı; pin sürümü bu sunucuda bir artar, dosyada olmayan host kalır, yeni API durdurulmuş', async () => {
      const dialogsBefore = dashboard.dialogs.length;
      const response = page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/settings/import') && r.request().method() === 'POST', { timeout: 60_000 });
      await page.click('#settings-import-apply');
      const res = await response;
      const body = await res.json().catch(() => ({}));
      expect(dashboard.dialogs[dialogsBefore] || '').toContain('değişiklik bu sunucuya yazılsın mı');
      // İki kişi onayı açık bir kopyada istek ikinci yöneticiyi bekler: o zaman burada durulur.
      test.skip(res.status() === 202, 'geçici sunucuda iki kişi onayı açık; uygulama ikinci yöneticiyi bekliyor');
      expect(res.status(), JSON.stringify(body)).toBe(200);
      expect(body.applied).toBe(true);

      const after = await scopeConfig();
      const moved = hostOf(after, HOST_MOVED);
      expect(moved.sha256).toEqual(pinsNew);
      expect(moved.version).toBe(movedVersion + 1);                   // dosyadaki 99 değil
      expect(hostOf(after, HOST_NEW)).toBeTruthy();
      expect(hostOf(after, HOST_NEW).version).not.toBe(42);
      expect(hostOf(after, HOST_KEPT).sha256).toEqual(pinsKept);       // silinmedi
      const all = (await fresh.api('/api/v1/all-configs')).json;
      const created = all.find((a) => a.id === NEW_API);
      expect(created, JSON.stringify(all.map((a) => a.id))).toBeTruthy();
      expect(created.running).toBe(false);
      await expect(preview.locator('#settings-import-diff')).toHaveCount(0);
      await dashboard.snap(`içe aktarıldı: ${HOST_MOVED} v${moved.version}, ${NEW_API} durdurulmuş`);
      await attachText(testInfo, 'POST /api/v1/settings/import', JSON.stringify(body, null, 2).slice(0, 4000));
    });

    await test.step('Web: aynı dosya yeniden seçilince "hiçbir şeyi değiştirmiyor"; Uygula kapalı', async () => {
      await page.click('#nav-setup');
      await expect(card).toBeVisible({ timeout: 30_000 });
      await page.setInputFiles('#settings-import-file', editedPath);
      await expect(page.locator('#settings-import-nothing')).toBeVisible({ timeout: 30_000 });
      await expect(page.locator('#settings-import-apply')).toBeDisabled();
      await dashboard.snapElement('aynı dosya ikinci kez: değişiklik yok', '#settings-transfer-card');
    });

    await test.step('Web: arayüz İngilizce\'ye alınınca kart İngilizce', async () => {
      await page.click('#lang-en');
      await page.click('#nav-setup');
      await expect(card).toContainText('Move Settings', { timeout: 30_000 });
      await expect(card.locator('#settings-export-btn')).toHaveText('Export');
      await page.click('#lang-tr');
    });
  } finally {
    // Geçici sunucuyu önceki haline döndür: K12 host'ları, yeni Config API, ayar.
    await publish([]).catch(() => {});
    await fresh.api('/api/v1/config-apis/delete', { method: 'POST', body: { id: NEW_API } }).catch(() => {});
    if (!ttl.locked) {
      await fresh.api('/api/v1/server-settings', { method: 'PUT', body: { values: { CONFIG_TTL_SECONDS: ttl.saved || '' } } }).catch(() => {});
    }
    await page.close().catch(() => {});
  }
});
