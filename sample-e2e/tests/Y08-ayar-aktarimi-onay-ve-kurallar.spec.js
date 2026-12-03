// Y08 — Ayarları içe aktarma, iki kişi onayı açıkken ve her yazmanın kuralıyla.
//
// K12 dışa/içe aktarmanın kendisini gösterir (onay kapalı). Burada sunucu
// üretim gibi ayarlı: iki kişi onayı (PIN_CHANGE_APPROVALS=2, alice + bob),
// canlı sertifika kontrolü "engelle" (PIN_LIVE_CHECK=enforce), atestasyon
// varsayılanı "üretim" (kritik bayraklar kodda reddedilir). Kanıtlanan:
//
//   • alice panelden dosyayı seçer: fark tablosu, sunucunun ortamında sabit
//     ayar "Dosyadan alınmayacaklar" listesinde (PIN_LIVE_CHECK), atestasyon
//     tabanını gevşeten satır için kırmızı uyarı. "Uygula" → istek bob'u bekler.
//   • bob'un gördüğü kart "Import settings …" ve "LOWERS the attestation floor"
//     diyor, satırları listeliyor; onaylayınca pin bu sunucunun sonraki sürümü
//     olarak yayımlanır, "rooted" gevşer (onaylı gevşetme olarak kaydedilir),
//     ortamda sabit ayar değişmez.
//   • Canlı kontrol: host'un sunmadığı pin'leri taşıyan dosya önizlemede
//     "uygulanamaz" der (Uygula kapalı), istek 422 ile reddedilir, onaya
//     düşmez.
//   • Bayat kart: içe aktarma isteği beklerken aynı host'un pin'leri başka bir
//     onaylı değişiklikle değişirse bob'un onayı 409 alır, istek "stale" olur.
//
// Sunucu bu ayarlarla açık değilse ana host env-override.sh ile yeniden
// başlatılır (Y07 gibi) ve sonunda geri alınır; zaten açıksa (ör. yerel
// `gradlew run` / dağıtım sunucusu, E2E_WEB_URL) dokunulmaz. Canlı kontrolün
// yoklayacağı yer: LIVE_CHECK_HOST_MAP'te y08-canli.sample → sunucunun kendi TLS
// Config API'si (E2E_Y08_LIVE_TARGET, varsayılan container içindeki
// 127.0.0.1:8081). Telefon gerekmez.
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { Dashboard } = require('../lib/dashboard');
const hostApi = require('../lib/hostApi');
const hostControl = require('../lib/hostControl');
const { keys, adminKeysEnv } = require('../lib/admins');
const env = require('../lib/env');
const fs = require('fs');

const API = 'default-tls';
const HOST = 'y08-canli.sample';
const LIVE_TARGET = process.env.E2E_Y08_LIVE_TARGET || '127.0.0.1:8081';
const WANTED = {
  ADMIN_KEYS: adminKeysEnv(),
  PIN_CHANGE_APPROVALS: '2',
  PIN_LIVE_CHECK: 'enforce',
  ATTESTATION_POLICY_DEFAULT: 'production',
  LIVE_CHECK_HOST_MAP: `${HOST}=${LIVE_TARGET}`,
};

async function running(key) {
  const r = await hostApi.api('/api/v1/server-settings', { key: keys.bob });
  return ((r.json && r.json.settings) || []).find((s) => s.key === key) || {};
}

/** Sunucu istenen ayarlarla açık mı? (ADMIN_KEYS okunamaz: alice ile bob'un kimliği yeter.) */
async function alreadyConfigured(servedPin) {
  const me = await hostApi.adminMe(keys.alice).catch(() => null);
  if (!me || me.approvalsRequired !== 2 || !(await hostApi.adminMe(keys.bob))) return false;
  if ((await running('PIN_LIVE_CHECK')).running !== 'enforce') return false;
  if ((await running('ATTESTATION_POLICY_DEFAULT')).running !== 'production') return false;
  const live = await hostApi.liveCheck([{ hostname: HOST, sha256: [servedPin, hostApi.randomPin()] }], keys.bob);
  return !!(live && live.passed);
}

async function servedPin() {
  const r = await hostApi.api('/api/v1/server-tls-pins', { key: keys.bob });
  return (r.json && r.json.primaryPin) || '';
}

async function hostVersion() {
  const r = await hostApi.api(`/api/v1/config/${API}`, { key: keys.bob });
  const pin = ((r.json && r.json.pins) || []).find((p) => p.hostname === HOST);
  return pin ? { version: pin.version, sha256: pin.sha256 } : null;
}

/** alice ister, bob onaylar; HTTP durumunu döndürür. */
async function aliceThenBob(method, pathname, body) {
  const asked = await hostApi.api(pathname, { method, body, key: keys.alice });
  if (asked.status !== 202) return asked.status;
  return (await hostApi.approveChange(asked.json.changeRequestId, keys.bob)).status;
}

async function exportFile() {
  const r = await hostApi.api('/api/v1/settings/export', { key: keys.alice });
  expect(r.status, r.text).toBe(200);
  return r.json;
}

/** Dışa aktarılan dosyayı değiştirir: HOST'un pin'leri, atestasyon ve iki ayar. */
function edited(file, pins, { floor = false } = {}) {
  const copy = JSON.parse(JSON.stringify(file));
  const scope = copy.configApis.find((a) => a.id === API);
  scope.pins = scope.pins.filter((p) => p.hostname !== HOST);
  scope.pins.push({ hostname: HOST, sha256: pins });
  if (floor) scope.attestationPolicy = { flags: { rooted: 'warn' } };
  else delete scope.attestationPolicy;
  copy.serverSettings = { values: { PIN_LIVE_CHECK: 'off', CONFIG_TTL_SECONDS: '43200' } };
  return copy;
}

test('Web+Terminal: iki kişi onayıyla ayar içe aktarma — kart tabanı gevşettiğini söylüyor, ortamda sabit ayar alınmıyor, canlı kontrol ve bayat kart reddediyor', async ({
  browser,
}, testInfo) => {
  test.setTimeout(15 * 60 * 1000);
  let overridden = false;
  let originalRooted;
  let originalTtl;
  let page;
  const created = [];

  try {
    let served;
    await test.step('Sunucu: iki kişi onayı, canlı kontrol "engelle", atestasyon "üretim", y08 host eşlemesi', async () => {
      served = await servedPin();
      if (!(await alreadyConfigured(served))) {
        await hostControl.setEnv(WANTED);
        overridden = true;
        served = await servedPin();
      }
      expect(served).toBeTruthy();
      expect(await alreadyConfigured(served)).toBe(true);
      for (const cr of await hostApi.changeRequests('pending', keys.bob)) {
        await hostApi.rejectChange(cr.id, 'E2E: önceki koşudan kalan istek', keys.bob);
      }
      const policy = (await hostApi.api(`/api/v1/config-apis/${API}/attestation/policy`, { key: keys.bob })).json;
      originalRooted = policy.flags.rooted;
      originalTtl = (await running('CONFIG_TTL_SECONDS')).saved ?? null;
      expect(originalRooted).toBe('reject');
      await attachText(testInfo, 'Sunucu', [
        overridden ? 'env-override.sh ile yeniden başlatıldı' : 'zaten bu ayarlarla açıktı (dokunulmadı)',
        `PIN_LIVE_CHECK=enforce (ortamda sabit), ATTESTATION_POLICY_DEFAULT=production, onay: 2 kişi`,
        `canlı kontrol: ${HOST} → ${LIVE_TARGET}, sunulan pin ${served.slice(0, 12)}…`,
      ].join('\n'));
    });

    const base = await exportFile();
    const before = await hostVersion();
    const extraPin = hostApi.randomPin();
    const good = edited(base, [served, extraPin], { floor: true });
    const goodPath = testInfo.outputPath('y08-dosya.json');
    fs.writeFileSync(goodPath, JSON.stringify(good, null, 2));

    page = await browser.newPage();
    const dashboard = new Dashboard(page, testInfo, { baseUrl: `${env.WEB_URL}/` });
    await Dashboard.attachDialogs(page, dashboard);
    await Dashboard.seedApiKey(page, keys.alice);
    await dashboard.open();
    let requestId;

    await test.step('Web (alice): dosya seçilir; ortamda sabit ayar alınmayacaklar listesinde, taban uyarısı kırmızı; "Uygula" bob\'u bekler', async () => {
      await page.click('#nav-setup');
      await expect(page.locator('#settings-transfer-card')).toBeVisible({ timeout: 30_000 });
      await page.setInputFiles('#settings-import-file', goodPath);
      await expect(page.locator('#settings-import-diff')).toBeVisible({ timeout: 30_000 });
      await expect(page.locator('#settings-import-diff')).toContainText(HOST);
      await expect(page.locator('#settings-import-diff')).toContainText('rooted');
      await expect(page.locator('#settings-import-skipped')).toContainText('PIN_LIVE_CHECK');
      await expect(page.locator('#settings-import-skipped')).toContainText('environment');
      await expect(page.locator('#settings-transfer-card')).toContainText('ikinci bir yöneticinin onayı');
      await dashboard.snapElement('alice: önizleme — fark, alınmayan ayar, taban uyarısı', '#settings-transfer-card');
      const response = page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/settings/import') && r.request().method() === 'POST', { timeout: 60_000 });
      await page.click('#settings-import-apply');
      const res = await response;
      expect(res.status()).toBe(202);
      requestId = (await res.json()).changeRequestId;
      created.push(requestId);
      expect(await hostVersion()).toEqual(before);   // onaydan önce hiçbir şey yazılmaz
    });

    await test.step('Web+Terminal (bob): kart "Import settings … LOWERS the attestation floor" diyor; onaylayınca yazılıyor', async () => {
      const card = (await hostApi.changeRequests('pending', keys.bob)).find((c) => c.id === requestId);
      expect(card, 'istek bob\'un listesinde').toBeTruthy();
      expect(card.summary).toContain('Import settings from the file of alice');
      expect(card.summary).toContain('LOWERS the attestation floor');
      await page.click('#nav-approvals');
      await expect(page.locator('#content')).toContainText('Import settings', { timeout: 30_000 });
      // İnceleme 2026-12-03: kartın satırları kesilmez — bob pin'leri TAM görür
      // (önceden her pin 12 karakter + "…" idi, uzun satırlar 200 karakterde kesiliyordu).
      const detail = page.locator(`#cr-detail-${requestId}`);
      await expect(detail).toContainText(served);
      await expect(detail).toContainText(extraPin);
      await dashboard.snap('Onaylar: içe aktarma kartı ikinci yöneticiyi bekliyor');

      const approved = await hostApi.approveChange(requestId, keys.bob);
      expect(approved.status, approved.text).toBe(200);
      created.splice(created.indexOf(requestId), 1);
      const after = await hostVersion();
      expect(after.sha256[0]).toBe(served);
      expect(after.version).toBe(before ? before.version + 1 : after.version);   // bu sunucunun sonraki sürümü
      const policy = (await hostApi.api(`/api/v1/config-apis/${API}/attestation/policy`, { key: keys.bob })).json;
      expect(policy.flags.rooted).toBe('warn');
      expect(policy.approvedRelaxations).toContain('rooted');
      expect((await running('PIN_LIVE_CHECK')).running).toBe('enforce');     // ortamda sabit, dosyadaki "off" alınmadı
      expect((await running('PIN_LIVE_CHECK')).saved ?? null).toBeNull();
      expect((await running('CONFIG_TTL_SECONDS')).saved).toBe('43200');
      const audit = await hostApi.auditLog({ action: 'settings_imported', limit: 3, key: keys.bob });
      expect(audit.entries.some((e) => (e.actor || '').includes('alice'))).toBe(true);
      await attachText(testInfo, `#${requestId} onaylandı`, [
        `kart: ${card.summary}`,
        `${HOST}: v${before ? before.version : '—'} → v${after.version}`,
        `rooted: reject → ${policy.flags.rooted} (approvedRelaxations: ${policy.approvedRelaxations.join(', ')})`,
      ].join('\n'));
    });

    await test.step('Web (alice): host\'un sunmadığı pin\'ler — önizleme "uygulanamaz", Uygula kapalı; istek 422, onaya düşmez', async () => {
      const bad = edited(base, [hostApi.randomPin(), hostApi.randomPin()]);
      const badPath = testInfo.outputPath('y08-yanlis-pin.json');
      fs.writeFileSync(badPath, JSON.stringify(bad, null, 2));
      await page.click('#nav-setup');
      await expect(page.locator('#settings-transfer-card')).toBeVisible({ timeout: 30_000 });
      await page.setInputFiles('#settings-import-file', badPath);
      await expect(page.locator('#settings-import-problems')).toContainText('live certificate check failed', { timeout: 60_000 });
      await expect(page.locator('#settings-import-apply')).toBeDisabled();
      await dashboard.snapElement('canlı kontrol: "Bu dosya şu haliyle uygulanamaz"', '#settings-transfer-card');
      const pendingBefore = (await hostApi.changeRequests('pending', keys.bob)).length;
      const r = await hostApi.api('/api/v1/settings/import', { method: 'POST', rawBody: JSON.stringify(bad), key: keys.alice });
      expect(r.status, r.text).toBe(422);
      expect((await hostApi.changeRequests('pending', keys.bob)).length).toBe(pendingBefore);
    });

    await test.step('Terminal: içe aktarma beklerken host\'un pin\'leri başka bir onayla değişirse bob\'un onayı 409 (stale)', async () => {
      const next = edited(base, [served, hostApi.randomPin()]);
      const asked = await hostApi.api('/api/v1/settings/import', { method: 'POST', rawBody: JSON.stringify(next), key: keys.alice });
      expect(asked.status, asked.text).toBe(202);
      const id = asked.json.changeRequestId;
      created.push(id);
      // Araya giren, onaylı bir pin değişikliği.
      const config = (await hostApi.api(`/api/v1/config/${API}`, { key: keys.bob })).json;
      const moved = config.pins.map((p) => (p.hostname === HOST ? { ...p, sha256: [served, hostApi.randomPin()] } : p));
      expect(await aliceThenBob('POST', `/api/v1/config/${API}/update`, { ...config, pins: moved })).toBe(200);
      const late = await hostApi.approveChange(id, keys.bob);
      expect(late.status, late.text).toBe(409);
      created.splice(created.indexOf(id), 1);
      expect((await hostApi.changeRequests('stale', keys.bob)).some((c) => c.id === id)).toBe(true);
      await attachText(testInfo, 'Bayat kart', `#${id}: HTTP ${late.status} ${late.text}`);
    });
  } finally {
    for (const id of created) await hostApi.rejectChange(id, 'E2E: temizlik', keys.bob).catch(() => {});
    // Geri al: y08 host'u, "rooted", CONFIG_TTL_SECONDS (her biri alice + bob).
    try {
      const config = (await hostApi.api(`/api/v1/config/${API}`, { key: keys.bob })).json;
      if (config && (config.pins || []).some((p) => p.hostname === HOST)) {
        await aliceThenBob('POST', `/api/v1/config/${API}/update`, { ...config, pins: config.pins.filter((p) => p.hostname !== HOST) });
      }
      if (originalRooted) await aliceThenBob('PUT', `/api/v1/config-apis/${API}/attestation/policy`, { flags: { rooted: originalRooted } });
      if (originalTtl !== undefined) await aliceThenBob('PUT', '/api/v1/server-settings', { values: { CONFIG_TTL_SECONDS: originalTtl || '' } });
    } catch {
      /* temizlik en iyi çabayla */
    }
    if (page) await page.close().catch(() => {});
    if (overridden) await hostControl.resetEnv();
  }
});
