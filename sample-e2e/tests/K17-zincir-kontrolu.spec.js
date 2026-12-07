// Kurulum yolculuğu: "Hepsini şimdi kontrol et" (Kurulum Sihirbazı →
// Sertifikalar → Zincir kontrolü). Sunucu pinlenen her host'a bir kez bağlanır
// ve kayıtlı pin'leri sunulan zincirle cihazın kuralına göre karşılaştırır.
//
// Senaryo bir sitenin Chrome'un P-256 kararı yüzünden yaşayacağı iki adımı
// canlandırır (lib/chainHost.js, aynı portta zincir değiştirir):
//   1. Site URL'den eklenir; yedek pin otoritenin pini. Kontrol: eşleşiyor.
//   2. Site otoritesini değiştirir, anahtarını korur. Kontrol: hâlâ eşleşiyor
//      (yaprak pin'iyle), ama zincirde görülmeyen bir pin var — eski otoritenin.
//   3. Site bir sonraki yenilemede anahtarını da değiştirir. Kontrol:
//      eşleşmiyor (kırmızı) — cihazlar bu host'a bağlanamaz.
// Ayrıca: ulaşılamayan host "eşleşmiyor" sayılmaz; art arda basış bekleme
// süresine takılır; uygulamalara gömülü pin'ler verilen adreste kontrol edilir.
//
// Geçici test sunucusunda çalışır (bkz. K16: container modunda
// host.docker.internal, FETCH_ALLOW_PRIVATE_TARGETS=true).
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const chainHost = require('../lib/chainHost');

const COOLDOWN_MS = 31_000;
const DOWN_HOST = 'kapali.sample';

const tlsHost = () => process.env.E2E_K16_TLS_HOST || (fresh.isRunning() ? 'host.docker.internal' : 'localhost');

async function hostsOf() {
  const cfg = await fresh.api('/api/v1/certificate-config?signed=false', { withKey: false });
  return cfg.json.pins || [];
}

test('Kurulum: zincir kontrolü otorite değişimini ve kopan host\'u gösteriyor; ulaşılamayan host eşleşmiyor sayılmıyor', async ({ browser }, testInfo) => {
  test.setTimeout(8 * 60 * 1000);
  await fresh.ensure();
  const TLS_HOST = tlsHost();
  const names = [TLS_HOST, 'localhost', '127.0.0.1'];

  const first = chainHost.createChain('k17-a', names, 'P-256');
  const sameKeyNewCa = chainHost.createChain('k17-b', names, 'P-384', { leafKeyFrom: first });
  const newKey = chainHost.createChain('k17-c', names, 'P-384');
  const site = await chainHost.serve(first);
  const url = `https://${TLS_HOST}:${site.port}`;
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const page = dashboard.page;

  const openCertsStep = async () => {
    await page.evaluate(() => { showSection('setup'); setSetupStep('certs'); });
    await expect(page.locator('#setup-chain-scan')).toBeVisible({ timeout: 30_000 });
  };
  const runScan = async () => {
    const answer = page.waitForResponse((r) => r.url().includes('/api/v1/pins/chain-scan') && r.request().method() === 'POST');
    await page.locator('#chain-scan-run').click();
    const res = await answer;
    await expect(page.locator('#chain-scan-run')).toBeEnabled({ timeout: 60_000 });
    return { status: res.status(), json: await res.json().catch(() => ({})) };
  };
  // The pin entry carries the port: a pinned name without one is probed on 443, as the live check does.
  const PINNED = `${TLS_HOST}:${site.port}`;
  const row = () => page.locator(`#setup-chain-scan tr[data-chain-scan-host="${PINNED}"]`);

  try {
    await test.step('Hazırlık: site portuyla pinlenir (yaprak + otoritenin pini, URL\'den eklenen bir host\'un pin\'leri gibi); ulaşılamayan bir host da pinlenir', async () => {
      const present = (await hostsOf()).map((p) => p.hostname);
      for (const h of [PINNED, DOWN_HOST]) if (present.includes(h)) await dashboard.deleteHost(h);
      await dashboard.addHostManual('default-tls', PINNED, [first.leafPin, first.caPin]);
      await dashboard.addHostManual('default-tls', DOWN_HOST, [first.leafPin, first.caPin]);
      const pins = (await hostsOf()).find((p) => p.hostname === PINNED).sha256;
      expect(pins).toEqual([first.leafPin, first.caPin]);
    });

    await test.step('Web: ilk kontrol — site eşleşiyor, ulaşılamayan host "eşleşmiyor" sayılmıyor', async () => {
      await openCertsStep();
      await expect(page.locator('#chain-scan-never')).toBeVisible();
      const scan = await runScan();
      expect(scan.status).toBe(200);
      await expect(row()).toHaveAttribute('data-chain-scan-state', 'matched');
      await expect(row()).toContainText('Sitenin kendi sertifikasının pin\'iyle eşleşti');
      await expect(row()).toContainText('EC P-256 ← EC P-256');
      await expect(page.locator(`#setup-chain-scan tr[data-chain-scan-host="${DOWN_HOST}"]`)).toHaveAttribute('data-chain-scan-state', 'unreachable');
      await expect(page.locator('#chain-scan-summary')).toBeVisible();
      await dashboard.snap('zincir kontrolü: site eşleşiyor, kapali.sample ulaşılamadı');
      await attachText(testInfo, 'İlk kontrolün cevabı', JSON.stringify(scan.json, null, 2));
      const down = scan.json.hosts.find((h) => h.hostname === DOWN_HOST);
      expect(down.state).toBe('unreachable');
      expect(scan.json.summary.notMatching).toBe(0);
    });

    await test.step('Web: hemen yeniden basmak bekleme süresine takılır', async () => {
      const again = await runScan();
      expect(again.status).toBe(429);
      expect(await dashboard.toastText()).toContain('Az önce kontrol edildi');
    });

    await test.step('Site otoritesini değiştirir, anahtarını korur → hâlâ eşleşiyor, ama zincirde görülmeyen bir pin var', async () => {
      site.use(sameKeyNewCa);
      await page.waitForTimeout(COOLDOWN_MS);
      const scan = await runScan();
      expect(scan.status).toBe(200);
      await expect(row()).toHaveAttribute('data-chain-scan-state', 'matched');
      await expect(row()).toContainText('Zincirde görülmeyen 1 pin var');
      await expect(row()).toContainText('EC P-256 ← EC P-384');
      await dashboard.snap('zincir kontrolü: otorite değişti, eski otorite pin\'i zincirde yok');
      const mine = scan.json.hosts.find((h) => h.hostname === PINNED);
      expect(mine.matchedBy).toBe('leaf');
      expect(mine.pinsNotServed).toBe(1);
    });

    await test.step('Site bir sonraki yenilemede anahtarını da değiştirir → eşleşmiyor (cihazlar bağlanamaz)', async () => {
      site.use(newKey);
      await page.waitForTimeout(COOLDOWN_MS);
      const scan = await runScan();
      expect(scan.status).toBe(200);
      await expect(row()).toHaveAttribute('data-chain-scan-state', 'not_matching');
      await expect(row()).toContainText('cihazlar bu host\'a bağlanamaz');
      await dashboard.snap('zincir kontrolü: host kopuk');
      expect(scan.json.summary.notMatching).toBe(1);
    });

    await test.step('Web: pin\'ler değişince son sonuç "eski" görünür; denetim kaydında yalnız sayılar var', async () => {
      await dashboard.deleteHost(DOWN_HOST);
      await openCertsStep();
      await expect(page.locator('#chain-scan-stale')).toBeVisible();
      const audit = await fresh.api('/api/v1/audit-log?limit=20&action=pins_chain_scan');
      const entry = (audit.json.entries || [])[0];
      await attachText(testInfo, 'pins_chain_scan denetim kaydı', JSON.stringify(entry, null, 2));
      expect(entry).toBeTruthy();
      expect(JSON.stringify(entry.detail || '')).not.toContain(TLS_HOST);
      expect(JSON.stringify(entry.detail || '')).not.toContain(DOWN_HOST);
    });

    await test.step('Web: uygulamalara gömülü pin\'ler verilen adreste kontrol edilir (bu adres Config API değil: eşleşmez)', async () => {
      await page.waitForTimeout(COOLDOWN_MS);
      await page.fill('#chain-scan-bootstrap-url', url);
      const scan = await runScan();
      expect(scan.status).toBe(200);
      const boot = page.locator('#setup-chain-scan tr[data-chain-scan-host="(config-api)"]');
      await expect(boot).toContainText('Config API (uygulamalara gömülü pin\'ler)');
      await expect(boot).toHaveAttribute('data-chain-scan-state', 'not_matching');
      expect(scan.json.bootstrap.state).toBe('not_matching');
      await expect(page.locator('#chain-scan-bootstrap-url')).toHaveValue(url);
    });
  } finally {
    for (const h of [PINNED, DOWN_HOST]) {
      if ((await hostsOf().catch(() => [])).some((p) => p.hostname === h)) await dashboard.deleteHost(h).catch(() => {});
    }
    await site.close();
    await page.close();
  }
});
