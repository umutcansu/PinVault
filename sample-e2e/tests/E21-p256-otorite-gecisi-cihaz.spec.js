// E21: Chrome'un P-256 otorite kararı bir sitede ne yapar, telefon ve panel
// aynı anda ne görür. Site (lib/chainHost.js, sabit bir portta zincir
// değiştirir) URL'den eklenen bir host gibi pinlenir: yaprak + otoritenin pini.
//   1. Başlangıç: telefon bağlanır, zincir kontrolü "eşleşiyor".
//   2. Site otoritesini değiştirir (P-256 → P-384), anahtarını korur: telefon
//      hâlâ bağlanır (yaprak pin'i), kontrol "zincirde görülmeyen 1 pin" der —
//      yedek öldü, tek canlı pin kaldı.
//   3. Site anahtarını da değiştirir: telefon bağlanamaz, kontrol "eşleşmiyor".
//   4. Yeni pin'ler panelden yayınlanır: telefon config'i alır, bağlanır;
//      kontrol yine "eşleşiyor".
//
// Uygulama, mock TLS host'u olarak bu siteyi gösterecek şekilde derlenir
// (mock.tlsHost = sunucunun IP'si, mock.tlsPort = sitenin portu); pin kaydı
// `IP:port`, böylece sunucunun kendi pin'iyle karışmaz ve tarama da aynı
// adrese gider. Geçici test sunucusunda çalışır (bkz. E15); sonunda uygulama
// ana host değerleriyle yeniden derlenip kurulur.
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const chainHost = require('../lib/chainHost');
const env = require('../lib/env');

const FRESH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-e21.properties');
const SITE_PORT = Number(process.env.E2E_E21_PORT || env.FRESH_PORT_BASE + 19);
const COOLDOWN_MS = 31_000;

function withMockTarget(props, host, port) {
  return props
    .replace(/^mock\.tlsHost=.*$/m, `mock.tlsHost=${host}`)
    .replace(/^mock\.tlsPort=.*$/m, `mock.tlsPort=${port}`);
}

async function pinsOf(hostname) {
  const cfg = await fresh.api('/api/v1/certificate-config?signed=false', { withKey: false });
  return ((cfg.json.pins || []).find((p) => p.hostname === hostname) || {}).sha256;
}

test('Web+Mobil: site otoritesini sonra anahtarını değiştirir; zincir kontrolü telefonun gördüğünü önceden söylüyor, yeni pin\'lerle telefon geri bağlanıyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(30 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const page = dashboard.page;

  const baseProps = fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS);
  const hostIp = (baseProps.match(/^host\.ip=(.+)$/m) || [])[1];
  expect(hostIp, 'client-config.sh çıktısında host.ip').toBeTruthy();
  const PINNED = `${hostIp}:${SITE_PORT}`;
  const names = [hostIp, 'localhost'];
  const first = chainHost.createChain('e21-a', names, 'P-256');
  const sameKeyNewCa = chainHost.createChain('e21-b', names, 'P-384', { leafKeyFrom: first });
  const newKey = chainHost.createChain('e21-c', names, 'P-384');
  const site = await chainHost.serve(first, { port: SITE_PORT });

  const row = () => page.locator(`#setup-chain-scan tr[data-chain-scan-host="${PINNED}"]`);
  const scan = async (title) => {
    await page.evaluate(() => { showSection('setup'); setSetupStep('certs'); });
    await expect(page.locator('#setup-chain-scan')).toBeVisible({ timeout: 30_000 });
    const answer = page.waitForResponse((r) => r.url().includes('/api/v1/pins/chain-scan') && r.request().method() === 'POST');
    await page.locator('#chain-scan-run').click();
    const res = await answer;
    await expect(page.locator('#chain-scan-run')).toBeEnabled({ timeout: 60_000 });
    expect(res.status()).toBe(200);
    const json = await res.json();
    await dashboard.snap(title);
    return json.hosts.find((h) => h.hostname === PINNED);
  };
  const phone = async (title) => {
    await app.openMtls();
    const result = await app.mockTls();
    await app.snap(title);
    await app.backToMain();
    return result;
  };

  try {
    await test.step('Hazırlık: site pinlenir (yaprak + otorite), uygulama mock TLS host\'u bu site olacak şekilde derlenip kurulur', async () => {
      if (await pinsOf(PINNED)) await dashboard.deleteHost(PINNED);
      await dashboard.addHostManual('default-tls', PINNED, [first.leafPin, first.caPin]);
      expect(await pinsOf(PINNED)).toEqual([first.leafPin, first.caPin]);
      fs.writeFileSync(FRESH_PROPS, withMockTarget(baseProps, hostIp, SITE_PORT));
      clientBuild.buildAndInstall(device, FRESH_PROPS);
      app.launchFresh();
      expect(await app.waitReady()).toMatch(/Hazır — config v\d+/);
    });

    await test.step('1. Başlangıç: telefon bağlanıyor; kontrol "eşleşiyor"', async () => {
      expect(await phone('telefon: site ile bağlantı başarılı')).toContain('host bağlantısı başarılı');
      const mine = await scan('zincir kontrolü: eşleşiyor');
      expect(mine.state).toBe('matched');
      expect(mine.pinsNotServed).toBe(0);
      await expect(row()).toHaveAttribute('data-chain-scan-state', 'matched');
    });

    await test.step('2. Site otoritesini değiştirir, anahtarını korur: telefon bağlanıyor; kontrol "zincirde görülmeyen 1 pin" (yedek öldü)', async () => {
      site.use(sameKeyNewCa);
      expect(await phone('telefon: otorite değişti, hâlâ bağlanıyor')).toContain('host bağlantısı başarılı');
      await page.waitForTimeout(COOLDOWN_MS);
      const mine = await scan('zincir kontrolü: eşleşiyor ama yedek pin zincirde yok');
      expect(mine.state).toBe('matched');
      expect(mine.matchedBy).toBe('leaf');
      expect(mine.pinsNotServed).toBe(1);
      await expect(row()).toContainText('Zincirde görülmeyen 1 pin var');
    });

    await test.step('3. Site anahtarını da değiştirir: telefon bağlanamıyor; kontrol "eşleşmiyor"', async () => {
      site.use(newKey);
      expect(await phone('telefon: anahtar değişti, bağlantı reddedildi')).toContain('host bağlantısı reddedildi');
      await page.waitForTimeout(COOLDOWN_MS);
      const mine = await scan('zincir kontrolü: eşleşmiyor');
      expect(mine.state).toBe('not_matching');
      await expect(row()).toHaveAttribute('data-chain-scan-state', 'not_matching');
      await expect(row()).toContainText('cihazlar bu host\'a bağlanamaz');
    });

    await test.step('4. Yeni pin\'ler panelden yayınlanır: telefon config\'i alıp bağlanıyor; kontrol yine "eşleşiyor"', async () => {
      await dashboard.openHost(PINNED);
      await dashboard.setPins(PINNED, [newKey.leafPin, newKey.caPin]);
      expect(await pinsOf(PINNED)).toEqual([newKey.leafPin, newKey.caPin]);
      expect(await app.refreshConfig()).toMatch(/Yeni config uygulandı|Config güncel/);
      expect(await phone('telefon: yeni pin\'lerle bağlantı başarılı')).toContain('host bağlantısı başarılı');
      await page.waitForTimeout(COOLDOWN_MS);
      const mine = await scan('zincir kontrolü: yeniden eşleşiyor');
      expect(mine.state).toBe('matched');
      expect(mine.pinsNotServed).toBe(0);
      await attachText(testInfo, 'Son kontrolün satırı', JSON.stringify(mine, null, 2));
    });
  } finally {
    if (await pinsOf(PINNED).catch(() => null)) await dashboard.deleteHost(PINNED).catch(() => {});
    await site.close();
    await page.close().catch(() => {});
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
  }
});
