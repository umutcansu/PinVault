// Kurulum yolculuğu: Chrome 15 Mart 2027'de P-256 anahtarlı sertifika
// otoritelerine güvenmeyi bırakıyor. "URL'den Al" ile eklenen bir host'un
// zincirinde böyle bir otorite varsa ve yedek pin o otoritenin pini ise panel
// operatörü uyarmalı — ama yalnız herkese açık bir zincirde: Chrome'un kararı
// kendi (özel) otoritelerinizi ilgilendirmez.
//
// Senaryo kendi TLS sunucusunu açar (lib/chainHost.js: P-256 test otoritesi →
// site sertifikası). Test otoritesi genel güven deposunda olmadığı için uçtan
// uca yolda tarih taşıyan uyarı ÇIKMAMALI. Herkese açık zincirdeki uyarının
// sunucu tarafı demo-server birim testinde (KeyWarningsTest, enjekte edilmiş
// güven köküyle); burada panelin aynı kodları doğru metne çevirdiği, onay
// kartında gösterdiği ve dil değişince İngilizceye döndüğü sınanır.
//
// Geçici test sunucusunda çalışır. Container modunda sunucu bu Mac'teki TLS
// sunucusuna host.docker.internal üzerinden ulaşır ve
// FETCH_ALLOW_PRIVATE_TARGETS=true olmalıdır; yerel sunucuyla
// (E2E_FRESH_PORT_BASE, `gradlew run`) localhost kullanılır.
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const chainHost = require('../lib/chainHost');

/** The address the server reaches this Mac's TLS server at; asked after fresh.ensure() (the container may be made by it). */
const tlsHost = () => process.env.E2E_K16_TLS_HOST || (fresh.isRunning() ? 'host.docker.internal' : 'localhost');

/** Taze config'teki bir host'un pin'leri; yoksa null. */
async function pinsOf(host) {
  const cfg = await fresh.api('/api/v1/certificate-config?signed=false', { withKey: false });
  return (cfg.json.pins || []).find((p) => p.hostname === host)?.sha256 || null;
}

test('Kurulum: P-256 otoriteli zincir — özel otoritede tarihli uyarı yok, panel uyarı kodlarını doğru metne çeviriyor', async ({ browser }, testInfo) => {
  test.setTimeout(5 * 60 * 1000);
  await fresh.ensure();
  const TLS_HOST = tlsHost();

  const chain = chainHost.createChain('k16', [TLS_HOST, 'localhost', '127.0.0.1'], 'P-256');
  const site = await chainHost.serve(chain);
  const url = `https://${TLS_HOST}:${site.port}`;
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const page = dashboard.page;

  try {
    await test.step('Web: P-256 test otoritesinin imzaladığı site "URL\'den Al" ile eklenir; yedek pin otoriteninki', async () => {
      if (await pinsOf(TLS_HOST)) await dashboard.deleteHost(TLS_HOST);
      await dashboard.addHostFromUrl('default-tls', url);
      await expect(dashboard.hostItem(TLS_HOST)).toBeVisible({ timeout: 30_000 });
      // Kaydetmeden sonra çıkan bütün bildirimler (başarı + uyarılar).
      await page.waitForTimeout(1500);
      const toasts = await page.locator('.toast').allInnerTexts();
      await dashboard.snap(`URL'den eklenen host: ${TLS_HOST} (P-256 test otoritesi)`);
      await attachText(testInfo, 'Kaydetmeden sonraki bildirimler', toasts.join('\n---\n'));

      expect(await pinsOf(TLS_HOST)).toEqual([chain.leafPin, chain.caPin]);
      expect(toasts.join('\n')).toContain('genel sertifika otoriteleri güvenmiyor');
      // Özel otorite: Chrome'un kararı onu ilgilendirmez, tarih taşıyan uyarı yok.
      expect(toasts.join('\n')).not.toContain('15 Mart 2027');
      expect(toasts.join('\n')).not.toContain('Yedek pin bu otoritenin pini');
    });

    await test.step('Web: sunucunun gönderdiği uyarı kodları panelde sade Türkçe metne çevriliyor (host, bootstrap)', async () => {
      const texts = await page.evaluate(() => ({
        host: fetchWarningTexts({
          publiclyTrusted: true,
          keyWarnings: ['p256_ca_distrusted_2027', 'issuer_backup_is_p256', 'unknown_future_code'],
          p256Cas: ['CN=Example ECC CA 3,O=Example Org,C=US'],
        }),
        bootstrap: fetchWarningTexts({
          publiclyTrusted: true,
          keyWarnings: ['p256_ca_distrusted_2027', 'bootstrap_issuer_backup_is_p256'],
          p256Cas: ['CN=Example ECC CA 3,O=Example Org,C=US'],
        }),
        none: fetchWarningTexts({ publiclyTrusted: true }),
      }));
      await attachText(testInfo, 'Türkçe uyarı metinleri', JSON.stringify(texts, null, 2));
      expect(texts.host).toHaveLength(2);
      expect(texts.host[0]).toContain('15 Mart 2027');
      expect(texts.host[0]).toContain('Example ECC CA 3');
      expect(texts.host[0]).not.toContain('CN=');
      expect(texts.host[1]).toContain('Yedek pin bu otoritenin pini');
      expect(texts.bootstrap[1]).toContain('yeni bir uygulama sürümüyle');
      expect(texts.none).toEqual([]);
    });

    await test.step('Web: onay kartı aynı uyarıları gösteriyor', async () => {
      const html = await page.evaluate(() => renderChangeDetail({}, {
        certificate: {
          source: 'fetched', hostname: 'api.example.com', pins: ['A'.repeat(43) + '=', 'B'.repeat(43) + '='],
          subject: 'CN=api.example.com', issuer: 'CN=Example ECC CA 3', backupFromIssuer: true, publiclyTrusted: true,
          hostnameMatches: true, keyWarnings: ['p256_ca_distrusted_2027', 'issuer_backup_is_p256'],
          p256Cas: ['CN=Example ECC CA 3,O=Example Org,C=US'],
        },
      }));
      await attachText(testInfo, 'Onay kartı (HTML)', html);
      expect(html).toContain('notice-warn');
      expect(html).toContain('15 Mart 2027');
      expect(html).toContain('Yedek pin bu otoritenin pini');
    });

    await test.step('Web: dil İngilizceye alınınca uyarılar İngilizce', async () => {
      const en = await page.evaluate(() => {
        setLang('en');
        const out = fetchWarningTexts({ publiclyTrusted: true, keyWarnings: ['p256_ca_distrusted_2027', 'bootstrap_issuer_backup_is_p256'], p256Cas: ['CN=Example ECC CA 3'] });
        setLang('tr');
        return out;
      });
      await attachText(testInfo, 'İngilizce uyarı metinleri', en.join('\n'));
      expect(en[0]).toContain('March 15, 2027');
      expect(en[1]).toContain('only a new app release fixes that');
    });
  } finally {
    if (await pinsOf(TLS_HOST).catch(() => null)) await dashboard.deleteHost(TLS_HOST).catch(() => {});
    await site.close();
    await page.close();
  }
});
