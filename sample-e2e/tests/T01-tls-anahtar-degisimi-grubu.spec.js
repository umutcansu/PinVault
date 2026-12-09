// T01 — Ölçüm: telefon TLS el sıkışmasında hangi anahtar değişimi gruplarını
// öneriyor, kuantum sonrası hibrit grubu (X25519MLKEM768) sunabilen bir siteyle
// hangisinde anlaşıyor; PinVault'un pin'li istemcisi bunu engelliyor mu.
//
// Bugün kaydedilen bir TLS bağlantısı, ileride anahtar değişimini kırabilen biri
// tarafından okunabilir (SECURE_OPERATIONS "Secrets in recorded traffic"). Hibrit
// grup buna karşı; onu telefonun TLS katmanı (Android'de Conscrypt, iOS'ta
// URLSession) ve sunucu birlikte seçer, PinVault değil. Bu senaryo hangisinin ne
// yaptığını kaydeder.
//
// Site: lib/chainHost.js (OpenSSL 4 ile Node, hibrit grubu sunabilir), önünde
// lib/tlsGroupRecorder.js (ClientHello ve ServerHello'yu okuyup aktarır). Uygulama
// mock TLS host'u bu siteyi gösterecek şekilde derlenir, pin kaydı `IP:port` (E21
// gibi). Üç tur: site hibrit grubu da kabul ediyor; site yalnız klasik grupları
// kabul ediyor (telefon geri düşüyor mu); kayıt cihazı ana host'un Config API'sine
// aktarıyor (PinVault sunucusunun kendisi; JDK 27 ile hibrit, JDK 17 ile klasik — pin
// kaydına sunucunun pin'leri de eklenir).
//
// Geçme koşulu GRUP DEĞİL: her turda telefonun ClientHello'su kaydedilir ve pin'li
// bağlantı kurulur. Anlaşılan grup kanıt sayfasına ve
// .local/tls-groups-<platform>-<sürüm>.json'a yazılır (SECURE_OPERATIONS'taki tablo
// bundan doldurulur).
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const chainHost = require('../lib/chainHost');
const recorder = require('../lib/tlsGroupRecorder');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const FRESH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-t01.properties');
const SITE_PORT = Number(process.env.E2E_T01_PORT || env.FRESH_PORT_BASE + 21);

const ROUNDS = [
  { id: 'hibrit', title: 'site hibrit grubu da kabul ediyor', groups: 'X25519MLKEM768:X25519:P-256:P-384' },
  { id: 'klasik', title: 'site yalnız klasik grupları kabul ediyor', groups: 'X25519:P-256:P-384' },
  { id: 'sunucu', title: 'PinVault sunucusunun Config API\'si (ana host)', server: true },
];

function withMockTarget(props, host, port) {
  return props
    .replace(/^mock\.tlsHost=.*$/m, `mock.tlsHost=${host}`)
    .replace(/^mock\.tlsPort=.*$/m, `mock.tlsPort=${port}`);
}

async function pinsOf(hostname) {
  const cfg = await fresh.api('/api/v1/certificate-config?signed=false', { withKey: false });
  return ((cfg.json.pins || []).find((p) => p.hostname === hostname) || {}).sha256;
}

test('Ölçüm: telefonun önerdiği ve anlaştığı TLS anahtar değişimi grubu (hibrit X25519MLKEM768 / klasik), pin\'li bağlantıyla', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(30 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);

  const baseProps = fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS);
  const hostIp = (baseProps.match(/^host\.ip=(.+)$/m) || [])[1];
  expect(hostIp, 'client-config.sh çıktısında host.ip').toBeTruthy();
  const PINNED = `${hostIp}:${SITE_PORT}`;
  const chain = chainHost.createChain('t01', [hostIp, 'localhost'], 'P-256');
  const sites = {};
  for (const round of ROUNDS) if (!round.server) sites[round.id] = await chainHost.serve(chain, { groups: round.groups });
  const serverPins = hostApi.hostPins();
  const pins = [chain.leafPin, chain.caPin, ...serverPins];
  const target = { host: '127.0.0.1', port: sites[ROUNDS[0].id].port };
  const front = await recorder.record(target, { listenPort: SITE_PORT });

  const platform = env.PLATFORM;
  // Android 16'dan sonra ara sürümler var (36.1): sdk_full onları ayırır.
  const version = platform === 'ios'
    ? device.prop('ro.build.version.release')
    : device.prop('ro.build.version.sdk_full') || device.prop('ro.build.version.sdk');
  const label = platform === 'ios' ? `iOS ${version}` : `Android API ${version}`;
  const results = { device: label, measuredAt: new Date().toISOString(), rounds: {} };

  try {
    await test.step('Hazırlık: site pinlenir, uygulama mock TLS host\'u bu site olacak şekilde derlenip kurulur', async () => {
      if (await pinsOf(PINNED)) await dashboard.deleteHost(PINNED);
      await dashboard.addHostManual('default-tls', PINNED, pins.slice(0, 2));
      // Panelin elle ekleme penceresi iki pin alır; sunucunun pin'leri tam config yazımıyla eklenir.
      const cfg = (await fresh.api('/api/v1/certificate-config?signed=false', { withKey: false })).json;
      const written = cfg.pins.map((p) => (p.hostname === PINNED ? { hostname: p.hostname, sha256: pins, forceUpdate: false } : p));
      const put = await fresh.api('/api/v1/certificate-config', { method: 'PUT', body: { version: 0, pins: written, forceUpdate: false } });
      expect(put.status, put.text).toBe(200);
      expect(await pinsOf(PINNED)).toEqual(pins);
      fs.writeFileSync(FRESH_PROPS, withMockTarget(baseProps, hostIp, SITE_PORT));
      clientBuild.buildAndInstall(device, FRESH_PROPS);
      app.launchFresh();
      expect(await app.waitReady()).toMatch(/Hazır — config v\d+/);
    });

    for (const round of ROUNDS) {
      await test.step(`${label}: ${round.title} — pin'li bağlantı kuruluyor, el sıkışma kaydediliyor`, async () => {
        target.port = round.server ? env.CONFIG_API_PORT : sites[round.id].port;
        front.dropConnections();
        const from = front.records.length;
        await app.openMtls();
        const result = await app.mockTls();
        await app.snap(`${round.id}: pin'li bağlantı`);
        await app.backToMain();
        const seen = front.records.slice(from).filter((r) => r.offered);
        await attachText(testInfo, `${round.id}: ${round.server ? `sunucu :${env.CONFIG_API_PORT}` : `site ${round.groups}`} — kayıtlar`, seen.map(recorder.summarize).join('\n\n') || '(kayıt yok)');
        results.rounds[round.id] = {
          siteGroups: round.server ? `PinVault sunucusu :${env.CONFIG_API_PORT}` : round.groups,
          connections: seen.map((r) => ({
            offeredVersions: r.offered.versions,
            offeredGroups: r.offered.groups,
            keyShares: r.offered.keyShares,
            retryKeyShares: r.retryOffered ? r.retryOffered.keyShares : null,
            negotiated: r.server,
          })),
        };
        expect(result).toContain('host bağlantısı başarılı');
        expect(seen.length, 'telefonun ClientHello\'su kaydedildi').toBeGreaterThan(0);
        expect(seen.some((r) => r.server.version), 'sunucunun seçimi kaydedildi').toBe(true);
      });
    }
  } finally {
    const out = path.join(env.LOCAL_DIR, `tls-groups-${platform}-${version}.json`);
    fs.writeFileSync(out, JSON.stringify(results, null, 2));
    await attachText(testInfo, `Ölçüm (${path.basename(out)})`, JSON.stringify(results, null, 2));
    if (await pinsOf(PINNED).catch(() => null)) await dashboard.deleteHost(PINNED).catch(() => {});
    await front.close();
    for (const site of Object.values(sites)) await site.close();
    await dashboard.page.close().catch(() => {});
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
  }
});
