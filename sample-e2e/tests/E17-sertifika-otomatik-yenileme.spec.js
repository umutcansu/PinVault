// E17: config sunucusunun kendi sertifikası kendiliğinden yenileniyor.
// Sertifika kendinden imzalı ve bir yıl geçerli; süresi dolanı telefon pin doğru
// olsa da reddeder. Sunucu açıldıktan bir dakika sonra (ve 12 saatte bir)
// bakar: bitmesine CONFIG_API_CERT_RENEW_DAYS (30) gün ya da daha az kaldıysa
// sertifikayı AYNI anahtarla yeniler ve Config API dinleyicisini yeniden
// başlatır. Onay istemez (pin'ler ve yedek değişmez); denetim kaydında "system".
//
// Bir yıl beklenemeyeceği için senaryo sertifikayı aynı anahtarla 10 günlük bir
// sertifikayla değiştirir (container içinde keytool -selfcert) ve sunucuyu
// yeniden başlatır. Geçici test sunucusunda çalışır (bkz. E10, E15, E16).
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const FRESH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh.properties');
const DAY_MS = 86_400_000;

test('Sunucu: bitmesine 30 günden az kalan sertifika aynı anahtarla kendiliğinden yenileniyor, uygulama bağlanmaya devam ediyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(25 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  let apkPins;

  try {
    await test.step('Terminal: uygulama geçici test sunucusunun değerleriyle derlenip kurulur', async () => {
      fs.writeFileSync(FRESH_PROPS, fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS));
      apkPins = fresh.hostPins().slice(0, 2);
      clientBuild.buildAndInstall(device, FRESH_PROPS);
      app.launchFresh();
      const status = await app.waitReady();
      expect(status).toMatch(/Hazır — config v\d+/);
    });

    let shortened;
    await test.step('Terminal: sertifika aynı anahtarla 10 günlük yapılır (keytool -selfcert), sunucu yeniden başlatılır', async () => {
      const sans = ['dns:localhost', 'ip:127.0.0.1', env.LAN_IP && `ip:${env.LAN_IP}`].filter(Boolean).join(',');
      const out = fresh.compose([
        'exec', '-T', 'pinvault-host', 'keytool', '-selfcert', '-alias', 'server', '-validity', '10',
        '-dname', 'CN=localhost, O=PinVault Demo, C=TR', '-ext', `SAN=${sans}`,
        '-keystore', '/data/certs/demo-server.jks', '-storetype', 'PKCS12', '-storepass', fresh.KEYSTORE_PASSWORD,
      ]);
      fresh.compose(['restart']);
      await fresh.waitHealthy();
      // Zamanlayıcı açılıştan bir dakika sonra bakar: hemen ardından sunulan sertifika 10 günlük olmalı.
      shortened = await hostApi.servedCert(fresh.PORTS.https, 'localhost');
      await attachText(
        testInfo,
        'keytool -selfcert -validity 10 + docker compose restart',
        [
          out.trim() || '(keytool çıktı vermedi)',
          `:${fresh.PORTS.https} pin ${shortened.pin}, seri ${shortened.serial}, bitiş ${new Date(shortened.validToMs).toISOString()}`,
          `uygulamaya gömülü pin'ler: ${apkPins.join(' | ')}`,
        ].join('\n'),
      );
      expect(shortened.pin).toBe(apkPins[0]);
      expect(shortened.validToMs - Date.now()).toBeLessThan(11 * DAY_MS);
    });

    let renewed;
    await test.step('Sunucu: bir dakika içinde sertifikayı aynı anahtarla yeniliyor ve dinleyiciyi yeniden başlatıyor', async () => {
      await expect
        .poll(async () => {
          renewed = await hostApi.servedCert(fresh.PORTS.https, 'localhost').catch(() => null);
          return renewed ? renewed.validToMs - Date.now() > 300 * DAY_MS : false;
        }, { timeout: 4 * 60_000, intervals: [5000] })
        .toBe(true);
      let entry;
      await expect
        .poll(async () => {
          const audit = (await fresh.api('/api/v1/audit-log?limit=20&action=bootstrap_cert_auto_renewed')).json || {};
          entry = (audit.entries || []).find((e) => e.action === 'bootstrap_cert_auto_renewed');
          return Boolean(entry);
        }, { timeout: 60_000, intervals: [2000] })
        .toBe(true);
      const pinsNow = (await fresh.api('/api/v1/server-tls-pins')).json;
      const logs = fresh.compose(['logs', '--since', '10m', 'pinvault-host']).split('\n')
        .filter((l) => /auto-renewal|renewed over the same key|Restarting Config API/.test(l)).join('\n');
      await attachText(
        testInfo,
        'Otomatik yenileme',
        [
          `önce : pin ${shortened.pin}, seri ${shortened.serial}, bitiş ${new Date(shortened.validToMs).toISOString()}`,
          `sonra: pin ${renewed.pin}, seri ${renewed.serial}, bitiş ${new Date(renewed.validToMs).toISOString()}`,
          `bootstrap pin'leri: ${(pinsNow.pins || []).join(' | ')}`,
          '',
          `denetim kaydı: ${entry ? `${entry.actor} · ${entry.action} · ${entry.summary}` : '(kayıt yok)'}`,
          '',
          'sunucu günlüğü:',
          logs,
        ].join('\n'),
      );
      expect(renewed.pin).toBe(shortened.pin);
      expect(renewed.serial).not.toBe(shortened.serial);
      expect(entry && entry.actor).toBe('system');
      expect((pinsNow.pins || []).slice(0, 2)).toEqual(apkPins);
      await dashboard.snap('panel: kendiliğinden yenilenen sertifikadan sonra');
    });

    await test.step('Mobil: aynı uygulama (yeniden derlenmeden) sıfırdan başlatılıyor ve bağlanıyor', async () => {
      await expect.poll(() => device.epochMs(), { timeout: 30_000, intervals: [1000] }).toBeGreaterThan(renewed.validFromMs + 1000);
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('uygulama kendiliğinden yenilenen sertifikaya bağlandı');
      await attachText(testInfo, 'Telefondaki durum (uygulama verisi silinip açıldı)', status);
      expect(status).toMatch(/Hazır — config v\d+/);
    });
  } finally {
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
  }
});
