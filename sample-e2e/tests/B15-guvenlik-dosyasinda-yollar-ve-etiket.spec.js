// Güvenlik dosyasında yollar ve kimlik etiketi (2.14.0): pinvault_security.json
// bir bloğun dört uç yolunu (configEndpoint, enrollmentEndpoint,
// clientCertEndpoint, vaultReportEndpoint) ve kimlik etiketini
// (clientCertLabel) da verebilir; dosyayla başlayan uygulama bunları UYGULAR.
// Kanıtlanan:
//
//   • varsayılan yollar dosyada açıkça yazılı ve iki blok aynı etiketi
//     taşırken uygulama "Hazır" der, kayıt dosyadaki kayıt yoluna gider
//     (sunucu logu),
//   • etiket dosyadan silinince aynı cihaz "Kayıtlı değil" görünür (kimlik
//     silinmez, eski etiketin altında kalır); etiket geri yazılınca yeniden
//     kayıt olmadan "Kayıtlı" görünür — özel etiket dosyaya KOPYALANIR,
//   • dosyada configEndpoint başka bir yol olunca istek o yola gider (sunucu
//     logu) ve uygulama başlamaz: yol gerçekten dosyadan alınıyor,
//   • sonda uygulama ana host değerleriyle (dosyasız) yeniden derlenip kurulur.
//
// Ana host'ta koşar; kayıt olunan kimlik sonda iptal edilip unutulur.
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const clientBuild = require('../lib/clientBuild');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');
const { readProps, handWrittenFile, fileInApp } = require('../lib/securityFile');

const LABEL = 'b15-kimlik';
const CUSTOM_CONFIG_PATH = 'b15/ozel-yol';
const fileAt = (name) => path.join(env.LOCAL_DIR, `b15-pinvault_security-${name}.json`);

/** Kütüphanenin varsayılan yolları, dosyada açıkça. */
const DEFAULT_PATHS = {
  configEndpoint: 'api/v1/certificate-config',
  enrollmentEndpoint: 'api/v1/client-certs/enroll',
  clientCertEndpoint: 'api/v1/client-certs',
  vaultReportEndpoint: 'api/v1/vault/report',
};

/** B14'ün elle yazılan dosyası + [tls] ilk (TLS) bloğa, [label] iki bloğa. */
function fileWith(props, { tls = {}, label } = {}) {
  const file = handWrittenFile(props);
  Object.assign(file.configApis[0], tls);
  if (label) file.configApis.forEach((block) => { block.clientCertLabel = label; });
  return `${JSON.stringify(file, null, 2)}\n`;
}

/** Sunucunun [since]'ten beri yazdığı, [apiId] dinleyicisine gelen ve [request] içeren istek satırları. */
function requestLines(since, apiId, request) {
  const r = spawnSync('docker', ['logs', '--since', since, env.CONTAINER], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return `${r.stdout || ''}\n${r.stderr || ''}`.split('\n').filter((l) => l.includes(`[${apiId} :`) && l.includes(request));
}

test('Güvenlik dosyasındaki yollar ve kimlik etiketi uygulanır: etiket kimliği seçer, config yolu dosyadan gelir', async ({
  app,
  device,
  dashboard,
}, testInfo) => {
  test.setTimeout(40 * 60 * 1000);
  const props = readProps(env.PROPS_FILE);
  const tlsApi = props['host.tlsScope'];
  const mtlsApi = props['host.mtlsScope'];
  const clientId = `e2e-b15-${Date.now()}`;
  let enrolled = false;
  fs.mkdirSync(env.LOCAL_DIR, { recursive: true });

  const install = async (name, content, what) => {
    fs.writeFileSync(fileAt(name), content);
    const out = clientBuild.buildAndInstall(device, env.PROPS_FILE, [`-Psample.securityFile=${fileAt(name)}`]);
    expect(fileInApp().inApp).toBe(content);
    await attachText(testInfo, what, `${content}\n$ ${env.buildCommandFor(env.PROPS_FILE)} -Psample.securityFile=${path.basename(fileAt(name))}\n${out.split('\n').slice(-4).join('\n')}`);
  };
  const labelled = fileWith(props, { tls: DEFAULT_PATHS, label: LABEL });

  try {
    await test.step(`Terminal: dosyada varsayılan yollar açıkça yazılı, iki blokta etiket "${LABEL}"; uygulama derlenir ve kurulur`, async () => {
      await install('etiketli', labelled, 'pinvault_security.json (yollar + etiket)');
    });

    await test.step('Mobil: uygulama dosyayla Hazır', async () => {
      app.launchFresh({ mode: 'SECURITY_FILE' });
      expect(await app.waitReady()).toMatch(/Hazır — config v\d+/);
      await app.snap('yollar ve etiketle hazır');
    });

    await test.step('Web + Mobil + Sunucu: kayıt olunur; istek dosyadaki kayıt yoluna gider', async () => {
      const token = await dashboard.generateEnrollmentToken(mtlsApi, clientId);
      const since = new Date().toISOString();
      await app.openMtls();
      expect(app.enrollState()).toContain('Kayıtlı değil');
      const status = await app.enroll(`pinvault://enroll?token=${token}`);
      expect(status).toContain(`Kayıt başarılı — CN=PinVault Client: ${clientId}`);
      enrolled = true;
      let lines = [];
      await expect.poll(() => {
        lines = requestLines(since, tlsApi, `POST /${DEFAULT_PATHS.enrollmentEndpoint}`);
        return lines.length;
      }, { timeout: 30_000 }).toBeGreaterThan(0);
      await attachText(testInfo, 'Sunucu logu: kayıt isteği', lines.slice(-2).join('\n'));
      await app.snap('etiketli dosyayla kayıt başarılı');
    });

    await test.step('Terminal + Mobil: etiket dosyadan silinir → aynı cihaz "Kayıtlı değil" görünür (kimlik eski etikette kalır)', async () => {
      await install('etiketsiz', fileWith(props, { tls: DEFAULT_PATHS }), 'pinvault_security.json (etiket silinmiş)');
      app.relaunch({ mode: 'SECURITY_FILE' });
      await app.waitReady();
      await app.openMtls();
      expect(app.enrollState()).toContain('Kayıtlı değil');
      await app.snap('etiket silinince kayıtsız görünür');
    });

    await test.step('Terminal + Mobil: etiket dosyaya geri yazılır → yeniden kayıt olmadan "Kayıtlı"', async () => {
      await install('etiketli', labelled, 'pinvault_security.json (etiket geri yazıldı)');
      app.relaunch({ mode: 'SECURITY_FILE' });
      await app.waitReady();
      await app.openMtls();
      expect(app.enrollState()).toContain(`Kayıtlı — CN=PinVault Client: ${clientId}`);
      await app.snap('etiket geri gelince kayıtlı');
    });

    await test.step(`Terminal + Mobil + Sunucu: dosyada configEndpoint "${CUSTOM_CONFIG_PATH}" → istek o yola gider, uygulama başlamaz`, async () => {
      await install('ozel-yol', fileWith(props, { tls: { ...DEFAULT_PATHS, configEndpoint: CUSTOM_CONFIG_PATH }, label: LABEL }), 'pinvault_security.json (özel config yolu)');
      const since = new Date().toISOString();
      app.launchFresh({ mode: 'SECURITY_FILE' });
      const status = await app.waitInitFailed();
      let lines = [];
      await expect.poll(() => {
        lines = requestLines(since, tlsApi, `GET /${CUSTOM_CONFIG_PATH}`);
        return lines.length;
      }, { timeout: 30_000 }).toBeGreaterThan(0);
      await attachText(testInfo, 'Sunucu logu: config isteği dosyadaki yola gitti', `${lines.slice(-2).join('\n')}\n\nUygulama:\n${status}`);
      await app.snap('özel config yolu: sunucuda yok, başlatılamadı');
    });
  } finally {
    if (enrolled) {
      await hostApi.revokeClientCertIfActive(clientId).catch(() => {});
      await hostApi.forgetClientIdentityIfRevoked(clientId).catch(() => {});
    }
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle (dosyasız) yeniden derleme ve kurulum', `$ ${env.buildCommandFor(env.PROPS_FILE)}\n${restore.split('\n').slice(-5).join('\n')}`);
  }
});
