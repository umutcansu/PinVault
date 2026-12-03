// Elle yazılan güvenlik dosyasıyla başlatma: geliştiricinin kod modunda zaten
// elinde olan değerlerden (adres, bootstrap pin'leri, imza ve kurtarma anahtarları,
// istemci CA pin'i — sample-host.properties) pinvault_security.json bir panel
// olmadan, elle yazılır; uygulama PinVault.init(context, options) ile başlar.
// Kanıtlanan:
//
//   • elle yazılan dosya (TLS bloğu + isteğe bağlı mTLS bloğu) APK'ya girer
//     (-Psample.securityFile), "Güvenlik dosyasından" modunda uygulama "Hazır" der,
//   • cihaza özel token dosyada yoktur: panelden alınan token'la, QR'ın taşıdığı
//     "pinvault://enroll?token=…" bağlantısıyla kayıt olunur,
//   • kayıttan sonra yeniden açılışta isteğe bağlı mTLS bloğu da başlar
//     (includeOptional) ve mTLS Config API'ye sertifikayla bağlanır,
//   • yazım hatası olan dosya (bootstrapPins yerine "bootstrapPin") sessizce
//     yok sayılmaz: uygulama başlamaz, ekranda bilinmeyen anahtarın adı yazar,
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

const GOOD_FILE = path.join(env.LOCAL_DIR, 'b14-pinvault_security.json');
const TYPO_FILE = path.join(env.LOCAL_DIR, 'b14-pinvault_security-yazim-hatasi.json');

test('Güvenlik dosyası elle yazılır: uygulama yalnızca dosyayla başlar, token bağlantıyla verilir, yazım hatası reddedilir', async ({
  app,
  device,
  dashboard,
}, testInfo) => {
  test.setTimeout(30 * 60 * 1000);
  const props = readProps(env.PROPS_FILE);
  const tlsApi = props['host.tlsScope'];
  const mtlsApi = props['host.mtlsScope'];
  const clientId = `e2e-b14-${Date.now()}`;
  let enrolled = false;

  try {
    await test.step(`Terminal: dosya elle yazılır (${tlsApi} + isteğe bağlı ${mtlsApi}; değerler kod modundakilerle aynı)`, async () => {
      const content = `${JSON.stringify(handWrittenFile(props), null, 2)}\n`;
      fs.mkdirSync(env.LOCAL_DIR, { recursive: true });
      fs.writeFileSync(GOOD_FILE, content);
      await attachText(testInfo, 'pinvault_security.json (elle yazılan)', content);
    });

    await test.step('Terminal: uygulama dosyayla derlenir ve kurulur (-Psample.securityFile)', async () => {
      const out = clientBuild.buildAndInstall(device, env.PROPS_FILE, [`-Psample.securityFile=${GOOD_FILE}`]);
      const { inApp, listing } = fileInApp();
      expect(inApp).toBe(fs.readFileSync(GOOD_FILE, 'utf8'));
      await attachText(testInfo, 'Derleme ve kurulum', `$ ${env.buildCommandFor(env.PROPS_FILE)} -Psample.securityFile=${path.basename(GOOD_FILE)}\n${out.split('\n').slice(-4).join('\n')}\n\n${listing}`);
    });

    await test.step('Mobil: "Güvenlik dosyasından" modunda uygulama Hazır', async () => {
      app.launchFresh({ mode: 'SECURITY_FILE' });
      const status = await app.waitReady();
      expect(status).toMatch(/Hazır — config v\d+/);
      await app.snap('elle yazılan dosyayla hazır');
    });

    let token;
    await test.step('Web: kayıt token\'ı üretilir (dosyaya girmez)', async () => {
      token = await dashboard.generateEnrollmentToken(mtlsApi, clientId);
      expect(token).toMatch(/^[A-Za-z0-9_-]{32,}$/);
      expect(fs.readFileSync(GOOD_FILE, 'utf8')).not.toContain(token);
    });

    await test.step('Mobil: "pinvault://enroll?token=…" bağlantısıyla kayıt olunur', async () => {
      await app.openMtls();
      expect(app.enrollState()).toContain('Kayıtlı değil');
      const status = await app.enroll(`pinvault://enroll?token=${token}`);
      expect(status).toContain(`Kayıt başarılı — CN=PinVault Client: ${clientId}`);
      enrolled = true;
      await app.snap('bağlantıyla kayıt başarılı');
    });

    await test.step('Mobil + Sunucu: yeniden açılışta isteğe bağlı mTLS bloğu da başlar ve mTLS Config API\'ye sertifikayla bağlanır', async () => {
      const since = new Date().toISOString();
      const mtlsConfigLines = () => {
        const r = spawnSync('docker', ['logs', '--since', since, env.CONTAINER], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
        return `${r.stdout || ''}\n${r.stderr || ''}`.split('\n').filter((l) => l.includes(`[${mtlsApi} :`) && l.includes('GET /api/v1/certificate-config'));
      };
      app.relaunch({ mode: 'SECURITY_FILE' });
      await app.waitReady();
      // mTLS dinleyicisi istemci sertifikasız el sıkışmayı reddeder: bu satır sertifikanın gittiğini gösterir.
      let lines = [];
      await expect.poll(() => {
        lines = mtlsConfigLines();
        return lines.length;
      }, { timeout: 30_000 }).toBeGreaterThan(0);
      await attachText(testInfo, `Sunucu logu: ${mtlsApi} (mTLS dinleyicisi) config isteği`, lines.slice(-3).join('\n'));
      await app.snap('dosya modunda mTLS bloğu başladı');
    });

    await test.step('Terminal: "bootstrapPins" yerine "bootstrapPin" yazılmış dosyayla derlenir', async () => {
      const typo = JSON.parse(fs.readFileSync(GOOD_FILE, 'utf8'));
      typo.configApis[0].bootstrapPin = typo.configApis[0].bootstrapPins;
      delete typo.configApis[0].bootstrapPins;
      fs.writeFileSync(TYPO_FILE, `${JSON.stringify(typo, null, 2)}\n`);
      const out = clientBuild.buildAndInstall(device, env.PROPS_FILE, [`-Psample.securityFile=${TYPO_FILE}`]);
      await attachText(testInfo, 'Yazım hatalı dosya (configApis[0])', `${JSON.stringify(typo.configApis[0], null, 2)}\n\n${out.split('\n').filter((l) => /pinvault_security|BUILD|Success/.test(l)).join('\n')}`);
    });

    await test.step('Mobil: yazım hatalı dosyayla başlatma reddedilir, ekranda bilinmeyen anahtar yazar', async () => {
      app.launchFresh({ mode: 'SECURITY_FILE' });
      const status = await app.waitInitFailed();
      expect(status).toContain('configApis[0]');
      expect(status).toContain('bootstrapPin');
      await app.snap('yazım hatası: başlatılamadı');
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
