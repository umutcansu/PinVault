// G12 — P-384 anahtarla, SHA-384 özetiyle atılmış config imzası.
//
// Kütüphane 2.16.0'a kadar her eğride yalnız SHA-256'yı doğruluyordu. Bir
// P-384 anahtarı yalnız SHA-384 ile imzalatan bir imzalayıcıda (bulut anahtar
// servisleri böyle olabilir) tutan kurulum, sahadaki uygulamalara imza
// atamazdı. Artık P-384 için SHA-384 de (P-521 için SHA-512 de) kabul
// ediliyor; eğrinin kendi özeti olmayan bir özet ve bozulmuş bir gövde yine
// reddediliyor.
//
// Sunucu bu aşamada SHA-256 ile imzalamayı sürdürüyor; SHA-384 imzasını
// laboratuvar vekili atıyor: uygulama, özel yarısı laboratuvarda duran bir
// P-384 anahtara da güvenecek şekilde derlenir, vekil (pin'i tutan host
// kimliğiyle) cevaptaki imzayı o anahtarın imzasıyla değiştirir.
//
// Emülatörde koşar (iptables DNAT). Sonunda uygulama ana host değerleriyle
// yeniden derlenip kurulur.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const proxy = require('../lib/proxy');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const PROPS = path.join(env.LOCAL_DIR, 'sample-host-g12-p384.properties');

test('İmza katmanı: P-384 anahtarın SHA-384 imzası kabul ediliyor; SHA-512 imzası ve bozulmuş gövde reddediliyor', async ({
  app,
  device,
  dashboard,
  run,
}, testInfo) => {
  test.skip(!device.isEmulator(), 'iptables DNAT yalnızca emülatörde (root) kurulabilir');
  test.setTimeout(20 * 60 * 1000);

  const lab = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const labPub = lab.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const labKeyId = crypto.createHash('sha256').update(Buffer.from(labPub, 'base64')).digest('base64');
  const wire = [];
  let mitm;

  /** Cevaptaki imzayı laboratuvar anahtarının [hash] imzasıyla değiştirir; [tamper] ise imzadan SONRA gövdeyi bozar. */
  const resign = (hash, { tamper = false } = {}) => (answer) => {
    if (!answer.path.includes('/certificate-config') || answer.status !== 200) return answer;
    const json = JSON.parse(answer.body.toString('utf8'));
    if (typeof json.payload !== 'string') return answer;
    const signature = crypto
      .sign(hash, Buffer.from(json.payload, 'utf8'), { key: lab.privateKey, dsaEncoding: 'der' })
      .toString('base64');
    if (tamper) json.payload = json.payload.replace(/"issuedAt":(\d+)/, (m, n) => `"issuedAt":${Number(n) + 1}`);
    json.signature = signature;
    json.keyId = labKeyId;
    json.signatures = [{ keyId: labKeyId, signature }];
    wire.push({ hash, tamper, bytes: Buffer.from(signature, 'base64').length });
    return { ...answer, body: Buffer.from(JSON.stringify(json)) };
  };

  try {
    await test.step('Terminal: uygulama, laboratuvardaki P-384 anahtara da güvenecek şekilde derlenip kurulur; vekil araya girer (henüz bir şey değiştirmiyor)', async () => {
      const props = fs.readFileSync(env.PROPS_FILE, 'utf8');
      const trusted = (props.match(/^host\.signingPublicKeys=(.*)$/m) || [])[1];
      expect(trusted, 'host.signingPublicKeys').toBeTruthy();
      fs.writeFileSync(PROPS, props.replace(/^host\.signingPublicKeys=.*$/m, `host.signingPublicKeys=${trusted},${labPub}`));
      clientBuild.buildAndInstall(device, PROPS);
      mitm = await proxy.start({ identity: 'trusted' });
      device.redirectTcp(env.LAN_IP, env.CONFIG_API_PORT, env.PROXY_PORT);
      app.launchFresh();
      const ready = await app.waitReady();
      expect(SampleApp.signingOf(ready).trusted, 'güvenilen anahtar sayısı: sunucunun ikisi + laboratuvarın P-384 anahtarı').toBe(3);
    });

    await test.step('Web+Vekil: yeni bir pin sürümü yayınlanır; vekil cevabı P-384 + SHA-384 ile yeniden imzalar → telefon kabul ediyor', async () => {
      await dashboard.openHost(TARGET_HOST);
      await dashboard.setPins(TARGET_HOST, [...run.goodPins, hostApi.randomPin()]);
      mitm.setMutate(resign('sha384'));
      const status = await app.refreshConfig();
      await app.snap('P-384 + SHA-384 imzalı config uygulandı');
      await attachText(
        testInfo,
        'Vekilin attığı imza ve telefonun cevabı',
        [
          `anahtar : EC P-384 (laboratuvar), keyId ${labKeyId.slice(0, 16)}…`,
          `özet    : SHA-384, imza ${wire[wire.length - 1].bytes} bayt (DER)`,
          '',
          status.split('\n').filter((l) => /Config|İmza|imzalayan/.test(l)).join('\n'),
        ].join('\n'),
      );
      expect(status).toContain('Yeni config uygulandı');
      expect(SampleApp.signingOf(status).signedBy).toEqual([labKeyId.slice(0, 12)]);
    });

    await test.step('Web+Vekil: bir sürüm daha yayınlanır; SHA-512 imzası (P-384\'ün özeti değil) → reddediliyor', async () => {
      await dashboard.setPins(TARGET_HOST, run.goodPins);
      mitm.setMutate(resign('sha512'));
      const status = await app.refreshConfig();
      await app.snap('P-384 + SHA-512: config yenilenemedi');
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('Config signature verification failed');
    });

    await test.step('Vekil: SHA-384 ile imzalar, sonra gövdeyi bozar → reddediliyor', async () => {
      mitm.setMutate(resign('sha384', { tamper: true }));
      const status = await app.refreshConfig();
      await app.snap('imzadan sonra bozulan gövde: config yenilenemedi');
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('Config signature verification failed');
    });

    await test.step('Vekil: bozmayı bırakır (yine SHA-384) → bekleyen sürüm iniyor', async () => {
      mitm.setMutate(resign('sha384'));
      const status = await app.refreshConfig();
      expect(status).toContain('Yeni config uygulandı');
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
    });
  } finally {
    device.clearNetRules();
    if (mitm) await mitm.stop();
    await dashboard.setPins(TARGET_HOST, run.goodPins).catch(() => {});
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
    try {
      app.launchFresh();
      await app.waitReady();
    } catch (e) {
      console.warn(`[G12] temizlikte uygulama açılamadı: ${e.message}`);
    }
  }
});
