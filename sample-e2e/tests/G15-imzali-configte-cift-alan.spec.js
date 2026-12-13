// G15 — İmzalı config'te aynı alan iki kez, ya da tırnak içinde sayı (güvenlik incelemesi 2026-12-12, F1).
//
// Bir imzalı config tek bir metindir; telefonlar imzayı o metin üzerinde doğrular,
// sonra alanlarını okur. iPhone aynı adı taşıyan iki alandan İLKİNİ okur, Android
// SONUNCUSUNU: iki "pins" alanı olan tek bir imzalı config, iki filoya iki ayrı pin
// listesi verebiliyordu. Gson ayrıca "issuedAt":"123" gibi tırnaklı bir sayıyı da
// okuyordu (iOS reddediyordu). Artık imzalı her JSON, alanları okunmadan önce tek bir
// kurala uyar ve böyle bir config iki platformda da reddedilir.
//
// Laboratuvar vekili cevabı bozup laboratuvardaki bir P-256 anahtarla yeniden imzalar
// (uygulama o anahtara da güvenecek şekilde derlenir): imza geçerli, kural reddeder.
//
// Emülatörde koşar (iptables DNAT). Sonunda uygulama ana host değerleriyle yeniden
// derlenip kurulur.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const clientBuild = require('../lib/clientBuild');
const proxy = require('../lib/proxy');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const PROPS = path.join(env.LOCAL_DIR, 'sample-host-g15-lab.properties');

test('İmza katmanı: geçerli imzalı ama aynı alanı iki kez ya da tırnaklı sayı taşıyan config iki platformda da reddediliyor', async ({
  app,
  device,
  dashboard,
  run,
}, testInfo) => {
  test.skip(!device.isEmulator(), 'iptables DNAT yalnızca emülatörde (root) kurulabilir');
  test.setTimeout(20 * 60 * 1000);

  const lab = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const labPub = lab.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const labKeyId = crypto.createHash('sha256').update(Buffer.from(labPub, 'base64')).digest('base64');
  let mitm;

  /** Cevabın payload'ını [edit] ile değiştirip laboratuvar anahtarıyla yeniden imzalar. */
  const resign = (edit) => (answer) => {
    if (!answer.path.includes('/certificate-config') || answer.status !== 200) return answer;
    const json = JSON.parse(answer.body.toString('utf8'));
    if (typeof json.payload !== 'string') return answer;
    json.payload = edit(json.payload);
    const signature = crypto.sign('sha256', Buffer.from(json.payload, 'utf8'), { key: lab.privateKey, dsaEncoding: 'der' }).toString('base64');
    json.signature = signature;
    json.keyId = labKeyId;
    json.signatures = [{ keyId: labKeyId, signature }];
    return { ...answer, body: Buffer.from(JSON.stringify(json)) };
  };
  const evilPins = `[{"hostname":"evil.example.com","sha256":["${hostApi.randomPin()}","${hostApi.randomPin()}"],"version":1}]`;

  try {
    await test.step('Terminal: uygulama laboratuvardaki P-256 anahtara da güvenecek şekilde derlenip kurulur; vekil araya girer', async () => {
      const props = fs.readFileSync(env.PROPS_FILE, 'utf8');
      const trusted = (props.match(/^host\.signingPublicKeys=(.*)$/m) || [])[1];
      expect(trusted, 'host.signingPublicKeys').toBeTruthy();
      fs.writeFileSync(PROPS, props.replace(/^host\.signingPublicKeys=.*$/m, `host.signingPublicKeys=${trusted},${labPub}`));
      clientBuild.buildAndInstall(device, PROPS);
      mitm = await proxy.start({ identity: 'trusted' });
      device.redirectTcp(env.LAN_IP, env.CONFIG_API_PORT, env.PROXY_PORT);
      app.launchFresh();
      await app.waitReady();
    });

    await test.step('Web+Vekil: yeni pin sürümü; vekil payload\'a ikinci bir "pins" alanı ekleyip yeniden imzalar → reddediliyor', async () => {
      await dashboard.openHost(TARGET_HOST);
      await dashboard.setPins(TARGET_HOST, [...run.goodPins, hostApi.randomPin()]);
      mitm.setMutate(resign((p) => `${p.slice(0, -1)},"pins":${evilPins}}`));
      const status = await app.refreshConfig();
      await app.snap('iki "pins" alanlı imzalı config: reddedildi');
      await attachText(testInfo, 'Telefonun cevabı (iki "pins" alanı)', status);
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('given twice');
    });

    await test.step('Vekil: issuedAt tırnak içinde yazılıp yeniden imzalanır → reddediliyor', async () => {
      mitm.setMutate(resign((p) => p.replace(/"issuedAt":(\d+)/, '"issuedAt":"$1"')));
      const status = await app.refreshConfig();
      await attachText(testInfo, 'Telefonun cevabı (tırnaklı issuedAt)', status);
      expect(status).toContain('Config yenilenemedi');
      expect(status).toContain('issuedAt');
    });

    await test.step('Vekil: payload\'a dokunmadan yeniden imzalar → bekleyen sürüm iniyor, pinli istek çalışıyor', async () => {
      mitm.setMutate(resign((p) => p));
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
      console.warn(`[G15] temizlikte uygulama açılamadı: ${e.message}`);
    }
  }
});
