// U04 — Uygulama güncellemesi A → B: derli imza ve kurtarma anahtarları
// P-256'dan P-384'e geçer, B A'nın üzerine (veri silinmeden) kurulur.
//
// P-256'dan çıkmanın son adımı bir uygulama sürümüdür: anahtar seti tek başına
// yetmez (kurtarma anahtarları derli, yeni kurulum derli anahtarlara düşer). Bu
// senaryo SECURE_OPERATIONS "Leaving P-256" sırasını telefonla yürür ve
// güncellemede elde kalanları sınar:
//   1. A: sunucunun P-256 anahtarına ve P-256 kurtarma anahtarına güvenir.
//   2. Sunucu ikinci imzalayıcıyı P-384 üretir; set vN = {P-256, P-384} her iki
//      kurtarma kuşağının imzasıyla yayımlanır (RECOVERY_GENERATIONS); A seti uygular.
//      Bir vault dosyası iner (iki imzayla).
//   3. B: YALNIZ P-384 imza anahtarına ve P-384 kurtarma anahtarına güvenir; A'nın
//      üzerine kurulur, sunucu KAPALIYKEN açılır: saklı config (iki imzalı zarf,
//      B onu P-384 imzasıyla doğrular), saklı set (yeni kuşağın imzası var) ve
//      vault dosyası yerinde.
//   4. Sunucu açılır; P-256 anahtar emekli olur: yalnız P-384 imzalar, set vN+1 =
//      {P-384}. B ikisini de kabul eder.
//
// Geçici test sunucusunda çalışır; sonunda ortam sıfırlanır, ikinci anahtar dosyası
// silinir ve ana APK geri kurulur.
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const fresh = require('../lib/freshHost');
const env = require('../lib/env');
const lab = require('../lib/signingLab');
const offlineKeys = require('../lib/offlineKeys');

const NEW_RECOVERY = 'lab-recovery-p384';
const GENERATION = 'p384';
const KEY = env.VAULT_KEYS.flags;
const B_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-u04-b.properties');

function withKeys(props, signing, recovery) {
  return props
    .replace(/^host\.signingPublicKey=.*$/m, `host.signingPublicKey=${signing[0]}`)
    .replace(/^host\.signingPublicKeys=.*$/m, `host.signingPublicKeys=${signing.join(',')}`)
    .replace(/^host\.recoveryPublicKeys=.*$/m, `host.recoveryPublicKeys=${recovery.join(',')}`);
}

test('Mobil: uygulama güncellemesi A → B — derli anahtarlar P-256\'dan P-384\'e; saklı config, anahtar seti ve vault dosyası güncellemeden sonra sunucu kapalıyken yerinde, P-256 emekli olunca B devam ediyor', async ({
  device,
  browser,
}, testInfo) => {
  test.setTimeout(45 * 60 * 1000);
  const app = new SampleApp(device, testInfo);
  const content = `{"u04":"guncelleme","run":"${Date.now()}"}`;
  let setup;
  let dashboard;
  let next;
  let newRecovery;
  let scope;
  let names = {};
  let serverEnv = {};
  let version;
  let N;
  let stopped = false;

  const publishSet = async (v, title) => {
    const file = lab.labFile(`keyset-u04-v${v}.json`);
    await lab.op(testInfo, `signing-keys.sh keyset: v${v} = ${title}, ${lab.KEYS.recovery} ile imzalı`, {
      display: `./scripts/signing-keys.sh keyset -v ${v} -k server -s ${lab.KEYS.recovery} -a ${scope} -o ${file.rel}`,
      file: './scripts/signing-keys.sh',
      args: ['keyset', '-v', String(v), '-k', 'server', '-s', lab.KEYS.recovery, '-a', scope, '-o', file.rel],
    });
    await lab.op(testInfo, `signing-keys.sh sign: ${NEW_RECOVERY} aynı seti imzalar`, {
      display: `./scripts/signing-keys.sh sign ${file.rel} -s ${NEW_RECOVERY}`,
      file: './scripts/signing-keys.sh',
      args: ['sign', file.rel, '-s', NEW_RECOVERY],
      note: () => lab.describeKeySet(JSON.parse(fs.readFileSync(file.abs, 'utf8')), names),
    });
    const out = await lab.op(testInfo, `signing-keys.sh upload: v${v}`, {
      display: `./scripts/signing-keys.sh upload ${file.rel}`,
      file: './scripts/signing-keys.sh',
      args: ['upload', file.rel],
    });
    expect(out).toContain('HTTP 200');
    const keySet = (await lab.signingStatus()).keySet;
    expect(keySet.version).toBe(v);
    expect(keySet.generations.map((g) => [g.name, g.satisfiedByCurrentSet])).toEqual([['default', true], [GENERATION, true]]);
    return keySet;
  };

  try {
    await test.step('A: bu test için derlenen uygulama (P-256 imza ve kurtarma anahtarları) kurulur; Hazır', async () => {
      setup = await lab.setup(device, testInfo, { title: 'Uygulama A: güvendiği imza ve kurtarma anahtarları (P-256)' });
      app.launchFresh();
      const ready = await app.waitReady();
      await app.snap('A: Hazır, anahtar seti v0');
      expect(SampleApp.signingOf(ready).signedBy).toEqual([setup.primary.keyId.slice(0, 12)]);
      names = { [setup.primary.keyId]: 'sunucunun P-256 anahtarı', [setup.keys.recovery.keyId]: `${lab.KEYS.recovery} (P-256)` };
      scope = await lab.configApiScope();
    });

    await test.step('Sunucu: ikinci imzalayıcı P-384 üretilir; uygulamanın B sürümü için P-384 kurtarma anahtarı ikinci kuşak olarak yazılır', async () => {
      const pemFile = path.join(env.OFFLINE_KEYS_DIR, `${NEW_RECOVERY}.pem`);
      await lab.op(testInfo, 'signing-keys.sh: B\'nin kurtarma anahtarı, P-384', {
        display: fs.existsSync(pemFile) ? `./scripts/signing-keys.sh pub ${NEW_RECOVERY}` : `./scripts/signing-keys.sh gen ${NEW_RECOVERY} --curve P-384`,
        file: './scripts/signing-keys.sh',
        args: fs.existsSync(pemFile) ? ['pub', NEW_RECOVERY] : ['gen', NEW_RECOVERY, '--curve', 'P-384'],
      });
      newRecovery = offlineKeys.ensure(NEW_RECOVERY);
      names[newRecovery.keyId] = `${NEW_RECOVERY} (P-384)`;
      serverEnv = {
        CONFIG_SIGNERS: 'local,local:next',
        SIGNING_KEY_CURVE_NEXT: 'P-384',
        RECOVERY_PUBLIC_KEYS: setup.keys.recovery.pub,
        RECOVERY_GENERATIONS: `${GENERATION}:${newRecovery.pub}:1`,
      };
      await lab.setEnv(testInfo, 'env-override.sh: P-384 ikinci imzalayıcı + ikinci kuşak', serverEnv, {
        display: `./scripts/env-override.sh set CONFIG_SIGNERS=local,local:next SIGNING_KEY_CURVE_NEXT=P-384 RECOVERY_PUBLIC_KEYS=… RECOVERY_GENERATIONS="${GENERATION}:$(cat ${lab.REL_KEYS}/${NEW_RECOVERY}.pub):1"`,
      });
      const status = await lab.signingStatus();
      next = status.signers[1];
      names[next.keyId] = 'sunucunun P-384 anahtarı';
      expect(status.signers.map((s) => s.keyClass)).toEqual(['ec-p256', 'ec-p384']);
    });

    await test.step('Terminal: set vN = {P-256, P-384}, iki kuşağın da imzasıyla yayımlanır; A seti uygular', async () => {
      N = await lab.nextKeySetVersion();
      const keySet = await publishSet(N, 'sunucunun iki anahtarı');
      expect(new Set(keySet.keyIds)).toEqual(new Set([setup.primary.keyId, next.keyId]));
      const status = await app.refreshConfig();
      const sig = SampleApp.signingOf(status);
      await app.snap(`A: set v${N} uygulandı, config iki anahtarın imzasıyla`);
      expect(sig.keySetVersion).toBe(N);
      expect(sig.signedBy).toEqual([setup.primary.keyId.slice(0, 12), next.keyId.slice(0, 12)]);
    });

    await test.step('Web+Mobil: vault dosyası yüklenir; A indirir (iki imzalı)', async () => {
      dashboard = await fresh.openDashboard(browser, testInfo);
      version = await dashboard.uploadVaultText(env.VAULT_API, KEY, content, { policy: 'public' });
      await app.openVault();
      const status = await app.fetchVault(KEY);
      await app.snap('A: dosya indi');
      expect(status).toContain(`${KEY} v${version} indirildi`);
      expect(status).toContain('imza doğrulandı');
      await app.backToMain();
    });

    await test.step('B: yalnız P-384 imza ve kurtarma anahtarına güvenen sürüm A\'nın üzerine kurulur (veri silinmeden); sunucu kapatılır, B açılıyor', async () => {
      fs.writeFileSync(B_PROPS, withKeys(setup.props, [next.publicKey], [newRecovery.pub]));
      const out = clientBuild.buildAndInstall(device, B_PROPS);
      await attachText(
        testInfo,
        'Uygulama B: derleme değerleri (yalnız imzayla ilgili olanlar) ve kurulum',
        [
          `host.signingPublicKeys = <sunucunun P-384 anahtarı> (${next.keyId})`,
          `host.recoveryPublicKeys = <${NEW_RECOVERY}.pub> (${newRecovery.keyId})`,
          '',
          String(out).trim().split('\n').slice(-3).join('\n'),
        ].join('\n'),
      );
      fresh.compose(['stop']);
      stopped = true;
      app.relaunch();
      const status = await app.waitReady();
      const sig = SampleApp.signingOf(status);
      await app.snap('B, sunucu kapalı: saklı config ile Hazır');
      await attachText(testInfo, 'B: ilk açılış, sunucu kapalı', status);
      expect(status).toMatch(/Hazır — config v\d+/);
      // Saklı set yeni kuşağın imzasını taşıyor: B onu da tanır.
      expect(sig.keySetVersion).toBe(N);
    });

    await test.step('B: saklı vault dosyası yerinde ve okunuyor (P-384 imzasıyla doğrulandı; sunucuya gidilemez)', async () => {
      await app.openVault();
      const info = await app.vaultInfo(KEY);
      await app.snap('B, sunucu kapalı: dosya okunuyor');
      await attachText(testInfo, 'Telefondaki "Bilgi"', info);
      expect(info).toContain('saklı: var');
      expect(info).toContain(`sürüm: v${version}`);
      expect(info).toContain(content);
      await app.backToMain();
    });

    await test.step('Sunucu açılır; P-256 anahtar emekli: yalnız P-384 imzalar, set vN+1 = {P-384}; B ikisini de kabul ediyor', async () => {
      fresh.compose(['up', '-d']);
      await fresh.waitHealthy();
      stopped = false;
      serverEnv = { ...serverEnv, CONFIG_SIGNERS: 'local:next' };
      await lab.setEnv(testInfo, 'env-override.sh: yalnız P-384 imzalayıcı', serverEnv, {
        display: './scripts/env-override.sh set CONFIG_SIGNERS=local:next …',
      });
      expect((await lab.signingStatus()).signers.map((s) => s.keyId)).toEqual([next.keyId]);
      const keySet = await publishSet(N + 1, 'yalnız P-384 anahtar');
      expect(keySet.keyIds).toEqual([next.keyId]);
      const status = await app.refreshConfig();
      const sig = SampleApp.signingOf(status);
      await app.snap(`B: set v${N + 1}, yalnız P-384 imzası`);
      await attachText(testInfo, 'B: P-256 emekli olduktan sonra', status);
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(sig.keySetVersion).toBe(N + 1);
      expect(sig.signedBy).toEqual([next.keyId.slice(0, 12)]);
    });
  } finally {
    await test.step('Sunucu+Terminal: ortam sıfırlanır, data/signing-key-next.pem silinir; telefona ana host için derlenen APK geri kurulur', async () => {
      if (stopped) {
        fresh.compose(['up', '-d']);
        await fresh.waitHealthy().catch(() => {});
      }
      const lines = ['$ ./scripts/env-override.sh reset', await lab.resetEnv({ force: true })];
      fs.rmSync(`${fresh.DIR}/data/signing-key-next.pem`, { force: true });
      lines.push('$ rm data/signing-key-next.pem');
      await attachText(testInfo, 'Geri dönüş: geçici test sunucusu', lines.join('\n'));
      if (dashboard) await dashboard.page.close().catch(() => {});
      await lab.restoreMain(device, app, testInfo);
    });
  }
});
