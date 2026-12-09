// S09 — P-256'dan çıkış yolu: sunucu ikinci imza anahtarını P-384 olarak
// üretir, anahtar seti sahadaki HER uygulama kuşağı için denenir, telefon
// biri P-256 biri P-384 iki imzayı birlikte ister.
//
// Bugün sahadaki her uygulama P-256 imza ve kurtarma anahtarı taşıyor.
// Uygulamanın yeni sürümü başka kurtarma anahtarı taşıyacaksa (burada P-384),
// sunucu o sürümü bir "kuşak" olarak bilir (RECOVERY_GENERATIONS) ve bir
// anahtar setini ancak her kuşak kabul edecekse yayınlar: yalnızca eski
// kurtarma anahtarının imzaladığı seti yeni uygulamalar reddederdi, onu
// taşıyan her config yanıtıyla birlikte.
//
//   1. sunucuya P-384 ikinci imzalayıcı eklenir (SIGNING_KEY_CURVE_NEXT=P-384);
//      durum ucu anahtar türünü (ec-p384) ve özeti (sha256) gösterir, imzalı
//      yanıtta iki imza vardır; ikincisi P-384 anahtarla SHA-256 imzasıdır,
//   2. telefon (yalnızca P-256 anahtara güveniyor) etkilenmez,
//   3. yeni kuşak sunucuya yazılır; yalnızca eski kurtarma anahtarının
//      imzaladığı set reddedilir (hangi kuşağın reddedeceği söylenir),
//   4. set dosyasına yeni kuşağın imzası eklenir (signing-keys.sh sign) → set
//      kabul edilir; durum ucu her kuşak için "yayındaki seti kabul eder" der,
//   5. telefon seti uygular: artık P-384 anahtara da güveniyor,
//   6. telefon iki imza ister → Hazır: biri P-256, biri P-384.
//
// Geçici test sunucusunda çalışır; sonunda ortam sıfırlanır ve ana APK geri kurulur.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const fresh = require('../lib/freshHost');
const env = require('../lib/env');
const lab = require('../lib/signingLab');
const offlineKeys = require('../lib/offlineKeys');

/** Uygulamanın "yeni sürümünün" taşıyacağı kurtarma anahtarı (P-384); bu testte hiçbir uygulamaya gömülü değil. */
const NEW_RECOVERY = 'lab-recovery-p384';
const GENERATION = 'p384';

const curveOf = (spkiB64) =>
  crypto.createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' }).asymmetricKeyDetails.namedCurve;

const verifies = (spkiB64, digest, text, signatureB64) =>
  crypto.verify(
    digest,
    Buffer.from(text, 'utf8'),
    crypto.createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' }),
    Buffer.from(signatureB64, 'base64'),
  );

test('Sunucu+Mobil: P-256\'dan çıkış yolu — P-384 ikinci imza anahtarı, anahtar setinin her uygulama kuşağı için denenmesi, biri P-256 biri P-384 iki imza', async ({
  device,
}, testInfo) => {
  test.setTimeout(40 * 60 * 1000);
  const app = new SampleApp(device, testInfo);
  let setup;
  let nextSigner;
  let newRecovery;
  let names = {};
  let scope = '';
  let N;
  let serverEnv = {};

  try {
    await test.step('Terminal+Mobil: bu test için derlenen uygulama kurulur; telefon gömülü P-256 anahtarlarla Hazır', async () => {
      setup = await lab.setup(device, testInfo);
      app.launchFresh();
      const ready = await app.waitReady();
      await app.snap('bu test için derlenen uygulama: Hazır, anahtar seti v0');
      const sig = SampleApp.signingOf(ready);
      expect(sig.keySetVersion).toBe(0);
      expect(sig.required).toBe(1);
      expect(curveOf(setup.primary.publicKey)).toBe('prime256v1');
      names = {
        [setup.primary.keyId]: 'sunucunun birincil anahtarı (P-256)',
        [setup.keys.recovery.keyId]: `${lab.KEYS.recovery} (P-256)`,
      };
      scope = await lab.configApiScope();
    });

    await test.step('Sunucu: ikinci imzalayıcı P-384 olarak eklenir (CONFIG_SIGNERS=local,local:next + SIGNING_KEY_CURVE_NEXT=P-384); durum ucu türü ve özeti gösterir', async () => {
      serverEnv = {
        CONFIG_SIGNERS: 'local,local:next',
        SIGNING_KEY_CURVE_NEXT: 'P-384',
        RECOVERY_PUBLIC_KEYS: setup.keys.recovery.pub,
      };
      await lab.setEnv(testInfo, 'env-override.sh: P-384 ikinci imzalayıcı', serverEnv, {
        display: `./scripts/env-override.sh set CONFIG_SIGNERS=local,local:next SIGNING_KEY_CURVE_NEXT=P-384 RECOVERY_PUBLIC_KEYS="$(cat ${lab.REL_KEYS}/${lab.KEYS.recovery}.pub)"`,
        note: 'Anahtar dosyası (data/signing-key-next.pem) yoktu: sunucu onu P-384 eğrisinde üretti. Var olan birincil anahtara dokunulmadı.',
      });
      const status = await lab.signingStatus();
      nextSigner = status.signers[1];
      names[nextSigner.keyId] = 'sunucunun ikinci anahtarı (P-384)';
      await attachText(
        testInfo,
        'GET /api/v1/signing/status → imzalayıcılar',
        status.signers.map((s) => `${s.name.padEnd(12)} ${s.keyClass} / ${s.digest}  ${s.keyId}`).join('\n'),
      );
      expect(status.signers.map((s) => s.keyClass)).toEqual(['ec-p256', 'ec-p384']);
      // Özet her iki imzalayıcıda da SHA-256: sahadaki her uygulama bunu doğrular.
      expect(status.signers.map((s) => s.digest)).toEqual(['sha256', 'sha256']);
      expect(status.signers[0].keyId).toBe(setup.primary.keyId);
      expect(curveOf(nextSigner.publicKey)).toBe('secp384r1');
    });

    await test.step('Terminal: imzalı yanıtta iki imza; ikincisi P-384 anahtarın SHA-256 imzası (SHA-384 değil)', async () => {
      const res = await fresh.api('/api/v1/certificate-config', { withKey: false });
      const envelope = res.json;
      const second = envelope.signatures.find((s) => s.keyId === nextSigner.keyId);
      const checks = {
        sha256: verifies(nextSigner.publicKey, 'sha256', envelope.payload, second.signature),
        sha384: verifies(nextSigner.publicKey, 'sha384', envelope.payload, second.signature),
      };
      await attachText(
        testInfo,
        `GET ${fresh.WEB_URL}/api/v1/certificate-config → imzalar`,
        [
          ...envelope.signatures.map((s) => `${s.keyId}  (${names[s.keyId] || '?'})`),
          '',
          `eski tek imza alanı (keyId): ${envelope.keyId}  → birincil, P-256`,
          `P-384 imzası SHA-256 ile doğrulanıyor: ${checks.sha256}`,
          `P-384 imzası SHA-384 ile doğrulanıyor: ${checks.sha384}`,
        ].join('\n'),
      );
      expect(envelope.signatures.map((s) => s.keyId)).toEqual([setup.primary.keyId, nextSigner.keyId]);
      expect(envelope.keyId).toBe(setup.primary.keyId);
      expect(checks).toEqual({ sha256: true, sha384: false });
    });

    await test.step('Mobil: config yenile → telefon etkilenmez (yalnızca P-256 anahtara güveniyor, tanımadığı ikinci imzayı saymıyor)', async () => {
      const status = await app.refreshConfig();
      await app.snap('P-384 ikinci imza eklendi: telefon Hazır, tek güvendiği anahtar imzalamış');
      const sig = SampleApp.signingOf(status);
      await attachText(testInfo, 'Telefondaki durum', status);
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(sig.signedBy).toEqual([setup.primary.keyId.slice(0, 12)]);
    });

    await test.step('Terminal+Sunucu: uygulamanın yeni sürümü için P-384 kurtarma anahtarı üretilir; sunucuya ikinci kuşak olarak yazılır (RECOVERY_GENERATIONS)', async () => {
      const pemFile = path.join(env.OFFLINE_KEYS_DIR, `${NEW_RECOVERY}.pem`);
      await lab.op(testInfo, 'signing-keys.sh: yeni kurtarma anahtarı, P-384', {
        display: fs.existsSync(pemFile) ? `./scripts/signing-keys.sh pub ${NEW_RECOVERY}` : `./scripts/signing-keys.sh gen ${NEW_RECOVERY} --curve P-384`,
        file: './scripts/signing-keys.sh',
        args: fs.existsSync(pemFile) ? ['pub', NEW_RECOVERY] : ['gen', NEW_RECOVERY, '--curve', 'P-384'],
        note: 'Üretimde bu anahtar çevrimdışı bir makinede üretilir (offline-keygen.sh keys … --curve P-384).',
      });
      newRecovery = offlineKeys.ensure(NEW_RECOVERY);
      names[newRecovery.keyId] = `${NEW_RECOVERY} (P-384)`;
      expect(curveOf(newRecovery.pub)).toBe('secp384r1');

      serverEnv = { ...serverEnv, RECOVERY_GENERATIONS: `${GENERATION}:${newRecovery.pub}:1` };
      await lab.setEnv(testInfo, 'env-override.sh: ikinci uygulama kuşağı', serverEnv, {
        display: `./scripts/env-override.sh set … RECOVERY_GENERATIONS="${GENERATION}:$(cat ${lab.REL_KEYS}/${NEW_RECOVERY}.pub):1"`,
        note: 'Biçim: <ad>:<anahtar>|<anahtar>:<kurtarma eşiği>[:<uygulamanın imza eşiği>]. RECOVERY_PUBLIC_KEYS "default" kuşağı olarak kalır.',
      });
      const keySet = (await lab.signingStatus()).keySet;
      const generations = keySet.generations;
      await attachText(testInfo, 'GET /api/v1/signing/status → keySet.generations', JSON.stringify(generations, null, 2));
      expect(generations.map((g) => g.name)).toEqual(['default', GENERATION]);
      expect(generations[1].recoveryKeyIds).toEqual([newRecovery.keyId]);
      if (keySet.version > 0) {
        // Bu geçici sunucuda daha önce bir set yayımlanmış (aynı koşudaki S02 gibi): o
        // set yalnızca eski kurtarma anahtarıyla imzalı. Eski kuşak onu kabul eder, yeni
        // kuşak etmez — panel ve açılış günlüğü bunu "reddeder" diye gösterir.
        expect(generations.map((g) => g.satisfiedByCurrentSet)).toEqual([true, false]);
        expect(generations[1].problem).toBeTruthy();
      } else {
        // Yayında set yok: denenecek bir şey yok.
        expect(generations.map((g) => g.satisfiedByCurrentSet ?? null)).toEqual([null, null]);
      }
    });

    let setFile;
    await test.step('Terminal: yalnızca eski kurtarma anahtarının imzaladığı set reddedilir — sunucu hangi kuşağın reddedeceğini söylüyor', async () => {
      N = await lab.nextKeySetVersion();
      setFile = lab.labFile(`keyset-s09-v${N}.json`);
      await lab.op(testInfo, `signing-keys.sh keyset: v${N} = sunucunun iki anahtarı, yalnızca ${lab.KEYS.recovery} ile imzalı`, {
        display: `./scripts/signing-keys.sh keyset -v ${N} -k server -s ${lab.KEYS.recovery} -a ${scope} -o ${setFile.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['keyset', '-v', String(N), '-k', 'server', '-s', lab.KEYS.recovery, '-a', scope, '-o', setFile.rel],
        note: () => `${setFile.rel}:\n${lab.describeKeySet(JSON.parse(fs.readFileSync(setFile.abs, 'utf8')), names)}`,
      });
      const out = await lab.op(testInfo, 'signing-keys.sh upload → sunucu seti reddediyor', {
        display: `./scripts/signing-keys.sh upload ${setFile.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['upload', setFile.rel],
        note: [
          'Bugünkü uygulamalar bu seti kabul ederdi. Yeni kurtarma anahtarını taşıyan sürüm ise seti',
          've onu taşıyan her config yanıtını reddederdi; sunucu seti o yüzden yayınlamıyor.',
        ].join('\n'),
      });
      expect(out).toContain('HTTP 422');
      expect(out).toContain(`recovery generation '${GENERATION}'`);
      expect(out).toContain('0 of 1 required recovery signature(s) are valid');
      expect((await lab.signingStatus()).keySet.version).toBe(N - 1);
    });

    await test.step('Terminal: set dosyasına yeni kuşağın imzası eklenir (signing-keys.sh sign) ve yüklenir → kabul; her kuşak yayındaki seti kabul ediyor', async () => {
      const before = JSON.parse(fs.readFileSync(setFile.abs, 'utf8'));
      await lab.op(testInfo, `signing-keys.sh sign: ${NEW_RECOVERY} aynı seti imzalar (içerik değişmez)`, {
        display: `./scripts/signing-keys.sh sign ${setFile.rel} -s ${NEW_RECOVERY}`,
        file: './scripts/signing-keys.sh',
        args: ['sign', setFile.rel, '-s', NEW_RECOVERY],
        note: () => `${setFile.rel}:\n${lab.describeKeySet(JSON.parse(fs.readFileSync(setFile.abs, 'utf8')), names)}`,
      });
      const after = JSON.parse(fs.readFileSync(setFile.abs, 'utf8'));
      expect(after.payload).toBe(before.payload);
      expect(after.signatures.map((s) => s.keyId)).toEqual([setup.keys.recovery.keyId, newRecovery.keyId]);
      // Betik eğri ne olursa olsun SHA-256 ile imzalar: her yayınlanmış kütüphane bunu sayar.
      expect(verifies(newRecovery.pub, 'sha256', after.payload, after.signatures[1].signature)).toBe(true);

      const out = await lab.op(testInfo, `signing-keys.sh upload: set v${N}`, {
        display: `./scripts/signing-keys.sh upload ${setFile.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['upload', setFile.rel],
      });
      expect(out).toContain('HTTP 200');
      const keySet = (await lab.signingStatus()).keySet;
      await attachText(testInfo, 'GET /api/v1/signing/status → keySet', JSON.stringify(keySet, null, 2));
      expect(keySet.version).toBe(N);
      expect(new Set(keySet.keyIds)).toEqual(new Set([setup.primary.keyId, nextSigner.keyId]));
      expect(keySet.generations.map((g) => [g.name, g.satisfiedByCurrentSet])).toEqual([['default', true], [GENERATION, true]]);
    });

    await test.step('Mobil: config yenile → set uygulandı; telefon artık P-384 anahtara da güveniyor ve config\'i iki anahtar imzalamış', async () => {
      const status = await app.refreshConfig();
      await app.snap(`set v${N} uygulandı: iki güvenilen anahtar (P-256 + P-384)`);
      const sig = SampleApp.signingOf(status);
      await app.openStorage();
      const detail = SampleApp.signingDetailOf(await app.storageText());
      await app.snap(`Depolama: anahtar seti v${N}`);
      await attachText(
        testInfo,
        'Telefon: config yenile + Depolama',
        [status.split('\n').filter((l) => /Config|İmza|imzalayan/.test(l)).join('\n'), '', detail.text, '', ...detail.trusted.map((id) => `güvenilen ${id} = ${names[id] || '?'}`)].join('\n'),
      );
      expect(sig.keySetVersion).toBe(N);
      expect(sig.trusted).toBe(2);
      expect(sig.signedBy).toEqual([setup.primary.keyId.slice(0, 12), nextSigner.keyId.slice(0, 12)]);
      expect(new Set(detail.trusted)).toEqual(new Set([setup.primary.keyId, nextSigner.keyId]));
      await app.backToMain();
    });

    await test.step('Mobil: Ayarlar → "İki imza iste" → Hazır: iki imzanın biri P-256, biri P-384 anahtardan', async () => {
      await app.openSettings();
      const result = await app.setTwoSignatures(true);
      await app.snapResult('iki imza isteniyor: P-256 + P-384 imzalı config kabul edildi');
      await attachText(testInfo, 'Ayarlar → Uygula sonucu', result);
      expect(result).toContain('Gereken imza: 2');
      expect(result).toContain('Hazır');
      expect(result).not.toContain('başlatılamadı');
    });

    await test.step('Mobil: Ayarlar → tek imzaya dönülür → Hazır', async () => {
      const result = await app.setTwoSignatures(false);
      await attachText(testInfo, 'Ayarlar → Uygula sonucu', result);
      expect(result).toContain('Gereken imza: 1');
      expect(result).toContain('Hazır');
    });
  } finally {
    await test.step('Sunucu+Terminal: geçici test sunucusunun ortamı sıfırlanır, data/signing-key-next.pem silinir; telefona ana host için derlenen APK geri kurulur', async () => {
      const lines = ['$ ./scripts/env-override.sh reset', await lab.resetEnv({ force: true })];
      // Önce ortam (local:next artık yok), sonra dosya: tersi sunucuya yeni anahtar ürettirirdi.
      fs.rmSync(`${fresh.DIR}/data/signing-key-next.pem`, { force: true });
      lines.push('$ rm data/signing-key-next.pem');
      const status = await lab.signingStatus();
      lines.push('', `imzalayıcılar: ${status.signers.map((s) => `${s.name} ${s.keyClass} ${s.keyId.slice(0, 16)}…`).join(', ')}`);
      await attachText(testInfo, 'Geri dönüş: geçici test sunucusu', lines.join('\n'));
      await lab.restoreMain(device, app, testInfo);
      expect(status.signers).toHaveLength(1);
    });
  }
});
