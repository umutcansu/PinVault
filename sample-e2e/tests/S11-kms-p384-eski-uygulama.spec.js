// S11 — KMS'teki P-384 anahtar, sahadaki eski uygulamalar için SHA-256 imzası
// atıyor (SIGNER_INPUT=digest-padded).
//
// AWS ve Google KMS bir P-384 anahtarla yalnız 48 baytlık (SHA-384 uzunluğunda)
// özet imzalar; 2.17.1 ve öncesiyle derlenmiş uygulamalar ise yalnız SHA-256
// imzasını sayar. digest-padded ile sunucu KMS'e SHA-256 özetini, önüne 16 sıfır
// bayt ekleyerek 48 bayt olarak verir. ECDSA özeti bir sayı olarak okur ve öndeki
// sıfırlar o sayıyı değiştirmez: KMS "SHA-384 özeti" imzaladığını sanır, çıkan imza
// SHA256withECDSA imzasıdır. Böylece KMS'teki P-384 anahtar, eski uygulamalar
// sahadayken de "sonraki anahtar" olabilir.
//
//   1. Uygulama v2.16.0 etiketinden, Maven Central'daki 2.16.0 kütüphanesiyle
//      derlenir (lib/oldRelease.js); laboratuvar anahtarlarıyla.
//   2. "KMS": P-384 anahtar; sign.sh gelen 48 baytı SHA-384 özeti olarak imzalar
//      (openssl pkeyutl -pkeyopt digest:sha384 — uzunluk tutmazsa reddeder).
//   3. KMS anahtarı bir setle eski uygulamaya bildirilir; sonra yalnız KMS imzalar.
//   4. Eski uygulama config'i kabul eder; çağrı günlüğü özetin 16 sıfır baytla
//      başladığını gösterir.
//
// Geçici test sunucusunda, Android'de (etiketten derleme yalnız Android). Sonunda
// ortam sıfırlanır, data/kms-padded silinir, ana APK geri kurulur.
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const fresh = require('../lib/freshHost');
const offlineKeys = require('../lib/offlineKeys');
const oldRelease = require('../lib/oldRelease');
const env = require('../lib/env');
const lab = require('../lib/signingLab');

const RELEASE_TAG = process.env.E2E_S11_RELEASE_TAG || 'v2.16.0';
const KMS_DIR = '/data/kms-padded';

const SIGN_SH = `#!/bin/sh
# Laboratuvar "KMS"i, P-384: gelen baytları SHA-384 özeti olarak imzalar (AWS KMS
# MessageType=DIGEST + ECDSA_SHA_384 gibi). 48 bayttan farklı bir girdiyi
# openssl reddeder. İmza DER, Base64.
set -eu
dir=${KMS_DIR}
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
sig="$(openssl pkeyutl -sign -inkey "$dir/key.pem" -pkeyopt digest:sha384 -in "$tmp" | openssl base64 -A)"
printf '%s sign özet=%s… (%s bayt)\\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \\
  "$(od -An -tx1 "$tmp" | tr -d ' \\n' | cut -c1-40)" "$(wc -c < "$tmp" | tr -d ' ')" >> "$dir/calls.log"
printf '%s' "$sig"
`;

const KEYGEN = [
  `mkdir -p ${KMS_DIR} && cd ${KMS_DIR}`,
  'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out key.pem',
  'chmod 600 key.pem',
  'openssl pkey -in key.pem -pubout -out pub.pem',
  'touch calls.log',
].join(' && ');

function inContainer(script, input) {
  return lab.run('docker', ['compose', 'exec', '-T', 'pinvault-host', 'sh', '-c', script], { input });
}

test('Sunucu+Mobil: KMS\'teki P-384 anahtar SIGNER_INPUT=digest-padded ile SHA-256 imzası atıyor; yayınlanmış 2.16.0 uygulaması kabul ediyor', async ({
  device,
}, testInfo) => {
  test.skip(env.PLATFORM === 'ios', 'iOS\'ta etiketten derleme yok');
  test.setTimeout(30 * 60 * 1000);
  const app = new SampleApp(device, testInfo);
  let setup;
  let kms;
  let names = {};
  let createdKms = false;
  let oldInstalled = false;
  const commandEnv = (signers) => ({
    CONFIG_SIGNERS: signers,
    SIGNER_COMMAND: `${KMS_DIR}/sign.sh`,
    SIGNER_PUBLIC_KEY_FILE: `${KMS_DIR}/pub.pem`,
    SIGNER_INPUT: 'digest-padded',
    RECOVERY_PUBLIC_KEYS: setup.keys.recovery.pub,
  });

  try {
    await test.step(`Terminal+Mobil: uygulama ${RELEASE_TAG} etiketinden, Maven Central'daki kütüphaneyle ve laboratuvar anahtarlarıyla derlenip kurulur; Hazır`, async () => {
      setup = await lab.setup(device, testInfo);
      const old = oldRelease.buildApk(lab.LAB_PROPS, { ref: RELEASE_TAG, libraryFromRoot: true });
      device.uninstallApp();
      const out = device.installApp(old.file);
      oldInstalled = true;
      await attachText(
        testInfo,
        `Eski uygulama: sample-client ${old.ref} (${old.commit}) + PinVault ${old.version} (Maven Central)`,
        [
          `$ ./gradlew assembleDebug -Ppinvault.localPath= -Ppinvault.version=${old.version} -PsampleHostProps=lab.properties`,
          old.built ? old.log.trim().split('\n').slice(-2).join('\n') : '(daha önce derlenmişti)',
          old.dependency,
          `$ adb uninstall ${env.APP_ID}; adb install -r -t ${path.basename(old.file)}`,
          String(out).trim(),
        ].join('\n'),
      );
      expect(old.dependency).toContain(`io.github.umutcansu:pinvault:${old.version}`);
      app.launchFresh();
      const ready = await app.waitReady();
      await app.snap(`eski uygulama (${old.version}): birincil anahtarla Hazır`);
      expect(SampleApp.signingOf(ready).signedBy).toEqual([setup.primary.keyId.slice(0, 12)]);
      names = { [setup.primary.keyId]: 'sunucunun birincil anahtarı', [setup.keys.recovery.keyId]: lab.KEYS.recovery };
    });

    await test.step('Terminal: "KMS" hazırlanır — P-384 anahtar; sign.sh gelen 48 baytı SHA-384 özeti olarak imzalar', async () => {
      createdKms = true;
      await lab.op(testInfo, 'KMS anahtarı, P-384', {
        display: `docker compose exec -T pinvault-host sh -c '${KEYGEN}'`,
        file: 'docker',
        args: ['compose', 'exec', '-T', 'pinvault-host', 'sh', '-c', KEYGEN],
      });
      await lab.op(testInfo, `İmzalayan komut: ${KMS_DIR}/sign.sh`, {
        display: `docker compose exec -T pinvault-host sh -c 'cat > ${KMS_DIR}/sign.sh && chmod 755 ${KMS_DIR}/sign.sh' < sign.sh`,
        file: 'docker',
        args: ['compose', 'exec', '-T', 'pinvault-host', 'sh', '-c', `cat > ${KMS_DIR}/sign.sh && chmod 755 ${KMS_DIR}/sign.sh`],
        input: SIGN_SH,
        note: `sign.sh:\n${SIGN_SH}`,
      });
      const pem = fs.readFileSync(path.join(fresh.DIR, 'data/kms-padded/pub.pem'), 'utf8');
      const pub = pem.split('\n').filter((l) => l && !l.startsWith('-----')).join('');
      kms = { pub, keyId: offlineKeys.keyIdOf(pub) };
      names[kms.keyId] = 'KMS P-384 (digest-padded)';
    });

    await test.step('Sunucu: KMS ek imzalayıcı olarak açılır (SIGNER_INPUT=digest-padded); durum ucu: ec-p384 / sha256', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: yerel anahtar + KMS (digest-padded)', commandEnv('local,command'), {
        display: `./scripts/env-override.sh set CONFIG_SIGNERS=local,command SIGNER_COMMAND=${KMS_DIR}/sign.sh SIGNER_PUBLIC_KEY_FILE=${KMS_DIR}/pub.pem SIGNER_INPUT=digest-padded RECOVERY_PUBLIC_KEYS=…`,
      });
      const status = await lab.signingStatus();
      await attachText(
        testInfo,
        'GET /api/v1/signing/status → imzalayıcılar',
        status.signers.map((s) => `${s.name.padEnd(10)} ${s.keyClass} / ${s.digest}  ${s.keyId}`).join('\n'),
      );
      expect(status.signers.map((s) => s.type)).toEqual(['local', 'command']);
      expect(status.signers[1]).toMatchObject({ keyId: kms.keyId, keyClass: 'ec-p384', digest: 'sha256' });
    });

    let N;
    await test.step('Terminal+Sunucu: set vN = {birincil, KMS} eski uygulamaya bildirilir; ardından yalnız KMS imzalar', async () => {
      N = await lab.nextKeySetVersion();
      const file = lab.labFile(`keyset-s11-v${N}.json`);
      await lab.op(testInfo, `signing-keys.sh keyset: v${N}`, {
        display: `./scripts/signing-keys.sh keyset -v ${N} -k server -s ${lab.KEYS.recovery} -a ${await lab.configApiScope()} -o ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['keyset', '-v', String(N), '-k', 'server', '-s', lab.KEYS.recovery, '-a', await lab.configApiScope(), '-o', file.rel],
        note: () => lab.describeKeySet(JSON.parse(fs.readFileSync(file.abs, 'utf8')), names),
      });
      const up = await lab.op(testInfo, `signing-keys.sh upload: v${N}`, {
        display: `./scripts/signing-keys.sh upload ${file.rel}`,
        file: './scripts/signing-keys.sh',
        args: ['upload', file.rel],
      });
      expect(up).toContain('HTTP 200');
      const first = await app.refreshConfig();
      expect(SampleApp.signingOf(first).keySetVersion).toBe(N);
      await lab.setEnv(testInfo, 'env-override.sh: yalnız KMS', commandEnv('command'), {
        display: './scripts/env-override.sh set CONFIG_SIGNERS=command … SIGNER_INPUT=digest-padded',
      });
      expect((await lab.signingStatus()).signers.map((s) => s.keyId)).toEqual([kms.keyId]);
    });

    await test.step('Mobil: eski uygulama yalnız KMS\'in imzaladığı config\'i kabul ediyor; KMS\'e giden özet 16 sıfır baytla başlıyor (48 bayt)', async () => {
      const status = await app.refreshConfig();
      await app.snap('eski uygulama: KMS P-384 anahtarının SHA-256 imzası kabul edildi');
      const sig = SampleApp.signingOf(status);
      const log = inContainer(`cat ${KMS_DIR}/calls.log`).split('\n').filter(Boolean);
      await attachText(
        testInfo,
        'Eski uygulamanın cevabı + KMS çağrı günlüğü',
        [status.split('\n').filter((l) => /Config|İmza|imzalayan/.test(l)).join('\n'), '', `KMS: ${kms.keyId}`, '', ...log.slice(-3)].join('\n'),
      );
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(sig.keySetVersion).toBe(N);
      expect(sig.signedBy).toEqual([kms.keyId.slice(0, 12)]);
      expect(log.slice(-1)[0]).toMatch(/özet=0{32}[0-9a-f]{8}… \(48 bayt\)/);
    });
  } finally {
    await test.step('Sunucu+Terminal: ortam sıfırlanır, data/kms-padded silinir; telefona ana host için derlenen APK geri kurulur', async () => {
      const lines = ['$ ./scripts/env-override.sh reset', await lab.resetEnv({ force: true })];
      if (createdKms) {
        try {
          inContainer(`rm -rf ${KMS_DIR}`);
        } catch {
          /* container yanıt vermiyorsa dosyalar Mac tarafından silinir */
        }
        fs.rmSync(path.join(fresh.DIR, 'data/kms-padded'), { recursive: true, force: true });
      }
      await attachText(testInfo, 'Geri dönüş: geçici test sunucusu', lines.join('\n'));
      if (oldInstalled) device.uninstallApp();
      await lab.restoreMain(device, app, testInfo);
    });
  }
});
