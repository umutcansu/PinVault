// S10 — HSM ve KMS imzalayıcıları P-384 anahtarla (S04 ve S05'in P-384 hali).
//
// P-256'dan çıkarken sunucunun yeni imza anahtarı bir HSM'de ya da bulut KMS'te
// durabilir. İkisinin de P-384'te kendine özgü bir tarafı var:
//   - HSM (SoftHSM, PKCS#11): anahtar token'ın içinde P-384 üretilir
//     (PKCS11_KEY_CURVE=P-384; ayrı bir etiket, S04'ün P-256 anahtarına dokunulmaz)
//     ve SHA-256 ile imzalar (varsayılan; sahadaki her uygulama doğrular).
//   - KMS (komut imzalayıcı): AWS ve Google KMS bir P-384 anahtarla yalnız SHA-384
//     imzalar. SIGNER_DIGEST=curve ile sunucu komuta 48 baytlık SHA-384 özeti verir;
//     buradaki "KMS" imzayı DER değil ham r||s (96 bayt) döndürür, bazı servislerin
//     yaptığı gibi. Sunucu çıktıyı eğriye göre okur, doğrular, DER'e çevirir.
// İki anahtar bir anahtar setiyle telefona bildirilir, sonra yalnız ikisi imzalar
// (CONFIG_SIGNERS=pkcs11,command): telefon config'i iki imzayla alır ve İKİSİNİ
// de doğrulanmış olarak gösterir (P-384+SHA-256 ve P-384+SHA-384).
//
// Geçici test sunucusunda çalışır; sonunda ortam sıfırlanır, data/kms384 silinir,
// ana APK geri kurulur. SoftHSM token'ı yerinde kalır (S04 gibi; zararsız).
const fs = require('fs');
const path = require('path');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const fresh = require('../lib/freshHost');
const offlineKeys = require('../lib/offlineKeys');
const lab = require('../lib/signingLab');

const KMS_DIR = '/data/kms384';
const HSM_LABEL = 'pinvault-config-signing-p384';

const SIGN_SH = `#!/bin/sh
# Laboratuvar "KMS"i, P-384. Sunucu imzalanacak baytların SHA-384 özetini verir
# (48 bayt; SIGNER_INPUT=digest, SIGNER_DIGEST=curve). İmza ham r||s olarak döner
# (96 bayt, Base64): openssl'in DER çıktısı perl ile r ve s'ye ayrılıp 48'er bayta
# tamamlanır.
set -eu
dir=${KMS_DIR}
tmp="$(mktemp)"; der="$(mktemp)"
trap 'rm -f "$tmp" "$der"' EXIT
cat > "$tmp"
openssl pkeyutl -sign -inkey "$dir/key.pem" -pkeyopt digest:sha384 -in "$tmp" -out "$der"
raw="$(perl -e 'binmode STDIN; local $/; my $d = <STDIN>; my $p = 2; my $o = "";
  for (1 .. 2) { my $l = ord(substr($d, $p + 1, 1)); my $x = substr($d, $p + 2, $l); $p += 2 + $l;
    $x =~ s/^\\x00+//; $o .= ("\\x00" x (48 - length $x)) . $x; }
  print unpack("H*", $o);' < "$der")"
printf '%s sign digest=%s… (%s bayt) imza=r||s (%s bayt)\\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \\
  "$(od -An -tx1 "$tmp" | tr -d ' \\n' | cut -c1-16)" "$(wc -c < "$tmp" | tr -d ' ')" "$(( \${#raw} / 2 ))" >> "$dir/calls.log"
printf '%s' "$raw" | perl -ne 'print pack("H*", $_)' | base64 -w0
`;

const KEYGEN = [
  `mkdir -p ${KMS_DIR} && cd ${KMS_DIR}`,
  'openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out key.pem',
  'chmod 600 key.pem',
  'openssl pkey -in key.pem -pubout -out pub.pem',
  'touch calls.log',
  'ls -l',
].join(' && ');

const COMMAND_ENV = [
  `SIGNER_COMMAND=${KMS_DIR}/sign.sh`,
  `SIGNER_PUBLIC_KEY_FILE=${KMS_DIR}/pub.pem`,
  'SIGNER_INPUT=digest',
  'SIGNER_DIGEST=curve',
];
const HSM_ENV = ['PKCS11_KEY_CURVE=P-384', `PKCS11_KEY_LABEL=${HSM_LABEL}`];

function inContainer(script, input) {
  return lab.run('docker', ['compose', 'exec', '-T', 'pinvault-host', 'sh', '-c', script], { input });
}

function callsLog() {
  return inContainer(`cat ${KMS_DIR}/calls.log 2>/dev/null || true`).split('\n').filter(Boolean);
}

test('Sunucu+Mobil: HSM (PKCS#11) ve KMS (komut) imzalayıcıları P-384 anahtarla — KMS\'e SHA-384 özet gider, ham r||s döner; telefon iki imzayı da doğruluyor', async ({
  device,
}, testInfo) => {
  test.setTimeout(30 * 60 * 1000);
  const app = new SampleApp(device, testInfo);
  let setup;
  let kms;
  let hsm;
  let names = {};
  let createdKms = false;
  const extraEnv = (signers) => ({
    SIGNERS: signers,
    EXTRA_ENV: [`RECOVERY_PUBLIC_KEYS=${setup.keys.recovery.pub}`, ...HSM_ENV, ...COMMAND_ENV].join(' '),
  });
  const extraDisplay = (signers) =>
    `SIGNERS=${signers} EXTRA_ENV="RECOVERY_PUBLIC_KEYS=$(cat ${lab.REL_KEYS}/${lab.KEYS.recovery}.pub) ${[...HSM_ENV, ...COMMAND_ENV].join(' ')}" ./scripts/softhsm-init.sh enable`;

  try {
    await test.step('Terminal+Mobil: bu test için derlenen uygulama kurulur; telefon geçici test sunucusunun birincil anahtarıyla Hazır', async () => {
      setup = await lab.setup(device, testInfo);
      app.launchFresh();
      const ready = await app.waitReady();
      await app.snap('bu test için derlenen uygulama: birincil anahtarla Hazır');
      expect(SampleApp.signingOf(ready).signedBy).toEqual([setup.primary.keyId.slice(0, 12)]);
      names = { [setup.primary.keyId]: 'sunucunun birincil anahtarı', [setup.keys.recovery.keyId]: lab.KEYS.recovery };
    });

    await test.step('Terminal: SoftHSM token\'ı hazırlanır; "KMS" hazırlanır — P-384 anahtar ve ham r||s döndüren sign.sh', async () => {
      await lab.op(testInfo, 'softhsm-init.sh init', { display: './scripts/softhsm-init.sh init', file: './scripts/softhsm-init.sh', args: ['init'] });
      createdKms = true;
      await lab.op(testInfo, 'KMS anahtarı, P-384 (container içinde üretilir; private key bu sayfaya girmez)', {
        display: `docker compose exec -T pinvault-host sh -c '${KEYGEN}'`,
        file: 'docker',
        args: ['compose', 'exec', '-T', 'pinvault-host', 'sh', '-c', KEYGEN],
      });
      await lab.op(testInfo, `İmzalayan komut: ${KMS_DIR}/sign.sh`, {
        display: `docker compose exec -T pinvault-host sh -c 'cat > ${KMS_DIR}/sign.sh && chmod 755 ${KMS_DIR}/sign.sh' < sign.sh`,
        file: 'docker',
        args: ['compose', 'exec', '-T', 'pinvault-host', 'sh', '-c', `cat > ${KMS_DIR}/sign.sh && chmod 755 ${KMS_DIR}/sign.sh && ls -l ${KMS_DIR}/sign.sh`],
        input: SIGN_SH,
        note: `sign.sh:\n${SIGN_SH}`,
      });
      const pem = fs.readFileSync(path.join(fresh.DIR, 'data/kms384/pub.pem'), 'utf8');
      const pub = pem.split('\n').filter((l) => l && !l.startsWith('-----')).join('');
      kms = { pub, keyId: offlineKeys.keyIdOf(pub) };
      names[kms.keyId] = 'KMS P-384 (command)';
      expect(pem).toContain('BEGIN PUBLIC KEY');
    });

    await test.step('Sunucu: üç imzalayıcı açılır (local, pkcs11, command) — HSM anahtarı token içinde P-384 üretilir; durum ucu türü ve özeti gösterir', async () => {
      await lab.op(testInfo, 'softhsm-init.sh enable (yerel + HSM P-384 + KMS P-384)', {
        display: extraDisplay('local,pkcs11,command'),
        file: './scripts/softhsm-init.sh',
        args: ['enable'],
        env: extraEnv('local,pkcs11,command'),
      });
      await lab.waitConfigApi();
      const status = await lab.signingStatus();
      hsm = status.signers.find((s) => s.type === 'pkcs11');
      if (hsm) names[hsm.keyId] = 'HSM P-384 (pkcs11)';
      await attachText(
        testInfo,
        'GET /api/v1/signing/status → imzalayıcılar (tür / özet)',
        status.signers.map((s) => `${s.name.padEnd(10)} ${s.type.padEnd(8)} ${s.keyClass} / ${s.digest}  ${s.keyId}`).join('\n'),
      );
      expect(status.signers.map((s) => s.type)).toEqual(['local', 'pkcs11', 'command']);
      expect(status.signers.map((s) => s.keyClass)).toEqual(['ec-p256', 'ec-p384', 'ec-p384']);
      expect(status.signers.map((s) => s.digest)).toEqual(['sha256', 'sha256', 'sha384']);
      expect(status.signers[2].keyId).toBe(kms.keyId);
    });

    await test.step('Terminal: softhsm-init.sh show — HSM\'deki P-384 anahtar dışarı çıkarılamaz', async () => {
      const shown = await lab.op(testInfo, 'softhsm-init.sh show (pkcs11-tool --list-objects)', {
        display: './scripts/softhsm-init.sh show',
        file: './scripts/softhsm-init.sh',
        args: ['show'],
      });
      expect(shown).toContain(HSM_LABEL);
      expect(shown).toMatch(/never extractable/);
    });

    let N;
    await test.step('Terminal: set vN = {birincil, HSM P-384, KMS P-384} kurtarma anahtarıyla imzalanıp yüklenir; ardından yalnız HSM ve KMS imzalar', async () => {
      N = await lab.nextKeySetVersion();
      const file = lab.labFile(`keyset-p384-v${N}.json`);
      await lab.op(testInfo, `signing-keys.sh keyset: v${N} = sunucunun imzalayıcıları`, {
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
      await lab.op(testInfo, 'softhsm-init.sh enable (yalnız HSM + KMS)', {
        display: extraDisplay('pkcs11,command'),
        file: './scripts/softhsm-init.sh',
        args: ['enable'],
        env: extraEnv('pkcs11,command'),
      });
      await lab.waitConfigApi();
      const status = await lab.signingStatus();
      expect(status.signers.map((s) => s.keyId)).toEqual([hsm.keyId, kms.keyId]);
      expect(status.keySet.version).toBe(N);
    });

    await test.step('Mobil: config yenile → iki P-384 imzası da doğrulandı (HSM: SHA-256, KMS: SHA-384), set vN uygulandı', async () => {
      const before = callsLog().length;
      const status = await app.refreshConfig();
      await app.snap('config HSM ve KMS P-384 anahtarlarıyla imzalı: ikisi de doğrulandı');
      const sig = SampleApp.signingOf(status);
      const log = callsLog();
      await attachText(
        testInfo,
        'Telefon: config yenile + KMS çağrı günlüğü',
        [
          status.split('\n').filter((l) => /Config|İmza|imzalayan/.test(l)).join('\n'),
          '',
          `HSM: ${hsm.keyId}`,
          `KMS: ${kms.keyId}`,
          '',
          `calls.log (${before} → ${log.length} satır), son satırlar:`,
          ...log.slice(-3),
        ].join('\n'),
      );
      expect(status).toMatch(/Config güncel|Yeni config uygulandı/);
      expect(sig.keySetVersion).toBe(N);
      expect(new Set(sig.signedBy)).toEqual(new Set([hsm.keyId.slice(0, 12), kms.keyId.slice(0, 12)]));
      expect(log.length).toBeGreaterThan(before);
      expect(log.slice(-1)[0]).toMatch(/\(48 bayt\) imza=r\|\|s \(96 bayt\)/);
    });
  } finally {
    await test.step('Sunucu+Terminal: ortam sıfırlanır, data/kms384 silinir; telefona ana host için derlenen APK geri kurulur', async () => {
      const lines = ['$ ./scripts/env-override.sh reset', await lab.resetEnv({ force: true })];
      if (createdKms) {
        try {
          inContainer(`rm -rf ${KMS_DIR}`);
        } catch {
          /* container yanıt vermiyorsa dosyalar Mac tarafından silinir */
        }
        fs.rmSync(path.join(fresh.DIR, 'data/kms384'), { recursive: true, force: true });
      }
      await attachText(testInfo, 'Geri dönüş: geçici test sunucusu', lines.join('\n'));
      await lab.restoreMain(device, app, testInfo);
    });
  }
});
