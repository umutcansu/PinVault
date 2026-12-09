// U02: yayınlanmış kütüphane, P-384 imza anahtarını kabul ediyor mu?
//
// Sunucu bugün yalnız P-256 imza anahtarı üretiyor, ama anahtar dosyasını
// yüklerken eğriye bakmıyor ve her eğride SHA256withECDSA ile imzalıyor.
// Kütüphaneler de imzayı SHA256withECDSA ile doğruluyor (Android eğriye
// bakmıyor; iOS P-256 / P-384 / P-521'i tanıyor). Bu senaryo iddiayı cihazda
// sınıyor: imza anahtarı P-384 olan bir sunucudan gelen config'i, sonraki bir
// config güncellemesini ve imzalı bir vault dosyasını uygulama kabul ediyor
// mu; yanlış bir P-384 anahtarıyla derlenmiş uygulama reddediyor mu.
//
// "Yayınlanmış kütüphane": bu çalışma kopyasının kütüphanesi v2.16.0
// etiketiyle aynıysa uygulama buradan derlenir. Değilse (Android) uygulama
// etiketten derlenir: etiketteki örnek uygulama + Maven Central'daki o sürüm
// (lib/oldRelease.js; sürüm etiketin kök gradle.properties'indeki VERSION_NAME).
// Eski sürüm yenisinin üzerine kurulamadığından her kurulumdan önce uygulama
// kaldırılır. iOS'ta etiketten derleme yok: kütüphane farklıysa senaryo atlanır.
//
// Geçici test sunucusunda çalışır. Sunucunun imza anahtarı dosyası senaryo
// boyunca P-384 bir anahtarla değiştirilir ve sonunda eski haline döner;
// uygulama ana host değerleriyle yeniden derlenip kurulur (finally).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, expect } = require('../lib/fixtures');
const { attachText, redact } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const clientBuild = require('../lib/clientBuild');
const oldRelease = require('../lib/oldRelease');
const fresh = require('../lib/freshHost');
const hostApi = require('../lib/hostApi');
const env = require('../lib/env');

const RELEASE_TAG = process.env.E2E_U02_RELEASE_TAG || 'v2.16.0';
const LIBRARY_PATHS = ['pinvault', 'pinvault-ios', 'Package.swift'];
const FRESH_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-u02.properties');
const WRONG_PROPS = path.join(env.LOCAL_DIR, 'host-fresh-u02-yanlis-anahtar.properties');
const KEY_FILE = path.join(fresh.DIR, 'data/signing-key.pem');
const EXTRA_HOST = 'u02-p384.sample';
const VAULT_KEY = env.VAULT_KEYS.flags;
const GIT = fs.existsSync('/Library/Developer/CommandLineTools/usr/bin/git')
  ? '/Library/Developer/CommandLineTools/usr/bin/git'
  : 'git';

/** Kütüphane kaynağı [RELEASE_TAG] ile aynı mı? Değilse farkın özeti. */
function libraryDrift() {
  const root = path.resolve(env.ROOT, '..');
  try {
    return execFileSync(GIT, ['diff', '--stat', RELEASE_TAG, 'HEAD', '--', ...LIBRARY_PATHS], { cwd: root, encoding: 'utf8' }).trim();
  } catch (e) {
    return `git diff çalışmadı: ${e.message}`;
  }
}

/** Yeni bir P-384 anahtar çifti, sunucunun dosya biçiminde ("<PKCS#8>\n<SPKI>", Base64). */
function newP384Key() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const priv = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const pub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  return { file: `${priv}\n${pub}\n`, publicKey: pub };
}

function curveOf(spkiBase64) {
  return crypto.createPublicKey({ key: Buffer.from(spkiBase64, 'base64'), format: 'der', type: 'spki' }).asymmetricKeyDetails.namedCurve;
}

/** Anahtar dosyasını değiştirir: sunucu durur, dosya yazılır, sunucu yeniden açılır (düz dosyayı kendisi şifreler). */
async function swapKeyFile(content) {
  fresh.compose(['stop']);
  fs.writeFileSync(KEY_FILE, content, { mode: 0o600 });
  fresh.compose(['up', '-d']);
  await fresh.waitHealthy();
}

function propLine(props, key) {
  return (props.split('\n').find((l) => l.startsWith(`${key}=`)) || '').slice(key.length + 1).trim();
}

test('Web+Mobil: imza anahtarı P-384 olan sunucunun config\'ini, güncellemesini ve vault dosyasını yayınlanmış kütüphane kabul ediyor; yanlış anahtarla derlenen uygulama reddediyor', async ({
  device,
  browser,
}, testInfo) => {
  const drift = libraryDrift();
  const fromTag = drift !== '';
  test.skip(fromTag && env.PLATFORM === 'ios', `Kütüphane ${RELEASE_TAG} ile aynı değil ve iOS'ta etiketten derleme yok:\n${drift}`);
  /** Uygulamayı [propsFile] ile kurar: kütüphane etiketle aynıysa buradan, değilse etiketten. */
  const install = async (propsFile, label) => {
    if (!fromTag) return clientBuild.buildAndInstall(device, propsFile);
    const old = oldRelease.buildApk(propsFile, { ref: RELEASE_TAG, libraryFromRoot: true });
    device.uninstallApp();
    const out = device.installApp(old.file);
    await attachText(
      testInfo,
      `${label}: sample-client ${old.ref} (${old.commit}) + PinVault ${old.version} (Maven Central)`,
      [
        `Kütüphane bu çalışma kopyasında ${RELEASE_TAG}'den farklı:`,
        drift,
        '',
        `$ ./gradlew assembleDebug -Ppinvault.localPath= -Ppinvault.version=${old.version} -PsampleHostProps=${path.basename(propsFile)}`,
        old.built ? old.log.trim().split('\n').slice(-2).join('\n') : '(daha önce derlenmişti)',
        old.dependency,
        '',
        `$ adb uninstall ${env.APP_ID}; adb install -r -t ${path.basename(old.file)}`,
        String(out).trim(),
      ].join('\n'),
    );
    expect(old.dependency).toContain(`io.github.umutcansu:pinvault:${old.version}`);
    return out;
  };
  test.setTimeout(40 * 60 * 1000);
  await fresh.ensure();

  const app = new SampleApp(device, testInfo);
  const dashboard = await fresh.openDashboard(browser, testInfo);
  const originalKeyFile = fs.readFileSync(KEY_FILE, 'utf8');
  const key = newP384Key();
  const otherKey = newP384Key();
  let props;

  try {
    await test.step('Sunucu: imza anahtarı dosyası P-384 bir anahtarla değiştirilir; sunucu onunla imzalamaya başlar', async () => {
      await swapKeyFile(key.file);
      const served = ((await fresh.api('/api/v1/signing-key', { withKey: false })).json || {}).publicKey;
      expect(served, 'sunucunun verdiği public key').toBe(key.publicKey);
      expect(curveOf(served)).toBe('secp384r1');

      const signed = (await fresh.api('/api/v1/certificate-config', { withKey: false })).json;
      const publicKey = crypto.createPublicKey({ key: Buffer.from(served, 'base64'), format: 'der', type: 'spki' });
      const signature = Buffer.from(signed.signature, 'base64');
      const payload = Buffer.from(signed.payload, 'utf8');
      const sha256 = crypto.verify('sha256', payload, { key: publicKey, dsaEncoding: 'der' }, signature);
      const sha384 = crypto.verify('sha384', payload, { key: publicKey, dsaEncoding: 'der' }, signature);
      await attachText(
        testInfo,
        'Sunucunun imzası (Node ile bağımsız doğrulama)',
        [
          `public key        : ${redact(served, 24)} (${served.length} karakter)`,
          `eğri              : ${curveOf(served)}`,
          `imza uzunluğu     : ${signature.length} bayt (DER)`,
          `SHA-256 ile doğru : ${sha256}`,
          `SHA-384 ile doğru : ${sha384}`,
          '',
          'Sunucu P-384 anahtarla da SHA256withECDSA imzalıyor: sahadaki kütüphanelerin',
          'doğruladığı tek özet bu.',
        ].join('\n'),
      );
      expect(sha256, 'imza SHA-256 ile doğrulanmalı').toBe(true);
      expect(sha384, 'imza SHA-384 ile atılmış olmamalı').toBe(false);
    });

    await test.step('Terminal: uygulama bu P-384 public key ile derlenip kurulur', async () => {
      props = fresh.run('./scripts/client-config.sh', env.CLIENT_CONFIG_ARGS);
      expect(propLine(props, 'host.signingPublicKey')).toBe(key.publicKey);
      fs.writeFileSync(FRESH_PROPS, props);
      await install(FRESH_PROPS, 'P-384 anahtarla derlenen uygulama');
    });

    await test.step('Mobil: P-384 ile imzalı config kabul edilir', async () => {
      app.launchFresh();
      const status = await app.waitReady();
      await app.snap('P-384 imzalı config kabul edildi');
      await attachText(testInfo, 'Telefondaki durum kutusu', status);
      expect(status).toMatch(/Hazır — config v\d+/);
      const signing = SampleApp.signingOf(status);
      if (signing) expect(signing.signedBy.length, 'son config\'i imzalayan anahtar').toBe(1);
    });

    await test.step('Web+Mobil: yeni bir host pinlenir; telefon güncellenen config\'i de kabul eder', async () => {
      await dashboard.addHostManual('default-tls', EXTRA_HOST, [hostApi.randomPin(), hostApi.randomPin()]);
      const refreshed = await app.refreshConfig();
      await app.snap('güncellenen config kabul edildi');
      expect(refreshed).toContain('Yeni config uygulandı');
      expect(SampleApp.hostVersion(refreshed, EXTRA_HOST), `${EXTRA_HOST} telefondaki config'te`).not.toBeNull();
    });

    await test.step('Web+Mobil: vault dosyası P-384 ile imzalanır; telefon indirir ve imzayı doğrular', async () => {
      const text = `{"u02":"p384","run":"${Date.now()}"}`;
      const version = await dashboard.uploadVaultText(env.VAULT_API, VAULT_KEY, text, { policy: 'public' });
      await app.openVault();
      const status = await app.fetchVault(VAULT_KEY);
      await app.snap('vault dosyası indi, imza doğrulandı');
      expect(status).toContain(`${VAULT_KEY} v${version} indirildi`);
      expect(status).toContain('imza doğrulandı');
      expect(status).toContain(text);
      await app.backToMain();
    });

    await test.step('Terminal+Mobil: başka bir P-384 anahtarıyla derlenen uygulama aynı config\'i reddeder', async () => {
      const wrong = props
        .replace(/^host\.signingPublicKey=.*$/m, `host.signingPublicKey=${otherKey.publicKey}`)
        .replace(/^host\.signingPublicKeys=.*$/m, `host.signingPublicKeys=${otherKey.publicKey}`);
      expect(propLine(wrong, 'host.signingPublicKey')).toBe(otherKey.publicKey);
      fs.writeFileSync(WRONG_PROPS, wrong);
      await install(WRONG_PROPS, 'Başka bir P-384 anahtarla derlenen uygulama');
      app.launchFresh();
      const status = await app.waitInitFailed();
      await app.snap('yanlış P-384 anahtarı: başlatılamadı');
      await attachText(testInfo, 'Yanlış anahtarla derlenen uygulamanın durum kutusu', status);
      expect(status).toContain('PinVault başlatılamadı');
    });
  } finally {
    await swapKeyFile(originalKeyFile).catch(() => {});
    if ((await fresh.api('/api/v1/certificate-config?signed=false', { withKey: false }).catch(() => ({ json: {} }))).json?.pins?.some((p) => p.hostname === EXTRA_HOST)) {
      await dashboard.deleteHost(EXTRA_HOST).catch(() => {});
    }
    await dashboard.page.close().catch(() => {});
    if (fromTag) device.uninstallApp();
    const restore = clientBuild.buildAndInstall(device, env.PROPS_FILE);
    await attachText(testInfo, 'Ana host değerleriyle yeniden derleme ve kurulum', restore);
    app.launchFresh();
    expect(await app.waitReady()).toMatch(/Hazır — config v\d+/);
  }
});
