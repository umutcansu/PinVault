// X05 — Çift platform / çift cihaz ortak canlı sunucu etkileşimi.
//
// Aynı canlı sunucuda iki ayrı platformdan iki cihaz eşzamanlı çalışır:
//   • Cihaz 1: gerçek Android/iOS emülatöründeki sample-client.
//   • Cihaz 2: Node crypto + OpenSSL ile karşı platformu taklit eden gerçek
//     kriptografik eş (Android koşusunda iOS `RSA-OAEP-SHA256-MGF1-SHA256`,
//     iOS koşusunda Android `RSA-OAEP-SHA256`), kendi EC P-256 CSR mTLS kaydı
//     ve kendi 2048-bit RSA E2E anahtarıyla.
//
// İki cihaz aynı Config API'yi ve aynı `end_to_end` vault dosyasını eşzamanlı
// paylaşır; Node Cihaz 2'nin kendi OAEP MGF1 varyantıyla şifreli zarfı
// çözdüğünü doğrular, telefon ise aynı dosyayı arayüzden indirip açar.
// Dashboard iki cihazı çakışmasız gösterir; Cihaz 2 iptal edilince Cihaz 1'in
// etkin mTLS / Config API / Vault oturumu hiç aksamadan sürer.
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, expect, TARGET_HOST } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const { SampleApp } = require('../lib/sampleApp');
const hostApi = require('../lib/hostApi');
const secureVault = require('../lib/secureVault');
const env = require('../lib/env');

const VAULT_KEY = env.VAULT_KEYS.flags;

function httpsJsonRequest({ port, pathname, method = 'GET', headers = {}, body, certFile, keyFile }) {
  const expectedPins = hostApi.hostPins();
  const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: 'localhost',
        port,
        path: pathname,
        method,
        rejectUnauthorized: false,
        agent: false,
        headers: {
          ...headers,
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}),
        },
        ...(certFile ? { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) } : {}),
      },
      (res) => {
        const pin = hostApi.spkiPin(res.socket.getPeerCertificate().raw);
        if (!expectedPins.includes(pin)) {
          res.destroy();
          reject(new Error(`Host pin'i tutmadı: ${pin}`));
          return;
        }
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json;
          try {
            json = JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function decryptEndToEndEnvelope(envelope, privateKeyPem, algorithm, workDir) {
  const wrappedLen = envelope.readUInt32BE(0);
  const wrappedKey = envelope.subarray(4, 4 + wrappedLen);
  const iv = envelope.subarray(4 + wrappedLen, 4 + wrappedLen + 12);
  const encWithTag = envelope.subarray(4 + wrappedLen + 12);
  const tag = encWithTag.subarray(encWithTag.length - 16);
  const ciphertext = encWithTag.subarray(0, encWithTag.length - 16);

  let aesKey;
  if (algorithm === 'RSA-OAEP-SHA256-MGF1-SHA256') {
    aesKey = crypto.privateDecrypt(
      { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      wrappedKey,
    );
  } else {
    // RSA-OAEP-SHA256 (Android): SHA-256 OAEP + MGF1-SHA1
    const privFile = path.join(workDir, 'peer-rsa-priv.pem');
    const wrappedFile = path.join(workDir, 'wrapped-key.bin');
    fs.writeFileSync(privFile, privateKeyPem, { mode: 0o600 });
    fs.writeFileSync(wrappedFile, wrappedKey);
    aesKey = execFileSync('openssl', [
      'pkeyutl', '-decrypt', '-inkey', privFile, '-in', wrappedFile,
      '-pkeyopt', 'rsa_padding_mode:oaep', '-pkeyopt', 'rsa_oaep_md:sha256', '-pkeyopt', 'rsa_mgf1_md:sha1',
    ]);
  }

  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

test('X05 — Çift platform ortak canlı sunucu: gerçek cihaz + karşı platform eş cihazı aynı Config API ve end_to_end vault dosyasını paylaşır; eş iptali cihazı bozmaz', async ({
  app,
  device,
  dashboard,
  run,
}, testInfo) => {
  test.setTimeout(15 * 60 * 1000);
  const stamp = Date.now();
  const sv1 = { clientId: `x05-phone-${stamp}` };
  const peerClientId = `x05-peer-${stamp}`;
  const peerDeviceId = `x05peeruid${stamp}`;
  const phoneAlg = device.platform === 'ios' ? 'RSA-OAEP-SHA256-MGF1-SHA256' : 'RSA-OAEP-SHA256';
  const peerAlg = device.platform === 'ios' ? 'RSA-OAEP-SHA256' : 'RSA-OAEP-SHA256-MGF1-SHA256';
  const peerMfg = device.platform === 'ios' ? 'Google' : 'Apple';
  const peerModel = device.platform === 'ios' ? `SimAndroid-${stamp % 10000}` : `SimiOS-${stamp % 10000}`;
  const secretText = `x05-ortak-gizli-${stamp}`;
  const workDir = path.join(env.LOCAL_DIR, `x05-${stamp}`);
  const peerKeyPath = path.join(workDir, 'peer-ec-key.pem');
  const peerCsrPath = path.join(workDir, 'peer-ec.csr.der');
  const peerCertPath = path.join(workDir, 'peer-ec-cert.pem');

  let phoneDeviceId;
  let configVersion;
  let vaultVersion;
  let peerRsa;

  fs.mkdirSync(workDir, { recursive: true });

  try {
    await test.step('Cihaz 1 (telefon): mTLS kaydı ve E2E anahtar kaydı tamamlanır', async () => {
      await secureVault.prepare({ app, device, dashboard }, sv1, { screenLock: false });
      await app.openVault();
      phoneDeviceId = app.deviceId();
      await app.backToMain();

      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');
      const liveCfg = await hostApi.getConfig();
      configVersion = liveCfg.pins.find((p) => p.hostname === TARGET_HOST)?.version;
      expect(configVersion).toBeGreaterThan(0);

      const keysRes = await hostApi.api(`/api/v1/config-apis/${env.VAULT_API}/vault/devices/${encodeURIComponent(phoneDeviceId)}/keys`);
      expect(keysRes.status).toBe(200);
      expect(keysRes.json.e2e.algorithm).toBe(phoneAlg);
    });

    await test.step('Cihaz 2 (karşı platform eş): EC CSR mTLS kaydı + karşı OAEP algoritmalı 2048-bit RSA E2E anahtarı', async () => {
      peerRsa = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });

      execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', peerKeyPath]);
      execFileSync('openssl', [
        'req', '-new', '-key', peerKeyPath,
        '-subj', `/CN=PinVault Client: ${peerClientId}`,
        '-outform', 'DER', '-out', peerCsrPath,
      ]);
      const csrB64 = fs.readFileSync(peerCsrPath).toString('base64');

      const peerEnrollToken = await dashboard.generateEnrollmentToken(env.MTLS_API, peerClientId, {
        deviceUid: peerDeviceId,
      });
      const enrollRes = await httpsJsonRequest({
        port: env.CONFIG_API_PORT,
        pathname: '/api/v1/client-certs/enroll',
        method: 'POST',
        headers: { 'X-PinVault-Features': 'p12password,csr' },
        body: {
          token: peerEnrollToken,
          deviceId: peerDeviceId,
          deviceUid: peerDeviceId,
          deviceAlias: peerModel,
          csr: csrB64,
        },
      });
      expect(enrollRes.status, enrollRes.text).toBe(200);
      expect(Array.isArray(enrollRes.json.chain) && enrollRes.json.chain.length > 0).toBe(true);
      fs.writeFileSync(peerCertPath, enrollRes.json.chain.join('\n'), { mode: 0o600 });

      const regTls = await httpsJsonRequest({
        port: env.CONFIG_API_PORT,
        pathname: `/api/v1/vault/devices/${encodeURIComponent(peerDeviceId)}/public-key`,
        method: 'POST',
        body: { publicKeyPem: peerRsa.publicKey, algorithm: peerAlg, purpose: 'e2e' },
      });
      expect(regTls.status, regTls.text).toBe(200);

      // mTLS dinleyicisinin yeni istemci sertifikasını kabul etmesi için kısa yoklama.
      await expect
        .poll(
          async () => {
            try {
              const r = await httpsJsonRequest({
                port: env.MTLS_API_PORT,
                pathname: '/api/v1/certificate-config?currentVersion=0',
                certFile: peerCertPath,
                keyFile: peerKeyPath,
              });
              return r.status;
            } catch {
              return 0;
            }
          },
          { timeout: 30_000, intervals: [500, 1000, 1500] },
        )
        .toBe(200);

      const regMtls = await httpsJsonRequest({
        port: env.MTLS_API_PORT,
        pathname: `/api/v1/vault/devices/${encodeURIComponent(peerDeviceId)}/public-key`,
        method: 'POST',
        certFile: peerCertPath,
        keyFile: peerKeyPath,
        body: { publicKeyPem: peerRsa.publicKey, algorithm: peerAlg, purpose: 'e2e' },
      });
      expect(regMtls.status, regMtls.text).toBe(200);

      const peerKeysRes = await hostApi.api(`/api/v1/config-apis/${env.VAULT_API}/vault/devices/${encodeURIComponent(peerDeviceId)}/keys`);
      expect(peerKeysRes.status).toBe(200);
      expect(peerKeysRes.json.e2e.algorithm).toBe(peerAlg);
    });

    await test.step('Eşzamanlı paylaşım: aynı end_to_end dosya telefonda arayüzden, Cihaz 2\'de Node ile çözülür', async () => {
      vaultVersion = await dashboard.uploadVaultText(env.VAULT_API, VAULT_KEY, secretText, {
        policy: 'public',
        encryption: 'end_to_end',
      });

      await app.openVault();
      const [phoneFetch, peerDownload] = await Promise.all([
        app.fetchVault(VAULT_KEY),
        hostApi.rawVaultDownload(VAULT_KEY, peerDeviceId),
      ]);

      expect(phoneFetch).toContain(`${VAULT_KEY} v${vaultVersion} indirildi`);
      expect(phoneFetch).toContain(secretText);
      await app.snap(`Cihaz 1 (${phoneAlg}): end_to_end dosya çözüldü`);
      await app.backToMain();

      expect(peerDownload.status).toBe(200);
      expect(peerDownload.headers['x-vault-encryption']).toBe('end_to_end');
      expect(peerDownload.body.includes(Buffer.from(secretText, 'utf8'))).toBe(false);
      const decryptedByPeer = decryptEndToEndEnvelope(peerDownload.body, peerRsa.privateKey, peerAlg, workDir);
      expect(decryptedByPeer).toBe(secretText);

      // Cihaz 2 bağlantı ve vault raporlarını sunucuya bildirir (dashboard kartları iki cihazı birlikte göstersin).
      const connRep = await httpsJsonRequest({
        port: env.CONFIG_API_PORT,
        pathname: '/api/v1/connection-history/client-report',
        method: 'POST',
        body: {
          hostname: TARGET_HOST,
          status: 'healthy',
          deviceManufacturer: peerMfg,
          deviceModel: peerModel,
          pinVersion: configVersion,
          pinMatched: true,
        },
      });
      expect(connRep.status, connRep.text).toBe(200);

      const vaultRep = await httpsJsonRequest({
        port: env.CONFIG_API_PORT,
        pathname: '/api/v1/vault/report',
        method: 'POST',
        body: {
          key: VAULT_KEY,
          version: vaultVersion,
          status: 'downloaded',
          authMethod: 'public',
          deviceId: peerDeviceId,
          deviceManufacturer: peerMfg,
          deviceModel: peerModel,
        },
      });
      expect(vaultRep.status, vaultRep.text).toBe(200);

      await attachText(
        testInfo,
        'Çift platform zarf doğrulaması',
        [
          `Cihaz 1 (${device.platform}): ${phoneDeviceId}, alg=${phoneAlg}`,
          `Cihaz 2 (simüle eş): ${peerDeviceId}, alg=${peerAlg}`,
          `Ortak dosya: ${VAULT_KEY} v${vaultVersion} (end_to_end)`,
          `Cihaz 2 çözülen içerik: ${decryptedByPeer}`,
        ].join('\n'),
      );
    });

    await test.step('Web: Dashboard her iki cihazı çakışmasız listeler (mTLS sertifikaları, Bağlı Cihazlar, Vault Dağıtım)', async () => {
      await dashboard.openHostIn(env.VAULT_API, TARGET_HOST);
      await dashboard.expectClientRow(run.model, { version: configVersion, status: 'healthy' });
      await dashboard.expectClientRow(peerModel, { version: configVersion, status: 'healthy' });
      await dashboard.snapCard('#client-devices-card', 'Bağlı Cihazlar: iki platform çakışmasız');

      await dashboard.expectClientCert(env.MTLS_API, sv1.clientId, { revoked: false });
      await dashboard.expectClientCert(env.MTLS_API, peerClientId, { revoked: false });
      await dashboard.snapClientCertTable('mTLS istemci sertifikaları: iki cihaz etkin');

      await dashboard.expectDistribution(env.VAULT_API, {
        key: VAULT_KEY,
        deviceModel: run.model,
        status: 'downloaded',
        version: vaultVersion,
      });
      await dashboard.expectDistribution(env.VAULT_API, {
        key: VAULT_KEY,
        deviceModel: peerModel,
        status: 'downloaded',
        version: vaultVersion,
      });
      await dashboard.snap('Vault dağıtım geçmişi: iki platform');
    });

    await test.step('Web → Cihaz 2 iptal edilir: Cihaz 2 reddedilir, Cihaz 1\'in mTLS / Config / Vault oturumu kesintisiz sürer', async () => {
      await dashboard.revokeClientCert(env.MTLS_API, peerClientId);
      await dashboard.expectClientCert(env.MTLS_API, peerClientId, { revoked: true });

      await expect
        .poll(
          async () => {
            try {
              const r = await httpsJsonRequest({
                port: env.MTLS_API_PORT,
                pathname: '/api/v1/certificate-config?currentVersion=0',
                certFile: peerCertPath,
                keyFile: peerKeyPath,
              });
              return `${r.status}:${r.text}`;
            } catch (e) {
              return `err:${e.message}`;
            }
          },
          { timeout: 30_000, intervals: [500, 1000, 1500] },
        )
        .toMatch(/^403:.*reenroll_required/);

      // Cihaz 1'in mTLS, Config API ve Vault oturumları etkilenmeden devam eder.
      await app.openMtls();
      expect(await app.expectMtls(true)).toContain('HTTP 200');
      await app.backToMain();

      expect(await app.refreshConfig()).toContain('Config güncel');
      expect(await app.testLibraryClient()).toContain('Pinned bağlantı başarılı');

      await app.openVault();
      await app.vaultClear(VAULT_KEY);
      const stillWorks = await app.fetchVault(VAULT_KEY);
      expect(stillWorks).toContain(`${VAULT_KEY} v${vaultVersion} indirildi`);
      expect(stillWorks).toContain(secretText);
      await app.snap('Cihaz 2 iptal edildi, Cihaz 1 kesintisiz çalışıyor');
      await app.backToMain();
    });
  } finally {
    await hostApi.deleteVaultFile(env.VAULT_API, VAULT_KEY).catch(() => {});
    await hostApi.retireClientIdentity(peerClientId).catch(() => {});
    await hostApi.forgetDeviceKeys(peerDeviceId, [env.VAULT_API, env.MTLS_API]).catch(() => {});
    fs.rmSync(workDir, { recursive: true, force: true });
    await secureVault.cleanup({ device }, sv1);
  }
});
