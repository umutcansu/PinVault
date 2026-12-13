// U06 — Anahtar seti yükleme kuralları (güvenlik incelemesi 2026-12-10).
//
// Sunucu bir anahtar setini telefonlara iletmeden önce onu telefonların okuyacağı
// gibi okumalı; okuyamadığı ya da telefonların reddedeceği bir seti yayınlarsa bütün
// telefonlar seti ve onu taşıyan her config'i reddeder. İncelemede bulunan açıklar:
//   - "requiredSignatures": 2.0 → sunucu 1 okuyordu, Android 2, iOS reddediyordu;
//     "version": "5" (tırnaklı) → iOS reddediyordu. Artık yükleme reddediliyor.
//   - 16'dan fazla imza isteyen set: telefonlar ilk 16 imzaya baktığı için hiçbir
//     config doğrulanamazdı. Reddediliyor.
//   - Aynı sürümün eşzamanlı iki yüklemesi ikisi de "başarılı" alabiliyordu. Biri.
//   - Uygulamanın kendi imza eşiği (APP_REQUIRED_SIGNATURES) varsayılan kuşakta
//     hesaba katılmıyordu: tek imzalayıcıyı listeleyen set geçiyordu. Reddediliyor.
//   - Bir kurtarma anahtarı aynı zamanda imzalayıcının anahtarıysa telefonlar onu
//     kurtarma anahtarı saymaz: sunucu bu ayarla AÇILMIYOR ve sebebini yazıyor.
//
// Geçici test sunucusunda, telefonsuz koşar; sonunda ortam .env'e döner. Reddedilen
// yüklemeler hiçbir şey saklamaz; eşzamanlı yüklemeden biri saklanır (setler yalnız
// eklenir), sonrakiler daha yüksek sürüm kullanır.
const crypto = require('crypto');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const lab = require('../lib/signingLab');
const offlineKeys = require('../lib/offlineKeys');

function wire(payloadText, recovery) {
  return { payload: payloadText, signatures: [{ keyId: recovery.keyId, signature: offlineKeys.sign(recovery, payloadText) }] };
}

async function upload(testInfo, title, payloadText, recovery) {
  const r = await fresh.api('/api/v1/signing-keyset', { method: 'PUT', body: wire(payloadText, recovery) });
  await attachText(testInfo, title, [`PUT /api/v1/signing-keyset`, `payload: ${payloadText.length > 400 ? `${payloadText.slice(0, 400)}…` : payloadText}`, '', `HTTP ${r.status}`, r.text].join('\n'));
  return r;
}

const ecPub = () => crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

test('Sunucu+Terminal: anahtar seti yükleme kuralları — tırnaklı / ondalıklı sayı, 16\'dan fazla imza, eşzamanlı yükleme, uygulamanın imza eşiği; kurtarma anahtarı imzalayıcıysa sunucu açılmıyor', async ({}, testInfo) => {
  test.setTimeout(30 * 60 * 1000);
  await fresh.ensure();
  const recovery = lab.ensureKey(lab.KEYS.recovery);
  const recoveryEnv = { RECOVERY_PUBLIC_KEYS: recovery.pub };
  const display = (extra = '') => `./scripts/env-override.sh set RECOVERY_PUBLIC_KEYS=$(cat ${lab.REL_KEYS}/${lab.KEYS.recovery}.pub)${extra}`;

  try {
    let N;
    let serverKeys;
    let scope;
    await test.step('Sunucu: kurtarma anahtarı açılır; sıradaki sürüm ve sunucunun imzalayıcıları okunur', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: RECOVERY_PUBLIC_KEYS = lab-recovery', recoveryEnv, { display: display() });
      N = await lab.nextKeySetVersion();
      serverKeys = (await lab.signingKeyInfo()).signers.map((s) => s.publicKey);
      scope = (await lab.configApiScope()).split(',');
    });

    const body = (fields) => JSON.stringify({ type: 'pinvault-signing-keys', ...fields, keys: fields.keys || serverKeys, configApiIds: scope });

    await test.step('Terminal: "requiredSignatures": 2.0 ve tırnaklı "version" reddedilir (Android ve iOS farklı okurdu); hiçbir şey saklanmaz', async () => {
      const decimal = await upload(testInfo, 'requiredSignatures 2.0', body({ version: N }).replace('"configApiIds"', '"requiredSignatures":2.0,"configApiIds"'), recovery);
      expect(decimal.status).toBe(422);
      // 2026-12-13: the shared signed-JSON rule words it 'requiredSignatures: must be a whole number or null'.
      expect(decimal.text).toMatch(/requiredSignatures:? must be a whole number/);
      const quoted = await upload(testInfo, 'version tırnaklı', body({ version: String(N) }), recovery);
      expect(quoted.status).toBe(422);
      expect(quoted.text).toMatch(/version:? must be a whole number/);
      expect((await lab.signingStatus()).keySet.version).toBe(N - 1);
    });

    await test.step('Terminal: 17 imza isteyen set reddedilir — telefonlar ilk 16 imzaya bakar', async () => {
      const keys = [...serverKeys, ...Array.from({ length: 17 - serverKeys.length }, ecPub)];
      const r = await upload(testInfo, 'requiredSignatures 17 (17 anahtar)', body({ version: N, keys, requiredSignatures: 17 }), recovery);
      expect(r.status).toBe(422);
      expect(r.text).toContain('at most 16');
    });

    await test.step('Terminal: aynı sürümün iki farklı seti aynı anda yüklenir → yalnız biri kabul edilir, saklanan o', async () => {
      const a = body({ version: N });
      const b = body({ version: N, keys: [...serverKeys, ecPub()] });
      const [ra, rb] = await Promise.all([
        fresh.api('/api/v1/signing-keyset', { method: 'PUT', body: wire(a, recovery) }),
        fresh.api('/api/v1/signing-keyset', { method: 'PUT', body: wire(b, recovery) }),
      ]);
      await attachText(testInfo, `İki eşzamanlı yükleme, sürüm ${N}`, [`A: HTTP ${ra.status} ${ra.text}`, `B: HTTP ${rb.status} ${rb.text}`].join('\n\n'));
      const accepted = [ra, rb].filter((r) => r.status === 200);
      expect(accepted.length).toBe(1);
      // The loser either lost the race into the database (409, "stored by another upload just now")
      // or arrived after the winner was stored (422, "not above the current set's version"):
      // which one depends on timing. Never a second 200.
      const loser = [ra, rb].find((r) => r.status !== 200);
      expect([409, 422]).toContain(loser.status);
      expect(loser.text).toMatch(/stored by another upload just now|is not above the current set's version/);
      const status = await lab.signingStatus();
      expect(status.keySet.version).toBe(N);
      const storedKeys = status.keySet.keyIds.length;
      expect(storedKeys).toBe(ra.status === 200 ? serverKeys.length : serverKeys.length + 1);
    });

    await test.step('Sunucu+Terminal: APP_REQUIRED_SIGNATURES=2 — tek imzalayıcıyı listeleyen set reddedilir (bu uygulamalar her config için iki imza ister)', async () => {
      await lab.setEnv(testInfo, 'env-override.sh: + APP_REQUIRED_SIGNATURES=2', { ...recoveryEnv, APP_REQUIRED_SIGNATURES: '2' }, { display: display(' APP_REQUIRED_SIGNATURES=2') });
      const r = await upload(testInfo, `Set v${N + 1}: sunucunun tek imzalayıcısı + başka bir anahtar`, body({ version: N + 1, keys: [serverKeys[0], ecPub()] }), recovery);
      expect(r.status).toBe(409);
      expect(r.text).toContain("only 1 of this server's signers");
    });

    await test.step('Sunucu: kurtarma anahtarı sunucunun imza anahtarıyla aynı → sunucu açılmaz, günlük sebebini yazar; ortam geri alınınca açılır', async () => {
      const since = new Date().toISOString();
      let failed = false;
      try {
        lab.run('./scripts/env-override.sh', ['set', `RECOVERY_PUBLIC_KEYS=${serverKeys[0]}`]);
      } catch {
        failed = true;
      }
      const logs = fresh.compose(['logs', '--no-color', '--since', since, 'pinvault-host']);
      const line = logs.split('\n').find((l) => /is also the key of signer/.test(l)) || '';
      await attachText(testInfo, 'env-override.sh set RECOVERY_PUBLIC_KEYS=<sunucunun imza anahtarı> → açılış günlüğü', [
        `$ ./scripts/env-override.sh set RECOVERY_PUBLIC_KEYS=<sunucunun birincil anahtarı>`,
        `(sağlık beklemesi ${failed ? 'zaman aşımına uğradı: sunucu açılmadı' : 'geçti'})`,
        '',
        line || '(satır yok)',
      ].join('\n'));
      expect(failed).toBe(true);
      expect(line).toContain('is also the key of signer');
      expect(await fresh.isHealthy()).toBe(false);
    });
  } finally {
    await lab.resetEnv({ force: true }).catch((e) => console.warn(`[U06] ortam sıfırlanamadı: ${e.message}`));
  }
});
