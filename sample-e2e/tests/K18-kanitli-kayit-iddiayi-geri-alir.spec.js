// K18 — Kanıtlı kayıt, cihaz kimliğini yalnız iddia etmiş bir kimlikten geri alır (güvenlik incelemesi 2026-12-12, F2).
//
// Kayıtta gönderilen cihaz kimliği (deviceUid) bir iddiadır: bağsız bir token'ı ya da
// paylaşılan bir kodu olan herkes başka bir telefonun kimliğini yazabilir. Bu iddia
// cihazı cihazın kendisine karşı tutuyordu: gerçek telefon, kendisine bağlanmış bir
// token'la gelse bile 409 device_already_enrolled alıyordu. Artık:
//   - cihaza bağlı token iddiayı geri alır (denetim kaydı device_claim_displaced),
//   - iddia iddiayı geri alamaz (yine 409), açık mod da alamaz,
//   - bir kimliğin P12'si yeniden üretilince kanıtladığı cihaz iptal kapsamında kalır.
//
// Geçici test sunucusunda, telefonsuz koşar (CSR'leri openssl üretir); sonunda ortam .env'e döner.
const { execFileSync } = require('child_process');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const fresh = require('../lib/freshHost');
const lab = require('../lib/signingLab');

const run = Date.now().toString(36);
const id = (name) => `k18-${name}-${run}`;

/** Yeni bir EC anahtarı üzerinde CSR, base64 DER (telefonun yaptığı gibi). */
function csr() {
  return execFileSync('sh', ['-c',
    'd=$(mktemp -d); openssl ecparam -name prime256v1 -genkey -noout -out $d/k.pem 2>/dev/null && ' +
    'openssl req -new -key $d/k.pem -subj /CN=device -outform DER -out $d/c.der 2>/dev/null && base64 < $d/c.der | tr -d "\\n"; rm -rf $d'],
  { encoding: 'utf8' }).trim();
}

async function token(clientId, deviceUid) {
  const r = await fresh.api('/api/v1/enrollment-tokens/generate', { method: 'POST', body: deviceUid ? { clientId, deviceUid } : { clientId } });
  expect(r.status, r.text).toBe(200);
  return r.json.token;
}

/** Config API'nin TLS kapısına CSR kaydı (curl -k: geçici sunucunun kendi sertifikası). */
function enroll(body) {
  const out = execFileSync('curl', ['-sk', '-w', '\nHTTP %{http_code}', '-X', 'POST',
    `https://localhost:${fresh.PORTS.https}/api/v1/client-certs/enroll`,
    '-H', 'Content-Type: application/json', '-H', 'X-PinVault-Features: p12password,csr',
    '--data', JSON.stringify(body)], { encoding: 'utf8' });
  const status = Number((out.match(/HTTP (\d+)$/) || [])[1]);
  return { status, text: out.replace(/\nHTTP \d+$/, '') };
}

async function record(clientId) {
  return ((await fresh.api('/api/v1/client-certs')).json || []).find((c) => c.id === clientId);
}

test('Sunucu: cihaza bağlı token iddiayı geri alır; iddia ve açık mod alamaz; P12 yeniden üretilince kanıtlı cihaz iptal kapsamında kalır', async ({}, testInfo) => {
  test.setTimeout(20 * 60 * 1000);
  await fresh.ensure();
  const victim = id('kurban');
  try {
    await test.step('Terminal: bağsız token\'la kurbanın cihaz kimliğini yazan "saldırgan" kaydolur', async () => {
      const r = enroll({ token: await token(id('saldirgan')), deviceUid: victim, csr: csr() });
      await attachText(testInfo, 'Bağsız token, deviceUid = kurban', `HTTP ${r.status}\n${r.text.slice(0, 300)}`);
      expect(r.status).toBe(200);
      expect((await record(id('saldirgan'))).deviceUid).toBe(victim);
    });

    await test.step('Terminal: başka bir bağsız token aynı kimliği alamaz (409) — iddia iddiayı geri almaz', async () => {
      const r = enroll({ token: await token(id('baska')), deviceUid: victim, csr: csr() });
      await attachText(testInfo, 'İkinci bağsız token, aynı deviceUid', `HTTP ${r.status}\n${r.text}`);
      expect(r.status).toBe(409);
      expect(r.text).toContain('device_already_enrolled');
    });

    await test.step('Terminal: gerçek cihaz, kendisine bağlanmış token\'la kaydolur; iddia düşer, denetim kaydı yazılır', async () => {
      const r = enroll({ token: await token(id('gercek'), victim), deviceUid: victim, csr: csr() });
      await attachText(testInfo, 'Cihaza bağlı token', `HTTP ${r.status}\n${r.text.slice(0, 300)}`);
      expect(r.status).toBe(200);
      expect((await record(id('gercek'))).deviceUid).toBe(victim);
      expect((await record(id('saldirgan'))).deviceUid ?? null).toBe(null);
      const entries = ((await fresh.api('/api/v1/audit-log?limit=30')).json?.entries || []).filter((e) => e.action === 'device_claim_displaced');
      await attachText(testInfo, 'Denetim kaydı: device_claim_displaced', entries.map((e) => `${e.timestamp || ''} ${e.summary}`).join('\n'));
      expect(entries.some((e) => (e.summary || '').includes(id('saldirgan')))).toBe(true);
    });

    await test.step('Panel/API: kanıtlı kimliğin P12\'si yeniden üretilir; iptal yine kanıtladığı cihazı keser', async () => {
      const proven = id('kanitli');
      const device = id('kanitli-cihaz');
      expect(enroll({ token: await token(proven, device), deviceUid: device, csr: csr() }).status).toBe(200);
      const gen = await fresh.api('/api/v1/client-certs/generate', { method: 'POST', body: { clientId: proven }, headers: { 'X-PinVault-Features': 'p12password' } });
      expect(gen.status, gen.text.slice(0, 200)).toBe(200);
      expect((await record(proven)).deviceUid ?? null).toBe(null);
      const before = await fresh.api(`/api/v1/client-certs/${proven}/devices`);
      const revoked = await fresh.api(`/api/v1/client-certs/${proven}`, { method: 'DELETE' });
      await attachText(testInfo, 'P12 yeniden üretildi → kimlik iptal edildi', [
        `GET …/${proven}/devices → ${before.text}`, `DELETE /api/v1/client-certs/${proven} → HTTP ${revoked.status}`, revoked.text,
      ].join('\n'));
      expect(before.json.deviceIds).toContain(device);
      expect(revoked.status).toBe(200);
      expect(revoked.json.deviceIds).toContain(device);
    });

    await test.step('Sunucu: açık modda kimliği doğrulanmamış bir istek, bağsız token\'la kaydolmuş bir cihazın iddiasını geri alamaz', async () => {
      const claimed = id('acik-iddia');
      expect(enroll({ token: await token(id('acik-sahip')), deviceUid: claimed, csr: csr() }).status).toBe(200);
      await lab.setEnv(testInfo, 'env-override.sh: ENROLLMENT_MODE=open', { ENROLLMENT_MODE: 'open' }, { display: './scripts/env-override.sh set ENROLLMENT_MODE=open' });
      const r = enroll({ deviceId: claimed, csr: csr() });
      await attachText(testInfo, 'Açık mod, deviceId = bağsız token\'ın iddia ettiği kimlik', `HTTP ${r.status}\n${r.text}`);
      expect(r.status).toBe(409);
      expect((await record(id('acik-sahip'))).deviceUid).toBe(claimed);
    });
  } finally {
    await lab.resetEnv({ force: true }).catch((e) => console.warn(`[K18] ortam sıfırlanamadı: ${e.message}`));
  }
});
