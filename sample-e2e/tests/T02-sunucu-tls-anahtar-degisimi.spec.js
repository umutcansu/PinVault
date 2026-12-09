// T02 — Ölçüm: sunucunun TLS dinleyicileri, kuantum sonrası hibrit grubu
// (X25519MLKEM768) da öneren bir istemciye hangi grupla cevap veriyor.
//
// İstemci iOS 26 ve Chrome gibi davranır: hibrit + x25519 payını birlikte gönderir,
// klasik grupları da önerir. Sunucunun her dinleyicisine lib/tlsGroupRecorder.js
// üzerinden bağlanır; seçilen sürüm ve grup kaydedilir. Geçme koşulu GRUP DEĞİL:
// her dinleyicinin ServerHello'su okunur. JDK 17'de beklenen x25519; sunucu hibrit
// grubu konuşan bir JDK'ya (27+) ya da önüne bir vekile alındığında burada görünür.
//
// Cihaz gerekmez (E2E_NO_DEVICE=1 ile de koşar). mTLS dinleyicisi istemci
// sertifikası ister; sertifikasız istemcinin el sıkışması sonra düşer, ama
// ServerHello o ana kadar gelmiş olur.
const fs = require('fs');
const path = require('path');
const tls = require('tls');
const { test, expect } = require('../lib/fixtures');
const { attachText } = require('../lib/evidence');
const recorder = require('../lib/tlsGroupRecorder');
const env = require('../lib/env');

/** OpenSSL grup listesi; "*" = bu grup için ilk mesajda pay gönder (OpenSSL 3.5+). */
const CLIENT_GROUPS = '*X25519MLKEM768:*X25519:P-256:P-384';

const LISTENERS = [
  { id: 'config-api-tls', title: 'Config API (TLS)', port: env.CONFIG_API_PORT },
  { id: 'config-api-mtls', title: 'Config API (mTLS)', port: env.MTLS_API_PORT },
  { id: 'recovery-door', title: 'Kurtarma kapısı', port: env.RECOVERY_PORT },
  { id: 'management-https', title: 'Yönetim (HTTPS)', port: env.MANAGEMENT_TLS_PORT },
];

function handshake(port) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      // Güven denetimi kapalı: yalnız el sıkışmanın grubunu ölçüyoruz, veri gönderilmez.
      { host: '127.0.0.1', port, rejectUnauthorized: false, ecdhCurve: CLIENT_GROUPS, servername: 'localhost' },
      () => {
        const info = socket.getEphemeralKeyInfo();
        socket.end();
        resolve({ ok: true, info });
      },
    );
    socket.setTimeout(10_000, () => socket.destroy(new Error('zaman aşımı')));
    socket.on('error', (e) => resolve({ ok: false, error: e.message }));
  });
}

test('Ölçüm: sunucunun TLS dinleyicileri hibrit grubu öneren istemciye hangi grupla cevap veriyor', async ({}, testInfo) => {
  test.setTimeout(3 * 60 * 1000);
  const results = { client: CLIENT_GROUPS, measuredAt: new Date().toISOString(), listeners: {} };
  const lines = [];

  for (const l of LISTENERS) {
    await test.step(`${l.title} :${l.port}`, async () => {
      const front = await recorder.record({ host: '127.0.0.1', port: l.port }, { host: '127.0.0.1' });
      try {
        const outcome = await handshake(front.port);
        await new Promise((r) => setTimeout(r, 200));
        const r = front.records.find((x) => x.offered);
        results.listeners[l.id] = { port: l.port, negotiated: r ? r.server : null, handshake: outcome };
        lines.push(`${l.title} :${l.port} → ${r && r.server.version ? `${r.server.version} / ${r.server.group}${r.server.helloRetry ? ' (HelloRetryRequest)' : ''}` : 'ServerHello yok'}` +
          `${outcome.ok ? '' : `  (el sıkışma sonra düştü: ${outcome.error.split('\n')[0]})`}`);
        expect(r, 'istemcinin ClientHello\'su geçti').toBeTruthy();
        expect(r.server.version, 'sunucunun seçimi okundu').toBeTruthy();
      } finally {
        await front.close();
      }
    });
  }

  const out = path.join(env.LOCAL_DIR, 'tls-groups-server.json');
  fs.writeFileSync(out, JSON.stringify(results, null, 2));
  await attachText(testInfo, `Dinleyiciler (istemci: ${CLIENT_GROUPS})`, lines.join('\n'));
});
