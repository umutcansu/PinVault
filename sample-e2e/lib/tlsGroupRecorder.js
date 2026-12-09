// TLS anahtar değişimi kaydı: bir TCP portu dinler, her bağlantıyı [target]'a
// olduğu gibi aktarır ve el sıkışmanın şifresiz kısmını okur.
//
// İstemciden: ClientHello'daki supported_groups (önerilen gruplar), key_share
// (hazır gönderilen anahtar payları), supported_versions ve SNI.
// Sunucudan: ServerHello'nun seçtiği sürüm ve grup (TLS 1.3: key_share; HelloRetryRequest
// ise istenen grup ve ikinci ServerHello), TLS 1.2'de ServerKeyExchange'in eğrisi.
//
// Hiçbir şeyi değiştirmez, hiçbir şeyi çözmez: TLS 1.3'te ServerHello'dan sonrası
// zaten şifreli. Aşama 3 (anahtar değişimi ölçümü) için.
const net = require('net');

const GROUPS = {
  0x0017: 'secp256r1',
  0x0018: 'secp384r1',
  0x0019: 'secp521r1',
  0x001d: 'x25519',
  0x001e: 'x448',
  0x0100: 'ffdhe2048',
  0x0101: 'ffdhe3072',
  0x0102: 'ffdhe4096',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024',
  0x6399: 'X25519Kyber768Draft00',
  0x0200: 'MLKEM512',
  0x0201: 'MLKEM768',
  0x0202: 'MLKEM1024',
};
const VERSIONS = { 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
/** RFC 8446 §4.1.3: bir HelloRetryRequest'in "random" alanı. */
const HRR_RANDOM = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');

const groupName = (id) => {
  if (GROUPS[id]) return GROUPS[id];
  if ((id & 0x0f0f) === 0x0a0a) return 'GREASE';
  return `0x${id.toString(16).padStart(4, '0')}`;
};
const versionName = (id) => VERSIONS[id] || ((id & 0x0f0f) === 0x0a0a ? 'GREASE' : `0x${id.toString(16)}`);

/** Uzantıları { tip: veri } olarak döndürür. */
function extensions(buf, at) {
  const out = {};
  if (at + 2 > buf.length) return out;
  const end = at + 2 + buf.readUInt16BE(at);
  let p = at + 2;
  while (p + 4 <= end) {
    const type = buf.readUInt16BE(p);
    const len = buf.readUInt16BE(p + 2);
    out[type] = buf.subarray(p + 4, p + 4 + len);
    p += 4 + len;
  }
  return out;
}

function parseClientHello(body) {
  let p = 2 + 32; // legacy_version, random
  p += 1 + body[p]; // session_id
  p += 2 + body.readUInt16BE(p); // cipher_suites
  p += 1 + body[p]; // compression_methods
  const ext = extensions(body, p);
  const u16list = (b, lenBytes) => {
    if (!b) return [];
    const n = lenBytes === 1 ? b[0] : b.readUInt16BE(0);
    const out = [];
    for (let i = lenBytes; i + 1 < lenBytes + n && i + 1 < b.length; i += 2) out.push(b.readUInt16BE(i));
    return out;
  };
  const keyShares = [];
  if (ext[0x0033]) {
    const b = ext[0x0033];
    let q = 2;
    while (q + 4 <= b.length) {
      const group = b.readUInt16BE(q);
      const len = b.readUInt16BE(q + 2);
      keyShares.push({ group: groupName(group), bytes: len });
      q += 4 + len;
    }
  }
  let sni = null;
  if (ext[0x0000] && ext[0x0000].length > 5) {
    const b = ext[0x0000];
    sni = b.subarray(5, 5 + b.readUInt16BE(3)).toString('latin1');
  }
  return {
    sni,
    versions: u16list(ext[0x002b], 1).map(versionName).filter((v) => v !== 'GREASE'),
    groups: u16list(ext[0x000a], 2).map(groupName).filter((g) => g !== 'GREASE'),
    keyShares: keyShares.filter((k) => k.group !== 'GREASE'),
  };
}

function parseServerHello(body) {
  const legacyVersion = body.readUInt16BE(0);
  const random = body.subarray(2, 34);
  let p = 34;
  p += 1 + body[p]; // session_id
  p += 2 + 1; // cipher_suite, compression
  const ext = extensions(body, p);
  const version = ext[0x002b] && ext[0x002b].length >= 2 ? ext[0x002b].readUInt16BE(0) : legacyVersion;
  const helloRetry = random.equals(HRR_RANDOM);
  const share = ext[0x0033];
  const group = share && share.length >= 2 ? groupName(share.readUInt16BE(0)) : null;
  return { version: versionName(version), helloRetry, group };
}

/** Bir yönün kayıt katmanını okur; tam el sıkışma mesajlarını [onMessage]'a verir. */
function handshakeReader(onMessage) {
  let records = Buffer.alloc(0);
  let hs = Buffer.alloc(0);
  let done = false;
  return {
    feed(chunk) {
      if (done) return;
      records = Buffer.concat([records, chunk]);
      while (records.length >= 5) {
        const type = records[0];
        const len = records.readUInt16BE(3);
        if (records.length < 5 + len) break;
        const fragment = records.subarray(5, 5 + len);
        records = records.subarray(5 + len);
        if (type !== 22) { // handshake dışı (ChangeCipherSpec, alert, şifreli veri)
          if (type === 23) done = true;
          continue;
        }
        hs = Buffer.concat([hs, fragment]);
        while (hs.length >= 4) {
          const msgLen = hs.readUIntBE(1, 3);
          if (hs.length < 4 + msgLen) break;
          const msgType = hs[0];
          const body = hs.subarray(4, 4 + msgLen);
          hs = hs.subarray(4 + msgLen);
          if (onMessage(msgType, body) === 'stop') { done = true; return; }
        }
      }
    },
  };
}

/**
 * [listenPort]'u (0 = boş bir port) açar, bağlantıları [target] = { host, port }'a
 * aktarır ([target] her bağlantıda yeniden okunur: değiştirilen port sonraki
 * bağlantılara geçer). Döner: { port, records, close }. records: bağlantı başına bir kayıt
 * { at, peer, sni, offered: { versions, groups, keyShares }, retryOffered,
 *   server: { version, group, helloRetry, retryGroup }, closedBy }.
 */
async function record(target, { listenPort = 0, host = '0.0.0.0' } = {}) {
  const records = [];
  const sockets = new Set();
  const server = net.createServer((client) => {
    const entry = { at: new Date().toISOString(), peer: client.remoteAddress, offered: null, retryOffered: null, server: {} };
    records.push(entry);
    const upstream = net.connect(target.port, target.host);
    sockets.add(client);
    sockets.add(upstream);
    let tls12 = false;
    const fromClient = handshakeReader((type, body) => {
      if (type !== 1) return undefined;
      try {
        const hello = parseClientHello(body);
        if (!entry.offered) {
          entry.offered = hello;
          entry.sni = hello.sni;
        } else {
          entry.retryOffered = hello;
          return 'stop';
        }
      } catch (e) {
        entry.error = `ClientHello okunamadı: ${e.message}`;
        return 'stop';
      }
      return undefined;
    });
    const fromServer = handshakeReader((type, body) => {
      try {
        if (type === 2) {
          const hello = parseServerHello(body);
          if (hello.helloRetry) {
            entry.server.helloRetry = true;
            entry.server.retryGroup = hello.group;
            return undefined;
          }
          entry.server.version = hello.version;
          if (hello.version === 'TLS 1.2') {
            tls12 = true;
            return undefined;
          }
          entry.server.group = hello.group;
          return 'stop';
        }
        if (type === 12 && tls12) { // ServerKeyExchange: curve_type 3 = named_curve
          if (body[0] === 3) entry.server.group = groupName(body.readUInt16BE(1));
          else entry.server.group = 'ffdhe/explicit';
          return 'stop';
        }
      } catch (e) {
        entry.error = `ServerHello okunamadı: ${e.message}`;
        return 'stop';
      }
      return undefined;
    });
    client.on('data', (d) => { fromClient.feed(d); upstream.write(d); });
    upstream.on('data', (d) => { fromServer.feed(d); client.write(d); });
    const closeBoth = (who) => () => {
      if (!entry.closedBy) entry.closedBy = who;
      client.destroy();
      upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    client.on('close', closeBoth('client'));
    upstream.on('close', closeBoth('server'));
    client.on('error', () => {});
    upstream.on('error', (e) => { entry.upstreamError = e.message; });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, host, resolve);
  });
  return {
    port: server.address().port,
    records,
    /** Açık bağlantıları keser: istemcinin bir sonraki isteği yeni bir el sıkışmayla gelir. */
    dropConnections: () => { for (const s of sockets) s.destroy(); sockets.clear(); },
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      server.close(() => resolve());
    }),
  };
}

/** Bir kaydın tek satırlık özeti (kanıt sayfası için). */
function summarize(r) {
  if (!r.offered) return `${r.at} ${r.peer}: ClientHello yok${r.error ? ` (${r.error})` : ''}`;
  const shares = r.offered.keyShares.map((k) => `${k.group}(${k.bytes} B)`).join(', ');
  const retry = r.server.helloRetry ? ` · HelloRetryRequest → ${r.server.retryGroup}` : '';
  return `${r.at} ${r.peer} sni=${r.sni || '—'}\n` +
    `  önerilen sürümler: ${r.offered.versions.join(', ') || '(uzantı yok: en çok TLS 1.2)'}\n` +
    `  önerilen gruplar : ${r.offered.groups.join(', ')}\n` +
    `  hazır paylar     : ${shares || '—'}\n` +
    `  sunucu seçti     : ${r.server.version || '?'} / ${r.server.group || '?'}${retry}`;
}

module.exports = { record, summarize, parseClientHello, parseServerHello, groupName };
