// Kendi sertifika zincirini sunan küçük bir TLS sunucusu (openssl + Node https).
//
// Zincir: test otoritesi (CA:TRUE) → site sertifikası. Otoritenin anahtar türü
// seçilir (P-256 ya da P-384), site sertifikası P-256. Sunucu yaprak + otoriteyi
// sunar; panelin "URL'den Al" yolu yedek pin olarak otoritenin pinini alır.
//
// Otorite özel olduğu için (genel güven deposunda yok) sunucu tarih taşıyan
// Chrome uyarısını VERMEMELİ: yalnız "genel otoriteler güvenmiyor" notu çıkar.
const fs = require('fs');
const path = require('path');
const https = require('https');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const env = require('./env');

const CURVES = { 'P-256': 'prime256v1', 'P-384': 'secp384r1' };

function openssl(dir, args) {
  return execFileSync('openssl', args, { cwd: dir, encoding: 'utf8', timeout: 60_000, stdio: ['ignore', 'pipe', 'pipe'] });
}

const pinOf = (pem) => {
  const spki = new crypto.X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spki).digest('base64');
};

/**
 * [names] için bir zincir üretir: otorite anahtarı [caCurve] ('P-256' | 'P-384').
 * [leafKeyFrom]: başka bir zincirin yaprak anahtarı yeniden kullanılır (site
 * otoritesini değiştirdi ama anahtarını korudu); verilmezse yeni anahtar.
 * Döner: { dir, caPem, leafPem, leafKey, caPin, leafPin }.
 */
function createChain(label, names, caCurve = 'P-256', { leafKeyFrom } = {}) {
  const dir = path.join(env.LOCAL_DIR, `chain-host-${label}`);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  openssl(dir, ['ecparam', '-name', CURVES[caCurve], '-genkey', '-noout', '-out', 'ca.key']);
  openssl(dir, ['req', '-x509', '-new', '-key', 'ca.key', '-days', '30', '-sha256', '-out', 'ca.pem',
    '-subj', `/CN=PinVault E2E ${caCurve} CA ${label}/O=PinVault E2E`,
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  fs.writeFileSync(path.join(dir, 'leaf.ext'), [
    'basicConstraints=CA:FALSE',
    'keyUsage=digitalSignature',
    'extendedKeyUsage=serverAuth',
    `subjectAltName=${names.map((n) => (/^[\d.]+$/.test(n) ? `IP:${n}` : `DNS:${n}`)).join(',')}`,
  ].join('\n'));
  if (leafKeyFrom) fs.writeFileSync(path.join(dir, 'leaf.key'), leafKeyFrom.leafKey, { mode: 0o600 });
  else openssl(dir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key']);
  openssl(dir, ['req', '-new', '-key', 'leaf.key', '-out', 'leaf.csr', '-subj', `/CN=${names[0]}/O=PinVault E2E`]);
  openssl(dir, ['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
    '-set_serial', String(Date.now()), '-days', '30', '-sha256', '-extfile', 'leaf.ext', '-out', 'leaf.pem']);
  const read = (f) => fs.readFileSync(path.join(dir, f), 'utf8');
  const caPem = read('ca.pem');
  const leafPem = read('leaf.pem');
  return { dir, caPem, leafPem, leafKey: read('leaf.key'), caPin: pinOf(caPem), leafPin: pinOf(leafPem) };
}

/**
 * [chain]'i yaprak + otorite olarak sunan bir https sunucusu açar (tüm
 * arayüzlerde; [port] verilmezse boş bir port). [groups]: sunucunun kabul ettiği
 * anahtar değişimi grupları, OpenSSL adlarıyla ve tercih sırasıyla (ör.
 * "X25519MLKEM768:X25519:P-256"); verilmezse Node'un varsayılanı.
 */
async function serve(chain, { port = 0, groups } = {}) {
  const options = { key: chain.leafKey, cert: chain.leafPem + chain.caPem };
  if (groups) options.ecdhCurve = groups;
  const server = https.createServer(options, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  await new Promise((resolve) => server.listen(port, '0.0.0.0', resolve));
  return {
    port: server.address().port,
    /**
     * Aynı portta başka bir zincir sunar. Açık (boşta) bağlantılar kapatılır:
     * istemci eski el sıkışmanın bağlantısını yeniden kullanmasın.
     */
    use: (next) => {
      server.setSecureContext({ key: next.leafKey, cert: next.leafPem + next.caPem });
      server.closeIdleConnections?.();
    },
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}

module.exports = { createChain, serve, pinOf };
