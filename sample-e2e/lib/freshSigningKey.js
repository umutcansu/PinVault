// Geçici test sunucusunun imza anahtarı dosyasını değiştirmek (laboratuvar).
//
// Sunucu anahtar dosyasını yüklerken eğriye bakmaz: P-384 bir anahtar dosyası
// konduğunda onunla, SHA256withECDSA ile imzalar. Dosya düz metin biçiminde
// ("<PKCS#8>\n<X.509>", Base64) yazılır; sunucu ilk açılışta kendi
// SIGNING_KEY_PASSWORD'ıyla şifreler. Sunucunun kendi dosyası olduğu gibi
// (şifreli metin) geri konabilir.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const fresh = require('./freshHost');

const KEY_FILE = path.join(fresh.DIR, 'data/signing-key.pem');

/** Yeni bir anahtar çifti, sunucunun dosya biçiminde: { file, publicKey (Base64 SPKI), privateKey (KeyObject) }. */
function newKey(curve = 'secp384r1') {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: curve });
  const priv = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const pub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  return { file: `${priv}\n${pub}\n`, publicKey: pub, privateKey };
}

/** Base64 SPKI'nin eğri adı (ör. 'secp384r1'). */
function curveOf(spkiBase64) {
  return publicKeyOf(spkiBase64).asymmetricKeyDetails.namedCurve;
}

function publicKeyOf(spkiBase64) {
  return crypto.createPublicKey({ key: Buffer.from(spkiBase64, 'base64'), format: 'der', type: 'spki' });
}

/** Anahtar dosyasının şu anki içeriği (geri koymak için). */
function current() {
  return fs.readFileSync(KEY_FILE, 'utf8');
}

/** Dosyayı değiştirir: sunucu durur, dosya yazılır, sunucu yeniden açılır. */
async function swap(content) {
  fresh.compose(['stop']);
  fs.writeFileSync(KEY_FILE, content, { mode: 0o600 });
  fresh.compose(['up', '-d']);
  await fresh.waitHealthy();
}

/** Sunucunun şu an verdiği imza public key'i. */
async function served() {
  return ((await fresh.api('/api/v1/signing-key', { withKey: false })).json || {}).publicKey;
}

module.exports = { KEY_FILE, newKey, curveOf, publicKeyOf, current, swap, served };
