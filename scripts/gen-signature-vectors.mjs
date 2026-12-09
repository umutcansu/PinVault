#!/usr/bin/env node
// Writes pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json:
// public keys and signatures the server, the Android library and the iOS
// library are all held to (SignatureVectorsParityTest on each).
//
//   node scripts/gen-signature-vectors.mjs            # new keys, new signatures
//
// Signatures come from two independent implementations: OpenSSL (through
// Node's crypto) and the JDK (a single-file Java program run with `java`;
// JAVA_HOME is used when set). The odd public keys (compressed point, explicit
// curve parameters) are derived from a normal key; `openssl` on the PATH makes
// the explicit-parameter form.
//
// A new run changes every key and signature.
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json');
const MESSAGE = 'pinvault-signature-vectors:v1:{"pins":[{"hostname":"api.example.com","version":3}]}';
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'pinvault-vectors-'));

const b64 = (buf) => Buffer.from(buf).toString('base64');
const spkiOf = (publicKey) => publicKey.export({ type: 'spki', format: 'der' });

const JAVA = process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, 'bin/java') : 'java';
fs.writeFileSync(
  path.join(TMP, 'Sign.java'),
  `import java.security.*; import java.security.spec.*; import java.util.Base64;
public class Sign {
  public static void main(String[] a) throws Exception {
    PrivateKey key = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(a[0])));
    Signature s = Signature.getInstance(a[1]);
    s.initSign(key);
    s.update(a[2].getBytes("UTF-8"));
    System.out.print(Base64.getEncoder().encodeToString(s.sign()));
  }
}
`,
);
/** A DER signature made by the JDK ([algorithm] = SHA256withECDSA, …). */
function jdkSign(privateKey, algorithm) {
  const pkcs8 = b64(privateKey.export({ type: 'pkcs8', format: 'der' }));
  return execFileSync(JAVA, [path.join(TMP, 'Sign.java'), pkcs8, algorithm, MESSAGE], { encoding: 'utf8' }).trim();
}

const opensslSign = (privateKey, hash, dsaEncoding = 'der') =>
  b64(crypto.sign(hash, Buffer.from(MESSAGE, 'utf8'), { key: privateKey, dsaEncoding }));

/** The same P-256 key with its point in compressed form. */
function compressed(spki) {
  const algorithm = spki.subarray(2, 23);
  const point = spki.subarray(spki.length - 65);
  const short = Buffer.concat([Buffer.from([0x02 + (point[64] & 1)]), point.subarray(1, 33)]);
  return Buffer.concat([Buffer.from([0x30, 0x39]), algorithm, Buffer.from([0x03, 0x22, 0x00]), short]);
}

/** The same EC key with the curve written out as explicit parameters instead of its name. */
function explicitParameters(privateKey) {
  const pem = path.join(TMP, 'explicit.pem');
  fs.writeFileSync(pem, privateKey.export({ type: 'sec1', format: 'pem' }), { mode: 0o600 });
  return execFileSync('openssl', ['ec', '-in', pem, '-pubout', '-param_enc', 'explicit', '-outform', 'DER'], {
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

const ec = (curve) => crypto.generateKeyPairSync('ec', { namedCurve: curve });
const p256 = ec('prime256v1');
const p384 = ec('secp384r1');
const p521 = ec('secp521r1');
const otherP384 = ec('secp384r1');
const p224 = ec('secp224r1');
const k256 = ec('secp256k1');
const oddBase = ec('prime256v1');
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ed = crypto.generateKeyPairSync('ed25519');

/**
 * `signingKey`: the three curves every platform verifies with. The rest are keys
 * a config could name by mistake or on purpose: no platform takes one as a
 * signing key, and `signature` (SHA-256, DER, by the key's own private half)
 * must not verify under it anywhere. Before the key reader was shared
 * (releases up to 2.16.0) the platforms did not agree on these; CRYPTO_INVENTORY.md
 * has what each did.
 */
const keys = [
  { id: 'p256', kind: 'EC P-256', signingKey: true, spki: b64(spkiOf(p256.publicKey)) },
  { id: 'p384', kind: 'EC P-384', signingKey: true, spki: b64(spkiOf(p384.publicKey)) },
  { id: 'p521', kind: 'EC P-521', signingKey: true, spki: b64(spkiOf(p521.publicKey)) },
  { id: 'p384-other', kind: 'EC P-384 (another key)', signingKey: true, spki: b64(spkiOf(otherP384.publicKey)) },
  { id: 'p224', kind: 'EC P-224', signingKey: false, spki: b64(spkiOf(p224.publicKey)), signature: opensslSign(p224.privateKey, 'sha256') },
  { id: 'secp256k1', kind: 'EC secp256k1', signingKey: false, spki: b64(spkiOf(k256.publicKey)), signature: opensslSign(k256.privateKey, 'sha256') },
  { id: 'p256-compressed', kind: 'EC P-256, compressed point', signingKey: false, spki: b64(compressed(spkiOf(oddBase.publicKey))), signature: opensslSign(oddBase.privateKey, 'sha256') },
  { id: 'p256-explicit', kind: 'EC P-256, explicit curve parameters', signingKey: false, spki: b64(explicitParameters(oddBase.privateKey)), signature: opensslSign(oddBase.privateKey, 'sha256') },
  { id: 'rsa-2048', kind: 'RSA 2048', signingKey: false, spki: b64(spkiOf(rsa.publicKey)), signature: null },
  { id: 'ed25519', kind: 'Ed25519', signingKey: false, spki: b64(spkiOf(ed.publicKey)), signature: null },
];

const flipLastByte = (signature) => {
  const bytes = Buffer.from(signature, 'base64');
  bytes[bytes.length - 1] ^= 0x01;
  return b64(bytes);
};

const signatures = [];
for (const [id, pair] of [['p256', p256], ['p384', p384], ['p521', p521]]) {
  signatures.push({ name: `${id}: SHA-256, DER, OpenSSL`, key: id, signature: opensslSign(pair.privateKey, 'sha256'), verifies: true });
  signatures.push({ name: `${id}: SHA-256, DER, JDK`, key: id, signature: jdkSign(pair.privateKey, 'SHA256withECDSA'), verifies: true });
  signatures.push({ name: `${id}: SHA-256, raw r||s`, key: id, signature: opensslSign(pair.privateKey, 'sha256', 'ieee-p1363'), verifies: false });
  signatures.push({ name: `${id}: SHA-256, last byte flipped`, key: id, signature: flipLastByte(opensslSign(pair.privateKey, 'sha256')), verifies: false });
}
// The curve's own digest. The libraries verify it; the server signs and checks
// with SHA-256 unless a signer's digest setting says `curve` (serverVerifies
// is its answer with SHA-256; SignatureVectorsParityTest checks the other too).
const ownDigest = { verifies: true, serverVerifies: false };
signatures.push(
  { name: 'p384: SHA-384, DER, OpenSSL', key: 'p384', signature: opensslSign(p384.privateKey, 'sha384'), ...ownDigest },
  { name: 'p384: SHA-384, DER, JDK', key: 'p384', signature: jdkSign(p384.privateKey, 'SHA384withECDSA'), ...ownDigest },
  { name: 'p521: SHA-512, DER, OpenSSL', key: 'p521', signature: opensslSign(p521.privateKey, 'sha512'), ...ownDigest },
  { name: 'p521: SHA-512, DER, JDK', key: 'p521', signature: jdkSign(p521.privateKey, 'SHA512withECDSA'), ...ownDigest },
  { name: 'p256: SHA-384, DER (not a digest for this curve)', key: 'p256', signature: opensslSign(p256.privateKey, 'sha384'), verifies: false },
  { name: 'p256: SHA-512, DER (not a digest for this curve)', key: 'p256', signature: opensslSign(p256.privateKey, 'sha512'), verifies: false },
  { name: 'p384: SHA-512, DER (not a digest for this curve)', key: 'p384', signature: opensslSign(p384.privateKey, 'sha512'), verifies: false },
  { name: 'p521: SHA-384, DER (not a digest for this curve)', key: 'p521', signature: opensslSign(p521.privateKey, 'sha384'), verifies: false },
  { name: 'p384: SHA-384, raw r||s', key: 'p384', signature: opensslSign(p384.privateKey, 'sha384', 'ieee-p1363'), verifies: false },
  { name: 'p384: signed by another P-384 key', key: 'p384', signature: opensslSign(otherP384.privateKey, 'sha256'), verifies: false },
  { name: 'p384: a P-256 signature', key: 'p384', signature: opensslSign(p256.privateKey, 'sha256'), verifies: false },
  { name: 'p256: empty signature', key: 'p256', signature: '', verifies: false },
  { name: 'p256: not Base64', key: 'p256', signature: '!!not-base64!!', verifies: false },
);

// ── how strictly a signature's DER is read ─────────────────────────────────
// One valid P-256 signature (r, s), written in ways DER does not allow, and the
// two edge values. Providers decide this, not our code: the cases are here so
// a platform that starts to disagree is noticed.
const N256 = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551');
const raw = crypto.sign('sha256', Buffer.from(MESSAGE, 'utf8'), { key: p256.privateKey, dsaEncoding: 'ieee-p1363' });
const r = BigInt('0x' + raw.subarray(0, 32).toString('hex'));
const s = BigInt('0x' + raw.subarray(32).toString('hex'));
const magnitude = (n) => {
  let h = n.toString(16);
  if (h.length % 2) h = '0' + h;
  const bytes = Buffer.from(h, 'hex');
  return bytes[0] & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes;
};
const derInteger = (bytes) => Buffer.concat([Buffer.from([0x02, bytes.length]), bytes]);
const derSignature = (rBytes, sBytes, lengthBytes = (n) => [n]) => {
  const body = Buffer.concat([derInteger(rBytes), derInteger(sBytes)]);
  return Buffer.concat([Buffer.from([0x30, ...lengthBytes(body.length)]), body]);
};
const strict = derSignature(magnitude(r), magnitude(s));
signatures.push(
  { name: 'p256: r and s rebuilt in strict DER', key: 'p256', signature: b64(strict), verifies: true },
  { name: 'p256: the other valid signature of the same message (s replaced by n - s)', key: 'p256', signature: b64(derSignature(magnitude(r), magnitude(N256 - s))), verifies: true },
  { name: 'p256: one byte after the signature', key: 'p256', signature: b64(Buffer.concat([strict, Buffer.from([0])])), verifies: false },
  { name: 'p256: r with a zero byte in front that DER does not allow', key: 'p256', signature: b64(derSignature(Buffer.concat([Buffer.from([0]), magnitude(r)]), magnitude(s))), verifies: false },
  { name: 'p256: outer length in long form where the short form fits', key: 'p256', signature: b64(derSignature(magnitude(r), magnitude(s), (n) => [0x81, n])), verifies: false },
  { name: 'p256: r = 0', key: 'p256', signature: b64(derSignature(Buffer.from([0]), magnitude(s))), verifies: false },
  { name: 'p256: s = n', key: 'p256', signature: b64(derSignature(magnitude(r), magnitude(N256))), verifies: false },
  { name: 'p256: s + n (the same value modulo the order)', key: 'p256', signature: b64(derSignature(magnitude(r), magnitude(s + N256))), verifies: false },
);

const out = {
  about: [
    'Signature vectors for config, key-set and vault signatures: ECDSA over the UTF-8 bytes of `message`, DER.',
    'Read by the server (SignatureVectorsParityTest), the Android library (SignatureVectorsParityTest on the JVM,',
    'SignatureVectorsDeviceTest on a device) and the iOS library (SignatureVectorsParityTests).',
    '`signatures[].verifies` is what the libraries must answer: SHA-256 on every curve, and the curve\'s own digest',
    '(SHA-384 for P-384, SHA-512 for P-521). `serverVerifies`, where present, is the server\'s answer when it',
    'differs: the server checks with SHA-256 unless a signer's digest setting is `curve` (then with that curve's own).',
    '`keys[].signingKey` says whether a key is one the platforms verify with (spki-classes.json has the rule). A key',
    'that is not must be refused as a signing key everywhere, and its `signature` must not verify under it.',
    'Written by scripts/gen-signature-vectors.mjs.',
  ],
  message: MESSAGE,
  keys,
  signatures,
};
fs.writeFileSync(OUT, `${JSON.stringify(out, null, 2)}\n`);
fs.rmSync(TMP, { recursive: true, force: true });
console.log(`${path.relative(ROOT, OUT)}: ${keys.length} keys, ${signatures.length} signatures`);
