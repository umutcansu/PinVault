#!/usr/bin/env node
// Writes pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json:
// public keys in every shape the key reader has to sort, with the class the
// server, the Android library and the iOS library must all give each one
// (SpkiClassesParityTest on each).
//
//   node scripts/gen-spki-classes.mjs
//
// Each case is a key as TEXT (what an app or a key set carries) and its class.
// Classes:
//   ec-p256 / ec-p384 / ec-p521  a signing key the library verifies with
//   unknown                      a well-formed SubjectPublicKeyInfo of a kind the
//                                library does not verify with (skipped in a key set)
//   malformed                    not a usable key of any kind (a key set that
//                                holds one is refused)
// The rule is frozen in released apps: a later library may move a key from
// `unknown` to a class of its own, and nothing else may change.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json');

const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');
const b64 = (buf) => Buffer.from(buf).toString('base64');

/** DER length octets, shortest form. */
function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  if (n < 0x100) return Buffer.from([0x81, n]);
  if (n < 0x10000) return Buffer.from([0x82, n >> 8, n & 0xff]);
  return Buffer.from([0x83, n >> 16, (n >> 8) & 0xff, n & 0xff]);
}
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...parts) => tlv(0x30, ...parts);
const oid = (bytes) => tlv(0x06, hex(bytes));
const bits = (key, unused = 0) => tlv(0x03, Buffer.from([unused]), key);
const NULL = Buffer.from([0x05, 0x00]);

const EC = '2A 86 48 CE 3D 02 01';
const P256 = '2A 86 48 CE 3D 03 01 07';
const P384 = '2B 81 04 00 22';
const P521 = '2B 81 04 00 23';
const spki = (algorithm, key) => seq(seq(...algorithm), bits(key));
const ecSpki = (curve, point) => spki([oid(EC), oid(curve)], point);

const pointOf = (curve) => {
  const der = crypto.generateKeyPairSync('ec', { namedCurve: curve }).publicKey.export({ type: 'spki', format: 'der' });
  const size = { prime256v1: 65, secp384r1: 97, secp521r1: 133, secp224r1: 57, secp256k1: 65 }[curve];
  return { der, point: der.subarray(der.length - size) };
};
const p256 = pointOf('prime256v1');
const p384 = pointOf('secp384r1');
const p521 = pointOf('secp521r1');
const p224 = pointOf('secp224r1');
const k256 = pointOf('secp256k1');
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' });
const ed25519 = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
const x25519 = crypto.generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' });

const flipLast = (buf) => {
  const out = Buffer.from(buf);
  out[out.length - 1] ^= 0x01;
  return out;
};
const compressed = (point) => Buffer.concat([Buffer.from([0x02 + (point[point.length - 1] & 1)]), point.subarray(1, 1 + (point.length - 1) / 2)]);
const withPrefix = (point, prefix) => Buffer.concat([Buffer.from([prefix]), point.subarray(1)]);
/** The P-256 curve written out as explicit parameters (RFC 3279 ECParameters), with a real point. */
const explicitP256 = () =>
  spki(
    [
      oid(EC),
      seq(
        hex('02 01 01'),
        seq(oid('2A 86 48 CE 3D 01 01'), tlv(0x02, hex('00 FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF'))),
        seq(
          tlv(0x04, hex('FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC')),
          tlv(0x04, hex('5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B')),
        ),
        tlv(0x04, hex('04 6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296 4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5')),
        tlv(0x02, hex('00 FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551')),
        hex('02 01 01'),
      ),
    ],
    p256.point,
  );
/** A point whose X is not below the field prime (all ones). */
const xTooLarge = (point) => Buffer.concat([Buffer.from([0x04]), Buffer.alloc((point.length - 1) / 2, 0xff), point.subarray(1 + (point.length - 1) / 2)]);

/** (X + p, Y): the same point if a reader reduces X modulo the field prime instead of refusing it. P-521 only: X + p fits its 66 bytes. */
const xPlusPrimeP521 = (point) => {
  const x = BigInt('0x' + point.subarray(1, 67).toString('hex')) + (2n ** 521n - 1n);
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(x.toString(16).padStart(132, '0'), 'hex'), point.subarray(67)]);
};
const yTooLarge = (point) => Buffer.concat([point.subarray(0, 1 + (point.length - 1) / 2), Buffer.alloc((point.length - 1) / 2, 0xff)]);
const PRIMES = {
  'ec-p256': 'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF',
  'ec-p384': 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF',
  'ec-p521': '01' + 'FF'.repeat(65),
};
const xIsPrime = (point, prime) => Buffer.concat([Buffer.from([0x04]), hex(prime), point.subarray(1 + (point.length - 1) / 2)]);
const big = crypto.randomBytes(200);

const derCases = [
  // ── a signing key ────────────────────────────────────────────────────────
  ['P-256, named curve, uncompressed point', p256.der, 'ec-p256'],
  ['P-384, named curve, uncompressed point', p384.der, 'ec-p384'],
  ['P-521, named curve, uncompressed point', p521.der, 'ec-p521'],
  ['P-256 rebuilt by hand (the same bytes a key generator writes)', ecSpki(P256, p256.point), 'ec-p256'],

  // ── well formed, a kind this library does not verify with ───────────────
  ['RSA 2048', rsa, 'unknown'],
  ['Ed25519', ed25519, 'unknown'],
  ['X25519', x25519, 'unknown'],
  ['EC P-224 (another named curve)', p224.der, 'unknown'],
  ['EC secp256k1 (another named curve)', k256.der, 'unknown'],
  ['an algorithm identifier nobody knows yet, no parameters, a large key', spki([oid('60 86 48 01 65 03 04 03 12')], crypto.randomBytes(1952)), 'unknown'],
  ['an algorithm identifier nobody knows yet, with parameters', spki([oid('2B 06 01 04 01 83 E0 5B 01 01'), seq(hex('02 01 05'))], crypto.randomBytes(64)), 'unknown'],
  ['id-ecPublicKey written with a padded arc (other bytes, so another identifier)', spki([oid('2A 86 48 CE 3D 02 80 01'), oid(P256)], p256.point), 'unknown'],
  ['an identifier with a very large arc (2.25.<uuid>)', spki([oid('69 82 E1 CC E9 A4 D1 91 E6 99 B2 E4 86 D9 B3 99 AC D1 2A')], crypto.randomBytes(32)), 'unknown'],

  // ── id-ecPublicKey without a curve name: never a key ─────────────────────
  ['EC P-256 with explicit curve parameters', explicitP256(), 'malformed'],
  ['EC with no curve parameters', spki([oid(EC)], p256.point), 'malformed'],
  ['EC with NULL parameters', spki([oid(EC), NULL], p256.point), 'malformed'],

  // ── a recognized curve, but not a usable key ─────────────────────────────
  ['P-256, compressed point', ecSpki(P256, compressed(p256.point)), 'malformed'],
  ['P-384, compressed point', ecSpki(P384, compressed(p384.point)), 'malformed'],
  ['P-256, hybrid point form (06)', ecSpki(P256, withPrefix(p256.point, 0x06)), 'malformed'],
  ['P-256, hybrid point form (07)', ecSpki(P256, withPrefix(p256.point, 0x07)), 'malformed'],
  ['P-256, point one byte short', ecSpki(P256, p256.point.subarray(0, 64)), 'malformed'],
  ['P-256, point one byte long', ecSpki(P256, Buffer.concat([p256.point, Buffer.from([0])])), 'malformed'],
  ['P-256, the point at infinity (00)', ecSpki(P256, Buffer.from([0x00])), 'malformed'],
  ['P-256, a P-384 point under the P-256 curve name', ecSpki(P256, p384.point), 'malformed'],
  ['P-256, point not on the curve', ecSpki(P256, flipLast(p256.point)), 'malformed'],
  ['P-384, point not on the curve', ecSpki(P384, flipLast(p384.point)), 'malformed'],
  ['P-521, point not on the curve', ecSpki(P521, flipLast(p521.point)), 'malformed'],
  ['P-256, X not below the field prime (all ones)', ecSpki(P256, xTooLarge(p256.point)), 'malformed'],
  ['P-384, X not below the field prime (all ones)', ecSpki(P384, xTooLarge(p384.point)), 'malformed'],
  ['P-521, X not below the field prime (all ones)', ecSpki(P521, xTooLarge(p521.point)), 'malformed'],
  ['P-256, Y not below the field prime (all ones)', ecSpki(P256, yTooLarge(p256.point)), 'malformed'],
  ['P-256, X equal to the field prime', ecSpki(P256, xIsPrime(p256.point, PRIMES['ec-p256'])), 'malformed'],
  ['P-384, X equal to the field prime', ecSpki(P384, xIsPrime(p384.point, PRIMES['ec-p384'])), 'malformed'],
  ['P-521, X equal to the field prime', ecSpki(P521, xIsPrime(p521.point, PRIMES['ec-p521'])), 'malformed'],
  ['P-521, a real point with the field prime added to X', ecSpki(P521, xPlusPrimeP521(p521.point)), 'malformed'],

  // ── not a SubjectPublicKeyInfo in strict DER ─────────────────────────────
  ['no bytes at all', Buffer.alloc(0), 'malformed'],
  ['one byte after the key', Buffer.concat([p256.der, Buffer.from([0x00])]), 'malformed'],
  ['last byte missing', p256.der.subarray(0, p256.der.length - 1), 'malformed'],
  ['outer length in long form where the short form fits', Buffer.concat([Buffer.from([0x30, 0x81, p256.der.length - 2]), p256.der.subarray(2)]), 'malformed'],
  ['outer length in four length bytes', Buffer.concat([Buffer.from([0x30, 0x84, 0, 0, 0, p256.der.length - 2]), p256.der.subarray(2)]), 'malformed'],
  ['outer length of indefinite form', Buffer.concat([Buffer.from([0x30, 0x80]), p256.der.subarray(2), Buffer.from([0x00, 0x00])]), 'malformed'],
  ['outer tag is SET, not SEQUENCE', Buffer.concat([Buffer.from([0x31]), p256.der.subarray(1)]), 'malformed'],
  ['algorithm identifier length in long form where the short form fits', seq(Buffer.concat([Buffer.from([0x30, 0x81, 0x13]), oid(EC), oid(P256)]), bits(p256.point)), 'malformed'],
  ['key length in two length bytes where one fits', seq(seq(oid('60 86 48 01 65 03 04 03 12')), Buffer.concat([Buffer.from([0x03, 0x82, 0x00, 0xc9, 0x00]), big])), 'malformed'],
  ['algorithm identifier does not start with an object identifier', seq(seq(NULL, oid(P256)), bits(p256.point)), 'malformed'],
  ['object identifier of zero length', seq(seq(Buffer.from([0x06, 0x00]), oid(P256)), bits(p256.point)), 'malformed'],
  ['two parameter elements', spki([oid(EC), oid(P256), NULL], p256.point), 'malformed'],
  ['parameters with a multi-byte tag', spki([oid('60 86 48 01 65 03 04 03 12'), Buffer.from([0x1f, 0x20, 0x00])], crypto.randomBytes(32)), 'malformed'],
  ['bit string says one unused bit', seq(seq(oid(EC), oid(P256)), bits(p256.point, 1)), 'malformed'],
  ['bit string with no key bytes', seq(seq(oid(EC), oid(P256)), Buffer.from([0x03, 0x01, 0x00])), 'malformed'],
  ['bit string in constructed form', seq(seq(oid(EC), oid(P256)), tlv(0x23, Buffer.from([0]), p256.point)), 'malformed'],
  ['an element after the bit string', seq(seq(oid(EC), oid(P256)), bits(p256.point), NULL), 'malformed'],
  ['key is an OCTET STRING, not a BIT STRING', seq(seq(oid(EC), oid(P256)), tlv(0x04, Buffer.from([0]), p256.point)), 'malformed'],
].map(([name, der, expected]) => ({ name, text: b64(der), class: expected, canonical: expected === 'malformed' ? null : b64(der) }));

// ── text: the same key spelled differently, and text that is no key ────────
const k = b64(p256.der); // 91 bytes: ends in "=="
const k384 = b64(p384.der); // 120 bytes: no padding
const lines = (s, n = 64) => s.match(new RegExp(`.{1,${n}}`, 'g'));
const pem = (s, eol = '\n') => ['-----BEGIN PUBLIC KEY-----', ...lines(s), '-----END PUBLIC KEY-----', ''].join(eol);
const same = (name, text, key = k, cls = 'ec-p256') => ({ name, text, class: cls, canonical: key });
const bad = (name, text) => ({ name, text, class: 'malformed', canonical: null });
const urlSafe = (s) => s.replace(/\+/g, '-').replace(/\//g, '_');
const withPlusOrSlash = [b64(p521.der), b64(rsa), k384, k].find((s) => /[+/]/.test(s));
const textCases = [
  same('PEM, LF line ends', pem(k)),
  same('PEM, CRLF line ends', pem(k, '\r\n')),
  same('PEM, CR line ends', pem(k, '\r')),
  same('PEM, lines indented with spaces and tabs, spaces at line ends', pem(k).split('\n').map((l) => ` \t${l} \t`).join('\n')),
  same('one line with a line break at the end', `${k}\n`),
  same('padding left out', k.replace(/=+$/, '')),
  same('characters outside the alphabet are skipped (*, ., !, a no-break space, é, a form feed)', `${k.slice(0, 10)}*.!\u00a0é\f${k.slice(10)}`),
  same('spaces inside a line', `${k.slice(0, 20)}  ${k.slice(20)}`),
  same('P-384, PEM', pem(k384), k384, 'ec-p384'),
  bad('empty text', ''),
  bad('only spaces and line breaks', ' \n\t\r\n '),
  bad('only PEM armour', '-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n'),
  bad('one "=" where two are needed', k.replace(/==$/, '=')),
  bad('a data character after the padding', `${k}A`),
  bad('a third "="', `${k}=`),
  bad('"=" at the start', `=${k}`),
  bad('one character left over', `${k384}A`),
  bad('the URL-safe alphabet (- and _ are skipped, so other bytes come out)', urlSafe(withPlusOrSlash)),
  bad('a form feed, not a line break, before the END line (the armour becomes data)', `-----BEGIN PUBLIC KEY-----\n${k}\f-----END PUBLIC KEY-----`),
  bad('a no-break space before the BEGIN line (the armour becomes data)', `\u00a0-----BEGIN PUBLIC KEY-----\n${k}\n-----END PUBLIC KEY-----`),
  bad('a line of four dashes is not armour', `----\n${k}\n----`.replace(k, `${k}AAAA`)),
  bad('text that is not Base64', '!!not-base64!!'),
];
const cases = [...derCases, ...textCases];

const out = {
  about: [
    'Public keys as text and the class every platform must give each one: ec-p256 / ec-p384 / ec-p521 = a signing',
    'key; unknown = a well-formed key of a kind the library does not verify with (skipped in a signing-key set);',
    'malformed = not a usable key (a set that holds one is refused). `canonical` is the one text form of the key',
    '(Base64 of its DER bytes), null for a malformed one.',
    'Text to bytes: UTF-8 bytes, split at CR and LF, SP and TAB stripped from the ends of each line, empty lines and',
    'lines starting with five dashes dropped, the rest joined; Base64 with the alphabet A-Z a-z 0-9 + /, every other',
    'byte except = skipped, padding optional.',
    'Read by the server (SpkiClassesParityTest), the Android library (SpkiClassesParityTest on the JVM,',
    'SignatureVectorsDeviceTest on a device) and the iOS library (SpkiClassesParityTests).',
    'Frozen in released apps: `malformed` never gains or loses a key; a later library may only give a key that is',
    '`unknown` here a class of its own. `fieldPrimes` are the primes the readers compare coordinates with.',
    'Written by scripts/gen-spki-classes.mjs.',
  ],
  fieldPrimes: PRIMES,
  cases,
};
fs.writeFileSync(OUT, `${JSON.stringify(out, null, 2)}\n`);
console.log(`${path.relative(ROOT, OUT)}: ${cases.length} cases`);
