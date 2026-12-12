# PinVault — Cryptographic inventory

Which public-key algorithms PinVault depends on, where each one is fixed, and
what it takes to change it. Written for the question every algorithm
transition starts with (leaving ECDSA P-256, post-quantum signatures, hybrid
key exchange): *what do we use, and which of it can be changed without
shipping a new app?*

This file describes the code as it is. It makes no claim about which
algorithm is weak or when.

## How this file is kept true

- **Class tests.** `CryptoInventoryTest` (server, Android library) and
  `CryptoInventoryTests` (iOS library) scan the sources for every place a
  public-key algorithm, key type, key size, cipher or TLS context is named and
  compare the result with a list (`crypto-inventory.txt` next to each test). A
  line that appears, disappears or changes fails the test. After a deliberate
  change, update this file when an algorithm, key type or size changed, then
  rewrite the list with `UPDATE_CRYPTO_INVENTORY=1` (each test's comment has
  the command).
- **Shared signature vectors.**
  `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json`
  holds public keys and signatures made by OpenSSL and by the JDK. The server,
  the Android library (on the JVM and, as `SignatureVectorsDeviceTest`, on a
  device) and the iOS library all answer it. Regenerate with
  `node scripts/gen-signature-vectors.mjs`.
- **Shared key cases.** `parity/spki-classes.json` holds public keys in every
  shape the key reader has to sort (and text that is no key), with the class
  each must get; the same three platforms answer it. Regenerate with
  `node scripts/gen-spki-classes.mjs`.
- **A device scenario.** `sample-e2e` U02 runs the sample apps against a
  server whose signing key is P-384 (see "P-384 signing keys" below).

## Summary

"Recorded traffic" = whether someone who records the traffic today gains
something if the algorithm is broken later. "Forgery" = what breaking the
algorithm allows from that day on.

| What | Algorithm today | Fixed where | To change it | Recorded traffic | Forgery |
|---|---|---|---|---|---|
| Config, signing-key set and vault file signatures | ECDSA on P-256 / P-384 / P-521, DER; SHA-256, or the curve's own digest; server makes P-256 keys and signs with SHA-256 | Public keys compiled into the app; algorithms fixed in both libraries | Another of the three curves: server key + app release. Another algorithm: library release | Nothing secret is signed | Forged pins and vault files, if the pinned TLS connection is also defeated |
| Recovery keys (sign the signing-key set) | Same | Compiled into the app | App release | — | A forged key set |
| Config API TLS certificate (the app's bootstrap pins) | RSA 2048, self-signed | Pins compiled into the app; key on the server | An offline backup pin already in the app, or an app release | Depends on the key exchange (below) | Impersonating the Config API |
| Server CA, client CA, recovery listener certificate | EC P-256, `SHA256withECDSA` | `CertificateService` | No option today; the server CA's pin is compiled into the app | — | Forged server or client certificates |
| Generated host certificates, server-made client keys (P12 path) | RSA 2048 | `CertificateService` | No option today | — | — |
| Device identity key (mTLS, attestation report, `PinVault-Proof`), per-round attestation key | EC P-256, in the hardware keystore where there is one | Both libraries | Library release; bounded by what the device's hardware can hold | — | Impersonating a device |
| End-to-end and screen-lock vault keys | RSA 2048, OAEP (SHA-256) wrapping an AES-256-GCM key | Both libraries; the envelope has no version or algorithm field | The `algorithm` field of key registration can name another scheme; the envelope format has to change with it | **Yes: file contents** | — |
| iOS: wrapping of the stores' keys | ECIES on a Secure Enclave P-256 key | iOS library | Library release | No (never leaves the device) | — |
| `PinVault-Token` | ES256 (P-256) or HS256 | Server setting `PINVAULT_TOKEN_ALG` | Server setting | — | Forged tokens until they expire (short-lived) |
| TLS key exchange | Whatever the platform negotiates | Nowhere: neither library nor the server restricts groups | Platform (OS, JDK) | **Yes: everything sent over it**, including long-lived secrets (API keys, vault tokens, enrollment codes) | — |
| TLS signature schemes offered by the server | Allow-list | `TlsHardening` | Edit the list | — | — |
| Pins | SHA-256 over SubjectPublicKeyInfo | Both libraries, server | Not tied to a key algorithm | — | — |
| Stored data, at-rest encryption | AES-256-GCM, HMAC-SHA256 | — | — | — | — |
| Attestation chains (Android key attestation, Play Integrity, App Attest) | Set by Google and Apple | Their roots | Not ours to change | — | — |

## Signatures on configs, key sets and vault files

One verifier on each platform checks all three:
`crypto/ConfigSignatureVerifier.kt` (Android),
`Crypto/ConfigSignatureVerifier.swift` (iOS), `SigningKeys` in
`service/signing/ConfigSigner.kt` (server).

### What a key is

One reader, the same on the server and in both libraries (`SpkiKeys`), decides
from the bytes what a public key is, before any provider sees it. The shared
cases are `parity/spki-classes.json`.

- **Text to bytes.** UTF-8 bytes, split at CR and LF; SP and TAB removed;
  empty lines and lines starting with `-----` dropped. Base64 with the
  alphabet `A–Z a–z 0–9 + /`; any other byte except `=` is skipped; padding
  is optional.
- **Structure.** A SubjectPublicKeyInfo in strict DER, with nothing after it.
- **A signing key** is `id-ecPublicKey` with the curve named `prime256v1`,
  `secp384r1` or `secp521r1` and an uncompressed point on that curve.
- **Not a key (malformed):** text that does not decode, anything that is not
  that structure, an EC key whose curve is not given by name (explicit
  parameters, none, NULL), and a point on one of the three curves that is
  compressed, of the wrong length or not on the curve.
- **A key of another kind (unknown):** everything else that is well formed —
  RSA, Ed25519, another named curve, an algorithm nobody knows yet.
- **Help, not a rule (server only).** For a malformed key that is a P-256,
  P-384 or P-521 key written with a compressed point or explicit parameters,
  `signing/KeyForms` (BouncyCastle) works out the same key in the standard form
  for error messages, the setup wizard and `--preflight`
  (`signing-keys.sh normalize` does it with OpenSSL 3). It decides nothing:
  such a key is still refused everywhere until the operator puts the standard
  text in its place.

The canonical text of a key is the Base64 of its DER bytes on one line.

This rule is frozen in released apps: "malformed" never gains or loses a key,
and a later library may only give a key that is "unknown" today a kind of its
own.

### Signatures

- **Signature:** ECDSA, DER-encoded, Base64.
- **Digest:** SHA-256 on every curve; the libraries also verify the curve's
  own digest (SHA-384 for P-384, SHA-512 for P-521). The server signs with
  SHA-256, which is what every released library verifies, unless a signer's
  digest setting is `curve` (`SIGNING_KEY_DIGEST`, `PKCS11_DIGEST`,
  `SIGNER_DIGEST`): then with the digest of that signer's curve, for a key
  whose holder signs with nothing else. Recovery signatures on a key set are
  counted by the server with SHA-256 only.
- **No algorithm field.** The envelope carries `payload`, `signature`,
  `keyId` and `signatures[]` (`keyId` is an unsigned hint that only orders
  the attempts). The algorithm follows from the key. Unknown fields in a
  signature entry or in a key set are ignored.
- **Several signers:** every entry (the first 16) is tried against every
  trusted key; `requiredSignatures` counts distinct keys, whatever their
  curve.
- **Where the keys come from:** `signaturePublicKeys` and
  `recoveryPublicKeys` compiled into the app. A signing-key set signed by the
  recovery keys can replace the signing keys over the air.
- **What a key set cannot do:** it is only as strong as the recovery keys in
  the app, and a fresh install knows no key set and trusts the compiled-in
  signing keys. Retiring an algorithm for good therefore needs an app release
  with new signing and recovery keys.

### The payload's shape

Every signed JSON text (a signing-key set, a signed config, a signed view)
is held to one structural rule right after its signatures verify and
before any field is read — server, Android and iOS alike (`SignedJson`,
shared cases `Fixtures/parity/strict-signed-json.json`): well-formed UTF-8
of at most 1 MiB, a top-level object, no key twice in one object (after
unescaping), nesting at most 8 deep, printable-ASCII keys of at most 128
characters; `version` / `issuedAt` / `expiresAt` integers,
`requiredSignatures` / `clientCertVersion` integers or null, `forceUpdate` /
`mtls` booleans, `type` / `hostname` / `configApiId` strings, `keys` /
`sha256` / `trustRoots` / `configApiIds` arrays of strings, wherever they
appear. A wire rule from the 2026-12-12 review on: new fields and custom
`SignedConfigSource` backends are held to it too. (Apple's decoders keep the
first of two equal keys, Gson and kotlinx the last; one signed text was two
sets.) A key set may also rise at most 1,000,000 versions above the set in
force (the first set is exempt).

### Keys the library does not verify with

- **In a signing-key set** a key of an unknown kind is skipped: it signs
  nothing, and the set is taken when it has as many keys the library verifies
  with as it requires. A malformed key refuses the set. Libraries up to
  2.17.1 refuse a set that holds any key that is not EC, and the config
  response it arrived in; a client that skips says so with the `keykinds`
  feature (`X-PinVault-Features`).
- **The server** accepts and publishes only sets whose keys are all signing
  keys: it does not relay a key it cannot check itself.
- **Compiled into the app** such a key signs nothing. A block that requires
  more signatures than it has usable signing keys fails at start.
- **The trust anchors' fingerprint** (what decides whether the device's
  version floors still apply) lists every compiled-in key that is a key at
  all, usable or not, so a library that later learns a kind computes the same
  value.
- **A stored key set whose key list the library refuses** (after an upgrade
  of the library) does not bring the compiled-in keys back: nothing is
  verified for that Config API until a set with a higher version arrives.

### P-384 signing keys

Both libraries verify with a P-384 (and P-521) key. The server signs with
whatever key its key file holds, with SHA-256. It generates a P-256 key
unless told P-384 (`SIGNING_KEY_CURVE`, `PKCS11_KEY_CURVE`; never a P-521
key, and never in place of a key that exists), and its helper scripts make
either (`--curve P-384`) and sign with SHA-256 whatever the curve.

An external signer's output is read by its key's curve: DER, read strictly,
or r||s of exactly twice the field size (64, 96 or 132 bytes), then written
again as minimal DER, the form devices verify.

Checked on devices (`sample-e2e` U02, with library sources equal to the
2.16.0 release): against a server signing with a P-384 key, the sample app
accepts the first config, an updated config and a signed vault file, and an
app built with a different P-384 key refuses to start. Android 7 (API 24),
Android 9 (API 28) and the iOS simulator.

A P-384 key held where the signer insists on SHA-384 (AWS KMS, Google Cloud
KMS) works with libraries that verify SHA-384, not with 2.17.1 and older:
`SIGNER_DIGEST=curve` on the server, and no such app left in the field.

An app release that carries other recovery keys is a *generation*
(`RECOVERY_GENERATIONS`): the server takes a signing-key set only when every
generation's recovery keys signed it and its compiled-in number of
signatures can be met. SECURE_OPERATIONS "Leaving P-256" has the steps.

### Releases up to 2.17.1: what each platform did with a key

Before the reader was shared, each platform asked its own provider. "reads" =
the key was taken as a signing key, "verifies" = a valid SHA-256 signature by
that key checked out.

| Key | Server (JDK 17 + BouncyCastle) | Android 7 | Android 9 | Android 13 | iOS |
|---|---|---|---|---|---|
| EC P-256, P-384, P-521 | reads, verifies | reads, verifies | reads, verifies | reads, verifies | reads, verifies |
| EC P-224 | reads, does not verify | reads, verifies | reads, verifies | reads, verifies | refused |
| EC secp256k1 | reads, does not verify | reads, does not verify | reads, does not verify | refused | refused |
| EC P-256, compressed point | reads, verifies | reads, verifies | reads, verifies | reads, verifies | refused |
| EC P-256, explicit curve parameters | reads, verifies | reads, verifies | reads, does not verify | refused | refused |
| RSA 2048, Ed25519 | refused | refused | refused | refused | refused |

Only the first row was the same everywhere, and only the first row is a
signing key now. **Use a named-curve P-256 or P-384 key with an uncompressed
point** (what `openssl ecparam -name … -genkey` and the server produce).

### Vault file signatures on a stored copy

A stored copy is checked again on every read with the keys trusted now, so a
copy needs a signature by a key that is still trusted. When the server
answers "not modified" for the version a device holds, it sends the file's
signatures again to a client that reads them there (`keykinds`); the device
keeps them next to the ones on record when they verify for its own copy.
After a signing-key rotation the copy then has a signature by the new key
before the old key is retired. Copies locked behind the screen lock are not
refreshed this way.

## TLS

- **Pinning** compares SHA-256 hashes of SubjectPublicKeyInfo and does not
  depend on the key's algorithm. The chain itself is validated by the
  platform (`PKIX` on Android, `SecTrust` on iOS), so a certificate is only
  usable if the platform's TLS stack understands its keys and signatures.
- **Protocol:** TLS 1.2 or 1.3. The libraries set no cipher suites and no
  key-exchange groups; the platform's TLS stack decides (Conscrypt through
  OkHttp on Android, `URLSession` on iOS). Nothing in PinVault prevents a
  hybrid post-quantum key exchange and nothing provides one.
- **Server:** JDK JSSE on JDK 17 with its defaults, plus an allow-list of
  signature schemes (`TlsHardening`). A scheme that is not on the list is
  not offered.

### Key exchange, measured (2026-12-09)

E2E T01 puts a recorder (`sample-e2e/lib/tlsGroupRecorder.js`) in front of a
site that accepts the hybrid group `X25519MLKEM768` and has the sample app
make a pinned request to it; T02 asks each server listener with a client that
offers the hybrid group and x25519 together (as iOS 26 and Chrome do).
Emulator and simulator images; a phone's Conscrypt module is updated through
Google Play, so a real device may differ from its emulator.

| Client | Offers | With a site that accepts the hybrid group |
|---|---|---|
| Android 7.0 (API 24) | TLS 1.2; secp256r1 only | TLS 1.2, secp256r1 |
| Android 9 (API 28) | TLS 1.2; x25519, secp256r1, secp384r1 | TLS 1.2, x25519 |
| Android 13 (API 33) | TLS 1.3 (x25519 share) | TLS 1.3, x25519 |
| Android 16 (API 36 and 36.1; Conscrypt module 360527520 / 361153320) | TLS 1.3 (x25519 share) | TLS 1.3, x25519 |
| iOS 18.0 simulator | TLS 1.3 (x25519 share) | TLS 1.3, x25519 |
| iOS 26.5 simulator | TLS 1.3 (X25519MLKEM768 + x25519 shares) | **TLS 1.3, X25519MLKEM768** — with a classical site x25519, no retry |

| Server | Answers the hybrid offer with |
|---|---|
| demo-server, every listener (JDK 17) | x25519 |
| demo-server, every listener, on the JDK 27 runtime image (`PINVAULT_RUNTIME_IMAGE`, no code change) | **X25519MLKEM768** — and iOS 26.5's pinned client agrees on it with the server (T01, third round) |
| A plain JSSE server on JDK 17 and on JDK 21 | x25519 (neither knows the hybrid group; JDK 27 adds it, on by default — JEP 527) |
| nginx 1.31 (OpenSSL 3.5.9), defaults | X25519MLKEM768 |
| Caddy 2.11.2, defaults | X25519MLKEM768 |

So today the pinned client takes whatever the platform offers: iOS 26 gets
the hybrid group from any server that speaks it, no Android version measured
offers it to apps. The reference server speaks it once it runs on JDK 27
(sample-host `PINVAULT_RUNTIME_IMAGE`, demo-server compose build arg
`RUNTIME_IMAGE`; the default image stays JDK 17). A hybrid connection needs both ends; for the server side
see SECURE_OPERATIONS "Secrets in recorded traffic".

## The server's own certificates

| Certificate | Key | Signed with |
|---|---|---|
| Config API / management / host / mock TLS certificate and its backup key | RSA 2048, or RSA 3072 (`SERVER_CERT_KEY`) | self-signed, by the key |
| Same-key renewal of that certificate | the existing key | by the key |
| Server CA (active and backup) | EC P-256, or P-384 (`SERVER_CA_CURVE`) | self-signed, by the key |
| Recovery listener certificate | EC P-256, whatever the CA's curve | server CA, by the CA's key |
| Client CA | EC P-256, or P-384 (`CLIENT_CA_CURVE`) | self-signed, by the key |
| Client certificate issued for a CSR | the device's key (RSA 2048–4096, or EC P-256 / P-384) | client CA, by the CA's key |
| Client certificate with a server-made key (P12 path) | RSA 2048 | client CA, by the CA's key |

"By the key" is one rule (`CertificateService.signatureAlgorithm`): the digest
that goes with the signing key — EC P-256 with SHA-256, P-384 with SHA-384,
P-521 with SHA-512 (the curve compared in full, never by its size: another
256-bit curve is refused); RSA from 2048 to below 3072 bits with SHA-256, from
3072 with SHA-384; RSA below 2048 bits is refused (2026-12-10). A key of any
other kind is refused by name. Key kinds shown on cards and in the setup report
are read by OID (`KeyKind`). With the keys the server makes by
default nothing changed; a self-signed certificate over an *uploaded* RSA
3072+ or P-384 key is signed with SHA-384 from its next renewal on.

The three settings are read only when a key is generated, never applied to a
keystore that exists, and a CA is generated only when the server starts (not
while it runs). A TLS certificate's key is never EC here, and the recovery
listener's leaf stays on P-256 under a P-384 CA: Android 7.0 offers only
P-256 in a TLS handshake. SECURE_OPERATIONS "The server's own keys on P-384
or RSA 3072" has the steps for an installation that runs.

An uploaded keystore keeps whatever key it holds.

On the device, an issued chain is checked with the platform's certificate
verification on Android and by `CertificateSignature` on iOS, which knows
ECDSA and RSA PKCS#1 v1.5 with SHA-256, SHA-384 and SHA-512 (and RSA with
SHA-1), over EC P-256 / P-384 / P-521 and RSA keys.

## Keys made on the device

| Key | Type | Used for |
|---|---|---|
| Client identity key | EC P-256 (`secp256r1`), hardware-backed where available | CSR (`ecdsa-with-SHA256`), mTLS, attestation report signature, `PinVault-Proof` (ES256) |
| Per-round attestation key (Android) | EC P-256 | Fresh key attestation |
| End-to-end vault key | RSA 2048, OAEP | Unwrapping the file key |
| Screen-lock (`user_auth`) vault key | RSA 2048, OAEP, user authentication required | Unwrapping the file key after the prompt |
| iOS store-key wrap | EC P-256 in the Secure Enclave, ECIES | Protecting the stores' AES and HMAC keys |

Which key types a device's secure hardware can generate differs by platform
and OS version. Check the platform's documentation before moving one of
these keys to another type: a type the hardware cannot hold means a software
key.

## Tokens and proofs

- `PinVault-Token`: a JWT signed ES256 (P-256) or HS256
  (`PINVAULT_TOKEN_ALG`); verification accepts only those two.
- `PinVault-Proof`: a DPoP-style JWT, ES256 with the device's P-256 identity
  key; both ends are fixed to P-256.
- Attestation report: signed with the identity key (`SHA256withECDSA`); the
  server requires a 256-bit EC key.
- Enrollment tokens and codes are random values compared by hash; no public
  key is involved.

## Changing an algorithm today

| Change | Needs |
|---|---|
| Signing key P-256 → P-384 | A second signer on P-384 (`SIGNING_KEY_CURVE_NEXT=P-384`), the new public key in the app (an app release, or a key set for devices that already run). SECURE_OPERATIONS "Leaving P-256" |
| Recovery keys P-256 → P-384 | An app release with the new keys, declared to the server as a generation; a published key set signed for both generations before that release ships |
| Signing with SHA-384 | A signer's digest setting `curve` with a P-384 key. Libraries from 2.18.0 verify it; 2.17.1 and older refuse it |
| A signing key that is not EC | A library release that verifies with it. Libraries from 2.18.0 skip such a key in a key set; 2.17.1 and older refuse the set |
| Server CA or client CA on P-384 | `SERVER_CA_CURVE` / `CLIENT_CA_CURVE` on a new installation. On one that runs: a new server CA means new pins in the app, a new client CA means devices enroll again (and its pin in the app first, where `clientCaPins` is set) |
| The server's TLS keys on RSA 3072 | `SERVER_CERT_KEY=rsa-3072` and two rotations; for the Config API's own certificate an app release in between (its pins are compiled in) |
| Hybrid key exchange | A TLS stack that offers it on both ends; PinVault does not choose groups |
| Vault key that is not RSA | A library release and a new envelope format |
