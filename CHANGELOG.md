# Changelog

## Unreleased — outside review 2026-12-17 and the scan after it: a WebSocket's `Host` on React Native iOS, text in a method or header that writes request lines of its own, stale approvals, a client id that is another identity's device

- **Security: React Native iOS: a WebSocket may not set `Host`, `PinVault-Token` or
  `PinVault-Proof`.** 2.19.0 refused these on `fetch` / XHR, on Android's WebSocket and
  in Flutter, and left the iOS WebSocket out. SocketRocket writes `Host` from the URL
  first and the request's own header fields after it, so
  `new WebSocket('wss://pinned.example.com/ws', null, {headers: {Host: 'other.example.org'}})`
  sent the upgrade — over the connection pinned for `pinned.example.com`, with that
  host's cookies and, on a token host, its `PinVault-Token` — to whichever site a
  shared proxy or CDN serves under the header's name. Such a socket now fails before
  it connects (`onerror` / `onclose`), in every build. **Changed behaviour:** a
  `PinVault-Token` / `PinVault-Proof` set from JS on an iOS WebSocket used to be dropped
  silently; it now fails the socket, as on Android.
- **Security: server: an approved settings import does not relax a vault file that was
  saved again.** The import's vault lines compared access policy and encryption only.
  A relaxation asked against a placeholder (`token, at_rest` → `public, plain`) was
  still applied after a secret had been uploaded under the same name and the same
  strict policy — what a direct policy change refuses since 2.19.0. The card now
  names the file's version (`v3: token, at_rest`), an approval after the file moved
  is `409` (stale), and the write itself checks the version inside the store's
  transaction.
- **Security: server: a vault token request is for the file its card shows.** With
  two-person approval the request for a token is approved first and run by its
  requester later, up to `APPROVAL_TTL_HOURS` (24 h) later, and nothing was compared at
  that run. An approval obtained while the name held a harmless file (or no file: the
  gate answered before the handler's "upload it first") minted a token for whatever
  was under the name at the run — also after the file had been deleted, which revokes
  its tokens exactly so that a later file under the name is not opened by them. Now:
  no approval is asked for a name with no file and no alias (`404 vault_file_not_found`);
  the card names the file or alias with version, access policy and encryption; and
  that state is compared at the approval AND at the run (`409 change_stale`, the
  request becomes stale). **Changed behaviour:** a token request waiting while its
  file is uploaded again has to be asked again.
- **Security: React Native: a method or a header that would write lines of its own is
  refused.** The guard on `fetch` / XHR / `WebSocket` looked for the three header names
  above and nothing else, and the text around them reaches the wire as it is on an
  HTTP/1.1 connection:
  - iOS (`fetch`, XHR, `WebSocket`): a header NAME is any string to `URLRequest`.
    `"Host "` went out as `Host : other`, and a name with a line break in it
    (`"X-A: b\r\nHost"`) wrote a second `Host:` line.
  - Android (`fetch`, XHR): React Native checks a header's name and takes its VALUE
    unchanged; `"b\r\nHost: other"` wrote a `Host:` line ahead of OkHttp's own, and
    the guard saw no `Host` header.
  - both: the METHOD opens the request line and neither platform checks it;
    `"GET /x HTTP/1.1\r\nHost: other\r\nX:"` wrote a request line and a `Host` of its
    own.
  A method and a header name must now be an HTTP token, and a value may hold no control
  character other than a tab; anything else fails the request before it is sent
  (`PinVault.fetch` and Flutter's WebSocket already asked for this). Seen with the
  platforms' own HTTP clients against a plain listener, not through an app on a device.
  HTTP/2 connections were not affected. **Changed behaviour:** a request from JS with
  such a method, name or value fails instead of being sent.
- **Security: server: a client id may not be the device another active identity is
  enrolled for.** A certificate whose client id is a device id proves that device, and
  the one-identity-per-device rule looked one way only (a device id against the other
  identities). A token for client id `X` used from another phone, or a certificate an
  administrator generated or uploaded under `X`, went through while another active
  identity was enrolled for device `X` — and stood for that device: its `token_mtls`
  files, its E2E and user-auth keys, its host list. The statement that writes the
  identity now refuses it (`409 device_already_enrolled`; enrollment and
  `POST /api/v1/client-certs/generate` / `upload` check first and say which identity
  holds the device, `heldBy`). An identity that only claimed the device blocks too,
  until a token bound to the device takes the claim (2.19.0). Revoke the holder
  first. **Changed behaviour:** such an enrollment, generation or upload is refused;
  certificate renewal is not affected.
- **Security: server: the approval card of a certificate or an enrollment token says
  whose identity it is.** Both cards said "a new identity" whatever the client id was,
  and both run when their requester sends them again, up to a day after the approval,
  with nothing compared then. Under a client id that is an active identity, a
  generated certificate replaces it at once and a token lets its holder enroll in its
  place. The cards now name the identity (certificate, when it was enrolled, its
  device) and say what replacing it does; a token card says when the id is another
  identity's device; and the identity under the id is compared at the approval and at
  the requester's run (`409 change_stale`). No approval is asked for a certificate
  that would be refused.
- **Security: server: the audit chain's separator is kept out of the fields it
  separates.** The chain hash puts the byte 0x1F before every field and a field could
  hold 0x1F itself, so two different entries (`"a\u001Fb", "c"` and `"a", "b\u001Fc"`)
  hashed alike and someone able to rewrite the database could turn one stored row
  into the other without breaking the chain. A new entry's fields now lose the
  separator before they are hashed and stored (taken out, not refused: the audit
  never fails to record), and the webhook sends what the entry holds. Existing chains
  verify as before. Low: it needed text of the attacker's choice in a field and write
  access to the database.
- **iOS, React Native, Flutter: `deviceId()` answers the id the library sends.** The
  bridges read `identifierForVendor` themselves, so after iOS changed it (a test build
  installed over another) JS / Dart showed a new id while the library kept sending the
  one it stored (2.20.0). New in the iOS library: `PinVault.shared.deviceId()` (async),
  which the bridges now call. The bridges therefore need the iOS library of this
  release.
- Tests: the React Native iOS test for the caller headers of `fetch` (2.19.0) sat in a
  helper class and never ran; it runs now.
- Samples: the React Native sample's test controls have two more WebSocket buttons, one
  with a `Host` header and one with `PinVault-Token`; both must close with the refusal
  (tried on an iOS simulator).
- Docs: an iOS app that reaches a self-signed Config API by host name may need one
  App Transport Security exception for that host (iOS, React Native and Flutter
  READMEs, SETUP); `tokenHosts` and `attestation` shown as security-file keys (README,
  GUIDE, ATTESTATION).
- E2E: Y07 has the vault token, the settings import and the enrollment token going
  stale; 12 tries a certificate under the enrolled phone's device id (409).

## 2.20.0 — 2026-12-14 — iOS keeps its device id for the life of the install; the app hears when the server does not bind its device id to the certificate

GitHub issue #6: a device whose device id no longer matches its certificate was
refused vault files and key registration for good, and never told.

- **iOS: the device id stays for the life of the install.** It was
  `identifierForVendor` read again at every start. Apple changes that value when a
  test build is installed from Xcode or with ad hoc distribution over another
  build; the app container stays, and with it the enrolled certificate the server
  had bound to the old id. From then on every vault download and the E2E key
  registration got `403 device_identity_mismatch` (an mTLS Config API checks
  `X-Device-Id` against the certificate). The id is now kept on the first read, next
  to the client certificates (excluded from backup, deleted with the app, its key
  `ThisDeviceOnly` in the Keychain), and sent from then on. When it cannot be read
  (the device has not been unlocked since it started) no id is sent, never the live
  vendor id, and nothing is remembered: the next call asks again. A stored value that
  is not a lowercase UUID is replaced. Installs that already drifted keep the id they
  read first after the update: they need one new enrollment.
- **iOS: no enrollment without a device id.** While the id cannot be read, `enroll`
  and `autoEnroll` fail before anything is sent ("This device's id cannot be read
  yet …"; the token is not spent). An enrollment without it was bound to no device id,
  or to `unknown-device`, and refused for the real id afterwards. macOS, which has no
  vendor id, enrolls as before.
- **Android, iOS: a new `ClientCertRenewalStatus`, `DEVICE_ID_NOT_BOUND`.** When the
  server answers `403 device_identity_mismatch` on a connection that presented the
  certificate loaded now, the app hears a `ClientCertRenewal` event with this status
  once per certificate, `failureReason` = `device_identity_mismatch` (the server's
  message is left out: it names the device id). Nothing is deleted:
  `wipeVaultFilesOnRevocation()` does not fire, and a later `reenroll_required` of the
  same certificate is still reported and still wipes. The other causes besides the iOS
  drift are server decisions an administrator settles: another enrollment proved the
  device id and took it (`device_claim_displaced`), or `DEVICE_ID_BINDING=proven` with
  a device enrolled by an unbound token. Re-enrolling on the device alone does not
  help there (the server holds the id, or asks for a proof the device cannot give),
  so the library does not treat it as `REENROLL_REQUIRED`. A `when` / `switch` over
  `ClientCertRenewalStatus` without an `else` / `default` needs the new case. React
  Native and Flutter pass the status through as the string `DEVICE_ID_NOT_BOUND`.

## 2.19.0 — 2026-12-14 — one rule for signed JSON on every platform; a device id is proven, not claimed; stale vault approval cards; key-set version jumps; vault signatures one per key; iOS applyTo drops URLProtocols; only the library's token on token hosts

Review 2026-12-12 (an outside assessment; findings checked in code, fixed as
follows):

- **Security: server, Android, iOS: signed JSON is read by one rule.** A signing-key
  set, a signed config and a signed view were read by four parsers: Apple's keep the
  FIRST of two equal keys, Gson and kotlinx the LAST. A recovery-signed set with two
  `keys` members showed the second approver the server's signers, passed
  `--preflight`, kept Android on them — and put the first list in force on every
  iPhone. Every signed JSON text is now held to `SignedJson` (server, Android, iOS;
  shared cases `Fixtures/parity/strict-signed-json.json`) before any field is read:
  well-formed UTF-8 of at most 1 MiB, a top-level object, no key twice in one object
  (compared after unescaping), nesting at most 8 deep, printable-ASCII keys of at most
  128 characters, and plain JSON types for the members the libraries read (Gson read
  `"5"` and `"true"`, iOS refused them; a `configApiId` that is not a string is now
  refused on both). The upload, the approval card, the published-set problems
  (start-up log, signing status, preflight) and `signing-keys.sh sign` refuse such a
  set; a device refuses it offered and blocks verification until a newer set when it
  is stored.
- **Security: server: a proven enrollment takes a device id from an identity that
  only claimed it.** A `deviceUid` sent at enrollment (an unbound token, a shared code)
  held the device against the device itself (`409 device_already_enrolled` for a token
  bound to it). A bound token, or a passing key attestation with the app binding under
  a verified-boot requirement, now takes the device id from identities that only
  claimed it, in the transaction that writes its own row: the claim leaves
  `client_certs` and `client_identities`, the claimant's `identity_devices` rows for
  the device go, the device's E2E / user-auth keys are deleted (the device registers
  again), vault tokens stay; audited `device_claim_displaced`. Never in open mode,
  never over a proven holder or an open-mode row. Over mTLS an administrator's
  `forcePass` and annotations go only to a certificate that proves the device id
  (`attestation_override_unproven`). Writing a client id's row again (a server-made P12
  generated for it) keeps the device it had proven in what a revocation cuts off
  (`superseded`), and revocation and the revoked-device check now use one rule.
  `DEVICE_ID_BINDING=proven` (default `bound`) asks every certificate-to-device check
  for a proven device id.
- **Security: server: a vault policy or delete card goes stale when the file changed.**
  A policy request described against a harmless v1 opened a secret v2 uploaded in
  between; both cards now record the file's state and answer `409 change_stale`.
- **Security: server, Android, iOS: a signing-key set may not jump more than a million
  versions** above the one in force (the first set is exempt): versions never go back
  down, so one stray version left devices on their old set for good. A published set
  that already did so is reported (`version_jump`).
- **Security: Android, iOS: a stored vault copy keeps one signature per key.** Sixteen
  "not modified" answers, each with a fresh signature by key A, pushed key B's entry
  out of the record, and the copy was deleted when A was revoked. iOS also deleted a
  valid copy as tampered with while the key set was below its floor; it now reports
  `storageUnavailable` (as Android), and iOS fetches of one file no longer interleave.
- **Security: iOS: `applyTo(_ configuration:)` drops the app's URLProtocols**, which
  answered pinned requests themselves (no pin check, the token in their hands).
- **Security: Android, iOS, React Native: only the library's token and proof.** With no
  token of its own the library left a caller's `PinVault-Token` on a token host's
  request, and Android signed a hardware-key proof over it. React Native's global
  fetch / XHR now refuses a caller's `Host`, `PinVault-Token` and `PinVault-Proof`, as
  `PinVault.fetch` does.
- **Security: server: an `Error` inside a database transaction rolls it back** instead
  of committing half of it.

- **Security: server: a vault file's "not modified" answer no longer signs an
  `end_to_end` / `user_auth` file for a device without a key on file.** The 304
  carried the file's signatures (over the plaintext) to a client that sent
  `keykinds`, before the device-key check the 200 makes; a leaked token and device
  id, without the device key, got a signature to test guesses of a short file's
  content against offline. The signatures now go only where the 200 would wrap
  the file (key on file; a user-auth key this server would accept).
- **Security: server: an alias goes with its vault file.** Deleting a file left its
  aliases in place, answering with nothing — and then, silently, with whatever was
  uploaded later under the same name (another file, perhaps public), with no
  approval card naming them. `VaultFileStore.delete` now removes the aliases that
  answer with the file in the same transaction (their tokens revoked, their version
  watermarks kept: a re-created alias continues its counter). Aliases an earlier
  server left behind are removed when a file of their target's name is uploaded;
  the upload card and the audit name them. `StoreInvariantsTest` lists
  `vault_aliases`. Panel: the delete confirmation says so.
- **Security: Android, iOS: a start (init) that `reset()` let go of applies
  nothing.** While `init` retried a backend that did not answer, a `reset()` (log
  out, identity revoked) closed the clients and emptied the store — and the old
  init, on finishing, loaded the verified config back into those clients, wrote
  it to the store and (Android) started attestation and registered device keys.
  The updater of a retired block (`SSLCertificateUpdater.retire`, called by
  `ConfigApiClient.retire`) now stops fetching between attempts and writes nothing
  to the clients or the store; the abandoned start stops before each later step
  and uses only the clients it built (Android could reach the newer start's).
  It answers `Failed` ("PinVault was reset while this init was running").

## 2.18.0 — 2026-12-11 — the server on JDK 27 speaks the hybrid post-quantum TLS key exchange; P-384 signing keys, server CAs and recovery-key generations; one rule for what a signing key is; a signing-key rotation keeps stored vault files; warnings for P-256 CA pins; check every pinned host now; a check before an upgrade; a connection event reports its own host's version

- **Server: SQLite connections are kept open and lent out again**
  (`store/ConnectionPool.kt`, with `DatabaseManager(keepOpen = true)` as the server
  runs). Every store call used to open its own connection (~0.2 ms against ~7 µs for
  the query). Load test (`demo-server/loadtest/RESULTS.md`): about a third less CPU
  per round; with pools for 2 processors the knee moved from 500 rounds/s past
  600/s, and registration from 400/s (p95 8.9 s) to clean at 400/s (p95 7.6 ms).
  A connection given back has its open transaction rolled back, auto-commit restored
  and its open statements closed; an old reference to it fails. Tests
  `ConnectionPoolTest`.
- **Security review 2026-12-10 of everything after 2.17.1** (report
  `qa-evidence/security-review-2026-12-10.md`, no high or medium finding). Server:
  a vault "not modified" reads and signs the file only within the download slots
  and signs an alias's own version; strict JSON types in a signing-key set
  (`SigningKeySetService.shapeProblem`, also judged for the published set), at most
  16 required signatures, 409 when a concurrent upload stored the version;
  `APP_REQUIRED_SIGNATURES` for the default generation; no start with a recovery
  key that is also a signer; the client CA fixed at start; key kinds by OID and RSA
  ≥ 2048 where the server signs over an uploaded key; the approval card keeps every
  signature entry's place; preflight sweeps leftovers, checks free space, reports a
  failed delete and deletes its copy on shutdown. Libraries (Android and iOS): a 304
  keeps only signatures that verify one by one, one per key (`vaultEntriesThatVerify`),
  a copy dropped during the refresh is an integrity failure and the fetch answers
  `Failed`, a stored set over 32 keys or
  asking for more than 16 signatures blocks instead of falling back, blocks above 16
  fail at start, the 2.17.1 fingerprint (`legacyAnchorsFingerprint`, iOS also
  `legacyRecoveryFingerprint`) keeps watermarks and the key-set floor across the
  upgrade (Android: also the key-set version on record, so the first offline start
  still enforces a missing set). `signing-keys.sh sign` shows what it signs. E2E U06,
  U05 (leftover copy).
- **Server: a check before an upgrade.** `pinvault-demo-server --preflight`
  (sample-host: `./scripts/preflight.sh`, which builds the new image first) runs
  this version's start-up on a copy of the data (SQLite backup, saved settings,
  `certs/`, local signing keys; `PREFLIGHT_WORK_DIR`, deleted afterwards) up to
  where a normal start listens: nothing listened on, no webhook, no HSM key
  generated, the data not touched. It reports what a start would refuse (in the
  start's own words), a key or CA it would make, a client truststore it would
  point at another CA, and what devices hold against the published signing-key
  set; exit 1 on any `FAIL`. The published set is judged by one rule
  (`SigningKeySetService.publishedSetProblems`) for the start-up log, the signing
  status (`keySet.problems`), the setup wizard (new item "Published key set":
  fail when apps on this release refuse it, warn when only older apps may) and
  the check. A key the devices do not read is named with its standard form when
  the same key can be written in one (`signing/KeyForms`, messages only;
  `signing-keys.sh normalize`). A command signer's Base64 output may come in
  lines. Tests `PreflightTest`, `KeyFormsTest`; E2E U05.
- **Server: the runtime JDK can be chosen; on JDK 27 every listener speaks the
  post-quantum hybrid key exchange.** `PINVAULT_RUNTIME_IMAGE` (sample-host
  `.env`; demo-server compose build arg `RUNTIME_IMAGE`) picks the JRE image;
  empty keeps the pinned JDK 17 one. On `eclipse-temurin:27-jre` the Config API
  (TLS and mTLS), recovery door and management HTTPS listeners answer a client
  that offers `X25519MLKEM768` with it, without a code change; iOS 26's pinned
  client agrees on it with the server (E2E T01 has a third round against the
  server itself). Android and older clients keep x25519. **Command signer:**
  `SIGNER_INPUT=digest-padded` (see the P-384 entry below).
- **Measured: which TLS key exchange the phones and the server agree on.**
  E2E T01 (a pinned request to a site that accepts the post-quantum hybrid
  group `X25519MLKEM768`, through a recorder that reads the ClientHello and
  ServerHello) and T02 (every server listener, no device). iOS 26 offers the
  hybrid group and the pinned client takes it; Android 7 to 16 do not offer it;
  the server (JDK 17) answers x25519 on every listener, nginx and Caddy in
  front would answer with the hybrid group. Table in CRYPTO_INVENTORY "Key
  exchange, measured"; what a proxy costs per listener in SECURE_OPERATIONS
  "Secrets in recorded traffic". Nothing in the libraries or the server
  changed.
- **Dashboard: the setup wizard's Certificates step names each key's kind,**
  in a new "Key" column and on the Config API and mTLS cards (RSA 2048 /
  RSA 3072 for the Config API certificate and its stored backup, EC P-256 /
  P-384 for the client CA and the recovery door's CA). **SECURE_OPERATIONS:
  "Secrets in recorded traffic"** lists what crosses the network, how long it
  stays useful to someone who records TLS today and decrypts it later, and
  what to change (management key, vault tokens that never expire, server-made
  device keys, vault files without end-to-end encryption).
- **Server: the keys it makes for itself can be P-384 or RSA 3072, and a CA
  is never made while the server runs.** Nothing changes for a server that
  sets none of this. `CLIENT_CA_CURVE` and `SERVER_CA_CURVE` (`P-256`,
  `P-384`) are read when the server starts without that CA (the server CA
  pair: without either file; one made next to an existing one takes its
  curve); `SERVER_CERT_KEY` (`rsa-2048`, `rsa-3072`) when a TLS key is made
  — the first start, "generate with a new key", the new stored backup of a
  rotation. No keystore that exists is changed because of them, and a value
  that is none of the choices stops every start. A certificate is signed with
  the digest that goes with the signing key (`CertificateService.
  signatureAlgorithm`: P-384 and RSA 3072+ with SHA-384); with the default
  keys nothing differs, and a self-signed certificate over an **uploaded** RSA
  3072+ or P-384 key is signed with SHA-384 from its next renewal on. A TLS
  certificate's key is never EC and the recovery door's leaf stays P-256
  under a P-384 CA: Android 7.0 offers only P-256 in a TLS handshake.
  **CAs are made at start only:** a client or server CA file that went missing
  under a running server used to be made again by the next enrollment request
  (a new CA no certificate chains to and no app pins); it is an error now,
  and a CA file that holds no CA is left alone instead of being written
  over. The client truststore follows the CA in `client-ca.jks`, so a CA
  prepared ahead and put in place by hand is the one the listeners trust.
  `GET /api/v1/setup/certificates` gives each key's kind (`keyKind`, the
  stored backup's separately), certificate plans and their approval cards
  carry `keyKind` / `backupKeyKind`, the start-up output names the kinds,
  `offline-keygen.sh tls` takes `--key rsa-3072`. Runbooks: SECURE_OPERATIONS
  "The server's own keys on P-384 or RSA 3072" and a rewritten "Rotating the
  client CA" (the old steps no longer worked: the start refuses a missing CA,
  and apps with `clientCaPins` need the new pin first).
- **Server: P-384 signing keys as an option, and a way out of P-256 that is
  checked step by step.** Nothing changes for a server that sets none of
  this. **Keys:** `SIGNING_KEY_CURVE` / `PKCS11_KEY_CURVE` (`P-256`, `P-384`)
  choose the curve of a key generated here — a missing key file or HSM
  label, and "regenerate"; a key that exists is never replaced because of
  it, and a named signer reads its own variable (`local:next` →
  `SIGNING_KEY_CURVE_NEXT`). `signing-keys.sh gen`, `offline-keygen.sh keys`
  and `generate-signing-key.sh` take `--curve P-384`; `setup.sh` accepts
  P-384 and P-521 public keys. **Digest:** `SIGNING_KEY_DIGEST` /
  `PKCS11_DIGEST` / `SIGNER_DIGEST` are `sha256` (the default, verified by
  every released library on every curve) or `curve`, the digest of the key's
  curve, for a key whose holder signs with nothing else (AWS and Google KMS
  bind a P-384 key to SHA-384); `SIGNER_INPUT=digest` then sends that digest.
  Apps on a library up to 2.17.1 refuse such signatures; for them
  `SIGNER_INPUT=digest-padded` (P-384 / P-521 key, `SIGNER_DIGEST=sha256`)
  sends the SHA-256 digest zero-padded to the curve's digest length, which a
  KMS signs into a SHA-256 signature every released library verifies. **External
  signers:** the output is read by the key's curve (strict DER, or r||s of
  exactly 64 / 96 / 132 bytes) and written again as minimal DER; one r||s
  signature in 256 begins with the byte that also starts DER, and used to
  fail the signing. A `command` or `pkcs11` signer is asked for one signature
  at start: an answer that does not verify with its key and digest stops the
  start, an unreachable signer only logs a warning. **App generations:**
  `RECOVERY_GENERATIONS` names the app releases in the field that carry other
  recovery keys or another compiled-in number of signatures than
  `RECOVERY_PUBLIC_KEYS` describes. A signing-key set is taken only when
  every generation would take it (its recovery keys signed it, and the
  larger of the app's and the set's number of signatures can be met by the
  listed keys and by the active signers); the published set is judged again
  at every start and in `GET /api/v1/signing/status` (`keySet.generations`,
  `satisfiedByCurrentSet`), and the dashboard shows it. `signing-keys.sh sign`
  adds a recovery signature to an existing set file, for keys held by
  different people. The approval cards name each key's kind, what every
  generation would make of the set, and the curve a regenerated key would be
  on; the status lists each signer's `keyClass` and `digest`. Runbook:
  SECURE_OPERATIONS "Leaving P-256: signing and recovery keys on P-384".
- **One rule for what a signing key is, on the server and in both
  libraries.** Until now each platform asked its own provider what a public
  key is, and they disagreed (a compressed point, a curve written as explicit
  parameters, P-224, secp256k1: taken by some Android versions and the
  server, never by iOS). `SpkiKeys` now decides from the bytes: an EC key on
  P-256, P-384 or P-521, strict DER, the curve named, the point uncompressed
  and on the curve; everything else is either a well-formed key of another
  kind or no key at all (`parity/spki-classes.json`, 75 shared cases; text to
  bytes is spelled out too, since the three Base64 readers differed).
  **Libraries:** signatures are verified with SHA-256 or the curve's own
  digest (SHA-384 for P-384, SHA-512 for P-521), so a P-384 key held where
  only SHA-384 can be asked for works; a key of an unknown kind in a
  signing-key set is skipped instead of refusing the set and the config
  response with it (announced as `keykinds` in `X-PinVault-Features`, sent
  with config, attestation and vault requests); a block that requires more
  signatures than it has usable signing keys fails at start instead of
  refusing every config later; the trust anchors' fingerprint lists every
  compiled-in key that is a key, so a library that later learns a kind
  computes the same value; a stored key set whose key list the library
  refuses no longer falls back to the compiled-in keys (nothing verifies
  until a newer set arrives). **Server:** signers, recovery keys and uploaded
  key sets are read by the same rule (a key the devices would not read stops
  the server at start, or the upload), a P-384 key file is signed with as it
  is, and a set published earlier with a non-standard key is reported at
  start. Keys in the standard form are not affected; see MIGRATION for the
  rest. Android: a `user_auth` copy whose signatures do not fit the record's
  two-byte length is refused instead of stored with a wrapped length.
- **A signing-key rotation no longer deletes stored vault files.** A stored
  copy is checked on every read with the keys trusted now, and carried only
  the signatures it was downloaded with, so retiring the old key deleted
  every copy. The server now sends a file's signatures again with a "not
  modified" answer (to a client that sends `keykinds` and holds the current
  version; from the signature cache, or signed once from the file), and the
  libraries keep them next to the ones on record when they verify for the
  stored copy by the keys trusted now — checked against the copy's own bytes
  and the version on record, never against anything in the answer. Copies
  locked behind the screen lock are not refreshed. Runbook: SECURE_OPERATIONS
  "Planned signing-key rotation".
- **A cryptographic inventory, kept true by tests.** `CRYPTO_INVENTORY.md`
  lists every public-key algorithm PinVault depends on (signing and recovery
  keys, the server's certificates and CAs, device keys, vault key wrapping,
  tokens, TLS), where each is fixed and what changing it takes. A class test
  on the server and in both libraries (`CryptoInventoryTest`,
  `CryptoInventoryTests`) fails when the code names an algorithm, key type or
  key size that is not on its list. Shared signature vectors
  (`parity/signature-vectors.json`, made by OpenSSL and the JDK; regenerate
  with `scripts/gen-signature-vectors.mjs`) hold the server, the Android
  library (JVM and device) and the iOS library to the same answers, and
  record what each platform does with keys that are not a named-curve P-256
  / P-384 / P-521 key: the platforms do not agree there, and Android versions
  do not agree with each other, so use a named curve with an uncompressed
  point. No behaviour changed. Checked on devices: a server signing with a
  P-384 key is accepted by the released libraries as they are (config,
  config update, vault file; Android 7 and 9, iOS simulator; E2E U02).
- **Server: pins read from a URL warn when Chrome's P-256 decision will break
  them.** Chrome stops trusting certification authority keys that use ECDSA
  P-256 on 15 March 2027, so sites that serve browsers will move to another
  CA, and a backup pin that is such a CA's (the default for a host added from
  a URL) will then match nothing; the next renewal with a new key leaves
  devices unable to connect. When the served chain is publicly trusted and a
  CA certificate in it has a P-256 key, `fetch-from-url` / `fetch-cert-url`
  and `server-tls-pins/fetch-from-url` answer `keyWarnings`
  (`p256_ca_distrusted_2027`, `issuer_backup_is_p256`, and
  `bootstrap_issuer_backup_is_p256` for the Config API's own pins, which apps
  carry compiled in) and `p256Cas`; the approval card shows them, the audit
  log keeps them (`pins_key_warning` for a host, not sent to the webhook;
  inside `bootstrap_pins_changed` for the Config API), and the dashboard
  turns them into plain-language warnings (TR/EN). Information only, never a
  refusal; private CAs get no dated warning. The key kind is read by OID
  (`KeyKind`): secp256k1, brainpool and explicit-parameter keys are never
  taken for P-256, and `certInfo` now reports an EC key's curve
  (`publicKeyCurve`) and size. Runbook: SECURE_OPERATIONS "Chrome stops
  trusting P-256 CA keys (2027-03-15)". E2E K16.
- **Server + dashboard: "check every pinned host now".** `POST
  /api/v1/pins/chain-scan` (setup wizard → Certificates → *Check every host
  now*) probes every pinned host once and compares its stored pins with the
  chain it serves by the device's rule: `matched` / `not_matching` /
  `unreachable` / `refused` / `wildcard` / `not_scanned` (only `not_matching`
  is a failure), `matchedBy` (`leaf` or `issuer`), `pinsNotServed` (counted,
  not judged: a declared backup key is never served), the chain's key kinds
  and the P-256 warnings for public chains; with `bootstrapUrl` the Config
  API's own pins too. Started by an operator only, one scan at a time and 30 s
  apart (`409 scan_running`, `429 scan_cooldown`), each target (address, port,
  SNI) probed once, at most 8 probes at a time on the scan's own threads (never
  the pin-write gate's), two minutes per round. Stores nothing: no signed-config
  cache drop, one `pins_chain_scan` audit entry with counts only, not sent to
  the webhook; `GET` answers the last result (`stale` when pins changed since).
  The live-check probe now tells a target the egress filter refused from one
  that did not answer (`refused`). E2E K17.
- **Server + dashboard: the host page says which stored pins are live.**
  `GET /api/v1/hosts/{hostname}/ping-remote` also answers `chainKeys` (the
  key of each served certificate, as the chain scan), `livePins` (stored pins
  devices would accept now) and `pinsNotServed`; the host page shows next to
  each pin whether the site serves it now and with which key, and warns when
  one live pin is left. `pinMatch` / `matchedVia: issuer` now follow the
  library's rule (`PinChain.issuerProblem`, as the live check and the chain
  scan): a stored pin of a served certificate that is not a CA the leaf
  chains to used to count as a match and no longer does.
- **Libraries: a connection event reports the version of its own host**
  (GitHub issue #5). `PinVaultConnectionEvent.Connection.pinVersion` (Android
  and iOS) and the `pinVersion` of the reporter's handshake report were the
  config's number, the highest version of all its hosts. With several hosts in
  one Config API every event carried the same number, so a pin rotation of a
  host below the top could not be seen on that host's dashboard page, and the
  reporter's duplicate filter did not start over for it. Now it is the version
  of the entry that decided the handshake (exact, `host:port` or wildcard);
  `0` for an entry without a version (static and bootstrap pins, which used to
  report a static config's own `version`) and when only a managed trust root
  covered the host. The type and the wire format are unchanged; dashboards
  show smaller numbers for devices on the new library, and the sample apps'
  event line `pin vN` now names the host's version. `ConfigUpdate.newVersion`
  is still the config's number (documented in GUIDE). E2E E10 and I09 wait for
  the host's version.
- **Dashboard: the Config API's version and the devices' version column say
  what they count.** A hint on the Config API's `v…` says it is the highest
  host version (adding a host may leave it unchanged, removing the
  highest-versioned host lowers it); one on the device tables of a host page
  says that apps on 2.17.1 or older report the Config API's number there.

## 2.17.1 — 2026-12-09 — 2.17.0 on every channel; server vault file migrations renumbered

- **The 2.17.0 libraries on every channel.** 2.17.0 reached Maven Central
  only (no Swift package tag, npm or pub.dev). 2.17.1 carries the same Android
  and iOS libraries and bridges, released to Maven Central, as tag `v2.17.1`
  for Swift Package Manager / CocoaPods, on npm and on pub.dev. Apps on
  Android 2.17.0 change nothing by moving to 2.17.1.
- **Server: the vault file migrations are V36 and V37.** They were added as
  V34 and V35, numbers PinVault Cloud already uses for its own tables: a
  server that has both would not start. A database that applied them from a
  build of `main` between 2026-12-08 and this release (or from the 2.17.0
  commit) needs their two rows taken out of `flyway_schema_history` and the
  columns and tables they made dropped (or start from a fresh database).
- Checked before the release: the full E2E suite on Android (PinVault_API28,
  with D05 R01 R07 R08 on PinVault_API33_Release) and on the iOS simulator.

## 2.17.0 — 2026-12-09 — Android and iOS the same at start, reset and recovery; vault files: edit text in the dashboard, save as, stored versions, aliases; revoking an identity cuts off the device its enrollment proved

- **Server and dashboard: a text vault file can be edited in the dashboard.**
  An administrator could upload a file but never read it back; that stays the
  default. A file switched to "editable in the dashboard" (`panel_editable`, on
  the policy request or `?editable=` on upload; named on the approval card) can
  be opened as text (`GET …/vault/{key}/content`: UTF-8, up to 256 KiB, each
  read audited as `vault_file_viewed`). **Save** writes the next version of the
  same file and names the version it edited (`?ifVersion=`): when someone saved
  in between it is refused (`409 version_conflict`) and nothing is overwritten.
  **Save as** writes the text as a new file under another name (`ifVersion=0`,
  never over an existing one) with the same policy and encryption; the original
  stays as it is. Files also get a display name and a description for
  administrators (`label`, `description`); devices never see them.
- **Dashboard: the text editor is CodeMirror, with JSON and XML help.** The
  editor and the stored-version view colour JSON and XML and number the lines
  (CodeMirror 5.65.21, MIT, vendored under `static/vendor/codemirror`; the CSP
  is unchanged, nothing is loaded from elsewhere). A line under the editor says
  whether the JSON / XML is well-formed and where it is not; saving text that
  is not asks first. **Format** re-indents JSON token by token, so a long
  number or a repeated name is written back as typed. The text no longer passes
  through a `<textarea>`: a file with CRLF line ends keeps them when saved.
- **Dashboard: "New token" asks for the device id in a window.** The box next
  to the button read as a search field. The window lists the devices that
  already fetched the file (a click fills the id) and says where an app reads
  its id on Android (`ANDROID_ID`) and on iOS (`identifierForVendor`).
- **Server: review of the above before release.** Found by a security read of
  this change, none of it released. An alias request's approval card is written
  for the Config API in its path (it was written for `default-tls`, or for a
  `?configApiId=` beside the path, while the request ran on the path's).
  Deleting a file revokes the tokens issued for its aliases too, so they do not
  open a later file of that name; `DELETE …/vault/{name}` refuses an alias's
  name (`409 name_is_alias`). A policy card states the end state of `label`,
  `description` and `panel_editable` whenever the request sets them, also when
  the file already had that value. An upload that switches a file to an
  encrypted mode encrypts its stored versions in the same transaction. Cards
  say more: a restore names the access rule and encryption the version was
  stored under, a token for an alias says which file it opens, pointing an
  alias elsewhere counts the tokens that follow, deleting a file names the
  aliases left empty. A label or description takes no invisible formatting
  characters. Listings read sizes without loading content.
- **Server and dashboard: stored versions and "go back to this version".**
  The server kept only a file's latest content. It now keeps the last 20
  versions of every file (within 32 MiB per file; migration `V37`, seeded with
  the version each file has today), listed in the file's page with size, date
  and SHA-256 (`GET …/vault/{key}/versions`). **Go back to this version**
  (`POST …/vault/{key}/versions/{n}/restore`, gated as `vault_restore`, audited
  as `vault_file_restored`) writes that content as the file's NEXT version —
  the version never goes back, devices take the content at their next fetch —
  under the access policy, encryption and expiry the file has now. It works for
  any file and never shows the content; an earlier version's text can be viewed
  only for a file that is editable in the dashboard. Versions of a file that is
  kept encrypted are kept encrypted (also those from before it was), are
  re-encrypted with the files when `VAULT_AT_REST_PASSWORD` changes, and are
  deleted with the file.
- **Server and dashboard: aliases.** An alias is a second name devices fetch a
  file under: the app asks for `current-model`, the administrator decides which
  file answers and can change it without an app update (`GET` / `PUT` / `DELETE
  /api/v1/config-apis/{id}/vault-aliases[/{alias}]`, gated as `vault_alias`,
  audited as `vault_alias_set` / `vault_alias_deleted`). The access policy and
  the encryption are the file's. The alias has a version of its own that rises
  when it is pointed at another file and with every new version of that file,
  and never goes back, also when it is removed and made again; the signature
  names the alias and that version, so no library changes. Tokens can be
  issued for an alias; behind it the device's token for the file is accepted
  too. Files and aliases share one namespace per Config API, an alias points
  only at a file, and an alias whose file was deleted answers like a name
  nobody has. Migration `V36`.

- **Server: revoke and forget now reach a device whose id the enrollment
  proved.** An identity enrolled with a token an administrator bound to the
  device id (`deviceUid` on token generate), or with a passing attestation, has
  that device id on record as proven (`client_certs.device_uid_proven`), and
  its certificate may replace the device's keys on that ground. Revocation did
  not read the flag: it counted only the client id and what the identity had
  shown over its certificate, so such a device came back under
  `unverifiedDeviceIds` and kept its vault tokens and its E2E and user-auth
  keys — on a TLS Config API it went on downloading `token` and `end_to_end`
  files and could even replace its key with a token, unless the administrator
  confirmed "cut these devices off too". Now the proven device id is cut off
  with the identity (tokens revoked, keys deleted, in every Config API), a
  token minted afterwards is answered `403 reenroll_required`, and the block
  is lifted, as before, only by an identity that proves the device or by
  forgetting the revoked one. A device id that was only claimed is still left
  alone. Identities revoked before this change keep what they kept: repeat the
  revocation (`DELETE /api/v1/client-certs/{id}` on a revoked id is allowed) to
  cut their device off.
- **Libraries: a refused config stays out of the clients on iOS too.** A start
  that ends "Force update required but backend unreachable" (or, on a device
  without its client certificate, with a stored config that demands an
  update) took the stored config out of the clients on Android only; on iOS
  the sessions kept handshaking with it. Now both platforms unload it and load
  it again once the backend confirms it. iOS: a config that comes back while
  nothing is loaded is loaded with pin recovery (it used to keep the
  fail-closed session without recovery until the next real change).
- **Libraries: one start sets PinVault up.** A start that arrives while another
  is still setting up waits for that one's result and returns it; it used to
  answer Ready at once, before any config was loaded (iOS also built a second
  set of clients and keys). `reset()` lets go of a start still running: the
  next start sets up afresh, and the abandoned one, should it fail later, no
  longer marks the newer setup uninitialized or retires its clients. iOS: a
  second start in code mode no longer replaces the running config (Android has
  always ignored it).
- **Libraries: a block its configuration refuses cannot be reached by other
  roads.** Android `updateNow()` (and the periodic worker) went straight to the
  default block's updater, past the refusal; it goes through the block now.
  On both platforms such a block no longer attests, so no config arrives
  through an attestation answer either. iOS `updateNow()` falls back to the
  updater only in static-pin mode.
- **Libraries: clients handed out before `reset()` or by a failed start stay
  closed.** Android: their pin recovery fetched a config again after
  `reset()`, which brought pinning back to a client the documentation says
  refuses; now it fetches nothing (as on iOS). Android `applyTo` and
  `getClient(settings)` clients also read the config of the setup they were
  built from, not of whichever init runs later, so they no longer come back
  after the next `init` either. Both platforms: the sessions of a start that
  failed do the same. Build clients again after the next start.
- **Android: a `wss://` upgrade is checked against the live config.** OkHttp
  runs a WebSocket upgrade without network interceptors, so over a pooled
  connection a socket opened after the config had expired or after `reset()`.
  `applyTo` clients now refuse such an upgrade (`SSLHandshakeException`, as a
  failed handshake), and so does React Native's WebSocket client. The check
  runs inside the pin recovery, so a socket refused for an expired config is
  recovered by a refetch, as a request is. An upgrade never rides a pooled
  connection made under pins (or an identity) changed since — an
  HTTP/1.1-only client shares its pool with upgrades: those idle connections
  are closed first, and the new one is a full handshake.
- **WebSockets and pin recovery, the same on both platforms.** iOS: a socket
  refused for its pins asks the session's pin recovery for a config refetch,
  within the same budget as a request; `makeWebSocketTask` (async) waits for
  it and opens the socket once more when it was refused before opening (an
  expired config), the synchronous form starts it for the next socket, and a
  socket refused in its handshake gets it for the app's next attempt. Android
  retries the upgrade itself, as OkHttp lets it.
- **Android: a request whose body can be sent once only is not sent again
  after a pin recovery.** The pins are repaired and the request fails as it
  did — as on iOS, where a stream body was never re-sent.
- **Libraries: a config the health check refused is never the one a later
  start comes up with.** The config a start just applied is marked as not yet
  verified before the post-update health check, and the mark goes when the
  check passes. A rollback is done in memory first, then written; should the
  storage fail while writing it (or the process end mid-check), the start
  fails and the next one does not use the marked config offline — online it
  is applied and checked again. It used to stay live and stored, and the next
  offline start came up with it. Both platforms.
- **iOS: the first signing-key sets after an app update with other recovery
  keys reset the replay watermarks.** At such an update iOS kept the key-set
  version remembered from the old recovery keys, so the new keys' sets v1,
  v2, … were "not newer" and never reset the watermarks a key they revoke had
  pushed up: a valid config signed by the new key was refused as a replay.
  Now the version in force is recorded, as on Android.
- **Android: a trusted-clock reference lowered by a newer config is written
  even when the first write fails.** It was tried once; after a restart the
  reference that ran ahead was read again and the stored config looked
  expired (iOS already retried).
- **iOS: a cancelled start stops retrying.** The wait between attempts
  returned at once when cancelled and the remaining attempts ran back to back.
- **Libraries: `maxRetryCount` reaches the Config API blocks.** Every block
  made 3 start attempts whatever `PinVaultConfig.maxRetryCount` said (Android
  hard-coded 3, iOS did not pass the value); now the value is used, kept within
  1–10 on both platforms (Android took 0 as no attempt at all).
- **Libraries: starting and stopping, the same on both platforms.**
  `cancelPeriodicUpdates()` works when PinVault is not initialized (Android
  threw, iOS did nothing); Android `cancelPeriodicUpdates(context)` and
  `getScheduledWorkInfo` before init. A periodic run while not initialized does
  nothing and asks for no retry (iOS told the update listener "not initialized"
  every period and retried; Android failed the job). Android
  `attestationStatus()` before init returns a FAILED status instead of throwing.
  iOS: a failed start stops its attestation loops; a config rolled back by the
  health check and accepted later is no longer remembered as rolled back (it
  was re-applied, with another health check, at every start while forced);
  with the signing-key set below the floor the stored config is taken out of
  the sessions and the start says why ("signing-key set", not "no stored
  config"). The start decisions both platforms share are written down in
  `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/start-offline.json`
  (`StartDecisionParityTest(s)`).
- **Docs and samples: which networking libraries are pinned.** The READMEs say,
  per platform, which libraries are pinned as they are (Retrofit, Ktor's OkHttp
  engine, Coil, Glide, Apollo; RN's `fetch` / axios / `<Image>`), which need
  glue code, and which are not pinned (`HttpsURLConnection`, `WebView`,
  `URLSession.shared`, `AsyncImage`, `WKWebView`, Flutter's `Image.network`,
  RN image libraries on iOS). Glue code to copy, tested against the demo-server
  (right pin, wrong pin, certificate change): Volley `PinVaultStack`
  (demo-app), Alamofire and Kingfisher (`sample-client-ios/NetworkLibraries`),
  Dio and `package:http` (Flutter example). sample-client-rn gets a debug
  "network libraries" card (`fetch`, axios, `<Image>`, `WebSocket`: pinned host
  connects, unpinned host refused) and optional `target.port` /
  `target.unpinnedHost` / `target.unpinnedPort` values, so it also runs against
  the demo-server. No library change and no new artifact.

## 2.16.0 — 2026-12-05 — iOS 14 and later; a clock set back no longer stalls the iOS periodic update

- **iOS: a clock set back behind the last update no longer stops the periodic
  update.** A phone whose clock ran ahead and was then corrected (by hand or
  by the network) had its last run in the future; the scheduler answered "one
  more interval" at every look without remembering it, so nothing ran until
  the clock had passed the old time — as long as the clock had been ahead,
  while the app stayed alive (a restart always updated). A server certificate
  changed in that time could leave the app unable to connect. Now the wait
  restarts once from the corrected clock: the next update is late by one
  interval at most. In 2.15.1 only (the in-process schedule that release
  added); Android uses WorkManager and is not affected.
- **iOS: the library supports iOS 14 (was 16).** Nothing in it needed iOS 16;
  the one iOS 15 call (`SecTrustCopyCertificateChain`, reading the path an
  issuer pin was checked against) falls back to `SecTrustGetCertificateAtIndex`
  on iOS 14, and a test holds both readers to the same path. `Package.swift`
  says `.iOS(.v14)`, the podspec `:ios, '14.0'`. Xcode 27 builds apps for
  iOS 15 and later only (an iOS 14 app target is refused), so an app that keeps
  iOS 14 builds with Xcode 26. On Xcode 27 the Swift package builds as before
  (Xcode compiles it for iOS 15, the lowest it supports); through CocoaPods Xcode refuses the
  pod's iOS 14 target unless the Podfile lets pods inherit the app's (the
  README has the `post_install` lines; Flutter's and React Native's Podfiles do
  it already). Not run on an iOS 14 or 15 device: the oldest
  runtime tested is the iOS 18.0 simulator. React Native and Flutter follow
  their frameworks' own minimums: the React Native bridge and its Expo plugin
  now ask for iOS 15.1, the Flutter plugin for iOS 15.
- **Server: a fresh attestation chain made for another round no longer
  counts.** A fresh chain refused for its challenge (`challenge_mismatch`)
  still carried its hardware facts, so the round reset the device's due date
  and replaced its recorded facts (bootloader, verified boot, patch level)
  with those of whatever phone made the chain. Such a chain now says nothing
  about the device, as ATTESTATION.md §3.1 describes.

## 2.15.1 — 2026-12-04 — iOS: the periodic update runs while the app is open

- **iOS: the periodic update runs while the app is open.** On a device whose
  `BGTaskScheduler` request was accepted, the library updated once at start
  and left everything after that to the background task, which iOS starts only
  while the app is in the background and when it chooses to: an app kept in
  front for 40 minutes at a 15-minute interval never updated again (seen on a
  real iPhone; the simulator refuses the request and always had the in-process
  schedule, so tests did not show it). Now the update runs once per interval
  while the app runs, and at once when the app becomes active with one overdue
  by the wall clock; the background task stays for the time in the background,
  and a run by one road moves the next of the other instead of running twice.
  Everything the periodic job does follows: other Config APIs, vault file
  sync, pending enrollment pickup, certificate renewal, attestation. React
  Native and Flutter apps on iOS get it with the core.

## 2.15.0 — 2026-12-04 — security review: honest settings import card, one label rule for every block

Security review 2026-12-03 (no high finding).

### Server

- **The settings import card shows every value in full.** Rows were cut at
  200 characters, so a long host list, the last of 20 pins or a long setting
  value was approved unseen; the `settings_imported` audit entry had the same
  cut rows. The card also shows the live certificate check of every scope whose
  pins change, and a warning or an override is audited
  (`live_check_warning` / `live_check_overridden`) as on a pin write.
- **A settings import checks everything it read before it writes anything.**
  Settings and attestation policies were written from a snapshot taken before
  the live probes, so a change saved in between was silently reverted; a new
  Config API was created before the pins were found stale. Now `409
  stale_import` (settings, attestation policy, vault file policy, Config API
  list) or `409 stale_config` (pins), nothing written; settings and policies are
  saved conditionally. Each part writes its own route's audit event
  (`host_acl_changed`, `vault_policy_changed`, `attestation_policy_updated`);
  `settings_import_failed` lists what was written when a write stops half-way.
  The body may be up to `ADMIN_UPLOAD_MAX_BYTES` (it was the 64 KB device cap).
- **An offline backup pin is never a certificate authority's key**: `422
  backup_is_ca` for a CA of the JVM trust store or the server's own server and
  client CAs (apps match bootstrap pins along the served chain). The card shows
  the pin in full.
- **Automatic renewal of the Config API certificate**: a certificate not yet
  valid by the server's clock is renewed at the next check (a clock pushed
  forward used to leave devices locked out until someone renewed by hand);
  `MANAGEMENT_HTTPS_PORT`, which keeps the certificate it loaded at start, is
  audited as `bootstrap_cert_restart_required` and listed by the expiry monitor
  until the server restarts.

### Libraries and bridges

- **`clientCertEndpoint` never yields `…//renew`** (Android, iOS). The security
  file refuses a trailing `/` on `clientCertEndpoint` (the library appends
  `/renew` and `/<host>/download` to it; the other three endpoint keys still
  accept one), and the library strips trailing slashes from it before
  appending, so `clientCertEndpoint("certs/")` in code works too. A backend
  that answered 404/405 for the doubled path made renewal "unsupported" and the
  certificate ran out quietly. Fixture: two new `security-file.json` cases.
- **A block's `clientCertLabel` is checked by the library itself** (Android,
  iOS, every bridge). 1–128 printable ASCII, not starting with `host_` (host
  identities are stored as `host_<hostname>` in the same store, so such a label
  presented, overwrote or deleted that host's certificate). The rule lived only
  in the security file reader and the bridges' `label` argument check; now the
  builder throws, a constructor-made block fails at init, and the bridges
  refuse a JS / Dart `clientCertLabel` at parse in every build. Code that used
  an empty, non-ASCII, over-long or `host_…` label now fails to start.
- **iOS bridges read their Info.plist switches unlocalized.**
  `PinVaultAcceptFileRelaxations`, `PinVaultAllowNoNativeSecurityFile` and (React
  Native) `PinVaultPinReactNativeNetworking` are read from
  `Bundle.infoDictionary`, not `object(forInfoDictionaryKey:)`, which prefers an
  `InfoPlist.strings` value and could make the verdict depend on the device's
  language.

## 2.14.0 — 2026-12-03 — the bridges take relaxations and five block values only from the native security file

**Breaking for React Native / Flutter release builds that ship a native security
file** (see [MIGRATION.md](MIGRATION.md#upgrading-from-2130-to-2140)). Native
apps, debug builds and bridge apps without a native file are not affected.

### Bridges (React Native, Flutter; Android and iOS)

- **A relaxation the native file states needs a native acknowledgement.** A
  block's `allowUnsigned`, `allowUnpinnedConfigApi` or `allowServerGeneratedKey`
  in `pinvault_security.json` used to start a release app unverified, unpinned
  or with a server-made key without any word from the app (the bridge added
  `allowRelaxationsInRelease()` itself), so a development file shipped by
  mistake went unnoticed. The app now names each one natively, where JS / Dart
  cannot change it: Android application meta-data
  `io.github.umutcansu.pinvault.ACCEPT_FILE_RELAXATIONS`, iOS Info.plist
  `PinVaultAcceptFileRelaxations` (an array of strings, or one string), entries
  `<blockId>:<relaxation>` separated by commas and/or whitespace. The verdict
  depends only on the file and the acknowledgement: every relaxation of every
  block the file declares needs its entry (optional blocks too), an entry that
  matches nothing is refused, an acknowledgement without a file is refused, and
  an Android value the build tools typed as a number or a boolean is refused
  instead of being ignored. A release build is refused with the exact line to
  add (also written to the native log, since apps often swallow the rejected
  start); a debug build starts and logs one warning line saying what a release
  build would refuse. The start log line with the file's SHA-256 also lists the
  acknowledged entries. Fixture `Fixtures/parity/bridge-relaxations.json`.
- **Five block values come from the native file:** `configEndpoint`,
  `enrollmentEndpoint`, `clientCertEndpoint`, `vaultReportEndpoint` (a changed
  bundle could move, on the block's own host, where the config is fetched and the
  enrollment token posted) and `clientCertLabel` (which stored identity a block
  presents: a changed bundle could make one block present another's identity).
  The effective value is the file's, else the library default; JS / Dart may
  repeat it byte for byte, any other value is refused. A value the file gives is
  fixed in every build; where the file is silent only a release build refuses
  another JS / Dart value (a debug build takes it and warns). The refusal for a
  custom `clientCertLabel` says to copy it into the file, not to delete it.
  `healthEndpoint` follows the same shape: an explicit value equal to the
  default `health` is now accepted.
- **Vault files:** in a release build with a native file, a `vaultFiles` entry
  must give `endpoint` (it decides which server file is stored under the entry's
  signature key, encryption and screen lock).
- **The `label` argument of the enrollment methods** (`enrollForResult`,
  `isEnrolled`, `isEnrollmentPending`, `enrollmentVerificationCode`,
  `enrolledClientCN`, `enrolledClientNotAfter`, `unenroll`,
  `identityKeySecurityLevel`) went to the library unchecked. In every build it is
  now 1–128 printable ASCII and does not start with `host_` (host identities are
  stored under that prefix); in a release build with a native file it is absent
  or the label of a block the file declares (its `clientCertLabel`, else
  `default`). Refused → `E_INVALID_ARGUMENT`.
- `ConfigFieldPolicy`: the five keys are NATIVE. Fixture
  `Fixtures/parity/bridge-file-values.json` (53 cases).
- **Expo config plugin:** option `acceptFileRelaxations: ["<blockId>:<relaxation>", …]`
  writes the Android meta-data and the Info.plist key. Without it the plugin
  writes a `tools:node="remove"` line, so an acknowledgement a dependency's
  manifest brings is taken out. At prebuild an entry that matches nothing in
  `nativeSecurityFile`, or the option without `nativeSecurityFile`, stops
  prebuild; a relaxation without an entry is a warning.
- Known limits: `enrollForResult(token, "<block B's label>")` still enrolls
  through the default block's enrollment endpoint and CA pins; an app that
  writes no acknowledgement can still receive one from a dependency's manifest
  (the start log line lists the acknowledged entries; the Expo plugin removes
  such a line). An endpoint with a query string cannot be written in the file.

### Security file (Android and iOS libraries)

- A block may give `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
  `vaultReportEndpoint` and `clientCertLabel`, and both libraries apply them when
  an app starts from the file, so a native app in file mode can use a backend
  with its own paths and its own label. Endpoints are paths under the block's
  `url`: not empty, no leading `/`, only `A-Z a-z 0-9 . _ ~ - /` (no scheme,
  query, fragment or percent escape), no `.`, `..` or empty segment; one
  trailing `/` is fine. This is stricter than `healthEndpoint`, which keeps its
  rule. `clientCertLabel` is 1–128 printable ASCII and does not start with
  `host_`; two blocks may share a label. Readers of 2.13.0 and older refuse a
  file that uses these keys (unknown key). `Fixtures/parity/security-file.json`
  has 17 new cases. Code mode is unchanged.

## 2.13.0 — 2026-12-03 — start from a security file; security review of the file reader, the server's backup pins and the bridges

### Start from a security file (Android and iOS libraries, sample apps)

- **`PinVault.init(context)` / `PinVault.shared.start()` start from the app's
  `pinvault_security.json`** (Android assets, iOS bundle resource) instead of a
  config built in code. The format is the React Native / Flutter bridges' native
  security file, so one file serves every platform. Pins, signing keys, URLs, scope,
  relaxations and the `require` protections come only from the file; code may pass
  only `SecurityFileOptions` (device alias, connection listener, environment guard,
  integrity providers, retry count, update interval, vault storage and token
  sources, `includeOptional` for blocks marked `"optional": true`). A missing or
  broken file → `InitResult.Failed` carrying `SecurityFileException` /
  `SecurityFileError` whose message starts with the refused JSON path; nothing is
  set up and there is no fallback. With `require.managedTrustRoots` every block
  starts. `PinVaultConfig.fromSecurityFile(…)` builds the same config for
  `enrollForResult(context, config, token)` before the start. The code-built path
  (`init(context, config)`, `start(config:)`) is unchanged and never reads the file;
  a debug build that ships the file anyway logs one warning. Each library has its own
  strict hand-written parser (unknown and repeated keys, trailing commas and content,
  `\u` escapes that are not four hex digits, lone surrogates refused); bootstrap and
  static pins get the host rules and the pin format at intake, every block —
  optional ones too — is held to the builder rules, and `require` values have the
  same format on both platforms (team / bundle ids as written, signer digests as
  64 hex). Both libraries are held to `Fixtures/parity/security-file.json`
  (99 cases). A file's relaxations (`allowUnsigned`, `allowUnpinnedConfigApi`,
  `allowServerGeneratedKey`) are refused in a release build unless the code names
  the block: `acceptFileRelaxationsInRelease("block-id", …)` (iOS
  `SecurityFileOptions(acceptFileRelaxationsInRelease: ["block-id"])`) — the
  acknowledgement code mode gives per block, so an acknowledgement for a demo
  block never covers a relaxation added to another one. iOS reads the file from the
  top of `Bundle.main` only (a copy in an `.lproj` folder is refused). The bridges
  keep their own parser for now and move to the library's when they move to this
  release.
- **What the file may hold** (from the security review of 2026-12-02; one file must
  mean the same on both platforms): every key and value is printable ASCII (the two
  platforms compare, trim and measure text differently beyond it); `url`,
  `enrollmentUrl`, `renewalUrl` and URL entries of `clientCertHosts` have one shape,
  `https://host[:port][/path]`, read by the library's own scanner — no user info,
  query, fragment, backslash, space, percent escape, `.`/`..` or empty segment, no
  leading zero in the port (`https://good\@evil/` named two different hosts to the
  two platforms' URL parsers); `require.requireCaTrust` and `wantPinsFor` entries
  are held to the pin host rules and, like `clientCertHosts`, may not be an empty
  list; `ios.resolve` is checked on Android too; `maxClientCertLifetimeDays` is at
  most 825; `staticPins` together with `configApis` is refused (the blocks would
  never be used); object keys are at most 128 characters.
- **A second start does not answer Ready for another configuration:** when PinVault
  already runs, a start from the security file is `Ready` only if the running
  config came from the same file with the same `includeOptional` and acknowledged
  blocks; otherwise `Failed` ("already runs with another configuration"). A coded
  second `init` behaves as before. Every file-mode start logs the file's SHA-256
  once at info level, so a build pipeline can check which file went in (on Android
  a dependency's AAR can contribute `assets/pinvault_security.json` when the app
  ships none).
- `ConfigApiBlock.Builder.clientCertHosts` (both libraries, code mode too) refuses
  user info and needs a real port: `https://user:1@host/` used to pass as "has a
  port".
- **`EnrollmentLink.parse(text)`** (both libraries): the token or enrollment code
  from a scanned QR code or an opened link — bare, `pinvault-enroll:<value>` or
  `pinvault://enroll?token=<value>` — and nothing else; a link that also carries an
  address, a pin or a second token is refused. Only space, tab, CR and LF around it
  are dropped and the prefixes are matched in any ASCII case, never by Unicode case
  mapping. Fixture `Fixtures/parity/enrollment-link.json` (29 cases).
- **Sample clients:** Android `-Psample.securityFile=<path>` puts a file in the
  APK's assets, iOS `SAMPLE_SECURITY_FILE=<path>` puts it in the app bundle (a
  build phase before signing); the *Güvenlik dosyasından* mode (Settings) starts
  from it, and the mTLS screen takes `pinvault…` enrollment links through
  `EnrollmentLink.parse`.

### Bridges (React Native, Flutter): the native security file is judged by the library

From the security review of 2026-12-02 (details in each bridge's changelog).
The libraries expose `BridgeSecurityFile` (Android `internal/`, iOS public enum;
for the bridges, not app API): `jsonProblem` (the library's strict parser),
`fileProblem` (the file reader in a partial mode: every rule about the fields
present, not what a file must contain), `fileDigest`. The bridges call it before
their own readers, register Config API blocks in the file's order (the default
block was the first one JS / Dart sent), hand the library the file's own strings
for every fixed value, and require ASCII in JS / Dart strings except free text.
Each bridge runs `Fixtures/parity/security-file.json` (99 cases) through its file
reader, with seven named exceptions for rules that are the bridge's own.

### Server: fetch refusals

- `fetch-from-url` / `{hostname}/fetch-cert-url` (and the Config API's own
  `server-tls-pins/fetch-from-url`) take an explicit backup choice: `trustIssuer: true`
  (the issuing CA's pin) or `backupPin` (a second key of the site), both together
  400 `backup_and_issuer`, `trustIssuer: false` without `backupPin` 400
  `backup_required`. A backup pin equal to a CA of the served chain is refused (422
  `backup_is_ca`, it would silently trust that CA), equal to the leaf 422
  `backup_is_leaf`. `expectedLeafPin` refuses a site that serves another leaf than
  the one expected (409 `served_changed`, nothing planned). Without either choice the
  API still pins the issuer (scripts; to change at a major release); the panel always
  sends one of the two. Tests `AddHostChoiceTest`.
- From the security review of 2026-12-02: a backup pin that is the pin of any
  certificate authority the server trusts (its JVM trust store) is refused as
  `backup_is_ca` too — a site usually leaves its root out of the chain it serves, so
  a root's pin used to pass as "the site's second key". A CA that is neither served
  nor trusted by the server cannot be told from a site key (a pin is a hash). A
  `backupPin` or `expectedLeafPin` that is present but not a non-empty string
  (blank, a number, a list) is refused with 400 `invalid_field` instead of being
  read as "not given" (which stored the CA's pin, or switched the check off). A
  number setting whose value is not a number (`CLIENT_CERT_TTL_DAYS=30d`) now logs
  that the default is used.

### Server

- **Dashboard buttons that send no body work over HTTPS again.** Ktor 3.1.3's
  HTTP/2 handler never ends the body of a request sent as a single HEADERS frame,
  which is how browsers send a POST or DELETE without one ("Renew (same key)",
  "Rotate to backup", every delete): the handler or the approval gate waited until
  the browser cancelled, and the cancel was logged as a 500. The management
  listener (`MANAGEMENT_HTTPS_PORT`) now speaks HTTP/1.1 only, and a request the
  client cancelled is logged as such (`400 request_incomplete` if anyone is still
  listening), not as an unhandled error. Device listeners are unchanged (OkHttp
  ends its bodies with a DATA frame).
- **The recovery door's certificate follows new names.** It was reissued only
  when missing, from another CA or near expiry, so a name added later
  (`EXTRA_CERT_SANS`, sample-host `PUBLIC_HOST`) reached the Config API ports
  through "Renew (same key)" but never the door, and a device renewing at that name
  failed hostname verification. At start (and at every refresh) the door
  certificate is now reissued when it lacks a name the server's certificates get
  today; devices pin the server CA at the door, which does not change.
- **"Add host from URL" checks the chain it pins.** Without a second pin of the
  site the backup pin is the certificate above the leaf; it is now taken only when
  devices would honour it (a CA certificate the served server certificate validates
  up to, the library's `ChainPinMatcher` rules), else the fetch is refused with `422`
  `issuer_not_pinnable` — such a pin never matched, so the host had one working pin.
  Fetched plans and the direct answers also report `publiclyTrusted` and
  `hostnameMatches` (the certificate names the host being pinned); the panel warns
  when either is false, but neither refuses a fetch (private CAs and self-signed hosts
  stay fine). The live check now uses the same rule (`PinChain.issuerProblem`): an
  issuer match counts only for a CA certificate above a server certificate, as on
  devices.
- **Offline backups for the Config API certificate.** The stored backup key lives in
  `certs/` next to the primary, so a server whose disk was read lost both, and the
  Config API's pins (the apps' bootstrap pins) can only change with an app release.
  `offline-keygen.sh tls <name>` makes a key on another machine (`<name>.p12`,
  encrypted, and `<name>.pin`); its pin is added under *Bootstrap Pins* → *Offline
  Backups* (`POST /api/v1/server-tls-pins/offline-pins`, `…/remove`), kept in
  `certs/demo-server.offline.pins`, carried by apps next to the other two pins and
  kept through every other certificate change. `POST /api/v1/server-tls-pins/rotate-to-offline`
  takes the key from the `.p12`, issues the certificate over it, makes a new stored
  backup and drops the old primary and backup: installed apps keep connecting. All
  three are `bootstrap_pins` changes under two-person approval. `GET` answers `pins`
  and `offlinePins`; the sample apps read `host.bootstrapPinsOffline`.
- **The Config API certificate renews itself.** A minute after start and then every
  twelve hours the server checks it; within `CONFIG_API_CERT_RENEW_DAYS` (30) of its
  end it is renewed over the same key (the plan `POST /api/v1/server-tls-pins/renew`
  makes) and the Config API listeners serving it restart. No approval: pins and backup
  do not change. Audited as `system` (`bootstrap_cert_auto_renewed`; a certificate this
  server cannot reissue is audited once as `bootstrap_cert_auto_renew_skipped`).
  `CONFIG_API_CERT_AUTO_RENEW=false` turns it off. Before this, nobody pressing the
  button for a year meant every installed app stopped reaching the Config API.
- **Settings can be exported to a file and imported on another server.** Setup wizard
  → *Move Settings*: *Export* (`GET /api/v1/settings/export`) downloads a versioned,
  readable JSON file (`pinvault-settings`, format version 1) with the saved server
  settings, every Config API, and per Config API its pins, managed trust roots,
  default and per-device host lists, vault file policies and attestation policy. No
  secret is in it (keystores, signing key, token secrets, API keys, host client
  certificates, vault contents and enrollment codes stay where they are); each export
  is audited (`settings_exported`). *Import* shows the difference first
  (`POST /api/v1/settings/import/preview`, writes nothing) and then writes it
  (`POST /api/v1/settings/import`): it only adds and updates, changed pins are
  published as new versions of this server, a Config API this server lacks is created
  stopped, vault policies apply to files that exist here. Under two-person approval it
  is one `settings_import` request whose card is the preview and goes stale when
  anything on it moved. A broken file, one of another format version or one carrying
  a value this server refuses is answered `400` with the reason. Config APIs
  registered without being started are listed as stopped after a restart, and a start
  makes them come back at the next boot.
- **The Config API certificate can be renewed over the same key.** It is self-signed
  and valid for one year, and its pins are the apps' bootstrap pins, which no config
  can change. The only ways to keep it current were *Switch to backup key* (once: the
  new backup's pin is in no installed app, so the next year needed an app release)
  and *Regenerate* (new pins, an app release at once). `POST /api/v1/server-tls-pins/renew`
  (*Bootstrap Pins* → *Renew (same key)*) signs a new certificate over the served key:
  new serial, one more year, back-dated one hour, same subject, old names plus today's
  `EXTRA_CERT_SANS` and machine addresses. The pins and the stored backup stay. Under
  two-person approval it is a `bootstrap_pins` change whose card says the pins stay;
  refused with `409` for a CA-issued certificate (`not_self_signed`), pins read from a
  URL (`no_keystore`) or a served key that is not a bootstrap pin (`key_not_published`).
  `GET /api/v1/server-tls-pins` reports `validUntil` and `renewable`. The dashboard's
  Turkish label for *Regenerate* was "Sertifikayı Yenile", which read like this
  renewal; it is now "Yeni Anahtarla Üret", and the setup wizard points to the renewal.
- **A `LIVE_CHECK_HOST_MAP` target may be on loopback or a private network.** The
  live certificate check sent a mapped target through the same egress filter as a
  name an admin types, so without `FETCH_ALLOW_PRIVATE_TARGETS=true` a mapping to
  `127.0.0.1` or a LAN address was always refused. The production sample host maps
  its own LAN IP to its listener inside the container and leaves that switch off, so
  pinning the host's own IP could never pass: the change was approved and then failed
  with 422. This is a deliberate change to the documented rule: a mapped target is
  exempt from the loopback/private tier only. Link-local and cloud-metadata addresses
  stay refused, the name is still resolved once, and the map is read from the
  environment only (not a dashboard setting); an admin can pick an entry by its exact
  name, never change where it points. Names that are not mapped are filtered as before.
- **Pin edits and restores under approval are live-checked when requested.** With
  `PIN_CHANGE_APPROVALS=2`, `PUT /api/v1/certificate-config`,
  `POST /api/v1/config/{id}/update` and `POST /api/v1/pin-snapshots/{id}/restore` only
  put the live check's result on the approval card; a set the gate refuses in
  `enforce` was approved and then failed with 422. They now answer the same 422 the
  host certificate routes and the pin editor give (`live_check_blocked` audited,
  override with `?liveCheckOverride=<reason>` where allowed), and no change request is
  made. Warn mode and an override still create the request with the failed check on
  the card. The check at apply time stays: the host can change before the approval.
- **A Run button for approved requests whose answer is a secret.** Client P12s,
  enrollment tokens and codes, vault tokens and the PinVault-Token secrets are not
  run at approval (the approver must not see the secret); the requester had to go
  back to the form and type exactly the same values again, and one character off
  filed a new request. `GET /api/v1/change-requests/{id}/request` now hands the
  stored request (method, path, query, Content-Type, body as base64) to its requester
  only, while it is approved and not yet run (`409` for anyone else, `no-store`).
  The dashboard's approval card shows **Run** to the requester, sends that request
  again byte for byte and shows the answer as the form would (P12 download and
  one-off password, token, code with its QR, secrets table). Nothing new runs
  anything: the request goes through the same gate as a repeat by hand, once.
- **One-time secrets get a Copy button.** Enrollment and vault tokens were shown in an
  `alert()`: its text cannot be selected in most browsers, and the automatic copy to
  the clipboard does not work on a panel opened at `http://<LAN IP>` (the Clipboard
  API needs https or localhost). Tokens and the P12 password now open in an in-page
  dialog: the value in a read-only field (selected), a **Copy** button that falls back
  to the browser's copy command outside a secure context (and leaves the value
  selected for Ctrl/⌘+C if even that is refused), and only a close button — a click
  on the backdrop or Esc no longer loses a value that is never shown again.

### Sample host

- **`setup.sh --production` no longer stops without a word on a running Linux
  install.** The scan for offline private keys skips `data/` (its folders belong to
  the service user, and the container checks it at every start), warns about any
  other folder it cannot read, and any unexpected stop now names the line.
- `smoke-test.sh` also checks that the recovery door's certificate carries
  `PUBLIC_HOST`.
- **The production compose file builds from one variable.** It read the source as
  `${PINVAULT_SERVER_SRC:-…#${PINVAULT_REF:?…}:demo-server}`; some Compose versions
  evaluate the inner `:?` even when `PINVAULT_SERVER_SRC` is set, so
  `setup.sh --production --server-src <dir>` (which leaves `PINVAULT_REF` empty) could
  not start. `setup.sh --production` now writes `PINVAULT_SERVER_CONTEXT` (the
  directory, or `PINVAULT_REPO#<commit SHA>:demo-server`) and the production file
  requires that one variable. The entrypoint refuses to start when it does not match
  `PINVAULT_REF` / `PINVAULT_SERVER_SRC`, so a hand edit of `.env` without re-running
  setup cannot build one source while the check vouches for another. **Upgrading:**
  run `./scripts/setup.sh --production` once (it is safe to re-run) before the next
  `docker compose up -d --build`. Not removing the `:?`: without it an empty ref
  builds the default branch, and the entrypoint would only notice after the build.
- **The server certificate can carry the name phones connect to.** The compose file
  set `EXTRA_CERT_SANS` and `SETUP_PUBLIC_HOST` from `HOST_LAN_IP` alone, so a name
  such as `pinvault.example.com` could only be added with an override file (and the
  panel's "`.env`: `EXTRA_CERT_SANS=`" hint did nothing on the sample host). Now
  `EXTRA_CERT_SANS` is the LAN IP, `PUBLIC_HOST` and the `.env`'s own
  `EXTRA_CERT_SANS` together. `setup.sh --public-host <name>` writes `PUBLIC_HOST`
  (and, in production, a `LIVE_CHECK_HOST_MAP` entry for it); `client-config.sh`
  writes it as `host.ip`, `provision.sh` pins it next to the IP in one request, and
  `smoke-test.sh` checks the certificate for it. A running install keeps its
  certificate until it is renewed: README → "Sunucu sertifikasına alan adı" (switch to
  the stored backup key, so deployed apps keep connecting).
- **`--server-src` and `--server-ref` work in the demo profile.** `setup.sh` accepted
  them in every profile but wrote them only in production: a demo install went on
  building upstream `main` while the operator believed it built the local checkout.
  Both are written in every profile now (the directory is checked); the fixed-commit
  rule stays production only.
- **`provision.sh` works under two-person approval.** Every gated write (starting the
  mTLS Config API, the host's own pin entry) reports a `202` as "waiting for approval
  #id" instead of "done", the closing block lists what still waits instead of
  "Hazır", and a re-run finds an open request instead of filing it again. The pin
  step runs the live-check dry run first (stops under `enforce` when it fails, warns
  otherwise). The `truststore-seed` client certificate is gone: the server puts the
  client CA in the truststore at every start, and in production (`ENROLLMENT_P12=off`)
  the seed could never be issued anyway. The production profile requires
  `ADMIN_KEY` (a personal key); the shared key cannot request gated changes.
  Checked end to end on a production-profile copy (evaluation signer): own IP and
  `PUBLIC_HOST` pinned through approval, mTLS API started, smoke test 40/40.
- **`client-config.sh` refuses a single recovery-door pin.** When the server answers
  one CA pin (or the same pin twice) it stops with a hint instead of writing it; no
  pin at all is written empty with a warning (the door is then not used).

### Sample client

- **`host.recoveryPins` needs at least two different pins.** The build took a single
  pin; the library needs a primary and a backup for every host, and the recovery
  door's entry is only built into the mTLS block, so the app built and then failed
  to start once the device had enrolled ("At least 2 pins required"). The build now
  stops with a message. Empty still means no recovery door.

## 2.12.1 — 2026-11-18 — CVE-2026-114938 (Java4Shell): the server starts with the HotSpot Base64 intrinsic off

### Server

- **CVE-2026-114938 ("Java4Shell"): the HotSpot Base64 intrinsic is off.** A heap
  overflow in OpenJDK's Base64 decoder intrinsic on x86-64 CPUs with AVX-512 VBMI can be
  reached without authentication through any Base64 the server decodes (enrollment and
  renewal CSRs, attestation). The start script now passes `-XX:-UseBASE64Intrinsics`
  (`applicationDefaultJvmArgs`, so a `JAVA_OPTS` of the operator's own keeps it); the
  plain Java decoder is used instead. The images run Temurin 17.0.20, inside the affected
  range; the base image moves to a patched JRE once one is published, and the flag goes
  with it. ARM hosts never take that code path. See SECURE_OPERATIONS.md.

## 2.12.0 — 2026-11-18 — review 2026-11-17 and a scanner round: vault tokens follow their file, renewal requests are single-use for good, expiry and CN checked per request, IMMEDIATE transactions, TLS hardening, stored copies below the version floor refused, bridges take a vault file's Config API from the native file

Review 2026-11-17: fixes in the server, both libraries and the four bridges, and
tests that close a class of mistake instead of one case of it.

### Server

- **A deleted vault file takes its tokens with it.** Deleting a file left its tokens
  in place, and a token could be issued for a file that did not exist: whatever was
  uploaded under the same name later opened with them. The delete now revokes the
  file's tokens (the audit entry says how many), and `POST …/vault/{key}/tokens`
  answers `404 vault_file_not_found` until the file is uploaded.
- **A device id that is another identity's client id is refused.** "One active
  identity per device" counted a client id as a held device id only for rows without
  a device id of their own. An enrollment naming another active identity's client id
  as its `deviceUid` went through and then passed that identity's `X-Device-Id`
  binding. It now gets `409 device_already_enrolled`.
- **Pin saves and vault uploads are IMMEDIATE transactions.** A pin save read (the
  first snapshot, one watermark per host) before it wrote, on a deferred transaction:
  under WAL a commit by any other connection in between failed it with
  `SQLITE_BUSY_SNAPSHOT`, whatever the busy timeout — under device load a pin change
  answered 500. A vault upload read the version and wrote it as two steps: two
  uploads of one file at the same time got the same version with different content,
  and `PUT …/policy` could undo an upload that landed in between. Every explicit
  transaction in the stores now takes the write lock up front.
- **A verified client certificate without a client id is refused.** `RevocationGate`
  let a certificate with no CN pass as nobody (uploads must carry one, a leaf signed by
  an old per-certificate anchor need not): `403 client_identity_required`.
- **An mTLS Config API does not start without a client truststore.** It used to come
  up as plain TLS under the same name.
- **A client certificate that expired after the handshake is refused per request.** A
  connection kept open (or a resumed TLS session) outlived its certificate:
  `403 certificate_expired` (not `reenroll_required`: the device renews, it does not
  start over).
- **An accepted renewal request never renews again.** Only the last accepted CSR was
  remembered, as the hash of its whole DER: an older copy renewed again once a newer
  renewal had gone through, and so did the same request with its ECDSA signature
  written as (r, n − s). Every accepted request is now kept (`client_renewal_csrs`,
  V33) under a canonical key (signed part + signature in one form), refused in the
  statement that records it, and dropped when the identity is forgotten.
- **The E2E suite refuses a host whose database is in WAL mode.** It reads the live
  database from the Mac over the bind mount; in WAL mode that crashed the iOS host with
  SIGBUS (2026-11-18). `sample-e2e/lib/journalGuard.js` checks the container's
  `DB_JOURNAL_MODE` at start, before every scenario and for the fresh host.
  `SECURE_OPERATIONS.md` says the same for operators: never open the live database from
  another kernel while it is in WAL mode.
- **Scanner round (OWASP ZAP active + baseline, nuclei, testssl, MobSF; 2026-11-18).**
  No injection and nothing exploitable; what they found is fixed:
  - TLS: client-initiated renegotiation is refused and SHA-1 / SHA-224 signature
    schemes are no longer offered (`TlsHardening`, set before any listener starts;
    a value in `JAVA_TOOL_OPTIONS` wins). Certificates this server generates get a
    random serial (it was the millisecond clock).
  - Malformed admin input answers 400, not 500: a host name that is not one is refused
    before a key pair is generated for it (it used to reach the certificate subject
    parser first), a mock-host port or `mtls` of the wrong kind, an unknown vault
    access policy or encryption. Starting a Config API on a port in use answers 409
    and no longer echoes the exception text.
  - Headers: `Cross-Origin-Resource-Policy` on every listener; the panel also sends
    `Cross-Origin-Embedder-Policy`, `Cross-Origin-Opener-Policy` and
    `X-Permitted-Cross-Domain-Policies`; the recovery door now sends the device
    listeners' headers (it sent none).
- **`ADMIN_WRITES_FROZEN` no longer blocks taking trust away.** The flag suspends a
  server whose licence lapsed, set by someone other than its operator; a stolen device
  could not be revoked while it was on. Revoking a client identity, stopping an
  enrollment code, turning code-less applications off and rejecting a waiting device
  now go through; "forget", token-key changes and pin restores stay frozen.
- **`DB_SYNCHRONOUS` reaches the container.** Neither compose file passed it, so a
  value in `.env` never arrived. Unset still means the server's default (`normal`
  under WAL); `SECURE_OPERATIONS.md` now says what `normal` can lose on a crash.
- **Deleting a Config API closes the devices still waiting to be let into it.** Its
  pending enrollment requests are rejected, so they are not approved later into a new
  API that took the same id. Decided requests stay as history.
- **`StoreInvariantsTest`.** Fails on a transaction that is not on
  `immediateConnection()`, and on a table with a `config_api_id`, vault-file or
  `client_id` column that the purge / file delete / "forget" does not list with what
  happens to its rows. Read from the migrated schema, so a new migration has to say.
- **`HostRulesParityTest`** (server, Android, iOS): one vector file
  (`pinvault-ios/Tests/PinVaultTests/Fixtures/parity/host-rules.json`) of host
  patterns, pins and host matching that all three implementations are held to.

### Android and iOS libraries

- **"Not modified" confirms only the version that was asked (user_auth files).** With
  a newer copy waiting to be opened, the server is asked with that copy's version. Its
  304 used to refresh the confirmation of the verified copy too, so one unverified
  envelope with a high version, served once, kept the old copy "fresh" for as long as
  the genuine server answered 304 (`maxOfflineAge` never ran out). The 304 now counts
  for the waiting copy alone.
- **A waiting copy can be opened after the stored one went stale; a stale copy is
  never what comes out.** `unlockFile` shows the prompt when the stored copy is past
  its offline lifetime but a copy the server served within it is waiting. What opened
  is checked again afterwards: a waiting copy that passed its check is the stored
  copy by then, confirmed as of the time it was served; if it failed and the old copy
  opened instead, the result is `Stale`.
- **A stored vault copy below the version floor is refused when it is read.** The floor
  was compared at download only. An older signed copy put back on its own, with its
  older signature entry, verified and was handed out (`loadFile`, and `unlockFile` for
  server-sealed copies, where the floor is read before the unlock raises it). It is now
  `INTEGRITY_FAILED` and deleted; the floor stays. Rolling back the whole storage,
  floor included, is still out of reach of the device.
- **A huge `expiredConfigGrace` no longer overflows.** `expiresAt + grace` wrapped
  negative on Android (every config "expired", handshakes refused) and trapped on iOS
  (a crash as soon as a config was loaded). The deadline saturates
  (`ConfigExpiry.deadline`); sane values are unchanged.
- **Android: a hand-written `Cookie` does not follow a cached cross-origin redirect.**
  With a `Cache` on an `applyTo` client and an interceptor added afterwards that writes
  `Cookie`, a cached 301/308 from a pinned origin to another trusted origin carried it
  there on the second call. On a hop to another origin `Cookie` is now kept only when it
  is exactly what the cookie jar made for that hop.

### React Native iOS

- **A release build refuses plain `http://` and `ws://` through React Native's own
  networking**, as React Native Android already did: every host, before and after
  `start()`. A `ws://` socket fails (`onerror`) before it connects. The way out is the
  existing Info.plist switch `PinVaultPinReactNativeNetworking = NO`. An app that uses
  cleartext on purpose in a release build breaks with this version.

### Bridges (React Native and Flutter, Android and iOS)

- **A release build takes a vault file's `configApi` from JS/Dart only where it cannot
  pick another block.** A vault file without its own `signaturePublicKey` is checked
  with the signing keys of the block `configApi` names. With a native security file
  that declares more than one Config API and a vault entry that gives no `configApi`,
  a value from JS/Dart other than `default` is refused: declare `configApi` in the
  entry. Single-block files, entries that give `configApi`, debug builds and builds
  without a native file are unchanged.

### Server (load test follow-up)

- **One SQLite connection stays open (WAL).** In WAL mode, closing the last connection
  checkpoints the whole WAL and deletes it. With a connection per store call and few
  call threads (a container with 1–2 processors) that happened on nearly every request:
  at 300 attestation rounds/s the server reached 264/s with p95 26 s. The server now
  holds one connection for the life of the process and closes it at shutdown (one
  checkpoint, so a cleanly stopped server leaves the database in the main file). Same
  load after the change: p95 7 ms. Results: `demo-server/loadtest/RESULTS.md`.

### Sample host

- **Production profile: `/tmp` is mounted `exec`.** Docker adds `noexec` to a tmpfs
  unless `exec` is written; SQLite then cannot load its native library ("failed to map
  segment") and the server does not start under `docker-compose.production.yml`.
- **`smoke-test.sh` with the production profile.** With `CONFIG_API_ADMIN_ROUTES=off`
  a Config API port answers `403 admin_routes_disabled` to everything but device
  routes, key or no key; the test expected 401/404. Admin keys from `ADMIN_KEYS` and
  `ADMIN_KEYS_FILE` are read as separate lines.

## 2.11.0 — 2026-11-15 — review 2026-11-14: what an approver sees is what runs (query strings), TLS only on pinned clients, redirects on WebSockets and from a cache, vault version floor, bridges take more from the native file

### Server

- **`TRUSTED_PROXIES_LISTENERS` (defence in depth behind a shared proxy).** `TRUSTED_PROXIES`
  applied to every listener: a proxy trusted for the Config APIs also made the
  management port and the recovery door take forwarded addresses from it.
  `TRUSTED_PROXIES_LISTENERS` names the listeners that believe the header
  (`management`, `config-api`, `recovery`, or `all`, the default, so nothing
  changes for existing deployments); the others use the socket's peer. A
  misspelt name stops the start.
- **One instance carries a larger fleet (load test, `demo-server/loadtest/`).**
  The per-device attestation limit silently stopped counting most devices of a
  fleet over 10 000 (a full table let them through uncounted, after a scan of
  the whole table under its lock); identity-keyed limits now drop the least
  recently used key instead and count every request, address tables expire in
  O(1), keys are bounded, and the report limiter no longer refuses every device
  past 10 000. The active token key is kept in memory instead of read from
  SQLite under a lock on every round. SQLite runs in WAL mode with
  `busy_timeout=5000` (`DB_JOURNAL_MODE`, `DB_SYNCHRONOUS`): back up the whole
  database directory, or with `sqlite3 .backup` while the server runs.
- **A card's scope is the scope that is written (two-person approval).** The
  approval card read the query string with one parser and the handlers with
  another: on a real socket `PUT /api/v1/certificate-config?ConfigApiId=staging`
  got a card for scope `staging` and, once approved, replaced the pins of
  `default-tls`; a query that began with 1000 `&` did the reverse. The same
  gap covered a vault upload's `policy` / `encryption` / `expiresAt` and a
  device key reset's `purpose`. Every reader — cards, handlers, the audit
  log — now uses one function on the raw query (`ExactQuery`: names matched
  exactly, first value wins), and the gate answers `400 ambiguous_query` to
  a query the engine's own parser would read differently. A test
  application never showed it (its engine reads both sides alike); the
  regression runs on a real socket, and `QueryReadingTest` fails on a
  handler that asks the engine.
- **Breaking for upgrades from before 2.10.0 — vault blobs must say which
  file they belong to.** The at-rest password also seals waiting
  change-request bodies and the PinVault-Token secrets. In the form used
  before 2.10.0 (`VLT-ENC1`, no associated data) such a blob, copied into a
  vault row by someone who can write the database, opened there and was
  served as that file. Change requests and token secrets are now sealed
  bound to their own kind, and an unbound blob in a vault row is no longer
  opened — by a download or by the startup pass. A server that ran 2.10.0
  once has none left. Upgrading straight from an older version: start once
  with `VAULT_AT_REST_BIND_LEGACY=true`, then remove it.
- **`PIN_CHANGE_APPROVALS=N` needs N personal admin keys**, not N−1: the
  requester is a personal key too and approves nothing of their own. With
  one key and `PIN_CHANGE_APPROVALS=2` the server used to start, and no
  gated change could ever be applied.
- **A re-uploaded vault file continues its version sequence** (V32
  `vault_version_watermark`): devices keep the newest version they verified
  as a floor (below), and a file that restarted at v1 after a delete would
  be refused by all of them.
- **Attestation key rebind needs a certificate that proves the device.**
  The 2.10.0 rebind accepted a certificate whose device id the device had
  only claimed at enrollment; after "forget identity" the attestation row
  stays, so the holder of any unbound enrollment token could take it over
  with its operator overrides. The certificate must now prove the id (the
  id is its own, a token bound to the device, or an attested key with the
  app binding); otherwise `key_mismatch` as before 2.10.0. A token anomaly
  on the device survives the rebind: lifting it stays an admin's call.
- **A Config API id must be a JSON string.** A bare word or a number
  skipped the identifier check and started an API no later request could
  name. A malformed state reference on a card now makes it stale instead
  of never stale, and a request whose card cannot be read is not applied.
- **`ADMIN_WRITES_FROZEN=true`** refuses every admin change (`423
  admin_writes_frozen`) while admin reads and every device call go on: for a
  expired subscription or licence, or maintenance, without stopping the server.
- **The key-set card says what is published**: version, a fingerprint per
  key, how many must sign, the Config APIs it is for (it said "v?").
- Docs and compose: `demo-server/docker-compose.yml` passes every variable
  its README documents (about 45 were silently dropped, among them
  `TRUSTED_PROXIES` and the Play Integrity keys); the sample host's
  production example closes the live-check override
  (`PIN_LIVE_CHECK_ALLOW_OVERRIDE=false`).

### Android and iOS libraries

- **Breaking — pinned clients send over TLS only.** `GUIDE.md` said so; only
  the Config API's own client did it. An `http://` request (or `ws://`
  socket) through `getClient()` / `applyTo` (iOS `session()` / `applyTo`)
  went out unpinned wherever the platform allowed cleartext. It now fails
  before anything is sent, and no https→http redirect is followed (Android
  `applyTo` builders followed them). Android: set `connectionSpecs` after
  `applyTo` if a builder of yours really needs cleartext. iOS:
  `followCleartextRedirects` is accepted and does nothing.
- **Android — the redirect guard of 2.10.0 had three ways around it.** A
  WebSocket upgrade skips OkHttp's network interceptors altogether, so a
  30x on the upgrade carried cookies, API keys and the PinVault-Token to
  the other origin: an upgrade is no longer followed to another origin. A
  redirect served from an HTTP cache made its target look like the first
  hop: the origin is now the call's own. A header whose value changed
  between attempts of one call (a refreshed session) was not recognised as
  the app's. `applyTo` now wraps the builder's `CookieJar` — call it last.
  Behind an HTTP proxy, `host:port` pins and identity hosts are judged by
  the target's port, not the proxy's.
- **A vault file keeps a version floor.** The only floor was the stored
  copy's version: after `clearFile`, a stale or revocation wipe, or a first
  install, whoever answers for the Config API could serve any older version
  the signer once signed. The newest version verified is now kept per file
  across all of those. (Not changed: a `304` still counts as "current"
  without a signature, and vault signatures carry no time.)
- **Reads of a vault key the config does not name answer "nothing stored".**
  They returned the stored copy without any of the checks.
- **Android — a lost signing-key set is not "no set".** With the entry
  deleted, the compiled-in keys — possibly revoked by that set — verified
  configs and vault files again; now nothing verifies until a set of at
  least the remembered version arrives. The `issuedAt` replay floor is also
  taken from the verified stored envelope, not only from its own entries.
- **iOS — a block made with `ConfigApiBlock.init` and no signing key is
  refused**, as on Android: it started (also in a release build) and ran
  with no verification at all, without `allowUnsigned` ever being said. The
  initializer adds the trailing slash the builder adds.
- **iOS — a container put back does not bring its older signed config
  back** (the Keychain mirror records which envelope is active); scope and
  Config API ids are compared exactly, not by Unicode equivalence; the
  client certificate is presented only on a session whose server
  certificate passed the trust check, and only to the address the session
  connects to.

### React Native and Flutter bridges

- See the packages' changelogs. In short, for release builds with a native
  security file: a vault file's signature key, encryption and screen lock
  come from its `vaultFiles` entry alone (an entry that left them out used
  to hand them to the bundle); with managed trust roots `wantPinsFor` comes
  from the file; every Config API the file declares must be in the config
  unless marked `"optional": true`; no relative endpoint may contain `..`.
- **React Native on Android — RN's own networking follows the same rules.**
  The clients behind `fetch`, `<Image>` and `WebSocket` copied the pinned
  socket factory but not the rest: in a release build they now refuse
  `http://` / `ws://` (a debug build still reaches Metro), and a WebSocket
  handshake redirected to another origin is not followed. The bridge needs
  the 2.11.0 core (`BridgeNetworking`).

### Known and accepted

- A vault file can still be frozen at an old version by whoever holds the
  Config API's TLS key (a `304`, or the same signed bytes again): vault
  signatures carry no time. Closing it needs a wire-format change.
- `fetchAttestationToken` (bridges) returns the token to JS/Dart; without
  `proofOfPossession` it is a bearer credential the bundle can read.

## 2.10.0 — 2026-11-12 — stale approval cards, scoped key sets, vault blobs bound to their file, redirects keep headers back, bridges take more from the native file

### Server

- **Four more approval cards go stale when what they act on moved.** With
  `PIN_CHANGE_APPROVALS` on, two requests approved out of order could do what
  neither card said: a vault upload without `?policy` took the file's policy
  at the time it ran, so content shown as "access token" landed in a file made
  public in between; a bootstrap rotate installed a backup key a regenerate
  had replaced (apps with the new pins then could not reach the Config API); a
  Config API start stopped an API that took the port after the request; a
  device key reset removed a key registered after it. These cards now record
  `stateRefs` (the bootstrap certificate, the port, the vault file's
  version/policy/encryption/expiry, the device key), checked again at approval
  without planning anything twice; a moved one makes the request stale (409,
  `change_stale` in the audit log). The device key reset card now names the
  key it removes. Every gated operation declares how its card is kept from
  going stale (`ChangeDescriber.STALENESS`); a new operation without an entry
  fails `ApprovalStateRefsTest`.
- **Breaking — signing-key sets must name their Config APIs.** A set without
  `configApiIds` is refused (409): any deployment whose app carries the same
  recovery key could relay it. `ALLOW_UNSCOPED_KEY_SETS=true` accepts it as
  before.
- **Vault content at rest is bound to its file** (`VLT-ENC2`: Config API and
  key in the AES-GCM associated data). A blob copied into another row no
  longer opens there; `VLT-ENC1` blobs still open and are rewritten at start.
- **A device that enrolled again can attest again.** Over mTLS, an attestation
  signed by the key of the connection's client certificate releases the old
  attestation key and registers the new one with the full first-key checks
  (`attestation_key_rebound` in the audit log); it used to stay `key_mismatch`
  until an admin forgot the device (2026-10-29 #7).
- **An enrollment token is given back** when the request that spent it issued
  nothing: a "device already enrolled, retry with the same token" refusal or a
  failure while issuing (E6).
- **The ACL manager lists the device ids phones send** (`GET
  /api/v1/config-apis/{id}/device-ids`: ACLs, attestations, vault downloads,
  device keys) and takes one typed in. It listed connection reports'
  `manufacturer_model` names, which no device sends, so a per-device ACL
  written from there never applied.

### Android library

- **A redirect to another origin keeps the app's headers back.** Clients from
  `getClient()` / `applyTo()` (and React Native's global networking and
  Flutter's WebSocket, built on them) sent every header but `Authorization` —
  a session cookie, an API key, what an app interceptor adds — and a 307/308
  body to whatever host the `Location` named. A cross-origin hop now carries
  only neutral headers and never a body (`CrossOriginRedirectGuard`), as the
  iOS transport and the bridges' `PinVault.fetch` already did.

### React Native and Flutter bridges

- **Breaking (release builds with a native security file) — what a changed
  bundle could still loosen comes from the file**: a block's `healthEndpoint`
  (an endpoint that never answers "ok" rolled every new config back), vault
  files (also without a `vaultFiles` section; new `wipeWhenStale`), the
  expired-config grace (the file's, 0 when it names none),
  `maxClientCertLifetimeDays` above 825, `managedTrustRoots` (it widens trust;
  refused from JS without a file too), the unlocked-device fallback when the
  file requires an unlocked device (`require.requireUnlockedDeviceAllowFallback`),
  and on React Native unpinned global networking
  (`require.allowUnpinnedReactNativeNetworking`). Every key the parsers read
  is classified (`ConfigFieldPolicy`); a key without a decision fails the
  bridges' tests. See MIGRATION.md.

### Known and accepted

- A `user_auth` vault file's first copy is stored before its signature can be
  checked (at unlock); a party holding a pinned server key can set a high
  version that refuses genuine lower ones until the next unlock deletes the
  bad copy. Moving the first copy to the pending slot changes the screen-lock
  flow on both platforms, which has not run on a physical iPhone; left as is.

## 2.9.1 — 2026-11-11 — a failed vault write keeps the stored copy, host identities load at start, lost server keys stop the start

### Server

- **Lost key files stop the start instead of being replaced.** A start that
  found the config signing key, the client CA, the TLS keystore or the server
  CA missing used to make a new one and come up cleanly — after which every
  device refused the server. What the server made is now recorded
  (`key_material`, V31); a recorded file that is missing refuses the start
  and names the files. On a database from before V31, a file every start
  makes counts as made once the database holds data. To make keys again on
  purpose: `ALLOW_KEY_REGENERATION=<names>|all` for one start (review
  2026-11-11, C-10).
- **Client ids that differ only in letter case no longer touch each other's
  certificate.** The client truststore (PKCS12) ignores letter case and
  client ids do not: an upload under `Alice` replaced `alice`'s certificate,
  and enrolling, revoking or forgetting `Alice` removed `alice`'s anchor and
  retired its key. Such an upload is now refused, and removal leaves the
  other id's entry alone. The truststore and the client CA are written beside
  the file and moved over it, one writer at a time, readable by the owner
  only — as every server keystore rewrite now is (review 2026-11-11, C-11).
- **A host certificate change is stale when any Config API it writes to
  changed.** Its approval card fingerprinted only the first Config API; a
  change approved in between in another one that pins the host was
  overwritten. The card now carries `scopeHashes` for the others and the
  approval checks each (review 2026-11-11).
- **The pending list of an enrollment policy holds at its limit when devices
  ask at the same moment**: the count is part of the insert (review 2026-11-11).
- A cancelled call (client gone, server stopping) is no longer logged and
  answered as a 500 (review 2026-11-11).
- Docs: the recovery door renews a valid certificate too (the key on record is
  the proof on both doors); plain `http://` is refused on the Config API's
  own connections only, not by `getClient()` / `applyTo()`; calling
  `fetchScopedConfig` yourself returns the server's answer unchecked.
- Sample host: the production smoke test expects
  `ATTESTATION_POLICY_DEFAULT=production`, as the production compose file
  sets it. RN sample: the release security file fixes `require`
  (unlocked device, hardware-backed keys, vault wipe on revocation, CA trust,
  signer digests) so a changed JS bundle cannot switch them off (review 2026-11-11).

### Android and iOS libraries

- **A vault file the device could not store no longer costs it the copy it
  had.** When writing a new version failed (a full disk, a locked or failing
  Keystore/Keychain), the storage only logged it; the library then recorded
  the new version's signatures, the copy still on disk no longer matched them,
  and it was deleted at the next read. `VaultStorageProvider.save` now throws
  (`VaultStorageWriteException` on Android, `VaultStorageWriteError` on iOS),
  the fetch returns `Failed` with the new code `storage_failed`, the
  signatures on record stay those of the copy on disk, and the next fetch
  tries again. The preferences store commits synchronously. A pending
  screen-lock copy that opened but could not replace the stored one stays
  pending. **Custom `VaultStorageProvider`s must throw when `save` did not
  store the copy** (review 2026-11-11).
- **Host client certificates are presented again after a restart.** A host
  pinned with `mtls = true` got its own client certificate only when a NEW
  config arrived; after a restart whose fetch found the config unchanged (or
  failed offline) the stored certificate was not loaded, and the host got no
  client certificate until the config changed. The stored config's host
  certificates are now loaded from storage at start, without a download
  (review 2026-11-11).
- **iOS: a host whose mTLS is switched off stops presenting its certificate**
  (the Android fix of the same review, ported): the host identities are
  replaced by the new config's, an empty set included.
- Android: the store of registered screen-lock keys is read strictly — a
  Keystore failure fails the fetch (tried again) instead of reading as "no
  key registered" and re-registering into a 409 (review 2026-11-11).

## 2.9.0 — 2026-11-10 — pin history with one-click restore, expiry for everything that expires, the wizard walks to production, a security review's fixes

### Server and dashboard

- **The setup wizard now says how, not only what.** Every checklist row that
  is not READY opens *How to*: numbered steps with the exact command, `.env`
  line or dashboard button that fixes it, an *Open in the Settings card*
  button for settings the dashboard can change (it scrolls to the setting and
  highlights it), the server's own `.env` fix, the restart note and a final
  *Verify* step. The server step starts with the order of work, the
  certificates step has the same for every certificate and host row (whose
  key the backup pin trusts, how to compute your own), and the code step ends
  with *Next steps* down to the first phone (dependency, where the code goes,
  the enrollment token for mTLS, release-build attestation values). Turkish
  and English (`static/js/app-setup-howto.js`). The same walk as one file:
  [SETUP.md](SETUP.md); and as a silent film in both languages on the films
  page (*Setup wizard*, 3:32).
- **A recorded tour of the dashboard** (`docs/animation/pinvault-setup-in-the-dashboard.en.mp4`,
  `pinvault-panelde-kurulum.tr.mp4`): the real panel driven click by click from
  the API key to the generated code, with captions that say what is being done
  and why; the panel is enlarged so its text reads, and a chapter list under
  the video jumps to each stop. Made by `sample-e2e/scripts/record-setup-tour.js`
  on a throwaway server, so it is re-recorded whenever the panel changes.
- **Every pin set is kept, and any of them comes back with one click.** After
  every save the whole pin set of a Config API is stored (`pin_snapshots`,
  the newest 200 per scope; a server upgraded to this version also keeps the
  state its first change replaces). The host page's *Previous pin sets* card
  lists every set the host was served with and *Restore these pins* publishes
  the old pins again; the Config API page's *Pin set history* card restores
  the whole scope (hosts added since are dropped, hosts removed since come
  back above their version watermark; the set's force flag and managed trust
  roots return with it, one host's restore leaves both alone). A restore is a new version with the old
  pins, never the old version — devices refuse downgrades and accept the
  restore as an update. It goes through the same gates as any pin change:
  two-person approval (operation `pins_restore`, the approver sees the
  snapshot and the diff) and the live certificate check. Audited as
  `pins_restored`; the host history gets `pins_restored` rows.
  `GET /api/v1/pin-snapshots`, `GET /api/v1/pin-snapshots/{id}`,
  `POST /api/v1/pin-snapshots/{id}/restore` (`{"hostname": …}` for one host),
  `GET /api/v1/hosts/{hostname}/pin-versions`.
- **The approval card shows everything a change moves.** Found reviewing the
  restore: a whole-scope restore brought back the snapshot's managed trust
  roots, and neither the card, the audit entry nor the staleness fingerprint
  looked at roots — a root withdrawn after a CA incident returned with an
  approval that showed a pin change only. Now a root that any pin change adds
  or removes is on the card and in the audit entry by value
  (`trust root ADDED (…)`, `detail.trustRoots`), the fingerprint covers the
  roots (an approval computed before a root moved is stale, `409`), a snapshot
  that differs only in its roots can be restored and says so in the history
  list, and a pin update's card follows the handler's rule (a body without
  `trustRoots` keeps them). Three cards that only named the operation now say
  what it does, from the same code the handler runs: `server_settings` (every
  key with its saved value before → after; a save the handler would refuse is
  refused at once), `attestation_policy` (each flag and number that moves,
  and a lowered production floor), `attestation_device` (forcePass /
  forceFail / annotations before → after; forgetting a device's key; clearing
  its token anomaly). The `PinVault-Token` key operations got a sentence each,
  and an operation without a card of its own is refused instead of shown as a
  bare name and path (`ApprovalCardsTest` walks every gated route). A
  single-host restore of a host name longer than 120 characters no longer
  answers 404 under approvals. **Upgrade note:** change requests still waiting
  when the server is upgraded were fingerprinted without the roots; they
  answer `409` on approval and have to be requested again.
- **The card and the handler read the same request.** A second look at the
  approval gate found a way past the two-person rule: the card was built from
  the body as UTF-8, the handler read it in the charset its `Content-Type`
  named, and the gate refused another charset only for a header that began
  with lower-case `application/json`. A restore sent as
  `text/plain; charset=UTF-16` (or `Application/JSON; charset=UTF-16`) with a
  one-host body got a card for that one host; approved, the handler could not
  read the body, took it for "no host named" and restored the whole scope,
  trust roots included. Now the gate refuses every gated request that names a
  charset other than UTF-8, whatever the media type (`415`), a request stored
  earlier in another charset is never replayed, and the restore route reads
  its body with the card's own code: a body that is not `{}` or
  `{"hostname": "…"}` answers `400 invalid_body` instead of widening to the
  whole pin set (also with approvals off).
- **A card is bound to what it was computed from.** The settings, attestation
  policy and attestation device cards show a difference; approved after the
  thing they differ from had moved, they applied something else — a policy
  card that showed only a token lifetime wrote its whole flag map back and
  undid a flag tightened in between. Each such card now stores a fingerprint
  (the saved values of the keys it names; the policy and its floor; the
  device's key, overrides and anomaly), the request is described again when
  it is approved, and a different fingerprint answers `409` (stale), like a
  pin change always did. Forgetting an attestation device lists everything
  that goes with its key (a `forceFail` block, annotations, a token anomaly);
  clearing an anomaly that is not there is refused at once; a trust-root
  change and a lowered production floor come first in the one-line summary,
  which is cut at 300 characters, and the settings and policy lines start
  with the number of changes.
- **Uploading a renewed certificate keeps the backup key.** Every upload —
  a host's or the Config API's own — used to make a new backup key, so the
  backup pin compiled into the apps named a key the server no longer had: at
  the first renewal of a CA-issued certificate (every 60–90 days) the
  emergency path broke silently, and *Rotate to backup* then served a key no
  app knew. The stored backup key now stays; a new one is made only when
  there is none or when the uploaded key is the stored backup itself.
- **A host cannot take the name of one of the server's own keystores.** A
  host's keystore is `certs/<host>.jks`, next to the server's: a host named
  `client-ca`, `server-ca`, `recovery`, `client-truststore` or like the Config
  API's own certificate overwrote that file, and the server then quietly made
  a new CA — every device had to enroll again. Generating, uploading,
  regenerating or rotating a certificate for such a name is refused
  (`400 reserved_host_name`, case-insensitive); pinning it by hand or from a
  URL writes no keystore and is still allowed.
- **Deleting a Config API deletes its pin set history.** `pin_snapshots` was
  missing from the purge: a new Config API under the same id inherited the
  old one's history and its *Restore this state* buttons.
- **The expiry monitor watches everything with a date.** Besides the pinned
  hosts' certificates: the Config API's own certificate (the apps' bootstrap
  pins), the client CA, the server CA behind the recovery door, client
  certificates uploaded for hosts, and vault files given an expiry. The Health
  tab's card and `GET /api/v1/cert-expiry` carry a `kind` per row; expiring
  and expired items are audited once a day (`cert_expiring`,
  `vault_file_expiring`) and pushed to the webhook.
- **Vault files can carry the date they stop being valid.** `?expiresAt=` on
  upload, `expires_at` with the policy, a date field in the dashboard's upload
  form and file detail, a badge in the file list. A reminder only: the version
  does not move and devices are still served the file. An invalid date is
  refused before anything is stored.
- **The setup wizard has a "Certificates" step.** Everything to decide on
  before production in one place, each row with its level and the panel page
  that changes it: the Config API's own certificate (self-signed is fine
  because it is pinned; backup key; the name phones connect to), the mTLS
  side (client CA and its `clientCaPins` value, device certificate lifetime,
  enrollment mode, recovery door, server CA), every pinned host (source,
  validity, whose key the backup pin trusts, mock listeners) and the vault
  files with an expiry. `GET /api/v1/setup/certificates`.
- **A token anomaly stops an iPhone's tokens too.** A device whose tokens a
  backend reported as abused (`token_anomaly`, ATTESTATION.md §5.2) kept
  passing attestation when it was an iOS device: the flag was only raised on
  the Android path, so the iPhone went on receiving fresh tokens for the hour
  the report is meant to hold. It is raised for both platforms now. Found by
  the iOS run of sample-e2e (R11).
- **Pre-production review (2026-11-11), server.** Ten findings, fixed:
  - **BREAKING — the management listener binds `127.0.0.1` unless
    `MANAGEMENT_BIND` says otherwise, with admin keys too.** It is plain HTTP;
    with keys it used to bind every interface, and an `X-API-Key` read off the
    network is an admin for good. Remote admins: `MANAGEMENT_HTTPS_PORT`, or
    `MANAGEMENT_BIND=0.0.0.0` behind something that terminates TLS. Containers
    need `MANAGEMENT_BIND=0.0.0.0` inside (both compose files already set it;
    a bare `docker run -p …` of the image must pass it), and so does a server
    that emulators reach on the LAN address. The start-up says so in one line.
  - **BREAKING — governance settings that do not read stop the start.**
    `PIN_CHANGE_APPROVALS` (1–5), `PIN_LIVE_CHECK` (off | warn | enforce),
    `PIN_LIVE_CHECK_ALLOW_OVERRIDE` (true | false), `CONFIG_TTL_SECONDS`
    (60–2592000) and `RECOVERY_REQUIRED_SIGNATURES` (1 to the number of
    recovery keys) are trimmed and read in any case; anything else used to
    mean "off" (`PIN_CHANGE_APPROVALS=two` ran without a second admin,
    `PIN_LIVE_CHECK_ALLOW_OVERRIDE=False` left the override open,
    `CONFIG_TTL_SECONDS=0` expired every config as it was signed).
  - **A failed start no longer wipes the settings saved from the dashboard.**
    Any start-up failure with saved settings present used to set all of them
    aside — a port in use or a busy database took `PIN_CHANGE_APPROVALS=2`
    with it. The saved values are now read with the start-up's own parsers
    and rules before anything listens (`SavedSettingsCheck`): what would not
    start is set aside with its name, as before. Any other failed start
    leaves `server-settings.json` alone and is counted there
    (`failedStarts`); the count goes back to 0 when the management listener
    is up, and only the third failed start in a row sets the saved settings
    aside — so a saved value that stops every start in a way no check
    models still cannot keep the server down. Stderr says which attempt it
    was. A single saved value the catalog no longer accepts (a hand-edited
    file, a range changed by an upgrade) is left out on its own with a
    warning. **`PIN_CHANGE_APPROVALS` of 2 or more can no longer be saved
    from the dashboard without the personal admin keys to approve with**
    (`400 would_not_start`; the start-up's own rule): saved on a server with
    only a shared `API_KEY`, it stopped every following start.
  - **Pin writes are no longer last-writer-wins.** Every write of a scope is
    serialised (`PinConfigStore.locked`), a write whose live check was still
    probing when another one landed is refused, and no host is stored below
    a version it has had (changed content sent with an old number goes one
    above the highest, so devices see it). Of two simultaneous adds of one
    host only the one whose pins were stored installs its keystore. `GET /api/v1/config/{id}` answers with
    `X-PinVault-State`; a full-config write that sends it back as
    `X-PinVault-Base-State` gets `409 {"error":"stale_config"}` when the
    scope moved (without the header a write is unconditional, as before).
    The dashboard sends it with every full-config save (pins, and the trust
    roots card): a tab with an old copy used to remove the host —
    or bring back the trust root — another admin had just changed; now it
    says the pins changed, reloads, and the change is made again. With
    approvals on, a stale save is refused when it is requested.
  - **Host names ignore case, as devices compare them.** `Api.bank.com`
    added after `api.bank.com` was a new host at v1 to the server and the
    same host to every device, which refused the whole config as a
    downgrade. An entry that differs from a stored host only by case is that
    host (stored spelling, version goes on); a host re-added in another case
    continues above its old versions. A scope that already holds one host
    under two spellings is merged into the first at its next save, audited
    as `host_names_merged` with both names.
  - **A valid admin key is never locked out.** `ADMIN_AUTH_FAILURE_LIMIT`
    cut an address off before the presented key was compared, so 30 wrong
    keys from an address admins share locked every valid key out for ten
    minutes. The key is identified first; only wrong keys are cut off
    (`429`). A request with no key gets the usual `401` and is never
    counted, so the dashboard can still ask for the key; requests an earlier
    plugin already answered are not counted either.
  - **A host ACL approval card shows the whole change.** It showed the first
    ten names of a line cut at 300 characters while the handler applied the
    whole array, unvalidated. Card and handlers now share one plan
    (`HostAclChange`): every name must be a host name (400 otherwise), the
    card lists everything granted and taken away, starts with the counts,
    and goes stale when the list moved before approval.
  - **BREAKING — an uploaded client certificate goes under the id in its own
    CN.** `POST /api/v1/client-certs/upload` refuses another `clientId`
    (`400 subject_mismatch`; without one, the CN's id is used). Requests are
    attributed to the CN's id, so a certificate uploaded as `partner-1` with
    a device's id in its CN was that device. A certificate is a device's own
    only while a row that is not revoked exists under its id, and a revoked
    row no longer vouches for a fingerprint. The CN's id must be a valid
    identifier (`[A-Za-z0-9._:-]{1,64}`, after the optional
    `PinVault Client: ` prefix): a certificate whose CN is anything else —
    spaces, a DNS wildcard, more than 64 characters — cannot be uploaded.
    An uploaded certificate whose id equals a device id is bound to it for
    reports and `X-Device-Id` but is not a *proven* identity of that device:
    it replaces none of its keys and opens none of its `token_mtls` files or
    host client certificates. **Certificates uploaded earlier
    under an id other than their CN's stop authenticating** (`403
    reenroll_required`): upload them again under the CN's id.
  - **`POST /api/v1/attest` on an mTLS listener** holds the body's `deviceId`
    to the presented certificate (`403 device_identity_mismatch`), as
    `X-Device-Id` already was: an enrolled device could attest in another
    device's name.
  - **An mTLS mock host stays mTLS when its certificate changes.** The
    restart brought it back on the same port as plain TLS (no client
    certificate, no revocation check). Each running mode restarts in its own
    mode on its own port, by the call the server start uses; without the
    client truststore the mTLS mock is stopped.
  - Also: the "unauthorized host request" log line carries a count and
    well-formed names only (it logged the caller's `?hosts=` and
    `X-Device-Id` as sent), and `test-connection` builds its JSON instead of
    pasting the mock's answer into it (`body` is now a string).
- **A signed narrowed view names the request it answers (review item M6).**
  `GET /api/v1/certificate-config?hosts=…`, a request with `X-Device-Id`
  and the config inside an attestation answer (body `hosts`) are signed
  views narrowed to a host set or a device's ACL, and nothing in the payload
  said which request they answered: whoever can answer as the Config API
  without the signing key (a pinned TLS key, a proxy or CDN in front) could
  hand a device that wants the full config a genuine, fresh, narrow view,
  and every other host lost its pins (with `managedTrustRoots()` it fell back
  from leaf pins to "platform CA + root"). The signed payload of such a view
  now ends with `"view":{"hosts":[…],"deviceId":"…"}`: the REQUESTED set in
  canonical form (split at `,`, trimmed, ASCII lower case, de-duplicated,
  sorted by code point) and the claimed device id, each left out when not
  part of the request; the full config carries no `view` and its payload is
  byte for byte what it was. The served pins are computed from the canonical
  set (host names now match the ACL without regard to ASCII case), so two
  spellings of one request get the same pins and the same cached envelope;
  the signature cache key names the view, so a narrowed envelope never
  answers a full request or another request. Unsigned answers
  (`?signed=false`) are unchanged. Each distinct request is its own signed
  content: with an external signer a scoped fleet costs one signing per
  device per half TTL (SECURE_OPERATIONS). Wire format: SERVER_IMPLEMENTATION_GUIDE.md §3,
  ATTESTATION.md §2.2 and openapi.yaml describe the field.
- **Narrowed views cannot be used to run the signer at will.** Since `view`
  every distinct `?hosts=` set and `X-Device-Id` is its own signed content,
  and on a TLS Config API both are the caller's claims: made-up values were
  a cache miss and a signing each — HSM/KMS calls at will, the 512-entry
  cache evicted, and with `CONFIG_SIGNERS=command|pkcs11` the signer's
  permits and queue full, so real devices and the full view's pre-signing
  got `503`. Now: `X-Device-Id` must be a valid identifier
  (`400 invalid_device_id`) and `?hosts=` names at most 2000 hosts
  (`400 too_many_hosts`), before anything is looked up; with the cache on, a
  narrowed view that is not cached is signed only within its requester's
  budget per 10 minutes — the verified client id on an mTLS listener
  (`CONFIG_VIEW_SIGN_DEVICE_RATE_LIMIT`, 30), else the source address behind
  `TRUSTED_PROXIES` (`CONFIG_VIEW_SIGN_RATE_LIMIT`, 120); `0` = off, an
  invalid value stops startup — and beyond it `429` + `Retry-After` (the
  attestation answer leaves the config out). Cache hits and the full view are
  never limited, and full views have their own cache. With an external
  signer narrowed views hold at most `SIGNER_MAX_CONCURRENT` − 1 permits and
  never queue (`503` at once), so the full view and the pre-signing always
  find one. A signing that fails no longer leaves its per-key lock behind.
  Tests: `ConfigViewSignLimitTest`.
- **Ktor 3.0.3 → 3.1.3** (every `io.ktor` artifact, test ones included; the
  newest 3.1 patch; Ktor 3.6 needs Kotlin 2.3, the server compiles with
  2.1.0, and the lines in between were not tried). It brings kotlinx-serialization 1.8.1; the pinned
  Netty 4.1 BOM stays. No code change; the whole server suite passes.

### Android

- **A signed config must answer the request this block made (M6).** After
  the signature and before anything is stored or applied — on every fetch
  (init, periodic update, pin-mismatch recovery, custom
  `SignedConfigSource`s alike), for the config inside an attestation answer
  and when the stored envelope is read back — the payload's `view` is
  compared with the block's own request: a block without `wantPinsFor`
  refuses any `view`; a block with it refuses a `view` whose `hosts` is not
  canonical(`wantPinsFor`), whose `deviceId` is not the id it sent (or names
  one when none was sent), or that has keys it does not know. The refusal is
  `ConfigViewMismatchException` (a `SecurityException`) in
  `UpdateResult.Failed`, reported as `config_update_failed`; the stored
  config and the pins in use are untouched, and the same pins in a narrowed
  view are refused too, never `AlreadyCurrent`. A scoped block still accepts
  a payload without `view` (the full config, or a server before 2.9.0: more
  pins, never fewer). A stored envelope whose view no longer matches (an app
  release changed `wantPinsFor`) is discarded with its watermarks kept and
  fetched again; offline that start fails with `NoConfigAvailableException`.

- **A blank per-file `signaturePublicKey` no longer turns verification off.**
  `vaultFile { signaturePublicKey("") }` — an unset build field — built a
  trust without a key, which reads as "unsigned": the file was stored with no
  signature, downgrade or read check inside a signed block. A blank key now
  counts as not set, and the block's own keys verify the file.
- **A signing-key set may list the Config APIs it is for** (`configApiIds` in
  its payload, next to the single `configApiId`). A block with `serverScope`
  takes a set that names Config APIs only when its own is among them. A
  server relays one set to all of its Config APIs, so the single field could
  never be used on a server with two; no shipped tool wrote either. A set
  that names none is still accepted, with a warning: it is what lets another
  deployment's set in when both share a recovery key.
- **A Config API block without a signing key is refused unless it says
  `allowUnsigned()`, however it was built.** The builder always required the
  key; a block made with the `ConfigApiBlock(...)` constructor and no key ran
  unsigned with no flag set, so the release-build guard had nothing to refuse.
  `init` (and enrollment before init) now fails for such a block with the
  reason. See MIGRATION.md.
- **An issuer pin vouches only as a CA, and only for a server certificate.**
  When a pin matches a certificate above the leaf, that certificate must be a
  CA (`basicConstraints`) and the leaf's `extendedKeyUsage`, when it has one,
  must list serverAuth (or anyExtendedKeyUsage). Before, any certificate
  whose key was pinned could sign a leaf for the host, and a client
  certificate from a pinned CA passed as the server. A pin on the leaf's own
  key is unchanged.
- **A forced update that fails leaves no config loaded.** `init` returning
  `ForceUpdateFailedException` used to leave the stored config in the pinned
  clients, although the app is told not to proceed with it. The same goes
  for `init` without a client certificate over a stored config that demands
  an update (`ClientCertificateRequiredException`): that config is unloaded
  too. TLS is
  refused until an update succeeds; that update loads the config again, also
  when the server answers that nothing changed.
- **An imported client key the Keystore cannot read right now is not replaced
  by the bundled keystore.** For an identity whose key was imported from a
  PKCS12, a failing Keystore read as "nothing enrolled" and the
  `clientKeystore(...)` shared by every install was presented instead. No
  client certificate is presented until the device's own can be read — as
  for a CSR-enrolled identity — and likewise while the credential store
  itself is unreadable.
- **Host client certificates follow the config.** When the last `mtls` host
  was switched off, or none of the certificates could be loaded, the ones of
  the config before stayed loaded and kept being presented. And among host
  certificates the pin precedence holds (`host:port`, then the host, then a
  wildcard) instead of the order they were loaded in.
- **A vault file cut down to its header is fetched again.** A stored file of
  exactly 8 bytes was taken for a Keystore failure and kept: it reported its
  version, the server answered "not modified", and the file never came back.
  Files too short to hold an IV and a GCM tag are malformed and deleted.
- **A locked device no longer makes the status calls throw.** With
  `requireUnlockedDevice()` the store keys do not work while the device is
  locked; opening a store, listing it or writing to it let the raw Keystore
  exception out. `isEnrolled`, `isEnrollmentPending`, `enrolledClientCN`,
  `enrolledClientNotAfter` answer false / null then ("cannot tell" — nothing
  is discarded) and `unenroll` does not throw; inside the library an
  unreadable store is `StoreUnreadableException`, a refused write included.
- **An issued client certificate is checked against the trusted clock**, not
  the device date: renewal (when to renew, and the answer's validity) and
  enrollment answers, CSR and PKCS12, use the block's trusted clock. Before
  the first config was ever stored that clock is the device clock.
- **A config accepted after a rollback is no longer "the rolled-back one".**
  Its marker stayed, so every later fetch of the same signed config was
  applied again and the connection pools were emptied each time.

### iOS

- **A signed config must answer the request this block made (M6)**, as on
  Android and with the same decisions on the same payloads (the five vectors
  of the spec run in `ConfigViewBindingTests`). The payload's `view` is
  checked after the signature and before anything is stored, applied or
  compared for replay: on every fetch (init, periodic update, pin-mismatch
  recovery, custom `SignedConfigSource`s), for the config inside an
  attestation answer (against the `deviceId` that attestation request named,
  `unknown-device` without a usable id) and when the stored envelope is read
  back. The refusal is the new `PinVaultError.configViewMismatch(message:)`
  (`exceptionName` `ConfigViewMismatchException`, message starting with
  "Signed config rejected:") in `UpdateResult.failed`, reported as
  `config_update_failed`; the stored config, its watermarks and the pins in
  use stay as they were, and the same pins in a narrowed view are a refusal,
  never `alreadyCurrent`. A stored envelope whose view no longer matches is
  discarded with its watermarks kept and fetched again; offline that start
  fails with `noConfigAvailable`. Host names and device ids are compared by
  Unicode scalars (Swift's `==` would take canonically equivalent spellings
  as one), and the canonical set is built on scalars, not `Character`s, so
  `,` followed by a combining mark still separates, as in Kotlin.
- **The screen-lock unlock no longer needs the private key before the
  prompt.** The `userAuth` key is an RSA Keychain key (not in the Secure
  Enclave), and for such a key a device may refuse even a silent lookup of
  the private key until the user has passed Face ID / the passcode. The
  library read it before the prompt — for its public half, its kind and to
  check it was there — so on such a device `unlockFile` would return
  `Failed` without ever showing the prompt, and a fetch could neither
  register the key nor store a server-sealed copy. The public half and the
  kind now live in a second Keychain item without user-presence access
  control (`WhenPasscodeSetThisDeviceOnly`, never synchronised), written when
  the key is made; the private key is read only to unwrap, with the context
  the user just passed. That item must be the private key's own: after the
  unwrap's lookup a different public half deletes both and the key counts as
  retired; deleting the key deletes it. A key made by an earlier build gets
  the item the first time the private key can be read (a silent lookup the
  Keychain allows, or after the first passed prompt), and works as before
  until then. **This flow has not been run on a physical iPhone** — the
  simulator does not enforce the key's access control, so whether a device
  refuses the silent lookup is not confirmed; the change makes the flow work
  either way. Before shipping iOS with `userAuth` files, check once on a real
  iPhone that `unlockFile` shows the Face ID / passcode sheet after an app
  restart and opens the file (SCREEN_LOCK.md, "iOS").
- **Numbers a server sends can no longer end the app.** Swift answers an
  integer overflow with a trap, which no `catch` sees. `nextAttestIn` and
  `tokenTtlSeconds` (multiplied by 1000), `tokenExpiresAt` (minus the clock
  skew), the version field of a certificate in an enrollment or renewal
  answer (`+ 1`) and `X-Vault-Version` (minus the stored version) were used
  unchecked: whoever answered for the Config API — no signing key needed —
  could crash the app at every start. The attestation numbers are now held
  to ten years and the year 3000 before any arithmetic, a certificate
  version outside v1–v3 is a parse error, and the vault version check
  compares instead of subtracting. Android wraps silently and was not
  affected.
- The blank `signaturePublicKey` and `configApiIds` changes above, the same.
- **The `wss` half of the trust-check watch never ran.** `PinnedSessionDelegate`
  had `urlSession(_:webSocketTask:didOpenWithProtocol:)` but did not conform to
  `URLSessionWebSocketDelegate`, so the method had no Objective-C selector and
  URLSession never called it: a WebSocket that opened without the delegate
  being asked about a certificate (2.8.1) was neither closed nor recorded as
  `tls-unverified:<host>`. The conformance is there now: such a socket is
  cancelled (close code 1008, policy violation) as soon as it opens — an app
  that only ever saw this on a device with a certificate-validation bypass
  installed will now see its `wss` sockets fail there, as its requests did.
- **A request sent while the sessions were being rebuilt could end the app.**
  The transport handed a `URLSession` out of its lock and created the task a
  moment later, while a pin update, an identity change or a failed per-request
  check invalidated that session on another thread; URLSession answers a task
  on an invalidated session with an exception Swift cannot catch. Each
  session now has its own lock and a retired mark: a task is only made on a
  session that is still open, and a request that finds its session retired
  takes a new one (the pin re-check runs again for it).
- **`requireUnlockedDevice()` no longer falls back silently**, as on Android
  since 2.3.1. When the Keychain refuses a key that works only while the
  device is unlocked, the operation fails with
  `PinVaultError.unlockedDeviceKeyRequired` (`UnlockedDeviceKeyRequiredException`)
  instead of making the key without the requirement and logging a warning.
  `requireUnlockedDevice(allowFallback: true)` keeps the old behaviour. See
  MIGRATION.md.
- **Issuer pins**, as on Android: a pin that matches a certificate above the
  leaf counts only when that certificate is a CA (`basicConstraints`) and the
  leaf has no `extendedKeyUsage` or one with serverAuth (or
  anyExtendedKeyUsage). A CA that also issues client or code-signing
  certificates no longer vouches for those as servers.
- **A Keychain that cannot be read is not "nothing to renew".** Certificate
  renewal read the stored chain through a lenient store and with `try?`: a
  locked or failing Keychain answered `notApplicable`, and a store that could
  not be opened when the client was built turned renewal off until the next
  start. Both are now `ClientCertRenewalResult.failed` with a log line, and
  the next check tries again.
- **A redirect to another host, port or scheme takes nothing of the caller's
  along.** Only a fixed list of credential headers was dropped; an app's own
  session or API-key header, and the body of a 307/308, went to wherever the
  `Location` pointed. Now only `Accept`, `Accept-Language` and `User-Agent`
  follow such a redirect (the library adds what it sets for the new
  destination itself), and a 307/308 that would repeat a body there is not
  followed: the 3xx is the answer (an empty body counts as none). `Range`,
  `If-None-Match`, `If-Modified-Since` and the other conditional headers are
  among what is dropped: the other endpoint answers with the whole resource.
  Redirects within the same endpoint are unchanged.
- An `extendedKeyUsage` extension with an element that cannot be read is
  unreadable as a whole (it used to yield the purposes that did parse), so an
  issuer pin refuses such a leaf even when serverAuth is listed, as on Android.
- A request cancelled by `invalidateAndCancel()` in the instant it started
  could wait forever: its task was cancelled before the response collector
  was registered. Both now happen in one step under the session's lock.

### React Native and Flutter

- **Release builds take `requiredSignatures`, `recoveryPublicKeys` and
  `requiredRecoverySignatures` only from the native security file.** They are
  part of the library's trust-anchor fingerprint, and a changed fingerprint
  resets the replay watermarks: a bundle that added `requiredSignatures: 2`
  and dropped it again reset them at will, after which an older signed
  config was accepted. A value the file does not declare is refused unless it
  is the default (1, no recovery keys). See MIGRATION.md.
- **An endpoint that is absolute in another spelling is refused.** The
  relative-endpoint check looked for `://` and a leading `/` or `\`;
  `" //host/x"` (the URL parser skips leading whitespace), `https:\\host/x`
  and `http:host/x` passed. Whitespace around the value, a backslash anywhere
  and a `scheme:` prefix are now refused, on all four implementations.
- **A vault file's `endpoint` is held to that rule too**, and may not contain
  a `..` path segment (written plainly or as `%2e`). It was still checked for
  `://` and a leading slash only, and it is the request that carries the
  file's token.
- **Release builds take `serverScope` and `clientCaPins` only from the native
  security file.** `serverScope` names the library's config store: a bundle
  that set one where the file named none moved the store to a new namespace
  with no replay watermarks, after which an older signed config was accepted.
  `clientCaPins` say which CA may issue the device's identity. Breaking for
  apps that set either only in JS / Dart: see MIGRATION.md.
- **`PinVault.fetch` follows redirects itself on Android.** OkHttp carried
  every header except `Authorization`, and the body of a 307/308, to whatever
  host the `Location` named. A redirect to another host or port now takes
  only `Accept`, `Accept-Language` and `User-Agent` along and never a body (a
  307/308 with one is returned as the answer), as on iOS.
- **Flutter `PinVaultWebSocket.connect` refuses the headers `fetch` refuses**
  (`Host`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
  `Transfer-Encoding`, `Upgrade`, `Content-Length`) and `Sec-WebSocket-*`, in
  Dart and on both platforms. On iOS it also answers `E_NOT_STARTED` before
  `start()` like every other call, and an engine that detaches closes its
  sockets. Subprotocols are asked for with the new `protocols:` argument (at
  most 8 tokens of at most 64 characters, none twice); the bridge writes
  `Sec-WebSocket-Protocol` from it. The protocol the server picked is not
  reported.
- `PinVault.fetch` on iOS: `timeoutMs` is one limit for the whole exchange,
  redirects included, as on Android (it used to start again at every hop and
  count idle time only).
- iOS: `ios.requireUnlockedDeviceAllowFallback` (the twin of
  `android.requireUnlockedDeviceAllowFallback`) for the stricter
  `requireUnlockedDevice()` above.

### Samples

- `signing-keys.sh keyset -a <configApiId,...>` writes `configApiIds` into the
  set (and warns when it is left out). The server refuses a set that names
  Config APIs but not every one it serves, and warns about a set that names
  none.
- sample-e2e: E11 (host pin history and restore, phone takes the new
  version), E12 (Config API pin set history, whole-scope restore), E13
  (expiry kinds, vault file expiry, audit + webhook), K09 (the wizard's
  certificate step), Y05 (a restore waits for approval and is refused by the
  live check).
- sample-client-ios names its token hosts and asks for proofs, as the Android
  sample does (`tokenHosts(...)`, `proofOfPossession()`): since the token no
  longer goes to every pinned host, the iOS sample's "attest, then call the
  mock host" button sent the request without a token.
- sample-e2e on iOS: the throwaway server builds from the main host's
  `PINVAULT_SERVER_SRC` and takes its own subnet when the main host's compose
  file already pins one; R01, R02, R03, R05, R06, R07 and R10 are marked
  Android-only (they plant the threat with Android tools).

## 2.8.2 — 2026-10-21 — a host pinned from a URL says whose key its backup trusts

### Server and dashboard

- **"Add a host from a URL" names the price of the CA backup.** The second
  pin of a host the server only looked at is the issuing CA's: devices accept
  any leaf that chains to it, including one a stolen CA key signed (the
  eMudhra intermediates, October 2026). The form says so, the approval card
  shows `backupFromIssuer`, and a stored pin the reachability probe finds
  above the leaf in the served chain is labelled *Backup pin — the issuing
  CA* on the host (`ping-remote` now reads the whole chain with
  `-showcerts` and answers `chainPins`, `issuerPins`, `matchedVia`; a leaf
  that matches only through a pinned CA counts as a match, as it does on
  devices).
- **`backupPin` on `fetch-from-url`, `fetch-cert-url` and the bootstrap
  fetch:** a second pin of the site itself (its published backup key, its
  next certificate) takes the issuer's place, so no CA is pinned, and a site
  that serves its certificate alone is accepted. The usual pin rules apply
  (two distinct, well-formed pins). No single-pin or "leaf only" mode: for a
  host whose keys the operator does not control it would make every renewal
  an outage.
- SECURE_OPERATIONS: *Hosts pinned from a URL* and the runbook *A
  certificate authority's key is compromised*.
- Fixed: the 2.8.1 version bump had rewritten the library version inside
  the signed iOS interop fixtures (`demo-server/src/test/resources/ios-interop/`),
  so six `IosClientInteropTest` cases failed with `signature_invalid`. The
  fixtures are the signed ones again; a bump no longer touches them.

### Bridges

- No change to the React Native and Flutter bridges; released alongside.

## 2.8.1 — 2026-10-15 — iOS notices when its trust check was skipped

### iOS

- **A pinned session notices a connection its trust check never saw.** The
  generic certificate-validation killers (the "SSL kill switch" family)
  answer URLSession's server-trust challenge inside CFNetwork, before the
  session delegate: the pins are never matched and nothing in the library
  runs. The delegate now counts the challenges it was asked
  (`TLS/TrustCheckWatch.swift`); a request that completes over a network TLS
  connection while the count is zero fails with `SSLHandshakeException`
  (cause `SecurityException`, "made without PinVault's trust check"; never a
  pin mismatch, so no recovery refetch), a `wss://` socket that opened that
  way is cancelled, and the host goes into every later attestation report as
  `hooking_framework` evidence `tls-unverified:<host>` (ATTESTATION.md §3).
  Per session, not per connection: a resumed TLS session is a new TCP
  connection URLSession shows to nobody (verified against a TLS 1.2 server),
  and a `URLSession` always starts with a full handshake. A measurement like
  every probe: the published tool stops working against the library
  unnoticed; defeating the check takes work aimed at PinVault.
- Documented (ATTESTATION.md §3): the same tools disable
  `SecKeyVerifySignature`, which checks the signature of an issued client
  chain at enrollment and renewal; config and vault signatures use CryptoKit
  and are not affected.

## 2.8.0 — 2026-10-15 — React Native and Flutter release builds take every address from the native security file

### React Native and Flutter

- **A release build takes a block's addresses only from the native security
  file.** A declared block must name its `url` there, and `enrollmentUrl` /
  `renewalUrl` from JS or Dart are refused where the file names none
  (`E_INVALID_CONFIG`, "declare … for Config API … there"). The library presents
  the device's identity to the block's url, enrollment and renewal addresses
  and sends the token to its url, so a bundle that set them could hand both to
  another pinned host — the gap `tokenHosts` / `clientCertHosts` closed in 2.7.0.
  See MIGRATION.md.
- **iOS: `ios.resolve` comes from the native security file in release builds**
  (`"ios": {"resolve": {…}}` at the file's top level; Android reads it for the
  shape). Where the file gives it, it is fixed in debug builds too. The handshake
  still checks the logical host's pins; the bundle can no longer move the app's
  connections to another address.
- `PinVault.fetch` refuses the HTTP client's own headers from JS and Dart:
  `Host`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
  `Transfer-Encoding`, `Upgrade`, `Content-Length`.
- The React Native sample's release security file names its blocks' `url`,
  `clientCertHosts` and `renewalUrl` (its release build was refused at start
  since the `clientCertHosts` rule).

## 2.7.0 — 2026-10-15 — React Native release builds take tokenHosts from the native security file

### React Native

- **Release builds take `tokenHosts` only from the native security file**,
  like `clientCertHosts`: with the block in the file but no `tokenHosts`
  there, a `tokenHosts` from JS is refused. The old rule rested on
  "tokenHosts only narrows the library's default", which stopped being true
  when the default became the block's own Config API (Android 2.4.1, iOS
  2.6.1): a bundle could add hosts that receive the device's token. See
  MIGRATION.md.

### Flutter

- **Release builds take `tokenHosts` only from the native security file**,
  the same rule as React Native above and as `clientCertHosts` already had:
  with the block in `pinvault_security.json` but no `tokenHosts` there, a
  `tokenHosts` from Dart is refused (`E_INVALID_CONFIG`). See MIGRATION.md.

### Libraries

- The attestation managers no longer take the block's live config
  (`liveConfig`); since the token-host default is the Config API only, nothing
  read it.

## 2.6.1 — 2026-10-15 — the attestation token stays with the Config API on iOS

### iOS

- **Without `tokenHosts`, only the block's own Config API carries the token**
  (as on Android since 2.4.1). A block that named no token hosts sent
  `PinVault-Token` (and `PinVault-Proof`) to every host pinned by its live
  config, so a pinned CDN or analytics host received the device's token. An
  app whose API hosts need the token names them with `tokenHosts(...)`; the
  Android, React Native and Flutter bridges are unchanged. The Android and
  iOS `tokenHosts` docs, `ATTESTATION.md` and `GUIDE.md` now state the real
  default.

## 2.6.0 — 2026-10-14 — WebSocket tokens on iOS, Keystore hiccups never replace a key, P12 chain rules, admin routes off the device ports

### Reference server

- **Breaking for setups that administer through the device ports:**
  `CONFIG_API_ADMIN_ROUTES` is **off** by default. The Config API listeners —
  the ports devices reach — answer device endpoints only; admin routes there
  get `403 admin_routes_disabled`, key or no key, and administration happens on
  the management port. `CONFIG_API_ADMIN_ROUTES=on` keeps the 2.5.0 behaviour
  (the server logs a warning at start). The sample host's LAN demo sets `on`;
  its production profile already set `off`.
- **`PinVault-Proof` replay cache per device key:** one device key holds at
  most `PINVAULT_PROOF_PER_KEY_LIMIT` live proofs (default 600, `0` = no
  limit), so a single device can no longer fill the cache every device shares.
  Past the device's share (`proof_quota`) or a full cache (`proof_busy`) the
  answer is `429 rate_limited` with `Retry-After` — it was a `401`, which made
  the device attest again with the same key. Expired entries are swept at most
  once a second.
- **API docs:** `openapi.yaml` is at 2.6.0 and documents `PinVault-Proof`,
  `X-PinVault-Features: forbidden-as-409`, `/api/v1/server-settings`, the
  `429` of vault downloads (`VAULT_DOWNLOAD_CONCURRENCY`) and ES256 tokens.

### iOS

- **WebSockets carry the attestation token:** the upgrade request of a
  `wss://` socket to a token host carries `PinVault-Token` (and
  `PinVault-Proof` with `proofOfPossession()`), as OkHttp's `newWebSocket` does
  on Android; a backend that requires the token refused iOS sockets.
  `webSocketTask(for:)` adds a token already held (without one it starts an
  attestation in the background); the new `makeWebSocketTask(for:)` /
  `(with:)` (async) attests first, waiting at most 10 s as Android does. `PinVault.shared.webSocketUpgradeHeaders(for:)`
  gives the same headers to a socket the library does not open.
- **No client certificate to a proxy:** a TLS proxy that asks for a client
  certificate gets none; the identity is for the origin only.
- **The client certificate stays on the device:** the leaf stored next to the
  identity key is `AfterFirstUnlockThisDeviceOnly` (it had the Keychain's
  default, `WhenUnlocked`, which goes into backups and is unreadable while the
  device is locked). Certificates stored by 2.5.0 are moved at their next use.
- **A server-made key's chain is checked:** a PKCS12 answer
  (`allowServerGeneratedKey()`) is held to the rules of a CSR answer — the
  issuer sent along, `maxClientCertLifetimeDays`, `clientCaPins` — and its
  certificate must be over its own key.
- **An existing identity key is never given up for a server-made one:** with
  `allowServerGeneratedKey()`, only a key that could not be made falls back to
  a PKCS12; a key that is there but failed for a moment (a busy Keychain) ends
  the enrollment with nothing sent.
- **`end_to_end` files recover a missing device key:** a `412` registers the
  key and retries the download once (as on Android).

### Android

- **A Keystore that cannot be read is not a missing key:** on Android 12+
  `containsAlias` answers false for a Keystore error. The identity key, the
  device RSA key, imported client keys and the user-auth key are now checked
  again with `getKey` before anything is generated over them or dropped
  because of them; a Keystore that cannot say leaves everything in place and
  the operation fails (or is retried) instead of re-enrolling the device or
  deleting screen-lock vault copies. Enrollment then fails without sending
  anything: with `allowServerGeneratedKey()` only a key that could not be
  made falls back to a server-made one, never a key that is there but failed
  for a moment (which the fallback then deleted). A delete that was asked for (unenroll,
  a retired key) is not skipped because the alias could not be listed. A
  key the Keystore reports as permanently invalidated (the screen lock
  removed under the user-auth key) counts as retired and is replaced, also
  where Keystore2's `getKey` hides the exception behind a plain
  `UnrecoverableKeyException`, and on Android 7–11, where the legacy Keystore
  reports the key's blob as corrupted once the screen lock it was encrypted
  with is gone (screen-lock vault files stayed unreadable until the app data
  was cleared; found by the E2E suite on API 28).
- **`end_to_end` files recover a missing device key:** a `412` (the server has
  no device key on file, e.g. registration at init failed) registers the key
  and retries the download once, as `user_auth` files already did.
- **A server-made key's chain is checked:** as on iOS, a PKCS12 enrollment
  answer is held to the chain rules of a CSR answer (at least the leaf and its
  issuer, `maxClientCertLifetimeDays`, `clientCaPins`) and its certificate must
  be over its own key. A server that sends a PKCS12 with the leaf alone is
  refused; the reference server sends the client CA with it.
- **A second `init` changes nothing:** it was skipped, but its config and its
  Keystore options (`requireUnlockedDevice`, `requireHardwareBackedKeys`)
  replaced the running ones. `isEnrolled(context, config)` and
  `isEnrollmentPending(context, config)` no longer change them after `init`
  either.
- **A forgotten device registers again at once (Android and iOS):** when the
  server answers an attestation without the key's chain with `key_unknown` /
  `attestation_required` / `attestation_invalid` (an administrator forgot
  the device, or it was re-installed under the same id), the chain goes in a
  second round straight away instead of at the next scheduled attempt. One
  retry per round.
- **On-demand attestation is bounded for requests:** a request to a token host
  that needs an attestation waits at most 10 s for it (OkHttp's call timeout
  cannot interrupt that wait); the attestation carries on, and the next
  request gets its token. `reset()` / unenroll stop one still running.

### React Native and Flutter

- **iOS WebSockets carry the attestation token** (see iOS): React Native's
  SocketRocket sockets get the held token, Flutter's `PinVaultWebSocket` waits
  for one. Flutter's iOS plugin needs PinVault 2.6.0.
- **`PinVault-Token` / `PinVault-Proof` in `fetch` headers (and in Flutter's
  WebSocket headers) are refused:** only the library sets them, for its token
  hosts.
- **`expectedSignerSha256` is Android only:** the docs and types say so, and
  name the iOS counterparts (`ios.expectedBundleIds`, `ios.expectedTeamIds`).

## 2.5.0 — 2026-10-12 — Flutter plugin, pinned WebSockets on iOS, the server behind a proxy

### Reference server

- **`TRUSTED_PROXIES` / `CLIENT_IP_HEADER`:** behind Cloudflare, a tunnel or a
  load balancer every device came from the proxy's address, so the
  per-address limits (enrollment, key registration, reports, refusal
  cut-offs, admin key guesses) counted the whole fleet as one caller. A
  connection from a listed proxy may now name the client (`X-Forwarded-For`
  read from the right, or a one-address header such as `CF-Connecting-IP`);
  anyone else's header is ignored. A proxy peer never counts as "this
  machine" for anonymous admin.
- **Device requests are logged:** one line per request on the Config API and
  recovery listeners (logger `ConfigApiAccess`: listener, status, path without
  query, client address, device id, time); `LOG_LEVEL_CONFIG_API_ACCESS=OFF`
  turns it off. Before, only the management port logged requests.
- **A new look for the dashboard** (style only: the same pages, fields and
  actions).

### Flutter

- **`pinvault_flutter` (new):** a typed Dart bridge over
  the Android and iOS libraries — config, pinned requests, pinned `wss://`
  WebSockets, enrollment, vault files (screen-lock files included),
  attestation, connection events — with the native security file and strict
  parsing of the React Native bridge. See
  [pinvault_flutter/CHANGELOG.md](pinvault_flutter/CHANGELOG.md).

### iOS

- **Pinned WebSockets:** `PinnedSession.webSocketTask(for:)` / `(with:)` open a
  `wss://` socket over the same delegate as `session()`, so the handshake is
  pinned and can present the mTLS identity. The request's headers and timeout
  go into the upgrade request; a `resolve(host:to:)` entry for the host refuses
  the socket (a WebSocket task cannot be pointed at another address).

### Android

- No code changes: 2.5.0 is 2.4.2's library under the version the other
  packages share (the Flutter plugin and the React Native package depend on
  it).

### React Native

- See `pinvault-react-native/CHANGELOG.md`: the Expo config plugin merges
  PinVault's backup excludes into an app's own backup rules.

## 2.4.2 — 2026-10-10 — Expo config plugin, relaxations refused in release builds, ES256 tokens, safer server defaults

### Reference server

- **On by default:** `HOST_CLIENT_CERT_REQUIRE_GRANT` (a host's client
  certificate only to devices the device host ACL names; a scope without an
  ACL answers `403 host_not_allowed`) and `PINVAULT_TOKEN_REQUIRE_PROOF` (a
  `PinVault-Proof` with every token request). `false` turns either off; the
  sample host's demo `.env` keeps the host certificate open.
- **`PinVault-Token` is ES256 by default** (`PINVAULT_TOKEN_ALG`): an EC
  P-256 key whose private half never leaves the server signs it; backends
  verify with the public keys of the new, public `GET /api/v1/attestation/jwks`
  (a JWK Set), so a backend that is broken into cannot mint tokens.
  `PINVAULT_TOKEN_ALG=HS256` keeps the shared secret for backends not moved
  yet. A server switched to ES256 makes a new key at its next token and keeps
  the HS256 one verifying until it is deleted; a key's algorithm is fixed
  (no algorithm confusion). `GET …/token-secrets` lists an ES256 key as its
  public half only. The sample host's production profile fixes `ES256`.
- **The token's audience is required:** the reference verifier
  (`PinVaultTokenAuth`) refuses every token when it has no audience
  configured (it accepted any `aud` with none); the mock hosts accept the
  server's own Config APIs, or `MOCK_HOST_TOKEN_AUDIENCES`.
- **No "changeit" default for P12s:** an upload needs the keystore's password
  (`400 password_required`); a client that does not negotiate a P12 password
  (`X-PinVault-Features: p12password`) gets `CLIENT_P12_PASSWORD`, which has
  no default any more ("changeit" only with `ALLOW_DEMO_SECRETS=true`) —
  without it the request is refused (`400 p12_password_negotiation_required`)
  before an enrollment token is spent. The dashboard negotiates and shows a
  generated P12's one-off password once; its upload forms no longer prefill one.
- **Multipart form fields with a bare name** (`name=password`, as Ktor's client
  writes them) are read; they were ignored, so such an upload fell back to the
  default password.

### Android and iOS libraries

- **`clientKeystore(bytes, password)` needs the password** (no "changeit"
  default; an empty one is refused).

- **Breaking for release builds that kept a test relaxation:**
  `allowUnsigned()` and `allowUnpinnedConfigApi()` are refused in a release
  build (Android: the app is not `android:debuggable`; iOS: compiled without
  `DEBUG`). `init` / `start` and enrollment with such a config fail before
  anything is set up or sent, naming the block and the call. A release app
  that really talks to an unsigned or unpinned Config API keeps them with
  `allowRelaxationsInRelease()` on the block. React Native passes it only
  where the app's native security file allows the relaxation.

### React Native

- See `pinvault-react-native/CHANGELOG.md`: an Expo config plugin
  (`app.plugin.js`) does the native setup at `expo prebuild`.

## 2.4.1 — 2026-10-10 — failed probes raise, production attestation floor, React Native WebSocket pinned and 0.81+

Fixes from the 2026-10-09 OWASP review of 2.4.0 (server Top 10 / API Top 10,
libraries MASVS v2; no Critical or High finding, three Medium ones below).

### Reference server

- **A failed probe is not a clean one.** A signal with `error:` evidence
  counts as raised, and a client-measured signal (`rooted` … `adb_enabled`)
  missing from the report or without a boolean `flag` is raised too: a
  2.4.0 library sent a probe that threw as `flag: false`, and a report could
  leave a signal out.
- **`ATTESTATION_POLICY_DEFAULT=production`**: `strict` plus `software_key`,
  `play_integrity(_missing)` and `app_attest(_missing)` at `reject`, and a
  floor held in code: `rooted`, `emulator`, `debuggable`,
  `hooking_framework`, `app_integrity` and `software_key` are read as
  `reject` whatever the stored policy says (a policy loosened earlier over the
  admin API no longer counts). A PUT lowers one only as the replay of a
  two-person-approved change, otherwise `403 two_person_approval_required`
  (audited as `attestation_policy_floor_refused`); the policy lists them in
  `approvedRelaxations`. The sample host's production profile fixes
  `production` and `MOCK_HOST_REQUIRE_TOKEN=true`.
- **A stranger cannot spend a device's attestation quota.**
  `ATTESTATION_DEVICE_RATE_LIMIT` was counted on the `deviceId` the body
  claimed, before its signature was checked: anyone who knew a device id could
  keep that device from its `PinVault-Token` with three requests a minute, and
  ~10k invented ids made the per-device table refuse every newcomer. The device
  is now counted once the body proved it is that device (signature verified and
  the key is the registered one, or the device is new), a refused attestation
  registers nothing, and a full per-device table lets new devices through (the
  address limiter still bounds the flood).

### Android and iOS libraries

- **A probe that fails raises its signal.** `Signal.error` (Kotlin) and
  `IntegritySignal.error` (Swift) now return `flag: true` with the
  `error:<probe>` evidence, and the root / hooking probes raise on their own
  read errors (`error:prop`, `error:maps`): "could not look" is never
  "clean".

### iOS library

- **Replay watermarks fail closed when the Keychain copy cannot be read.**
  `issuedAt` and per-host versions fell back to the container's plist alone
  while the mirror answered a transient Keychain error (a locked device right
  after a reboot, a busy securityd); a container put back from an older backup
  could then replay a still-valid older config. The store now throws, as the
  trusted clock and the key-set floor already did: no config is judged or saved
  against the plist alone, the next fetch tries again.
- **`PinVault.evaluateServerTrust(_:host:port:)`** (new, public): the pin
  decision of the library's sessions for a TLS connection it does not open (a
  WebSocket on CFStream, an `NWConnection`). Fail-closed before `start`; only
  the handshake is judged (no recovery, no client certificate).

### React Native

- See `pinvault-react-native/CHANGELOG.md`: a release build needs the anchors
  in the native security file, `clientCertHosts` from JS only where the file
  names them, React Native's WebSocket is pinned on iOS too (and on Android
  through a hook of its own), and React Native 0.81+ is supported.

## 2.4.0 — 2026-10-09 — root / jailbreak hardening, proof of possession, fresh attestation, token anomalies

A review of what a rooted or jailbroken device lets an attacker do (OWASP
MASVS v2: RESILIENCE, STORAGE, CRYPTO, PLATFORM). The server now judges by
what the hardware vouches for; the clients bind their verdicts to the report.

### Reference server

- **Hardware facts kept and judged every round** (V26): a chain that verifies
  at TEE/StrongBox level keeps its RootOfTrust, patch levels and serials, also
  under `ATTESTATION_KEY_POLICY=warn`. New flags, `reject` under strict:
  `bootloader_unlocked`, `boot_not_verified`, `key_revoked` (serials checked
  against the revocation list each round), `report_mismatch` (the report says
  otherwise than the record), `config_rollback` (a lower config watermark than
  the device reported before). Software-level chains (emulators) raise none.
  `ATTESTATION_TRUSTED_BOOT_KEYS` allow-lists self-signed verified boot.
  `old_patch_level` uses the attested patch level when there is one.
- **`PinVault-Token` is bound:** a `cnf` claim (`jkt`, `x5t#S256` over mTLS);
  `PinVaultTokenAuth` refuses a `did` other than `X-Device-Id`;
  `PINVAULT_TOKEN_REQUIRE_CERT_BINDING=true` requires the matching client cert.
- **Proof of possession per request** (ATTESTATION.md §5.1):
  `PinVaultTokenAuth { requireProof = true }` / `PINVAULT_TOKEN_REQUIRE_PROOF`
  (production profile: on) refuses a token without a `PinVault-Proof` — a
  DPoP proof (RFC 9449) of the request's method and URL, bound to the token
  (`ath`), signed by the key `cnf.jkt` names, single use (`jti`), `iat` within
  60 s; `publicOrigin` behind a proxy. Reasons `proof_*` in the usual `401`.
- **v2 verdicts:** App Attest client data hash over the canonical string (the
  token beside the report), Play Integrity nonce bound to the device;
  `APP_ATTEST_REQUIRE_V2`, `PLAY_INTEGRITY_REQUIRE_V2` (production profile:
  on), `PLAY_INTEGRITY_STALE_PASS_SECONDS`, `PLAY_INTEGRITY_REQUIRE_LICENSED`.
- **Fresh key attestation** (V27, ATTESTATION.md §3.1):
  `ATTESTATION_FRESH_INTERVAL_SECONDS` (off by default; production profile
  86400) asks every Android device that often for the chain of a key made for
  one round (`"freshAttestation": "due"` → `freshAttestationChain`); its
  hardware facts replace the registration's for the per-round flags (a keybox
  revoked later, the current patch level, an unlocked bootloader now). New
  flags, `reject` under strict: `fresh_attestation_failed` (a hardware-attested
  device's fresh chain does not hold up), `fresh_attestation_overdue` (none for
  interval + `ATTESTATION_FRESH_GRACE_SECONDS`, default 72 h).
- **Token anomalies** (V28, ATTESTATION.md §5.2): the reference verifier
  counts each device's token use per window (`PINVAULT_TOKEN_ANOMALY=warn|refuse`,
  production profile `warn`; over 8 addresses or 1200 requests in 10 min) and
  reports the device; other backends report with
  `POST …/attestation/devices/{id}/anomaly`. The device's rounds raise
  `token_anomaly` (strict: reject) for `ATTESTATION_ANOMALY_TTL_SECONDS`
  (1 h) or until cleared (`DELETE …/anomaly`, gated). `refuse` answers
  `429 token_anomaly` until the window ends.
- Upgrade note: stored policies take the new flags at the default profile's
  action, so a strict server now rejects a phone with an unlocked bootloader.

### Android library

- **`consumer-rules.pro` keeps only the six Gson wire types** and the Retrofit
  service; `PinVault`, the configuration types and internal members are
  renamed in minified apps (`GsonModelPackageTest` guards both directions).
- **`GuardedOperation.LOAD_FILE`:** `loadFile` asks the environment guard.
  An exhaustive `when` over the enum needs a branch for it.
- **Breaking — vault file keys** must match `[A-Za-z0-9._-]{1,64}` and not be
  only dots, for the Builder, the constructor and `copy()` alike: an app with
  another key fails at init. Rename the file (`vaultFile("<new key>")`) and let
  it be fetched again.
- Root probe: properties fall back to `getprop` only where reflection is
  refused (read once, 500 ms at most); unreadable ones are `error:prop`
  evidence. An unverified boot or an unlocked bootloader goes along as `hint:`
  evidence that raises nothing (the server judges them from key attestation;
  GrapheneOS / CalyxOS boot `yellow` with a locked bootloader). Unreadable
  `/proc/self/maps` is `error:maps`. Hooking probe: frida-server's default
  loopback ports.
- `IntegrityVerdictProvider.verdict(nonce, deviceId)` (default: `verdict(nonce)`;
  a provider compiled against the older interface is asked with the nonce;
  the library is now built with `-Xjvm-default=all-compatibility`, so interface
  methods with a default are JVM default methods and Java implementations need
  not implement them);
  `PlayIntegrityVerdictProvider` sends the v2 nonce — to a server whose
  challenge says `verdictBinding: 2` only, like the iOS App Attest v2 round.

- **`proofOfPossession()`** on a Config API block: every request that carries
  the `PinVault-Token` also carries a `PinVault-Proof` signed by the block's
  device key (TEE/StrongBox), `iat` in the server's time. Needs `attestation()`.
- **Fresh key attestation:** asked by the server, the next round carries the
  chain of a Keystore key made for that round with its challenge, then deletes
  the key (`keystore/FreshAttestationKeys`); at most one per 10 minutes.
- The token goes out over HTTPS only (as on iOS), and a redirect to another
  host, port or scheme no longer carries it (OkHttp drops only
  `Authorization`). The proof is made by a network interceptor, so redirects
  and connection retries get their own.

### iOS library

- **Store keys wrapped by the Secure Enclave:** the encrypted stores' AES/HMAC
  keys and the per-file vault keys sit in the Keychain wrapped by a P-256
  Secure Enclave key; a Keychain dump yields ciphertext. Existing keys are
  wrapped on first read. Going back to an older library starts the stores empty.
- **Watermarks mirrored outside the container:** replay watermarks and the
  trusted clock reference are also kept in a ThisDeviceOnly Keychain item;
  putting an older container back no longer moves them back. The copy also
  records the newest signing-key set applied: a key-set file put back from
  before a rotation (which would bring revoked keys back) leaves the stored
  config unused and fetched configs refused until a set at least as new is
  applied; other compiled-in keys start a new epoch.
- **App Attest v2** (see the server).
- Probes: a receipt counts only when its file exists; a decrypted App Store /
  TestFlight binary is `app_integrity` evidence; `get-task-allow` is read from
  the code signature too; tweaks are found by where they load from, foreign
  images outside the shared cache, Frida threads, current rootless / rootful
  jailbreak markers.
- `GuardedOperation.loadFile`; vault file key rule.
- **`proofOfPossession()`**: a `PinVault-Proof` per token request, signed by
  the block's Secure Enclave key.
- `sample-client-ios`: `DeviceShield` environment guard; Release expects its
  bundle id and requires hardware-backed keys and an unlocked device.

### React Native

See `pinvault-react-native/CHANGELOG.md` (breaking for release builds without
a native security file).

## 2.3.2 — 2026-10-08 — React Native library; iOS bounded app-session reads

### React Native (new)

- **`@umutcansu/react-native-pinvault` 2.3.2** (`pinvault-react-native/`): a TurboModule
  bridge over the Android and iOS libraries for React Native 0.87+ (New
  Architecture). Pinning, keys, signatures and vault decryption stay native; the
  plugin's `fetch` runs on the pinned native session, and React Native's own
  fetch / XHR / images are pinned on both platforms (WebSocket on Android).
  Strict config parsing (unknown keys and wrong types refused), tokens kept in
  native memory only, fail-closed `environmentGuard`, an optional native
  security file for the trust anchors. Jest, Android JVM and Swift tests.
- **iOS library:** `PinnedSession.data(for:maxResponseBytes:)` — the bounded
  read the library already used for its own answers, now for app sessions (the
  React Native plugin enforces its response limits while reading).
- **`sample-client-rn/`**: the React Native sample app (Ana / mTLS / Vault).

## 2.3.1 — 2026-10-08 — OWASP audit fixes (MASVS Android/iOS, ASVS server)

Closes the medium findings of the OWASP audits of 2.3.0 (MASVS on Android
and iOS, ASVS / API Top 10 on the reference server).

### Library

- **`requireUnlockedDevice()` no longer falls back silently.** When a
  device's Keystore refused a key with `setUnlockedDeviceRequired(true)`,
  the key was made without the requirement and the app learnt of it from a
  log line only. Now the operation that needed the key fails with the new
  `UnlockedDeviceKeyRequiredException` (`init` → `InitResult.Failed` for
  the store keys; enrollment, vault files and imported identities report
  `Failed` with that cause). The old behaviour is an explicit opt-in:
  `requireUnlockedDevice(allowFallback = true)` (Java:
  `requireUnlockedDevice(true)`), still with the warning in the log.
  `PinVaultConfig.requireUnlockedDeviceFallback` carries the choice. A key
  the Keystore did make but `requireHardwareBackedKeys()` refused is no
  longer retried without the flag. See `MIGRATION.md`.
- **The Android 7–10 user-auth key, as far as the platform allows.** Before
  Android 11 the Keystore cannot bind the screen lock to a single use, so a
  phone without a strong fingerprint gets a time-bound key. Its window is
  now **5 s** (was 10 s): the Keystore checks it when the cipher is
  initialised, right after the prompt returns. On Android 7–8 the prompt
  for that key now offers a strong biometric and the screen lock
  (`BIOMETRIC_STRONG | DEVICE_CREDENTIAL`, supported there) instead of any
  biometric; Android 9–10 keep `BIOMETRIC_WEAK | DEVICE_CREDENTIAL`, the
  only pair androidx.biometric allows with the screen lock on API 28–29. A
  phone with a strong fingerprint still gets a per-use `CryptoObject`-bound
  key on 7–10, as before. The limitation is now visible: the enum
  `UserAuthKeyKind` (`PER_USE`, `PER_USE_BIOMETRIC`, `TIME_BOUND`; `perUse`,
  `windowSeconds`) moved to `model` and is public, `PinVault.userAuthKeyKind()`
  reads this device's kind, `UserAuthKeyKind.expected(sdkInt, strongFingerprint)`
  tells what a key made now would be, a time-bound key is logged as a
  warning when it is made, and the README's *Locked behind the screen lock*
  has the per-version table. Unit tests run the decisions at API 24, 27,
  28, 29, 30 and 34 with Robolectric. The reference server accepts windows
  up to 10 s, so no server change is needed.

### Samples

- **sample-client wires the three local hardening hooks** it only
  documented before (audit F-1), in every mode, from `App.harden`:
  `environmentGuard` with a small in-app check (`DeviceShield`: `su`
  binaries and Magisk/KernelSU/APatch files, an attached debugger or
  `TracerPid`, Frida/Xposed/Substrate/Dobby in `/proc/self/maps`) that
  refuses `ENROLL`, `FETCH_FILE` and `UNLOCK_FILE` on a compromised device
  and always allows `INIT`; `expectedSignerSha256` from the new
  `host.expectedSignerSha256` property in `sample-host.properties`
  (`client-config.sh --properties` writes it from the server's
  `ATTESTATION_SIGNER_SHA256`; empty = not set; the release build refuses
  an empty value like the other release guards); `requireUnlockedDevice()`
  and `requireHardwareBackedKeys()`. All three are always on in the
  release build type. Test builds (debug, e2e) get three Settings
  checkboxes (`environmentGuardCheck`, `unlockedDeviceCheck`,
  `hardwareKeysCheck`), off by default, so the E2E suite keeps its
  behaviour on userdebug emulator images that carry `su` and have no
  secure hardware. Existing strings and view ids are unchanged.

### Server

- **A host's version moves for every change to its entry.** `PUT /api/v1/certificate-config` bumped a host only when its pins changed; a change to `mtls`, `forceUpdate` or `clientCertVersion` alone was stored without a bump, and since devices detect changes by version, a fielded device never re-read the entry — a host switched to mTLS, or a rotated host client certificate, reached only devices whose data had been wiped (the `toggle-mtls` and `upload-client-cert` routes already bumped for their own change). Now the whole entry but its version is compared. History records the move as `mtls_enabled` / `mtls_disabled` or the new `host_updated` event.
- **Every admin request body is capped.** The admin routes that read JSON with a typed `receive` (hosts, vault admin, governance, server settings, Config API admin, enrollment policies, signing) had no body limit unless the approval gate happened to cover them; a leaked or misused admin key could have the server buffer anything. Ktor's `RequestBodyLimit` is now installed on the management listener and the Config API ports with `ADMIN_UPLOAD_MAX_BYTES` (default 1 MB) as the limit — a declared length above it is `413 body_too_large` before the handler runs, a longer streamed body is cut off while it is read — while the vault upload keeps `VAULT_MAX_FILE_BYTES` and the device endpoints their 64 KB `ClientBodyLimit`. No existing cap is lowered.
- **The `PinVault-Token` secrets must open at start-up.** `AttestationTokenSecretStore` handed a sealed secret back as ciphertext when it had no cipher to open it, so a server started without `VAULT_AT_REST_PASSWORD` after the secrets were sealed signed and verified tokens with bytes that were not the secret, silently. Now a sealed secret without a cipher, or one no password opens, is an `IllegalStateException` naming `VAULT_AT_REST_PASSWORD`, raised at start-up like the other secret checks; a secret that opens only with `VAULT_AT_REST_PASSWORD_PREVIOUS` (or sits in the clear) is re-sealed under the current password, as vault files are.
- **`PinVault-Token`: `iss` is checked** (`pinvault`), after the signature; another issuer is `Invalid("issuer")`.
- **`DELETE /api/v1/client-certs/{id}` answers `404 client_cert_not_found`** for an id with neither a certificate row nor an identity (it answered 200 `revoked: true`). Repeating it on a revoked id, to cascade with `cascadeUnverified=true`, still answers 200.
- **Signing-key sets refuse `requiredSignatures < 1`** (zero would have devices accept unsigned configs).
- **`GET /api/v1/hosts/{hostname}/status` no longer returns `keystorePath`**, a file path on the server; `hasCertificate` (boolean) replaces it. The dashboard reads the new field.
- **No `Server` header; HSTS on the TLS management port.** Ktor's `DefaultHeaders` plugin — which always added `Server: Ktor/3.0.3` — is replaced by the server's own `SecurityHeaders` (the same CSP, `nosniff`, `DENY`, `no-referrer`, `Date`), which sends no `Server` header and adds `Strict-Transport-Security: max-age=31536000` to every response that leaves over TLS (`MANAGEMENT_HTTPS_PORT`), never on the plain-HTTP port.

### iOS

- **PKCS12 import and the Keychain (MASVS audit, finding 1):** the audit suspected that `SecPKCS12Import` without `kSecImportToMemoryOnly` (iOS 16–17) persists the identity in the Keychain with default accessibility and refuses a second import. Checked on the iOS 18.0 and 26.5 simulators (the bare call and the library's): nothing is persisted, the same bundle opens repeatedly, and the key signs — Apple documents memory-only as the iOS default on every version, and the implementation stores items only with `kSecUseDataProtectionKeychain` (macOS), which the library never passes. No behaviour change; the comment in `ClientIdentity.fromPKCS12` now says so, a new app-hosted test (`PKCS12ImportKeychainTests`, identity host suite) pins it on every runtime, and the README says which runtimes CI should cover (18.0 and current).
- **No pinned session follows a redirect into plain HTTP (finding 2):** sessions built with `applyTo(_:)` used to follow `https → http` redirects (OkHttp's `followSslRedirects` default); now they answer the 3xx like the library's own sessions and `session(settings:)`. A backend that must redirect into the clear opts in with `applyTo(configuration, followCleartextRedirects: true)` or `HttpConnectionSettings(followCleartextRedirects: true)`; the library's own sessions never follow one.
- **Biometrics-only screen-lock key (finding 3, MASVS L2 / MASTG-TEST-0064):** `PinVaultConfig.Builder.userAuthBiometricOnly()` (`userAuthStrength(.biometricCurrentSet)`, new `UserAuthStrength` enum) makes the `userAuth` key with `SecAccessControl(.biometryCurrentSet)` and evaluates `.deviceOwnerAuthenticationWithBiometrics`: no passcode fallback, and a change of the enrolled biometrics retires the key — the next `unlockFile` returns `.invalidated`, the locked copies are deleted and fetched again with a new key (`LAError.biometryNotEnrolled` from the prompt and `errSecAuthFailed` from a key use after a passed prompt both map to it; the Keychain item is deleted). The default stays `.deviceOwner` (`.userPresence`, biometrics or passcode). Unit tests over the scripted evaluator, app-hosted tests of the ACL flags and the retirement path (`scripts/test.sh` enrols Face ID on the simulator first), README and PORTING.md §3.

## 2.3.0 — 2026-10-07 — iOS library, attestation, Play Integrity, managed trust roots, environment guard, setup wizard

### iOS (new)

- **PinVault for iOS** (`pinvault-ios/`, Swift Package Manager at the repository root, iOS 16+): pinning with signed remote configs, mTLS enrollment with a Secure Enclave key, vault files, attestation with App Attest, background updates — the Android API and wire protocol, see `pinvault-ios/README.md` and `pinvault-ios/PORTING.md`.
- **`sample-client-ios/`**: the SwiftUI counterpart of the sample app; **`sample-e2e`** runs the end-to-end suite on the iOS simulator (`E2E_PLATFORM=ios`, an XCUITest-based UI driver).
- **Server:** per-key RSA-OAEP MGF1 (`RSA-OAEP-SHA256-MGF1-SHA256` for iOS keys), iOS attestation reports (`device.platform`, held to the platform on record), an App Attest verifier (`app_attest` / `app_attest_missing`) that also stands in for the Android Key Attestation chain under the three `enforce` settings, `secure_enclave` as a hardware key level, `403` answered as `409` + `X-PinVault-Status: 403` to clients that send `forbidden-as-409` on mTLS listeners (URLSession hides 403 bodies there), Apple model ids accepted in reports, and a Swift snippet in the setup wizard.

### Library

- **A `user_auth` download never replaces the verified copy before it is checked.** A server-sealed copy can only be verified after the prompt, and until now a download arriving while a copy was stored overwrote that copy and refreshed its confirmation time at once — so whoever answers the request (the server, or whoever holds its TLS key) could destroy a good copy with bytes found bad, and deleted, only at the next unlock. Now, while a copy is stored, the download goes to a pending slot (`<key>.pending` in the same store) and the stored copy keeps its place, its stamp and its confirmation. `unlockFile` opens the pending copy first: when its signature passes it becomes the stored copy and only then is it confirmed, as of the time it was downloaded (not the time it was opened); when it fails, it alone is deleted and the copy it was to replace is opened instead — for a per-use key that asks for the prompt once more. A pending copy for a key the server no longer has is dropped on its own. The first copy ever stored goes straight to the stored slot as before. Meanwhile `fetchFile` asks the server with the higher of the two versions (a 304 confirms the stored copy), `fileVersion` / `fileStatus` / `isFileLocked` describe the verified copy, `clearFile` and a wipe take both. `VaultFileResult.Updated` for such a download means "downloaded, verified at the next unlock".
- **Vault failure reports carry a fixed code, never an exception message.** `VaultFileResult.Failed` gained `code` (`VaultFileResult.Failed.CODE_*`: `decrypt_failed`, `signature_invalid`, `signature_missing`, `version_rejected`, `encryption_mismatch`, `screen_lock_required`, `user_auth_key_rejected`, `not_configured`, `network_error`, `response_too_large`, `http_<status>`, `other`), and `VaultDownloadReport.failureReason` sends that code instead of `Failed.reason`. The reason — which can carry an exception's text — stays in the result the app gets and in the local log. An `end_to_end` envelope that does not open gives one code and one text whether the layout, the RSA-OAEP unwrap or the AES-GCM tag failed: the server used to be told which, the shape of a padding oracle. The signature covers the plaintext (the server signs the content it stores, one signature for every encryption), so it cannot be checked before the envelope is open; an answer without the signatures the block requires is now refused before the device key touches it.
- **Response bodies are read with a ceiling.** Every body the library reads is bounded: 1 MiB for a config (anything parsed through Retrofit), 256 KiB for small answers (key registration, enrollment, renewal, attestation, host client certificates), 64 MiB for a vault file (the reference server caps uploads at 50 MB by default, so a file it accepted fits). A declared `Content-Length` above the limit is refused before the body is read; a chunked body is cut off as soon as it passes the limit, with at most one byte over it buffered. The refusal is `ResponseTooLargeException` (an `IOException`; vault fetches report it as `response_too_large`). Error bodies that are only quoted are cut, not refused. Before, `body.bytes()` buffered whatever the server sent, and a hostile or broken server could take the app down with an `OutOfMemoryError`.
- **Managed trust roots.** A signed config may carry `trustRoots` (SPKI pins of root CAs). With `PinVaultConfig.Builder.managedTrustRoots()`, a host that has no pin entry is accepted when the platform's CAs validate its chain to a listed root and the leaf names the host; hosts with a pin entry are unchanged, and the feature is off by default. The list is stored with the config, validated like pins (at most 64, no duplicates) and part of change detection; a refusal is the new `ManagedTrustRootException`, which the recovery interceptor treats like an unknown host (one refetch per window). This is the device trust store with the authority taken away from it: a CA added to the device does not count, and a root the operator stops listing stops being trusted on the next config.
- **Where a key lives is reported, and can be required.** The library asks the Keystore for StrongBox first and the TEE next; what it got was never read back, so a ROM that made the key in software left the app (and the server) believing it was in hardware. Every key the library generates or imports is now inspected (`KeyInfo`) and its level logged; the new `KeySecurityLevel` (`strongbox` / `tee` / `software` / `unknown`) is on `ClientCertEnrollmentResult.Enrolled.keySecurityLevel`, in `PinVault.identityKeySecurityLevel()` and in the attestation report. `PinVaultConfig.Builder.requireHardwareBackedKeys()` refuses a `software` / `unknown` key: it is deleted again and the operation fails with the new `HardwareBackedKeyRequiredException` (enrollment, vault file keys, imported P12 keys, the user-auth key, and the store keys made on first use — `init` then returns `Failed`). Keys that already exist are used as they are.
- **An issuer pin checks the host name too.** A pin on a CA certificate says "a certificate this CA issued" — for a public intermediate, any site's certificate. The leaf must now also be issued for the host being connected to (a matching `subjectAltName`, the same rules as OkHttp's verifier), checked by the library itself at the handshake and on every request, so an app that passed its own builder with a relaxed `HostnameVerifier` to `applyTo` is covered. A leaf pin needs no name: the pinned key is the identity, so self-signed and SAN-less certificates work as before. The refusal is the new `HostnameMismatchException` (a `CertificateException`), which the recovery interceptor does not refetch for.
- **Pinned clients follow no redirect into the clear.** A client the library builds (`getClient()`, `getClient(settings)`) no longer follows an https→http redirect; the Config API's own client follows no redirect at all — not to another https host either, since a redirect carries the device headers and a 307 the enrollment body. Builders passed to `applyTo` keep their own settings.
- **Two pins must be two different pins.** A host entry listing the same hash twice passed the "primary + backup" rule and left a rotation nothing to fall back on; it is now refused like a malformed pin (`InvalidPinFormatException`). Bootstrap pins and `HostPin` constructed directly are not checked.
- **Consumer R8 rules no longer keep the library's class names.** The `-keepnames class io.github.umutcansu.pinvault.**` rule (there for readable Timber tags) published, in every consumer's release APK, the names of the two methods a hooking script needs to disable pinning. Minified apps now see obfuscated tags from PinVault; keep the names yourself if you need them in logs.
- **Attestation (Approov-style), see `ATTESTATION.md`.** `ConfigApiBlock.Builder.attestation()` (off by default), `attestationInterval(amount, unit)` (default 5 min, at least 1; a ceiling — the server's `nextAttestIn` and the token's expiry can make it sooner) and `tokenHosts(vararg patterns)` (pin host syntax; default: every host pinned by the block's live config plus its Config API listener). At `init` — after the stored config is loaded and the mTLS renewal check ran — and on every periodic update, each attesting block gets a nonce from `GET api/v1/attest/challenge`, builds the integrity report (`integrity.DeviceIntegrityProbe`: `app`, `device`, and the signals `rooted`, `emulator`, `debugger`, `debuggable`, `hooking_framework`, `app_integrity`, `cloner`, `unknown_installer`, `adb_enabled`, `software_key`, `key_unattested`, `old_patch_level`; a probe that fails contributes `error:<probe>` evidence, never a crash), signs `pinvault-attest:v1:<nonce>:<deviceId>:<sha256-hex(report)>` with the block's device key (made with the identity attestation challenge if it does not exist yet; the attestation chain goes with the first request and again when the server asks for it) and posts to `api/v1/attest` with `currentConfigVersion`, `currentIssuedAt` and the block's `wantPinsFor` as `hosts`. A pass holds the `PinVault-Token` in memory and applies an embedded signed config through the new `SSLCertificateUpdater.applySigned` (the fetched config's checks — signatures, scope, freshness, replay, plausibility — minus the fetch; unsigned blocks ignore it); a reject holds no token and gets no config; **`init` never fails on a verdict**. A coroutine per block re-attests at `min(nextAttestIn, interval, tokenExpiry − 60 s)` ±10 % while the process lives; failures back off 30 s → 5 min and keep the last token until it expires. Nothing new is written to disk.
- **`pinvault-play-integrity`, a new optional artifact** (ATTESTATION.md §11). `PlayIntegrityVerdictProvider(context, cloudProjectNumber, minInterval = 6 h)` implements `IntegrityVerdictProvider` over Google's Play Integrity API: a classic token bound to the round's attestation nonce travels in the report as `verdictProvider {name: "play-integrity"}`. Quota-aware (one request per `minInterval`, null in between; `TOO_MANY_REQUESTS` waits a full interval; a failure that will not change — no Play Store / Play Services, invalid project number — turns it off for the process). The core library keeps only the interface, so an app without the artifact carries nothing of Play Services. Not built in this environment (no Android SDK); compiled against stubs of the Android, Play Integrity and Tasks APIs.
- **The token header.** Every client the library builds or configures (`getClient()`, `getClient(settings)`, `applyTo`) carries an application interceptor (outside the recovery interceptor) that adds `PinVault-Token` to requests for a token host; without a valid token it attests once, synchronously, and sends the request bare when that fails. A `401` whose `WWW-Authenticate` names `PinVault-Token` or whose body says `invalid_token` forces one re-attestation and one retry, never for a one-shot request body; a rejected or failing device re-attests on its schedule, not per request. New public API: `PinVault.attestNow(configApiId?)` and `fetchAttestationToken(host?)` (suspend and callback), `attestationStatus(configApiId?)` → `AttestationStatus(result: PASS | REJECT | FAILED | NOT_ATTESTED | UNSUPPORTED, arc, rejectionReasons, warnings, tokenExpiresAt, lastAttestedAt, nextAttestAt, clockSkewMs, lastError, policyVersion)`, `attestationHeaderName()`, `AttestationTokenResult` (`Token | Rejected | Failed | Unsupported`), the event `PinVaultConnectionEvent.Attestation` (**an exhaustive `when` over the events needs a branch**), `PinVaultConfig.Builder.integrityVerdictProvider(provider)` with the SPI `integrity.IntegrityVerdictProvider` / `IntegrityVerdict` (Play Integrity's token travels verbatim as `verdictProvider`), and `expectedSignerSha256(vararg hex)` (the device raises `app_integrity` itself when none of the APK's signers matches). A block with a custom `CertificateConfigApi` reports `UNSUPPORTED`. The library manifest gains a `<queries>` list of root-manager packages so the `rooted` probe can see them on Android 11+. `PinVaultConfig` (`integrityVerdictProvider`, `expectedSignerSha256`) and `ConfigApiBlock` (`attestationEnabled`, `attestationIntervalMs`, `tokenHosts`) gained trailing constructor parameters with defaults.
- **`environmentGuard { operation -> … }`** on `PinVaultConfig.Builder`. The app's own verdict on the device (a RASP product, RootBeer) is asked before every guarded operation: `INIT` (`init`), `ENROLL` (every enroll / autoEnroll / checkPendingEnrollment overload, and the pick-up of a pending enrollment at init and on periodic updates), `FETCH_FILE` (`fetchFile`, `syncAllFiles`, the periodic sync) and `UNLOCK_FILE` (`unlockFile`, before any prompt). A `false` refuses that operation with `Failed` carrying an `UntrustedEnvironmentException`; nothing is sent, no enrollment token is spent, the library's state is untouched. A guard that throws refuses (fail closed). PinVault still detects nothing itself; the guard makes the check impossible to forget on one code path and runs it right before the operation, not only at app start. `loadFile` is not guarded: keep files that matter behind `userAuth`, so their content is only handed out by `unlockFile`.
- **`integrityTokenProvider { requestHash -> token }`** on `PinVaultConfig.Builder`. Every enrollment request carries an integrity token (Google Play Integrity, or a RASP product's attestation) as `integrityToken`, bound to the request by `requestHash = base64url(SHA-256("pinvault-integrity:v1:" + deviceId + ":" + base64url(SHA-256(csrDer))))` (43 characters; a valid Play Integrity `requestHash` and classic `nonce`), where `deviceId` is the request's `deviceUid`, else its `deviceId`. The provider runs on `Dispatchers.IO` and may block (`Tasks.await`). `null`, a blank token or an exception: the request goes without one. The server decides; the app never judges the verdict.
- **`CertificateConfigApi.enrollWithCsr(…, attestationChain, integrityToken)`**, an eight-argument overload whose default drops the token and calls the seven-argument one. Custom APIs compiled against 2.2.x keep working (the library falls back on a linkage error).
- **Server refusals `integrity_required` / `integrity_invalid`** map to `EnrollmentRefusal.ATTESTATION_FAILED`; `Refused.serverError` tells them from an attestation refusal. No new enum value, so `when` expressions over `EnrollmentRefusal` keep compiling.

### Server

- **Attestation** ([ATTESTATION.md](ATTESTATION.md)): the Approov-style layer that decides which app instances get pins and a token. `GET /api/v1/attest/challenge` hands out a stateless nonce (`base64url(ts ‖ rand ‖ HMAC[0..16))`, `ATTESTATION_NONCE_TTL_SECONDS`, default 120 s, single use through a bounded replay cache; `serverTime` for the clock check); `POST /api/v1/attest` checks, in order, the body shape (`400 unsupported_version` / `invalid_json` / `report_too_large`, 16 KB), the nonce (`400 nonce_invalid|nonce_expired|nonce_replayed`), the `SHA256withECDSA` signature over `pinvault-attest:v1:<nonce>:<deviceId>:<sha256-hex(report)>` with the device's EC P-256 key (`401 signature_invalid`), revocation (`403 device_revoked`), the registered key (`403 key_mismatch`; migration V21 `attested_devices`) and, on a first registration, the Android Key Attestation of the key under **`ATTESTATION_KEY_POLICY=off|warn|enforce`** (default `warn`; `enforce`: `403 attestation_required` / `attestation_invalid` + `reason`, no start without `ATTESTATION_PACKAGE_NAMES` + `ATTESTATION_SIGNER_SHA256`; the identity challenge `SHA-256("pinvault-identity-key:v1:" + deviceId)`, as for CSR enrollment). Both endpoints are on the public allowlist, counted by the refusal limiter, capped at the 64 KB device body limit and rate-limited (`ATTESTATION_RATE_LIMIT` 60 / address, `ATTESTATION_DEVICE_RATE_LIMIT` 30 / device per 10 min; the challenge at twice the address quota). `ATTESTATION_ENABLED=false` leaves them unmounted.
- **Policy evaluation and verdicts.** Every flag the report can raise (`rooted`, `emulator`, `debugger`, `debuggable`, `hooking_framework`, `app_integrity`, `cloner`, `unknown_installer`, `adb_enabled`, `software_key`, `key_unattested`, `old_patch_level`) is `reject`, `warn` or `ignore` per Config API (`attestation_policies`, `GET`/`PUT /api/v1/config-apis/{id}/attestation/policy`, version bumped on every change; `ATTESTATION_POLICY_DEFAULT=strict|lenient` for a scope without one, `ATTESTATION_TOKEN_TTL_SECONDS`, `ATTESTATION_INTERVAL_SECONDS`, `ATTESTATION_REVEAL_REASONS` its defaults). The server adds the signals a client cannot forge before evaluating: `app_integrity` from the report's package and signer digests against `ATTESTATION_PACKAGE_NAMES` / `ATTESTATION_SIGNER_SHA256`, `key_unattested` and `software_key` from the device record (a hardware-attested key clears both), `old_patch_level` from `device.securityPatch` against `ATTESTATION_MIN_PATCH_LEVEL`. Per-device `forceFail` (reject, reason `force_fail`) and `forcePass` (every raised flag demoted to a warning) come first. The answer carries `result`, the 8-hex `arc` (`HMAC(nonceKey, sorted reasons ‖ "|" ‖ sorted warnings)`, resolvable in the dashboard from the device's stored verdict), `warnings`, `rejectionReasons` only with `revealReasons`, `tokenTtlSeconds`, `nextAttestIn`, `device {registered, firstSeen, keyAttestation}`, `policyVersion` and, on a pass, `token`, `tokenExpiresAt` and — when the device's `currentConfigVersion` differs, it sent none, or its envelope is past half the config TTL — `config`: the same signed envelope `GET /api/v1/certificate-config` serves, scoped by the body's `hosts` and the device's host ACL (the GET's scoping and signing loop moved into shared helpers, `servedPinConfig` / `signEnvelope`). A rejected device gets no token and no config; a signer failure leaves the config out and keeps the verdict. The last report (app, device and signals blocks) and verdict are stored per device; hourly counters (`attestation_verdict_counts`, 30 days) feed `GET …/attestation/stats` (24 h / 7 d: passes, rejects, by reason, by warning, device counts).
- **Play Integrity verification, optional** (ATTESTATION.md §11). With `PLAY_INTEGRITY_DECRYPTION_KEY` and `PLAY_INTEGRITY_VERIFICATION_KEY` (the Play Console response keys) `service/attestation/PlayIntegrityVerifier.kt` opens the `play-integrity` token a report carries — JWE `A256KW`/`A256GCM`, then JWS `ES256`, pure JCA — and checks nonce (this round's challenge), age (`PLAY_INTEGRITY_TOKEN_MAX_AGE_SECONDS`, 600), package (`PLAY_INTEGRITY_PACKAGE_NAMES`, falling back to `ATTESTATION_PACKAGE_NAMES`), `appRecognitionVerdict` (`PLAY_INTEGRITY_REQUIRE_APP_RECOGNIZED`, true) and `deviceRecognitionVerdict` (`PLAY_INTEGRITY_DEVICE_LEVEL` basic|device|strong, device), each with a fixed reason. Two new policy flags, `warn` in both profiles: `play_integrity` (failed or unverifiable; a failed verdict sticks to the device until a fresh pass) and `play_integrity_missing` (no verdict verified within `PLAY_INTEGRITY_MAX_AGE_SECONDS`, 86400 — the client sends a token every few hours, not every round). Without the keys nothing is raised and the token is stored as before; `PLAY_INTEGRITY_ENABLED=false` turns it off with the keys in place. V23 adds `play_integrity_result` / `play_integrity_at` / `play_integrity` (Google's summary, never the token or nonce) to `attested_devices`; the device page in the dashboard shows the summary and the policy table the two flags. Tests mint real tokens with keys of their own (`PlayIntegrityVerifierTest`, `AttestationPlayIntegrityTest`).
- **`PinVault-Token`** (`service/attestation/PinVaultToken.kt`, no JWT library): HS256 JWT with `kid`, `iss pinvault`, `sub`/`did` = device id, `aud` = Config API id, `iat`, `exp`, `jti`, `arc`, `pol` and `anno` (the device's annotations, only when it has any). Secrets are 32 random bytes in `attestation_token_secrets`, encrypted under `VAULT_AT_REST_PASSWORD`, one active (made on first use, kid `YYYY-MM-DD-NN`), the previous ones kept for verification: `GET /api/v1/attestation/token-secrets` (requester-run under two-person approval, `attestation_token_secrets`), `POST …/rotate` (`attestation_token_secret_rotate`; answers the kid only), `DELETE …/{kid}` (`attestation_token_secret_delete`; the active one is `409 secret_active`). The reference verifier is the **`PinVaultTokenAuth`** plugin (`plugin/PinVaultTokenAuth.kt`: `kid` lookup, signature, `exp` with 60 s leeway, optional `aud` and required annotations; `401` with `WWW-Authenticate: PinVault-Token error="invalid_token", error_description="…"` and `{"error":"invalid_token","reason":"missing|malformed|unknown_kid|signature|expired|audience|annotations"}`); **`MOCK_HOST_REQUIRE_TOKEN=true`** installs it on every mock TLS/mTLS host. `SERVER_IMPLEMENTATION_GUIDE.md` has verification snippets for Kotlin/Java, Node and Python.
- **Attestation admin API** (management port; Config API ports with `CONFIG_API_ADMIN_ROUTES=on`): `GET …/attestation/devices?result=&q=&page=&pageSize=` (last verdict, ARC, reasons, warnings, key attestation, overrides, key mismatches), `GET …/devices/{deviceId}` (with the trimmed last report), `PUT …/devices/{deviceId}` `{forcePass, forceFail, annotations}` (gated `attestation_device`; a device may be annotated before it ever attested), `DELETE …/devices/{deviceId}` (forgets the key so a reinstalled app registers again; gated `attestation_device`), `GET …/stats`. New audit actions: `attestation_policy_updated`, `attestation_device_annotated`, `attestation_device_forgotten`, `attestation_device_registered`, `attestation_key_mismatch` (one entry a minute per device), `attestation_rejected` (routine — not in `*` webhooks; written when a device's verdict changes, the repeats summarised per minute), `attestation_token_secret_rotated`, `attestation_token_secret_deleted`. Deleting a Config API purges its attestation tables; `GateCoverageTest` covers the new writes.
- **`CONFIG_API_ADMIN_ROUTES=off`**: the Config API listeners answer device endpoints only; every admin route is `403 admin_routes_disabled` there, key or no key (refused before the key is looked at, so the device ports give no oracle on keys). Administration happens on the management port alone, and a leaked `API_KEY` cannot write pins from the internet-facing ports. Default `on` keeps the demo flows; the production profile sets and enforces `off`.
- **Server keystores are PKCS12** (S-5). Every keystore the server owns — its TLS key and backup key, each host's keystore and backup key, the client truststore, the client and server CAs, the recovery listener's key — is written as PKCS12 (`service/ServerKeyStores.kt`); JKS protected private keys, the client CA's among them, with a proprietary SHA-1 cipher the JDK itself abandoned. The `.jks` file names stay (paths are in the database, compose files and backups). A JKS file written by an earlier version still opens (converted in memory, so nothing is written back as JKS) and the startup pass that re-encrypts keystores under `KEYSTORE_PASSWORD` now also rewrites each legacy file as PKCS12, atomically, and prints which ones. Uploading a JKS to add a host is unchanged: the uploaded file is a source only.
- **Attestation abuse limits.** `ATTESTATION_DEVICE_LIMIT` (default 100000): most registered attestation devices one Config API holds; `POST /api/v1/attest` asks for no credential, so under `warn`/`off` invented device ids could grow `attested_devices` without bound — past the cap a new device gets `503 device_limit_reached`, known devices keep attesting. The accepted-nonce cache no longer evicts a still-presentable nonce when it is full (which would have let that nonce be replayed within its 2 minutes): it answers `503 attestation_busy` instead and the library backs off and asks for a new challenge. The policy card and `SERVER_IMPLEMENTATION_GUIDE.md` §9 say plainly that a rejection withholds only the token and new pins, and that an mTLS backend should bind the token's `sub` to the connection's certificate.
- **Managed trust roots** ([ATTESTATION.md §10](ATTESTATION.md)): the pin config carries an optional `trustRoots` list (SHA-256 SPKI pins of root CAs; migration V22 `pin_config.trust_roots`), validated like pins (format, no duplicates, at most 64), part of the signed payload and left out when empty so older clients see nothing new. `PUT /api/v1/certificate-config` replaces the list when the body carries the field and keeps it when the body does not (an older script editing pins cannot drop the roots); a change writes a `trust_roots_updated` history entry (host `*`) and audit action. The dashboard edits the list on each Config API's General tab, and `GET /api/v1/all-configs` reports it.
- **`HOST_CLIENT_CERT_REQUIRE_GRANT=true`**: a host's client certificate (one private key the whole fleet shares) is handed only to devices the device host ACL names; a scope without any ACL serves it to nobody (`403 host_not_allowed`). Unset keeps the open behaviour, where any enrolled device — one that came in with a shared enrollment code, or a phone compromised before its revocation — could collect every host's key. The production profile sets and enforces it.
- **`VAULT_DOWNLOAD_CONCURRENCY_TOTAL`** (default 16): vault downloads served at once in total, on top of the per-address cap. Each download holds the whole file, and for `end_to_end` / `user_auth` its encrypted copy, in memory; a 50 MB `public` file fetched from a handful of addresses at once could exhaust the heap. The Docker images start the JVM with `-XX:MaxRAMPercentage=60`.
- **`INTEGRITY_VERIFICATION=off|warn|enforce`** (default `off`). The enrollment's `integrityToken` is verified on the one-time token path, the enrollment-code path and code-less applications, after the key attestation and before a token, a policy slot or anything else is spent. The server recomputes the request hash from the request's own `csr` and `deviceUid` / `deviceId`, so a verdict captured for another request does not pass. `enforce`: `403 integrity_required` without a token, `403 integrity_invalid` with a `reason` for a failing verdict or a verifier error (`verifier_error`), and no server-made key (`csr_required`). `warn`: enrolls either way and writes the verdict into the `client_cert_issued` audit entry. A waiting request's pickups are tied to its key and not verified again.
- **`INTEGRITY_VERIFIER_COMMAND`**: the token is decoded by an external command (the server itself does not call Google). Stdin `{"token","requestHash","deviceId"}`, stdout `{"passed","reason","summary"}`; anything else is `verifier_error`. Allowlisted environment like the command signer: `PATH`, `HOME`, `LANG`, `TZ`, `INTEGRITY_*` and `INTEGRITY_PASS_ENV`, never a server secret. `INTEGRITY_VERIFIER_TIMEOUT_MS` (default 10000). `enforce` without a command refuses to start.
- **`scripts/play-integrity-verify.sh`**: the verifier for Google Play Integrity (`decodeIntegrityToken` with a service account; curl, openssl and jq). It checks the request hash (or nonce), the package name, the token's age, `PLAY_RECOGNIZED` and the device label (`INTEGRITY_PLAY_DEVICE_VERDICT`, default `MEETS_DEVICE_INTEGRITY`), optionally `LICENSED`. Not tested against Google from this repository; try it in `warn` first.
- **Setup wizard** in the dashboard (`GET /api/v1/setup`, admin key). Step 1 lists the production checklist read from the environment (admins, approvals, webhooks, management TLS, demo secrets, signers, recovery keys, config lifetime, live check, enrollment mode, attestation and its revocation list, server-made keys, integrity) with the `.env` lines to change; it never writes the environment and never shows a secret. Steps 2 and 3 generate the app's PinVault configuration in Kotlin or Java from this server's public values: bootstrap pins, signing keys and required count, recovery keys, `serverScope`, client CA pin, mTLS enrollment and recovery-door URLs, and the chosen protections (`environmentGuard`, `integrityTokenProvider`, `requireUnlockedDevice`, `wipeVaultFilesOnRevocation`, offline lifetime, `requireCaTrust`).
- **The setup wizard writes the address and ports phones use.** Behind Docker or a proxy it used to write the dashboard's own address (`localhost` when opened on the server) and the container's listening ports (8081 instead of 6651), so the generated app could not reach the server. `SETUP_PUBLIC_HOST` and `SETUP_PUBLIC_PORTS` (`listen:published`, e.g. `8081:6651,8092:6652,8083:6656`) supply them; `/api/v1/setup` adds `publicHost`, `publicPort` per Config API and `recoveryPublicPort`. The sample host sets both from `HOST_LAN_IP` and its port mapping.
- **Server settings from the panel.** The setup wizard's first step has a Settings card: 21 non-secret settings (approvals, live check, config lifetime, enrollment mode and attestation, the attestation layer, the address written into the app) chosen with plain explanations and saved to `server-settings.json` next to the database (`GET`/`PUT /api/v1/server-settings`). Every setting is read at start-up, so the panel says a restart applies them and offers "Restart now" (`POST /api/v1/server-settings/restart`, where `PINVAULT_RESTART_ON_EXIT=true` says a supervisor such as Docker starts the process again). A value the environment sets is locked (the production profile's fixed values stay fixed); secrets, ports and the `ALLOW_*` switches are not offered. Saving waits for a second admin with approvals on (`server_settings`), is audited, and is refused when the server would not start with it; a set that still stops the start-up is set aside with the reason, the process exits, and the next start runs without it (the panel shows why).

### Samples

- **sample-client: attestation** ([ATTESTATION.md](ATTESTATION.md)). The TLS block calls `attestation()` when `host.attestation=true` (`HOST_ATTESTATION` in `BuildConfig`, default on in `sample-host.properties` / `client-config.sh`), so the app attests at init and every ~5 minutes, sends `PinVault-Token` to its mock hosts and shows the verdict: a new "Attestation" button runs `attestNow()` and prints result, ARC, warnings, token expiry and the next attestation; `PinManagerLite` gained `attestNowBlocking` / `fetchTokenBlocking` / `attestationStatusOrNull` for the Java layer; the connection event log lists `Attestation` events. **sample-e2e:** scenario 16 (`16-atestasyon-token.spec.js`) turns on `MOCK_HOST_REQUIRE_TOKEN`, attests from the app, checks that a passing phone gets a token the mock host accepts, tightens the policy from the dashboard and checks the rejection, and that a request without a token or with a forged one gets `401`.
- **sample-client: Play Integrity, optional.** `host.playIntegrityProjectNumber` in `sample-host.properties` (empty = off, the default) registers `PlayIntegrityVerdictProvider` from the new artifact in the hosted modes; the composite build substitutes `pinvault-play-integrity` like the core artifact. README explains the three independent switches (app, host keys, policy flag) and the quota.
- **demo-app: release guard** (security review A-2). The demo's lab shortcuts — the unsigned config (`?signed=false` + `allowUnsigned()`), the placeholder second bootstrap pin and the plain-HTTP report channel to the management port — are now behind `BuildConfig.DEMO_INSECURE_CHANNELS` (`true` in debug, `false` in release; `DemoReleaseGuard` is the only place that reads it). A release build verifies the signed config with `-Pdemo.signingPublicKey` (`GET /api/v1/signing-key` → `publicKey`), binds it to the server's Config API id (`-Pdemo.tlsScope`, default `default-tls`; `-Pdemo.mtlsScope`, optional), pins with `-Pdemo.backupPin` as the second pin, and posts its connection reports to the pinned TLS Config API (`PinVaultBackendReporter.pinnedClient`); `src/main`'s network security config has no cleartext domains any more (the lab-host exception moved to `src/debug`). `assembleRelease` stops when the key or the pin is missing, and an APK built without them refuses to start with a dialog that says which property to pass. Release is minified and resource-shrunk (`proguard-rules.pro` strips `Log.d/v/i` and Timber debug calls); `Timber.plant` runs only when `BuildConfig.DEBUG`. The debug build's flows are unchanged.
- **sample-client: `ProductionStyleClient` no longer mirrors the pins into `okhttp3.CertificatePinner`.** That class is what the stock Frida/objection "SSL pinning bypass" scripts hook, it checks only at the handshake, and `requireCaTrust` never reached it. The network layer still imports nothing from PinVault: it takes a `PinningInstaller` callback that the app layer fills with `PinVault::applyTo`, so it gets the library's trust manager, the per-request re-check and the recovery interceptor. `updatePins()` now only evicts pooled connections (the live client follows the config on its own).
- **sample-host**: the image ships `jq` and the server scripts under `/opt/pinvault/scripts/`; compose passes `INTEGRITY_*` through; `.env.example` and `.env.production.example` describe them.

## 2.2.0 — 2026-10-05 — Vault files behind the screen lock, configs that expire

### Library

- **`userAuth(UserAuth.REQUIRED | IF_SCREEN_LOCK)` on a vault file.** The stored copy is sealed with the device's user-auth RSA key (Android Keystore, StrongBox when available), which the hardware uses only after the user passes the screen lock or a strong biometric; content is AES-256-GCM under a fresh key bound to the file name. Before, any code running as the app — a hooked process on a rooted phone — could open every stored file through the app's own Keystore keys. Fetch and sync need no prompt. `PinVault.unlockFile(activity, key, prompt)` (suspend, and a callback overload) shows the system prompt and returns `VaultFileUnlockResult` (`Unlocked | NotFound | Cancelled | Invalidated | Failed`); `isFileLocked(key)`; `loadFile` returns `null` for a sealed copy. `VaultFileResult.Updated.bytes` and the update listener's copy are empty for a locked file. Without a screen lock, `REQUIRED` refuses to store (`VaultFileResult.Failed` with `ScreenLockRequiredException`) and `IF_SCREEN_LOCK` stores as before, sealing once a lock exists. Files stored before `userAuth` was set are sealed on first read.
- **`encryption(VaultFileEncryption.USER_AUTH)`** (server value `user_auth`, needs `userAuth`): the server seals the file for the device's user-auth key, so the content never reaches the app before the prompt. The device registers that key with `POST …/vault/devices/{deviceId}/public-key` and `"purpose": "user_auth"` (same proof rules as the per-device key; the replacement proof now also takes a `user_auth` file's token) at init and before the next fetch after a new key; a `412 user_auth_key_required` registers again and retries once. The envelope is stored as it came and decrypted, then signature-checked, in `unlockFile`; a copy that fails is deleted. Only a server-sealed copy is accepted for such a file: anything else in storage (an open or locally sealed blob, one without the prefix) is deleted unread and `unlockFile` returns `Invalidated`; `loadFile` never returns content for it; a copy whose Config API is unknown is not opened (no signature check, fail closed). New `CertificateConfigApi.registerUserAuthPublicKey(deviceId, publicKeyPem, attestationChain)` (default no-op). A custom implementation compiled against 2.1.1 or earlier lacks it (no `-Xjvm-default`, so the call ends in `AbstractMethodError`); PinVault catches that and fails `user_auth` files with a reason saying the backend does not support them.
- **Android key attestation for the user-auth key.** The key is generated with `setAttestationChallenge(SHA-256("pinvault-user-auth-key:v1:" + deviceId))` — StrongBox with attestation, then the TEE with attestation, then the TEE without — and every user-auth registration sends `"attestationChain": [base64 DER, leaf first]` (none when the device cannot attest; older servers ignore it). Refusals map to `VaultFileResult.Failed` with a reason: `409 user_auth_key_exists` (an administrator must reset the device's user-auth key), `403 attestation_required`, `403 attestation_invalid` (with the server's reason). **What this protects:** root running as the app gets only sealed copies ONLY when the server enforces the attestation (`USER_AUTH_ATTESTATION=enforce` + the app's package name; locked bootloader). Without enforcement the first key a device registers is trusted (trust on first use), so a rooted app's credentials can register a software key on a first registration; replacing a registered key needs the device's credential (client certificate or vault token) together with a passing attestation — which counts only when the server binds the app's package name AND signing certificate — or an admin reset.
- **Copies are stamped with the key the server sealed for.** The key id the library last registered successfully with each Config API is persisted (inside `pinvault_secure_vault_files.xml`) and stamped on each `user_auth` copy. A copy sealed for another key is given up (`Invalidated`) and the next fetch registers again and downloads it again, instead of answering "already current" for ever. Key creation + registration run under a lock, so init's registration and an early `fetchFile` cannot race. A padding failure on unwrap after a passed prompt (the copy was sealed for another key) deletes the copy, forgets that Config API's registration and returns `Invalidated`.
- **Key kinds, and what retires each.** Android 11+: every unlock asks (strong biometric or screen lock). That key is authorised by `BIOMETRIC_STRONG | DEVICE_CREDENTIAL`, which binds it to the screen lock: only removing the screen lock retires it; enrolling or deleting a fingerprint or face does **not** (that invalidates biometric-only keys). Android 7–10 with a strong fingerprint at key generation: a per-use, fingerprint-only key — the one biometric-only kind — retired by a new fingerprint, by removing all fingerprints or by removing the screen lock. Otherwise a 10-second screen-lock key, opened by the prompt or a phone unlock, retired only by removing the screen lock. (KDoc and README said a new fingerprint retires the Android 11+ key; corrected.) The reference server refuses time-bound keys from Android 11+, and from every version with `USER_AUTH_REQUIRE_PER_USE=true`: on Android 7–10 without a strong fingerprint a `USER_AUTH` file then fails with the server's reason. `VaultFileUnlockPrompt.negativeButtonText` (default "Cancel") for the fingerprint-only prompt.
- **Only a retired or missing key** makes a new key; it, a copy sealed for another key, or a copy of the wrong kind deletes a stored copy. Any other Keystore error returns `Failed` and keeps both. "Sealed for another key" is read narrowly: an `IllegalBlockSizeException` / `BadPaddingException` with no cause, or one whose cause is the Keystore's exception with `INVALID_ARGUMENT` (-38). The Android Keystore wraps nearly every failure in an `IllegalBlockSizeException`, and any of them used to delete the copy and the registration after a passed prompt.
- **Stored configs expire.** `expiresAt` is stored with the config. Past it, `init` fails with the new `ConfigExpiredException` when no fresh config can be fetched, and pinned clients refuse handshakes until one arrives (the request then refetches and retries). Before, blocking the Config API kept a device on its last pins forever. `PinVaultConfig.Builder.expiredConfigGrace(amount, unit)` (default 0) trades that for availability. Configs of unsigned blocks stored by 2.1.1 or earlier get 7 days from the first start of this version (written down, restarts do not extend it), whatever their `issuedAt`: 2.1.1 did not write `issuedAt` back for unchanged pins. (A signed block's 2.1.x config is discarded instead, see "The stored config is verified when it is read".) The client `getClient()` hands out follows a freshness write-back (it reads the live config), so a renewed `expiresAt` takes effect without a restart. `getClient(settings)` clients have no recovery interceptor and stop at expiry unless periodic updates (or `updateNow()`) run. Expiry is also checked on every request, not only at the handshake (see "Open connections follow the pins"). A fetch with the same pins now writes the newer `issuedAt`/`expiresAt` back. The periodic worker refreshes every Config API, not only the first.
- **Rollback keeps the replay checks.** A config rolled back after a failed health check no longer lowers the stored `issuedAt` or per-host version watermarks; exactly that config may be applied again. A host the server drops keeps its version watermark too (it used to be forgotten: drop the host, add it again at any version).
- **Refused: configs that would lock a device out** — `issuedAt` more than 1 hour ahead of the device clock (a slow clock must not lose every config), an `expiresAt` already in the past (a custom `CertificateConfigApi` can hand one over; the stored config is kept), a validity window over 30 days or an `expiresAt` more than 30 days from now (the window was not checked for a config without `issuedAt`), a per-host version jump over 1,000,000, a first version over 1,000,000 for a host the device has not seen. A signed config without `issuedAt` or `expiresAt` is refused.
- **`PinVaultConfig.Builder.requireCaTrust(vararg hostPatterns)`**: for those hosts the chain must match a pin and also pass the platform's CAs (network security config included). Compiled in; the server cannot turn it off. A refusal is `CaTrustException` and is not retried. A wildcard with a port (`*.example.com:443`) now matches that port, for pins as well (it never matched before, so such a CA requirement was silently skipped).
- **Open connections follow the pins.** The pin check and the config's expiry ran only in a full TLS handshake, so an HTTP/2 or keep-alive connection, or a resumed TLS session, stayed trusted after its pin was removed or the config expired. Every client the library builds or configures (`getClient()`, `getClient(settings)`, `applyTo`, the Config API's own client) now has a network interceptor that checks the connection's certificates (from the TLS session) against the live config for the request's host and port, and the config's expiry plus grace, before each request; a failure is an `SSLHandshakeException` with the same `CertificateException` cause as a failed handshake, and the connection is closed. On every pin change the socket factories get a fresh `SSLContext` (no session to resume) and the pooled connections of all library-built clients are closed, `getClient(settings)` clients included. `applyTo` clients keep their own pool; the per-request check is their protection.
- **The stored config is verified when it is read.** A signed block stores the signed envelope (payload and signatures) with the config, verifies it at every load against the keys trusted now, and uses the config inside it; stored fields rewritten on the device no longer survive. A stored config that does not verify is discarded: `init` fetches a fresh one or returns `Failed` (`NoConfigAvailableException`, the reason says so). **Upgrade:** a signed block's config stored by 2.1.x has no envelope and is discarded, so the first start after the upgrade needs the Config API once. Unsigned blocks, static pins and custom APIs without `SignedConfigSource` have no envelope and no at-rest integrity.
- **Change detection compares hosts, versions, pin hashes and mTLS flags**, not versions alone: a pin removed without a version bump is applied when the config's `issuedAt` is newer (unsigned blocks: whenever it differs). Different content at or below the stored `issuedAt` is still refused as a replay.
- **A custom `CertificateConfigApi` no longer bypasses signature verification.** New `api.SignedConfigSource` (`fetchSignedConfig(currentVersion)`, `fetchScopedSignedConfig(...)` with a default): a custom API that implements it hands over the signed envelope and the library verifies it like its own client's. **Breaking:** a block with signing keys and a custom API that does not implement it makes `init` return `Failed`, unless the block calls `allowUnsigned()` (stored on the block as `ConfigApiBlock.allowUnsigned`). `signingStatus()` is non-null for a custom API that implements it.
- **`ConfigApiBlock.Builder.serverScope(id)`**: the signed payload must carry `"configApiId": "<id>"` or the config is refused (fetched and stored). Not set: unchanged. Exposed as `ConfigApiBlock.serverScope`.
- **Host names and pins are validated; the store is JSON.** Every config (fetched, static, custom API) is refused as a whole unless each host name is letter-digit-hyphen labels with an optional single leading `*.` and an optional `:port` (1–65535), at most 253 characters, no wildcard directly under a public suffix (`*.com`, `*.co.uk`; a built-in list, not the full PSL), no duplicates; pins must be 44-character Base64 SHA-256. **Breaking:** IPv6 literals and names with underscores are refused; static pins with placeholder hashes make `init` fail. Pins and version watermarks are stored as JSON; the old `|`/`,`/`=`/newline format (in which a crafted host name became another entry) is read once, entries with invalid host names dropped, and rewritten. `mtls` and `clientCertVersion` are now stored.
- **A newer signing-key set clears the replay watermarks.** When a newer recovery-signed key set is applied, the `issuedAt` and per-host version watermarks of that Config API are cleared and a stored config the new set does not vouch for is dropped, so revoking a stolen signing key ends what it planted. Crash-safe: the key-set version the watermarks were reset for is persisted.
- **Keystore failures are not "nothing stored".** The config store and the signing-key store throw the new `StoreUnreadableException` when the Keystore cannot open an entry: the update or init fails for that attempt (nothing applied, retried next call) instead of reading the replay watermark as 0 and `expiresAt` as "never"; `SignatureTrust` no longer falls back to the compiled-in keys (which re-trusted a revoked key for the rest of the process) and reads the set again on the next use. The other stores behave as before.
- **Expiry does not follow a clock set back.** Expiry is decided by the later of the device clock and the highest time seen (persisted per Config API, at most 5 minutes behind, carried forward by the monotonic clock in a running process). The reference goes back only when a config newer than every earlier one is accepted: it becomes the later of the device clock and that config's `issuedAt`. Whether a fetched config is already expired is judged by that clock too, except for a config newer than every earlier one (the one that may correct a reference that ran ahead); whether its `issuedAt` lies ahead is judged by the device clock.
- **Recovery is bounded and updates are single-flight.** `updateNow()` runs one fetch at a time and concurrent callers share its result. The recovery interceptor checks the cooldown inside its lock, lets requests that failed together share one refetch, allows 6 refetches per 5 minutes across hosts (plus the per-host breaker), one per 5 minutes for hosts without a pin entry (`UnpinnedHostException`, new), and tracks at most 64 hosts.
- **TLS 1.3, and the client certificate goes only where it belongs.** The library's `SSLContext` is `"TLS"` instead of `"TLSv1.2"` (which capped connections at 1.2, where the client certificate is sent in the clear); every socket enables TLS 1.2 and 1.3 only, whatever the client's `ConnectionSpec`. **Behaviour change:** the default client identity is presented only to the block's Config API, enrollment and renewal listeners (host and port) and to hosts whose pin entry has `mtls = true`; hosts with a host-specific certificate get that one; no other pinned host gets a client certificate. The peer host is taken from the socket the client opened, never from reverse DNS; unknown means no pin entry and no client certificate.
- **A Config API must be https and pinned.** Enforced at `init` for blocks built any way (constructor included): `https://` for `configUrl`, `enrollmentUrl`, `renewalUrl`, and non-empty bootstrap pins, else `InitResult.Failed`; the block's client refuses TLS without pins and refuses plain HTTP (also `PinVaultBackendReporter.pinnedClient`). **Breaking for tests against `http://`:** call the new `ConfigApiBlock.Builder.allowUnpinnedConfigApi()`.
- **`PinVault.reset()` keeps the replay watermarks**, the signing-key set and the clock reference, and now clears the active config of every Config API (it cleared only the first). A config at the stored `issuedAt` is accepted while nothing is active, so a backend that serves one signature until the content changes works after a reset.
- Logs no longer contain the tail of a vault access token, the ANDROID_ID, the client certificate's CN / client id, or the server certificate's CN ("Pin verified" names the host and the pin).
- **`PinVaultConfig.Builder.wipeVaultFilesOnRevocation()`**: when the server refuses this device's identity, every vault file of that Config API is deleted, locked copies included. The `403 reenroll_required` answer is not signed, so it wipes only when it was about the identity: it arrived on a connection that presented the client certificate the block has loaded (read from the response's TLS handshake), or it is the answer to that certificate's own renewal request over the block's mTLS connection (never one from the recovery door, which asks for no certificate); once per certificate. The same answer on a connection without a client certificate (a TLS-only block, a request before enrollment) still raises the `REENROLL_REQUIRED` event and deletes nothing — it used to wipe the block's files and the user-auth key. `PinVault.unenroll(context, label, wipeVaultFiles)` does it on demand for the Config APIs that use that client certificate for mTLS (label matches and the block names an `enrollmentUrl` or `renewalUrl`, bundles a `clientKeystore`, or has a `token_mtls` file); a TLS-only block sharing the default label keeps its files.
- Enrollment refusals: `identity_already_enrolled` maps to `EnrollmentRefusal.DEVICE_ALREADY_ENROLLED`, `csr_required` to the new `CSR_REQUIRED`, `attestation_required` / `attestation_invalid` to the new `ATTESTATION_FAILED` (the server's `message`, or else its `reason`, is in `Refused.message`).
- **The enrollment key is attested.** The mTLS identity key is generated with `setAttestationChallenge(SHA-256("pinvault-identity-key:v1:" + deviceUid))` — StrongBox with attestation, then the TEE with attestation, then the TEE without — where `deviceUid` is the device id the request body carries (`deviceUid`; `deviceId` when no `deviceUid` is sent). Every CSR enrollment request (token, enrollment code, application without a code, open; and the pickup of a waiting request, with the same key) sends `"attestationChain": [base64 DER, leaf first]` when the key's leaf has the attestation extension. Before, a script, an emulator or a repackaged app holding a token enrolled exactly like a phone; a server that verifies the chain can now tell. A key generated earlier has no chain: when an enrollment is refused for attestation and the key has none, the library makes a new key and sends the request once more (never for a request that waits for approval). New `ClientIdentityKeyProvider.ensureKeyPair(attestationChallenge)`, `attestationChain()`, `attestationChallenge(deviceUid)`; new `CertificateConfigApi.enrollWithCsr(…, requestId, attestationChain)` (default: the six-argument method; a custom API compiled against 2.1.x is called through that one).
- **The verification code is 80 bits, 16 characters** (`XXXX-XXXX-XXXX-XXXX`: the first 10 bytes of SHA-256 over the key's SubjectPublicKeyInfo, Crockford base32). The 40-bit code could be matched by generating keys for a few minutes, so a stranger could have their own request approved under a waiting device's code. The first 8 characters are the old code; SHA-256("pinvault") → `0XMH-GCGP-BW6Z-10F6`. **Breaking for screens** that reserved 9 characters.
- **A key the server made is refused unless the block asks for it.** New `ConfigApiBlock.Builder.allowServerGeneratedKey()`. Without it a PKCS12 answer to a CSR enrollment is not stored, and the library no longer falls back to P12 enrollment by itself when the Keystore cannot make a key (nothing is sent; the token is not spent); both are `ClientCertEnrollmentResult.Failed` with the reason. **Breaking** for apps that enroll against a P12-only server.
- **No PKCS12 is kept in app storage.** Wherever a P12 is accepted — an opted-in enrollment, a host client certificate downloaded for an mTLS host, a bundled `clientKeystore(...)` — the private key is imported into the Android Keystore as a non-exportable key (`KeyProtection`: signing only, digests NONE/SHA-256/384/512, RSA PKCS#1 and PSS; RSA and EC) and only the certificate chain is stored. P12s stored by earlier versions are moved over on first load. Before, the key sat in the encrypted preferences as a P12 whose password is compiled into the app (`changeit` by default). Where the platform refuses the import, the P12 form is kept for that key and a warning logged. A downgrade to 2.1.x cannot read the imported form (enroll again).
- **Issued certificates are held to rules** (enrollment and renewal). A chain of one certificate is refused (it was accepted, and a later renewal then had no issuer to be checked against); the leaf's lifetime is capped by the new `maxClientCertLifetimeDays(days)` (default 825), and a stored certificate that outlives the cap is renewed at the next check; new `clientCaPins(vararg spkiSha256Base64)`: with pins the leaf must be signed directly by a certificate of the chain whose key matches a pin (without pins a renewal must still be signed by the previous issuer). Before, whoever held the enrollment or renewal listener's TLS key could answer with a 50-year leaf from a CA of their own over the device's key; the device stored it and never renewed. A stored chain of one cannot be renewed without pins (`Failed`). **Breaking** for servers that return the leaf alone or issue for more than 825 days.
- **A TLS 1.3 refusal of the client certificate reaches the recovery door.** `ClientCertRenewer.isClientCertRefusal` also takes an `SSLProtocolException` (how Android surfaces the server's post-handshake alert); a pin failure in the cause chain still does not count.
- **Vault signatures name the Config API (v2).** A block with `serverScope(id)` requires `X-Vault-Signature-V2` / `X-Vault-Signatures-V2`, signatures over `pinvault-vault-file:v2:<configApiId>:<key>:<version>:<sha256 hex>`, and verifies them with its `serverScope` — at download, at unlock of a `USER_AUTH` copy, and when the stored copy is read. Blocks without `serverScope` verify v1 as before. With v1 a file of one Config API verified for another that shared the signing key. `VaultFetchResponse` gained `signatureV2` / `signaturesV2`.
- **A vault file's version cannot jump.** A served version more than 1,000,000 above the stored one (or above zero for a first copy) is refused, the bound pin versions have. A `user_auth` envelope is stored before anything in it can be verified, and one with `X-Vault-Version: 2147483647` blocked the real file as "older" until an unlock deleted it.
- **Stored vault files are checked every time they are read.** The signatures a file was accepted with (v1 or v2) are stored with it (`pinvault_secure_vault_files.xml`) and verified again by `loadFile` / `unlockFile` with the block's keys as trusted then; a copy that fails is deleted, `loadFile` returns null, and the reason goes to the log, to `OnFileUpdateListener` (`VaultFileResult.Failed`) and to the new `PinVault.fileStatus(key)` (`VaultFileStatus`: `AVAILABLE | LOCKED | NOT_STORED | STALE | NEEDS_FETCH | INTEGRITY_FAILED | STORAGE_UNAVAILABLE`). The stored forms bind name and version into their authenticated data: the file store writes `PVF2 [version][IV][ciphertext]` with both under the GCM tag and reads the version from the file (it was a plain preferences entry), the preferences store keeps version and content in one sealed entry, a locally sealed `userAuth` copy has the version under its tag (`0x04`); earlier forms are read once and rewritten. The file store no longer deletes the existing copy when a save fails. **Upgrade:** a signed block's copy stored by 2.1.x has no signature on record — `loadFile` returns null (`NEEDS_FETCH`, nothing deleted) until one `fetchFile`, which asks for the whole file. Unsigned blocks: unchanged. Not covered: root restoring the whole storage to an earlier state (an old file with its old signature).
- **Offline lifetime.** New `VaultFileConfig.Builder.maxOfflineAge(amount, unit)` and `wipeWhenStale()`, and `PinVaultConfig.Builder.vaultFileMaxOfflineAge(amount, unit)` as the default. `loadFile` returns null (`fileStatus` = `STALE`) and `unlockFile` returns the new `VaultFileUnlockResult.Stale` once the server's last confirmation of the copy (a download or "not modified") is older than that, by the trusted clock; `wipeWhenStale()` deletes the copy then — on read, at `init` and on every periodic update. Default: no limit, as before (a revoked device that stays offline keeps its files). A copy with no confirmation on record is stale until its next fetch.
- **`PinVaultConfig.Builder.requireUnlockedDevice()`** (opt-in): keys generated from then on — identity, per-device vault key, store keys, file-store keys, imported keys — carry `setUnlockedDeviceRequired(true)` (Android 9+). Background work behind a locked screen then fails (`UpdateResult.Failed`, `VaultFileResult.Failed`, `InitResult.Failed`, `fileStatus` = `STORAGE_UNAVAILABLE`); nothing is deleted. Existing keys are unchanged.
- **`init` no longer throws when the Keystore cannot open the stores**: it returns `InitResult.Failed` (also in the callback variants, where the exception used to surface in the caller).
- **`ConfigApiBlock.Builder.clientCertHosts(...)`**: the block's client identity is presented only to its own Config API URLs (config, enrollment, renewal), to `mtls = true` pins (only while no `clientCertHosts` are listed; once they are, the list is the whole list and a signed config's `mtls = true` entry adds no host) and to hosts with their own certificate. Other hosts that expect this identity are named here (`https://host:port/` or `host:port`, port required, https only); any other host gets no certificate (`CERTIFICATE_REQUIRED`), so a pinned third party cannot collect the device's identity.
- **Each server a block points at has its own config store.** The store namespace is chosen by where the block points (`serverScope`, else the config URL): the block's existing namespace belongs to the first server it was bound to (a 2.1.x store is claimed by the current one, nothing dropped), every other server gets `<namespace>_<16 hex of SHA-256(origin)>`. Pointing a block at another server no longer inherits its watermarks ("Per-host version downgrade") and no longer wipes anything: switching away and back finds the first server's watermarks where they were (a wipe-on-change in earlier development builds let reset + switch + switch back defeat the replay guard). The trusted clock's reference stays per block. Only the app's compiled configuration decides the origin.
- **Binary compatibility — release this as a minor version (2.2.0), not a patch.** `VaultFileEncryption` gained `USER_AUTH`: an exhaustive `when` over it in app code needs a new branch. `EnrollmentRefusal` gained `ATTESTATION_FAILED` and `CSR_REQUIRED`: same for a `when` over it. `PinVaultConfig` (`vaultFileMaxOfflineAgeMs`, `requireUnlockedDevice`), `VaultFileConfig` (`maxOfflineAgeMs`, `wipeWhenStale`), `ConfigApiBlock` (`serverScope`, `allowUnsigned`, `allowUnpinnedConfigApi`, `allowServerGeneratedKey`, `clientCaPins`, `maxClientCertLifetimeDays`) and `VaultFetchResponse` (`signatureV2`, `signaturesV2`) are data classes whose constructors and `copy()` gained parameters: code calling them (rather than the builders) must be recompiled. `androidx.biometric` is an `api` dependency now. Custom `CertificateConfigApi` implementations keep working, without `user_auth` files and without sending an attestation chain; a Java implementation must add the new `enrollWithCsr` overload (delegate to `DefaultImpls`). `ClientIdentityKeyProvider` gained two methods with defaults.
- New dependency: `androidx.biometric:biometric:1.1.0` (`api`, because `unlockFile` takes a `FragmentActivity`).
- `UserAuthKeystoreTest` (instrumented, needs `-e screenLockPin`) runs the real Keystore: a PIN typed into the system prompt opens a locally sealed and a server-sealed file, a forged "prompt passed" is refused by the hardware and leaves copy and key in place, a deleted key gives the copy up. It now also checks the attestation chain (leaf first, signed in order, extension `1.3.6.1.4.1.11129.2.1.17` with this device id's challenge; skipped where the Keystore cannot attest) and that a copy wrapped for another key is given up after the PIN.
- Sample client: "Kaydı sil" now calls `unenroll(…, wipeVaultFiles = true)`; `ManualP12Store` and its README say plainly that it protects the P12 at rest only (root running as the app can unseal it; zero-overwriting a file on flash is not reliable) and that a product should enroll instead; the `user_auth` texts state the attestation condition.
- **Review fixes (2026-10-05).**
  - A Keystore fault after a passed prompt no longer deletes a good `userAuth` copy. A copy sealed on the device is never given up for an unwrap failure (only a retired key does that); a server-sealed copy only after two `UNKNOWN_ERROR` (-1000) answers in a row (what the emulator's KeyMint gives for a wrong key), never for authentication errors, -28 or -31. The count resets on save, clear and any successful unlock. A copy kept after such a failure is downloaded whole (asked as version 0) by the next fetch.
  - An enrolled certificate chain is dropped only when it does not parse or its key is gone or retired. A Keystore that fails right now (or a chain the store cannot decrypt) keeps the chain and presents no identity until the next load; an unreadable chain no longer crashes init with a `NullPointerException`.
  - A `403 reenroll_required` answer to a renewal on the recovery door (TLS, no client certificate) no longer wipes vault files; only a refusal over the block's mTLS connection that presented the current certificate does. The event is raised either way.
  - A vault file's last-confirmed time is the trusted clock's; one that lies ahead of it (more than one persist step) reads as stale until the server confirms the file again, and never deletes the copy on that ground (`wipeWhenStale`).
  - A file declared `END_TO_END` that the server serves as `plain` or `at_rest` is refused (`VaultFileResult.Failed`), as `USER_AUTH` already was.
  - A CSR enrollment advertises only `X-PinVault-Features: csr`; `p12password` is added only with `allowServerGeneratedKey()`.
  - A 2.0.x EncryptedSharedPreferences file that cannot be read at a start is kept and tried again; it is deleted only when its master key is gone or does not decrypt its keyset.
  - The enroll paths (`enroll`, `checkPendingEnrollment`, the pending pickup) read the credential store strictly: a Keystore failure returns `Failed` and sends nothing instead of looking like "not enrolled". A key under a stored certificate chain is never deleted by an enrollment answer.
  - `PinVault.reset()` and a discarded 2.1.x config keep their `issuedAt` and host versions as watermarks (a 2.1.x store had no watermark keys, so the replay guard started at zero after the upgrade). A config discarded because its envelope fails (tampered, revoked signer) leaves none.
  - Config API ids that sanitise to the same store namespace (`a.b` / `a_b`) are refused by `PinVaultConfig.Builder.build()`.
  - An app update that changes the compiled-in signing keys, their threshold or the recovery keys resets that block's replay watermarks (a fingerprint of them is stored per config store). A stolen signing key could otherwise push host versions and `issuedAt` out of reach for good on a block without recovery keys.
  - A signing-key set may carry `"configApiId"`; when it does and the block sets `serverScope`, they must match. Sets without the field are accepted as before.
  - A failed post-update health check rolls back only if the config it judged is still the live one, not a newer config a worker or the pin recovery applied meanwhile.
  - `requireCaTrust` is checked again per request with the pins (also for a host an HTTP/2 connection is reused for), not only in the handshake.
- `VaultFileDecryptor` KDoc: RSA-OAEP uses SHA-256 with MGF1-SHA1 (it said MGF1-SHA256; the algorithm is unchanged).

### Server

- **The two-person rule could be bypassed with an encoded slash.** `POST /api/v1/config/x%2Fy/update?configApiId=default-tls` reached the handler with the query's scope (Ktor lets a query parameter shadow a path parameter in `call.parameters`), while the approval gate decoded `%2F` into a separator and matched no rule, so one admin key changed signed pins with no second admin; `fetch-cert-url`, `force-update` and `clear-force` had the same hole. Every listener (management, Config API, recovery) now refuses `%2F`, `%5C`, `%2E`, `%25` and backslashes in the path with 400 (`EncodedPathGuard`), every handler reads path values with `call.pathParameters`, `canonicalPath` keeps an encoded slash inside its segment, and the approval summary names the scope and host the handler changes.
- **Stored HTML in the dashboard's vault tab.** Upload `?policy=` / `?encryption=` were stored unvalidated and rendered unescaped, so an admin could plant an invisible full-page button that approved their own pending change when another admin clicked anywhere. The upload route validates policy, encryption and key (400 otherwise); an unknown stored encryption is no longer served as plaintext (500); the vault, host and section tabs escape every interpolated value; approve and reject ask for confirmation with the change summary; the CSP adds `form-action 'none'; base-uri 'none'`.
- **Open enrollment could take over an enrolled identity.** With `ENROLLMENT_MODE=open`, enrolling with another device's id and no `deviceUid` replaced its key. Now `409 identity_already_enrolled` unless the same key asks again, `deviceUid` is always the device id, and the P12 path is refused (`403 csr_required`). A token re-enrollment over a new key retires the old key at once; a policy pickup cannot replace an identity enrolled under its id in the meantime.
- **Revocation reaches the vault and every client-CA listener.** Revoke and forget also revoke the device's vault tokens in every scope and delete its E2E and user-auth keys (one transaction; see the proof rule below); the mock mTLS hosts run `RevocationGate`; a revoked device's `X-Device-Id` is refused on token, end_to_end and user_auth downloads and on key registration (`403 reenroll_required`).
- **Vault encryption `user_auth`** (migration V16 `device_user_auth_keys`): the file is sealed per download to the device's user-auth key, registered with `POST …/vault/devices/{deviceId}/public-key` and `"purpose":"user_auth"` (kept apart from the E2E key); without one, `412 user_auth_key_required`.
- **Android Key Attestation for user-auth keys** (`USER_AUTH_ATTESTATION=off|warn|enforce`, default `warn`). The registration body takes `"attestationChain": [base64 DER, leaf first]`; the challenge is SHA-256 of `"pinvault-user-auth-key:v1:" + deviceId`. The chain must verify to a Google hardware attestation root (`attestation/google-hardware-attestation-roots.pem`, trusted by key; leaf and intermediates must be current; `ATTESTATION_REVOKED_SERIALS_FILE` for Google's status list, read from disk), the leaf must be the registered key, and its KeyDescription (v3–v400) must show TEE/StrongBox, user authentication required with no hardware `authTimeout` over 10 s (`auth_timeout_too_long`), purpose DECRYPT, origin GENERATED, a locked bootloader with Verified boot (`ATTESTATION_REQUIRE_VERIFIED_BOOT`, default on), and a package in `ATTESTATION_PACKAGE_NAMES` and a signer in `ATTESTATION_SIGNER_SHA256`. Cheap checks (chain length and size, decoding, the leaf's key, the last certificate against the roots by key or issuer name) run before any signature; a caller without a credential is counted against `DEVICE_KEY_RATE_LIMIT` before its chain is verified. **An attestation counts only with the app binding** (both `ATTESTATION_PACKAGE_NAMES` and `ATTESTATION_SIGNER_SHA256`; otherwise any app can attest a key for any device id): `enforce` refuses to start without both, `warn` warns at start-up and stores a passing chain as `app_binding_not_configured`. **Replacing a registered user-auth key needs, in every mode, both the device's credential (a bound client certificate or the device's `end_to_end` / `user_auth` file token) and a passing attestation** — root running as the app has the first, a stranger with a phone of their own the second: otherwise `409 user_auth_key_exists` with `reason` `credential_required` (the chain is then not verified), `attestation_off` or the attestation's reason; `off` never replaces. An admin reset (`DELETE …/public-key?purpose=user_auth`) makes the next registration a first one. First keys: `enforce` needs a passing chain (`403 attestation_required` / `403 attestation_invalid` + `reason`); `warn` and `off` accept one without a credential (trust on first use), `warn` storing the outcome (migration V17: `attested`, `attestation_security_level`, `attestation_reason`), listed by the new `GET /api/v1/config-apis/{configApiId}/vault/devices/user-auth-keys`. Registrations, replacements (webhook) and refusals are audited with the outcome. SECURE_OPERATIONS has the runbook for the by-design lockout (a retired key that cannot be replaced waits for an admin reset). The E2E key is unchanged.
- **Revocation cuts off only the devices an identity proved.** Revoke/forget used to wipe the vault tokens and keys of — and block — every `deviceUid` the identity sent at enrollment, so enrolling with a victim's device id and getting revoked took the victim down. Now: the client id itself and the device ids for which it used one of the device's vault tokens over its own certificate (a download, or a key registration carrying the token), or re-registered over it the key the device had on file before the identity was enrolled (V17 `identity_devices`). Registering a new key — or its own key again — over a certificate proves nothing: the certificate is tied to the device id only by the enrollment claim. Claimed-only ids come back as `unverifiedDeviceIds`; `?cascadeUnverified=true` on `DELETE /api/v1/client-certs/{id}` or `…/forget` cuts them off deliberately. The dashboard shows them after *Revoke* (with "Cut these devices off too") and before *Forget identity* (new read-only `GET /api/v1/client-certs/{id}/devices`; "Forget only" / "Forget and cut these devices off"), each cascade behind a confirmation, never by default.
- **No revocation oracle.** `403 reenroll_required` on vault downloads and key registration comes only after the caller authenticated with the device's credential (valid token or bound certificate; an attestation is not one). Others are handled exactly as for any device id, on every request of a sequence: a key registration without a credential keeps the first key and answers a different one with `409`, and an `end_to_end` / `user_auth` file under a policy that authenticates nobody is answered by whether a key is on file (`412` when not). The earlier form — answer 200 and store nothing — still told revoked ids apart: a second, different key got 200 instead of 409, and a `public` end_to_end file 412 instead of the file. Revocation still deletes the device's keys and tokens and refuses its certificate and tokens; a key registered afterwards without a credential opens only `public` files, which a made-up device id opens too.
- **Unauthenticated CPU and memory exhaustion on the device endpoints.** (1) A vault download decrypted the file — 200 000 PBKDF2 rounds — before looking at the access policy, and the key-replacement proof did the same for any `X-Vault-Key`: now existence, policy, token, `304` and the device-key lookup are decided from metadata, the file is opened only for a request that is answered with it, and the at-rest key is derived once per process (one salt per process for writes, a bounded cache for older blobs; blob format, `VAULT_AT_REST_PASSWORD_PREVIOUS` rotation unchanged). (2) The 64 KB body cap looked only at `Content-Length` / `Transfer-Encoding`, which HTTP/2 needs neither of: it is now enforced while reading on every device route (`413`), and vault uploads are capped at `VAULT_MAX_FILE_BYTES` (default 50 MB). (3) A CSR's signature was verified before its key was looked at: now at most 8 KB, RSA 2048–4096 with e = 65537 or EC P-256/P-384 (named curves), checked first (`400 invalid_csr`; no malformed request ends in a 500); renewal and policy pickup look up the identity / request and compare the key before verifying a signature. (4) Limits are per source address (IPv6 by /64), never per caller-chosen id: `DEVICE_REFUSAL_RATE_LIMIT` (default 300 refusals per 10 minutes on enrollment, key registration and downloads, then `429` before anything is read; served requests are not counted), renewal refusals per address plus successful renewals per identity, and a full limiter refuses new keys instead of dropping a live window.
- **Device reports are validated and cannot erase history.** `POST /api/v1/vault/report` and the two connection-history reports stored whatever they were sent into tables trimmed table-wide (500 / 200 rows), so a few hundred made-up reports wiped every Config API's history and pushed real `pin_mismatch` rows out. Now: key, ids, status and `authMethod` are checked (`400`), free text is cut to a printable line, the time is the server's, `REPORT_RATE_LIMIT` (600) per address and `REPORT_DEVICE_RATE_LIMIT` (120) per device per 10 minutes, on mTLS a device reports for itself only (`403 device_identity_mismatch`), and rows are trimmed per Config API with failures under their own, larger quota.
- **Enrollment is not served over plain HTTP.** The management port's copy of `POST /api/v1/client-certs/enroll` answered on the cleartext connector — token in, private key and its password out. Device endpoints that take a token or return a key now answer `403 tls_required` there unless the connection is from the server's own machine (`CleartextGuard`); use a Config API port or `MANAGEMENT_HTTPS_PORT`.
- **Host client certificates honour the device host ACL.** `GET /api/v1/client-certs/{hostname}/download` gave any enrolled device every host's client key in the scope; where the Config API has an ACL the host must be allowed for the certificate's device (`403 host_not_allowed`).
- **mTLS listener restarts are coalesced.** Each server-made P12 enrollment restarted every mTLS listener inside the request; restarts now run at most once per `MTLS_RESTART_MIN_INTERVAL_SECONDS` (default 5), later requests folded into one.
- **Enrollment cannot undo a revocation.** The CSR paths write `client_identities` and `client_certs` in one transaction, and every enrollment's `client_certs` write is an upsert that never touches a revoked row (it used to be `INSERT OR REPLACE … revoked = 0` after the identity commit).
- **A vault file's encryption or access-policy change bumps its version**, so devices holding the old form (a plain copy of a file now sealed) fetch it again instead of getting `304`.
- **Two-person approval now covers trust material, enrollment and the vault.** With `PIN_CHANGE_APPROVALS=2` one admin could still upload any certificate — a CA included — into the mTLS truststore, generate a client P12 (un-revoking its id on the way), create enrollment codes, switch code-less applications on, mint enrollment and vault tokens, replace a signed vault file, turn a `token_mtls` file `public` or reset a device key. Gated now, each under its own operation: `client_cert_upload`, `client_cert_generate`, `enrollment_policy_create`, `enrollment_open`, `enrollment_token`, `vault_upload`, `vault_delete`, `vault_policy`, `vault_token_issue`, `vault_token_revoke`, `device_key_reset`, `vault_enabled`. Still at once, on purpose: revocation and forget, stopping a code, turning code-less applications off (new `DELETE /api/v1/enrollment-open`), and deciding on a device that asked to enroll. `APPROVAL_EXEMPT_OPERATIONS` (comma-separated operation names, empty by default, unknown name = startup error) takes operations out of the rule. Operations whose answer carries a secret (P12, enrollment token or code, vault token) are not replayed: the request becomes `approved` (new status, `?status=open` lists pending and approved) and its requester sends it again to run it once; the secret is never stored or shown to the approver (migration V18).
- **Client certificates:** an upload must be one end-entity certificate — a CA or `keyCertSign` certificate, one without the clientAuth usage, an expired one are `400 invalid_client_certificate`; ids must match `[A-Za-z0-9._:-]{1,64}`; generate and upload use the unless-revoked upsert and answer `409 revoked` for a revoked id; an upload restarts the mTLS listeners (coalesced; a generated P12 needs no restart since it comes from the client CA, see below) and both are audited (`client_cert_uploaded`, `client_cert_generated`).
- **Vault administration left the device-facing ports.** `/api/v1/vault/…` on a Config API listener serves the download, the report and device-key registration only; upload, delete, policy, tokens, distributions, stats and the key reset are served only under `/api/v1/config-apis/{configApiId}/vault/…` on the management listener (scripts using the old paths must move). A token of another Config API can no longer be revoked through a scope's path (`404`). A missing file answers `404` only to a caller with an admin key or a client certificate; anyone else gets the `401` a token file gives, so file names cannot be enumerated (an `api_key` file still answers with its own text).
- **A certificate change is planned when requested and applied as approved.** The approval card said `fetch-cert-url (every Config API that pins it)` and the URL was fetched — or the key generated — at approval time. Now host and bootstrap certificate changes (generate, regenerate, rotate-to-backup, upload, fetch) are worked out at request time: pins, subject, validity and the Config APIs that change are stored with the request, shown on the card and in the approve confirmation, and exactly that plan is installed (no second fetch; a replay without its plan is refused; a scope whose pins changed meanwhile makes the request stale). The summary is built from what the handler reads, so an ignored body field cannot appear in it. `PIN_LIVE_CHECK` now also runs on every certificate change of a host and every add-host route, with the same `422` / `liveCheckOverride` / audit handling as a pin update; with approvals a failing check is refused when the change is requested.
- **Admin API vs. the browser.** State-changing admin requests are refused when `Origin` is not the server's own or `Sec-Fetch-Site` is `cross-site`/`same-site` (`403`; `ADMIN_ALLOWED_ORIGINS` for a proxy), and must be `application/json` or carry `X-API-Key` / `X-PinVault-Admin` (`415`). With `ALLOW_ANONYMOUS_ADMIN=true` the management listener binds `127.0.0.1` (new `MANAGEMENT_BIND`) and every admin request must be addressed to localhost with the listener's port (`403 host_not_allowed`; `MANAGEMENT_ALLOWED_HOSTS`), which stops DNS rebinding. The dashboard keeps the admin key in sessionStorage (a localStorage copy is moved once and deleted) and marks its requests. Unhandled errors on the management listener answer `500` with an `errorId` instead of the exception text.
- **External signers are not run per request.** With `CONFIG_SIGNERS=command|pkcs11` the signature cache is always on and serves every client: one signing per distinct config or vault file version, at most `SIGNER_MAX_CONCURRENT` (2) at once with `SIGNER_MAX_QUEUE` (8) waiting, `503` beyond. A signer command gets an environment allowlist (`PATH`, `HOME`, `LANG`, `TZ`, `SIGNER_*`, plus `SIGNER_PASS_ENV`) instead of the server's environment minus a denylist that missed `*_PREVIOUS`, `CLIENT_P12_PASSWORD`, `NOTIFY_WEBHOOK_*` and `ADMIN_KEYS`.
- **Audit:** server-made P12s are recorded as `client_cert_issued` (`format`), and enrollment tokens, vault uploads/deletes/policy changes/tokens, the vault switch, host ACL changes, bootstrap certificate changes and admin downloads of a host's client key have their own actions (all sent to the webhook). Refused enrollments and refused cross-site admin requests are summarised (one entry a minute) instead of written per request. **Webhook signatures now cover `<timestamp>.<body>`** with the timestamp in `X-PinVault-Timestamp`: receivers that verify the signature must include it (and can now reject replays).
- **Deployment defaults.** The server refuses to start while `KEYSTORE_PASSWORD`, `VAULT_AT_REST_PASSWORD` or (with a local signer) `SIGNING_KEY_PASSWORD` is unset, unless `ALLOW_DEMO_SECRETS=true`. `demo-server/docker-compose.yml` publishes the management port on 127.0.0.1 and runs as uid 10001 (`Dockerfile` `USER`; `chown -R 10001:10001 data` once, or `PINVAULT_UID`). Certificate fetches refuse link-local and cloud-metadata targets always and loopback / private networks unless `FETCH_ALLOW_PRIVATE_TARGETS=true`, resolving the name once and connecting to the checked address. Admin uploads and JSON bodies are capped at `ADMIN_UPLOAD_MAX_BYTES` (1 MB).
- **Approval:** host ACL writes (`PUT …/default-host-acl`, `PUT …/devices/{deviceId}/host-acl`) are gated (operation `host_acl`). Summaries are one line — control characters, line separators and bidi overrides become spaces — and capped (300; body fields 120), so a body field cannot draw a fake line in the approver's confirm. Bare `http` audit entries take `configApiId` from the path when the route has one.
- Sample host: `offline-keys/` in `.dockerignore`; the production profile sets `USER_AUTH_ATTESTATION=enforce` and `ATTESTATION_PACKAGE_NAMES=com.example.sampleclient` and requires `ATTESTATION_SIGNER_SHA256` (`setup.sh --production` asks for it or takes `--attestation-signer`, and stops without it; demo stays `warn` with both empty); `client-config.sh` writes `target.requireCaTrust=false` only when openssl reports a real chain fault for the target, not when the local openssl has no CA store.
- **A P12 holder could act as another device.** Server-made P12s were self-signed leaves without basicConstraints, each added to the mTLS truststore as its own anchor, and the identity is the certificate's CN: an anchor that may sign (a v1 certificate on any JDK, any of them with `jdk.security.allowNonCaAnchor=true`) let its holder sign a leaf naming another client id and be accepted as that device. P12s now come from the client CA (CA:false, clientAuth, chain leaf + CA; nothing is added to the truststore, no listener restart). Every mTLS request (`RevocationGate`, Config APIs and mock hosts) must present the certificate on record for the id its CN names — one over the identity's key for CSR identities, exactly the stored certificate for P12 and uploaded ones — or gets `403 reenroll_required`. Existing self-signed anchors keep working until they expire or the id enrolls again (CSR, P12 or *Generate*), which removes the anchor, retires its key and restarts the listeners once; server-made keys are recorded in `client_keys` so a later enrollment or a forget retires them. Uploads must be v3 leaves whose extended key usage includes clientAuth (v1 certificates and certificates without the extension are now `400`).
- **`ENROLLMENT_P12=on|off`** (default `on`; production `off`): off — and under `ENROLLMENT_ATTESTATION=enforce` — every path that would make a key on the server (both copies of `POST /api/v1/client-certs/enroll`, `POST /api/v1/client-certs/generate`) answers `403 csr_required` before anything is spent.
- **Android Key Attestation of enrollment keys** (`ENROLLMENT_ATTESTATION=off|warn|enforce`, default `warn`). Every CSR path (token, enrollment code submit and pickup, code-less application, open mode) reads `attestationChain` and checks it as an identity key: leaf = the CSR's key, challenge SHA-256(`"pinvault-identity-key:v1:" + deviceUid`, or `deviceId` without one), purpose SIGN, origin GENERATED, TEE/StrongBox, verified boot, the app's package and signer — after the cheap refusals and before a token, slot or request is spent. `enforce`: `403 attestation_required` / `attestation_invalid` + `reason`, and no start without the app binding; `warn`: the verdict is stored (migration V19: `attested`, `attestation_security_level`, `attestation_reason` on `client_identities` and `enrollment_requests`) and shown next to each waiting request and in the client certificate list (*Hardware-attested* / *Not attested* / *Not checked* / *Made by the server*), and in the audit entries. A request recorded under `warn` is issued under `enforce` only with a passing chain at pickup.
- **User-auth keys against root running as the app.** Root can delete the per-use key and register a time-bound one it made in the app's uid with the right challenge; `authTimeout` ≤ 10 s used to pass on every Android version. Now `authTimeout`, `noAuthRequired` and the new `allowWhileOnBody` check are read from both authorization lists, a key whose osVersion is Android 11+ with any `authTimeout` > 0 is `time_bound_key`, and `USER_AUTH_REQUIRE_PER_USE=true` (default false; production true) refuses every time-bound key. The kind is stored with the key (V19 `key_kind`, `auth_timeout_seconds`, `biometric_only`) and listed. Under `enforce` a key on file without a passing attestation is not sealed for (`412 user_auth_key_required`, `reason: key_not_attested`; with per-use only also `time_bound_key` / `key_kind_unknown`), and the same key sent again without a passing chain is `403`. Optional `ATTESTATION_MIN_PATCH_LEVEL` (YYYYMM, osPatchLevel) refuses older phones (`patch_level_too_old`), for both key kinds.
- **The attestation revocation list is re-read.** `ATTESTATION_REVOKED_SERIALS_FILE` is read again when its modification time changes (checked every 10 minutes and on verifications; a broken file keeps the last good list); `ATTESTATION_STATUS_MAX_AGE_HOURS` (default off) lets no attestation pass once the file is older (`revocation_list_stale`). The server still never goes to the network: `demo-server/scripts/fetch-attestation-status.sh` (curl, content check, atomic rename) is the cron job.
- **Verification code: 80 bits.** The code next to a waiting request is the first 10 bytes of SHA-256(SPKI), `XXXX-XXXX-XXXX-XXXX` (vector SHA-256("pinvault") → `0XMH-GCGP-BW6Z-10F6`), as the library shows it; 40 bits could be matched by generating keys. A device with duplicate requests: reject them all and let it apply again (dashboard and SECURE_OPERATIONS).
- **Signatures name their Config API.** Every signed config payload carries `"configApiId": "<scope>"` (absent from unsigned answers); vault downloads also send `X-Vault-Signature-V2` / `X-Vault-Signatures-V2` over `pinvault-vault-file:v2:<configApiId>:<key>:<version>:<sha256>` (v1 headers kept). The vault signature cache is keyed by scope and holds both schemes. Signing-key sets are unchanged (signed offline; the library reads no scope from them).

- **Host names are checked when they are added**, with the rules the library applies (`service/HostPatternRules.kt`: LDH labels, one leading `*.`, no `*.com`, optional `:port`): `PUT /certificate-config`, the host-adding certificate routes and their approval plans answer `400`. A config with such an entry used to be published and then refused as a whole by every device.
- **Refused token enrollments are audited per client id.** With a valid token, the first refusal of a minute for each client id is written on its own (`client_cert_enroll_refused`, target = client id, e.g. "device … is enrolled as …"); further ones and every unauthenticated refusal are counted into the summary of the minute.

- **Security review 2026-10-05, admin side.** (1) Without admin keys (`ALLOW_ANONYMOUS_ADMIN=true`) the Config API listeners — every interface — accepted every admin route, `PUT /api/v1/certificate-config` included, from the LAN: they now serve device endpoints only (`403 admin_key_required`), and the management listener answers anonymous admin only to a loopback peer or `ANONYMOUS_ADMIN_PEERS` (IPs/CIDRs, e.g. a container gateway; `403 peer_not_allowed`) — the `Host` header alone let any program claim `localhost`. (2) `client-ca` (and `server-ca`, `server`, `backup`, any case) is no client id: revoke/forget removed the client CA from the truststore and an upload under that id replaced it for good (`400 reserved_client_id`); an upload under an active identity or an existing truststore alias is `409 client_id_in_use`. (3) Pin writes apply the library's rules — hosts unique ignoring case, ≤ 2000 hosts, 2–32 pins per host, each 43 Base64 characters + `=` (`service/PinConfigRules`, next to `HostPatternRules`): the editor, adding a host (`checkNew`), certificate plans, propagation and the approval description. (4) With `PIN_CHANGE_APPROVALS` ≥ 2, approving an enrollment request needs a personal key that did not create the code (`409 named_admin_required` / `own_enrollment_code`; code-less: any personal key, recorded as `approvedBy`). (5) The live check (pin writes, its dry run, the approval card) and `ping-remote` go through the egress filter (`FETCH_ALLOW_PRIVATE_TARGETS`; never metadata/link-local) and connect to the checked address; `ping-remote` probes only pinned or registered hosts on their own ports and refuses cross-site requests (needs `X-PinVault-Admin` or `X-API-Key`). (6) `ADMIN_AUTH_FAILURE_LIMIT` (30 invalid keys per address per 10 minutes, `0` = off) → `429`. (7) Config API start/stop validate `id` and `mode`, answer built JSON, and the approval card names the mode and the API a start would stop (routes moved to `route/ConfigApiAdminRoutes.kt`). (8) A host client P12 must hold exactly one private key; that entry is described, recorded and stored. (9) Change-request bodies and plans (uploaded P12s and passwords, generated keys) are stored under `VAULT_AT_REST_PASSWORD`. (10) `GateCoverageTest` walks the route tree: an admin write neither gated nor listed as deliberately ungated fails the build. (11) `API_KEY` must have 16 characters unless `ALLOW_DEMO_SECRETS=true`. (12) Issuing a client certificate puts the client CA back into a missing client truststore (an mTLS listener could not start until a restart).
- **Security review 2026-10-05, device side.** (1) **Proven device ids** (migration V20 `client_certs.device_uid_proven`, `enrollment_tokens.device_uid`): a `deviceUid` sent at enrollment is a claim; only a proven one — the client id itself, a token the admin bound to it (`POST /api/v1/enrollment-tokens/generate {"deviceUid":…}`, mismatch `403 device_uid_mismatch`), or a passing attestation with the app binding — lets a certificate replace the device's keys, open its `token_mtls` files, take host certificates under its ACL grants or lift its revocation block. Over mTLS a claimed binding replaces an E2E key only with the device's token, as on TLS; re-sending the registered public key is no proof any more. (2) Re-asks with the same key (open mode, enrollment codes, also after a code was stopped) get the certificate already issued while half its lifetime is left; `ISSUANCE_RATE_LIMIT`, `KEY_REPLACEMENT_RATE_LIMIT`, `PICKUP_RATE_LIMIT`, `PICKUP_SOURCE_RATE_LIMIT` bound the rest; the webhook queue keeps 100 places for security events. (3) Rate limiters no longer refuse every new key when full: source keys overflow into /24 (IPv4) or /48 (IPv6) buckets, identity keys fail open; renewal sources and identities have separate tables; `DeviceRefusalLimit` records when the quota is used up. (4) Vault reports on TLS are limited per address only; `client_devices` keeps `CLIENT_DEVICES_MAX` (20 000) rows. (5) Vault signatures are cached per file version always, and `VAULT_DOWNLOAD_CONCURRENCY` (4) downloads run at once per address. (6) Lapsed enrollment requests are expired at most every 30 s (an overdue one at once). (7) Open mode refuses a `deviceUid` other than the `deviceId` (`400 device_uid_mismatch`); attestation is checked against the stored device id. (8) One active identity per device id is decided in the write (`client_certs` upsert), legacy open-mode rows included. (9) A renewal CSR identical to the last accepted one is refused (V20 `last_renewal_csr_sha256`). The management-port enrollment copy logs refusals per client id and honours bound tokens; vault encryption errors answer an `errorId`; enforce without `ATTESTATION_REVOKED_SERIALS_FILE` warns at start-up.
- **Dashboard: bind an enrollment token to a phone.** The enrollment-token form has an optional *Device id (ANDROID_ID)* / *Cihaz kimliği (ANDROID_ID)* field, sent as `deviceUid`, with a short hint: filled in, only that phone can use the token and its files and keys can be bound to its certificate (the sample app shows the id on its mTLS screen). `GET /api/v1/enrollment-tokens` now returns `deviceUid` (null for an unbound token) and the token list shows it in a *Device* column ("any device" otherwise). `openapi.yaml` documents `deviceUid`, `expiresAt` and `expired` on `EnrollmentToken`.

### Samples

Hardening of the sample app, host and E2E harness so that a product built like them can go to production. The demo profile and the E2E suite keep working as before unless noted.

**sample-client**

- The storage screen (test builds) reads the current vault file header (`PVF2 [version] [iv_len] [iv]`).
- Names the hosts its identity may go to with `clientCertHosts` (TLS block: the mTLS Config API and the mock mTLS host; mTLS block: the mock mTLS host).
- **Three build types.** `debug`; `e2e` (new: `initWith(release)` — same R8 rules, same applicationId, debug-signed, `TEST_CONTROLS = true`; the E2E suite builds this one); `release` (`TEST_CONTROLS = false`). Test controls live in `app/src/testControls` and are compiled into debug and e2e only; release gets an empty `TestControls` from `app/src/release`.
- **The exported `mode` intent extra is gone from release.** Any installed app could start `MainActivity --es mode STATIC`, which persisted the mode and called `PinVault.reset()`. The extra is read only in test builds, and there only exact mode names are accepted. Release always runs in `TLS` mode and ignores the stored preference.
- **Release is no longer signed with the debug key.** Signing comes from `sample.release.storeFile|storePassword|keyAlias|keyPassword` (Gradle properties) or `SAMPLE_RELEASE_STORE_FILE|…` (environment); `assembleRelease` fails with instructions when one is missing. It also fails when `-Psample.diagnosticLogs=true`, `-Psample.e2eScreenshots=true` or `target.requireCaTrust=false` is set: those are for debug and e2e. The README says how to get the certificate SHA-256 for `ATTESTATION_SIGNER_SHA256` (and that Play App Signing changes which certificate that is).
- **Operator and test controls do not exist in release:** the Settings and Storage screens (mode switch, lowering `requiredSignatures`, reset, cancelling periodic updates, Keystore alias listing) are not in the release manifest or dex; the auto-enroll button and the manual P12 import are test-build only, and release deletes a leftover `manual-client.p12` / `.sealed` and its Keystore key at start-up. `requiredSignatures` can only be raised above the build's `host.requiredSignatures`, in every build.
- **Screens:** `FLAG_SECURE` on every activity (one place, `App`), `filterTouchesWhenObscured` on token/password fields and the buttons that submit them, unlocked vault content is not selectable and is cleared in `onPause` and after 60 s; `proguard-release.pro` strips `Log.d/v/i` and Timber debug calls and the library's debug logging is never enabled in release; values written into `BuildConfig` are validated per field and escaped.
- **`EmbeddedConfigApi` no longer claims verification it does not get.** The embedded mode's block calls `allowUnsigned()` and carries no signing keys; the comments say what is and is not checked and that a remote source must implement `SignedConfigSource`. Blocks bind to the server's Config API id (`host.tlsScope` / `host.mtlsScope` → `serverScope`). `wipeVaultFilesOnRevocation()` is set in the custom-backend and embedded modes too.
- **Telemetry goes to the Config API port** (the same public report endpoints, same pins); the app no longer knows the management ports (`host.httpPort`, `host.managementTlsPort` removed from the properties).
- **Release refuses demo host values** (security review 2026-10-05): `preReleaseBuild` also needs `host.requiredSignatures` ≥ 2, at least `requiredSignatures + 1` trusted keys (a backup), non-empty `host.recoveryPublicKeys`, `host.clientCaPin`, `host.tlsScope` and `host.mtlsScope`; the tracked `sample-host.properties` (demo) no longer builds a release. `e2e` and `debug` are unchanged.
- The enrollment token / code field is cleared as soon as the request leaves; unenrolling forgets the vault tokens (`VaultTokens.clear()`, as a server revocation already did). `android:taskAffinity=""` on the application (no task hijacking).
- The mTLS screen shows `Cihaz kimliği: <ANDROID_ID>` (selectable), the id an operator types into the dashboard to bind a token to this phone. A token bound to another phone is explained in plain words (`403 device_uid_mismatch`: ask for a token with this phone's id).
- `DEXPROTECTOR.md`: where DexProtector goes in the release pipeline, what must be on, what must be excluded (its own pinning and CT for PinVault-managed hosts, `model.**`), which certificate `ATTESTATION_SIGNER_SHA256` must be, what it does not solve, and a device checklist. Nothing in it was tested with DexProtector, and it says so.

**sample-host**

- **`setup.sh --production` no longer creates offline private keys on the server.** It takes the public halves (`--recovery-public-key`, `--backup-public-key`); `scripts/offline-keygen.sh` (new, for another machine) generates passphrase-protected keys and prints the public ones. Setup and the container entrypoint refuse to continue while an offline private key file is present.
- **Production needs two signers, one of them not a local file** (`--signers pkcs11,command` and the like; SoftHSM does not count), and `client-config.sh` writes `host.requiredSignatures` ≥ 2 or stops. `--evaluation-single-signer-NOT-FOR-PRODUCTION` exists for evaluation and prints that it is not production. Admin keys are given as `name:sha256`; names alone print the generated keys once and store nothing.
- **Demo → production in place is refused** (demo `.env`, signing key, certificates and database would carry over) unless `--fresh`, which moves them into `backup-before-production-<timestamp>/`; `data/proxy` is removed. `PINVAULT_REF` must be a full commit SHA (or `PINVAULT_SERVER_SRC`); Dockerfile base images are pinned by digest.
- **`docker-compose.production.yml`** (applied on top via `COMPOSE_FILE`, Compose 2.24.4+): management ports on 127.0.0.1 only, mock host ports not published, `ALLOW_TEST_HOOKS` / `ALLOW_ANONYMOUS_ADMIN` fixed to `false`, `no-new-privileges`, capabilities dropped, read-only root filesystem, memory and pids limits. `env-override.sh`, `softhsm-init.sh` and `export-server-key.sh` refuse to run in production. New server settings are passed through (`ENROLLMENT_ATTESTATION`, `ENROLLMENT_P12`, `USER_AUTH_REQUIRE_PER_USE`, `DEVICE_REFUSAL_RATE_LIMIT`, `REPORT_RATE_LIMIT`, `REPORT_DEVICE_RATE_LIMIT`, `DEVICE_KEY_*`, `VAULT_MAX_FILE_BYTES`, `MTLS_RESTART_MIN_INTERVAL_SECONDS`); production sets the strict values, the demo profile sets `DEVICE_REFUSAL_RATE_LIMIT=0`.
- **`client-config.sh` verifies the target's chain and host name before taking pins and aborts on failure** (a build host behind a TLS-inspecting proxy would otherwise pin the proxy); `target.requireCaTrust=false` only with `--target-private-ca`; an unreachable target leaves `target.pins` empty as before.
- Host hygiene: the container runs with `umask 077` and tightens `data/` at start (the public pins file stays readable); the API key and PINs are no longer passed on argv (`curl -H @file`, environment); the SoftHSM PIN is 128-bit and the script says SoftHSM is a test tool; production generates `CLIENT_P12_PASSWORD`; the README's telemetry and key-mount lines are corrected.
- Root `.gitignore`: `demo-server/data/`, `**/signing-key*.pem`, repository-wide rules for keystores, PEM/key files, databases and `.env` files (nothing tracked matches), the comparison PDF. `sample-host/scripts/check-secrets.sh` fails when a staged (or, with `--all`, tracked) file looks like key material; the README shows it as a pre-commit hook.
- **Production rules are enforced at runtime too** (security review 2026-10-05). `docker-compose.production.yml` pins `PIN_CHANGE_APPROVALS=2`, `PIN_LIVE_CHECK`/`USER_AUTH_ATTESTATION`/`ENROLLMENT_ATTESTATION=enforce`, `ENROLLMENT_P12=off`, `USER_AUTH_REQUIRE_PER_USE=true`; `entrypoint.sh` exits 78 on fewer than two admins (`ADMIN_KEYS` + `ADMIN_KEYS_FILE`), empty `RECOVERY_PUBLIC_KEYS`, fewer than two signers or none outside the disk (SoftHSM not counted; `SAMPLE_EVALUATION=single-signer` starts with a warning), a `PINVAULT_REF` that is not a 40-hex SHA without `PINVAULT_SERVER_SRC`, or a missing attestation list; `smoke-test.sh` checks the same values from the container.
- **Attestation status list:** compose passes `ATTESTATION_STATUS_MAX_AGE_HOURS` and `ATTESTATION_MIN_PATCH_LEVEL`; production sets `ATTESTATION_REQUIRE_VERIFIED_BOOT=true`, `ATTESTATION_REVOKED_SERIALS_FILE=/data/attestation-status.json`, `ATTESTATION_STATUS_MAX_AGE_HOURS=48`. New `scripts/fetch-attestation-status.sh` (wraps demo-server's script: atomic install, writes through the container when `data/` belongs to the service user); `setup.sh --production` fetches the first copy, README has the cron line.
- Production hard errors instead of warnings: no backup signing key (`setup.sh`), unreadable client CA pin, blank `tlsScope`/`mtlsScope`, fewer trusted keys than required + 1 (`client-config.sh`, which now also does not count SoftHSM as an external signer).
- The TLS management port (6655) is published on `HOST_MANAGEMENT_TLS_BIND` (default `127.0.0.1`; neither phones nor the E2E suite use it from the LAN). `0.0.0.0` restores remote dashboard access in the demo profile.
- `entrypoint.sh` no longer follows symlinks as root when it opens the pins file (`find -type f … -exec chmod`, skipped when `/data` or `/data/certs` is a link).
- `setup.sh` writes values that are not plain (spaces, `;`, quotes) single-quoted, so sourcing `.env` cannot run them, and refuses `$(`/backticks in `SIGNER_COMMAND` and `--server-src`. `signing-keys.sh install` keeps a `.bak` of the key it replaces and needs `--emergency` in production.
- Secret scanning: `sample-host/.gitignore` ignores everything under `data/` except the `.gitkeep`s; root `.gitignore` adds `*.der`, `*.p8`, `key.properties`, `keystore.properties`; `check-secrets.sh` now finds the server's headerless signing key (a whole-line Base64 PKCS#8, or `ENCv1:`) in a file of any name, and Android signing property files. README: env secrets are visible to the `docker` group; the e2e APK never goes on real phones.

**sample-e2e**

- `global-setup.js` refuses to run against a host whose `.env` (or `data/.sample-profile`) says `SAMPLE_PROFILE=production`.
- **Enrollment tokens are bound to the test phone** (the server now trusts a claimed device id for `token_mtls`, key replacement over mTLS, host-ACL grants and lifting a revocation block only when it is proven). `dashboard.generateEnrollmentToken(apiId, clientId, { deviceUid })` fills the new *Device id* field with the app's ANDROID_ID by default (`{ deviceUid: null }` leaves it empty). `Device.appAndroidId(pkg)` / `testDeviceUid()` (`lib/android.js`, honours `ANDROID_SERIAL`): API < 26 `settings get secure android_id`; API 26+ the app's own value from `settings_ssaid.xml` over root (the shell's `settings get` value is not the app's), emulator only; `E2E_ANDROID_ID` for a physical phone. `secureVault.prepare` and C03 bind to the id the app shows; Y03's API mint passes it too. Cleanups of the specs that enroll the phone (secureVault, B01–B03, B06, B07, B09, B10, C03, D02, G05, U01, 12) revoke **and forget** the identity (`hostApi.retireClientIdentity`), so a revocation that cut the proven device off does not leak into later specs. B06 adds the negative case: a token bound to another device id is refused on the phone with `403 device_uid_mismatch`, stays unused, and the list shows its device. E02 starts the anonymous probe first without `ANONYMOUS_ADMIN_PEERS` (`403 peer_not_allowed` through the port publish) and then with the bridge gateway (`docker network inspect bridge`) allowed.
- Builds the `e2e` variant (`E2E_VARIANT=e2e`; `release` is accepted as its old name). Scenarios that cut or redirect the Config API port (F03, A31, G01) now verify failures in the phone's event log: reports travel on that port and cannot arrive while it is cut. `client-config.sh` callers pass `--target-private-ca` when `E2E_TARGET_REQUIRE_CA_TRUST=false`.

## 2.1.1 — 2026-10-02 — Revocation and renewal reach every client

### Library

- **A revoked device hears it at its next request.** The server answers a revoked identity `403 reenroll_required` on every mTLS request, but only the renewal endpoint read that answer: a revoked device kept running on its stored config and files until its renewal came due (day 60 of 90). Every request of a Config API — config, scoped config, vault files, device key registration, reports, renewal — now emits `ClientCertRenewal(status = REENROLL_REQUIRED)`, once per certificate. `InitResult` is unchanged.
- **Clients built with `applyTo` follow renewal and re-enrollment.** `applyTo` captured the client certificate loaded when the client was built, so an app-built mTLS client (for example the one passed to `PinVaultBackendReporter`) kept presenting the superseded certificate after a renewal, and a revoked one after a re-enrollment, until the process restarted. Its socket factory now opens each connection from an SSLContext made for the identity loaded at that moment, replaced on every identity change; a fresh context also keeps a new connection from resuming a TLS session made with the old certificate. Open connections keep their certificate until they close: evict the pool after a re-enrollment.

### Demo app

- Logs the re-enroll event. Espresso `mtlsConfig_revoked_device_hears_it_at_next_start` revokes an enrolled device and checks that the next start reports it without a renewal request.

## 2.1.0 — 2026-10-02 — Device-held keys and certificate renewal

A device's mTLS certificate used to be a 365-day self-signed P12 the server generated; nothing renewed it, so an expired certificate locked the device out of the mTLS Config API for good. Enrollment now keeps the private key on the device and the certificate renews itself.

### Library

- **CSR enrollment is the default.** `enroll` / `autoEnroll` generate an EC P-256 signing key in the Android Keystore (`ClientIdentityKeyProvider`, one per `clientCertLabel`), send a PKCS#10 request over it with `X-PinVault-Features: csr`, and store the chain the server issues (`EnrollmentResult.certificateChainPem`). The key never leaves the device; it is generated with `DIGEST_NONE` as well as SHA-2, because Conscrypt signs the TLS handshake with a raw `NONEwithECDSA` operation on Keystore keys and silently presents no certificate otherwise. A server that ignores the feature answers with a P12 in the same request, which is stored exactly as before, so nothing changes against an older server or a custom backend. Stored credentials now take precedence over a `clientKeystore(...)` bundled in the app, which is the bootstrap identity for an mTLS Config API.
- **Automatic renewal.** At init and on every periodic update the library reads the stored certificate's dates (no network) and renews once less than a third of the lifetime is left (`clientCertRenewalThreshold`) over the block's own connection, or — expired, or refused by the server — over `renewalUrl(...)` (default: the block URL), where the CSR signature is the proof of identity. An issued chain is checked (valid now, over this device's key, signed by the issuer sent with it) before it replaces the old one. `PinVault.renewClientCertIfNeeded(configApiId, force)` → `ClientCertRenewalResult` (`Renewed(notAfter, via) | NotNeeded | ReenrollRequired | Failed | NotApplicable`), `PinVault.enrolledClientNotAfter(context)`, `disableClientCertRenewal()`.
- **Enroll before init.** `PinVault.enroll(context, config, token)`, `autoEnroll(context, config)` and `isEnrolled(context, config)` work without an initialized PinVault, so an app whose Config API is an mTLS listener starts with "enroll if needed, then one `init`". `init` no longer contacts a backend it cannot reach: a block with an `enrollmentUrl` and no client certificate returns at once with `InitResult.Failed(… ClientCertificateRequiredException)` — or `Ready` from a stored config — instead of retrying a refused handshake three times. (Device-identity lookup no longer depends on fields only `init` sets.) From Java the last one is `isEnrolledWithConfig(context, config)`: under the same name, every existing `isEnrolled(context, null)` call would no longer compile (found by the sample client; `JavaCallerCompatTest` keeps it so).
- **`enrollmentUrl(...)`** on a Config API block: where `enroll` / `autoEnroll` go. A device has no client certificate before it enrolls, so an mTLS Config API refuses the enrollment at the handshake; point this at the backend's TLS listener. Default: the block URL, as before. (The demo app's "Enroll" button on its mTLS screens failed for exactly this reason; it now enrolls over :8091.)
- **Pins per port.** A `HostPin("host:port", …)` entry applies to that listener only and, when present, is the only set used for it; the bare `host` entry keeps covering the host's other ports. Used to pin the recovery door to the backend's CA without widening what the Config API ports accept. (The `HostPin("host:8091", …)` examples in the `ConfigApiBlock` docs were never matched before — lookups ignored the port.)
- **A renewal must come from the current CA.** An issued chain whose leaf does not verify with the issuer of the certificate it replaces is refused, even if it arrives with a CA of its own.
- **`PinVaultConnectionEvent.ClientCertRenewal`** (status, expiry, door used). Adding a subclass to the sealed event class is a source-level change for consumers whose `when` over the event has no `else` branch — the class documentation always asked for one.
- **`CertificateConfigApi.enrollWithCsr` and `renewClientCert`**, both with default bodies (`null` / `Unsupported`), so Kotlin implementers need not change; Java implementers delegate to `CertificateConfigApi.DefaultImpls`.
- The Config API's pinned client is rebuilt after enroll, renew and unenroll, so a new identity is presented to the Config API at once instead of after a process restart.
- `unenroll` also deletes the device identity key; a re-enrollment is a new identity.
- **Why an enrollment failed.** `enrollForResult` and `autoEnrollForResult` (with and without a config) return a `ClientCertEnrollmentResult`: `Enrolled`, `Refused` with an `EnrollmentRefusal` (`INVALID_TOKEN`, `DEVICE_ALREADY_ENROLLED`, `REVOKED`, `TOKEN_REQUIRED`, `OTHER`) and the server's own words, or `Failed` when no usable answer came back. Before, a used token, a device enrolled under another id and a network error all looked like `false`, and apps told users their token was wrong. The `Boolean` `enroll` and `autoEnroll` are unchanged. `DefaultCertificateConfigApi` reads the reason from a 4xx answer and throws `EnrollmentRefusedException`; a custom `CertificateConfigApi` throws it to report a refusal.
- **Enrollment codes, and waiting for approval.** A code many devices share enrolls through the same `enroll` / `enrollForResult` as a one-time token. When its policy asks for approval the result is the new `ClientCertEnrollmentResult.Pending(requestId, clientId, message, retryAfterSeconds)` (`DefaultCertificateConfigApi` reads it from a `202`; a custom backend throws `EnrollmentPendingException`). The library keeps the key and the request id (per label, in the client-cert store) and asks again with a CSR from the same key: `PinVault.checkPendingEnrollment(context[, config])`, and on its own at `init` (before the first config fetch, so an approved device reaches an mTLS Config API at once) and on every periodic update. `PinVault.isEnrollmentPending(context[, config])` (Java: `isEnrollmentPendingWithConfig`). A rejected request — or one the server no longer knows — is forgotten together with its key, so the next attempt is a new request; `unenroll` gives a waiting one up. New refusals `EnrollmentRefusal.REJECTED` and `LIMIT_REACHED`. `enrollWithCsr` gained a `requestId` parameter (default `null`).
- **Applications without a code, and a verification code.** Against a server that takes applications without a code, `autoEnroll` / `autoEnrollForResult` returns `Pending` the way a code with approval does, and the device waits the same way. `Pending.verificationCode` (and `EnrollmentPendingException.verificationCode`) is a short code made from the device's own key — the first 40 bits of the SHA-256 of its public key in Crockford base32, `4F7K-2QXM` — which the dashboard shows next to the request, so the administrator can tell the device in front of them from a stranger; `PinVault.enrollmentVerificationCode(context[, label])` reads it while waiting. A request nobody answered in time is refused with the new `EnrollmentRefusal.EXPIRED` and forgotten with its key; when `enroll` / `autoEnroll` itself meets a lapsed or unknown request, it applies again at once over a new key.

### Demo server

- **A client CA** (`certs/client-ca.jks`, EC P-256, ten years, under `KEYSTORE_PASSWORD`) signs every CSR-enrolled device certificate: `CN=PinVault Client: <clientId>` (the CSR's own subject is ignored), a random serial, `notBefore` an hour back for device clocks, `CLIENT_CERT_TTL_DAYS` (90) of lifetime, client-auth only. The truststore holds the CA, so enrollment and renewal no longer restart the mTLS listeners; revocation is checked in the database (`client_identities`, migration V12) at renewal.
- **`POST /api/v1/client-certs/renew`** on every Config API listener: with a client certificate presented, it must be valid and carry the CSR's key; without one, the body's `clientId` must be registered with the CSR's key. Revoked, unknown or mismatched identities all get the same `403 reenroll_required`. Rate-limited per source and client id; refusals are audited as `client_cert_auth_failed` (summarised per minute like invalid admin keys), issuances as `client_cert_issued` / `client_cert_renewed`.
- Enrolling a revoked client id is refused (`403 revoked`) before the token is spent — `client_certs` used to be re-inserted, which silently un-revoked it. `DELETE /api/v1/client-certs/{id}` revokes the identity too.
- `GET /api/v1/client-certs` rows carry `notAfter`, `renewCount` and `keyType` (`csr` | `p12`); the dashboard's mTLS tab shows them.
- **Recovery door** (`RECOVERY_PORT`, default `PORT+3`, 8083 in Docker): a TLS listener without client auth that serves only renewal and `/health`. Its certificate is signed by a new **server CA** (`server-ca.jks` + backup key) and reissued 30 days before expiry; apps pin the CA for that port only. `GET /api/v1/recovery-door` and the dashboard's mTLS tab show the port and the two CA pins. Revoking a CSR-enrolled device no longer restarts every mTLS listener.
- `ALLOW_TEST_HOOKS=true` enables `POST /api/v1/test-hooks/client-cert-ttl` for the instrumented tests. The management-port enrollment endpoint stays P12-only.
- **Enrollment policies: one code, many devices, optional approval.** `POST /api/v1/enrollment-policies` `{name, maxDevices (1–10000), validDays (1–365), requireApproval (default true)}` returns the code once (25 characters of Crockford base32 in five groups, 125 bits; case, dashes and look-alike letters are forgiven); only its SHA-256 is stored (migration V13: `enrollment_policies`, `enrollment_requests`). Each device that enrolls with it gets its own client id `<name>-<6 chars>` and a certificate over its own key (CSR only, `400 csr_required` otherwise); the device limit is taken by one conditional update, so racing devices never get more certificates than the policy allows. With `requireApproval` the device gets `202 {status: "pending", requestId, clientId}` with `Retry-After: 15` and asks again with `{requestId, csr}` — the CSR must be signed by the key the request was made with (`403 enrollment_request_mismatch`); an administrator decides with `GET /api/v1/enrollment-requests?status=pending` and `POST /api/v1/enrollment-requests/{id}/approve` or `…/reject` (`403 enrollment_rejected` to the device). Waiting devices per policy are capped at its device limit (`429`), approvals never exceed it, and a device that already has an active identity is shown as such (`heldBy`) and can be approved only after that one is revoked. `POST /api/v1/enrollment-policies/{id}/stop` ends the code: no new devices, waiting ones are turned away, approved ones still pick their certificates up; a stopped or expired code is answered like a used token (`401`). Audited: `enrollment_policy_created` / `_stopped`, `enrollment_request_pending` (webhook: a device is waiting) / `_approved` / `_rejected`, `client_cert_issued` with the policy; refusals anyone holding the code can cause go through the per-minute summary as `client_cert_enroll_refused`. The dashboard's mTLS tab has *Enrollment policies* (the code is shown once, with a QR code generated in the page) and *Devices awaiting approval* (refreshed every 10 s while open).
- **Applications without a code.** *Devices awaiting approval* has a switch, *Applications without a code* (`GET` / `PUT /api/v1/enrollment-open` `{"enabled": …}`, audited as `enrollment_open_changed`). While it is on, a device that enrolls with only its device id gets `202 pending` and waits for an administrator like a device with a code; the switch takes precedence over `ENROLLMENT_MODE=open`. Off, such a device gets `403 Token required`, and the requests already waiting can still be decided. Migration V14: one policy row with `open_applications` collects them, `accepting` follows the switch. Bounds: `OPEN_ENROLLMENT_RATE_LIMIT` (20 new applications per source address per 10 minutes, `429 too_many_applications`), `OPEN_ENROLLMENT_MAX_PENDING` (50, `429 too_many_pending_requests`), and `ENROLLMENT_REQUEST_TTL_HOURS` (24) for every waiting request, code or not: unanswered, it is marked expired and the device gets `410 enrollment_request_expired`. Requests carry `verificationCode` (from the CSR's key, computed exactly as the library does), `openApplication`, and `sameDevicePending` when the same device id has another request waiting (a reinstall); `GET /api/v1/enrollment-mode` gains `openApplications`.
- **Forgetting a revoked identity.** A revoked client id stayed revoked for good, so a device enrolled in open mode — whose client id is its own device id — could never enroll again. *Forget identity* on a revoked row of the dashboard's client certificate list (`POST /api/v1/client-certs/{id}/forget`, `409 not_revoked` for an active one, audited as `client_identity_forgotten`) frees the client id. Every key a client id enrolls with is now recorded (migration V15: `client_keys`, filled from `client_identities`); forgetting retires them all, then deletes the identity's rows in the same transaction. A certificate over a retired key is refused on every mTLS request (`RevocationGate`, `403 reenroll_required`) even though its client id may be enrolled again, and a retired key is refused at enrollment under any client id (`403 revoked`, before a token or a code is used).
- The dashboard's audit log can filter and names the device actions recorded since the CSR work (`client_cert_*`, `device_key_*`, `device_id_refused`, `test_hook_used`, the enrollment-policy actions); `DashboardGovernanceLabelsTest` guards them.

### Security fixes

- **An enrollment token yields one certificate.** The token was checked in one statement and marked used in another, so requests racing with a stolen token could all pass the check: the attacker and the real device both got a certificate, and the real device never saw the `401` that would have exposed the theft. The token is now spent in a single conditional update right before anything is issued; the losers of a race get `401`. A malformed CSR no longer spends the token. The management-port copy of the endpoint spends it the same way and now also refuses revoked client ids (it used to re-insert them, un-revoked).
- **Device E2E keys can no longer be set by anyone (audit M-2).** `POST /api/v1/vault/devices/{deviceId}/public-key` accepted any key for any device id, so a stranger could swap in a key and read what the server then encrypted for that device. Now a presented client certificate must belong to the device (`403 device_identity_mismatch` otherwise); without one (a TLS listener) the first key is kept and a different key needs the device's token for an `end_to_end` file of that scope (`X-Vault-Key` + `X-Vault-Token`, otherwise `409 key_change_requires_proof`). The library sends that token along on its own when the app has one, so clearing the app's data keeps working. New: `DELETE /api/v1/vault/devices/{deviceId}/public-key` and its scoped management twin to free a slot; registrations, replacements, refusals and resets are audited (`device_key_registered`, `device_key_replaced`, `device_key_refused`, `device_key_reset`).
- **A revoked device is cut off at once.** The mTLS listeners trust the client CA, so a revoked CSR certificate kept passing the handshake and — revocation being checked only at renewal — kept fetching configs and files for up to `CLIENT_CERT_TTL_DAYS`. Every request on an mTLS Config API listener now checks the identity behind the presented certificate and answers a revoked one `403 reenroll_required` (audited as `client_cert_revoked_refused`, summarised per minute).
- **One active identity per device id.** The `deviceUid` sent at enrollment is self-reported, yet token_mtls and E2E key registration trusted it to tie a certificate to a device: an enrolled party could claim another device's id and act for it. An enrollment claiming a device id that another active client id holds is refused with `409 device_already_enrolled`, before the token is spent; re-enrolling the same client id still replaces it.
- **Request bodies on device endpoints are capped at 64 KB.** They were read in full before any check — 100 MB was buffered and only then refused. A larger declared length gets `413` unread, a body without a declared length `411`; on the recovery door too, where the rate limit ran after the read.
- **Client and device ids are restricted to letters, digits, `.`, `_`, `:` and `-` (at most 64).** A client id was printed unescaped in the dashboard's mTLS tab, so under `ENROLLMENT_MODE=open` a device id carrying markup ran script in the administrator's browser; it could also add name parts to the certificate subject. The dashboard escapes it, enrollment, token minting and the test hook refuse other characters (`400 invalid_client_id` / `invalid_device_uid`), and subjects are built part by part.
- **On an mTLS Config API, `X-Device-Id` must belong to the client certificate.** The header picks the per-device host ACL of a config fetch and the device a `token` vault download is checked against, and it was taken at its word: an enrolled device could send another device's id and read the pins that device's ACL grants, or download with a token taken from it. A header naming a device other than the certificate's (its client id, or the `deviceUid` it enrolled with) is now refused with `403 device_identity_mismatch` on every request (audited as `device_id_refused`, summarised per minute). The library always sends the id it enrolled with. The management-port enrollment now records `deviceUid` too, under the one-identity rule, so its certificates pass. On a TLS listener the header stays the device's own claim.
- **E2E key registration over TLS is bounded.** It asks for no credential, and any device id with any text as a key was stored, audited and pushed to the webhook — a source could fill the table and the notification channel at will. Now only RSA keys of 2048–4096 bits are stored (re-encoded; `400 invalid_public_key`), device ids follow the identifier rule (`400 invalid_device_id`), a source address writes at most `DEVICE_KEY_RATE_LIMIT` keys per 10 minutes without a client certificate (default 30, `0` = off; `429`), a Config API holds at most `DEVICE_KEY_LIMIT` keys (default 100 000; a new device beyond it gets `503`), and `NOTIFY_EVENTS=*` no longer pushes the routine `device_key_registered` (name it to receive it).

## 2.1.0 — 2026-10-02 — Optional security layers

Every item below is **opt-in**. A client and a server that configure none of them behave exactly as before, and each side keeps working with an older version of the other. See [`SECURE_OPERATIONS.md`](SECURE_OPERATIONS.md) for which layers to enable and the operational runbooks.

### Library (opt-in)

- **Several trusted signing keys.** `ConfigApiBlock.Builder.signaturePublicKeys(vararg)` (also a `List` overload for Java): a config signed by any of them is accepted. Ship an offline backup key in the app and a lost or stolen primary can be replaced on the server without an app update. `signaturePublicKey(key)` still works and means a one-key list.
- **m-of-n signatures.** `requiredSignatures(n)`: every config (and every vault file of the block) needs valid signatures from `n` *distinct* trusted keys. The envelope carries them in the new optional `signatures: [{keyId, signature}]` field; vault downloads in `X-Vault-Signatures: <keyId>:<sig>,…`. Keys are parsed and compared in canonical form, so two spellings of one key never count as two signers.
- **Signing-key sets: rotation and revocation over the air.** `recoveryPublicKeys(vararg)` + `requiredRecoverySignatures(n)`: offline recovery keys sign a versioned list of signing keys (`{"type":"pinvault-signing-keys","version":N,"keys":[…],"requiredSignatures":m}`), delivered in the envelope's optional `signingKeys` field. A device applies a newer set and from then on trusts exactly the keys it lists — a key left out is revoked. Sets are persisted in their own encrypted file (`pinvault_signing_keys.xml`, excluded from backup, kept across `PinVault.reset()`), re-verified against the app's recovery keys on every load, can raise but never lower the app's signature count, and may not name a recovery key as a signing key. A forged or malformed set fails the whole response.
- **`PinVault.signingStatus(configApiId)`** → `SigningStatus`: trusted key ids, required signature count, applied key-set version, recovery key ids and the keys that signed the last accepted config. `null` for unsigned blocks and blocks served by a custom `CertificateConfigApi`.

### Library (behaviour)

- **Encrypted storage moved to the Android Keystore.** Google deprecated androidx.security's EncryptedSharedPreferences in April 2025. The four stores now use `SecurePreferences`: values sealed with AES-256-GCM, names hidden with HMAC-SHA256, both keys generated in the Android Keystore and never leaving it (EncryptedSharedPreferences held its data keys in app memory). Each store type has one fixed file (`pinvault_secure_config.xml` holds every Config API block, each in its own namespace), so the bundled backup rules cover any Config API id (audit N-23) and the build-time warning about uncovered ids is gone. On the first start the 2.0.x files are read once with the old library, moved and deleted: configs, client certificates, key sets and cached vault files carry over. Downgrading to 2.0.x afterwards starts from scratch (MIGRATION.md). The pre-Android-12 backup rules now also exclude the vault file store's version map and `vault_files/`, as the Android 12+ rules already did.
- **`PinVaultBackendReporter.pinnedClient(host, pins)`** — a client pinned to pins the app already ships (self-signed certificates included) whose handshakes raise no connection events, for sending reports over HTTPS without an unpinned client.
- **P12 passwords are negotiated per download.** Enrollment and host client certificate requests send `X-PinVault-Features: p12password`; a bundle that arrives with `X-P12-Password` is checked with that password and re-wrapped with the block's `clientKeyPassword` before it is stored, so an app no longer has to carry a password chosen on the server. `EnrollmentResult.p12Password` (constructor overloads kept for Java). Servers that send no password work as before.
- **A pin can name an issuer.** A pin matches the leaf's key, as before, or the key of an issuer certificate in the served chain, as with OkHttp's `CertificatePinner` and Android's network security config; a host pinned to its CA survives a leaf renewal with a new key. The library does no CA validation, so an issuer pin counts only when the leaf validly chains to that issuer (PKIX, with the pinned certificate as the only trust anchor): a forged leaf with the genuine intermediate appended is refused. The server used to publish an intermediate as a fetched host's "backup" pin that devices could never match.
- **The same signed config served twice is `AlreadyCurrent`, not a replay.** A backend that signs once per change (HSM/KMS signer, signature cache, CDN) serves byte-identical configs; the updater used to reject every repeat with "Config replay rejected" because it compared `issuedAt <= stored` before change detection. An equal `issuedAt` with the same hosts, versions and pin sets is now a no-op (its force flag is not re-applied); an equal `issuedAt` with different content and any older `issuedAt` are still rejected.
- **Android 7 (API 24–25) no longer crashes when per-device vault files are configured.** The device key's PEM was built with `java.util.Base64`, which exists only from API 26; the init coroutine died with `NoClassDefFoundError` and took the app with it. Found by running the instrumented tests on an API 24 emulator (minSdk); `lintDebug` reports it as `NewApi`, but lint was never run.
- **`init` never crashes the app.** An unexpected failure during initialisation, including an API the device lacks (`LinkageError`), now ends as `InitResult.Failed` with pinning still fail-closed, instead of an exception thrown on a background thread by the callback variants. Device key registration failing that way only disables per-device vault files.
- The consumer ProGuard rules keep the library's class names, so a minified app logs `D/DynamicSSLManager: Pin verified ✓` instead of `D/f: …` (Timber tags lines with the calling class). Members are still shrunk and renamed.
- Signed-config requests send `X-PinVault-Features: redelivery,multisig,keyset` so a backend can tell which clients understand the new fields.
- Config signature failures name the reason: "1 of 2 required signatures valid", "signed by a key revoked by signing-key set v3".

### Demo server (opt-in)

- **Pluggable signers** — `CONFIG_SIGNERS=local` (default: the key file, as before) `| pkcs11 | command`, comma-separated for several signatures. `pkcs11` signs with a key generated inside an HSM as sensitive, never-extractable and sign-only — no decrypt, unwrap, sign-recover or derive (SunPKCS11; `PKCS11_LIBRARY`, `PKCS11_PIN`, `PKCS11_SLOT_INDEX`, `PKCS11_KEY_LABEL`, `PKCS11_GENERATE_KEY`). `command` runs an external signer — a cloud KMS CLI, Vault transit, a remote signing service — with the bytes on stdin (`SIGNER_COMMAND`, `SIGNER_PUBLIC_KEY[_FILE]`, `SIGNER_INPUT=payload|digest`); every signature it returns is verified before use. Named signers (`local:next`, `command:kms`) take suffixed variables.
- **Signature cache** — `CONFIG_SIGNATURE_CACHE=true`: identical content is signed once and served identically until half its TTL has passed; the pin store pre-signs every publish, so the signer is called when an operator publishes, not when devices poll. Cached envelopes go only to clients that announce `redelivery`; the cache is dropped on every admin write, and `issuedAt` is monotonic.
- **Signing-key sets** — `RECOVERY_PUBLIC_KEYS` (+ `RECOVERY_REQUIRED_SIGNATURES`) enables `PUT /api/v1/signing-keyset`: the server checks an offline-signed set the way a device will (recovery signatures, type, increasing version, parseable keys, no recovery key as signing key) and refuses a set that its own active signers could not satisfy, then attaches the latest set to every signed config. `GET /api/v1/signing/status`, `GET /api/v1/signing-keyset`. Regenerating the local key is refused while a set is active.
- **Named admins** — `ADMIN_KEYS=name:sha256hex,…` (or `ADMIN_KEYS_FILE`): personal admin keys, of which the server holds only hashes. `API_KEY` keeps working as the admin `admin`. `GET /api/v1/admin/me`.
- **Audit log** — every admin write is recorded with who, when and what (pin changes as a host-by-host diff), in an append-only table (`V10__audit_log`, UPDATE/DELETE triggers) where each row carries the SHA-256 of the previous one. `GET /api/v1/audit-log`, `GET /api/v1/audit-log/verify`. Invalid API keys are recorded (one entry per source per minute); expiring certificates once a day per host.
- **Webhook notifications** — `NOTIFY_WEBHOOK_URL` (+ `NOTIFY_WEBHOOK_SECRET` for an `X-PinVault-Signature: sha256=<HMAC>` header, `NOTIFY_EVENTS` to filter): security events are pushed as they happen, Slack-compatible `text` included, with retries. `GET /api/v1/notifications`, `POST /api/v1/notifications/test`.
- **Two-person approval** — `PIN_CHANGE_APPROVALS=2` (or more): pin, force, certificate, bootstrap-pin and signing-key changes become change requests (`202 {pendingApproval, changeRequestId}`) that another *named* admin must approve; the server then replays the exact request as the requester. No self-approval, the shared `API_KEY` cannot approve, a request made against pins that have since changed is refused as stale, requests expire after `APPROVAL_TTL_HOURS`. The device-facing Config API ports refuse pin writes in this mode. `GET/POST /api/v1/change-requests…`.
- **Live certificate gate** — `PIN_LIVE_CHECK=warn|enforce`: a new or changed pin set must be one devices accept for the chain the host serves right now: its leaf's pin, or the pin of an issuer the leaf validly chains to. `enforce` answers 422 with what the host serves; `?liveCheckOverride=<reason>` stores it anyway (audited, notified) unless `PIN_LIVE_CHECK_ALLOW_OVERRIDE=false`. `LIVE_CHECK_HOST_MAP` maps names the server cannot resolve (and wildcard entries) to a probe address. `POST /api/v1/pins/live-check` is a dry run for the dashboard.

- Hardening from an automated multi-agent review before release (AI reviewers that had not written the code; not a third-party audit): the approval gate decides on the path as routing resolves it, the shared `API_KEY` cannot request gated changes, undescribable or non-UTF-8 requests are refused, the signature cache can no longer serve an older `issuedAt` than a device applied, invalid-key attempts are summarised, decided change requests drop their stored bodies, the command signer runs without the server's secrets and is killed with its children on timeout, and `config-apis/start|stop` are gated too.

### Demo server (behaviour)

- Dependencies with published advisories moved to the newest patch of the same line: Netty 4.1.116 → 4.1.138 (via `netty-bom`; Ktor 3.0.3 brought the old one), logback 1.5.12 → 1.5.38, Jackson 3.1.0 → 3.1.7 (via `jackson-bom`; Flyway brought the old one), Bouncy Castle 1.79 → 1.86. An OSV scan of the runtime classpath reported 60 known advisories before and none after; the library's own runtime dependencies had none.
- The dashboard script is split into seven files under `static/js/` (core, i18n, hosts, sections, governance, vault, main), loaded in order; the code is unchanged.
- **The management API can listen over TLS.** `MANAGEMENT_HTTPS_PORT` adds a TLS connector to the management application, with the server's own certificate (the one apps pin). The sample host publishes plain HTTP on this machine only (`HOST_HTTP_BIND=127.0.0.1`) and the TLS port to the network: devices send their reports pinned, remote admins reach the dashboard without the API key crossing the network in the clear. The sample app's telemetry moved there, so it no longer needs a cleartext exception. The sample host's container runs as an unprivileged user.
- **The vault password can be changed, and a wrong one fails loudly.** `VAULT_AT_REST_PASSWORD_PREVIOUS`: at startup, at_rest and per-device files that open only with the previous password, or with the demo password when the variable was unset, are re-encrypted under `VAULT_AT_REST_PASSWORD`. A file that no password opens is logged and its downloads fail. It used to be served as its ciphertext, and the vault signature, computed over what is served, made devices store it as the file. The admin listing no longer decrypts every file to report sizes. The sample host's `setup.sh` generates `VAULT_AT_REST_PASSWORD`.
- **Per-device (`end_to_end`) vault files are encrypted on disk.** The server encrypts each download for one device, so it needs the content — but it used to keep it in the clear, and `end_to_end` could not be combined with `at_rest`. It is now stored under the at-rest key (`VAULT_AT_REST_PASSWORD`), and files stored before are encrypted at startup. Docs call the mode what it is: per-device encryption; the server sees the content.
- **The keystore password never leaves the server.** `KEYSTORE_PASSWORD` also wrapped every device P12, so any app doing mTLS enrollment had to carry the password that protected the server's TLS keys — or the server stayed on `changeit`. Device P12s now go out with a one-off password when the client asks for one (`X-P12-Password`), otherwise with `CLIENT_P12_PASSWORD` (default `changeit`, for older library versions and manual installs). Uploaded host client certificates are stored under `KEYSTORE_PASSWORD` and re-wrapped for each download. At startup, keystores written under the old default or under `KEYSTORE_PASSWORD_PREVIOUS` move to `KEYSTORE_PASSWORD`, so setting or changing it on an existing install protects what is already on disk; the sample host's `setup.sh` generates one.
- **A backup pin is a real second key.** A host needs two *different* pins; `[X, X]` is refused. An uploaded certificate gets a stored backup key like a generated one, so it can switch to it; it used to get its chain's issuer or, for a lone certificate, its own pin twice. A host fetched from a URL gets its issuer's pin as the backup, and a site that serves its certificate alone is refused with 422 `reason: no_second_certificate`. The live gate applies the device rule (`PinChain`).
- **Generated certificates keep their backup key.** Host certificates (`generate-cert`, `regenerate-cert`) and the config server's own certificate published a backup pin but threw the backup private key away, so no certificate could ever serve that pin. The key is now stored in `certs/<id>.backup.jks`, a separate keystore, so TLS listeners only ever load the serving key. New `POST /api/v1/hosts/{hostname}/rotate-to-backup` and `POST /api/v1/server-tls-pins/rotate-to-backup` (dashboard: "Switch to Backup Key") reissue the certificate with the stored backup key, prepare a new backup and publish `{old backup, new backup}`. Devices keep connecting without a config refresh, and apps keep connecting to the config server without an update (after a restart). Both are certificate changes for two-person approval. They answer 409 with `reason: no_backup_key` (pins fetched from a URL, certificates generated before this change) or `backup_not_published`. The backup sits next to the primary, so a server whose `certs/` directory was read needs a regenerate instead (`SECURE_OPERATIONS.md`).
- `POST /api/v1/config/{id}/update` runs the same validation, per-host versioning, history and live gate as `PUT /api/v1/certificate-config`; it used to store the body as sent, versions included.
- `GET /api/v1/signing-key` also returns `keyId`, every signer's key and the current key-set version (`publicKey` is unchanged).
- The dashboard no longer resets a host's `mtls` / `clientCertVersion` flags and the scope's force flag when pins are edited.

## Earlier — Security hardening

**Breaking** — this stream of changes flips several "optional" defenses into "required" defaults. See `MIGRATION.md` for the upgrade path.

### Library (breaking)

- **`signaturePublicKey` is now required.** `ConfigApiBlock.Builder.build()` throws unless `signaturePublicKey(...)` is set, or `allowUnsigned()` is called as an explicit opt-out. Closes the silent-disable footgun (H-03).
- **Signed configs must carry `issuedAt` + `expiresAt`** (Unix epoch ms). The library rejects responses where `expiresAt <= now`, `issuedAt <= storedIssuedAt`, or either field is missing. Closes the replay window even when the signature is still cryptographically valid (M-08).
- **Per-host pin enforcement.** Pin lookup is now keyed by hostname (with single-label wildcard support `*.example.com`). A pin entry for host A no longer validates a cert on host B; unknown hostnames fail closed. Pre-V3 the library flattened every host's hashes into one set (H-01).
- **Per-host version monotonicity.** Updater rejects fetched configs whose per-host `version` is lower than the stored value — closes a downgrade attack the prior change-detect logic permitted (M-08).
- **`getClient()` is fail-closed before the first config.** `HttpClientProvider` used to start with (and `reset()` return to) a system-trust `OkHttpClient`, so an app calling `PinVault.getClient()` while a callback-style `init()` was still fetching config sent requests with no pinning at all. The initial/reset client now installs the pinning trust manager over the live config: TLS handshakes are refused until a config is applied and succeed right after, without rebuilding the client. `getClient(settings)` follows the same rule and re-reads the config on every handshake instead of snapshotting it.
- **Enrollment requires `X-P12-SHA256` response header.** Enrollment refuses to install a P12 if the header is missing; previously the check was skipped with a warning (H-05).
- **`PinRecoveryInterceptor` no longer matches exception messages.** Recovery is driven by typed `CertificateException` causes only. Adds a per-host circuit breaker (3 failures in 5 min → 10 min cooldown) so a poisoned backend can't thrash the client (M-03).

### Library (non-breaking)

- Pin-mismatch logs no longer dump the full accepted-hashes list — only a short cert-hash prefix (M-01).
- `ANDROID_ID` auto-enrollment annotated as a soft identifier; production callers should layer Play Integrity / SafetyNet on top (M-02).
- Backup rules exclude `ssl_cert_config_*.xml` and the vault file store so an attacker can't pin-downgrade by restoring a pre-rotation device backup (M-07).
- `CertificateConfigStore` wipes the prefs on parse failure so a corrupt blob can't loop on every load (L-01).
- Dropped the leftover `"changeit"` placeholder from the static-pin init path (M-06).

### Demo server (breaking)

- **`API_KEY` env var is now required to start.** Set `ALLOW_ANONYMOUS_ADMIN=true` to opt out explicitly (dev). Previous behavior silently disabled auth on missing env var — `docker compose up` from the demo file would have shipped an open admin API (C-01).
- **Every signed `/api/v1/certificate-config` response carries `issuedAt` + `expiresAt`.** TTL via `CONFIG_TTL_SECONDS` env var (default 24h). Required by the new library freshness check.
- **`api_key` vault files now actually require `X-API-Key`.** `GET /api/v1/vault/{key}` is allowlisted for devices, and the handler's `api_key` branch was a no-op, so "admin-only" files were served to anyone. The handler now checks the key itself and answers 403 when no `API_KEY` is configured (N-2).
- **Narrower unauthenticated allowlist.** Prefix rules exposed admin reads on the Config API ports: `GET /api/v1/vault/distributions`, `/vault/stats` and `/certificate-config/history/{host}` now require `X-API-Key`. Vault keys named `distributions`, `stats`, `devices`, `report` or `tokens` are rejected on upload (N-3).
- **`ping-remote` no longer runs a shell.** The `{hostname}` path segment was interpolated into `sh -c`; it is now validated and passed to `openssl s_client` as an argument, with the pin computed in-process (N-1).
- **Revoking a client certificate takes effect immediately.** `DELETE /api/v1/client-certs/{id}` removed the certificate from the truststore file, but the running mTLS listeners kept the truststore they were started with, so a revoked device could keep connecting until the next server restart. Revocation now restarts the mTLS Config APIs and mock mTLS hosts, as enrollment already did (N-5).
- **Per-host versions survive delete + re-add.** A host that was deleted and added back restarted at v1. Clients reject per-host version downgrades, so every device that had seen the old versions ignored the re-added host's updates and kept its stale pins. New migration `V7__host_version_watermark` keeps a per-scope high-water mark; `PinConfigStore.save` places re-added hosts above it and every add path reports the stored version.

### Demo server (non-breaking)

- `SIGNING_KEY_PASSWORD` env var enables AES-256-GCM at-rest encryption (PBKDF2-SHA256, 200k iterations) of the ECDSA signing key. Existing plaintext key files are auto-migrated on first startup with the env var set (H-04).
- `DefaultHeaders` plugin installs CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy on the management server. Tightens the admin UI's XSS surface (M-05).
- Connection-report endpoint regex-validates `hostname`, `deviceManufacturer`, `deviceModel`. Vault `{key}` parameter regex-validated as defense-in-depth (M-04, L-02).
- Admin web UI escapes server-supplied strings via `esc()` helper before innerHTML interpolation in connection-history, client-device, pin-history, and global-health views (H-02).
- BouncyCastle `bcprov-jdk18on` / `bcpkix-jdk18on` 1.78.1 → 1.79 (L-03).
- Dashboard no longer reports "pins updated", "host added" or "host deleted" after the server rejected the save; only the error toast is shown.
- Dashboard "mTLS client certificates" tab renders again. Its integration snippet referenced an undefined `data.httpsPort`, so the tab always showed the generic error and enrollment tokens could not be generated or certificates revoked from the UI. The snippet now uses the selected mTLS Config API's port.
- **Regenerating the signing key now takes effect in the running server.** `POST /api/v1/signing-key/regenerate` rewrote the key file and reassigned a local variable, but every route had captured the `ConfigSigningService` instance at startup. The dashboard reported success while the server kept signing with the old key, and the rotation only landed at the next restart — silently invalidating every client that had embedded the previous public key. The service now rotates its key pair in place (`regenerate()`), and the response carries `clientUpdateRequired`. Tests: `SigningKeyAndForceUpdateTest`.
- **Per-host `forceUpdate` reaches the client's force gate.** The dashboard only ever sets per-host flags, while the library's "force update or refuse to start" check reads the config-level flag, so a device with a stale forced config still started up happily against an unreachable backend. Served configs are now stamped with `forceUpdate = hasAnyForceUpdate()`.
- The signing key can be rewritten when the key file itself is a mount point. `writeOwnerOnly` renames a temp file over the target, which fails with `EBUSY` on a single-file Docker bind mount: the server refused to start as soon as `SIGNING_KEY_PASSWORD` triggered the at-rest migration, and "regenerate signing key" in the dashboard failed the same way. It now falls back to an in-place write and re-applies 0600. (`SamplePinVaultHost` also mounts the whole `data/` directory now.)
- Removed `static/app.js.bak`, a stale April copy of the dashboard script that the server was serving unauthenticated under `/static/` (it is git-ignored, so it never left this working tree, but a deployed image built from a dirty checkout would have shipped it).
- A blank `SIGNING_KEY_PASSWORD` is treated as unset. Compose files that pass the variable through (`${SIGNING_KEY_PASSWORD:-}`) used to turn an empty value into an empty encryption password.
- `EXTRA_CERT_SANS` env var (comma-separated IPv4 / DNS names) is added to every certificate the server generates. In a container the interface scan only sees the container's own address, so without it Android clients connecting by the Docker host's LAN IP fail hostname verification.

### Library — Trust manager dynamism

- **`PinVault.applyTo(builder)` trust manager is now actually dynamic.** Previously the trust manager snapshotted `pinMap` at the time of the call, so config swaps from `updateNow()` / WorkManager never reached requests issued through an externally maintained `OkHttpClient`. The KDoc claimed dynamic behavior but the implementation was static, and the recovery interceptor couldn't compensate when a rotation kept old pins valid for the still-unrotated cert. The dynamic trust manager re-reads `clientProvider.currentConfig` on every TLS handshake; the old snapshot overload has been removed and internal callers (`buildClient`, `buildBootstrapClient`) pass constant lambdas.
- **`applyTo(builder)` is now fail-closed when no config has loaded yet.** The previous early-return left the consumer's builder untouched and warned "system defaults" — silent unpinned traffic during the brief window between `setup()` and `executeInit()` on the callback init path. The dynamic trust manager is now installed unconditionally; its first handshake refuses to connect until init completes.

### Library — Additional security hardening

- **`forceUpdate` flag now persists across restarts.** `CertificateConfigStore.save()` did not write the flag and `load()` hardcoded `false`, so a backend that pushed `forceUpdate=true` lost the guard after every process restart — an attacker blocking the backend at that moment could keep a revoked config in service.
- **Constant-time P12 hash comparison in enrollment.** `validateP12` compared the server's `X-P12-SHA256` header against the locally computed hash via `String.equals`, which short-circuits on first byte mismatch. Switched to `MessageDigest.isEqual` on decoded bytes.
- **TLD-level wildcard patterns refused.** `PinHostMatcher.match` now skips `*.com`, `*.tr`, etc. (suffixes without a dot). Keeps a misconfigured single entry from authorizing every domain under a TLD and silently re-opening the H-01 cross-host reuse path.
- **Recovery circuit-breaker no longer reset by a single success.** `PinRecoveryInterceptor.recordSuccess` used to wipe the per-host failure counter, letting a partial MITM keep the 3-in-5-minutes breaker permanently disarmed by interleaving forged handshakes with legitimate ones. Now a no-op; the counter only ages out through the existing window.
- **Connection-listener dispatch queue is bounded** (256 entries, `DiscardPolicy`). A consumer-supplied listener that blocks (e.g. a synchronous POST to an unreachable telemetry endpoint) used to let handshake events accumulate without limit.

### Library — Recovery retry

- **Pin-mismatch recovery retries on the caller's own client.** `PinRecoveryInterceptor` always re-issued the request through PinVault's internally managed client, so a consumer client built with `applyTo(builder)` lost its `Dns`, interceptors and timeouts on the retry: an app resolving private hostnames through a custom `Dns` saw the recovery attempt die with `UnknownHostException` even though the refreshed pins were correct. The retry now runs on the intercepted chain, which keeps the caller's configuration and picks up the new pins through the dynamic trust manager; the internally managed client (built against a config snapshot) still falls back to the freshly swapped client.
- **The fallback attempt no longer hides the original error.** When the retry on the caller's chain failed and the fallback on the library's internal client failed too, the interceptor threw the *fallback's* exception. Because that client does not carry the caller's `Dns`, the app was handed an `UnknownHostException` in place of the pin mismatch it actually hit — the same `Dns` gap as above, one layer down. The original exception is now rethrown with the fallback's failure attached via `addSuppressed`, so the diagnosis is right and the fallback attempt stays visible in a stack trace. Tests: `PinRecoveryInterceptorTest`.
- **An expired server certificate no longer triggers a config refresh.** `DynamicSSLManager` reported a leaf outside its validity window as a plain `CertificateException`, which `isPinMismatch` could not tell apart from a real pin mismatch: every request to a host with an expired certificate refetched the pin config, retried, failed again with the retry's error instead of the real reason, and pushed the per-host recovery circuit breaker towards its cooldown — for a condition no config can repair. The trust manager now throws the new public `CertificateValidityException` (still a `CertificateException`, so trust-manager semantics are unchanged) and the interceptor lets it pass straight through to the caller. A bare `CertificateException` cause still recovers as before.

### Library — Empty config is a rejection, not a no-op

- **An empty `pins` list is treated as a change and fails validation.** `SSLCertificateUpdater.updateNow` decided "nothing changed" from three clauses that are *all* false when the remote and the stored pin sets are both empty, so it returned `AlreadyCurrent` and never reached the "config must contain at least one pin entry" check. `init` then reported `Ready(v0)` and the app showed itself as configured while not a single host was pinned. An empty remote config now always routes into validation and comes back as `Failed` / `InvalidPinFormatException`; a stored config is left untouched, so a device that already holds good pins keeps them. `validateConfig` raises `InvalidPinFormatException` for that case instead of the `require(...)` it used to be, so a now-reachable rejection carries the library's own type (the message, and therefore `UpdateResult.Failed.reason`, is unchanged). Tests: `SSLCertificateUpdaterTest`.

### Library — Connection events

- **`PinVaultConnectionEvent.ConfigUpdate` added.** Sealed class now carries config-rotation outcomes (`UPDATED` / `UNCHANGED` / `FAILED`) on the same listener pipe as handshake events. `notifyUpdateResult` emits both on the legacy `OnUpdateListener` and on `PinVaultConnectionListener.onEvent`. `when` expressions over `PinVaultConnectionEvent` need a new branch — the sealed-class doc already advertised this kind of extension.

### Reporter — Throttling and filtering

- **`reportSuccessEvents: Boolean`** (default `true`, legacy behavior). Set to `false` to POST only anomaly events — pin mismatches and config-update failures. Healthy handshakes and successful config rotations are suppressed entirely.
- **`dedupWindowMs: Long`** (default `0`, legacy behavior). When > 0, duplicate "healthy" Connection reports for the same `(hostname, pinVersion, serverCertPin)` tuple inside the window are dropped. ConfigUpdate events are not deduped — they are already periodic.
- **`reportToPinVaultBackend(...)` DSL helper** exposes the same two parameters.

### Reporter — Config-update endpoint

- Reporter POSTs `PinVaultConnectionEvent.ConfigUpdate` events to a new endpoint, `POST /api/v1/connection-history/config-update-report`, with status (`config_updated` / `config_unchanged` / `config_update_failed`), pinVersion, device fields, and optional `failureReason`.

### Library — Runtime listener registration

- **`PinVault.setConnectionListener(listener: PinVaultConnectionListener?)`** added. Lets callers attach (or detach) a listener after `init` has returned — needed for production reporter setups where the reporter's own `OkHttpClient` must be pinned via `PinVault.applyTo(...)`, which itself requires the active config to already be loaded. Builder-time `onConnectionEvent(...)` is unchanged; this new method is purely additive. README documents both "same-host as Config API" and "separate management host" pinning patterns.

### Demo server — Config-update reports

- New route `POST /api/v1/connection-history/config-update-report` accepts reporter payloads, reuses the existing `connection_history` table with `source='config_update'`, and applies the same M-04 identifier validation as `/client-report`. Whitelisted in `ApiKeyAuth` so unauthenticated clients can report (matches `/client-report`).

### Library — Dead settings and mismatched labels (breaking)

- **`ConfigApiBlock.Builder.enrollmentToken(token)` removed.** The token was stored on the block and never read — neither `PinVault.enroll` nor `PinVault.autoEnroll` consulted it — so a builder-time token silently did nothing while looking like enrollment was configured, and a single-use secret sat in a process-lifetime config object. Pass it at the call site instead: `PinVault.enroll(context, token)` (or `PinVault.autoEnroll(context)` for deviceId-based enrollment). `ConfigApiBlock.enrollmentToken` is gone from the data class, builder, `equals` and `hashCode`.
- **`wantPinsFor(...)` now actually reaches the server.** The block stored the host list and `DefaultCertificateConfigApi.fetchScopedConfig` was implemented, but `SSLCertificateUpdater.updateNow()` always called the unscoped `fetchConfig`, so `?hosts=` and `X-Device-Id` were never sent and the server returned every pin it had — the least-privilege scoping was inert. A block that declares `wantPinsFor` now fetches through `fetchScopedConfig(currentVersion, hosts, deviceId)`; blocks that declare nothing keep the legacy call. The device id comes from the new internal `DeviceIdentity` helper (ANDROID_ID), the same source `PinVault` sends as `deviceUid` at enrollment, so the server-side ACL key matches.
- **`isEnrolled` / `unenroll` / `enrolledClientCN` read the label `enroll` writes.** All three defaulted to `ClientCertSecureStore.DEFAULT_LABEL` while `enroll`/`autoEnroll` default to the Config API block's `clientCertLabel`. With a custom `clientCertLabel(...)` the certificate was written under one key and queried under another: `isEnrolled` returned false right after a successful enrollment and `unenroll` deleted nothing. All four paths now resolve the default the same way.

### Library — Unenroll actually unenrolls

- **`PinVault.unenroll` clears the in-memory client key.** It deleted the P12 from encrypted storage but left the `KeyManager` built at enrollment time loaded in `DynamicSSLManager`, so the device kept authenticating to mTLS hosts until the process restarted. `DynamicSSLManager.clearClientKeystore()` (the inverse of `loadClientKeystore`) drops the default and per-host key managers, and `unenroll` calls it for every Config API block and re-publishes the config so the next request presents no client certificate. Pinning itself is untouched.

### Library — Documentation

- **`getClient(HttpConnectionSettings)` documents that it has no pin-recovery.** Unlike `getClient()` and `applyTo(builder)`, this overload installs pinning only: a pin mismatch surfaces as an SSL exception and PinVault does not auto-refresh the config and retry. Behaviour unchanged; the gap was simply undocumented.

### Demo server — `token_mtls` vault policy works

- **`token_mtls` files were unreachable.** `extractClientCertCn` read a `TLSPeerPrincipal` call attribute that nothing populated, so it always returned null and every `token_mtls` request answered 401 even with a valid client certificate — an advertised policy that was dead. The new `route/ClientCertIdentity.kt` reads the verified peer certificate off the Netty channel's `SslHandler`, so the policy now enforces what it promised: a valid per-device token **and** a client-authenticated connection whose certificate belongs to that device. Match rule: the CN's `PinVault Client: ` prefix is stripped and compared to `X-Device-Id` (auto-enrollment, where the client id is the ANDROID_ID), falling back to `client_certs.device_uid` recorded at enrollment (token enrollment, where the client id is admin-chosen). Revoked certificates are rejected. `CertificateConfigRoute`'s cert-based deviceId fallback for ACL scoping shares the same helper and is no longer inert.
- **`token_mtls` is selectable in the dashboard.** The vault upload form offered only `token` / `public` / `api_key`.

### Demo server — Missing endpoint and header

- **`GET /api/v1/client-devices?configApiId=` added.** The dashboard's Device-ACL manager called this endpoint, no such route existed, and the failure was swallowed — the "enrolled devices" table was always empty, so per-device host ACLs could not be assigned from the UI. The new route (X-API-Key protected) lists devices keyed by the identifier the ACL itself uses (`X-Device-Id` / ANDROID_ID), merging certificates issued at enrollment with devices seen in connection reports for hosts in that scope.
- **Management-port enrollment sends `X-P12-SHA256`.** `POST /api/v1/client-certs/enroll` on port 8090 returned the P12 without the integrity header while the Config API copy sent it. The library refuses to install a P12 with no header (H-05), so a client pointed at the management port failed enrollment outright.
- **Global force-update endpoints accept `?configApiId=`.** `POST /api/v1/certificate-config/force-update` and `/clear-force` are mounted on the management server under the fixed `default-tls` scope, so an admin UI button could only ever act on that one Config API. They now take an optional scope parameter, defaulting to the route's own scope.
- **`GET /api/v1/health` answered 500 on every call.** The response was built from nested `mapOf(...)` with mixed `String` / `Int` / `Map` values, which kotlinx.serialization refuses ("Serializing collections of different element types is not yet supported"). Nothing exercised it — the container probe uses the bare `/health` and the dashboard did not call it — so the failure went unnoticed until the new certificate-expiry card started reading it. The payload is now built from serializable `ServerHealth` / `ConfigApiHealth` / `CertHealth` types; the JSON shape is unchanged from what the endpoint was meant to return.

### Demo server — Enrollment tokens hashed at rest (breaking for API consumers)

- **`enrollment_tokens.token` now stores SHA-256(plaintext), not the plaintext.** A database dump — or `GET /api/v1/enrollment-tokens`, which listed the values verbatim — handed over usable enrollment credentials. The plaintext now exists exactly once, as the response of `POST /api/v1/enrollment-tokens/generate`; validation hashes the presented token and looks it up. The listing returns a masked prefix (`AbC12dEf…`) plus a new `masked: true` field, matching how vault access tokens already work. New migration `V8__enrollment_token_hash` adds `token_prefix` and marks pre-migration plaintext rows used, since they could never match a hash lookup again — re-mint any token still in flight during the upgrade.

### Demo server — API documentation

- **Swagger UI at `/docs` renders again.** `docs.html` loaded swagger-ui from `unpkg.com` and ran an inline `<script>`, both blocked by the server's own `script-src 'self'` CSP, so the page was blank. The dist files are vendored under `static/vendor/` (swagger-ui 5.33.0) and the init code moved to `static/docs.js`; the CSP is unchanged.
- **`static/openapi.yaml` rewritten.** It documented 15 of ~80 endpoints and declared a `currentVersion` query parameter on `/api/v1/certificate-config` that the server does not read (it reads `hosts` and `signed`).

### Demo server — mTLS trust refresh and host pin versions

- **A newly generated or uploaded client certificate is trusted immediately.** `POST /api/v1/client-certs/generate` and `/upload` wrote the certificate into the truststore file and stopped there, but a running mTLS listener holds the truststore it was handed at start — so a client connecting with the P12 the operator had just downloaded was rejected with "certificate unknown" until the server was restarted. Enrollment and revocation already restarted the listeners; all four paths now go through one helper (`refreshMtlsTrust` in `Main.kt`) that restarts the mTLS Config APIs and the mock mTLS hosts against the current truststore.
- **`toggle-mtls` and `upload-client-cert` bump the host's pin version.** Both wrote `mtls` / `clientCertVersion` into the config without moving the version. The client's change detection is per-host version based, so a device that already held the config answered `AlreadyCurrent` in `SSLCertificateUpdater.updateNow` and never ran `syncHostClientCerts` — the host-specific certificate reached only devices whose data had been wiped. Both endpoints now increment the host's `version` (watermark semantics in `PinConfigStore.save` unchanged), record the stored version in the pin history, and report it in the response. Tests: `HostMtlsVersionBumpTest`.
- **`GET /api/v1/enrollment-tokens` reports expiry.** `EnrollmentTokenStore.validate` has always honoured `expires_at`, but the listing did not expose it, so an expired token was indistinguishable from a fresh one. Rows now carry `expiresAt` and a server-computed `expired` flag (an absent or unparseable value means "no expiry", the same rule `validate` applies). Tests: `EnrollmentTokenStoreTest`.
- **`PUT /api/v1/certificate-config` and the per-host force endpoints accept `?configApiId=`.** Same reason the global force endpoints already did: the management server mounts these routes under the fixed `default-tls` scope. Deliberately *not* mirrored on the `GET`, which is in the unauthenticated client allowlist — a scope parameter there would let a device on one Config API port read another scope's pins.

### Demo server — Dashboard

- **Host add / edit / delete write the Config API that is actually selected.** `loadConfig()` always read `GET /api/v1/certificate-config?signed=false` and `saveFullConfig()` always wrote `PUT /api/v1/certificate-config`, both of which resolve to `default-tls` on the management server. With any other Config API open, "+ → Manual", "Edit pins" and "Delete host" therefore read and rewrote the default scope: hosts landed in the wrong Config API and the default scope's pin list was silently modified. Both now use the selected scope (`GET /api/v1/config/{id}`, which the host detail view already used, and `PUT …?configApiId=`), as does the per-host force-update toggle. The "+" button reloads the target scope's config before opening the form — the manual tab submits the whole pin list, so a stale scope would have copied one Config API's pins into another.
- **The "Client certificates" tab renders its enrollment-token list.** `renderConfigApiDetail` rewrites `#content` with the header and tab bar as soon as the tab function returns, but `loadEnrollmentTokens` resolved `#enrollment-token-list` *before* its fetch — that node was detached by the rewrite, so the fill went nowhere and the list appeared only right after "Generate token" / "Revoke". The container is now resolved after the fetch, which finds the rewritten node. (Awaiting the fill inside `renderMtlsSection` instead would work too, but it holds the rewrite open long enough to wipe text typed into the client-id field in the meantime.)
- **Expired enrollment tokens are labelled "Expired" instead of "Pending".** The status column read only the `used` flag, so a token the server would refuse was listed as available. Uses the new `expired` field; the cell's tooltip shows the expiry instant.
- **Vault file policy is editable from the UI.** `PUT …/vault/{key}/policy` existed with no way to reach it; changing a file's access policy or encryption meant re-uploading the file. The file detail view now has a policy/encryption control.
- **Certificate expiry surfaced in the dashboard.** `GET /api/v1/cert-expiry` and the richer `GET /api/v1/health` were never called by the UI, so approaching expiry was visible only in server logs. The health section now shows a per-host card with days remaining and colour-coded status (ok / warning / expired), plus a near-expiry count tile.
- **Dead dashboard code removed or wired up.** `regenerateCert`, `startConfigApi`, `stopConfigApi` and the per-host `forceUpdate` / `clearForce` were unreachable duplicates of `renewCertAuto`, `createConfigApi`, `toggleConfigApi` and `toggleForce` — deleted, along with the unreferenced `showEditPins`. `createHostFetch` is now an "fetch from URL" tab on the add-host screen, `fetchBootstrapFromUrl` a button in the bootstrap section (for servers behind a TLS terminator), and new global force-update / clear-force buttons sit in the Config API general tab.
- **Enrollment tokens are shown once.** Generating a token now copies it to the clipboard and shows it in a one-time dialog (same flow as vault tokens); the list shows the masked prefix.

### Library — Post-update health gate now rolls back (G08)

- **A config that fails the post-update health check is rolled back instead of being left on disk.** `SSLCertificateUpdater.verifyPinnedConnection` had three branches: healthy → `Ready`, unhealthy → `Failed` *without touching the store*, exception → `configStore.clear()` + `httpClientProvider.reset()`. The third branch was unreachable: `DefaultCertificateConfigApi.healthCheck()` catches every exception and returns `false`, so the documented "on failure clears the config store and resets the client" never happened with the default API. The observable result was worse than a missing rollback: init reported failure while the new config stayed in the encrypted store, and the *next* cold start came up "Ready" on it — the second round returns `AlreadyCurrent`, which never reaches the gate at all. Unhealthy and threw are now the same outcome: the config that was in force before the update is restored to the store **and** to the live HTTP client, or, on a first install with nothing to fall back to, the store is cleared and the client returns to its fail-closed state. Re-saving the previous config also rewinds the persisted `issuedAt`, so the replay guard accepts the server's config again on the next attempt. Offline start-up is unaffected — the gate only runs after a config was actually applied (`UpdateResult.Updated`), never on the "backend unreachable" path that keeps running on the stored config. The KDoc now also states what the check really proves: it is a liveness check of the Config API over its bootstrap client, not a re-verification of the freshly installed target-host pins. Tests: `SSLCertificateUpdaterTest`.

### Library — Turning force-update off reaches the device (D04)

- **A cleared `forceUpdate` flag is now written to the stored config.** Change detection treated a raised flag as a change but not a cleared one, so a config whose only difference was `forceUpdate: true → false` was dropped as `AlreadyCurrent` and never rewritten — the stored copy kept `forceUpdate: true`. That is not cosmetic: `initializeAndUpdate` reads the *stored* flag on every cold start and fails with `ForceUpdateFailedException` when the backend is unreachable, so a device stayed unable to start offline after the operator had switched force off, until some unrelated pin version happened to bump. Clearing the flag deliberately does **not** produce `UpdateResult.Updated` — nothing about the pins changed and callers should not be told a new config was applied — but the flags are written back to disk on the already validated stored config (never an unvalidated remote payload), and the live client is left alone. Both the global and the per-host flag are compared. The in-memory config follows the disk (`HttpClientProvider.replaceConfigInPlace`, no client rebuild), so `isForceUpdate()` reports the cleared flag right away instead of after the next process start. Tests: `SSLCertificateUpdaterTest`.
- **`CertificateConfigStore` persists the per-host `forceUpdate` flag.** The stored entry format gained a trailing field (`hostname|version|hash1,hash2|forceUpdate`); entries written by earlier versions have three fields and load with `false`, which is also the fail-safe value. Without this the per-host half of the comparison above could never see anything but `false`. Tests: `CertificateConfigStoreTest`.

### Library — Vault file diagnostics

- **A blank vault access token is no longer sent as an empty header.** When `accessToken { … }` returned `""` — the normal state of a host app whose token store is still empty — `VaultFileRouter` sent `X-Vault-Token: ` anyway and the server answered "Invalid or revoked token", pointing operators at a revoked token that was never issued. Blank and whitespace-only tokens now omit the header, so the server reports the accurate "X-Vault-Token header required". Both are still HTTP 401; only the reason recorded in the server's distribution history changes. Tests: `VaultFileTokenHeaderTest`.
- **`VaultFileAccessPolicy.API_KEY` warns at build time.** The policy is satisfied with the server's admin `X-API-Key`, which the library deliberately never sends from a device (it would ship inside the APK), so a file declared this way silently fails with 401 on every fetch and the only trace is a `failed` row in the distribution history. `PinVaultConfig.Builder.build()` now logs one warning per such file, and the enum's KDoc says plainly that it is for server-side tooling only. The dashboard's vault upload form carries the same note next to the `api_key` option. Behavior is otherwise unchanged — the library still does not send the admin key.
- **Uncovered Config API ids warn at build time (M-07 follow-up).** The bundled backup rules exclude the stored pin config per file name, and Android's `<exclude>` takes no wildcards, so they can only name ids the library knows. An app registering its own `configApiId` had its `shared_prefs/ssl_cert_config_<id>.xml` included in cloud backup and device transfer, re-opening the pin-downgrade restore the exclusions exist to close. `PinVaultConfig.Builder.build()` now logs one warning per uncovered id, naming the exact `<exclude>` line to add; `configApi(...)`'s KDoc and both rule files carry the same warning. The library's own default id (`default`) was itself missing from the rules and has been added. The rules are otherwise unchanged: collapsing every scope into one preferences file would need a store migration, and the per-scope namespacing is itself what keeps two Config APIs' pins from colliding.

### Demo server — The vault switch actually switches something (C09)

- **`GET /api/v1/vault/{key}` refuses with 403 while the scope's `vault_enabled` is off.** The flag was written and read by two admin endpoints and consulted by nothing else, so "vault enabled" was a dashboard checkbox with no effect — an operator who noticed a file had gone out by mistake had no way to stop distribution short of deleting it. The download route now reads the flag per request (so the toggle takes effect without restarting the listener) and answers 403 for every key, present or absent, so a disabled vault does not reveal which keys it holds. Vault **administration** in that scope is deliberately unaffected — upload, list, policy, delete, tokens and distribution history stay reachable, because inspecting and cleaning up is exactly what follows flipping the switch. The flag is an operator kill switch, not an authentication boundary; per-file `access_policy` remains what guards content.
- **The default Config API has a `config_apis` row.** `default-tls` is mounted directly by `Main.kt` rather than through `POST /api/v1/config-apis/start`, so it never had a registry row, and `PUT /api/v1/config-apis/default-tls/vault-enabled` answered 404 — the switch was unusable on the one scope the sample app talks to. New `ConfigApiRegistry.ensureRegistered` registers it at boot and preserves an existing row's `vault_enabled`.
- **Restarting a Config API no longer re-enables its vault.** `POST /api/v1/config-apis/start` persisted the API with `INSERT OR REPLACE`, which deletes and re-inserts the row and therefore reset `vault_enabled` to its column default (1). It now goes through `ConfigApiRegistry.ensureRegistered`, which updates only port and mode.
- **The dashboard's vault toggle reflects the server's answer.** A rejected `PUT` left the checkbox in the position the operator had clicked, showing "vault disabled" for a vault that was still serving files; the toast did not carry the status code either. The checkbox now reverts on failure and the toast names the HTTP status.
- Tests: `VaultEnabledSwitchTest`. `openapi.yaml` updated — the previous text ("dashboard state only") described the old behavior.

### Known limitations (documented, not changed)

- **A failed enrollment still consumes its token.** `POST /api/v1/client-certs/enroll` generates the certificate and marks the enrollment token used before the response reaches the device; if the device then rejects the P12 (for example a missing `X-P12-SHA256` header) the token is spent and the operator has to issue a new one. Recording consumption only after a device-confirmed install would need a second round trip (a confirm/ack endpoint) and a way to expire never-confirmed certificates — out of scope here; see `SERVER_IMPLEMENTATION_GUIDE.md`.

## 2.0.0 — 2026-04-17

**PinVault 2.0 — Multi-Config-API + Vault Scoping + Per-File Security.**

### Config / DSL

- **Multi-Config-API DSL**. `PinVaultConfig.Builder()` accepts one or more
  `.configApi(id, url) { … }` blocks. Each block has its own bootstrap pins,
  TLS/mTLS pipeline, and endpoint paths. Vault files bind to a specific
  block via `.vaultFile(key) { configApi(id); … }`.
- **Per-file access policies**: `PUBLIC`, `API_KEY`, `TOKEN`, `TOKEN_MTLS`.
  `TOKEN` is the default — admin issues per-(device, file) tokens via
  `POST /api/v1/vault/{key}/tokens`. Replaced or revoked tokens invalidate
  immediately.
- **End-to-end encryption**: `encryption(VaultFileEncryption.END_TO_END)`
  wraps content with the device's Android-Keystore-backed RSA 2048 key
  (StrongBox when available) using RSA-OAEP-SHA256 + AES-256-GCM hybrid.
- **Server-side pin scoping**: `wantPinsFor(...)` + per-device
  `device_host_acl` table. Server returns only pins for hostnames the
  device is authorized to see; unauthorized requests logged.

### Library

- **`VaultFileDecryptor`**: pure JCA decryption of E2E envelopes (no
  Android deps — runs in Robolectric and plain JVM).
- **`DeviceKeyProvider`**: Android Keystore backend + software fallback.
- **`ConfigApiClient` + `VaultFileRouter`**: internal runtime that routes
  each vault fetch to the correct per-block client. Per-Config-API
  `CertificateConfigStore` namespaces pin storage to prevent cross-API
  hostname collisions.
- **`CertificateConfigApi`** gained three new methods with default
  implementations:
  - `fetchScopedConfig(currentVersion, hosts, deviceId)` for pin scoping
  - `downloadVaultFileWithMeta(endpoint, currentVersion, deviceId, accessToken)`
    for policy + encryption support
  - `registerDevicePublicKey(deviceId, publicKeyPem)` for E2E
- **`VaultFileConfig`** gained `configApiId`, `accessPolicy`,
  `accessTokenProvider`, `encryption` fields.

### Demo server

- **Flyway V2 migration**: drops and recreates `vault_files` and
  `vault_distributions` with `config_api_id` scoping. Adds four new tables:
  `vault_file_tokens`, `device_public_keys`, `device_host_acl`,
  `default_host_acl`. Adds `config_apis.vault_enabled` column.
- **New stores**: `VaultFileTokenStore`, `DevicePublicKeyStore`,
  `DeviceHostAclStore`.
- **New services**: `VaultEncryptionService` (RSA-OAEP + AES-GCM hybrid),
  `VaultAccessTokenService` (SHA-256 hashed, constant-time validation).
- **`vaultRoutes(configApiId, …)`**: every route Config-API-scoped.
  Enforces access policy (public / api_key / token / token_mtls) and
  applies end-to-end encryption when configured.
- **`CertificateConfigRoutes`**: accepts `?hosts=` parameter, intersects
  with `device_host_acl`, logs unauthorized host requests.
- **`AdminVaultRoutes`**: `PUT /config-apis/{id}/vault-enabled`,
  per-device + default host ACL CRUD endpoints.

### Web UI

- File list shows access policy badge + encryption indicator.
- Upload dialog has policy/encryption dropdowns; default is `token` + `plain`.
- File detail page includes a **Token Management** card (list + issue token
  modal that shows plaintext once + revoke).
- Config API detail page has a **Vault (V2)** section with vault-enabled
  toggle and a "Cihaz ACL yönet" button opening the ACL manager (default
  ACL editor + per-device ACL editing).

### Demo app

- **New `VaultSecurityDemoActivity`** demonstrating multi-API + 3 files
  across public / token / E2E policies, with a token editor dialog.
- `VaultFileDemoActivity` and `BaseDemoActivity` migrated to the new DSL.

### Security

- Default vault file policy is `token` — unauthenticated fetch is no longer
  the path of least resistance. `public` must be explicitly chosen.
- Token plaintext is generated from `SecureRandom` (32 bytes → URL-safe
  base64), returned once, stored as SHA-256 only, validated with
  `MessageDigest.isEqual` (constant-time).
- `token_mtls` requires both a matching token and an mTLS cert whose CN
  equals `X-Device-Id`. Token leak alone does not grant access.
- Device RSA private key stays in Android Keystore; server never sees it.

### Compatibility

- **Kotlin 1.9 consumer support**. Library is still compiled with Kotlin
  2.1, but `apiVersion` and `languageVersion` are now pinned to `1.9` so
  the emitted metadata is readable by Kotlin 1.9.x compilers.
- **Coroutines downgraded** `kotlinx-coroutines-android` `1.9.0` → `1.8.1`
  (and `kotlinx-coroutines-test` to match). The `1.9.0` artifact ships
  Kotlin 2.0 metadata, which Kotlin 1.9.x consumers cannot read; since
  PinVault's public API exposes `suspend` functions (`init`, `updateNow`,
  `enroll`, `fetchFile`, `syncAllFiles`, …), the coroutines metadata is
  reachable transitively and must also be 1.9-compatible.
- Fixes `Unable to read Kotlin metadata due to unsupported metadata
  version` (and `unsupported metadata kind: null`) on consumer projects
  using Kotlin 1.9.x.

### Tests

- **+38 server tests**: `VaultRoutesAccessPolicyTest` (11),
  `VaultEncryptionServiceTest` (7), `VaultFileTokenStoreTest` (9),
  `DeviceHostAclStoreTest` (9), existing suites migrated to scoped stores.
- **+17 library tests**: `VaultFileDecryptorTest` (6),
  `MultiConfigApiConfigTest` (10 DSL validations), `PinVaultConfigTest`
  updated to V2 DSL.
- Total: 143 library + 109 server = **252 tests, 0 failures**.
