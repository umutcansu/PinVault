# Changelog

## 2.21.0 — 2026-12-18

Needs the 2.21.0 core (on iOS the bridge calls the core's new
`PinVault.shared.deviceId()`). `deviceId()` now answers the id the library sends
to the server, on iOS the one it keeps for the life of the install. No other
bridge API change. From the core: approval and enrollment rules on the reference server. See the core's
MIGRATION.md.

## 2.20.0 — 2026-12-14

Needs the 2.20.0 core. No bridge API change. A `ClientCertRenewalEvent` can
now carry the status `DEVICE_ID_NOT_BOUND`: the server does not bind this
device's id to its certificate (`403 device_identity_mismatch`), so vault files
and key registration are refused; nothing was deleted, an administrator
settles it. From the core: iOS keeps its device id for the life of the
install. See the core's MIGRATION.md.

## 2.19.0 — 2026-12-14

Needs the 2.19.0 core. No bridge API change. From the core: every
signed JSON is read by one rule (a payload naming a member twice, a quoted
number or a `configApiId` that is not a string is refused); a signing-key set
may not jump more than 1,000,000 versions; a stored vault copy keeps one
signature per key; only the library's own token reaches a token host. See the
core's MIGRATION.md.

## 2.18.0 — 2026-12-11

Needs the 2.18.0 core. No bridge API change. From the core: one rule reads
signing keys (EC P-256, P-384 or P-521, the curve named, the point
uncompressed) — a key in another form compiled into the app no longer counts,
and a block that then has fewer usable keys than `requiredSignatures` fails at
start, as does one asking for more than 16 signatures; a P-384 / P-521 key's
own digest verifies; a signing-key set with a key kind the core does not know
skips that key; vault files keep their signatures across a signing-key
rotation. See the core's MIGRATION.md.

## 2.17.1 — 2026-12-09

Needs the 2.17.1 core (the same libraries as 2.17.0, which reached Maven
Central only). The first release of the 2.17 changes on this channel: see
2.17.0 below.

## 2.17.0 — 2026-12-09

Needs the 2.17.0 core. `attestationStatus` before start returns a FAILED
status on Android too (it threw); `cancelPeriodicUpdates` works while not
started. `maxRetryCount` (0–10 accepted) now reaches the Config API blocks; 0
means one attempt. See the core's MIGRATION.md for the start / reset
behaviour changes.

## 2.16.0 — 2026-12-05

Needs the 2.16.0 core. iOS minimum lowered from 16 to 15, Flutter's own
minimum (the PinVault core now supports iOS 14). On iOS a clock set back no
longer stalls the periodic update (fixed in the core).

## 2.15.1 — 2026-12-04

Needs the 2.15.1 core. iOS: the periodic update (`schedulePeriodicUpdates`)
runs once per interval while the app is open and at once when the app comes
to the front with one overdue; until now a device updated at start and then
only when iOS ran the background task. Nothing to change in the app.

## 2.15.0 — 2026-12-04

Needs the 2.15.0 core. What to change: MIGRATION.md, "Upgrading from 2.14.0
to 2.15.0".

- A block's `clientCertLabel` in the Dart config is held to the label rule in
  every build (1–128 printable ASCII, not starting with `host_`: host
  certificates are stored as `host_<hostname>` in the same store); `start` is
  refused with `E_INVALID_CONFIG` naming the key. The core refuses such a block
  at start too.
- `clientCertEndpoint` in the native security file must not end with `/`.
- iOS: `PinVaultAcceptFileRelaxations`, `PinVaultAllowNoNativeSecurityFile` are
  read from the unlocalized Info.plist (`infoDictionary`), so an
  `InfoPlist.strings` value can no longer make the verdict depend on the
  device's language.

## 2.14.0 — 2026-12-03

Needs the 2.14.0 core. **Breaking for release builds that ship a native
security file**; debug builds and apps without the file are not affected. What
to change: MIGRATION.md, "Upgrading from 2.13.0 to 2.14.0".

- **Breaking: a relaxation the native file states needs a native
  acknowledgement.** A block's `allowUnsigned`, `allowUnpinnedConfigApi` or
  `allowServerGeneratedKey` in the file used to start a release build without
  any word from the app, so a development file shipped by mistake went
  unnoticed. Name each one natively: Android application meta-data
  `io.github.umutcansu.pinvault.ACCEPT_FILE_RELAXATIONS`, iOS Info.plist
  `PinVaultAcceptFileRelaxations` (an array of strings, or one string), entries
  `<blockId>:<relaxation>` separated by commas and/or whitespace. Every
  relaxation of every block the file declares needs its entry (optional blocks
  too); an entry that matches nothing, or an acknowledgement without a file, is
  refused. A release start is refused with `E_INVALID_CONFIG` and the exact line
  to add (also in the native log); a debug build starts and logs one line,
  `PinVault: a release build of this app would refuse to start: …`. The start
  log line also lists the acknowledged entries. The verdict never depends on
  what Dart sends.
- **Breaking: `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
  `vaultReportEndpoint` and `clientCertLabel` come from the native file.** The
  effective value is the file's, else the library default; Dart may repeat it,
  any other value is refused. A value the file gives is fixed in every build;
  where the file is silent only a release build refuses another Dart value. A
  custom `clientCertLabel` must be COPIED into the file's block, never just
  deleted from Dart: without it the block moves to the `default` label and an
  enrolled device looks unenrolled. `healthEndpoint` follows the same shape (an
  explicit `health` is now accepted).
- **Breaking: a vault entry of the native file must give `endpoint`** in a
  release build.
- **Breaking: the `label` argument** of `enrollForResult`, `isEnrolled`,
  `isEnrollmentPending`, `enrollmentVerificationCode`, `enrolledClientCN`,
  `enrolledClientNotAfter`, `unenroll` and `identityKeySecurityLevel` is 1–128
  printable ASCII and does not start with `host_`, in every build; in a release
  build with a native file it is absent or the label of a block the file
  declares. Refused → `E_INVALID_ARGUMENT`.
- Limits: an endpoint with a query string (`pins?tenant=acme`) cannot be
  written in the file; `enrollForResult(token, <another block's label>)` still
  goes through the default block's enrollment endpoint and CA pins.
- A file with any of the five new keys is refused by 2.13.0 and older.

## 2.13.0 — 2026-12-03

Security review 2026-12-02. Needs the 2.13.0 core (`BridgeSecurityFile`).

- **The default Config API is the native file's first block, not the first one
  Dart sends.** Blocks are registered in the file's order, so a changed bundle can
  no longer make another block's signed config (and, with
  `require.managedTrustRoots`, its trust roots) judge the app's requests by
  reordering `configApis`.
- **A fixed value is the file's own value.** In a release build the signing keys,
  the block id and the vault file keys handed to the library are the file's
  strings, never Dart's copy; comparisons are exact on bytes. On iOS a key
  spelled with a look-alike character (U+212A for `K`) used to compare equal,
  reach the library, change its trust-anchor fingerprint and reset the replay
  watermarks.
- **Breaking: the native security file is judged by the library first**, in debug
  builds too: strict JSON (a repeated key, a comment, a trailing comma or content
  was read differently by Android's and iOS's JSON libraries), printable ASCII
  only, `https://host[:port][/path]` for `url` / `enrollmentUrl` / `renewalUrl`
  (no user info, query, fragment, backslash or percent escape), host rules for
  `requireCaTrust` / `wantPinsFor` / `ios.resolve`, no empty `clientCertHosts` /
  `requireCaTrust` / `wantPinsFor`, pin format and host rules for bootstrap and
  static pins, `maxClientCertLifetimeDays` at most 825, `staticPins` and
  `configApis` not in one file. The error names the file and the JSON path.
- **Breaking: Dart input is strict JSON and ASCII**, whatever the platform's JSON
  library tolerates. Only the device alias, the unlock prompt's texts and a fetch
  request's body may hold other characters; a `PinVault.fetch` URL with one must
  be percent-encoded by the app. Object keys are at most 128 characters.
- iOS: a release build is one where the bridge OR the library was compiled
  without `DEBUG`; the file is read from the top of the app bundle only (not a
  `.lproj` copy). Each start logs the file's SHA-256.
- Not changed: a relaxation the native file states (`allowUnsigned`,
  `allowUnpinnedConfigApi`) still needs no further acknowledgement in a release
  build, unlike a native app started from the same file.

## 2.12.1 — 2026-11-18

No Flutter changes. Follows the 2.12.1 core, whose only change is on the
server (CVE-2026-114938 mitigation).

## 2.12.0 — 2026-11-18

Security review 2026-11-17. Needs the 2.12.0 core.

- **Breaking (release builds with a native security file declaring more than
  one Config API): a vault entry without `configApi` takes a Dart `configApi`
  only if it is `default`.** A file without its own `signaturePublicKey` is
  checked with the signing keys of the block `configApi` names; name the block
  in the entry.

## 2.11.0 — 2026-11-15

Security review 2026-11-14.

- **Breaking (release builds with a native security file): a vault file's
  `signaturePublicKey`, `encryption` and `userAuth` come only from its
  `vaultFiles` entry.** An entry that left one out (a bare `{ "key": … }`)
  handed it to the bundle: an edited bundle could verify the file with its own
  key, as `PLAIN`, without the screen lock. A field the entry leaves out is now
  the library's default (the block's signing keys, `PLAIN`, `NONE`) and a Dart
  value for it fails `start` (`E_INVALID_CONFIG`: "does not give … a release
  build takes it only from there"). **Migrate:** copy the three values Dart
  passes for each vault file into that file's entry in
  `pinvault_security.json`; Dart may keep repeating them. Debug builds and
  builds without a native file are unchanged.
- **Breaking (release builds whose native file says
  `require.managedTrustRoots: true`): `wantPinsFor` comes only from the file's
  block.** Narrowing the list in the bundle took a pinned host's pins out of
  the signed config, and that host was then accepted through the managed roots.
  New native block key `wantPinsFor`; without it the block asks for every
  host's pins and a Dart list is refused. **Migrate:** move the list into the
  block in `pinvault_security.json`. Without managed trust roots nothing
  changes, except that a `wantPinsFor` the file does give is fixed.
- **Breaking (release builds with a native security file): every Config API
  the file declares must be in the Dart config.** The rules judged only the
  blocks the config sent, so a bundle could leave a declared block out: its
  pins, attestation and token rules were gone, and with
  `require.managedTrustRoots` its hosts were accepted through the roots
  instead. `start` now fails (`E_INVALID_CONFIG`) naming the missing ids.
  **Migrate:** send every declared block, or mark a block the app starts
  without (one added only after enrollment) `"optional": true` in
  `pinvault_security.json` — new native block key, ignored for this rule where
  the file turns managed trust roots on. Vault files are not affected.
- **Breaking (every build): `..` in a block's endpoints is refused** —
  `configEndpoint`, `healthEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`
  and `vaultReportEndpoint`, written plainly or as `%2e%2e`, in Dart and in
  the native file. Only a vault file's `endpoint` was held to this; the others
  could climb out of the path of the block's `url` (same host, another path).
- A native `vaultFiles` entry may give `configApi`, `endpoint` and
  `accessPolicy`: they are then fixed (Dart repeats them; a different value is
  refused). An entry without them leaves them to Dart as before.
- Docs: the README names the request headers `fetch` refuses and what a
  redirect to another host or port keeps (`Authorization` is dropped; a 307 /
  308 with a body is not followed), says that a `fetchAttestationToken` token
  is a bearer credential without `proofOfPossession`, describes the `android` /
  `ios` sections, and links MIGRATION.md in the repository (it is not part of
  the pub package).
## 2.10.0 — 2026-11-12

- **Breaking (release builds with a native security file):** a block's
  `healthEndpoint`, vault files (also without a `vaultFiles` section; new
  `wipeWhenStale`), the expired-config grace (0 unless the file gives one),
  `maxClientCertLifetimeDays` above 825, `managedTrustRoots` and the
  unlocked-device fallback come from the native file. Every key the bridge
  reads is classified (`ConfigFieldPolicy`). See MIGRATION.md "2.9.x to 2.10.0".

## 2.9.1 — 2026-11-11

The native libraries at 2.9.1:

- A vault file the device could not store (full disk, a failing
  Keystore/Keychain) no longer costs it the copy it had: the fetch fails
  with the code `storage_failed` and the next fetch tries again.
- Host client certificates load at every start, also offline or when the
  server answers that the config is unchanged; on iOS a host whose mTLS
  flag was turned off stops presenting its old certificate.

## 2.9.0 — 2026-11-10

### Security

- **Release builds take `requiredSignatures`, `recoveryPublicKeys` and
  `requiredRecoverySignatures` only from the native security file.** They are
  part of the library's trust-anchor fingerprint, and a changed fingerprint
  resets the replay watermarks; a value Dart could add and drop again reset
  them at will. A value the file does not declare is refused
  (`E_INVALID_CONFIG`) unless it is the default (1, no recovery keys). Copy
  what Dart passes into `pinvault_security.json`. Debug builds are unchanged.
- **An endpoint that is absolute in another spelling is refused**: whitespace
  around the value (`" //host/x"`), a backslash anywhere and a bare `scheme:`
  prefix, on Android and iOS.
- **A vault file's `endpoint` follows that rule too** and may not contain a
  `..` path segment (plain or `%2e`); it was checked for `://` and a leading
  slash only.
- **Breaking — release builds take `serverScope` and `clientCaPins` only from
  the native security file.** `serverScope` names the library's config store;
  a value Dart could set where the file named none moved the store to a new
  namespace without replay watermarks. A value the file does not declare is
  refused (`E_INVALID_CONFIG`). Copy what Dart passes into
  `pinvault_security.json`. Debug builds are unchanged.
- **`PinVault.fetch`: a redirect to another host or port takes only `Accept`,
  `Accept-Language` and `User-Agent` along, and never a body** (a 307/308 that
  would repeat one is returned as the answer). On Android the plugin now
  follows redirects itself (OkHttp kept every header but `Authorization`); on
  iOS the library does.
- **`PinVaultWebSocket.connect` refuses the headers `fetch` refuses** (`Host`,
  `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
  `Transfer-Encoding`, `Upgrade`, `Content-Length`) and `Sec-WebSocket-*`, in
  Dart and natively. On iOS `connect` answers `E_NOT_STARTED` before `start()`
  like every other call, and an engine that detaches closes its sockets.
- **`PinVaultWebSocket.connect(url, protocols: [...])`**: subprotocols are
  asked for with this list (at most 8 tokens of at most 64 characters, none
  twice), no longer with a `Sec-WebSocket-Protocol` header. The protocol the
  server picked is not reported.
- `PinVault.fetch` on iOS: `timeoutMs` is one limit for the whole exchange,
  redirects included, as on Android.
- `ios.requireUnlockedDeviceAllowFallback`: the library's
  `requireUnlockedDevice()` no longer falls back silently on iOS (it fails
  with `UnlockedDeviceKeyRequiredException`); this is the opt-out, the twin of
  `android.requireUnlockedDeviceAllowFallback`.
- Through the library: on iOS, numbers a server sends (attestation intervals,
  a certificate's version field, a vault file's version header) can no longer
  overflow and end the app; a blank vault file `signaturePublicKey` no longer
  turns that file's verification off.
- Depends on PinVault 2.9.0.

## 2.8.2 — 2026-10-21

- No change to the plugin. Released alongside PinVault 2.8.2, whose
  reference server and dashboard say whose key the backup pin of a host
  added from a URL trusts (the issuing CA's) and take an optional second
  pin of the site instead.
- Depends on PinVault 2.8.2.

## 2.8.1 — 2026-10-15

- **iOS: a pinned session notices when its trust check was skipped.** The
  generic certificate-validation killers answer URLSession's server-trust
  challenge before the library's delegate; such a connection is now refused
  (`fetch` throws an SSL handshake error), a `wss://` socket cancelled, and
  the host reported as `hooking_framework` evidence `tls-unverified:<host>`.
- Depends on PinVault 2.8.1.

## 2.8.0 — 2026-10-15

- **Release builds take a block's addresses only from the native security
  file**: a declared block names its `url` there, and `enrollmentUrl` /
  `renewalUrl` from Dart are refused where the file names none (the device's
  identity goes to all three, its token to `url`). iOS `ios.resolve` follows the
  same rule (top-level `"ios": {"resolve": {…}}` in the file; fixed wherever the
  file gives it). Add them to `pinvault_security.json` if a release build now
  refuses to start.
- `PinVault.fetch` refuses `Host`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` and
  `Content-Length` from Dart: the HTTP client sets them.
- Depends on PinVault 2.8.0.

## 2.7.0 — 2026-10-15

- **Release builds take `tokenHosts` only from the native security file**,
  as they already did `clientCertHosts`: where `pinvault_security.json` has
  the block but names no `tokenHosts`, a `tokenHosts` from Dart is refused
  (`E_INVALID_CONFIG`, "declare tokenHosts for Config API … there"). The
  library's default sends `PinVault-Token` to the block's own Config API only,
  so a `tokenHosts` from Dart would add hosts that receive the device's token.
  Debug builds and files that name the hosts are unchanged. Move your
  `tokenHosts` into the file if a release build now refuses to start.
- Depends on PinVault 2.7.0.

## 2.6.1 — 2026-10-15

- **iOS: without `tokenHosts`, only the block's own Config API carries
  `PinVault-Token`** (as Android has since 2.4.1). A block without
  `tokenHosts` sent the token (and `PinVault-Proof`) to every host pinned by
  its live config, so a pinned CDN or analytics host received it. Name your
  API hosts in `tokenHosts` if they need the token. Needs PinVault 2.6.1
  (`Package.swift` / the `PinVault` pod).

## 2.6.0 — 2026-10-14

- **iOS: `PinVaultWebSocket` carries the attestation token.** The upgrade to
  a token host sends `PinVault-Token` (and `PinVault-Proof` with
  `proofOfPossession()`), attesting first when none is held, as on Android.
  Frames sent before the socket is open are queued. Needs PinVault 2.6.0
  (`Package.swift` / the `PinVault` pod).
- **`fetch` and `PinVaultWebSocket.connect` refuse `PinVault-Token` /
  `PinVault-Proof` headers:** only the library sets them, for its token hosts.
- **Docs:** `expectedSignerSha256` is Android only; iOS uses
  `IosSettings.expectedBundleIds` / `expectedTeamIds`.

## 2.5.0 — 2026-10-12

First release of `pinvault_flutter`: a typed Dart bridge over the native
PinVault libraries (Android `io.github.umutcansu:pinvault`, iOS `PinVault`).

- Config, status and periodic updates (`start`, `updateNow`, …), pinned
  requests (`PinVault.fetch`) and pinned `wss://` WebSockets
  (`PinVaultWebSocket`, mTLS included), enrollment, vault files (screen-lock
  files with `unlockFile`), attestation, connection events.
- Native security file (`pinvault_security.json`): in a release build the
  trust anchors come from it, never from the Dart bundle alone; the
  relaxations it allows (`allowUnsigned`, `allowUnpinnedConfigApi`) stay on in
  release builds (`allowRelaxationsInRelease`), Dart cannot turn them on.
- Strict input parsing on both platforms, tokens kept in native memory and
  redacted from every string returned to Dart, an optional `environmentGuard`
  asked before INIT, ENROLL, FETCH_FILE, LOAD_FILE and UNLOCK_FILE.
- iOS: `SwiftPinVaultFlutterPlugin.registerBackgroundTask()` for background
  periodic updates.
- Requires Flutter 3.44 / Dart 3.12 (built-in Kotlin: the plugin does not
  apply the Kotlin Gradle plugin itself), iOS 16, Android API 24, and
  PinVault 2.5.0 on iOS (the pinned WebSocket API).
