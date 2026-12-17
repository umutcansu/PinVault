# Changelog

## 2.21.0 — 2026-12-18

Needs the 2.21.0 core (on iOS the bridge calls the core's new
`PinVault.shared.deviceId()`). `deviceId()` now answers the id the library sends
to the server, on iOS the one it keeps for the life of the install. Bridge
change: through React Native's own networking (`fetch`, XHR, axios, `WebSocket`)
an iOS `WebSocket` may not set `Host`, `PinVault-Token` or `PinVault-Proof`, and on
both platforms a method or header name that is not an HTTP token, or a header
value with a control character other than a tab, fails the request before it is
sent. From the core: approval and enrollment rules on the reference server. See the core's
MIGRATION.md.

## 2.20.0 — 2026-12-14

Needs the 2.20.0 core. No bridge API change. A `clientCertRenewal` event can
now carry the status `DEVICE_ID_NOT_BOUND`: the server does not bind this
device's id to its certificate (`403 device_identity_mismatch`), so vault files
and key registration are refused; nothing was deleted, an administrator
settles it. From the core: iOS keeps its device id for the life of the
install. See the core's MIGRATION.md.

## 2.19.0 — 2026-12-14

Needs the 2.19.0 core. Bridge change: in React Native, a request through the
global fetch / XHR that sets a `Host`, `PinVault-Token` or `PinVault-Proof`
header is refused, as `PinVault.fetch` already did. From the core: every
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

Needs the 2.17.0 core. Android: React Native's WebSocket client gets the
core's `wss://` config check (an expired config or a reset refuses the
upgrade). `attestationStatus` before start resolves with a FAILED status on
Android too (it rejected); `cancelPeriodicUpdates` works while not started.
`maxRetryCount` (0–10 accepted) now reaches the Config API blocks; 0 means one
attempt. See the core's MIGRATION.md for the start / reset behaviour changes.

## 2.16.0 — 2026-12-05

Needs the 2.16.0 core. iOS minimum lowered from 16 to 15.1, React Native's
own minimum (the PinVault core now supports iOS 14). The Expo plugin raises a
lower deployment target to 15.1 instead of 16.0. On iOS a clock set back no
longer stalls the periodic update (fixed in the core).

## 2.15.1 — 2026-12-04

Needs the 2.15.1 core. iOS: the periodic update (`schedulePeriodicUpdates`)
runs once per interval while the app is open and at once when the app comes
to the front with one overdue; until now a device updated at start and then
only when iOS ran the background task. Nothing to change in the app.

## 2.15.0 — 2026-12-04

Needs the 2.15.0 core. What to change: MIGRATION.md, "Upgrading from 2.14.0
to 2.15.0".

- A block's `clientCertLabel` in the JS config is held to the label rule in
  every build (1–128 printable ASCII, not starting with `host_`: host
  certificates are stored as `host_<hostname>` in the same store); `start` is
  refused with `E_INVALID_CONFIG` naming the key. The core refuses such a block
  at start too.
- `clientCertEndpoint` in the native security file must not end with `/`.
- iOS: `PinVaultAcceptFileRelaxations`, `PinVaultAllowNoNativeSecurityFile` and `PinVaultPinReactNativeNetworking` are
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
  what JS sends.
- **Breaking: `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
  `vaultReportEndpoint` and `clientCertLabel` come from the native file.** The
  effective value is the file's, else the library default; JS may repeat it,
  any other value is refused. A value the file gives is fixed in every build;
  where the file is silent only a release build refuses another JS value. A
  custom `clientCertLabel` must be COPIED into the file's block, never just
  deleted from JS: without it the block moves to the `default` label and an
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
- **Expo config plugin: `acceptFileRelaxations: ["<blockId>:<relaxation>", …]`**
  writes the meta-data and the Info.plist key. Without the option the plugin
  writes a `tools:node="remove"` line, so a dependency's manifest cannot bring
  an acknowledgement the app never wrote. At prebuild an entry that matches
  nothing in `nativeSecurityFile` (or the option without `nativeSecurityFile`)
  stops prebuild; a relaxation without an entry is a warning.
- Limits: an endpoint with a query string (`pins?tenant=acme`) cannot be
  written in the file; `enrollForResult(token, <another block's label>)` still
  goes through the default block's enrollment endpoint and CA pins.
- A file with any of the five new keys is refused by 2.13.0 and older.

## 2.13.0 — 2026-12-03

Security review 2026-12-02. Needs the 2.13.0 core (`BridgeSecurityFile`).

- **The default Config API is the native file's first block, not the first one
  JS sends.** Blocks are registered in the file's order, so a changed bundle can
  no longer make another block's signed config (and, with
  `require.managedTrustRoots`, its trust roots) judge the app's requests by
  reordering `configApis`.
- **A fixed value is the file's own value.** In a release build the signing keys,
  the block id and the vault file keys handed to the library are the file's
  strings, never JS's copy; comparisons are exact on bytes. On iOS a key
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
- **Breaking: JS input is strict JSON and ASCII**, whatever the platform's JSON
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

No React Native changes. Follows the 2.12.1 core, whose only change is on the
server (CVE-2026-114938 mitigation).

## 2.12.0 — 2026-11-18

Security review 2026-11-17. Needs the 2.12.0 core.

- **Breaking (iOS release builds): plain `http://` and `ws://` through React
  Native's own networking are refused**, as on Android since 2.11.0: every
  host, before and after `start()`. `fetch` fails with `UnknownServiceException`
  ("CLEARTEXT communication not enabled for client"); a `ws://` socket fails
  (`onerror`) before it connects. The way out is the Info.plist switch
  `PinVaultPinReactNativeNetworking = NO`. Debug builds are unchanged.
- **Breaking (release builds with a native security file declaring more than
  one Config API): a vault entry without `configApi` takes a JS `configApi`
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
  the library's default (the block's signing keys, `PLAIN`, `NONE`) and a JS
  value for it fails `start` (`E_INVALID_CONFIG`: "does not give … a release
  build takes it only from there"). **Migrate:** copy the three values JS
  passes for each vault file into that file's entry in
  `pinvault_security.json`; JS may keep repeating them. Debug builds and
  builds without a native file are unchanged.
- **Breaking (release builds whose native file says
  `require.managedTrustRoots: true`): `wantPinsFor` comes only from the file's
  block.** Narrowing the list in the bundle took a pinned host's pins out of
  the signed config, and that host was then accepted through the managed roots.
  New native block key `wantPinsFor`; without it the block asks for every
  host's pins and a JS list is refused. **Migrate:** move the list into the
  block in `pinvault_security.json`. Without managed trust roots nothing
  changes, except that a `wantPinsFor` the file does give is fixed.
- **Breaking (release builds with a native security file): every Config API
  the file declares must be in the JS config.** The rules judged only the
  blocks the config sent, so a bundle could leave a declared block out: its
  pins, attestation and token rules were gone, and with
  `require.managedTrustRoots` its hosts were accepted through the roots
  instead. `start` now fails (`E_INVALID_CONFIG`) naming the missing ids.
  **Migrate:** send every declared block, or mark a block the app starts
  without (one added only after enrollment) `"optional": true` in
  `pinvault_security.json` — new native block key, ignored for this rule where
  the file turns managed trust roots on. Vault files are not affected.
- **Breaking (Android release builds): React Native's own networking sends
  over TLS only.** `fetch`, `XMLHttpRequest`, `<Image>` and `WebSocket`
  refuse `http://` / `ws://`; a debug build still reaches Metro. A WebSocket
  handshake redirected to another origin is not followed. These clients
  copied the pinned socket factory but not the library's other guards; they
  now go through the core's own hook (`BridgeNetworking`), so the bridge
  needs the 2.11.0 core.
- **Breaking (every build): `..` in a block's endpoints is refused** —
  `configEndpoint`, `healthEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`
  and `vaultReportEndpoint`, written plainly or as `%2e%2e`, in JS and in
  the native file. Only a vault file's `endpoint` was held to this; the others
  could climb out of the path of the block's `url` (same host, another path).
- A native `vaultFiles` entry may give `configApi`, `endpoint` and
  `accessPolicy`: they are then fixed (JS repeats them; a different value is
  refused). An entry without them leaves them to JS as before.
- Docs: the README names the request headers `fetch` refuses and what a
  redirect to another host or port keeps (`Authorization` is dropped; a 307 /
  308 with a body is not followed), says that a `fetchAttestationToken` token
  is a bearer credential without `proofOfPossession`, marks which quick-start
  fields a release build takes only from the native file, lists
  `require.requirePinnedReactNativeNetworking` and
  `ios.requireUnlockedDeviceAllowFallback`, and links MIGRATION.md in the
  repository (it is not part of the npm package). `requirePinnedReactNativeNetworking`
  in `types.ts` said "Default false"; it is on by default in release builds.
## 2.10.0 — 2026-11-12

- **Breaking (release builds with a native security file):** a block's
  `healthEndpoint`, vault files (also without a `vaultFiles` section; new
  `wipeWhenStale`), the expired-config grace (0 unless the file gives one),
  `maxClientCertLifetimeDays` above 825, `managedTrustRoots` and the
  unlocked-device fallback come from the native file. Every key the bridge
  reads is classified (`ConfigFieldPolicy`). See MIGRATION.md "2.9.x to 2.10.0".
- React Native: `android.pinGlobalNetworking: false` and
  `requirePinnedReactNativeNetworking: false` are refused in a release build
  unless the file says `require.allowUnpinnedReactNativeNetworking: true`.
- Android: a redirect to another origin no longer carries the app's headers or
  a 307 body (global networking included).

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
  resets the replay watermarks; a value JS could add and drop again reset
  them at will. A value the file does not declare is refused
  (`E_INVALID_CONFIG`) unless it is the default (1, no recovery keys). Copy
  what JS passes into `pinvault_security.json`. Debug builds are unchanged.
- **An endpoint that is absolute in another spelling is refused**: whitespace
  around the value (`" //host/x"`), a backslash anywhere and a bare `scheme:`
  prefix, on Android and iOS.
- **A vault file's `endpoint` follows that rule too** and may not contain a
  `..` path segment (plain or `%2e`); it was checked for `://` and a leading
  slash only.
- **Breaking — release builds take `serverScope` and `clientCaPins` only from
  the native security file.** `serverScope` names the library's config store;
  a value JS could set where the file named none moved the store to a new
  namespace without replay watermarks. A value the file does not declare is
  refused (`E_INVALID_CONFIG`). Copy what JS passes into
  `pinvault_security.json`. Debug builds are unchanged.
- **`PinVault.fetch`: a redirect to another host or port takes only `Accept`,
  `Accept-Language` and `User-Agent` along, and never a body** (a 307/308 that
  would repeat one is returned as the answer). On Android the plugin now
  follows redirects itself (OkHttp kept every header but `Authorization`); on
  iOS the library does.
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
- Depends on PinVault 2.9.0 (Swift package tag `v2.9.0`).

## 2.8.2 — 2026-10-21

### Changed

- No change to the bridge. Released alongside PinVault 2.8.2, whose
  reference server and dashboard say whose key the backup pin of a host
  added from a URL trusts (the issuing CA's) and take an optional second
  pin of the site instead. Depends on PinVault 2.8.2 (Swift package tag `v2.8.2`).

## 2.8.1 — 2026-10-15

### Changed

- **iOS: a pinned session notices when its trust check was skipped.** The
  generic certificate-validation killers answer URLSession's server-trust
  challenge before the library's delegate; such a connection is now refused
  (`fetch` rejects with an SSL handshake error), a `wss://` socket cancelled,
  and the host reported as `hooking_framework` evidence `tls-unverified:<host>`.
  Depends on PinVault 2.8.1 (Swift package tag `v2.8.1`).

## 2.8.0 — 2026-10-15

### Changed

- **Release builds take a block's addresses only from the native security
  file**: a declared block names its `url` there, and `enrollmentUrl` /
  `renewalUrl` from JS are refused where the file names none (the device's
  identity goes to all three, its token to `url`). iOS `ios.resolve` follows the
  same rule (top-level `"ios": {"resolve": {…}}` in the file; fixed wherever the
  file gives it). Add them to `pinvault_security.json` if a release build now
  refuses to start.
- `PinVault.fetch` refuses `Host`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` and
  `Content-Length` from JS: the HTTP client sets them.

## 2.7.0 — 2026-10-15

### Changed

- **Release builds take `tokenHosts` only from the native security file**,
  as they already did `clientCertHosts`: where the file has the block but
  names no `tokenHosts`, a `tokenHosts` from JS is refused
  (`E_INVALID_CONFIG`, "declare tokenHosts for Config API … there"). The
  library's default sends `PinVault-Token` to the block's own Config API only,
  so a `tokenHosts` from JS would add hosts that receive the device's token.
  Debug builds and files that name the hosts are unchanged. Move your
  `tokenHosts` into `pinvault_security.json` (Android: `assets`, iOS: the
  bundle) if a release build now refuses to start.

## 2.6.1 — 2026-10-15

### Fixed

- **iOS: without `tokenHosts`, only the block's own Config API carries
  `PinVault-Token`** (as Android has since 2.4.1). A block without
  `tokenHosts` sent the token (and `PinVault-Proof`) to every host pinned by
  its live config, so a pinned CDN or analytics host received it. Name your
  API hosts in `tokenHosts` if they need the token.

### Changed

- Depends on PinVault 2.6.1 (Maven Central, Swift package tag `v2.6.1`).

## 2.6.0 — 2026-10-14

### Fixed

- **iOS WebSockets carry the attestation token.** A `wss` socket to a token
  host of an attesting block now sends `PinVault-Token` (and
  `PinVault-Proof` with `proofOfPossession()`) in its upgrade request when a
  token is held, as Android does; without one it goes without and an
  attestation starts, so a reconnect has it.
- **`fetch` refuses `PinVault-Token` / `PinVault-Proof` headers:** only the
  library sets them, for its token hosts. On iOS a WebSocket drops such
  headers given by the app (the library's own go in their place).
- **Docs and types:** `expectedSignerSha256` is Android only; iOS uses
  `ios.expectedBundleIds` / `ios.expectedTeamIds`.

### Changed

- Depends on PinVault 2.6.0 (Maven Central, Swift package tag `v2.6.0`).

## 2.5.0 — 2026-10-12

### Fixed

- **Expo: apps with their own Android backup rules build again, with
  PinVault's excludes kept.** An app or plugin (`expo-secure-store`) that sets
  `fullBackupContent` / `dataExtractionRules` failed the manifest merge
  against the library's rules. At the end of prebuild the plugin now copies
  those rules to `res/xml/pinvault_merged_<name>.xml` with PinVault's excludes
  added (only where the app's includes reach) and points the manifest at the
  copy with `tools:replace`; rules it cannot find stop prebuild. Built with
  Expo SDK 54 + `expo-secure-store`, Android release.

### Changed

- Depends on PinVault 2.5.0 (Maven Central, Swift package tag `v2.5.0`).

## 2.4.2 — 2026-10-10

### Added

- **Expo config plugin** (`app.plugin.js`): at `expo prebuild` it sets the
  iOS deployment target to 16.0, writes the Info.plist keys
  (`faceIDPermission`, `backgroundUpdates`), adds
  `PinVaultBridge.registerBackgroundTask()` to a Swift `AppDelegate`, copies
  the native security file into Android's assets and the iOS app bundle
  (`nativeSecurityFile`), and writes the two native opt-outs only when asked
  (`allowNoNativeSecurityFile`, `pinReactNativeNetworking: false`). Built and
  run with Expo SDK 54 (React Native 0.81), Android and iOS release builds.

### Changed

- **Native libraries 2.4.2:** release builds refuse `allowUnsigned()` /
  `allowUnpinnedConfigApi()` unless the block also calls
  `allowRelaxationsInRelease()`. The bridge calls it only where the native
  security file itself allows the relaxation (`allowUnsigned` /
  `allowUnpinned`), so the native file stays the only place that decides;
  JS cannot turn it on.

## 2.4.1 — 2026-10-10

### Security

- **React Native's WebSocket is pinned on iOS.** `wss://` went through
  SocketRocket on CFStream with the platform's CA check only, so a socket.io /
  graphql-ws connection could be intercepted by anyone holding a certificate
  the device trusts (a corporate proxy, a user-installed root), and `start`
  still reported RN's networking as pinned. Every SocketRocket socket to a
  `wss` / `https` URL now gets a security policy that asks PinVault (the
  library's new `evaluateServerTrust(_:host:port:)`) before the upgrade
  request is written; subprotocols are kept. `requirePinnedReactNativeNetworking`
  covers it (`E_NETWORKING_NOT_PINNED` when the hook is not in place), and
  Info.plist `PinVaultPinReactNativeNetworking` = NO turns it off with the
  https handler. A WebSocket to a host that requires a client certificate is
  not supported on iOS yet (the handshake fails).
- **Android: every WebSocket goes through PinVault's hook of its own.** RN's
  `WebSocketModule` has a separate `setCustomClientBuilder`; up to 0.81 it
  builds each socket's client from a bare `OkHttpClient.Builder()`, outside
  `OkHttpClientProvider`, so there the socket kept the system's trust while
  `start` reported RN's networking as pinned. The plugin now installs that hook
  too and checks it with the other two (`HookStatus.webSocketBuilderIsPinVault`),
  so a library replacing it is also caught on 0.87.

- **A release build needs the anchors in the native security file:** a declared
  block must carry `bootstrapPins` (or `allowUnpinnedConfigApi`) and
  `signaturePublicKeys` (or `allowUnsigned`). A file with a bare
  `{"id": …}` satisfied the release rule while the bundle supplied the pins
  and keys; it now rejects `start` with `E_INVALID_CONFIG` naming the field.
- **`clientCertHosts` from JS only where the file names them** (release
  builds): an OTA bundle could otherwise present the device's mTLS identity
  to another pinned host. `tokenHosts` from JS is still taken: it only
  narrows the library's default.

### Changed

- **React Native 0.81+** (was 0.87+): built and run on 0.81.6 and 0.87.1,
  Android and iOS (start with `requirePinnedReactNativeNetworking`, RN `fetch`
  and `WebSocket` to a pinned and an unpinned host).

## 2.4.0 — 2026-10-09

### Breaking

- **Release builds need the native security file** when the config has Config
  APIs or static pins (Android manifest meta-data
  `io.github.umutcansu.pinvault.ALLOW_NO_NATIVE_SECURITY_FILE` / iOS Info.plist
  `PinVaultAllowNoNativeSecurityFile` = YES opts out).
- **`requirePinnedReactNativeNetworking` is on by default in release builds.**
- **`expiredConfigGrace` is at most 7 days in release builds.**
- **Vault file keys** must match `[A-Za-z0-9._-]{1,64}` (not only dots).

### Security

- The native security file may also fix a block's `url`, `tokenHosts`,
  `clientCertHosts` and `attestation`, carry a `require` section (protections
  JS cannot switch off) and `vaultFiles` (signature key, encryption, lock).
- `start` answers `nativeSecurityApplied`.
- `proofOfPossession` on a Config API (JS or the native security file, where
  it cannot be switched off): the native clients add a `PinVault-Proof` signed
  by the device key to every request that carries the token (ATTESTATION.md §5.1).
- Android: React Native's long-lived clients (WebSocket, images) run the
  current start's network interceptors (the per-request pin check) and their
  pooled connections are closed on every start and reset; a hook installed only
  by `start()` is reported as not pinned; a hook replaced after start refuses
  https while `requirePinnedReactNativeNetworking` is on.
- The JS guard of a start the native side refuses is put back.
- `LOAD_FILE` is a guarded operation (`loadFile`).

## 2.3.2 — 2026-10-08 — first release

First published version (2.3.1 was never published). Needs PinVault 2.3.2 on both platforms.

### MASVS audit fixes

- **Native security file** (`pinvault_security.json`: Android assets, iOS app
  bundle): bootstrap pins, signing / recovery keys, `requiredSignatures`,
  `serverScope`, `clientCaPins` and the three relaxations declared outside the
  JS bundle. With it, JS may only repeat them (a different value, an undeclared
  Config API or undeclared `staticPins` → `E_INVALID_CONFIG`); without it,
  release builds refuse `allowUnsigned`, `allowUnpinnedConfigApi` and
  `allowServerGeneratedKey` from JS.
- **Android networking hook installed automatically** by a content provider
  before `Application.onCreate` (`PinVaultNetworking.install` stays as the
  alternative). `start` and every `fetch` detect a replaced OkHttp factory /
  custom client builder (`PinVaultNetworking.status()`) and warn;
  `requirePinnedReactNativeNetworking: true` fails `start` with
  `E_NETWORKING_NOT_PINNED`. RN's fetch / XHR get no disk cache and no cookie
  jar by default (`android.keepReactNativeHttpCache` / `keepReactNativeCookies`),
  no `https` → `http` redirects; Fresco's image client is covered too.
  `android.pinGlobalNetworking: false` is refused while the hooks are installed
  (opt out natively). Consumer R8 rules for the release build of a React Native
  0.87 app (Error Prone annotations, WorkManager's Room database).
- **iOS: React Native's own fetch / XHR / `<Image>` pinned** by
  `RNPinVaultURLRequestHandler` (an `RCTURLRequestHandler`, priority over
  `RCTHTTPRequestHandler` for https) on `PinVault.shared.session()`: fail closed
  before `start`, bounded answers (`ios.reactNativeMaxResponseBytes`), no
  `https` → `http` redirects, cancellation. Opt out with the Info.plist key
  `PinVaultPinReactNativeNetworking` = NO. WebSocket stays unpinned on iOS
  (README).
- iOS `fetch` enforces `maxResponseBytes` while reading (needs the library's new
  `PinnedSession.data(for:maxResponseBytes:)`).
- Deep nesting refused before the JSON parsers recurse (JS, Kotlin, Swift);
  Android's `StackOverflowError` can no longer escape.
- A refused second `start` keeps the running `environmentGuard`; the iOS guard
  asks JS before the library call, so no thread waits for JS.
- README: token handling described as it is (JS values until garbage
  collection; native memory only on the plugin's side).

### Initial bridge

First release of the React Native plugin, aligned with PinVault 2.3.1
(Android `io.github.umutcansu:pinvault:2.3.1`, iOS Swift package `v2.3.1`).

- TurboModule (New Architecture, React Native 0.87+): `start`, pinned `fetch`,
  enrollment, vault files, attestation and connection events, with the native
  names and result shapes.
- Strict native config parsing (unknown keys, wrong types and oversized input are
  refused), tokens in native memory only, redacted messages.
- `environmentGuard` as an async JS callback with a native deadline (fail closed).
- Android: React Native's own `fetch` / `XMLHttpRequest` / `WebSocket` pinned with
  `PinVault.applyTo` (`PinVaultNetworking`). iOS: not pinned, warned at `start`.
