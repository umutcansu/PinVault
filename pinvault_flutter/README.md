# pinvault_flutter

Dynamic certificate pinning, mTLS identity, and vault files for Flutter — a thin,
typed bridge over the native [PinVault](https://github.com/umutcansu/PinVault)
libraries (Android `io.github.umutcansu:pinvault`, iOS `PinVault` Swift package).

Pinning, keys, signature checks and vault decryption all stay **native**. This
package only shapes inputs and outputs and runs your app's environment guard.
Nothing here stores anything, and nothing here logs outside development builds.

## Installation

```yaml
dependencies:
  pinvault_flutter: ^2.13.0
```

Flutter 3.44 or later (Dart 3.12), Android API 24, iOS 16.

### Android

`unlockFile` shows a `BiometricPrompt`, which needs a `FragmentActivity`: let
`MainActivity` extend `FlutterFragmentActivity` instead of `FlutterActivity`
(otherwise `unlockFile` fails with `E_NO_ACTIVITY`).

```kotlin
class MainActivity : FlutterFragmentActivity()
```

### iOS

iOS 16 or later. With Flutter's Swift Package Manager support (the default)
the plugin brings PinVault from its git tag. With CocoaPods, add PinVault to
the `Runner` target of the Podfile — it is not on CocoaPods trunk:

```ruby
pod 'PinVault', :git => 'https://github.com/umutcansu/PinVault.git', :tag => 'v2.13.0'
```

For `schedulePeriodicUpdates` to run in the background, list
`io.github.umutcansu.pinvault.refresh` under `BGTaskSchedulerPermittedIdentifiers`,
add `fetch` to `UIBackgroundModes` in `Info.plist`, and register the task in
`AppDelegate` before launch ends:

```swift
import pinvault_flutter

// in application(_:didFinishLaunchingWithOptions:), before `return`:
SwiftPinVaultFlutterPlugin.registerBackgroundTask()
```

Without it the update only runs while the app is in the foreground.

`unlockFile` asks for Face ID / Touch ID or the passcode: add
`NSFaceIDUsageDescription` to `Info.plist`, or the Face ID prompt ends the app.

### Native security file (required for release)

In a **release** build the trust anchors (bootstrap pins, signature keys, …)
must come from a native security file, never from the Dart bundle alone — a
Dart OTA update or an edited bundle must not be able to change them. Ship
`assets/pinvault_security.json` in the app:

- **Android:** `android/app/src/main/assets/pinvault_security.json` (the APK
  signature seals it).
- **iOS:** add it to the `Runner` target's resources (it is read from the app
  bundle as `pinvault_security.json`).

```json
{
  "configApis": [{
    "id": "default-tls",
    "url": "https://config.example.com/",
    "bootstrapPins": [{ "hostname": "api.example.com", "sha256": ["…", "…"] }],
    "signaturePublicKeys": ["…", "…"], "requiredSignatures": 2,
    "recoveryPublicKeys": ["…"], "requiredRecoverySignatures": 1,
    "serverScope": "default-tls", "clientCaPins": ["…"],
    "attestation": true, "proofOfPossession": true,
    "tokenHosts": ["api.example.com"], "clientCertHosts": ["api.example.com:443"],
    "healthEndpoint": "health", "maxClientCertLifetimeDays": 90,
    "wantPinsFor": ["api.example.com", "cdn.example.com"], "optional": false
  }],
  "ios": { "resolve": { "api.example.com": "10.0.0.12" } },
  "require": {
    "requireUnlockedDevice": true, "requireUnlockedDeviceAllowFallback": false,
    "requireHardwareBackedKeys": true, "managedTrustRoots": false,
    "requireCaTrust": ["api.example.com"], "expiredConfigGraceSeconds": 0
  },
  "vaultFiles": [{ "key": "statement", "signaturePublicKey": "…", "encryption": "USER_AUTH", "userAuth": "REQUIRED",
                   "maxOfflineAgeSeconds": 86400, "wipeWhenStale": true,
                   "configApi": "default-tls", "endpoint": "api/v1/vault/statement", "accessPolicy": "TOKEN" }]
}
```

**2.13.0: the library judges the file first**, in debug builds too, with the rules
a native app's security file has, so one file means the same to every platform:
strict JSON (a repeated key, a comment or a trailing comma is refused) in
printable ASCII; `url`, `enrollmentUrl`, `renewalUrl` are
`https://host[:port][/path]` with no user info, query, fragment or percent
escape; `requireCaTrust`, `wantPinsFor` and `ios.resolve` names follow the pin
host rules; `clientCertHosts`, `requireCaTrust` and `wantPinsFor` are never empty
lists; `maxClientCertLifetimeDays` is at most 825; `staticPins` (offline mode)
and `configApis` do not go in one file. The **default Config API** (the one
`PinVault.fetch` uses) is the file's FIRST block, whatever order Dart lists them
in; a fixed value handed to the library is the file's own string; and strings
from Dart must be ASCII, except `deviceAlias`, the unlock prompt's texts and a
fetch body (percent-encode a fetch URL that holds other characters). Each start
logs the file's SHA-256.

An app that deliberately accepts Dart-only anchors opts out natively — Android
`<meta-data android:name="io.github.umutcansu.pinvault.ALLOW_NO_NATIVE_SECURITY_FILE" android:value="true"/>`
in the manifest, iOS `PinVaultAllowNoNativeSecurityFile` = `YES` in `Info.plist`.
The relaxations (`allowUnsigned`, `allowUnpinnedConfigApi`,
`allowServerGeneratedKey`) are still refused from Dart in release builds; a
relaxation the native file sets for a block stays on in release builds too.
Where the block talks to and who gets the device's token and identity is the
file's call. In a release build a declared block names its `url` in the file,
and Dart may give `enrollmentUrl`, `renewalUrl`, `tokenHosts` and
`clientCertHosts` only where the file names them: the library presents the
identity to the block's url, enrollment and renewal addresses, and its default
sends `PinVault-Token` to the block's own Config API only, so a value from Dart
would add hosts. On iOS the same holds for `ios.resolve` (where a pinned host's
connection goes): fixed where the file gives it (`"ios": {"resolve": {…}}` at
the file's top level), taken only from the file in a release build.

2.10.0, release builds with the file: a block's `healthEndpoint` and vault files
(also when the file has no `vaultFiles` section) come from the file;
`expiredConfigGrace` is at most the file's (0 when it names none);
`maxClientCertLifetimeDays` from Dart may only be lower than the file's (825 when
it names none); `managedTrustRoots` comes from `require` only (it widens trust);
in any build the unlocked-device fallback needs
`require.requireUnlockedDeviceAllowFallback` when the file requires an unlocked
device. Every key the bridge reads is classified in `ConfigFieldPolicy` (see
[MIGRATION.md](https://github.com/umutcansu/PinVault/blob/main/MIGRATION.md)).

**Vault files.** With a `vaultFiles` section (in a release build also without
one) a Dart vault file the section does not name is refused. What an entry
gives is the value: `signaturePublicKey`, `encryption`, `userAuth`, and — when
the entry names them — `configApi`, `endpoint` and `accessPolicy` (Dart repeats
them; a different value is refused); `maxOfflineAgeSeconds` is the longest
offline lifetime Dart may give the file and `wipeWhenStale: true` cannot be
turned off. **In a release build `signaturePublicKey`, `encryption` and
`userAuth` come only from the entry:** one the entry leaves out is the
library's default (the block's signing keys, `PLAIN`, `NONE`), and a Dart value
for it fails `start` with `E_INVALID_CONFIG` — so declare all three for a file
that needs them (before this, a bare `{ "key": … }` entry left them to the
bundle). **`configApi` too, when the file declares more than one Config
API:** a file without its own `signaturePublicKey` is checked with the signing
keys of the block `configApi` names, so a release build takes a Dart value
only if it is `default` (what an absent value means) — name the block in the
entry. Dart still decides `storage` and `updateWithPins`, and `endpoint`,
`accessPolicy` (and `configApi` within those limits) unless the entry gives
them; it can shorten `maxOfflineAge` and turn `wipeWhenStale` on.

**`wantPinsFor`** (the hosts whose pins a block asks for) is fixed where the
file's block gives it. Where the file says `require.managedTrustRoots: true`, a
release build takes it only from the file: none there means every host's pins,
and a Dart list is refused — a bundle that narrowed the list would take a
pinned host's pins out of the signed config and leave that host to the managed
roots. Without managed trust roots Dart may set it as before.

**Every declared block runs.** In a release build every Config API the file declares must also be in the Dart config. The
rules here judge the blocks the config sends; a bundle that left a declared
block out would drop that block's pins, attestation and token rules, and with
`require.managedTrustRoots` its hosts would be accepted through the roots
instead. `start` is refused with the missing ids. A block the app starts
without (an mTLS block added only after enrollment) is marked
`"optional": true` in the file; with `require.managedTrustRoots: true` an
optional block cannot be left out either. Debug builds are unchanged. Vault
files need not all be sent.

**Endpoints** (`configEndpoint`, `healthEndpoint`, `enrollmentEndpoint`,
`clientCertEndpoint`, `vaultReportEndpoint`, a vault file's `endpoint`) are
paths relative to the block's `url`: an absolute value in any spelling and a
`..` segment (also written `%2e%2e`) are refused in every build.

**Platform sections.** In the Dart config, `android: AndroidSettings(…)` holds
`requireUnlockedDeviceAllowFallback`; `ios: IosSettings(…)` holds
`requireUnlockedDeviceAllowFallback`, `resolve`, `expectedBundleIds`,
`expectedTeamIds` and `userAuthStrength`. Each platform reads its own section
and only checks the shape of the other. In the native file the same iOS values
are fixed by `"ios": { "resolve": … }` and by `require.expectedBundleIds`,
`require.expectedTeamIds` and `require.userAuthStrength`; Android's signer
digests by `require.expectedSignerSha256`. One file can serve both platforms.

## Quick start

```dart
final result = await PinVault.start(PinVaultConfig(
  configApis: [
    ConfigApiBlock(
      id: 'default-tls',
      url: 'https://config.example.com/',
      bootstrapPins: [HostPin(hostname: 'api.example.com', sha256: ['…', '…'])],
      signaturePublicKeys: ['…'],
    ),
  ],
  environmentGuard: (op) async => myRootDetector.isTrusted(op),
));
if (result is InitResultReady) {
  final response = await PinVault.fetch('https://api.example.com/ping');
}
```

Fail closed: until `start` returns `InitResultReady`, every pinned request is refused.

### Which requests are pinned

Only `PinVault.fetch` and `PinVaultWebSocket` go through the native pinned
client. Dart's own networking — `dart:io` `HttpClient`, `package:http`,
`dio`, `Image.network` — does **not**: it uses the platform's trust store and
none of PinVault's pins or client certificate. Send every request to a pinned
host through `PinVault.fetch`.

## API

`PinVault.` — config/status: `start`, `updateNow`, `currentVersion`,
`hostPinVersions`, `pinsForHost`, `signingStatus`, `isForceUpdate`, `reset`,
`schedulePeriodicUpdates`, `cancelPeriodicUpdates`, `enableDebugLogging`.

`PinVault.fetch(url, init)` — a request through the native pinned client (pin
check, attestation token, pin-mismatch recovery). HTTPS only; never falls back
to an unpinned path. `PinVaultRequestInit` supports method, headers, body
(text or Base64), timeouts, and a max response size. Request headers the
caller may not set (`E_INVALID_ARGUMENT`): `PinVault-Token` and `PinVault-Proof`
(only the library sets them, for its token hosts), and the HTTP client's own
`Host`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
`Transfer-Encoding`, `Upgrade` and `Content-Length`. A redirect to another
host or port takes only `Accept`, `Accept-Language` and `User-Agent` along:
everything else you set — `Authorization`, a cookie, an API-key header — is
dropped without an error, so a request that must stay authenticated has to
name its final host. A 307 / 308 that would send a request body to another
host or port is not followed: the 3xx is the answer. On iOS (2.8.1+) a TLS
connection whose certificate never reached the library's check (an "SSL kill
switch" tweak answered it first) is refused and reported in the attestation
report (`hooking_framework`, `tls-unverified:<host>`).

`PinVault.` — enrollment: `deviceId`, `enrollForResult`, `autoEnrollForResult`,
`checkPendingEnrollment`, `isEnrolled`, `isEnrollmentPending`,
`enrollmentVerificationCode`, `enrolledClientCN`, `enrolledClientNotAfter`,
`unenroll`, `identityKeySecurityLevel`.

`PinVault.` — vault files: `setVaultToken`, `clearVaultTokens`, `fetchFile`,
`loadFile`, `fileStatus`, `unlockFile`, `isFileLocked`, `hasFile`,
`fileVersion`, `clearFile`, `syncAllFiles`. `TOKEN`/`TOKEN_MTLS` tokens stay in
native memory only.

`PinVault.` — attestation: `attestNow`, `fetchAttestationToken`,
`attestationStatus`, `attestationHeaderName`. Prefer `tokenHosts` +
`PinVault.fetch` (the native client adds the `PinVault-Token`) over
`fetchAttestationToken`, which hands the token to Dart — in release builds
too. Without `proofOfPossession` that token is a bearer credential: whatever
runs in the Dart bundle (an edited or replaced one included) can read it and
present it from anywhere until it expires. With
`proofOfPossession` the native client also adds a `PinVault-Proof` signed by
the device key, and a backend that requires it (the reference server does by
default) refuses the token alone.

`PinVault.addConnectionListener(listener)` — connection telemetry (never carries
a token, password, or file content). Returns a `StreamSubscription`; `cancel()`
it when done. Listeners are independent of each other.

`PinVaultWebSocket.connect(url, headers: …)` — a pinned `wss://` WebSocket over
the native client (OkHttp / `URLSessionWebSocketTask`); the TLS session and mTLS
identity keys stay in native memory. Only `wss://` is accepted. On both
platforms the upgrade to a token host of an attesting block carries
`PinVault-Token` (and `PinVault-Proof` with `proofOfPossession()`), attesting
first when no token is held. `messages`
carries the frames; a failure arrives once on its error handler and ends the
socket, and `done` completes on every ending.

## OWASP MASVS controls

- **MASVS-NETWORK-2 / MSTG-NETWORK-4 (pinning):** pins, signature checks and
  pin-mismatch recovery are the native library's; this bridge cannot weaken them.
- **Strict input parsing:** every structured input crosses as a JSON string and
  is parsed strictly natively — unknown keys, wrong types, out-of-range sizes and
  over-deep nesting are refused (`E_INVALID_CONFIG` / `E_INVALID_ARGUMENT`).
- **Fail closed:** unknown method arguments, oversized responses, and pre-`start`
  requests are refused, never defaulted to an unpinned path.
- **Secret hygiene:** vault access tokens and enrollment tokens live in native
  memory only and are redacted (`***`) from every string that returns to Dart.
- **Trust anchors outside the bundle:** the native security file (above) fixes
  pins, keys, relaxations and vault-file policy (signature key, encryption,
  screen lock) against OTA-updated Dart.
- **Environment guard:** an optional `environmentGuard` runs before `INIT`,
  `ENROLL`, `FETCH_FILE`, `UNLOCK_FILE`, `LOAD_FILE`; a timeout, throw, or
  non-`true` answer refuses the operation.
- **HTTPS only:** `fetch` and the WebSocket refuse non-TLS URLs and do not follow
  `https → http` redirects.

## Error model

Rejections are `PinVaultError` with a `code`
(`E_INVALID_CONFIG`, `E_INVALID_ARGUMENT`, `E_NOT_STARTED`, `E_FETCH`,
`E_NO_ACTIVITY`, `E_NATIVE`) and, where available, the native exception
(`exception.name` / `exception.message`).
