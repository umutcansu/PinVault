# PinVault for React Native

[![npm](https://img.shields.io/npm/v/@umutcansu/react-native-pinvault)](https://www.npmjs.com/package/@umutcansu/react-native-pinvault)

`@umutcansu/react-native-pinvault` — dynamic certificate pinning with a signed,
remotely updated pin config, mTLS enrollment with a hardware identity key,
signed and encrypted vault files, and device attestation, for React Native
apps on Android and iOS.

It is a thin bridge over the two native libraries — Android
[`io.github.umutcansu:pinvault`](https://github.com/umutcansu/PinVault/blob/main/pinvault) and the iOS Swift package
[`PinVault`](https://github.com/umutcansu/PinVault/blob/main/pinvault-ios/README.md). Pinning, keys (Android Keystore /
Secure Enclave), signature checks and vault decryption all stay native: no
crypto runs in JavaScript, and JavaScript never sees TLS. Names are the native
ones (`InitResult`, `ClientCertEnrollmentResult`, `VaultFileResult`, …), so the
[library documentation](https://github.com/umutcansu/PinVault/blob/main/GUIDE.md) applies as it is.

- React Native **0.81+** (built and tested on 0.81.6 and 0.87.1), New
  Architecture only (TurboModule, codegen), Hermes.
- Android minSdk 24; iOS 15.1+ (React Native's own minimum).
- No runtime dependencies: `react` and `react-native` are peers.

## Install

From npm ([`@umutcansu/react-native-pinvault`](https://www.npmjs.com/package/@umutcansu/react-native-pinvault)):

```bash
npm install @umutcansu/react-native-pinvault
cd ios && pod install
```

The native libraries come with it, at the package's own version: npm 2.21.0
uses `io.github.umutcansu:pinvault:2.21.0` from Maven Central and the Swift
package at tag `v2.21.0`. The New Architecture must stay on (React Native's
default since 0.76).

**iOS.** The pod depends on the PinVault Swift package through React Native's
`spm_dependency` (git URL `https://github.com/umutcansu/PinVault.git`, exact
version = this package's version, product `PinVault`). On React Native 0.81
with Xcode 26 or later, React Native's own `fmt` pod does not compile from
source; install the prebuilt dependencies instead
(`RCT_USE_RN_DEP=1 RCT_USE_PREBUILT_RNCORE=1 pod install`, 0.87's default).
Info.plist, as for the native library:

| Key | Why |
|---|---|
| `NSFaceIDUsageDescription` | vault files behind the screen lock (`userAuth`) |
| `BGTaskSchedulerPermittedIdentifiers` = `io.github.umutcansu.pinvault.refresh`, `UIBackgroundModes` = `fetch` | `schedulePeriodicUpdates` |

Register the background task in `AppDelegate` before launch ends (the app target
does not link the Swift package itself, the pod exposes the call):

```swift
import RNPinVault
// application(_:didFinishLaunchingWithOptions:)
_ = PinVaultBridge.registerBackgroundTask()
```

**Android.** The module depends on `io.github.umutcansu:pinvault` (same version
as this package; override with the Gradle property `pinvault.version`). React
Native's own networking is pinned with no code of yours: the plugin's manifest
declares a content provider (`PinVaultNetworkingInitializer`) that installs the
hooks before `Application.onCreate` runs (see [Networking](#networking)).

**Release builds.** Put the trust anchors into the app itself, not only into
the JS bundle: [Native security file](#native-security-file).

### Expo

A native module: it runs in a development build or `expo prebuild`, not in
Expo Go. The package's config plugin does the steps above at prebuild — iOS
deployment target 16.0 (`Podfile.properties.json` and the Xcode project),
the Info.plist keys, the background task in `AppDelegate.swift`, and the
native security file copied into Android's assets and the iOS app bundle:

```bash
npx expo install @umutcansu/react-native-pinvault
```

```json
{
  "expo": {
    "plugins": [
      ["@umutcansu/react-native-pinvault", {
        "nativeSecurityFile": "./pinvault_security.json",
        "faceIDPermission": "Unlock your protected files",
        "backgroundUpdates": true
      }]
    ]
  }
}
```

| Option | Does |
|---|---|
| `nativeSecurityFile` | path (from the project root) of your `pinvault_security.json`; checked to be a JSON object at prebuild |
| `faceIDPermission` | `NSFaceIDUsageDescription`, for vault files behind the screen lock (`userAuth`) |
| `backgroundUpdates` | `BGTaskSchedulerPermittedIdentifiers`, `UIBackgroundModes` = `fetch` and `PinVaultBridge.registerBackgroundTask()` in a Swift `AppDelegate` (Expo SDK 53+), for `schedulePeriodicUpdates` |
| `allowNoNativeSecurityFile` | `true` writes the opt-out of the file (Android meta-data, Info.plist): release builds then take anchors from JS — not recommended |
| `pinReactNativeNetworking` | `false` removes the networking provider and writes `PinVaultPinReactNativeNetworking` = NO: RN's own fetch / WebSocket stay unpinned |
| `acceptFileRelaxations` | (2.14.0) list of `"<blockId>:<relaxation>"` texts: the native acknowledgement of relaxations the `nativeSecurityFile` states, written to the Android meta-data and Info.plist (see [Relaxations in the file](#relaxations-in-the-file-need-a-native-acknowledgement)). Without it the plugin writes a `tools:node="remove"` line, so a dependency's manifest cannot add one. At prebuild an entry that matches nothing in the file, or the option without `nativeSecurityFile`, stops prebuild; a relaxation without an entry is a warning |

Unknown options and wrong types stop prebuild. Tested with Expo SDK 54
(React Native 0.81) on Android and iOS, release builds.

**Backup rules.** The Android library keeps its stores out of cloud backup
and device transfer with its own `fullBackupContent` / `dataExtractionRules`.
An app (or a plugin such as `expo-secure-store`) that sets its own rules used
to fail the manifest merge; replacing them by hand would drop PinVault's
excludes. At the end of prebuild the plugin copies each such rules
file (from the app or a library under `node_modules`) to
`res/xml/pinvault_merged_<name>.xml` with PinVault's excludes added, and
points the manifest at the copy with `tools:replace`. Rules it cannot find stop
prebuild. A bare React Native app with its own rules adds the
`<exclude>` lines of the library's `pinvault_backup_rules.xml` /
`pinvault_data_extraction_rules.xml` to them and uses `tools:replace`.

## Quick start

```ts
import PinVault from '@umutcansu/react-native-pinvault';

const result = await PinVault.start({
  configApis: [{
    id: 'default-tls',
    url: 'https://api.example.com:8081/',
    bootstrapPins: [{ hostname: 'api.example.com', sha256: [primaryPin, backupPin] }],
    signaturePublicKeys: [signingKey, backupSigningKey],
    requiredSignatures: 2,
    serverScope: 'default-tls',
  }],
  requireCaTrust: ['api.example.com'],
});
if (result.type !== 'ready') {
  // Fail closed: until start() returns ready, every pinned request is refused.
  return;
}

const res = await PinVault.fetch('https://api.example.com/v1/me', { headers: { Accept: 'application/json' } });
console.log(res.status, JSON.parse(res.body));
```

This is the whole config of a debug build. A **release build** takes the trust
anchors from the [native security file](#native-security-file): JS may repeat a
value the file gives (as above) or leave it out — with the file in place the
block can be just `{ id, url }` — but `requiredSignatures` (other than 1),
`serverScope`, `recoveryPublicKeys`, `requiredRecoverySignatures` and
`clientCaPins` are refused from JS unless the file declares them for that
block, and `bootstrapPins`, `signaturePublicKeys` and `url` must be in the file.

`start` fails closed exactly like the native `init` / `start(config:)`. Calling
`start` again applies the new config (the bridge calls `reset()` first, as the
native samples do when they restart).

## Configuration

`start(config)` takes the builders as JSON: the keys are the builder method
names of `PinVaultConfig.Builder`, `ConfigApiBlock.Builder` and
`VaultFileConfig.Builder`, durations are `{ amount, unit }` (`TimeUnit`
names), enum values are the Kotlin constant names (`'TOKEN_MTLS'`,
`'USER_AUTH'`, …). The full shape is the `PinVaultConfig` type in
[`src/types.ts`](src/types.ts).

```ts
{
  configApis: [{ id, url, bootstrapPins, signaturePublicKeys, requiredSignatures, recoveryPublicKeys,
                 serverScope, clientCaPins, clientCertHosts, renewalUrl, attestation, tokenHosts, proofOfPossession, … }],
  vaultFiles: [{ key, endpoint, configApi, accessPolicy, encryption, userAuth, storage,
                 maxOfflineAge: { amount: 7, unit: 'DAYS' }, … }],
  requireCaTrust, requireUnlockedDevice, requireHardwareBackedKeys,
  expectedSignerSha256,                                  // Android only; iOS: ios.expectedBundleIds / expectedTeamIds
  wipeVaultFilesOnRevocation, vaultFileMaxOfflineAge, updateIntervalMinutes, deviceAlias, …
  environmentGuard: async (operation) => boolean,       // JS, see below
  requirePinnedReactNativeNetworking,                    // see Networking
  android: { requireUnlockedDeviceAllowFallback, pinGlobalNetworking,
             keepReactNativeHttpCache, keepReactNativeCookies },
  ios: { resolve: { 'mock-tls.sample': '10.0.0.12' },   // release: only from the native security file
         requireUnlockedDeviceAllowFallback,
         expectedBundleIds, expectedTeamIds, userAuthStrength,
         reactNativeMaxResponseBytes },
}
```

**The native parsers are strict.** An unknown key at any level, a wrong type
(`"3"` for a number, `1` for a boolean), a value out of range, a non-`https`
Config API URL, an oversized input (256 KiB config, bounded lists and strings)
rejects `start` with `PinVaultError` code `E_INVALID_CONFIG` and a message that
names the path (`config.configApis[0]: unknown key 'bootstrapPinz'`). The
library's own builder rules still apply on top (two pins per host, a signing
key for a signed Config API, `userAuth` for `USER_AUTH` files, …). Nothing is
silently ignored; the other platform's section (`ios` on Android, `android` on
iOS) is shape-checked and left to that platform.

Endpoints (`configEndpoint`, `healthEndpoint`, `enrollmentEndpoint`,
`clientCertEndpoint`, `vaultReportEndpoint` and a vault file's `endpoint`) are
paths relative to the block's `url`: an absolute value in any spelling and a
`..` segment (also written `%2e%2e`) are refused in every build. With a native
security file they, and `clientCertLabel`, come from the file (2.14.0; see
[Native security file](#native-security-file)).

Not exposed, on purpose: `clientKeystore(bytes, password)` (a P12 and its
password would cross the JS bridge — enroll instead), custom
`CertificateConfigApi`, storage, integrity-token and verdict providers (native
objects; iOS adds its App Attest verdict provider by itself), and
`reportToPinVaultBackend`.

## API

All functions return promises; `PinVault.x` and the named export `x` are the same.

| Area | Functions |
|---|---|
| Start / config | `start`, `updateNow`, `currentVersion`, `hostPinVersions`, `pinsForHost`, `signingStatus`, `isForceUpdate`, `reset`, `schedulePeriodicUpdates`, `cancelPeriodicUpdates`, `enableDebugLogging` (debug builds only) |
| HTTP | `fetch(url, { method, headers, body, bodyEncoding, responseEncoding, timeoutMs, maxResponseBytes, settings })` → `{ status, url, headers, body, bodyEncoding, ok }` |
| Enrollment | `deviceId`, `enrollForResult(token, label?)`, `autoEnrollForResult`, `checkPendingEnrollment`, `isEnrolled`, `isEnrollmentPending`, `enrollmentVerificationCode`, `enrolledClientCN`, `enrolledClientNotAfter`, `unenroll(label, { wipeVaultFiles })`, `identityKeySecurityLevel` |
| Vault | `setVaultToken(key, token)`, `clearVaultTokens`, `fetchFile(key, { token })`, `loadFile(key, encoding)`, `fileStatus`, `unlockFile(key, prompt)`, `isFileLocked`, `hasFile`, `fileVersion`, `clearFile`, `syncAllFiles` |
| Attestation | `attestNow`, `fetchAttestationToken(host)`, `attestationStatus`, `attestationHeaderName` |
| Events | `addConnectionListener(event => …)` → `{ remove() }` |

Results are plain objects with a `type` (the sealed subclass in lowerCamel):
`{ type: 'ready', version }`, `{ type: 'failed', reason, exception: { name, message } }`,
`{ type: 'refused', reason: 'INVALID_TOKEN', httpStatus, … }`, `{ type: 'updated', key, version }`, …
A refused operation is a result, not an exception — the same as natively.
Rejected promises are `PinVaultError` with `code` (`E_INVALID_CONFIG`,
`E_INVALID_ARGUMENT`, `E_NOT_STARTED`, `E_FETCH`, `E_NO_ACTIVITY`, `E_NATIVE`,
`E_NETWORKING_NOT_PINNED`)
and `exception` (the native class name and message, e.g.
`SSLPeerUnverifiedException` for a pin mismatch).

## Native security file

The JS bundle is not a safe home for trust anchors: an OTA update (CodePush,
Expo Updates) or an edited bundle changes it without touching the app's
signature. Ship them natively as well, in `pinvault_security.json`:

- **Android:** `android/app/src/main/assets/pinvault_security.json` (or a build
  type's own `src/release/assets/`). Assets, not `res/raw`: resource shrinking
  cannot drop them and no `R` reference is needed. The APK signature seals it.
- **iOS:** a resource of the app bundle named `pinvault_security.json` (add it to
  the app target, or copy it into the bundle in a build phase that runs before
  signing). The code signature seals it.

```json
{
  "configApis": [{
    "id": "default-tls",
    "bootstrapPins": [{ "hostname": "api.example.com", "sha256": ["…", "…"] }],
    "signaturePublicKeys": ["…", "…", "…"], "requiredSignatures": 2,
    "recoveryPublicKeys": ["…"], "requiredRecoverySignatures": 1,
    "serverScope": "default-tls", "clientCaPins": ["…"],
    "url": "https://config.example.com:8081/", "attestation": true,
    "tokenHosts": ["api.example.com"], "proofOfPossession": true, "clientCertHosts": ["api.example.com:443"],
    "enrollmentUrl": "https://enroll.example.com/", "renewalUrl": "https://renew.example.com/",
    "healthEndpoint": "health", "maxClientCertLifetimeDays": 90,
    "configEndpoint": "api/v1/certificate-config", "enrollmentEndpoint": "api/v1/client-certs/enroll",
    "clientCertEndpoint": "api/v1/client-certs", "vaultReportEndpoint": "api/v1/vault/report",
    "clientCertLabel": "default",
    "wantPinsFor": ["api.example.com", "cdn.example.com"], "optional": false,
    "allowUnsigned": false, "allowUnpinnedConfigApi": false, "allowServerGeneratedKey": false
  }],
  "ios": { "resolve": { "api.example.com": "10.0.0.12" } },
  "require": {
    "requireUnlockedDevice": true, "requireUnlockedDeviceAllowFallback": false,
    "requireHardwareBackedKeys": true,
    "requirePinnedReactNativeNetworking": true, "allowUnpinnedReactNativeNetworking": false,
    "managedTrustRoots": true, "wipeVaultFilesOnRevocation": true,
    "requireCaTrust": ["api.example.com"],
    "expectedSignerSha256": ["…"],
    "expectedBundleIds": ["com.example.app"], "expectedTeamIds": ["ABCDE12345"],
    "expiredConfigGraceSeconds": 0, "vaultFileMaxOfflineAgeSeconds": 604800,
    "userAuthStrength": "BIOMETRIC_CURRENT_SET"
  },
  "vaultFiles": [
    { "key": "statement", "signaturePublicKey": "…", "encryption": "USER_AUTH", "userAuth": "REQUIRED",
      "maxOfflineAgeSeconds": 86400, "wipeWhenStale": true,
      "configApi": "default-tls", "endpoint": "api/v1/vault/statement", "accessPolicy": "TOKEN" }
  ]
}
```

The keys are the JS config's (a subset of `configApis[]` and `vaultFiles[]`,
plus `staticPins`, `require` and `ios.resolve`), parsed as strictly; a broken file rejects `start` with `E_INVALID_CONFIG`
(fail closed). An app that pins offline declares `"staticPins": { "pins": [ … ], "version": 1 }`
INSTEAD of `configApis`: a file with both is refused (static pins start offline
and the blocks would never be used).

**2.13.0: the library judges the file first**, in debug builds too, with the rules
a native app's security file has, so one file means the same to every platform:

- strict JSON — a repeated key, a comment, a trailing comma or content after the
  object is refused (Android's and iOS's JSON libraries used to read such a file
  differently) — and printable ASCII only;
- `url`, `enrollmentUrl`, `renewalUrl` are `https://host[:port][/path]`: no user
  info, query, fragment, backslash or percent escape;
- `requireCaTrust`, `wantPinsFor` and `ios.resolve` names follow the pin host
  rules; `clientCertHosts`, `requireCaTrust` and `wantPinsFor` are never empty
  lists (leave the key out); bootstrap and static pins are checked for format;
- `maxClientCertLifetimeDays` is at most 825.

Also from 2.13.0: the **default Config API** (the one RN's networking and
`PinVault.fetch` use) is the file's FIRST block, whatever order the JS config
lists them in; a fixed value handed to the library is the file's own string,
never the JS copy; and strings from JS must be ASCII, except `deviceAlias`, the
unlock prompt's texts and a fetch body (percent-encode a `PinVault.fetch` URL
that holds other characters). Each start logs the file's SHA-256.

**2.14.0: five more block values come from the file.** `configEndpoint`,
`enrollmentEndpoint`, `clientCertEndpoint`, `vaultReportEndpoint` decide where,
on the block's own host, the config is fetched and the enrollment token is
posted; `clientCertLabel` decides which stored identity the block presents.
They are optional keys of a `configApis[]` block (the values in the example
above are the library defaults):

- the four endpoints are paths under the block's `url`: not empty, no leading
  `/`, only `A-Z a-z 0-9 . _ ~ - /`, no `.`, `..` or empty segment (one trailing
  `/` is fine, except on `clientCertEndpoint`: the library appends `/renew` and
  `/<host>/download` to it, 2.15.0). That leaves out a query string, a fragment
  and percent escapes: `pins?tenant=acme` has no form in the file;
- `clientCertLabel` is 1–128 printable ASCII and does not start with `host_`
  (2.15.0: also a label in the JS config, in every build, and the library
  refuses such a block at start).

The effective value is the file's, else the library default
(`api/v1/certificate-config`, `api/v1/client-certs/enroll`,
`api/v1/client-certs`, `api/v1/vault/report`, `default`). JS may leave the key
out or repeat the effective value; any other value rejects `start` with
`E_INVALID_CONFIG` naming the key and the block. A value the file gives is fixed
in every build; where the file is silent, only a release build refuses another
JS value (a debug build takes it and warns). `healthEndpoint` works the same
way. **If the JS config has a custom `clientCertLabel`, copy it into the file's
block — do not just delete it from JS:** without it the block moves to the
`default` label, and an enrolled device looks unenrolled (its key and
certificate stay under the old label). A file with any of these keys is refused
by 2.13.0 and older.

#### Relaxations in the file need a native acknowledgement

From 2.14.0 a release build starts with a file block's `allowUnsigned`,
`allowUnpinnedConfigApi` or `allowServerGeneratedKey` only when the app
acknowledges it natively — JS can change after signing, so it cannot be the one
that agrees. Each entry names the block and the relaxation,
`<blockId>:<relaxation>`; entries are separated by commas and/or whitespace.

Android, in the `<application>` element of `AndroidManifest.xml`:

```xml
<meta-data android:name="io.github.umutcansu.pinvault.ACCEPT_FILE_RELAXATIONS"
           android:value="default-tls:allowUnsigned, demo:allowServerGeneratedKey"/>
```

iOS, in `Info.plist` — an array of strings, or one string in the same form
(for example `$(PINVAULT_ACCEPT_FILE_RELAXATIONS)` from a build setting):

```xml
<key>PinVaultAcceptFileRelaxations</key>
<array>
  <string>default-tls:allowUnsigned</string>
  <string>demo:allowServerGeneratedKey</string>
</array>
```

Expo: the plugin option `"acceptFileRelaxations": ["default-tls:allowUnsigned"]`
writes both.

The check reads only the file and the acknowledgement, never the JS config:

- every relaxation of every block the file declares needs its entry, optional
  blocks and blocks JS does not start included;
- an entry that names a block the file does not declare, or a relaxation that
  block does not have, is refused (a production build with a leftover
  development entry does not start), and so is a malformed entry;
- entries with no native file shipped are refused (the file fell out of the build);
- Android: the value must be text. A value the build tools read as a number or a
  boolean (`"1"`, `"true"`) is refused, not ignored.

A release build is refused with `E_INVALID_CONFIG`; the message lists every
problem and, for a missing entry, the exact line to add with all the entries
the file needs. It is also written to the native log, in case the app swallows
the rejected promise. A debug build refuses nothing and logs one warning line
per start, `PinVault: a release build of this app would refuse to start: …`,
which also names the JS values a release build would refuse (a custom endpoint
or label the file does not give, a vault file whose entry has no `endpoint`):
run the debug build once before shipping. The start log line that names the
file and its SHA-256 also lists the acknowledged entries. Apps without a native
file that opted out (below) are unchanged.

When the file is there:

- every Config API of the JS config must be declared in it (a bundle cannot add
  a block with keys of its own), and JS `staticPins` must be declared too;
- the other way round, in a release build: every Config API the file declares must also be in the JS config. The
  rules here judge the blocks the config sends; a bundle that left a declared
  block out would drop that block's pins, attestation and token rules, and with
  `require.managedTrustRoots` its hosts would be accepted through the roots
  instead. `start` is refused with the missing ids. A block the app starts
  without (an mTLS block added only after enrollment) is marked
  `"optional": true` in the file; with `require.managedTrustRoots: true` an
  optional block cannot be left out either. Debug builds are unchanged. Vault
  files need not all be sent;
- 2.10.0, release builds: a block's `healthEndpoint` comes from the file (or the
  default); vault files only from its `vaultFiles` section, also when the
  section is missing (what an entry fixes: the `vaultFiles` item below);
  `expiredConfigGrace` is at most the file's (0 when it names
  none); `maxClientCertLifetimeDays` from JS may only be lower than the file's
  (825 when it names none); `managedTrustRoots` (it widens trust) comes from
  `require` only; RN's own networking stays pinned unless
  `require.allowUnpinnedReactNativeNetworking`; and in any build the
  unlocked-device fallback needs `require.requireUnlockedDeviceAllowFallback`
  when the file requires an unlocked device. Every key the bridge reads is
  classified in `ConfigFieldPolicy` (see [MIGRATION.md](https://github.com/umutcansu/PinVault/blob/main/MIGRATION.md));
- a field the file declares is the value: JS may leave it out (the native value
  applies) or repeat it (lists in any order); a different value rejects `start`
  with `E_INVALID_CONFIG` naming the field. The exception is a block's `url`:
  JS must always give it, equal to the file's;
- in a release build a declared block must carry its anchors: `bootstrapPins`
  (or `allowUnpinnedConfigApi`), `signaturePublicKeys` (or `allowUnsigned`) and
  its `url` (2.8.0+: the device's token and identity go there); a block that
  only names itself rejects `start` — otherwise the bundle would supply them;
- `allowUnsigned`, `allowUnpinnedConfigApi` and `allowServerGeneratedKey` from
  JS are refused unless the file allows them for that block; a release build
  of the native libraries (2.4.2+) refuses the first two unless the block also
  says `allowRelaxationsInRelease()`, which the bridge adds only where the file
  allows the relaxation — and, from 2.14.0, only after the app acknowledged it
  natively ([above](#relaxations-in-the-file-need-a-native-acknowledgement));
- a block's `url`, `enrollmentUrl`, `renewalUrl`, `tokenHosts` and
  `clientCertHosts` are fixed where the file gives them (where the block talks to, and who gets its token and identity),
  and `attestation: true` / `proofOfPossession: true` there cannot be turned off from JS;
  in a release build JS may give `enrollmentUrl`, `renewalUrl` (2.8.0+),
  `clientCertHosts` and `tokenHosts` only where the file names them (the bundle
  cannot hand the device's identity or its `PinVault-Token` to another host; the
  library presents the identity to the block's url, enrollment and renewal
  addresses, and its default sends the token to the block's own Config API only);
- iOS `ios.resolve` (where a pinned host's connection goes) is fixed where the
  file gives it, and a release build takes it only from the file (2.8.0+);
- a block's `wantPinsFor` (the hosts whose pins the block asks for) is fixed
  where the file gives it. Where the file says `require.managedTrustRoots: true`,
  a release build takes it only from the file: none there means every host's
  pins, and a JS list is refused. A bundle that narrowed the list would take a
  pinned host's pins out of the signed config and leave that host to the
  managed roots. Without managed trust roots JS may set it as before;
- `require` only tightens: a protection it turns on stays on whatever JS says
  (`requirePinnedReactNativeNetworking: true` there keeps the check of React
  Native's own networking on in every build),
  its `requireCaTrust` hosts are added to JS's, the expected signer / bundle /
  team ids and iOS `userAuthStrength` are fixed, and `expiredConfigGraceSeconds`
  / `vaultFileMaxOfflineAgeSeconds` are the most JS may ask for (the value when
  JS asks for none)
  (Android reads `expectedSignerSha256`, iOS the bundle and team ids; one file
  can serve both);
- `vaultFiles`: with the section present (in a release build also without it),
  a JS vault file it does not name is refused. What an entry gives is the
  value: `signaturePublicKey`, `encryption`, `userAuth`, and — when the entry
  names them — `configApi`, `endpoint` and `accessPolicy` (JS repeats them or
  leaves them out; a different value is refused); `maxOfflineAgeSeconds` is the longest offline lifetime JS
  may give the file and `wipeWhenStale: true` cannot be turned off.
  **In a release build `signaturePublicKey`, `encryption` and `userAuth` come
  only from the entry:** one the entry leaves out is the library's default (the
  block's signing keys, `PLAIN`, `NONE`), and a JS value for it rejects `start`
  — so declare all three for a file that needs them (before this, a bare
  `{ "key": … }` entry left them to the bundle). **`configApi` too, when the
  file declares more than one Config API:** a file without its own
  `signaturePublicKey` is checked with the signing keys of the block
  `configApi` names, so a release build takes a JS value only if it is
  `default` (what an absent value means) — name the block in the entry.
  **`endpoint` too (2.14.0):** in a release build the entry must give it (it
  decides which server file is stored under the entry's key, encryption and
  screen lock); an entry without one is refused when JS sends that file. The
  bundle still decides `storage` and `updateWithPins`, and `accessPolicy` (and
  `configApi` within those limits) unless the entry gives them, and in a debug
  build `endpoint` too; it can shorten `maxOfflineAge`
  and turn `wipeWhenStale` on.

`start` answers `nativeSecurityApplied: true` when the file was applied.

Without the file, **release builds** (Android: the app is not
`android:debuggable`; iOS: compiled without `DEBUG`) refuse to start a config
with Config APIs or static pins: its trust anchors would come from JS alone.
An app that accepts that says so natively — Android:
`<meta-data android:name="io.github.umutcansu.pinvault.ALLOW_NO_NATIVE_SECURITY_FILE" android:value="true"/>`
in the manifest's `<application>`; iOS: `PinVaultAllowNoNativeSecurityFile` =
YES in Info.plist — and the three relaxations stay refused from JS then. Debug
builds take everything as before. Whatever the file says, a release build
takes an `expiredConfigGrace` of at most 7 days. The sample app writes
the file for its release builds from `sample-host.properties`
(`scripts/gen-host-config.js --native-out`).

A repackaged app can change the file too — but only by re-signing, which the
signer check of attestation (`expectedSignerSha256`, `expectedTeamIds`) reports.

## Networking

- **`PinVault.fetch`** goes through the native pinned client on both platforms
  (`PinVault.getClient()` / `PinVault.shared.session()`; `settings` →
  `getClient(settings)` / `session(settings:)`, pinning without pin-mismatch
  recovery): pin check, attestation token, pin-mismatch recovery. HTTPS only;
  a redirect from `https` into plain `http` is not followed (the 3xx comes
  back) on either platform. Request bodies ≤ 10 MiB, responses ≤ 10 MiB by
  default (`maxResponseBytes`, at most 50 MiB) — enforced while the body is
  read on both platforms (a declared `Content-Length` over it is refused first).
  Request headers the caller may not set (`E_INVALID_ARGUMENT`): `PinVault-Token`
  and `PinVault-Proof` (only the library sets them, for its token hosts), and the
  HTTP client's own `Host`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`,
  `Trailer`, `Transfer-Encoding`, `Upgrade` and `Content-Length`.
  A redirect to another host or port takes only `Accept`, `Accept-Language` and
  `User-Agent` along: everything else you set — `Authorization`, a cookie, an
  API-key header — is dropped without an error, so a request that must stay
  authenticated has to name its final host. A 307 / 308 that would send a
  request body to another host or port is not followed: the 3xx is the answer.
- **React Native's own `fetch`, `XMLHttpRequest`, `<Image>` and `WebSocket`
  are pinned on both platforms.** The rules are the same on both:
  - **Before `start()`** — and after a start that failed — every `https`
    request through RN's networking fails (`PinVault has not started`): fail
    closed, as the native `getClient()` / `session()` before `init`.
  - Plain `http` / `ws`: a debug build leaves it to RN (Metro). A release
    build refuses it on `fetch`, `XMLHttpRequest`, `<Image>` and `WebSocket`
    alike, to every host, before and after `start()` ("CLEARTEXT
    communication not enabled for client") — a pin is checked in a TLS
    handshake, and a plain request is checked by nothing. The only way out
    is the native opt-out of the whole hook (below: the Android provider,
    the iOS Info.plist key).
  - A `WebSocket` handshake that is redirected to another origin is not
    followed (Android; `onerror`), as in a browser.
  - Hosts without a pin entry are refused like everywhere else in PinVault.
  - No `https` → `http` redirects; no disk HTTP cache and no cookie jar (Android:
    `android.keepReactNativeHttpCache` / `keepReactNativeCookies` keep RN's own).
  - `requirePinnedReactNativeNetworking` (on by default in release builds)
    makes `start` fail with `E_NETWORKING_NOT_PINNED` when RN's networking does
    not go through PinVault (below); on Android a hook replaced after start
    then refuses RN's https too (checked every few seconds). With it off a
    warning is logged.
- **Android** (three hooks, read from RN 0.81 and 0.87's sources), installed by the
  plugin's content provider before `Application.onCreate`, so every client RN
  builds is covered:
  `NetworkingModule.setCustomClientBuilder` is called for every fetch / XHR
  request; each one gets the socket factory and interceptors of one client that
  `PinVault.applyTo(builder)` configured after `start()` (one per start, so
  pooled connections are reused). `OkHttpClientProvider.setOkHttpClientFactory`
  covers the clients RN builds once — the networking base client, the
  WebSocket / dev-support singleton and Fresco's image client: their TLS goes
  through a forwarding socket factory to the current pinned one.
  `WebSocketModule.setCustomClientBuilder` is called for every `WebSocket`: up
  to 0.81 RN builds each socket's client from a bare `OkHttpClient.Builder()`,
  outside `OkHttpClientProvider`, so without this hook a socket would get the
  system's trust; from 0.87 it derives from the provider's client. Either way
  the socket gets the same forwarding factory.
  Another library that calls any of these setters after PinVault (a network inspector,
  a crash reporter, another pinning package) replaces the hook: `start()` and
  every `PinVault.fetch` check all three (`PinVaultNetworking.status()`) and log a
  warning; `requirePinnedReactNativeNetworking` turns it into a failed start.
  Opt out natively by removing the provider in the app's manifest —
  `android.pinGlobalNetworking: false` alone is refused while the hooks are in
  place, so a JS bundle cannot unpin RN's networking:

  ```xml
  <provider android:name="io.github.umutcansu.pinvault.reactnative.PinVaultNetworkingInitializer"
      android:authorities="${applicationId}.pinvault-networking" tools:node="remove" />
  ```

  With the provider removed, `PinVaultNetworking.install(this)` in
  `MainApplication.onCreate` (before `loadReactNative`) is the explicit
  alternative; a hook installed later than that misses the clients RN already built.
- **iOS:** the plugin's `RNPinVaultURLRequestHandler` (an `RCTURLRequestHandler`)
  answers for `https` with `handlerPriority` 10; RCTNetworking picks the
  highest-priority handler, so RN's `RCTHTTPRequestHandler` (priority 0) only
  sees plain `http` — in a debug build: a release build (no `DEBUG`) claims
  plain `http` too and fails it. Codegen registers it (`codegenConfig.ios.
  modulesConformingToProtocol` in this package's `package.json`; `pod install`
  picks it up). Requests run on `PinVault.shared.session()` with the library's
  bounded read (`ios.reactNativeMaxResponseBytes`, default 50 MiB, at most
  256 MiB); the library hands out whole answers, so RN gets the response, the
  body in chunks and the completion after the body has been read (progress
  events arrive at the end); cancelling a request cancels it. `start` checks
  which handler RCTNetworking picks for an `https` request.
  **WebSocket:** RN's `RCTWebSocketModule` uses SocketRocket on CFStream, not
  URLSession. Every SocketRocket initializer ends in
  `-initWithURLRequest:protocols:securityPolicy:`; the plugin replaces that
  method at load (`RNPinVaultWebSocketPinning.mm`), so a socket to a `wss` /
  `https` URL always gets a security policy that asks
  `PinVault.shared.evaluateServerTrust(_:host:port:)` — the same pins, host
  check and fail-closed rule as the https handler — whatever policy its creator
  passed. SocketRocket judges the trust before it writes the upgrade request,
  so a refused chain sends no header or cookie. Subprotocols are kept
  (`RCTSetCustomSRWebSocketProvider` is not used: its block never sees them).
  `start` checks the hook is still the initializer's implementation. A `wss`
  socket to a token host of an attesting block carries `PinVault-Token` (and
  `PinVault-Proof` with `proofOfPossession()`) when a token is held, as on
  Android; without one it goes without and an attestation starts, so a
  reconnect has it. A
  WebSocket to a host that requires a client certificate fails on iOS (no
  identity is presented); use it over TLS, or Android. In a release build a
  `ws` socket fails (`onerror`) before it connects: the hook replaces
  SocketRocket's `-open` too, and `start` checks both.
  Opt out natively with the Info.plist key `PinVaultPinReactNativeNetworking`
  = NO (both the https handler and the WebSocket hook).
  Keep App Transport Security on (no `NSAllowsArbitraryLoads`).
  If the Config API is reached by host name with a certificate the system does not trust
  (the server's own self-signed one), App Transport Security may refuse the connection
  (`-9802` / `-1200`, "ATS failed system trust") although the pin matches. The reported fix
  is one `NSAppTransportSecurity` → `NSExceptionDomains` entry for that host (lower case)
  with `NSExceptionAllowsInsecureHTTPLoads` = `YES`, without `NSIncludesSubdomains` and
  never `NSAllowsArbitraryLoads`. PinVault still refuses `http` and still checks the pins;
  the key also lets other code in the app use `http` to that host, and App Store review
  may ask why it is there. A publicly trusted certificate needs no exception. Our own
  tests connect by IP address, which App Transport Security does not cover, so they do
  not cover this case.

### Which networking libraries are pinned

| Library | Android | iOS |
|---|---|---|
| `PinVault.fetch` | pinned | pinned |
| `fetch`, `XMLHttpRequest`, axios (it sends through `XMLHttpRequest`), `<Image>`, `WebSocket` | pinned (the hooks above) | pinned (the hooks above) |
| `react-native-fast-image` (`@d11/react-native-fast-image`) | pinned: its Glide client comes from `OkHttpClientProvider.getOkHttpClient()` | **not pinned**: SDWebImage, its own `URLSession` |
| `expo-image` | pinned: its Glide client comes from `OkHttpClientProvider.createClient()` | **not pinned**: SDWebImage, its own `URLSession` |
| `react-native-webview` | **not pinned** (Android `WebView`) | **not pinned** (`WKWebView`) |

What JS may not send through React Native's own networking (`fetch`,
`XMLHttpRequest`, axios, `WebSocket`), on both platforms:

- the headers `Host`, `PinVault-Token` and `PinVault-Proof` — the first would name
  another site on the pinned connection, the other two are the library's own;
- a method or a header name that is not a plain HTTP name (letters, digits and
  `!#$%&'*+-.^_\`|~`), or a header value with a control character other than a tab
  — such text would write request lines of its own.

A request like that fails before anything is sent: `fetch` rejects, a socket
closes with the reason. `PinVault.fetch` has the same rules and a longer list of
refused headers (above).

How the rows were checked (RN 0.87, New Architecture, local demo-server):
the `fetch`, axios, `<Image>` and `WebSocket` row is the debug "network
libraries" card of [sample-client-rn](../sample-client-rn/README.md) — each
connects to the pinned host and is refused by a host outside the pin list, on
the Android emulator and the iOS simulator. `@d11/react-native-fast-image`
8.13.0 and `expo-image` 58.0.19 were tried once in that app, not kept in it: on
Android both loaded an image from a pinned host with a self-signed certificate
(only PinVault's client accepts that) and were refused by an unpinned host.
On iOS fast-image did the opposite: it failed on the pinned self-signed host
and loaded from a host the simulator trusts but the pin list does not cover,
which RN's `<Image>` refused. `expo-image` was not run on iOS (Expo SDK 58 does
not build with RN 0.87 there); its iOS row is read from its source. On iOS load such images with
RN's own `<Image>`, or fetch the bytes with `PinVault.fetch` and show them
from a data URI. Any other native module that opens its own connections (a
download or upload module, an analytics SDK) is pinned on Android only when it
builds its client from RN's `OkHttpClientProvider`, and on iOS only when it
sends through RCTNetworking: check its source. A WebView loads its pages with
the system's trust; keep pinned traffic out of it.

## Enrollment and vault tokens

`PinVault.deviceId()` is the device id the library sends to the server — the id to
show a user or to bind an enrollment token to. On iOS it is the id the library
keeps for the life of the install, which can differ from a fresh
`identifierForVendor`.

Tokens cross the bridge once, as an argument, and the plugin keeps them on the
native side only. The enrollment token is held for the duration of the call
(`enrollForResult(token)`). Vault access tokens of `TOKEN` / `TOKEN_MTLS` files
are set with `setVaultToken(key, token)` or passed to `fetchFile(key, { token })`
and kept **in native memory only**: the native `accessToken { … }` provider
reads them on every download; the plugin never writes them to disk or the
Keychain, never hands them back to JS, and they are gone with the process.
What the plugin cannot control is the JS side: the string you pass is a JS
value until the garbage collector drops it, and if it went through React
state, a form field or a store, it lives there too. Pass it straight from where
it came from, clear the field, and never persist or log it. For an attestation
`PinVault-Token`, prefer `tokenHosts` + `PinVault.fetch` (the native client adds
it) over `fetchAttestationToken`, which hands the token to JS — in release
builds too. Without `proofOfPossession` that token is a bearer credential:
whatever runs in the bundle (an edited or OTA-replaced one included) can read
it and present it from anywhere until it expires. With
`proofOfPossession` the native client also adds a `PinVault-Proof` signed by the
device key on every such request, and a backend that requires it refuses the
token alone — a token in JS is then of no use without the native client. Forget vault
tokens on a revocation:

```ts
PinVault.addConnectionListener((e) => {
  if (e.type === 'clientCertRenewal' && e.status === 'REENROLL_REQUIRED') PinVault.clearVaultTokens();
});
```

Every string the bridge hands back (reasons, messages, `lastError`) has the
tokens it holds replaced by `***`.

The `label` argument of `enrollForResult`, `isEnrolled`, `isEnrollmentPending`,
`enrollmentVerificationCode`, `enrolledClientCN`, `enrolledClientNotAfter`,
`unenroll` and `identityKeySecurityLevel` picks the stored identity the call
reads, enrolls or deletes (2.14.0). In every build it is 1–128 printable ASCII
and does not start with `host_` (host identities are stored under that prefix).
In a release build with a native security file it is left out (the default
block's) or the label of a block the file declares — its `clientCertLabel`,
else `default`. Another label is refused with `E_INVALID_ARGUMENT`.

## Vault content

- `fetchFile` results never carry the content (`{ type: 'updated', key, version }`);
  read it with `loadFile(key, 'utf8' | 'base64')`.
- Files behind the screen lock (`USER_AUTH`) never open with `loadFile`:
  `unlockFile(key, { title, description, negativeButtonText })` shows the
  native prompt (Android `BiometricPrompt`, which needs a `FragmentActivity` —
  `ReactActivity` is one; iOS `LAContext`) and only then returns the content.
- Once the content is in JS, it is a JS string: keep it only as long as you
  need it, do not put it into state that is persisted, and never log it.

## environmentGuard

```ts
environmentGuard: async (operation) => !(await myRaspSaysCompromised()),
environmentGuardTimeoutMs: 5000,
```

Asked before `INIT`, `ENROLL`, `FETCH_FILE`, `UNLOCK_FILE` and `LOAD_FILE`. On iOS
the bridge asks before it calls the library (`start`: `INIT` and `ENROLL`;
enrollment calls: `ENROLL`; `fetchFile` / `syncAllFiles`: `FETCH_FILE`;
`unlockFile`: `UNLOCK_FILE`; `loadFile`: `LOAD_FILE`), so the wait for JS holds no thread; an operation the library
starts on its own (a background refresh) still waits on its own thread,
bounded by the timeout. **Fail closed:**
a timeout (native deadline 100–30 000 ms, default 5000), a thrown error, a
rejected promise or anything but `true` refuses the operation. The guard runs
in JavaScript, and code that hooks the JS runtime can answer for it: treat it
as one more signal. The decisive check is server-side attestation
(`attestation: true` on a Config API) with a strict policy.

## Security notes (OWASP MASVS)

- **NETWORK** — pinned native path only; no unpinned fallback; `https` → `http`
  redirects are not followed; RN's own fetch / XHR / images / WebSocket are pinned on
  both platforms, fail closed before `start`, and a replaced
  hook is detected. On iOS (2.8.1+) a TLS connection whose certificate never
  reached the library's check (an "SSL kill switch" tweak answered it first) is
  refused and reported in the attestation report (`hooking_framework`,
  `tls-unverified:<host>`).
- **Trust anchors** — release builds take the relaxations only from the native
  security file; with the file, JS cannot change pins, keys or scopes.
- **STORAGE** — the plugin stores nothing in JS (no AsyncStorage); tokens live
  in native memory only; vault content leaves native code only through
  `loadFile` / `unlockFile`.
- **CRYPTO / AUTH** — no crypto in JS; screen-lock prompts are native.
- **PLATFORM** — every bridge input is validated natively (types, sizes, allowed
  keys); events and errors carry no token, password or file content; no WebView.
- **CODE** — TypeScript strict; the plugin logs only in development builds
  (`__DEV__`); R8 rules ship in `android/consumer-rules.pro`.
- **RESILIENCE** — `requireHardwareBackedKeys`, `requireUnlockedDevice` and
  `expectedSignerSha256` (Android) / `ios.expectedBundleIds` + `ios.expectedTeamIds`
  (iOS) are config keys; turn them on in release builds. Setting only
  `expectedSignerSha256` leaves iOS without an app-identity check.

## Privacy: what leaves the device

The same as the native libraries, to your own PinVault server only: the device
id (`ANDROID_ID` / `identifierForVendor`), manufacturer and model, the
`deviceAlias` you set, and — with `attestation` — the attestation report (app
package / bundle id, version, signer digests, installer, OS version and patch
level, key security level, and the integrity signals: root/jailbreak, emulator,
debugger, hooking framework, app integrity, cloner, installer, adb, software
key; see [`ATTESTATION.md`](https://github.com/umutcansu/PinVault/blob/main/ATTESTATION.md) §3). Vault downloads report key,
version, status, device model, device id and alias. Connection events stay on
the device unless your listener sends them somewhere.

## Tests

```bash
npm test                       # Jest: the TS layer with the native module mocked
npx tsc --noEmit
# Android JVM tests (config parsing, refusals, result mapping, RN networking hooks, fetch):
cd ../sample-client-rn/android && ./gradlew :umutcansu_react-native-pinvault:testDebugUnitTest
# iOS XCTest for the Swift core (on the Mac, against this repository's Swift package):
cd ios/Tests && swift test
```

## Development in this repository

The sample app [`sample-client-rn/`](https://github.com/umutcansu/PinVault/blob/main/sample-client-rn) builds the plugin from
source. Android: `pinvault.localPath` in its `gradle.properties` publishes the
repository's `:pinvault` (unsigned) into `android/build/pinvault-maven` at every
build and resolves `io.github.umutcansu:pinvault` only from there — a composite
build is not possible because PinVault builds with AGP 8.7 and React Native 0.87
with AGP 9. iOS: the Podfile sets `PINVAULT_IOS_PACKAGE_PATH` to the repository,
and the podspec hands `spm_dependency` that local path instead of the git tag. A
local path needs a React Native whose `spm_dependency` takes one (0.87 does,
0.81 takes git URLs only); apps on 0.81 use the git tag, as every app outside the repository does.

## Known limits

- `enrollForResult(token, label)` with another block's label stores the
  identity under that label but still enrolls through the default block's
  enrollment endpoint and CA pins (the library's behaviour).
- The relaxation acknowledgement is a manifest value, so a dependency's manifest
  could add one when the app wrote none. The start log line lists the
  acknowledged entries; the Expo plugin removes such a line when
  `acceptFileRelaxations` is not set. A bare app can add the same line itself:
  `<meta-data android:name="io.github.umutcansu.pinvault.ACCEPT_FILE_RELAXATIONS" tools:node="remove"/>`
  (with `xmlns:tools="http://schemas.android.com/tools"` on `<manifest>`).
- An endpoint with a query string cannot be written in the native file; in a
  release build such a value from JS is refused.

- Android 9 **emulator** images: their software keymaster (`keymaster@3.0`)
  crashes while attesting a key made with `requireUnlockedDevice` (SIGSEGV in
  `build_auth_list`); the keystore daemon then keeps a dead connection and every
  Keystore operation fails until it is restarted. Turn `requireUnlockedDevice`
  on for release builds / real devices only (the sample does).
- iOS: RN's https answers are delivered after the whole (bounded) body is read,
  and a WebSocket presents no client certificate (above). The WebSocket hook
  expects SocketRocket 0.7's designated initializer; another shape reads as
  not pinned.
- Android: the networking hooks are detected by reading three private fields
  of React Native (`OkHttpClientProvider.factory`,
  `NetworkingModule.customClientBuilder`, `WebSocketModule.customClientBuilder`;
  the same in 0.81 and 0.87, the consumer R8 rules keep them). A
  React Native version that renames them reads as "could not be read", which
  counts as not pinned.
