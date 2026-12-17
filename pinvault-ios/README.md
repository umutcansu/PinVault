# PinVault for iOS

The iOS counterpart of the Android library: dynamic certificate pinning with a
signed, remotely updated pin config, mTLS enrollment with a Secure Enclave key,
signed and encrypted vault files, and device attestation — against the same
server and wire protocol as Android ([`SERVER_IMPLEMENTATION_GUIDE.md`](../SERVER_IMPLEMENTATION_GUIDE.md)).

- Swift 6, iOS 14+ (macOS 13+ builds too, for the tests). No third-party dependencies.
- Same names as Android: `PinVault`, `PinVaultConfig`, `ConfigApiBlock`, `VaultFileConfig`,
  `InitResult`, `ClientCertEnrollmentResult`, … Kotlin `suspend` functions are `async`.
- How each Android piece maps to iOS, and every wire addition: [`PORTING.md`](PORTING.md).

## Install

Swift Package Manager, from the repository root (`Package.swift` lives there):

```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/umutcansu/PinVault.git", from: "2.20.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [.product(name: "PinVault", package: "PinVault")]),
]
```

In Xcode: *File → Add Package Dependencies…* with the same URL, product `PinVault`.
(`PinVaultE2E` is the sample app's test-control glue; apps do not link it.)

Info.plist:

| Key | Why |
|---|---|
| `BGTaskSchedulerPermittedIdentifiers` = `io.github.umutcansu.pinvault.refresh` | periodic config updates while the app is in the background (`schedulePeriodicUpdates`) |
| `UIBackgroundModes` = `fetch` | the same |
| `NSFaceIDUsageDescription` | vault files locked behind the screen lock (`userAuth`) |

While the app runs, the periodic update needs neither key: it runs once per
interval, and at once when the app comes to the front with an update overdue.
The two keys add the time the app spends in the background, and there iOS
decides when (often hours later, never for an app the user swiped away): the
interval is exact only while the app is open. Before 2.15.1 a device whose
background request was accepted updated once at start and then only when iOS
ran the background task. A device clock set back behind the last update (a
clock that ran ahead and was corrected) delays the next one by one interval at
most.

Keep App Transport Security on (no `NSAllowsArbitraryLoads`): PinVault only speaks HTTPS.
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
For App Attest add the *App Attest* capability (`com.apple.developer.devicecheck.appattest-environment`).

## Quick start

```swift
import PinVault

// At launch (App.init or application(_:didFinishLaunchingWithOptions:)).
PinVault.shared.registerBackgroundTask()

let config = try PinVaultConfig.Builder()
    .configApi("default-tls", url: "https://api.example.com:8081/") { block in
        block.bootstrapPins([
            HostPin(hostname: "api.example.com", sha256: [primaryPin, backupPin]),
        ])
        block.signaturePublicKeys(signingKey, backupSigningKey)
        block.serverScope("default-tls")
    }
    .build()

let result = await PinVault.shared.start(config: config)
guard case .ready(let version) = result else { /* fail closed: no pinned traffic */ return }

// Pinned requests (pin check, attestation token, pin-mismatch recovery):
let (data, response) = try await PinVault.shared.session().data(from: URL(string: "https://api.example.com/v1/me")!)
```

`start` fails closed: until it returns `.ready`, every pinned session refuses.
The panel's setup wizard writes this code with your server's values (choose *Swift (iOS)*).

### Or start from a security file (2.13.0)

Instead of a config built in code, ship `pinvault_security.json` (the format of
the React Native / Flutter bridges' native security file) at the top of the app
bundle and start from it:

```swift
guard case .ready = await PinVault.shared.start() else { return }
// with options: PinVault.shared.start(options: SecurityFileOptions(includeOptional: ["default-mtls"]))
```

Pins, signing keys, URLs, scope and the `require` protections come only from the
file; `SecurityFileOptions` carries what is not a trust anchor (device alias,
listeners, guard, `includeOptional` for a block marked `"optional": true`). The
file is plain ASCII and its URLs are `https://host[:port][/path]`; a missing or
broken file fails the start with the JSON path it refused. A block the file
relaxes (`allowUnsigned`, `allowUnpinnedConfigApi`, `allowServerGeneratedKey`)
starts in a release build only when the code names it:
`SecurityFileOptions(acceptFileRelaxationsInRelease: ["block-id"])` — "release"
means the library was compiled without `DEBUG`. A token that arrives by QR code
or link goes through `EnrollmentLink.parse(text)`. From 2.14.0 a block may also
give `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
`vaultReportEndpoint` (paths under the block's `url`: no leading `/`, only
`A-Z a-z 0-9 . _ ~ - /`, no `.`, `..` or empty segment; `clientCertEndpoint`
not ending in `/`) and `clientCertLabel` (1–128 printable ASCII, not starting
with `host_` — from 2.15.0 every block is held to that, `build()` and start
included); a start from the file
applies them, and left out the library defaults apply. Details and the Android
counterpart: the repository [README](../README.md#or-start-from-a-file).

### Your own URLSession configuration

```swift
let configuration = URLSessionConfiguration.ephemeral
configuration.timeoutIntervalForRequest = 15
let session = PinVault.shared.applyTo(configuration)   // pinning + token + recovery over your settings
```

The pinned session drops any `URLProtocol` in `protocolClasses` (from 2.19.0):
a custom protocol answers the request itself, with no TLS handshake and no pin
check. Your configuration object is left as it is.

Do not keep your own `URLSession` around the configuration: URLSession reuses
pooled connections without checking their certificates again, so PinVault
rebuilds its sessions whenever pins, identities or routing change. Use the
returned `PinnedSession` for every request.

A pinned session sends over TLS only. An `http://` request (or a `ws://`
socket) fails with `PinVaultError.io` before anything is sent: the pin check is
a check of the server's certificate, and a plain connection has none. A
redirect from `https` to `http` is not followed either, the 3xx is returned and
your code decides. That holds for `session()`, `session(settings:)` and
`applyTo` alike. `followCleartextRedirects` (on `applyTo` and
`HttpConnectionSettings`) used to opt in to such redirects; it is still accepted
and no longer has an effect.

### Pinned WebSockets

A `wss://` socket rides the same TLS machinery as `session()` — server-trust
pinning **and** mTLS (client certificate) — instead of the lower-level
`evaluateServerTrust` hook, which has no client-certificate path:

```swift
let task = try await PinVault.shared.session().makeWebSocketTask(
    for: URLRequest(url: URL(string: "wss://api.example.com/ws")!))
task.resume()
task.receive { result in /* frames; a clean close leaves task.closeCode != .invalid */ }
task.send(.string("hello")) { _ in }
```

The request's headers (an `Authorization`, a token) and timeout go into the
upgrade request. For a token host of an attesting block the upgrade also
carries `PinVault-Token` (and `PinVault-Proof` with `proofOfPossession()`), as
OkHttp's `newWebSocket` does on Android: `webSocketTask(for:)` adds a token
already held (without one it starts an attestation and the socket goes
without), `try await session.makeWebSocketTask(for:)` attests first when no
token is held. A socket the library does not open (SocketRocket,
`NWConnection`) gets the same headers from
`PinVault.shared.webSocketUpgradeHeaders(for:)`. Fail closed: before `start` (or after a failed one) the call
throws, and a `resolve(host:to:)` entry for the host refuses the socket: a
WebSocket task connects to its URL's own host and cannot be pointed elsewhere.

The upgrade is checked against the live config, as a request is: an expired
config or a `reset()` refuses it. A socket refused for its pins asks for a
config refetch within the same budget as a request (2.17): `try await
makeWebSocketTask(for:)` waits for it and opens the socket once more when it
was refused before opening, the synchronous `webSocketTask(for:)` starts the
refetch for the next socket, and a socket refused in its handshake leaves the
fresh config for the app's next attempt. Android retries the upgrade itself,
as OkHttp lets it.

### Hosts that resolve elsewhere

The counterpart of OkHttp's `Dns`: the request goes to the given address,
while the pin lookup, the hostname check and the client-certificate choice use
the original name.

```swift
PinVaultConfig.Builder().resolve(host: "api.internal.example", to: "10.0.0.12")
```

### Which networking libraries are pinned

Pinned: requests through `PinVault.shared.session()`, `session(settings:)` and
the session `applyTo(configuration)` returns. **Not pinned:** `URLSession.shared`
or any `URLSession` of your own, `AsyncImage`, `WKWebView`, SDWebImage (and the
React Native / Flutter image libraries built on it). Nothing warns you when a
request goes out unpinned.

Alamofire and Kingfisher open their own `URLSession`, so they cannot use the
pinned session. They can hand each TLS handshake to
`PinVault.shared.evaluateServerTrust(_:host:port:)`, the trust decision of
`session()`. The glue code is in
[`sample-client-ios/NetworkLibraries`](../sample-client-ios/NetworkLibraries): copy
the file you need and `PinVaultRecoveryGate.swift` into your app. PinVault
itself does not depend on either library.

```swift
// After `await PinVault.shared.start(config:)` returned `.ready`.

// Alamofire: PinVaultAlamofire.swift
let session = PinVaultAlamofire.makeSession()
let text = try await session.request("https://api.example.com/v1/me").serializingString().value

// Kingfisher: PinVaultKingfisher.swift (the downloader holds it weakly: keep it)
let pinning = PinVaultKingfisher()
pinning.install()          // KingfisherManager.shared: KFImage, imageView.kf.setImage
```

Both judge every handshake with the live config's pins, fail closed before
`start`, and on a refused handshake fetch the config once and retry when it
changed (the server's certificate changed). A refused handshake is something
anyone on the network path can cause, so `PinVaultRecoveryGate` bounds those
fetches: 6 per 5 minutes in all, none for a host after 3 that brought nothing
new until 5 minutes have passed, and requests refused together share one. They are tested against the
demo-server on the simulator: the right pin passes, a wrong pin is refused,
and after the server gives the host a new certificate the next request
recovers.

What `evaluateServerTrust` does **not** give these libraries, compared with
`session()`:

- **No client certificate.** A host that requires mTLS fails; use `session()` for it.
- **No re-check of open connections.** URLSession reuses kept-alive connections
  without a new handshake, so after a pin update build a new Alamofire
  `Session` (from `PinVault.shared.setOnUpdateListener` on `.updated`) and give
  Kingfisher's downloader a new `sessionConfiguration`.
- **No `PinVault-Token`** (attestation): call `fetchAttestationToken` in a
  `RequestAdapter` of your own if a host needs it.
- **No refusal of plain `http://`**: Alamofire and Kingfisher send it as is.
- **Alamofire passes no port.** 443 is assumed; for a config entry written as
  `host:port` give the port: `PinVaultAlamofire.makeSession(ports: ["api.example.com": 8443])`.
  Kingfisher passes the real port.

Run the tests (demo-server running, a simulator id):

```bash
cd sample-client-ios/NetworkLibraries && xcodegen generate
TEST_RUNNER_PINVAULT_HOST=<the Mac's LAN address> xcodebuild test -project NetworkLibrariesDemo.xcodeproj \
  -scheme NetworkLibrariesDemo -destination 'platform=iOS Simulator,id=<udid>'
```

## mTLS enrollment

The identity key is a P-256 key made **in the Secure Enclave** (a software
Keychain key only where there is no Secure Enclave; `requireHardwareBackedKeys()`
refuses that). The private key never leaves the device; the CSR, the
verification code and the refusal reasons are the Android ones.

```swift
switch await PinVault.shared.enrollForResult(token: tokenFromYourBackend) {
case .enrolled(_, let level):           print("enrolled, key in", level?.wireName ?? "?")   // secure_enclave
case .pending(_, _, _, _, let code):    show(code)                                  // admin approval
case .refused(let reason, _, _, let message): show(reason, message)
case .failed(let message, _):           show(message)
}
```

The device id is `identifierForVendor` (lowercased) as it was first read on this
install. The library keeps it next to the client certificates (excluded from
backup, deleted with the app) and sends that value from then on, because the server
binds it to the certificate at enrollment and Apple changes `identifierForVendor`
when a build is installed from Xcode or ad hoc over another one. A reinstall, a
restore or a new phone starts with a new id and a new enrollment. Before the first
unlock after a restart no id is sent and `enroll` fails until the device is
unlocked. Renewal, the recovery door, revocation and "forget identity" behave as
on Android; a `ClientCertRenewal` event with `.deviceIdNotBound` means the server
refuses the device id for this certificate (GUIDE, "When the device id is not the
certificate's").

`await PinVault.shared.deviceId()` returns that id (`nil` while it cannot be read,
before the first unlock). Use it to show the id or to bind an enrollment token to
the device, in place of reading `identifierForVendor` yourself: the two differ once
iOS changed the vendor id under an install.

## Vault files

```swift
PinVaultConfig.Builder()
    .vaultFile("feature-flags") { file in
        file.endpoint("api/v1/vault/feature-flags")
    }
    .vaultFile("api-secret") { file in
        file.endpoint("api/v1/vault/api-secret")
        file.accessPolicy(.tokenMtls)
        file.encryption(.userAuth)
        file.userAuth(.required)
    }

_ = await PinVault.shared.fetchFile("api-secret")
let unlocked = await PinVault.shared.unlockFile(
    key: "api-secret",
    prompt: VaultFileUnlockPrompt(title: "Open the secret", description: "Face ID or passcode")
)
if case .unlocked(_, _, let bytes) = unlocked { use(bytes) }
```

- Signatures, versions, offline age and wipe-on-revocation work as on Android.
- `end_to_end` and `user_auth` files are wrapped for an RSA-2048 key in the
  Keychain (the Secure Enclave holds no RSA keys). iOS registers its keys as
  `RSA-OAEP-SHA256-MGF1-SHA256`: Apple's OAEP uses MGF1-SHA256, so the server
  wraps for iOS keys with it (Android keys stay `RSA-OAEP-SHA256`, MGF1-SHA1).
- The screen-lock key is `SecAccessControl(.userPresence)`; `unlockFile`
  evaluates `.deviceOwnerAuthentication` and opens the key with that context
  (one Face ID / passcode prompt). Enrolling a new face or finger does not
  retire that key; removing the passcode does.
- **Biometrics only** (MASVS L2, MASTG-TEST-0064): `PinVaultConfig.Builder()
  .userAuthBiometricOnly()` (= `.userAuthStrength(.biometricCurrentSet)`) makes
  the key with `.biometryCurrentSet` and evaluates
  `.deviceOwnerAuthenticationWithBiometrics`: no passcode fallback ("Enter
  Passcode" cancels), and the key dies with the enrolled set — a new or
  removed face or finger makes the next `unlockFile` return `.invalidated`,
  every locked copy is deleted and `fetchFile` downloads them again with a new
  key (which the server registers anew, under its replacement rules). A device
  without biometrics counts as having no screen lock for `userAuth` files
  (`.required` files are not stored); a biometric lockout makes the unlock fail
  until the user unlocks the device with the passcode. One key serves every
  locked file, so this is a config-wide choice; the default stays biometrics
  or passcode.
- Stored files live under `Library/Application Support/pinvault/`, encrypted,
  excluded from backups; their keys are `ThisDeviceOnly` Keychain items,
  wrapped by a Secure Enclave key (`SecureEnclaveKeyWrap`): a Keychain dump of
  a jailbroken phone reads only ciphertext, and the keys open on this device
  only. Keys written by earlier versions are wrapped the first time they are
  read; where no Secure Enclave key can be made they stay as they were.
  Going back to an older version of the library starts the stores empty.
- The `end_to_end` RSA key cannot be wrapped that way (the Secure Enclave holds
  no RSA keys): on a jailbroken phone a Keychain dump can copy it. Use
  `user_auth` (screen lock) for content that must not leave the device.
- **Putting an older container back** (a jailbroken phone, a restored copy of
  the app's files) would set the replay watermarks and the trusted clock back
  with it. iOS also keeps them in a `ThisDeviceOnly` Keychain item outside the
  container (`WatermarkMirror`) and reads the higher of the two, so an older
  signed config is not accepted again. Old vault copies stay readable until
  their `maxOfflineAge`, measured on that clock; set it for files where that
  matters.
- **The newest signing-key set applied** is kept in that Keychain item too, as
  a floor: below it nothing verifies (configs, stored configs, vault files)
  until a response brings a set at least as new — a container put back from
  before a rotation does not bring revoked keys back. The floor is the block's
  (it stays when the block points at another server) and holds while the
  recovery keys stay the same; an update with other recovery keys starts again
  from the set in force at its first sync. Two limits: in the moment between
  such an update and its first sync there is no floor; and blocks that share
  recovery keys should each set `serverScope`, so a set made for one block is
  never taken by another.

## Attestation

`block.attestation()` turns it on, exactly as on Android. The report carries
`device.platform: "ios"` and iOS signals (jailbreak artefacts, simulator,
debugger, hooking libraries, app identity, installer); when the app names no
verdict provider, PinVault adds its own App Attest provider (`AppAttestVerdictProvider`).

```swift
let token = await PinVault.shared.fetchAttestationToken(host: "api.example.com")
```

For enrollment, `.integrityTokenProvider(AppAttestIntegrityTokenProvider())`
sends an App Attest attestation bound to the request.

What it does and does not prove: App Attest proves the request came from your
genuine app on genuine Apple hardware. It does not prove that the device is not
jailbroken, and the jailbreak / hooking probes run inside the app, where an
attacker with a jailbroken device can hook them. For high-value apps add a RASP
product and wire its verdict into `environmentGuard`. On the server, App Attest
also stands in for the Android Key Attestation chain under the `enforce`
settings (`ATTESTATION.md` §12).

### When the trust check is skipped (2.8.1)

Generic certificate-validation killers (the "SSL kill switch" tweaks) answer
URLSession's server-trust challenge inside CFNetwork, before PinVault's session
delegate, so the pins are never matched. A pinned session counts the challenges
it was asked; a request that completes over a TLS connection the delegate never
saw fails with `PinVaultError.sslHandshake` (cause `.security`, "made without
PinVault's trust check"), a `wss://` socket that opened that way is cancelled,
and the host goes into every later attestation report as `hooking_framework`
evidence `tls-unverified:<host>`. Like the other probes this runs in the app and
can be defeated there, but the published tools no longer work unnoticed.

What stays safe even with the check bypassed: signed configs (verified with
CryptoKit, which these tools do not touch) cannot be replaced, the Secure
Enclave identity cannot be used by a proxy, and `end_to_end` / `user_auth` vault
files stay encrypted for the device. Ordinary app traffic to plain TLS hosts is
what such a tool exposes.

## Platform differences

| | Android | iOS |
|---|---|---|
| Identity key | Keystore (StrongBox / TEE), key attestation chain | Secure Enclave; App Attest instead of a chain |
| Device id | `ANDROID_ID` | `identifierForVendor` |
| Encrypted stores | Keystore AES / HMAC keys, `shared_prefs` XML | Keychain keys (`ThisDeviceOnly`, wrapped by the Secure Enclave), plist under Application Support |
| Replay watermarks | in the encrypted store (a restored store sets them back; the server's `config_rollback` flag sees it) | also mirrored in the Keychain, outside the container |
| Vault device key | Keystore RSA, OAEP MGF1-SHA1 | Keychain RSA, OAEP MGF1-SHA256 |
| Periodic updates | WorkManager | in the process while the app runs (every interval, and when it comes to the front with one overdue), `BGTaskScheduler` while it is in the background |
| 403 on mTLS listeners | read as is | URLSession hides it; the library asks for `409` + `X-PinVault-Status: 403` (`forbidden-as-409`) |
| Custom DNS | OkHttp `Dns` | `resolve(host:to:)` |

## Tests

```bash
sh pinvault-ios/scripts/test.sh <simulator udid>
```

It runs `swift test` on the Mac, the package tests on the simulator, and the
two app-hosted Keychain suites (SwiftPM's test runner has no Keychain access on
the simulator). Without a simulator id it runs the Mac suites only. The test
fixtures are throwaway keys and certificates (`Tests/PinVaultTests/Fixtures/README.md`).

Runtimes: CI should run the simulator suites on the **oldest iOS runtime Xcode
still ships (18.0)** and on the **current one**, so that Keychain behaviour that
differs between versions is covered where it can be (simulators for iOS 14 to
17 no longer run on a current Mac, so the library's calls there are checked by
compiling for those versions and by reading Apple's sources rather than by
running them). `PKCS12ImportKeychainTests` in the identity
host suite is the one that depends on it: it checks that opening a PKCS12
(`SecPKCS12Import`, with `kSecImportToMemoryOnly` on iOS 18+ and without it
before, as iOS 14–17 get it) leaves nothing in the Keychain and opens the same
bundle again and again. Apple's header documents memory-only as the iOS default
on every version; the test makes sure a runtime does not drift from that.

iOS 14 and 15: the library compiles for both (device and simulator targets,
no warnings) and nothing in it runs there in the tests. Two things differ on
iOS 14: the certificate path a trust check built is read with
`SecTrustGetCertificateAtIndex` (`TLS/TrustChain`; `SecTrustCopyCertificateChain`
came with iOS 15, and a test holds the two readers to the same path), and
Swift's concurrency library is not part of the system, so Xcode puts a copy in
the app. Xcode 27 builds apps for iOS 15 and later, so an app that keeps
iOS 14 builds with Xcode 26; Apple limits the iOS 15 and 16 simulators to
macOS 26 and the iOS 14 ones to macOS 13.3. A device with that iOS is the
only place to see the library run on it.

End to end against the sample host, with the SwiftUI sample app
([`sample-client-ios/`](../sample-client-ios)): `cd sample-e2e && npm run test:ios`
([`sample-e2e/SETUP.md`](../sample-e2e/SETUP.md), iOS section).
