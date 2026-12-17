<div align="center">

# 🔐 PinVault

**Certificate pinning you can change without shipping an app update.**

Signed pins from your own server, mTLS with keys that never leave the phone,
versioned files only your devices can open, and attestation that tells your
app from a script — for Android, iOS, React Native and Flutter.

[![Maven Central](https://img.shields.io/maven-central/v/io.github.umutcansu/pinvault?label=Android)](https://central.sonatype.com/artifact/io.github.umutcansu/pinvault)
[![SwiftPM](https://img.shields.io/badge/iOS-SwiftPM%202.21.0-F05138?logo=swift&logoColor=white)](pinvault-ios/README.md)
[![npm](https://img.shields.io/npm/v/@umutcansu/react-native-pinvault?label=React%20Native&logo=react)](https://www.npmjs.com/package/@umutcansu/react-native-pinvault)
[![pub.dev](https://img.shields.io/pub/v/pinvault_flutter?label=Flutter&logo=flutter)](https://pub.dev/packages/pinvault_flutter)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Quick start](#quick-start) · [Features](#what-you-get) · [How it works](#how-it-works) · [Guide](GUIDE.md) · [Setup guide](SETUP.md) · [Server](#the-server) · [Changelog](CHANGELOG.md)

</div>

---

## Why PinVault

Pinning stops a man-in-the-middle, but hard-coded pins have a cost: when the
server's certificate changes, every installed app stops working until users
update. So teams either skip pinning or live in fear of certificate renewals.

PinVault moves the pins to your server and keeps the safety:

- 📦 **Pins ship in the app only as a starting point.** After that the app
  fetches a **signed** pin list and checks the signature with a key compiled
  into the app. A server that is broken into cannot hand out pins it did not sign.
- 🔄 **Rotate certificates any time.** Add the new pin, wait for devices to pick
  it up, switch certificates. No release, no store review.
- 🛡️ **Fail closed.** No valid config, no traffic. An expired, replayed or
  downgraded config is refused; pinning never falls back to the system's trust.
- 🔌 **Server-agnostic.** Use the reference server (Docker, dashboard included),
  implement two endpoints in your own backend, or run fully offline with static pins.

> **Latest release: 2.21.0** — security fixes from an outside review and the
> scan after it. See MIGRATION.md before upgrading:
>
> - **React Native:** on iOS a `WebSocket` may not set `Host`, `PinVault-Token`
>   or `PinVault-Proof`; on both platforms a method or header that would write
>   request lines of its own fails before it is sent.
> - **Server, two-person approval:** a vault token, a certificate or an
>   enrollment token request runs only while the file or identity its card
>   names is unchanged (`409 change_stale`); a settings import does not open a
>   vault file that was saved again.
> - **Server:** a client id may not be the device id another active identity is
>   enrolled for (`409 device_already_enrolled`); the audit chain keeps its
>   separator out of the fields.
> - **iOS:** `PinVault.shared.deviceId()` is new; the React Native and Flutter
>   iOS bridges use it and need this release of the iOS library.
>
> **2.20.0** — the device id stays put. iOS keeps the id it
> sends from its first read for the life of the install: Apple changes
> `identifierForVendor` when a build is installed from Xcode or ad hoc over
> another one, and an mTLS Config API then refused vault files and key
> registration for the certificate enrolled under the old id. On Android and
> iOS, when the server does not bind the device id to the certificate
> (`403 device_identity_mismatch`), the app now hears it once as
> `ClientCertRenewal` with the new status `DEVICE_ID_NOT_BOUND`; nothing is
> deleted. A `when` / `switch` over that status without a default branch needs
> the new case. See MIGRATION.md.
>
> **2.19.0** — fixes from an outside security review. Every
> signed JSON (config, view, signing-key set) is read by one rule on the server,
> Android and iOS: a payload naming a member twice, a quoted number or a
> `configApiId` that is not a string is refused (iOS read the first of two equal
> members, Android the last). A token bound to the device takes a device id back
> from an identity that only claimed it, an administrator's `forcePass` reaches
> only a proven device over mTLS, and `DEVICE_ID_BINDING=proven` asks for proof
> everywhere. Vault policy and delete approval cards go stale when the file
> changed; a signing-key set may not jump more than a million versions; a stored
> vault copy keeps one signature per key; iOS `applyTo` drops the app's
> URLProtocols; only the library's own token reaches a token host, and React
> Native's fetch refuses a caller's `Host`. See MIGRATION.md.
>
> **2.18.0** — post-quantum readiness and a faster server.
> One rule reads signing keys on the server and in both libraries (EC P-256,
> P-384 or P-521, the curve named, the point uncompressed); the libraries verify
> a P-384 / P-521 key's own digest and skip a key kind they do not know in a
> signing-key set; vault files keep their signatures across a signing-key
> rotation. Server: P-384 signing keys, CAs and recovery-key generations as
> options, a runtime JDK of choice (on JDK 27 every listener speaks the hybrid
> post-quantum TLS key exchange), `--preflight` (`./scripts/preflight.sh`) to
> check an upgrade against a copy of the data first, and SQLite connections kept
> open (about a third less CPU per device round). Fixes from the security review
> of everything after 2.17.1. See MIGRATION.md before upgrading the server.
>
> **2.17.1** — the 2.17.0 libraries on every channel (2.17.0
> reached Maven Central only): Swift package tag, npm and pub.dev too. The
> server's vault file migrations are now V36 and V37 (see MIGRATION.md).
>
> **2.17.0** — Android and iOS behave the same at start,
> reset and recovery: a config refused at start, a reset or a failed start no
> longer leaves a client that pins; `maxRetryCount` reaches the Config API
> blocks; a config the health check refused never comes up again; WebSocket
> upgrades are checked against the live config and recovered as requests are.
> Server: revoking an identity cuts off the device its enrollment proved;
> vault text files can be edited, versioned and aliased in the dashboard. See
> MIGRATION.md for the behaviour changes.
>
> **2.16.0** — the iOS library supports iOS 14 and later (was
> 16; React Native apps need iOS 15.1, Flutter apps iOS 15, their frameworks'
> own minimums), and a clock set back no longer stalls the iOS periodic update
> (2.15.1 only). iOS 14 and 15 are compiled for, not run on a device.
>
> **2.15.1** — iOS: the periodic update runs once per interval
> while the app is open and at once when the app comes to the front with one
> overdue (a device used to update at start and then only when iOS ran the
> background task). React Native and Flutter apps on iOS get it with the core.
>
> **2.15.0** — fixes from the security review of 2026-12-03 (no
> high finding): the library checks every block's client certificate label
> itself (1–128 printable ASCII, never `host_…`), `clientCertEndpoint` never asks
> for `…//renew`, and the server's settings import shows every value on the
> approval card and refuses to write once anything it read has moved. Code with
> an unusual label: read [MIGRATION.md](MIGRATION.md) first.
>
> **2.14.0** — React Native and Flutter release builds take the
> last trust-related values from the native security file: a relaxation the file
> states (`allowUnsigned`, `allowUnpinnedConfigApi`, `allowServerGeneratedKey`)
> needs the app's native acknowledgement, and a block's four endpoints and its
> client certificate label are new optional file keys that the bundle can only
> repeat. Native apps that start from the file use those keys too. Bridge apps:
> read [MIGRATION.md](MIGRATION.md) before upgrading (a release build may refuse
> to start).
>
> **2.13.0** — an app can start from a security file
> (`pinvault_security.json`, the bridges' native file format) instead of a config
> built in code, and a security review of that reader, of the server's backup pins
> and of the React Native / Flutter bridges: one file means the same on every
> platform, the bridges take block order and fixed values from the file, and a
> trusted CA's pin is never stored as a site's backup. Bridge apps: read
> [MIGRATION.md](MIGRATION.md) before upgrading (the native file and JS / Dart
> input are held to stricter rules).
>
> **2.12.1** — the server starts with
> `-XX:-UseBASE64Intrinsics` against CVE-2026-114938 ("Java4Shell", OpenJDK's
> Base64 decoder on x86-64 CPUs with AVX-512 VBMI); a server started some other
> way needs the flag too (SECURE_OPERATIONS.md). No library or bridge changes.
>
> **2.12.0** — fixes from a second security review and a
> scanner round (OWASP ZAP, nuclei, testssl, MobSF): a deleted vault file takes
> its tokens with it, accepted renewal requests never renew again, a client
> certificate that expired after the handshake is refused per request, every
> read-then-write transaction takes the write lock up front, the server refuses
> TLS renegotiation and SHA-1 signatures, a stored vault copy below its version
> floor is refused when it is read, and `ADMIN_WRITES_FROZEN` still lets an
> administrator revoke a device. React Native iOS release builds refuse
> `http://` / `ws://` like Android, and React Native / Flutter release builds
> take a vault file's Config API from the native file. Breaking changes: see
> [MIGRATION.md](MIGRATION.md). See [CHANGELOG.md](CHANGELOG.md).
>
> **2.11.0** — fixes from a full security review: an
> approval card's scope is now the scope that is written, pinned clients send
> over TLS only and keep the app's headers on WebSocket and cached redirects,
> vault files keep a version floor, iOS refuses a block without a signing key,
> per-device rate limits no longer stop counting above 10 000 devices, and the
> server runs SQLite in WAL mode. React Native / Flutter release builds take a
> vault file's keys only from the native file and run every Config API it
> declares. Breaking changes: see [MIGRATION.md](MIGRATION.md).
> See [CHANGELOG.md](CHANGELOG.md).
>
> **2.10.0** — four more approval cards go stale when what
> they act on moved in between, signing-key sets must name their Config APIs
> (`ALLOW_UNSCOPED_KEY_SETS` for the old behaviour), vault content at rest is
> bound to its file, a re-enrolled device can attest again, and on Android a
> redirect to another origin no longer carries the app's headers or body.
> React Native / Flutter release builds take more from the native security
> file: the health endpoint, vault files, the expired-config grace and the
> unpinned-networking switches (see [MIGRATION.md](MIGRATION.md)).
> See [CHANGELOG.md](CHANGELOG.md).
>
> **2.9.1** — a vault file the device could not store no
> longer costs it the copy it had (a custom `VaultStorageProvider.save` must
> now throw on failure), host client certificates load at every start, the
> server refuses to start when key files it made are missing
> (`ALLOW_KEY_REGENERATION` to make them again on purpose), and client ids
> that differ only in letter case no longer touch each other's certificate.

## What you get

| Feature | What it does |
|---|---|
| 📌 **Dynamic pinning** | Signed remote pin config, per-host versions, backup pins, issuer pins that survive leaf renewals (and say so: a CA pin trusts that CA's key), automatic recovery after a pin mismatch, periodic background refresh. |
| 🪪 **mTLS identity** | The device makes its own key in the Keystore / Secure Enclave and gets a certificate from a CSR. One-time tokens, one code for a whole fleet, or admin approval with a verification code. Renews itself. |
| 🗂️ **Vault files** | Remote, versioned files (ML models, feature flags, secrets): signed, encrypted at rest, optionally encrypted for one device, or locked behind the screen lock. The dashboard keeps the last 20 versions with "go back to this version", can edit a text file in place (JSON / XML checked as you type), and gives files aliases, display names and descriptions. |
| ✅ **Attestation** | Approov-style: the app reports on itself and the device, your server decides, and only a passing app gets pins and a short-lived `PinVault-Token`. Play Integrity and App Attest as optional second opinions. |
| 🧱 **Hardening** | Hardware-backed keys only, keys that work only while the phone is unlocked, pin **and** CA for public hosts, a hook for your root / jailbreak detection. On iOS the library notices when a trust-bypass hook answered the TLS challenge before its own check, refuses that connection and reports it. |
| 🖥️ **Reference server** | Ktor + Docker with a web dashboard: pins, certificates, enrollment, vault files, audit log, two-person approval, a setup wizard that writes your app's config. |

## The dashboard

The reference server's web dashboard (TR/EN). Every action here is also an
API call, documented at `/docs`.

| | |
|---|---|
| ![A host's page: version, pins, certificate, mock server, client certificate, change history](docs/screenshots/host-detail.jpg) | ![The pins of a host added from a URL: the backup pin is labelled as the issuing CA's, with the warning](docs/screenshots/host-pins.jpg) |
| **A host.** Version, pins, the certificate the server holds for it, its mock listener, its client certificate, the change history. | **Pins of a host added from a URL.** The second pin is the issuing CA's, and the page says what that means. |
| ![Adding a host from a URL: the warning about the CA backup and the optional second pin](docs/screenshots/add-host-from-url.jpg) | ![The setup wizard: 15 production checks with the .env lines that fix them](docs/screenshots/setup-wizard.jpg) |
| **Add a host from a URL.** A handshake, the pins, and the choice of what the backup pin trusts. | **Setup wizard.** Fifteen production checks with the `.env` line that fixes each, then the app's configuration generated from the server's values. |

![The audit log: an append-only, hash-chained list of every admin action](docs/screenshots/audit-log.jpg)

**Audit log.** Every admin action, append-only and hash-chained; *Verify Chain* recomputes it.

**Vault files.** Upload a file, see which devices fetched which version, issue
per-device tokens. A file switched to "editable in the dashboard" opens as text
(up to 256 KiB, every read audited): **Save** writes the next version and is
refused if someone saved in between, **Save as** makes a new file with the same
policy. Every file keeps its last 20 versions (within 32 MiB), each with size,
date and SHA-256, and **Go back to this version** publishes an old one as a new
version (an approval card when two-person approval is on). An alias lets
devices reach a file under a second name.

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant App as Your app + PinVault
    participant Cfg as PinVault server
    participant API as Your API

    App->>Cfg: Fetch pin config (connection pinned with the bootstrap pins)
    Cfg-->>App: Signed config {pins, issuedAt, expiresAt}
    Note over App: Signature, freshness and replay checks,<br/>then stored encrypted
    App->>API: Every request, pinned
    API-->>App: Response
    Note over App,Cfg: Certificate rotated? A new signed config<br/>reaches the app — no app update
```

### Animation and films

How PinVault works, step by step: an interactive walkthrough of every
request, four short films and a recorded walkthrough of the dashboard, in
English and Turkish. Everything on one
page: [▶ films page](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html). The links open through raw.githack.com, which
first shows a one-click notice ("Open the page"). How to edit and re-render
them: [`docs/animation/`](docs/animation/README.md).

| What | English | Türkçe |
|---|---|---|
| Step-by-step request flow: 15 chapters, 100 steps, in any browser | [▶ open](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/pinvault-request-flow.en.html) | [▶ aç](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/pinvault-request-flow.tr.html) |
| Presentation (9:58): the purpose, what PinVault adds, the whole flow | [▶ watch](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#presentation) | [▶ izle](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#sunum) |
| Explainer (2:49): the problem, the three layers, a certificate's lifetime | [▶ watch](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#how-it-works) | [▶ izle](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#nasil-calisir) |
| End to end (3:16): from the server's first start to the first protected call | [▶ watch](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#end-to-end) | [▶ izle](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#bastan-sona) |
| Setup wizard (3:32): the four-step production checklist, row by row, with the reason for each | [▶ watch](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#setup-wizard) | [▶ izle](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#kurulum-sihirbazi) |
| Setup in the dashboard (6:35): the real panel, click by click, from the API key to the generated code | [▶ watch](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#setup-in-the-dashboard) | [▶ izle](https://raw.githack.com/umutcansu/PinVault/main/docs/animation/films.html#panelde-kurulum) |

## Quick start

Pick your platform. The three libraries share the same names, the same
behaviour and the same server, so you can move between them freely.

### 1. Install

<details open>
<summary><b>Android</b> · Kotlin / Java</summary>

```kotlin
// build.gradle.kts
dependencies {
    implementation("io.github.umutcansu:pinvault:2.21.0")
}
```

minSdk 24, JDK 17, OkHttp 4. Java callers: see [the guide](GUIDE.md#2b-initialize-v2-dsl--java-consumers).

</details>

<details>
<summary><b>iOS</b> · Swift</summary>

```swift
// Package.swift — or Xcode: File → Add Package Dependencies…
.package(url: "https://github.com/umutcansu/PinVault.git", from: "2.21.0")
```

iOS 14+, Swift 6, no third-party dependencies. Info.plist keys for background
refresh and Face ID: [`pinvault-ios/README.md`](pinvault-ios/README.md#install).
Xcode 27 builds apps for iOS 15 and later; an app that keeps iOS 14 builds with
Xcode 26. A native app that takes PinVault through CocoaPods (`PinVault.podspec`
says iOS 14) on Xcode 27 lets the pod inherit the app's target, or Xcode refuses
the pod:

```ruby
post_install do |installer|
  installer.pods_project.targets.each do |target|
    target.build_configurations.each do |config|
      config.build_settings.delete 'IPHONEOS_DEPLOYMENT_TARGET'
    end
  end
end
```

Flutter and React Native Podfiles do this already.

iOS 14 and 15 are compiled for, not run in the tests: no simulator for them
runs on a current Mac (details in [`pinvault-ios/README.md`](pinvault-ios/README.md#tests)).
Try your app on a device with that iOS before you ship to it.

</details>

<details>
<summary><b>React Native</b> · TypeScript</summary>

```bash
npm install @umutcansu/react-native-pinvault
cd ios && pod install
```

React Native 0.81+ (New Architecture). The native libraries come with the
package. On iOS register the background task in `AppDelegate`
(`PinVaultBridge.registerBackgroundTask()`); on Android there is nothing to add.
Expo: add the package to `plugins` in `app.json`; its config plugin does the native
setup at `expo prebuild` ([Expo](pinvault-react-native/README.md#expo)).
Details: [`pinvault-react-native/README.md`](pinvault-react-native/README.md#install).

</details>

<details>
<summary><b>Flutter</b> · Dart</summary>

```bash
flutter pub add pinvault_flutter
```

Flutter 3.44+ (Dart 3.12), Android API 24, iOS 15. The native libraries come
with the plugin. `unlockFile` needs `FlutterFragmentActivity` on Android and
`NSFaceIDUsageDescription` on iOS; background updates on iOS need
`SwiftPinVaultFlutterPlugin.registerBackgroundTask()` in `AppDelegate`.
Details: [`pinvault_flutter/README.md`](pinvault_flutter/README.md#installation).

</details>

### 2. Start PinVault and make a pinned request

You need three values from your server: the Config API URL, two pins of its
certificate (primary + backup), and the public key that signs configs. The
reference server's *Setup Wizard* writes this code for you.

<details open>
<summary><b>Android</b> · Kotlin</summary>

```kotlin
val config = PinVaultConfig.Builder()
    .configApi("api", "https://config.example.com/") {
        bootstrapPins(listOf(HostPin("config.example.com", listOf(PRIMARY_PIN, BACKUP_PIN))))
        signaturePublicKey(SIGNING_KEY)            // ECDSA P-256, Base64
    }
    .build()

if (PinVault.init(context, config) !is InitResult.Ready) return   // fail closed

val response = PinVault.getClient()                // an OkHttpClient
    .newCall(Request.Builder().url("https://api.example.com/v1/me").build())
    .execute()
```

Your own `OkHttpClient`? `PinVault.applyTo(builder)` adds pinning and recovery to it.
Retrofit, Ktor, Coil, Glide, Apollo, Volley: [which libraries are pinned](#which-networking-libraries-are-pinned).

</details>

<details>
<summary><b>iOS</b> · Swift</summary>

```swift
import PinVault

let config = try PinVaultConfig.Builder()
    .configApi("api", url: "https://config.example.com/") { block in
        block.bootstrapPins([HostPin(hostname: "config.example.com", sha256: [primaryPin, backupPin])])
        block.signaturePublicKey(signingKey)
    }
    .build()

guard case .ready = await PinVault.shared.start(config: config) else { return }   // fail closed

let (data, response) = try await PinVault.shared.session()
    .data(from: URL(string: "https://api.example.com/v1/me")!)
```

Your own `URLSessionConfiguration`? `PinVault.shared.applyTo(configuration)` returns a pinned session over it.
Alamofire, Kingfisher: [which libraries are pinned](#which-networking-libraries-are-pinned).

</details>

<details>
<summary><b>React Native</b> · TypeScript</summary>

```ts
import PinVault from '@umutcansu/react-native-pinvault';

const result = await PinVault.start({
  configApis: [{
    id: 'api',
    url: 'https://config.example.com/',
    bootstrapPins: [{ hostname: 'config.example.com', sha256: [PRIMARY_PIN, BACKUP_PIN] }],
    signaturePublicKey: SIGNING_KEY,
  }],
});
if (result.type !== 'ready') return;               // fail closed

const res = await PinVault.fetch('https://api.example.com/v1/me');
```

React Native's own `fetch`, `XMLHttpRequest`, `<Image>` and `WebSocket` are pinned too
([which libraries](#which-networking-libraries-are-pinned)). Release
builds ship the trust anchors natively and refuse to start without them unless the
app opts out: [native security file](pinvault-react-native/README.md#native-security-file).

</details>

<details>
<summary><b>Flutter</b> · Dart</summary>

```dart
import 'package:pinvault_flutter/pinvault_flutter.dart';

final result = await PinVault.start(PinVaultConfig(configApis: [
  ConfigApiBlock(
    id: 'api',
    url: 'https://config.example.com/',
    bootstrapPins: [HostPin(hostname: 'config.example.com', sha256: [primaryPin, backupPin])],
    signaturePublicKey: signingKey,
  ),
]));
if (result is! InitResultReady) return;            // fail closed

final res = await PinVault.fetch('https://api.example.com/v1/me');
```

Only `PinVault.fetch` and `PinVaultWebSocket` are pinned — Dart's own `HttpClient`,
`package:http` and `dio` are not, unless you route them through `PinVault.fetch`
([which libraries](#which-networking-libraries-are-pinned)). Release builds take the trust anchors from a
[native security file](pinvault_flutter/README.md#native-security-file-required-for-release).

</details>

> **Getting a pin.** A pin is the Base64 SHA-256 of the certificate's public
> key, without a `sha256/` prefix:
> ```bash
> openssl s_client -connect HOST:443 -servername HOST < /dev/null 2>/dev/null \
>   | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
>   | openssl dgst -sha256 -binary | openssl base64
> ```

### Which networking libraries are pinned

PinVault checks the pins of requests that go through its own client. A
networking library is pinned only when it sends through that client, or when a
small piece of glue code hands its TLS decision to PinVault. A client you create
yourself somewhere else (`OkHttpClient()`, `URLSession.shared`, Dart's
`HttpClient`) is **not** pinned, and nothing warns you.

| | Ready: give it the pinned client | Needs glue code (tested example in this repo) | Not pinned |
|---|---|---|---|
| **Android** | Retrofit, Ktor with the OkHttp engine, Coil, Glide (`okhttp3-integration`), Apollo Kotlin | Volley: [`PinVaultStack`](demo-app/src/main/kotlin/com/example/pinvault/demo/networklibraries/PinVaultStack.kt) | `HttpsURLConnection` (also Volley's default stack), `WebView`, Ktor's other engines, a plain `OkHttpClient()` |
| **iOS** | `PinVault.shared.session()` / `applyTo(configuration)` | Alamofire, Kingfisher: [`sample-client-ios/NetworkLibraries`](sample-client-ios/NetworkLibraries) | `URLSession.shared` or a session of your own, `AsyncImage`, `WKWebView`, SDWebImage |
| **React Native** | `fetch`, axios, `XMLHttpRequest`, `<Image>`, `WebSocket`; on Android also `react-native-fast-image` and `expo-image` | — | `react-native-webview`; on iOS `react-native-fast-image` and `expo-image` |
| **Flutter** | `PinVault.fetch`, `PinVaultWebSocket` | Dio, `package:http`: [`example/lib/network_libraries`](pinvault_flutter/example/lib/network_libraries) | `dart:io` `HttpClient`, `Image.network`, `cached_network_image`, `web_socket_channel`, `webview_flutter` |

The glue code is not part of the libraries (PinVault has no third-party
dependencies): copy the file into your app. Each one is tested against the
reference server: the right pin passes, a wrong pin is refused, and after the
server's certificate changes the next request recovers on its own.

<details open>
<summary><b>Android</b> · Kotlin</summary>

Libraries that take an `OkHttpClient` get `PinVault.getClient()` (or your own
builder after `PinVault.applyTo(builder)`). Build them after `PinVault.init`
returned `InitResult.Ready`: `getClient()` throws before init. A client taken
after that keeps working when the pins change (it reads the live config), so a
singleton is fine — until `PinVault.reset()`: a client built before a reset (or
by an `init` that failed) stays closed for good, also after the next `init`, so
build it again then (iOS sessions behave the same). From
[`ReadyLibraries.kt`](demo-app/src/main/kotlin/com/example/pinvault/demo/networklibraries/ReadyLibraries.kt):

```kotlin
// 1. Start PinVault first, once (e.g. in Application.onCreate; config: see the quick start above)
if (PinVault.init(context, config) !is InitResult.Ready) return   // fail closed

// 2. Only then build the libraries: getClient() throws before init

// Retrofit
Retrofit.Builder().baseUrl(baseUrl).client(PinVault.getClient())
    .addConverterFactory(ScalarsConverterFactory.create()).build()

// Ktor: the OkHttp engine only
HttpClient(OkHttp) { engine { preconfigured = PinVault.getClient() } }

// Coil 3 (coil-network-okhttp)
ImageLoader.Builder(context)
    .components { add(OkHttpNetworkFetcherFactory(callFactory = { PinVault.getClient() })) }
    .build()

// Glide (okhttp3-integration), in your AppGlideModule.registerComponents or at run time
Glide.get(context).registry.replace(
    GlideUrl::class.java, InputStream::class.java, OkHttpUrlLoader.Factory(PinVault.getClient())
)

// Apollo Kotlin 4
ApolloClient.Builder().serverUrl(serverUrl).okHttpClient(PinVault.getClient()).build()

// Volley: copy PinVaultStack.kt into your app
Volley.newRequestQueue(context, PinVaultStack())
```

Only `applyTo(builder)` and `getClient()` are offered, no bare
`SSLSocketFactory`, on purpose: besides the pins they add the per-request
re-check of pooled connections, pin-mismatch recovery, TLS-only connection
specs and the cross-origin redirect guard. Set your cookie jar before
`applyTo`. Run the tests: `NetworkLibrariesTest` (no server needed) and
`VolleyPinRecoveryTest` (demo-server) in `demo-app/src/androidTest`.

</details>

<details>
<summary><b>iOS</b> · Swift</summary>

Use `PinVault.shared.session()` (or `applyTo(configuration)`) for your own
requests. Alamofire and Kingfisher open their own `URLSession`; copy
`PinVaultAlamofire.swift` / `PinVaultKingfisher.swift` and
`PinVaultRecoveryGate.swift` from
[`sample-client-ios/NetworkLibraries`](sample-client-ios/NetworkLibraries): they
hand every handshake to `PinVault.shared.evaluateServerTrust(_:host:port:)`.

```swift
// 1. Start PinVault first (config: see the quick start above)
guard case .ready = await PinVault.shared.start(config: config) else { return }   // fail closed

// 2. Then build the sessions

// Alamofire: PinVaultAlamofire.swift
let session = PinVaultAlamofire.makeSession()
let text = try await session.request("https://api.example.com/v1/me").serializingString().value

// Kingfisher: PinVaultKingfisher.swift (the downloader holds it weakly: keep it)
let pinning = PinVaultKingfisher()
pinning.install()          // KingfisherManager.shared: KFImage, imageView.kf.setImage
```

Compared with `session()` they get no client certificate (use `session()` for an
mTLS host), no attestation token and no refusal of `http://`, and Alamofire
assumes port 443. The full list and how to run the tests:
[iOS README](pinvault-ios/README.md#which-networking-libraries-are-pinned).

</details>

<details>
<summary><b>React Native</b> · TypeScript</summary>

No glue code: RN's own networking is pinned by the plugin's native hooks, so
`fetch`, axios (it sends through `XMLHttpRequest`), `<Image>` and `WebSocket`
work as they are.

```tsx
// 1. Start PinVault first (options: see the quick start above)
const result = await PinVault.start(options);
if (result.type !== 'ready') return;               // fail closed

// 2. Then use RN's own networking as usual
const me = await fetch('https://api.example.com/v1/me').then(r => r.json());
const user = await axios.get('https://api.example.com/v1/me');
const ws = new WebSocket('wss://api.example.com/live');

// and in a component
<Image source={{ uri: 'https://cdn.example.com/avatar.png' }} />
```

`react-native-fast-image` and `expo-image` are pinned on Android only (on iOS
they use SDWebImage and their own `URLSession`); a WebView is never pinned.
How each row was checked:
[React Native README](pinvault-react-native/README.md#which-networking-libraries-are-pinned).

</details>

<details>
<summary><b>Flutter</b> · Dart</summary>

Only `PinVault.fetch` and `PinVaultWebSocket` go through the native pinned
client. Dio and `package:http` can send through `PinVault.fetch` with a small
adapter; copy the file you need from
[`example/lib/network_libraries`](pinvault_flutter/example/lib/network_libraries):

```dart
// 1. Start PinVault first (config: see the quick start above)
final result = await PinVault.start(config);
if (result is! InitResultReady) return;            // fail closed

// 2. Then build the clients

// Dio: pinvault_dio_adapter.dart
final dio = Dio()..httpClientAdapter = PinVaultDioAdapter();
final me = await dio.get<Map<String, dynamic>>('https://api.example.com/v1/me');

// package:http: pinvault_http_client.dart
final client = PinVaultHttpClient();
final response = await client.get(Uri.parse('https://api.example.com/v1/me'));
```

The whole body is held in memory (10 MiB by default) and there is no upload or
download progress. For an image from a pinned host, fetch the bytes with
`PinVault.fetch` and show them with `Image.memory`. Limits and tests:
[Flutter README](pinvault_flutter/README.md#which-networking-libraries-are-pinned).

</details>

### Or start from a file

Instead of copying pins and keys into code, write the app's security file
`pinvault_security.json` by hand in the format of the bridges'
[native security file](pinvault-react-native/README.md#native-security-file), using
the values the reference server's *Setup Wizard* shows in its code step (bootstrap
pins, signing keys, Config API URLs, scope). Mark an mTLS block used only after
enrollment as `"optional": true`.

Put it in the app — Android `src/main/assets/pinvault_security.json` (a build
type's or flavor's own `src/<name>/assets/` for other environments), iOS a bundle
resource of the app target — and commit it like code. The app signature seals it;
nothing in it is secret (no API key, token, enrollment code or private key), and
the server does not sign it. Then:

```kotlin
if (PinVault.init(context) !is InitResult.Ready) return            // Android
```
```swift
guard case .ready = await PinVault.shared.start() else { return }  // iOS
```

Attestation and the hosts that get the `PinVault-Token` are file keys too, not
options in code: `"attestation": true` and `"tokenHosts": ["api.example.com"]` on the
block (a `tokenHosts` list replaces the default, the block's own Config API
`host:port`; without `"attestation": true` it does nothing).

Pins, signing keys, URLs, scope and the `require` protections come only from the
file. Code may add only what is not a trust anchor, through `SecurityFileOptions`
(device alias, event listener, environment guard, integrity providers, update
interval, vault storage / token sources, and `includeOptional(…)` for an optional
block). A missing or broken file fails the start with the JSON path it refused;
there is no fallback. A file that relaxes a block (`allowUnsigned`,
`allowUnpinnedConfigApi`, `allowServerGeneratedKey`) is refused in a release
build unless the code names that block: `acceptFileRelaxationsInRelease("block-id")`
(iOS `SecurityFileOptions(acceptFileRelaxationsInRelease: ["block-id"])`), as
code mode needs `allowRelaxationsInRelease()` on the block. The file is plain
ASCII, and its URLs are `https://host[:port][/path]` and nothing more. Start
PinVault once per process: a start from the file while another configuration
already runs fails instead of reporting Ready. Each start logs the file's SHA-256,
which a build pipeline can compare with the file it meant to ship. iOS reads the
file from the top of the main bundle only; on iOS "release build" means the
library was compiled without `DEBUG`. The code-built config above keeps working
unchanged and never reads the file. The format is the bridges' [native security file](pinvault-react-native/README.md#native-security-file),
so one file serves native, React Native and Flutter apps.

A backend with its own paths or an app with its own identity label (2.14.0): a
block may also give `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
`vaultReportEndpoint` and `clientCertLabel`, and a start from the file applies
them. The endpoints are paths under the block's `url` — no leading `/`, only
`A-Z a-z 0-9 . _ ~ - /`, no `.`, `..` or empty segment, so no query string;
`clientCertEndpoint` also not ending in `/` (2.15.0: the library appends
`/renew` and `/<host>/download`) — and the label is 1–128 printable ASCII, not
starting with `host_`. Left out, the library defaults apply. PinVault 2.13.0
and older refuse a file that uses these keys. From 2.15.0 the label rule holds
for every block, in code too: `ConfigApiBlock.Builder.build()` refuses such a
label (host certificates are stored as `host_<hostname>` in the same store).

Per-device values never go in the file: enroll after the start with
`PinVault.enrollForResult(context, token)` (iOS `enrollForResult(token:)`). For a
token that arrives by QR code or link, `EnrollmentLink.parse(text)` returns the
token or code only — it refuses a link that also names an address or a pin.

That is all pinning needs. Everything below is optional and can be switched
on one piece at a time.

## Feature tour

### 🔄 Keep pins fresh

`start` / `init` fetches the config once. Schedule a background refresh, or
refresh on demand — a pin mismatch also triggers one on its own.

<details open>
<summary><b>Android</b></summary>

```kotlin
PinVaultConfig.Builder()
    .configApi("api", url) { /* … */ }
    .updateIntervalHours(12)

PinVault.schedulePeriodicUpdates()          // WorkManager
val result = PinVault.updateNow()           // Updated / AlreadyCurrent / Failed
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
PinVaultConfig.Builder()
    .configApi("api", url: url) { block in /* … */ }
    .updateIntervalHours(12)

PinVault.shared.registerBackgroundTask()        // at launch, before it finishes
PinVault.shared.schedulePeriodicUpdates()       // BGTaskScheduler
let result = await PinVault.shared.updateNow()  // .updated / .alreadyCurrent / .failed
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
await PinVault.start({ configApis: [/* … */], updateIntervalHours: 12 });

await PinVault.schedulePeriodicUpdates();
const result = await PinVault.updateNow();  // { type: 'updated' | 'alreadyCurrent' | 'failed', … }
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
await PinVault.start(PinVaultConfig(configApis: [/* … */], updateIntervalHours: 12));

await PinVault.schedulePeriodicUpdates();
final result = await PinVault.updateNow();  // UpdateResultUpdated / …AlreadyCurrent / …Failed
```

</details>

Signed configs expire (24 h by default), so someone who blocks your server
cannot keep a device on old pins for ever. How expiry, replay protection and
the device clock work: [Keeping pins fresh](GUIDE.md#keeping-pins-fresh).

### 📴 No server? Static pins

<details open>
<summary><b>Android</b></summary>

```kotlin
PinVault.init(context, PinVaultConfig.static(HostPin("api.example.com", listOf(PIN_1, PIN_2))))
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
_ = await PinVault.shared.start(config: .static(HostPin(hostname: "api.example.com", sha256: [pin1, pin2])))
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
await PinVault.start({ staticPins: { pins: [{ hostname: 'api.example.com', sha256: [PIN_1, PIN_2] }] } });
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
await PinVault.start(PinVaultConfig(
  staticPins: StaticPins(pins: [HostPin(hostname: 'api.example.com', sha256: [pin1, pin2])]),
));
```

</details>

Several Config APIs, custom endpoint paths, or a backend with its own
protocol: [Usage modes](GUIDE.md#usage-modes).

### 🪪 Give each device its own identity (mTLS)

The device generates its key in hardware, sends a CSR, and gets a certificate
back. The private key never leaves the phone. A token is spent once; an
enrollment code can serve a whole fleet, optionally with admin approval.

<details open>
<summary><b>Android</b></summary>

```kotlin
when (val r = PinVault.enrollForResult(context, tokenFromYourBackend)) {
    is ClientCertEnrollmentResult.Enrolled -> showEnrolled()
    is ClientCertEnrollmentResult.Pending  -> showWaiting(r.verificationCode)   // admin approval
    is ClientCertEnrollmentResult.Refused  -> showError(r.reason)               // INVALID_TOKEN, REVOKED, …
    is ClientCertEnrollmentResult.Failed   -> showError(r.message)
}
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
switch await PinVault.shared.enrollForResult(token: tokenFromYourBackend) {
case .enrolled:                              showEnrolled()
case .pending(_, _, _, _, let code):         showWaiting(code)       // admin approval
case .refused(let reason, _, _, _):          showError(reason)       // .invalidToken, .revoked, …
case .failed(let message, _):                showError(message)
}
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
const r = await PinVault.enrollForResult(tokenFromYourBackend);
switch (r.type) {
  case 'enrolled': showEnrolled(); break;
  case 'pending':  showWaiting(r.verificationCode); break;   // admin approval
  case 'refused':  showError(r.reason); break;               // 'INVALID_TOKEN', 'REVOKED', …
  case 'failed':   showError(r.message); break;
}
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
final r = await PinVault.enrollForResult(tokenFromYourBackend);
switch (r) {
  case EnrollmentEnrolled():                       showEnrolled();
  case EnrollmentPending(:final verificationCode): showWaiting(verificationCode);  // admin approval
  case EnrollmentRefused(:final reason):           showError(reason.wire);         // INVALID_TOKEN, REVOKED, …
  case EnrollmentFailed(:final message):           showError(message);
}
```

</details>

Where the token comes from, enrollment codes, code-less applications,
renewal and revocation: [mTLS enrollment](GUIDE.md#mtls-enrollment).

### 🗂️ Ship files to devices

Declare a file once; PinVault downloads it over the pinned connection, checks
the server's signature, stores it encrypted, and verifies it again every time
you read it.

<details open>
<summary><b>Android</b></summary>

```kotlin
PinVaultConfig.Builder()
    .configApi("api", url) { /* … */ }
    .vaultFile("feature-flags") {
        configApi("api")                           // the block above (needed unless its id is "default")
        endpoint("api/v1/vault/feature-flags")
        updateWithPins(true)                       // refresh together with the pins
    }

PinVault.fetchFile("feature-flags")
val json = PinVault.loadFileAsString("feature-flags")
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
PinVaultConfig.Builder()
    .configApi("api", url: url) { block in /* … */ }
    .vaultFile("feature-flags") { file in
        file.configApi("api")
        file.endpoint("api/v1/vault/feature-flags")
        file.updateWithPins(true)
    }

_ = await PinVault.shared.fetchFile("feature-flags")
let json = PinVault.shared.loadFileAsString("feature-flags")
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
await PinVault.start({
  configApis: [/* … */],
  vaultFiles: [{ key: 'feature-flags', endpoint: 'api/v1/vault/feature-flags', updateWithPins: true }],
});

await PinVault.fetchFile('feature-flags');
const json = await PinVault.loadFile('feature-flags', 'utf8');
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
await PinVault.start(PinVaultConfig(
  configApis: [/* … */],
  vaultFiles: [VaultFileConfig(key: 'feature-flags', endpoint: 'api/v1/vault/feature-flags', updateWithPins: true)],
));

await PinVault.fetchFile('feature-flags');
final json = await PinVault.loadFile('feature-flags');
```

</details>

#### …and lock the secret ones behind the screen lock

With `USER_AUTH` the server seals the file for this one device's key, and the
content reaches your code only after Face ID, a fingerprint or the device PIN.

<details open>
<summary><b>Android</b></summary>

```kotlin
.vaultFile("statement") {
    endpoint("api/v1/vault/statement")
    accessPolicy(VaultFileAccessPolicy.TOKEN_MTLS)
    encryption(VaultFileEncryption.USER_AUTH)
    userAuth(UserAuth.REQUIRED)
}

when (val r = PinVault.unlockFile(activity, "statement", VaultFileUnlockPrompt("Open your statement"))) {
    is VaultFileUnlockResult.Unlocked -> show(r.bytes)
    else -> Unit                                   // Cancelled, Invalidated, Stale, …
}
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
.vaultFile("statement") { file in
    file.endpoint("api/v1/vault/statement")
    file.accessPolicy(.tokenMtls)
    file.encryption(.userAuth)
    file.userAuth(.required)
}

let r = await PinVault.shared.unlockFile(key: "statement",
                                         prompt: VaultFileUnlockPrompt(title: "Open your statement"))
if case .unlocked(_, _, let bytes) = r { show(bytes) }
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
// in PinVault.start({ … }):
vaultFiles: [{
  key: 'statement', endpoint: 'api/v1/vault/statement',
  accessPolicy: 'TOKEN_MTLS', encryption: 'USER_AUTH', userAuth: 'REQUIRED',
}],

// later:
const r = await PinVault.unlockFile('statement', { title: 'Open your statement' });
if (r.type === 'unlocked') show(r.content);
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
// in PinVaultConfig(…):
vaultFiles: [VaultFileConfig(
  key: 'statement', endpoint: 'api/v1/vault/statement',
  accessPolicy: VaultFileAccessPolicy.tokenMtls,
  encryption: VaultFileEncryption.userAuth, userAuth: UserAuth.required,
)],

// later:
final r = await PinVault.unlockFile('statement', const VaultFileUnlockPrompt(title: 'Open your statement'));
if (r is VaultFileUnlocked) show(r.content);
```

</details>

Access policies, per-device encryption, offline lifetime and wiping files on
revocation: [VaultFile](GUIDE.md#vaultfile-remote-file-distribution) and
[SCREEN_LOCK.md](SCREEN_LOCK.md).

### ✅ Let only your genuine app in (attestation)

Turn it on for a Config API: the app attests every few minutes, and pinned
requests to your API carry a `PinVault-Token` your backend checks. A rooted
phone, a repackaged app or a script gets no token.

<details open>
<summary><b>Android</b></summary>

```kotlin
.configApi("api", url) {
    // bootstrapPins(…), signaturePublicKey(…)
    attestation()
    tokenHosts("api.example.com")
    proofOfPossession()          // optional: a per-request proof, the token alone is useless
}
```

Optional second opinion from Google, Play Integrity
(`implementation("io.github.umutcansu:pinvault-play-integrity:<version>")`):

```kotlin
PinVaultConfig.Builder()
    .configApi("api", url) { attestation() /* … */ }
    .integrityVerdictProvider(
        PlayIntegrityVerdictProvider(context, cloudProjectNumber = 123456789012L))   // Play Console → App integrity
    .build()
```

The server verifies Google's verdict itself once it has the Play Console
response keys: [Play Integrity](GUIDE.md#play-integrity-optional-23).

</details>

<details>
<summary><b>iOS</b></summary>

```swift
.configApi("api", url: url) { block in
    // bootstrapPins(…), signaturePublicKey(…)
    block.attestation()
    block.tokenHosts("api.example.com")
    block.proofOfPossession()    // optional: a per-request proof, the token alone is useless
}
// App Attest is added on its own
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
// in PinVault.start({ … }):
configApis: [{
  id: 'api', url, /* bootstrapPins, signaturePublicKey */
  attestation: true,
  tokenHosts: ['api.example.com'],
  proofOfPossession: true,     // optional: a per-request proof, the token alone is useless
}],
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
// in PinVaultConfig(…):
configApis: [ConfigApiBlock(
  id: 'api', url: url, /* bootstrapPins, signaturePublicKey */
  attestation: true,
  tokenHosts: ['api.example.com'],
  proofOfPossession: true,     // optional: a per-request proof, the token alone is useless
)],
```

</details>

In production, start the server with `ATTESTATION_POLICY_DEFAULT=production`: root,
emulator, debuggable builds, hooking frameworks, a repackaged app and software keys
are rejected in code, and loosening any of them needs a second admin's approval.
A rejection only cuts access where your backend requires the token: every endpoint
you protect must refuse a request without a valid `PinVault-Token`.

The protocol, the policy and how your API verifies the token:
[ATTESTATION.md](ATTESTATION.md); the client side: [Attestation](GUIDE.md#attestation-approov-style).

### 🧱 Harden for production

<details open>
<summary><b>Android</b></summary>

```kotlin
PinVaultConfig.Builder()
    .requireCaTrust("api.example.com")          // pin AND a trusted public CA
    .requireHardwareBackedKeys()                // no software keys
    .requireUnlockedDevice()                    // keys usable only while unlocked
    .environmentGuard { op -> !myRasp.isCompromised() }   // your root detection
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
PinVaultConfig.Builder()
    .requireCaTrust("api.example.com")
    .requireHardwareBackedKeys()
    .requireUnlockedDevice()
    .environmentGuard { _ in !myRasp.isCompromised() }   // your jailbreak detection
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
await PinVault.start({
  configApis: [/* … */],
  requireCaTrust: ['api.example.com'],
  requireHardwareBackedKeys: true,
  requireUnlockedDevice: true,
  environmentGuard: async () => !(await myRasp.isCompromised()),
});
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
await PinVault.start(PinVaultConfig(
  configApis: [/* … */],
  requireCaTrust: ['api.example.com'],
  requireHardwareBackedKeys: true,
  requireUnlockedDevice: true,
  environmentGuard: (operation) async => !(await myRasp.isCompromised()),
));
```

</details>

What the library does on its own, with no setting: on iOS a pinned session
notices when an "SSL kill switch" style tweak answered the TLS challenge before
PinVault's check. The request is refused and the host goes into the attestation
report as `hooking_framework` (`tls-unverified:<host>`), so a server running the
`strict` or `production` policy stops giving that device tokens. Like every
check inside the app it can be defeated by work aimed at PinVault; signed
configs, the hardware-held identity and device-encrypted vault files stay safe
either way ([ATTESTATION.md](ATTESTATION.md) §3).

Before you ship, go through the [production security checklist](GUIDE.md#production-security-checklist).

### 📡 See what happens on the wire

Every pinned handshake, config update, certificate renewal and attestation
arrives as an event. PinVault itself never reports anywhere.

<details open>
<summary><b>Android</b></summary>

```kotlin
PinVaultConfig.Builder()
    .onConnectionEvent { event ->
        if (event is PinVaultConnectionEvent.Connection && !event.success) report(event)
    }

if (BuildConfig.DEBUG) PinVault.enableDebugLogging()   // Timber
```

</details>

<details>
<summary><b>iOS</b></summary>

```swift
PinVaultConfig.Builder()
    .onConnectionEvent { event in
        if case .connection(_, let success, _, _, _, _, _) = event, !success { report(event) }
    }

#if DEBUG
PinVault.enableDebugLogging()   // os.Logger
#endif
```

</details>

<details>
<summary><b>React Native</b></summary>

```ts
const sub = PinVault.addConnectionListener((event) => {
  if (event.type === 'connection' && !event.success) report(event);
});
// later: sub.remove()
```

</details>

<details>
<summary><b>Flutter</b></summary>

```dart
final sub = PinVault.addConnectionListener((event) {
  if (event is ConnectionEvent && !event.success) report(event);
});
// later: sub.cancel()
```

</details>

More: [connection events](GUIDE.md#4-optional-subscribe-to-connection-events) and
[CONNECTION_EVENTS.md](CONNECTION_EVENTS.md).

## The server

**Use the reference server** — Ktor in Docker, with a TR/EN web dashboard and
Swagger docs:

```bash
cd demo-server
API_KEY=your-secret SIGNING_KEY_PASSWORD=second-secret KEYSTORE_PASSWORD=third-secret \
  VAULT_AT_REST_PASSWORD=fourth-secret docker compose up
```

Dashboard on `http://localhost:8080`, API docs on `/docs`, the TLS Config API
on `https://localhost:8081`. Its *Setup Wizard* lists what a production server
still lacks and writes your app's PinVault configuration. Every variable:
[demo-server/README.md](demo-server/README.md); optional governance (named
admins, two-person approval, HSM/KMS signers, webhooks):
[SECURE_OPERATIONS.md](SECURE_OPERATIONS.md).

Behind Cloudflare, a tunnel or a load balancer, list the proxy in
`TRUSTED_PROXIES` (and `CLIENT_IP_HEADER=CF-Connecting-IP` for Cloudflare):
per-address limits and logs then see each device's own address. Every device
request on a Config API port is logged (`LOG_LEVEL_CONFIG_API_ACCESS=OFF` turns
it off).

**Or bring your own backend** — pinning alone needs two endpoints, in any
language:

1. `GET /health` → `{"status":"ok"}`
2. `GET /api/v1/certificate-config` → a signed envelope `{payload, signature}` (ECDSA P-256, P-384 or
   P-521; the payload plain JSON — no member twice, plain number and boolean types)

mTLS, vault files and attestation add their own endpoints:
[SERVER_IMPLEMENTATION_GUIDE.md](SERVER_IMPLEMENTATION_GUIDE.md).

## Documentation

| Read this | For |
|---|---|
| [GUIDE.md](GUIDE.md) | The full reference: every option, every check, what changed in which release |
| [pinvault-ios/README.md](pinvault-ios/README.md) · [PORTING.md](pinvault-ios/PORTING.md) | iOS specifics, and how each Android piece maps to iOS |
| [pinvault-react-native/README.md](pinvault-react-native/README.md) | The JS config shape, networking, the native security file |
| [pinvault_flutter/README.md](pinvault_flutter/README.md) | The Flutter bridge: Dart API, native security file, OWASP controls, tests |
| [ATTESTATION.md](ATTESTATION.md) | The attestation protocol, policy, Play Integrity and App Attest |
| [SCREEN_LOCK.md](SCREEN_LOCK.md) | Files behind the screen lock, per Android version |
| [SETUP.md](SETUP.md) | From zero to production, in order: start the server, make every wizard row READY, certificates, the app, the first phone |
| [SECURE_OPERATIONS.md](SECURE_OPERATIONS.md) | Signing keys, rotation, governance, runbooks |
| [CONNECTION_EVENTS.md](CONNECTION_EVENTS.md) | Events and the bundled reporter |
| [SERVER_IMPLEMENTATION_GUIDE.md](SERVER_IMPLEMENTATION_GUIDE.md) | The wire protocol, for your own server |
| [MIGRATION.md](MIGRATION.md) · [CHANGELOG.md](CHANGELOG.md) | Upgrading, and what changed |

## Samples

Complete apps that use every feature against one server (their READMEs are in Turkish):

| Directory | What it is |
|---|---|
| [`sample-host/`](sample-host) | The reference server in Docker, set up for phones on your LAN; `--production` starts from the hardened profile. |
| [`sample-client/`](sample-client) | Android app (Java) |
| [`sample-client-ios/`](sample-client-ios) | iOS app (SwiftUI), the same screens; [`NetworkLibraries/`](sample-client-ios/NetworkLibraries): Alamofire and Kingfisher over PinVault |
| [`sample-client-rn/`](sample-client-rn) | React Native app |
| [`pinvault_flutter/example/`](pinvault_flutter/example) | Flutter example app: a static-pins offline demo plus the remote pattern against the demo-server |
| [`sample-e2e/`](sample-e2e) | Playwright end-to-end tests on Android and the iOS simulator: an action in the dashboard is checked on the phone, and the other way round. |

## Requirements

| Platform | Minimum |
|---|---|
| Android | minSdk 24 (Android 7.0), Kotlin 1.9+ consumers, AGP 8.2, JDK 17, OkHttp 4 |
| iOS | iOS 14, Swift 6 (Xcode 16+; Xcode 27 builds apps for iOS 15 and later) |
| React Native | 0.81 with the New Architecture, Hermes |
| Flutter | 3.44+ (Dart 3.12); Android minSdk 24, iOS 15 |

## License

MIT — see [LICENSE](LICENSE).
