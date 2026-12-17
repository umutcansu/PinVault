# PinVault — Upgrading and configuration

The upgrade notes for every release since 2.0, troubleshooting, and a quick
reference for the multi-Config-API DSL. The full list of changes is in
[CHANGELOG.md](CHANGELOG.md).

## Upgrading from 2.20.0 to the next release

- **React Native: a request from JS with a method or a header that is not what its
  name says is refused** (`fetch`, XHR, axios, `WebSocket`; iOS and Android). A method
  and a header name must be an HTTP token (letters, digits and `!#$%&'*+-.^_\`|~`), a
  header value may hold no control character other than a tab. Such a request used to
  be sent; it now fails like a network error (`fetch` rejects, a socket closes with
  the reason). Nothing to do for ordinary code. `PinVault.fetch` already asked for
  this.
- **React Native iOS: a `WebSocket` may not set `Host`, `PinVault-Token` or
  `PinVault-Proof`**, as on Android since 2.19.0. A token or proof header set from JS
  used to be dropped silently on iOS; the socket now fails. Remove the header: the
  library sets its own on token hosts.
- **React Native and Flutter on iOS need this release of the iOS library** (the
  bridges call the new `PinVault.shared.deviceId()`). With CocoaPods run
  `pod update PinVault`; with Swift Package Manager update the package.
- **iOS: `PinVault.shared.deviceId()`** (async) is new: the device id the library
  sends — the one to show a user or to bind an enrollment token to. Use it in place of
  `identifierForVendor` (the two differ once iOS changed the vendor id under an
  install).
- **Server: a client id may not be the device id another active identity is enrolled
  for.** An enrollment with a token for such a client id, `POST
  /api/v1/client-certs/generate` and `…/upload` under it answer
  `409 device_already_enrolled` (the administrator routes name the holder in
  `heldBy`). Revoke the identity that holds the device first, or use another client
  id. Re-enrolling a device under its own client id, open mode and certificate
  renewal are not affected. A database that already has such a pair keeps working
  until one of the two is enrolled again; that enrollment is then refused.
- **Server, with two-person approval:**
  - a vault token request is `404 vault_file_not_found` when no file or alias has the
    name (it used to wait for an approver and fail when run);
  - a vault token request, a certificate request and an enrollment token request go
    stale (`409 change_stale` when the requester runs them, `409` at the approval)
    once the file, alias or identity their card names changed. A plain re-upload of
    the file counts. Ask again; the new card shows what is there now;
  - a settings import that changes a vault file's access policy is stale once that
    file was saved again;
  - no approval is asked for a certificate under a client id that would be refused.
  A script that asks, waits for the approval and runs must treat `409 change_stale`
  as "ask again".

## Upgrading from 2.19.0 to 2.20.0

- **`ClientCertRenewalStatus.DEVICE_ID_NOT_BOUND`** (Kotlin) / `.deviceIdNotBound`
  (Swift) / `'DEVICE_ID_NOT_BOUND'` (React Native, Flutter) is new. A `when` or
  `switch` over the status without an `else` / `default` branch stops compiling:
  add the case. It means the server refuses the device id this device sends for its
  certificate (`403 device_identity_mismatch`); nothing was deleted on the device.
  Do not answer it with `unenroll()`: the device keeps a working certificate for its
  config, and a new enrollment is refused while the server holds the id for another
  identity. Tell the administrator (see GUIDE, "When the device id is not the
  certificate's").
- **iOS: the device id is kept for the life of the install** instead of being read
  from `identifierForVendor` at every start. Nothing to do for apps from the App
  Store. A device that already drifted under an enrolled certificate (a build from
  Xcode or ad hoc over another one) keeps the id it reads first after the update and
  needs one new enrollment: `unenroll()`, then `enroll(token:)` with a new token.
- **iOS: no enrollment while the device id cannot be read** (before the first unlock
  after a restart): `enroll` / `autoEnroll` return a failure and send nothing; try
  again after unlocking.

## Upgrading from 2.18.0 to 2.19.0

Changes from the 2026-12-12 security review that can change what you see:

- **Signed JSON has one shape.** A signing-key set or signed config whose payload names
  a member twice, quotes a number (`"version":"5"`), writes `configApiId` as a number,
  nests deeper than 8 or is larger than 1 MiB is refused by the server (upload) and by
  the libraries. The reference server never writes such payloads; a custom
  `SignedConfigSource` backend must write plain JSON types. A stored set that fails the
  rule blocks verification on the device until a newer set arrives (the compiled-in keys
  do not come back): publish the next version with a clean payload.
  `signing-keys.sh sign` refuses a payload with a field given twice.
- **Key-set versions:** a set more than 1,000,000 versions above the one in force is
  refused (server and devices). The first set is exempt. If `--preflight` reports
  `version_jump`, devices that hold the older set will not take a set again; publishing
  a higher version does not fix it (they need an app update or a reinstall).
- **Displacement:** an enrollment with a token bound to the device takes the device id
  from an identity that only claimed it (watch the audit for `device_claim_displaced`
  and revoke the displaced identity unless it is yours). An administrator's `forcePass`
  and annotations no longer reach, over mTLS, a device enrolled with an unbound token:
  mint a bound token for such devices. `DEVICE_ID_BINDING=proven` (opt-in) refuses every
  mTLS request whose `X-Device-Id` the certificate does not prove — set it only when
  every enrollment token is bound to its device.
- **Approval cards:** a pending vault policy or vault delete request is `409
  change_stale` once the file was replaced; submit it again.
- **iOS `applyTo(_ configuration:)`** clears `protocolClasses` on its copy: an app-level
  `URLProtocol` (network logger, APM) no longer sees pinned requests.
- **Token hosts:** a `PinVault-Token` / `PinVault-Proof` your code sets on a request to a
  token host is removed (only the library's own token is sent). React Native's global
  fetch / XHR refuses a `Host`, `PinVault-Token` or `PinVault-Proof` header.

## Upgrading from 2.17.1 to 2.18.0

**Check before you upgrade the server.** The new server can run its start-up on
a copy of your data and say whether it would start and whether devices would
still accept what it serves, without listening on a port or changing a file:

    # sample-host, after pulling the new version:
    ./scripts/preflight.sh
    # any other deployment, with the NEW server and the CURRENT environment:
    pinvault-demo-server --preflight

It prints `OK` / `WARN` / `FAIL` lines and exits 1 when something must be fixed
first. Everything below that can stop a start or make devices refuse the
published signing-key set shows up there, with what to do; a key in another
form is given in its standard form (`./scripts/signing-keys.sh normalize
<key>` does the same). The dashboard's setup wizard shows a problem with the
published set as "Published key set" once the new server runs.

**A signing or recovery key that is not in the standard form stops being a
key.** One rule now reads public keys on the server and in both libraries
(`CRYPTO_INVENTORY.md`, "What a key is"): an EC key on P-256, P-384 or P-521,
the curve given by name, the point uncompressed. Until 2.17.1 each platform
asked its own provider, and they did not agree: Android (depending on its
version) and the server also took a compressed point, a curve written as
explicit parameters, P-224 or secp256k1; iOS never did. A key that
`openssl ecparam -name prime256v1 -genkey`, `generate-signing-key.sh` or
`signing-keys.sh` produced is in the standard form and nothing changes for
it.

If your app does compile in a key in another form:

- That key signs nothing any more. A block that requires more signatures than
  it has usable signing keys fails at start (Android `InitResult.Failed`, iOS
  start error, React Native / Flutter `start` rejected) with a message that
  says how many of the configured keys are usable.
- Replace the text with the standard encoding of the same key
  (`openssl ec -pubin -in key.pem -conv_form uncompressed -param_enc named_curve -pubout`)
  in the same app release. The trust anchors' fingerprint is then what it
  was; otherwise it changes once and the device's version floors start over.
- A stored signing-key set that lists such a key is refused by the new
  library, and nothing is verified for that Config API until a set with a
  higher version arrives. Publish that set, with every key in the standard
  form, **before** the app update reaches devices.

**A signing-key set with an empty entry is refused** (it used to be dropped).
The server refuses to store one.

**Server (`demo-server`).**

- `CONFIG_SIGNERS` keys, `SIGNER_PUBLIC_KEY`, `RECOVERY_PUBLIC_KEYS` and the
  keys of an uploaded signing-key set are read by the same rule. The server
  does not start with a signer or recovery key the devices would not read,
  and names it.
- If a signing-key set published earlier lists a key in a non-standard form,
  the server logs an error at start; publish the next version with the keys
  in the standard form.
- A P-384 key file (`data/signing-key.pem`, two Base64 lines: PKCS#8 and
  X.509) is signed with as it is. The server still generates P-256 keys only.
- A "not modified" (`304`) answer for a vault file now carries the file's
  signatures when the client sends `X-PinVault-Features: keykinds` and holds
  the current version.

**Rotating a signing key no longer deletes stored vault files,** for apps on
this library and a server of this version: keep the old and the new key
trusted together for at least one sync interval (steps 2–4 of "Planned
signing-key rotation"), so every device hears "not modified" once with the new
signature before the old key is retired. Files locked behind the screen lock
(`userAuth`, `encryption(USER_AUTH)`) are still fetched again after a
rotation.

**Server: an external signer is tried when the server starts.** A `command`
or `pkcs11` signer is asked for one signature at start. If the answer does not
verify with the signer's configured public key (and digest), the server does
not start — before, every signing request failed instead. A signer that cannot
be reached (timeout, non-zero exit) only logs a warning. With a paid KMS this
is one more signing call per start.

**Server: a command signer's output is read strictly.** DER must be exactly
one signature (two positive, minimally written integers, nothing after it);
r||s must be exactly twice the curve's field size. `openssl dgst -sign`, the
cloud KMS clients and PKCS#11 tools print one of the two. Output that carried
extra bytes after a DER signature is refused now (devices refused such a
signature already). Base64 output may now come in several lines
(`openssl base64`, `base64` on Linux).

**Server: `RECOVERY_REQUIRED_SIGNATURES` is compared with the different keys
in `RECOVERY_PUBLIC_KEYS`.** The same key listed twice counted as two; a
threshold only repeats could reach now stops the start.

**Server: a CA is made when the server starts, never while it runs.** If
`certs/client-ca.jks` or `certs/server-ca.jks` goes missing under a running
server, enrollment, renewal and the recovery door fail until the file is back;
before, the next request made a new CA. To make a new one on purpose, restart
with `ALLOW_KEY_REGENERATION` (SECURE_OPERATIONS, "Rotating the client CA").
A file of that name that holds no CA under the expected alias now stops the
start instead of being overwritten.

**Server: the client truststore follows `client-ca.jks`.** A start that finds
another CA in that file than the truststore holds under `client-ca` replaces
the truststore entry (and says so in the log). Before, a CA file replaced by
hand left the listeners trusting the old CA.

**Server: an uploaded RSA 3072+ or P-384 key is signed over with SHA-384.** A
self-signed certificate the server reissues over such a key (same-key renewal,
automatic renewal) names SHA-384 from its next renewal on. Pins do not change
and no released library looks at that signature.

**Custom backends.** Requests for a signed config, an attestation and a vault
file carry the feature `keykinds` in `X-PinVault-Features`: the client skips
a signing key of a kind it does not know in a signing-key set instead of
refusing the set. Nothing has to be done with it today.

**Security review 2026-12-10 (fixed before release).**

- *Server:* a signing-key set upload is refused when `version` or
  `requiredSignatures` is not an unquoted whole number, or `keys` /
  `configApiIds` not an array of strings (Android read `2.0` as 2, iOS refused
  it, the server read 1); when `requiredSignatures` is above 16 (devices read
  16 signatures); and with 409 when another upload stored the same version
  first. `APP_REQUIRED_SIGNATURES` (default 1) is the `requiredSignatures` your
  apps of the `default` generation are built with: set it when that is more
  than 1, so the server refuses a set those apps would refuse. The server does
  not start when a recovery key is also one of its signers' keys (devices
  ignore such a recovery key). A `client-ca.jks` replaced while the server
  runs is no longer used until the next start (enrollment answers an error
  meanwhile). An uploaded RSA key under 2048 bits is refused, and a key kind
  on an approval card is read by its OID (another 256-bit curve no longer
  reads as P-256). A vault "not modified" signs only within the download
  limits and signs an alias's own version. The preflight removes copies an
  interrupted check left (older than an hour), checks free space first and
  reports a copy it could not delete.
- *Libraries:* a "not modified" vault answer keeps only the signatures that
  verify one by one, one per key; when the store found the copy unreadable
  during that answer, the fetch returns `Failed` (it said `AlreadyCurrent`). A stored signing-key set over 32 keys, or one asking for
  more than 16 signatures, blocks verification until a newer set instead of
  falling back to the compiled-in keys; a block with `requiredSignatures` or
  `requiredRecoverySignatures` above 16 fails at start. An app with a
  compiled-in key of a kind the library does not verify with (RSA, Ed25519)
  keeps its replay watermarks — and on iOS its key-set floor — across this
  upgrade.
- *Scripts:* `signing-keys.sh sign` shows the set (version, keys, threshold,
  Config APIs) and asks before signing when run in a terminal (`-y` skips the
  question).

**Apps: a `Connection` event reports its own host's version.** Nothing to change in code. A `Connection` event's `pinVersion` (and the
`pinVersion` of the reporter's handshake report) is now the version of that
host's entry, no longer the config's highest version: telemetry or alerts that
compared it with `ConfigUpdate.newVersion` or with the Config API's number
should compare it with the host's version instead. It is `0` for a host only a
managed trust root covers, and for an entry without a version: static and
bootstrap pins, which reported a static config's own `version` before.

## Upgrading from 2.17.0 to 2.17.1

Nothing to change in apps: the libraries and bridges are those of 2.17.0,
which was released to Maven Central only. iOS, React Native and Flutter apps
coming from 2.16.0 follow the 2.16.0 → 2.17.0 notes below.

**Server:** the vault file migrations are `V36` and `V37` (they were `V34` and
`V35` on `main` since 2026-12-08 and in the 2.17.0 commit). A database that
applied the old numbers needs their two `flyway_schema_history` rows removed
and the columns and tables they made dropped, or a fresh database; one coming
from 2.16.0 or older needs nothing.

## Upgrading from 2.16.0 to 2.17.0

**Android: clients obtained before `reset()` stay closed.** `getClient()` and
`applyTo` clients built before `PinVault.reset()` (or by an `init` that
failed) refuse every handshake for good, also after the next `init`; their pin
recovery no longer fetches a config. (An `applyTo` client used to follow
whichever init ran last.) A client kept across a reset — a DI singleton, say —
has to be built again after the next `init`. iOS has behaved like this since 2.2.0.

**A start that arrives while another runs waits for it.** Two `init` / `start`
calls at once return the same result, the first one's; the second no longer
answers Ready before a config is loaded.

**iOS: a second `start(config:)` keeps the running config.** Call `reset()`
first to start with another one (the React Native and Flutter bridges do).

**`maxRetryCount` is applied now.** It used to reach only static-pin mode:
every Config API block made 3 attempts at start whatever the config said. It
is kept within 1–10 on both platforms (0 or less is one attempt; the bridges'
0 now means one, not none on Android). An app that set it now gets what it
asked for — check the value if your offline start time matters.

**Android: `attestationStatus()` before init returns a FAILED status** instead
of throwing (iOS has always done so); the React Native and Flutter wrappers
resolve with that status instead of rejecting.

**`cancelPeriodicUpdates()` works when PinVault is not initialized** (after
`reset()` or a failed init); Android adds `cancelPeriodicUpdates(context)` for a
process that has never called `init`, and `getScheduledWorkInfo` answers too.
A periodic run while PinVault is not initialized does nothing and asks for no
retry; it no longer reports "not initialized" to the update listener (iOS).

## Upgrading from 2.14.0 to 2.15.0

**An app whose Config API block uses an unusual client certificate label may
refuse to start.** The library now checks `clientCertLabel` itself, in code
mode, for a constructor-made block and in every bridge, as the security file
already did: 1–128 printable ASCII characters, not empty, not starting with
`host_`. Host certificates are stored as `host_<hostname>` in the same store, so
a block labelled `host_api.example.com` presented, overwrote or deleted that
host's certificate. The default label (`default`) and ordinary names are not
affected.

When it breaks: Android `ConfigApiBlock.Builder.build()` throws
`IllegalArgumentException` (a constructor-made block fails at `init`), iOS
`build()` throws `PinVaultError.invalidConfiguration` (an initializer-made block
fails at start), React Native / Flutter `start` is refused with
`E_INVALID_CONFIG` naming `configApis[n].clientCertLabel`. Choose another label;
the certificate stored under the old one is not moved (enroll again under the
new label, or keep a valid old label).

`clientCertEndpoint` in a security file must not end with `/` (the library
appends `/renew` and `/<host>/download` to it). In code, a trailing `/` is
trimmed, so nothing changes there.

Server (`demo-server`): a settings import now answers `409 stale_import` when
the saved settings, an attestation policy, a vault file's policy or the Config
API list changed while it was being prepared; preview the file again. Adding an
offline backup pin that belongs to a certificate authority is refused with `422
backup_is_ca`.

## Upgrading from 2.13.0 to 2.14.0

**A release build of a React Native or Flutter app may refuse to start after
this upgrade.** Only apps that ship a native security file
(`pinvault_security.json`) are affected, and only in release builds. Native
Android / iOS apps, debug builds, and bridge apps without a native file (the
`ALLOW_NO_NATIVE_SECURITY_FILE` / `PinVaultAllowNoNativeSecurityFile` opt-out)
keep working as before.

Why: JS and Dart can change after the app is signed (an OTA update, an edited
bundle). 2.13.0 still let them decide five block values and let a relaxation in
the native file through without any native word from the app. A development
file shipped by mistake started a release app unsigned or unpinned, silently.

When it breaks, `start` is refused with `E_INVALID_CONFIG` and a message that
names the block, the key and what to write. Nothing stored is touched: fix the
build and the next start works.

| Situation (release build, native file shipped) | What to do |
|---|---|
| A block in the file has `allowUnsigned`, `allowUnpinnedConfigApi` or `allowServerGeneratedKey` | Remove the relaxation from the file, or acknowledge it natively (below). This counts for every block the file declares, optional ones too. |
| JS / Dart gives `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`, `vaultReportEndpoint` or `clientCertLabel` with a value other than the library default | Copy the same value into that block of the file. JS / Dart may keep it: a value equal to the file's is accepted. |
| A `vaultFiles` entry in the file has no `endpoint` | Copy the endpoint from JS / Dart into the entry. |
| The app calls `enrollForResult`, `isEnrolled`, `unenroll`, … with a `label` no block uses | Give that label to a block in the file (`clientCertLabel`), or stop passing it. |

**Acknowledging a relaxation.** The entries name the block and the relaxation,
`<blockId>:<relaxation>`, separated by commas or spaces. Android, in the
`<application>` element of `AndroidManifest.xml`:

```xml
<meta-data android:name="io.github.umutcansu.pinvault.ACCEPT_FILE_RELAXATIONS"
           android:value="default-tls:allowUnsigned, demo:allowServerGeneratedKey"/>
```

iOS, in `Info.plist` (an array of strings, or one string in the same form, for
example from a build setting):

```xml
<key>PinVaultAcceptFileRelaxations</key>
<array><string>default-tls:allowUnsigned</string><string>demo:allowServerGeneratedKey</string></array>
```

The refusal message prints the exact line with every entry the file needs. An
entry the file does not match (a block it does not declare, a relaxation that
block does not have) is refused too, so a production build with a leftover
development entry does not start; so is an acknowledgement when no native file
is shipped. Keep the acknowledgement in the build type or configuration that
ships the relaxed file (for example a `staging` flavor's own
`src/staging/AndroidManifest.xml`), so the production build carries none.

**Do not delete a custom `clientCertLabel` from JS / Dart — copy it into the
file.** The label decides which stored identity a block uses. If you drop it
from JS / Dart without writing it into the file, the block moves to the
`default` label and an enrolled device looks unenrolled: its key and
certificate stay under the old label, and the app would ask the user to enroll
again. Write `"clientCertLabel": "<the same value>"` in the block first; JS /
Dart may keep passing it.

**An endpoint with a query string has no form in the file.** The file's
endpoints are plain paths (`A-Z a-z 0-9 . _ ~ - /`): `pins?tenant=acme` cannot
be written there. An app that relies on one must move the query into a path on
its server (`tenants/acme/pins`) or stay on 2.13.0. This is a limit of this
release.

**Find out before you ship.** A debug build refuses nothing, but logs one
native warning line per start that begins with
`PinVault: a release build of this app would refuse to start:` and lists every
reason (Android logcat tag `PinVault`, iOS the device log). Run the debug build
once after the upgrade; no line means none of the rules above stops the start.
A `label` argument is checked when its method is called, not at start, so it
is not in that line.

**Expo (React Native).** The config plugin has a new option, `acceptFileRelaxations: ["default-tls:allowUnsigned"]`,
which writes both the Android meta-data and the Info.plist key. Without it the
plugin writes a `tools:node="remove"` line, so an acknowledgement that a
dependency's manifest brings is taken out at the merge. At prebuild an entry
that matches nothing in `nativeSecurityFile` (or the option without
`nativeSecurityFile`) stops prebuild; a relaxation the file states without an
entry is a warning.

A file that uses one of the five new keys is refused by PinVault 2.13.0 and
older (unknown key): ship it only with 2.14.0.

**Native apps (Android, iOS):** nothing to do. A security file block may now
also give `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
`vaultReportEndpoint` (a path under the block's `url`: no leading `/`, only
`A-Z a-z 0-9 . _ ~ - /`, no `.`, `..` or empty segment) and `clientCertLabel`
(1–128 printable ASCII, not starting with `host_`). An app that starts from the
file uses them, so it can talk to a backend with its own paths and keep its own
label. Code mode is unchanged. Before the library has started,
`isEnrolled` (and the other calls that take a label) without a label still
answer for the label `default`: an app that asks before start, for example to
decide whether to start an optional block, passes the file's `clientCertLabel`
itself.

## Upgrading from 2.12.1 to 2.13.0

**Native apps (Android, iOS):** nothing changes for apps that build their config
in code, except that `ConfigApiBlock.Builder.clientCertHosts` now refuses user
info (`https://user:1@host/`). New: an app can start from a security file.

**React Native / Flutter apps: check three things before upgrading.**

1. The native security file is now judged by the library first, in debug builds
   too. It must be strict JSON (no repeated key, comment or trailing comma) in
   plain ASCII; `url` / `enrollmentUrl` / `renewalUrl` are
   `https://host[:port][/path]` with no user info, query or fragment;
   `maxClientCertLifetimeDays` is at most 825; `clientCertHosts`,
   `requireCaTrust` and `wantPinsFor` are not empty lists; `staticPins` and
   `configApis` are not in one file. A file that breaks a rule stops the start
   with the JSON path.
2. Strings from JS / Dart must be ASCII, except the device alias, the unlock
   prompt's texts and a fetch body. Percent-encode a `PinVault.fetch` URL that
   holds other characters.
3. The default Config API (the one `applyTo` and the bridge's networking use) is
   the FIRST block of the native file, whatever order JS / Dart sends them in.
   If your app relied on the order of `configApis` in JS / Dart, put the blocks
   in that order in the file.

The server refuses two more things when a host is added from a URL: a backup pin
that is the pin of a certificate authority the server trusts (422
`backup_is_ca`), and a `backupPin` / `expectedLeafPin` that is present but not a
non-empty string (400 `invalid_field`).

### Starting from a security file

Nothing changes for apps that build their config in code. To move one to the
file:

1. Write `pinvault_security.json` by hand in the format of the bridges'
   [native security file](pinvault-react-native/README.md#native-security-file),
   using the values the setup wizard's code step shows, for the same Config APIs
   the code uses, marking an mTLS block that starts only after enrollment as
   optional. Compare its values with your code once: the block ids are the
   server's Config API ids, and a store is namespaced by block id, so a different
   id than the code used means one fresh config fetch on first start.
2. Put it in `src/main/assets/` (Android) or the app target's resources (iOS);
   other environments get their own file in their own source set / build
   configuration. Commit it.
3. Replace the builder and `init(context, config)` with `init(context, options)`
   / `start(options:)`, moving only the non-trust settings into
   `SecurityFileOptions`. Enrolled devices pass `includeOptional(<mTLS id>)`.
   A file is plain ASCII; its URLs are `https://host[:port][/path]` with no user
   info, query or fragment; `staticPins` and `configApis` do not go in one file.
   A block the file relaxes (`allowUnsigned`, `allowUnpinnedConfigApi`,
   `allowServerGeneratedKey`) starts in a release build only when the code names it:
   `acceptFileRelaxationsInRelease("block-id")`.
4. When the server's bootstrap pins or signing keys change (new bootstrap key,
   rotation to an offline backup, new signing key), ship an app update with a
   fresh file.

React Native / Flutter apps already ship the same file as their native security
file; nothing changes for them.

## Upgrading from 2.12.0 to 2.12.1

Nothing changes for apps. The server's start script now passes
`-XX:-UseBASE64Intrinsics` (CVE-2026-114938, "Java4Shell"). If you run the
server some other way than the image or `installDist` (your own `java -jar`,
another image, a service manager), add that flag yourself or run a JRE that
carries the fix. See SECURE_OPERATIONS.md.

## Upgrading from 2.11.0 to 2.12.0

Fixes from the 2026-11-17 security review and a scanner round. What can stop an
app, a server or a script that worked on 2.11.0:

**React Native on iOS — release builds refuse `http://` and `ws://`**

React Native's own `fetch`, `<Image>` and `WebSocket` refuse plain `http://` and
`ws://` in a release build, as on Android since 2.11.0. Move such requests to
`https` / `wss`, or set `PinVaultPinReactNativeNetworking = NO` in Info.plist
(it turns PinVault's networking hooks off altogether). Debug builds are unchanged.

**React Native and Flutter — name the Config API of a vault file in the native file**

In a release build whose native security file declares more than one Config
API, a `vaultFiles` entry without `configApi` accepts a JS/Dart `configApi`
only if it is `default`; anything else fails `start`. Add `"configApi"` to the
entry. Files with a single Config API, entries that already name it and debug
builds are unchanged.

**Server — a token needs its file, and a few answers changed**

- `POST /api/v1/config-apis/{id}/vault/{key}/tokens` answers `404
  vault_file_not_found` until the file is uploaded; deleting a file revokes its
  tokens. Scripts that issued tokens before uploading must upload first.
- On mTLS listeners a certificate that expired after the handshake gets `403
  certificate_expired` (renew; the identity is kept) and a verified certificate
  without a CN gets `403 client_identity_required`. Backends written to
  `SERVER_IMPLEMENTATION_GUIDE.md` may want to answer the same.
- Malformed admin input answers 400 where it answered 500; starting a Config API
  on a port in use answers 409.
- TLS listeners refuse client-initiated renegotiation and offer no SHA-1 / SHA-224
  signature schemes. A client limited to those was not supported before either.
- Migration V33 (`client_renewal_csrs`) runs on start.

**Operators — do not open the live database from another kernel in WAL mode**

Reading `pinvault.db` with `sqlite3` on a Mac through a Docker Desktop bind
mount (or from a network share) can crash the server (SIGBUS). Stop the
container first or run with `DB_JOURNAL_MODE=delete`; see SECURE_OPERATIONS.md.

## Upgrading from 2.10.0 to 2.11.0

Fixes from the 2026-11-14 security review. Four things can stop an app or a
server that worked on 2.10.0.

**Android and iOS — pinned clients send over TLS only**

`getClient()`, `getClient(settings)` and builders passed to `applyTo` (iOS:
`session()`, `session(settings:)`, `applyTo`) refuse `http://` and `ws://`
before anything is sent, and follow no redirect from `https` to `http`.
Requests your code sent in the clear through these clients were never pinned.

- Android: move such requests to a client of your own, or set
  `connectionSpecs` on your builder AFTER `applyTo`.
- iOS: use a session of your own. `followCleartextRedirects` is still
  accepted and has no effect.
- React Native on Android: in a release build RN's own `fetch`, `<Image>`
  and `WebSocket` refuse `http://` / `ws://` too (a debug build still reaches
  Metro).

**Android — call `applyTo` last**

`applyTo` now wraps the builder's `CookieJar` and adds an application
interceptor. Set your jar and add your interceptors before it. A WebSocket
upgrade that is redirected to another origin fails (`onFailure`), as in a
browser.

**Vault files**

- A device refuses a signed vault file older than the newest version it
  ever verified, also after `clearFile`, a wipe or an unenroll. The
  reference server keeps a file's version counter across delete and
  re-upload (migration V32). A backend of your own must not restart a
  file's version at 1: continue from the highest version you ever served.
- `loadFile`, `hasFile`, `fileVersion`, `fileStatus` and `unlockFile` for a
  key the config does not declare answer "nothing stored". Declare every
  file you read.

**iOS — a block made with `ConfigApiBlock.init` needs a signing key**

A block built with the initializer (not the builder) and without
`signaturePublicKey` / `signaturePublicKeys` used to start and verify
nothing. It is refused now, as on Android. Pass the key, or
`allowUnsigned: true` for tests and demos (a release build then also needs
`allowRelaxationsInRelease`).

**React Native and Flutter, release builds with a native security file**

- A vault file's `signaturePublicKey`, `encryption` and `userAuth` come
  only from its `vaultFiles` entry in `pinvault_security.json`. If the entry
  leaves one out and JS/Dart sets it — even to the default — `start` fails
  with `E_INVALID_CONFIG`. Copy the values into the entry.
- With `require.managedTrustRoots: true`, a block's `wantPinsFor` must be
  given in the native file's block.
- Every Config API the native file declares must be in the config. A block
  the app starts without (an mTLS block before enrollment) is marked
  `"optional": true` in the file; with managed trust roots there is no
  such exception.
- `..` in any relative endpoint is refused, in every build.

**Reference server**

- Upgrading a database written before 2.10.0 directly: start once with
  `VAULT_AT_REST_BIND_LEGACY=true`, then remove it. Without it the vault
  files stored in the old form are listed at start and their downloads
  fail. A server that already ran 2.10.0 needs nothing.
- `PIN_CHANGE_APPROVALS=N` needs N personal keys in `ADMIN_KEYS` (it
  accepted N−1, with which no change could ever be approved). A server with
  fewer refuses to start and says so.
- A gated request's query string is read exactly: parameter names are
  case-sensitive (`configApiId`, not `ConfigApiId`), and a query that reads
  two ways is answered `400 ambiguous_query`.
- After "forget identity", or for a device whose certificate does not prove
  its device id (a token not bound to the device, no attested key), a new
  attestation key is `key_mismatch` again until an admin resets the device.
- `sample-host/.env.production.example` now sets
  `PIN_LIVE_CHECK_ALLOW_OVERRIDE=false`: no pin set the host does not serve
  is published, with or without a reason. A certificate the server installs
  itself must be served by the host before its pins can be published. Leave
  the line out of an existing `.env` to keep the override.

## Upgrading from 2.9.x to 2.10.0

**React Native and Flutter, release builds with a native security file**

What a changed JS/Dart bundle could still loosen is now the native file's
(`pinvault_security.json`). Every key the bridges read is classified
(`ConfigFieldPolicy`: native only, tighten only, checked, free); a key added
later cannot become JS's by default. Move these into the native file:

- **`healthEndpoint`** of a block: a release build takes it from the file
  (new block field `healthEndpoint`) or uses the default. JS pointing it at a
  path that never answers "ok" rolled back every new config.
- **Vault files**: a release build takes vault files only from the file's
  `vaultFiles` section, also when the section is missing (declare at least
  `{"key": "…"}` per file). New per-file `wipeWhenStale: true`.
- **`expiredConfigGrace`**: at most the file's `require.expiredConfigGraceSeconds`,
  0 when it names none (it was 7 days from JS).
- **`maxClientCertLifetimeDays`**: JS may lower it; raising it past 825 days
  needs the file's block field `maxClientCertLifetimeDays`.
- **`managedTrustRoots`**: it widens trust (hosts without a pin entry go through
  the signed config's roots), so a release build takes it from
  `require.managedTrustRoots` only — also without a native file.
- **`requireUnlockedDeviceAllowFallback`** (`android.` / `ios.`): when the file
  requires an unlocked device, the fallback to a key without that flag needs
  `require.requireUnlockedDeviceAllowFallback: true` (any build).
- **React Native networking** (RN only): `android.pinGlobalNetworking: false` and
  `requirePinnedReactNativeNetworking: false` are refused in a release build
  unless `require.allowUnpinnedReactNativeNetworking: true`.

**Android library**

- A redirect to another origin (scheme, host or port) no longer carries the
  app's own headers (a `Cookie`, an API key, what its interceptor adds) from
  clients made by `getClient()` / `applyTo()`, and a 307/308 body is not sent
  there again (the call fails with an `IOException`). OkHttp used to drop
  `Authorization` only. Same-origin redirects are unchanged; the iOS library
  already behaved this way. An app that relied on a credential following a
  cross-origin redirect must send it to the target itself.

**Server**

- **Signing-key sets must name their Config APIs.** `PUT /api/v1/signing-keyset`
  refuses a set without `configApiIds` (409): make it with
  `signing-keys.sh keyset -a <every Config API id>`. `ALLOW_UNSCOPED_KEY_SETS=true`
  accepts unscoped sets as before (with the warning).
- **Vault content at rest is bound to its file.** New blobs are `VLT-ENC2`
  (the Config API and key in the AES-GCM associated data); `VLT-ENC1` blobs
  still open and the startup pass rewrites them. A downgrade to 2.9.x cannot
  read `VLT-ENC2` blobs: upload those files again after a downgrade.
- **Approval cards** of a vault upload, a bootstrap certificate change, a
  Config API start and a device key reset go stale (409) when what they act on
  changed before approval.
- **Attestation after re-enrollment**: a device that attests over mTLS with
  the key of its current client certificate has its old attestation key
  released and the new one registered (it used to stay `key_mismatch` until
  an admin forgot the device). Over plain TLS nothing changes.
- **The ACL manager** lists the device ids phones send (`GET
  /api/v1/config-apis/{id}/device-ids`) and takes one typed in; ACLs written
  from the old list (connection-report names) never applied — check them.

## Upgrading from 2.8.x to 2.9.0

**React Native and Flutter, release builds**

- **`requiredSignatures`, `recoveryPublicKeys` and `requiredRecoverySignatures`
  come from the native security file.** A release build refuses a value the
  bundle passes when the file does not declare it (`E_INVALID_CONFIG`,
  "declare requiredSignatures for Config API … there"), unless it is the
  default (`requiredSignatures: 1`, no recovery keys). Copy what your bundle
  passes into the file:
  `{"configApis":[{"id":"api", …, "signaturePublicKeys":["…","…"],"requiredSignatures":2,"recoveryPublicKeys":["…"]}]}`;
  the bundle may repeat the same values or leave them out. Debug builds are
  unchanged.
- **Endpoints must be plainly relative.** `configEndpoint`, `healthEndpoint`
  and the other `*Endpoint` values may not start or end with whitespace,
  contain a backslash or begin with `scheme:`. A vault file's `endpoint`
  follows the same rule (debug builds too) and may not contain a `..` path
  segment.
- **`serverScope` and `clientCaPins` come from the native security file.** A
  release build with a `pinvault_security.json` refuses either one from the
  bundle when the file does not declare it for that Config API
  (`E_INVALID_CONFIG`, "declare serverScope for Config API … there"). Copy the
  value into the file: `{"configApis":[{"id":"api", …, "serverScope":"default-tls","clientCaPins":["…"]}]}`;
  the bundle may repeat it or leave it out. Use the scope the app already
  runs with: a different one starts a new, empty config store. Debug builds
  are unchanged.
- **Redirects.** `PinVault.fetch` (and every pinned session on iOS) sends only
  `Accept`, `Accept-Language` and `User-Agent` to a redirect target on another
  host or port, and returns a 307/308 that would repeat a request body there
  instead of following it. An API that redirects authenticated calls to
  another host has to be called at that host directly.
- **Flutter WebSockets.** `PinVaultWebSocket.connect` refuses `Host`,
  `Connection`, `Upgrade`, the other hop headers and `Sec-WebSocket-*` in
  `headers`. A subprotocol is no longer asked for with a
  `Sec-WebSocket-Protocol` header: pass
  `PinVaultWebSocket.connect(url, protocols: ['graphql-transport-ws'])`.
- **`PinVault.fetch` `timeoutMs` on iOS** now bounds the whole exchange
  (redirects and a slow body included), as on Android; a request that relied
  on it being an idle timeout needs a larger value.

**iOS**

- **`requireUnlockedDevice()` no longer falls back silently** (Android: since
  2.3.1). When the Keychain refuses a `WhenUnlockedThisDeviceOnly` key,
  enrollment or the import of a client certificate fails with
  `PinVaultError.unlockedDeviceKeyRequired` instead of quietly making a key
  that also works while the device is locked. To keep the old behaviour:
  `.requireUnlockedDevice(allowFallback: true)`; in React Native / Flutter
  `ios: { requireUnlockedDeviceAllowFallback: true }` next to
  `requireUnlockedDevice: true`. Code that switches over `PinVaultError`
  exhaustively needs the new case.
- **Issuer pins**: the same rule as on Android below (the pinned certificate
  above the leaf must be a CA, the leaf must not be limited to another use
  than serverAuth).
- **Certificate renewal** answers `failed` instead of `notApplicable` while the
  Keychain or the credential store cannot be read. Treat `failed` as "try
  again later", as for a network failure.
- **Redirects**: see above; a pinned session no longer forwards custom
  headers or a 307/308 body to another host, port or scheme. That includes
  `Range` and the conditional headers (`If-None-Match`, `If-Modified-Since`,
  `If-Range`, …): a resumed or conditional download that is redirected to
  another host (a CDN) gets the whole resource with `200`, not `206`/`304`.
  Check the status before appending to a partial file, or request the final
  host directly.
- **`wss` sockets the trust check never saw are closed.** 2.8.1 documented
  this but the callback was never reached; a `URLSessionWebSocketTask` from a
  pinned session is now cancelled with close code 1008 when it opens over a
  connection the session's delegate was not asked about (a
  certificate-validation bypass on the device), and the host is reported as
  `tls-unverified:<host>` in the attestation evidence.
- **Signed configs are bound to the request they answer (`view`)**: the same
  rules and upgrade notes as on Android below (a `wantPinsFor` list changed
  in a release costs one extra fetch at the first start, offline that start
  fails with `noConfigAvailable`). The refusal is the new
  `PinVaultError.configViewMismatch(message:)` (`exceptionName`
  `ConfigViewMismatchException`) in `UpdateResult.failed`; code that switches
  over `PinVaultError` exhaustively needs the new case.

**Android**

- **`ConfigApiBlock(...)` built with the constructor needs a signing key or
  `allowUnsigned = true`.** Blocks made with `ConfigApiBlock.Builder` /
  `configApi { … }` are unaffected (the builder always required one). A block
  made with the data-class constructor and neither `signaturePublicKey` nor
  `signaturePublicKeys` now fails `init` with "signaturePublicKey is missing".
  Pass the key, or — tests and demos only — `allowUnsigned = true`; a release
  build then also needs `relaxationsInRelease = true`, as with the builder.
- **Issuer pins.** A pin that matches a certificate above the leaf counts only
  when that certificate is a CA (`basicConstraints: CA`) and the server's
  certificate has no `extendedKeyUsage` or one with serverAuth. Real CA
  chains are unaffected. A private setup that pins a hand-made "CA" without
  `basicConstraints`, or serves a clientAuth-only certificate, must fix the
  certificate or pin the server's own key instead.
- **`isEnrolled` & co. on a locked device.** With `requireUnlockedDevice()`
  these calls threw a Keystore exception while the device was locked; they
  now return false / null, meaning "cannot tell". Do not treat that false as
  "not enrolled" in code that runs in the background: `enroll` itself refuses
  with the reason while the store cannot be read.
- **After `ForceUpdateFailedException`** the pinned clients refuse every
  handshake until an update succeeds (they used to keep working with the
  stored config). `PinVault.updateNow()` or the next `init` brings them back.
  The same now holds for `init` on a device without its client certificate
  when the stored config has `forceUpdate`: the result was already
  `ClientCertificateRequiredException`, and the stored config is no longer
  left in the clients — enroll, then `init` again.
- **No fallback to the bundled `clientKeystore(...)` while the device's own
  identity cannot be read.** When an enrolled identity whose key was
  imported from a PKCS12 (or the credential store itself) cannot be read
  because the Keystore fails or the device is locked, no client certificate
  is presented; the bundled keystore used to be presented instead. An mTLS
  server then refuses the handshake until the next load (next start, or an
  enroll / renew / unenroll). A device with nothing enrolled still presents
  the bundled keystore as before.
- **Host client certificates go when the config says so.** A config that
  switches `mtls` off for a host, or whose new host certificate cannot be
  downloaded or loaded, no longer leaves the previous certificate presented
  to that host. If you relied on the old certificate surviving a failed
  download, the host gets no client certificate until the next config
  update that can load one.
- **Signed configs are bound to the request they answer (`view`).** Apps
  without `wantPinsFor(...)`: nothing to do — the server signs their full
  config exactly as before, and the app now refuses a narrowed view it did
  not ask for (`UpdateResult.Failed` with `ConfigViewMismatchException`,
  reported as `config_update_failed`). Apps with `wantPinsFor(...)`: nothing
  breaks against any server — a payload without `view` (a server before
  2.9.0, or the full config) is still accepted — but the protection against
  being handed another request's or another device's narrowed view needs a
  2.9.0 server (or a custom backend that writes `view`, see
  SERVER_IMPLEMENTATION_GUIDE.md §3). A release that CHANGES the
  `wantPinsFor` list discards the stored config at its first start (it was
  fetched for the old list) and fetches again: online that is one extra
  fetch; offline the first start fails with `NoConfigAvailableException`
  until the Config API is reachable, as on a fresh install. A custom
  `CertificateConfigApi` + `SignedConfigSource` needs no code change; its
  backend must write `view` into narrowed signed payloads for scoped blocks
  to be protected, and must NOT write it into a full config (an app without
  `wantPinsFor` refuses that).
- **Custom backends signing narrowed views: add `view` to the payload.** For
  `?hosts=`/`X-Device-Id` answers write
  `"view":{"hosts":[canonical requested set],"deviceId":"<X-Device-Id>"}`;
  never for the full config.

**Signing-key sets**

- Make the next set with the Config APIs it is for:
  `signing-keys.sh keyset -v N -k … -s … -a default-tls,sample-mtls` (every
  Config API of the server; the app's `serverScope` is one of them). Sets
  without the list keep working. Never use one recovery key for two
  deployments: a set made for one would be accepted by the other's apps.

**Server, two-person approval**

- Change requests still pending when the server is upgraded answer `409` on
  approval and have to be requested again (their staleness fingerprint did
  not cover the trust roots).
- A gated request whose `Content-Type` names a charset other than UTF-8 is
  refused (`415`); `POST /api/v1/pin-snapshots/{id}/restore` answers `400` to
  a body that is not `{}` or `{"hostname": "…"}`.

## Upgrading from 2.7.0 to 2.8.0

**React Native and Flutter, release builds**

- **A declared block names its `url` in the native security file**, and
  `enrollmentUrl` / `renewalUrl` from JS or Dart are refused unless the file
  names them too (`E_INVALID_CONFIG`, "declare url / enrollmentUrl / renewalUrl
  for Config API … there"). Copy the values your bundle passes into the file:
  `{"configApis":[{"id":"api","url":"https://config.example.com/","renewalUrl":"https://renew.example.com/", …}]}`;
  the bundle may repeat them or leave them out. Debug builds are unchanged.
- **iOS `ios.resolve` comes from the file**: a release build refuses a map from
  the bundle unless the file has `"ios": {"resolve": {…}}` at its top level,
  and the file's map is fixed in every build. Android ignores the section.
- **`PinVault.fetch` headers**: `Host`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` and
  `Content-Length` are refused; the HTTP client sets them from the URL and body.

## Upgrading from 2.6.1 to 2.7.0

**React Native, release builds**

- **`tokenHosts` comes from the native security file.** A release build whose
  `pinvault_security.json` has the block but no `tokenHosts` now refuses a
  `tokenHosts` given from JS (`E_INVALID_CONFIG`), the way it already refused
  `clientCertHosts`. Move the list into the file:
  `{"configApis":[{"id":"api","tokenHosts":["api.example.com"], …}]}`; JS may
  repeat it or leave it out. Debug builds are unchanged.

**Flutter, release builds**

- **`tokenHosts` comes from the native security file** here too: a release
  build whose `pinvault_security.json` has the block but no `tokenHosts`
  refuses a `tokenHosts` given from Dart (`E_INVALID_CONFIG`), as it already
  refused `clientCertHosts`. Move the list into the file; Dart may repeat it or
  leave it out. Debug builds are unchanged.

## Upgrading from 2.6.0 to 2.6.1

**iOS (also React Native and Flutter on iOS)**

- **Without `tokenHosts`, only the block's own Config API carries
  `PinVault-Token`** — the Android behaviour since 2.4.1. An iOS app that
  relied on the token reaching every pinned host (its API hosts among them)
  must now name those hosts: `tokenHosts("api.example.com", "*.cdn.example.com")`
  in the block (`tokenHosts: [...]` in the React Native and Flutter configs).
  Android apps are unaffected.

Nothing else changes; the server is the same as 2.6.0.

## Upgrading from 2.5.0 to 2.6.0

**Server (demo-server / sample host)**

- **`CONFIG_API_ADMIN_ROUTES` is off by default.** If you call admin routes
  (with `X-API-Key`) on a Config API port — the ports devices reach — they now
  answer `403 admin_routes_disabled`: move those calls to the management port,
  or set `CONFIG_API_ADMIN_ROUTES=on` to keep the old behaviour. The sample
  host's LAN demo keeps `on`; its production profile was already `off`.
- **Proof replay cache per device key:** a mock host (or your backend on the
  reference verifier) refuses a device key past `PINVAULT_PROOF_PER_KEY_LIMIT`
  live proofs (default 600, about 5 requests a second sustained) with `429`
  (`proof_quota`; a full cache, `proof_busy`, is now `429` too instead of
  `401`). Raise it, or `0` for no limit, if one device legitimately sends more.

**Libraries**

- **Android and iOS, `allowServerGeneratedKey()` only:** a PKCS12 enrollment
  answer must carry the leaf with its issuing CA, stay within
  `maxClientCertLifetimeDays` and match `clientCaPins`, as a CSR answer always
  had to. The reference server's PKCS12s do; check a server of your own.
  The reference server makes those certificates valid for 365 days
  (`CLIENT_CERT_TTL_DAYS` applies to CSR enrollments only): a block with
  `maxClientCertLifetimeDays` below 365 now refuses them.
- **iOS:** sockets from `webSocketTask(for:)` carry the attestation token when
  one is held; use `try await session.makeWebSocketTask(for:)` to wait for one.
  A socket opened outside the library can add
  `PinVault.shared.webSocketUpgradeHeaders(for:)`.
- **React Native / Flutter:** `fetch` (and Flutter's `PinVaultWebSocket.connect`)
  refuses `PinVault-Token` and `PinVault-Proof` in its `headers` (the library
  sets them). Flutter's iOS
  plugin needs PinVault 2.6.0.
- **Android:** a second `init` no longer changes the running config or the
  Keystore options; call `reset()` first to set up again with another config.

## Upgrading from 2.4.2 to 2.5.0

Nothing to change: every addition is opt-in.

**Libraries**

- **Android:** the same code as 2.4.2; only the version moves.
- **iOS:** `PinnedSession.webSocketTask(for:)` opens pinned `wss://` sockets
  (README, "Pinned WebSockets"). A socket to a host that has a
  `resolve(host:to:)` entry is refused.
- **React Native:** on Expo with your own Android backup rules
  (`fullBackupContent` / `dataExtractionRules`, e.g. `expo-secure-store`),
  prebuild now merges PinVault's excludes into them instead of failing.
- **Flutter:** new, `pinvault_flutter` 2.5.0 (Flutter 3.44+); see its README.

**Server (demo-server / sample host)**

- **Behind a reverse proxy** (Cloudflare, a tunnel, a load balancer), set
  `TRUSTED_PROXIES` to its addresses (and `CLIENT_IP_HEADER` if it is not
  `X-Forwarded-For`), or every per-address limit counts the whole fleet as one
  caller — as before 2.5.0. Leave it unset when devices connect directly.
- **One log line per device request** on the Config API and recovery
  listeners (logger `ConfigApiAccess`); `LOG_LEVEL_CONFIG_API_ACCESS=OFF` turns
  it off.

## Upgrading from 2.4.1 to 2.4.2

**Libraries (Android, iOS, React Native)**

- **`allowUnsigned()` / `allowUnpinnedConfigApi()` are refused in release
  builds** (Android: the app is not `android:debuggable`; iOS: compiled without
  `DEBUG`). `init` / `start` and enrollment fail before anything is sent, naming
  the block. Remove them from release builds, or — when the release app really
  talks to an unsigned or unpinned Config API — add `allowRelaxationsInRelease()`
  to the block. React Native does this itself where the native security file
  allows the relaxation; nothing to change there.
- **`clientKeystore(bytes, password)` needs the password** (the `"changeit"`
  default is gone; an empty one is refused).
- **React Native on Expo:** add the package to `plugins` in `app.json` instead
  of the manual Info.plist / AppDelegate / security-file steps (README, "Expo").

**Server (demo-server / sample host)**

- **`PinVault-Token` is ES256 by default.** A backend that verifies tokens with
  the HS256 secret from `GET /api/v1/attestation/token-secrets` refuses the new
  tokens. Either move it to the public keys of `GET /api/v1/attestation/jwks`
  (SERVER_IMPLEMENTATION_GUIDE.md, "Attestation": Kotlin, Node, Python
  snippets), or keep `PINVAULT_TOKEN_ALG=HS256` until every backend has moved.
  The old HS256 secret keeps verifying tokens issued before the switch until you
  delete it.
- **The token's audience is required.** A `PinVaultTokenAuth` without
  `audience` / `audiences` now refuses every token (it accepted any `aud`).
  Set your Config API id. The mock hosts accept the server's own Config APIs, or
  `MOCK_HOST_TOKEN_AUDIENCES`.
- **`HOST_CLIENT_CERT_REQUIRE_GRANT` and `PINVAULT_TOKEN_REQUIRE_PROOF` are on
  by default.** A scope without a device host ACL no longer hands out a host's
  client certificate (`403 host_not_allowed`); set the ACL, or `false` to keep
  the old behaviour (the sample host's demo `.env` does). Mock hosts that
  require a token now also require the `PinVault-Proof` (`proofOfPossession()`
  on the block); `false` turns it off. An existing `.env` with these keys
  **empty** now means `true`. The sample host's `setup.sh` (demo profile)
  writes `HOST_CLIENT_CERT_REQUIRE_GRANT=false` and
  `CLIENT_P12_PASSWORD=changeit` where they are empty or missing.
- **No `"changeit"` for P12s.** Uploads need the keystore's password; a client
  that does not negotiate a P12 password (libraries before 2.1) needs
  `CLIENT_P12_PASSWORD` set on the server, or it is refused before its
  enrollment token is spent. The dashboard shows a generated P12's one-off
  password once — copy it then.

## Upgrading from 2.4.0 to 2.4.1

Nothing to change in app code. What behaves differently:

- **A probe that fails raises its signal** (Android, iOS): a root, hooking or
  other integrity probe that throws, or cannot read what it looks at, now
  reports its flag raised with `error:<probe>` evidence instead of clean. The
  server holds 2.4.0 clients to the same rule (an `error:` signal, or a
  client-measured signal missing from the report, counts as raised). A device
  whose probe keeps failing is now judged by the policy's action for that
  flag; watch the dashboard's rejection stats after upgrading the server.
- **`ATTESTATION_POLICY_DEFAULT=production`** (server): `rooted`, `emulator`,
  `debuggable`, `hooking_framework`, `app_integrity` and `software_key` are
  read as `reject` whatever the stored policy says, and lowering one needs a
  second admin's approval (`PIN_CHANGE_APPROVALS>=2`). A Config API whose
  stored policy was loosened earlier rejects those devices again once the
  server runs with this profile. The sample host's production profile sets it,
  and `MOCK_HOST_REQUIRE_TOKEN=true`.
- **React Native**: `WebSocket` is pinned on iOS (it was only on Android) —
  a `wss://` host without a pin entry is now refused there, and
  `requirePinnedReactNativeNetworking` fails `start` when the hook is not in
  place. React Native 0.81+ is supported (was 0.87+). A WebSocket to a host
  that requires a client certificate does not work on iOS yet.

## Upgrading from 2.3.x to 2.4

Everything new in 2.4 is off by default on the server and in the library,
except what follows.

- **Vault file keys** must match `[A-Za-z0-9._-]{1,64}` and not be only dots
  (Android, iOS, React Native). An app with another key fails at `init`:
  rename the file (`vaultFile("<new key>")`); it is fetched again.
- **`GuardedOperation.LOAD_FILE`** (iOS `.loadFile`): `loadFile` now asks the
  environment guard. An exhaustive `when` / `switch` over the enum needs a
  branch for it.
- **R8 (Android):** the library keeps only its six Gson wire types; `PinVault`
  and the configuration types are renamed in minified apps. Code that looked
  them up by name (reflection) breaks.
- **`IntegrityVerdictProvider.verdict(nonce, deviceId)`** is the method the
  library calls; the old `verdict(nonce)` is its default, so existing
  providers keep working.
- **The attestation token goes over HTTPS only** (Android, as on iOS), and a
  redirect to another host no longer carries it.
- **React Native, release builds:** a native security file
  (`pinvault_security.json`) is required when the config has Config APIs or
  static pins (opt out: manifest meta-data
  `io.github.umutcansu.pinvault.ALLOW_NO_NATIVE_SECURITY_FILE` / Info.plist
  `PinVaultAllowNoNativeSecurityFile`); `requirePinnedReactNativeNetworking`
  is on; `expiredConfigGrace` is at most 7 days. See
  `pinvault-react-native/CHANGELOG.md`.
- **Server, strict policy:** new flags reject — `bootloader_unlocked`,
  `boot_not_verified`, `key_revoked`, `report_mismatch`, `config_rollback`
  (from the stored hardware facts, V26), and, only when their feature is on,
  `fresh_attestation_failed`, `fresh_attestation_overdue`, `token_anomaly`.
  Stored policies take them at the profile's action; measure under `lenient`
  first if in doubt. Migrations V26–V28 run at start.
- **Sample host, production profile:** v2 verdicts, `PINVAULT_TOKEN_REQUIRE_PROOF`,
  a daily fresh key attestation and token anomaly counting are on. App builds
  older than 2.4 send no proof and no fresh chain: their requests to token
  hosts are refused and their hardware-attested devices become
  `fresh_attestation_overdue` after 4 days. Ship 2.4 with `proofOfPossession()`
  first, or set those flags to `warn` until old builds are gone.

## Upgrading from 2.3.0 to 2.3.1

Everything compiles unchanged. One behaviour changes for apps that call
`requireUnlockedDevice()`:

### `requireUnlockedDevice()` no longer falls back silently

Until 2.3.0, when a device's Keystore refused to make a key with
`setUnlockedDeviceRequired(true)`, the library made the key **without** the
requirement and logged a warning; the app had no way to know its keys were
usable while the phone was locked. Now the operation that needed the key
fails with `UnlockedDeviceKeyRequiredException` (a subclass of
`SSLPinningException`): `init` returns `InitResult.Failed` for the store
keys, enrollment `ClientCertEnrollmentResult.Failed`, a vault file
`VaultFileResult.Failed`, an imported P12 the same, each with that cause.
Devices whose Keystore accepts the flag — every Android 9+ device that
passes CTS — see no difference; Android 7 and 8 never had the flag and are
unchanged.

```kotlin
// Before 2.3.0 and now — strict: a refusing Keystore fails the operation.
.requireUnlockedDevice()

// The old behaviour, as an explicit choice: make the key without the
// requirement and warn. Java: requireUnlockedDevice(true).
.requireUnlockedDevice(allowFallback = true)
```

Keys that already exist are untouched either way; the option applies to
keys generated from now on ([Production Security Checklist §9](GUIDE.md#9-optional-keys-that-work-only-while-the-phone-is-unlocked-22)).

## Upgrading from 2.2.x to 2.3

Most apps compile unchanged. The exception: `PinVaultConnectionEvent` gained
an `Attestation` variant, so an exhaustive `when` over connection events needs
one more branch (or an `else`). What to expect:

- **Attestation is off** until a block calls `attestation()`; nothing changes
  for apps that do not. Play Integrity needs the separate
  `pinvault-play-integrity` artifact and a provider registered on the
  config; without it the APK carries nothing of Play Services.
- **Reference server:** migrations V21–V23 add the attestation tables and
  the Play Integrity columns; stored policies gain `play_integrity` /
  `play_integrity_missing` as `warn` automatically. Server keystores are
  rewritten as PKCS12 at start-up (file names unchanged); a JDK 9+ server
  of an older version still opens them. `CONFIG_API_ADMIN_ROUTES=off` and
  `ATTESTATION_KEY_POLICY=enforce` are the production profile, not the
  default.
- **A host entry that lists the same pin twice** is refused, by the library
  and by the reference server: a rotation needs two different pins.
- **Pinned clients follow no redirect into the clear.** `getClient()` and
  `getClient(settings)` no longer follow an https→http redirect, and the
  Config API's own client follows no redirect at all, not even to another
  https host. Builders you pass to `applyTo` keep their own settings.
- **An issuer pin checks the host name too.** When a host's pin matches a CA
  certificate in the chain rather than the leaf, the leaf must now carry a
  `subjectAltName` for that host, or the handshake fails with
  `HostnameMismatchException` (a `CertificateException`; no config refetch is
  tried for it). Leaf pins are unchanged, so self-signed and SAN-less
  certificates pinned by their own key still work.
- **The consumer R8 rules no longer keep PinVault's class names.** In a
  minified app the library's log tags are obfuscated; add
  `-keepnames class io.github.umutcansu.pinvault.**` yourself if you need
  them in logs.
- **Response bodies are read with a ceiling:** 1 MiB for a config, 256 KiB
  for small answers (enrollment, renewal, key registration, attestation,
  host client certificates), 64 MiB for a vault file. A larger body fails as
  an `IOException`; a vault fetch reports it as `Failed` with code
  `response_too_large`.
- **`VaultFileResult.Failed` has a `code`** (one of the
  `VaultFileResult.Failed.CODE_*` constants, or `http_<status>`), and the
  distribution report sends that code to the server instead of `reason`.
  `reason` still carries the full text for the app and the local log.

## Upgrading from 2.1.x to 2.2

Most apps compile unchanged. What to expect, and what may need a line:

- **Signed blocks: each vault file needs one fetch.** A copy stored by 2.1.x
  has no signature on record, so `loadFile` returns `null` for it
  (`fileStatus` = `NEEDS_FETCH`) until `fetchFile` / `syncAllFiles` has run
  once. Nothing is deleted. (The same release already asks a signed block for
  one config fetch, see the changelog.)
- **A server that answers enrollment with a P12** now gets `Failed` unless
  the block calls `allowServerGeneratedKey()`. The reference server from 2.1
  on issues over the CSR and needs nothing.
- **A server that issues a certificate without its CA certificate** (a chain
  of one), or valid for more than 825 days, is refused: send leaf + CA, or
  raise `maxClientCertLifetimeDays`.
- **The verification code is 16 characters.** A screen that showed 8 needs
  the room; a server of your own must compute the same 80 bits.
- **A backend of your own with `serverScope` set** must send
  `X-Vault-Signature-V2` for its vault files.
- **A custom `CertificateConfigApi` on a signed block** must also implement
  `SignedConfigSource` and hand over the signed envelope; otherwise `init`
  returns `Failed`, unless the block calls `allowUnsigned()`. See
  [Custom backend](#custom-backend).
- **`when` over `EnrollmentRefusal`** needs branches for
  `ATTESTATION_FAILED` and `CSR_REQUIRED`.
- **Pointing a block id at another Config API** (a new `configUrl` or
  `serverScope`) gives it a store of its own; going back finds the old
  watermarks again. **Changing the compiled-in signing or recovery keys** (or
  their thresholds) resets the replay watermarks once, on purpose.
- **`clientCertHosts`** — if you set it, list every host that must see the
  client certificate; `mtls = true` pins then add none.
- **An `END_TO_END` file served as `plain`** is refused (`Failed`).
- **Reference server:** mint enrollment tokens with the phone's device id
  (see [Where the token comes from](GUIDE.md#where-the-token-comes-from)) wherever the certificate must stand in for
  the device — `TOKEN_MTLS` files, key replacement over mTLS, host client
  certificates. `API_KEY` needs 16 characters.
- Stored P12 identities and host client certificates are moved into the
  Android Keystore on first load. Going back to 2.1.x afterwards means
  enrolling again (2.1.x does not know the imported form).

## Upgrading from 2.0.x to 2.1

No app code changes are needed from 2.0.9. A backend of your own that serves
vault files to a signed block must start sending `X-Vault-Signature`
([Signed vault files](GUIDE.md#signed-vault-files-21)); the reference server does.
On the first start 2.1 moves the 2.0.x
EncryptedSharedPreferences files (configs, client certificates, cached vault
files) into its Keystore-backed store and deletes them. Going back to 2.0.x
afterwards starts from scratch: bootstrap pins, re-enrollment, re-download.
Details: [Encrypted storage moves to the Android Keystore](#encrypted-storage-moves-to-the-android-keystore-21).

## Upgrading from 2.0.x to the security-hardened stream

The hardening changes (per-host pinning, required signatures, replay/freshness,
required P12 hash) flip several defenses from "optional" to "required". The
upgrade path depends on what your backend already does.

### 1. `signaturePublicKey` is now required on every `ConfigApiBlock`

```kotlin
// Before — accepted silently, signatures off.
.configApi("api", "https://api.example.com/") {
    bootstrapPins(...)
}

// After — `build()` throws IllegalArgumentException unless one of these is set.
.configApi("api", "https://api.example.com/") {
    bootstrapPins(...)
    signaturePublicKey("MFkwEwYHKoZIzj0CAQYIKoZI...")   // production
}

// OR, for tests / unsigned-endpoint demos:
.configApi("api", "https://api.example.com/") {
    bootstrapPins(...)
    allowUnsigned()    // disables signature, freshness, replay checks together
}
```

The exception message points at the same fix: set `signaturePublicKey(...)` or
call `allowUnsigned()` to opt out explicitly.

### 2. Signed configs must include `issuedAt` and `expiresAt`

If you run the demo server, you already get this — it stamps the fields and
honors `CONFIG_TTL_SECONDS` (default 24h).

If you run your own server, the signed payload must now look like:

```json
{
  "version": 3,
  "pins": [...],
  "issuedAt": 1715423456789,
  "expiresAt": 1715509856789
}
```

Both fields are Unix epoch **milliseconds**. Set `issuedAt = now()` and
`expiresAt = now() + ttl` right before signing. The library rejects responses
where either field is missing/zero, where `expiresAt <= now`, or where
`issuedAt` is lower than or equal to the stored one and the content differs
from the stored config. The same signed config served again (equal
`issuedAt`, identical content) is reported as `AlreadyCurrent`, not as a
replay. See `SERVER_IMPLEMENTATION_GUIDE.md` for sample
signing code.

### 3. Enrollment must return `X-P12-SHA256` header

```
HTTP/1.1 200 OK
Content-Type: application/octet-stream
X-P12-SHA256: <base64(sha256(p12Bytes))>

<p12 bytes>
```

The library refuses to install a P12 if the header is absent. Compute the
SHA-256 over the response body and Base64-encode it (no padding stripping).

### 4. Pin scoping is per-host

Pin entries no longer cross-validate hosts. If your config registers pins for
both `bank.com` and `analytics.com`, the bank cert will only validate on
`bank.com` — analytics's pins cannot be used to MITM the bank channel even
when their private key leaks.

Wildcard support is RFC-6125-style single-label: `*.example.com` matches
`api.example.com` and `cdn.example.com`, but **not** `example.com` (apex) or
`a.b.example.com` (multi-label).

### 5. Per-host version downgrade is rejected

`updateNow()` now refuses a fetched config whose `HostPin.version` is lower
than the stored value for the same hostname. If you intentionally rolled back
a host's pin set (e.g., to revoke a bad rotation), bump the per-host
`version` past the previous value rather than resetting it.

### 6. `PinVaultConnectionEvent` is no longer one-of

The sealed class gains a `ConfigUpdate` variant alongside `Connection`.
Exhaustive `when` expressions over it need an extra branch — the compiler
will tell you exactly where. If you only care about handshake outcomes:

```kotlin
.onConnectionEvent { event ->
    when (event) {
        is PinVaultConnectionEvent.Connection   -> handle(event)
        is PinVaultConnectionEvent.ConfigUpdate      -> Unit  // ignore
        is PinVaultConnectionEvent.ClientCertRenewal -> Unit  // 2.1
        is PinVaultConnectionEvent.Attestation       -> Unit  // 2.3
    }
}
```

Listeners that already use `PinVaultBackendReporter` need no code change —
the reporter handles both variants internally and POSTs to separate
endpoints.

### 7. Demo server: `API_KEY` is now required to start

```bash
# Before — silently disabled auth.
docker compose up

# After — refuses to start.
API_KEY=your-secret docker compose up

# Or opt out explicitly (dev only):
ALLOW_ANONYMOUS_ADMIN=true docker compose up
```

### 8. Custom `configApiId`? Add your own backup exclusion (2.0.x only)

From 2.1 every block is covered by the bundled rules; see [Encrypted storage moves to the Android Keystore](#encrypted-storage-moves-to-the-android-keystore-21).

The library's backup rules can only name the ids it knows (`default`,
`default-tls`, `secure-mtls`) — Android's `<exclude>` takes no wildcards. If
you register another id, your stored pins go into cloud backup and device
transfer, and restoring an old backup reinstates an old pin set:

```xml
<!-- your fullBackupContent AND both sections of your dataExtractionRules -->
<exclude domain="sharedpref" path="ssl_cert_config_my-api.xml" />
```

…or set `android:allowBackup="false"`. `PinVaultConfig.Builder.build()` logs a
warning naming the exact line when it sees an uncovered id. Nothing breaks if
you ignore it; the exposure is the M-07 downgrade-by-restore path.

### 9. No action needed: stored pin format gained a field

`CertificateConfigStore` now persists each host's `forceUpdate` flag as a
trailing field (`hostname|version|hash1,hash2|forceUpdate`). Entries written by
earlier versions have three fields and load with `false`, so upgrading in place
needs no migration and no refetch. (Downgrading the library below this version
is not supported — an older parser would fold the new field into the last pin
hash.)

From 2.2 the pins are stored as JSON (`config_pins_json`) instead. The
`|`-separated entry above is read once on the first load and rewritten as
JSON; nothing needs to be done.

### Suggested rollout order

1. Update server first so signed responses carry `issuedAt`/`expiresAt` and
   enrollment returns `X-P12-SHA256`.
2. Update client APK; the new library accepts both old (legacy-pinned) and new
   pin entries — only the signature/freshness checks are stricter.
3. Once all devices are on the new APK, you can tighten per-host version
   sequences and turn off `allowUnsigned()` in any remaining test fixtures.

## Optional: stronger signing (2.1)

Nothing here is required, and nothing changes until you opt in. Your existing `signaturePublicKey(key)` keeps working exactly as before. [`SECURE_OPERATIONS.md`](SECURE_OPERATIONS.md) explains which layer to use and when.

- **Ship a backup key:** `signaturePublicKeys(serverKey, offlineBackupKey)`. If the server key is lost, start signing with the backup and every installed app keeps updating.
- **Rotate or revoke keys without an app update:** add `recoveryPublicKeys(recoveryKey)` and give the same key to the server (`RECOVERY_PUBLIC_KEYS`). From then on, rotate through signed key sets, not the dashboard's "regenerate", which the server disables while a set is active.
- **Require two signatures:** `requiredSignatures(2)` with two `signaturePublicKeys`. Enable it only after the server signs with both keys (`CONFIG_SIGNERS=a,b`). An APK that asks for two signatures rejects every config signed by one.

Rollout order:

1. The server first. New fields and headers are ignored by older clients.
2. Then the app.
3. Turn on server features that assume new clients last. `CONFIG_SIGNATURE_CACHE` is safe at any time: it only serves cached envelopes to clients that announce `redelivery`.

Behaviour change to know about: a byte-identical signed config served twice is now reported as `AlreadyCurrent`. It used to fail as a replay. An older copy of the same content (a cache serving an earlier envelope) is `AlreadyCurrent` too: nothing is applied. An older or equal `issuedAt` with different content is still rejected.

## Encrypted storage moves to the Android Keystore (2.1)

No action needed. PinVault no longer stores with androidx.security's EncryptedSharedPreferences, which Google deprecated in April 2025. Four fixed files replace it: `pinvault_secure_config.xml` (every Config API block, each in its own namespace), `pinvault_secure_client_cert.xml`, `pinvault_secure_signing_keys.xml` and `pinvault_secure_vault_files.xml`. Values are sealed with AES-256-GCM and names hidden with HMAC-SHA256; both keys are generated in the Android Keystore and never leave it.

- **First start after the update:** each store reads its 2.0.x file once with the old library, writes the entries in the new format and deletes the old file. Stored configs, enrolled client certificates, signing-key sets and cached vault files carry over: nothing is downloaded again and no device enrolls again. A 2.0.x file that no longer opens (its Keystore key is gone) is deleted, and the device fetches its config as on a fresh install.
- **Downgrading** to 2.0.x after that start is not supported: the old version finds none of its files and starts like a fresh install. It fetches the config again with its bootstrap pins, and mTLS devices enroll again.
- **Backups:** the bundled rules name the four files, so every Config API id is excluded. The per-id exclusion from step 8 is no longer needed (keeping it is harmless), and the build-time warning about uncovered ids is gone.
- **Dependency:** androidx.security:security-crypto stays on the classpath only to read 2.0.x files on that first start. A later major version drops it.

## Troubleshooting

### Kotlin 1.9.x projects

Use PinVault `2.0.3` or later. Older 2.0.x versions emit Kotlin 2.1
metadata in their POM and trigger `Unable to read Kotlin metadata due to
unsupported metadata version`.

### "Unable to read Kotlin metadata"

If you see one of these errors when adding PinVault to your project:

```
warning: Unable to read Kotlin metadata due to unsupported metadata version.
error: Unable to read Kotlin metadata due to unsupported metadata kind: null.
```

it means a Kotlin compiler in your build pipeline is older than the
metadata it's trying to read. Try in this order:

1. **Use PinVault `2.0.0` or later** — earlier versions only support
   Kotlin 2.1+ consumers.
2. **Upgrade your project to Kotlin `1.9.25+`** — Kotlin 1.8 and below
   cannot read 1.9 metadata.
3. **If you use Hilt / Dagger / kapt**: upgrade Hilt to `2.51+` or Dagger
   to `2.51+`. Older versions bundle a pre-K2 `kotlin-metadata-jvm` that
   stumbles on transitive dependencies. Migrating from `kapt` to `KSP` is
   the long-term fix.
4. **Last resort**: add `kotlin.suppressKotlinVersionCompatibilityCheck=true`
   to your `gradle.properties`. This silences the warning, but the
   underlying issue may still surface elsewhere.

### Compile errors after upgrading from 1.x to 2.x

If you upgraded from PinVault `1.x` to `2.x` and now see compile errors
like:

```
error: constructor Builder in class Builder cannot be applied to given types;
       new PinVaultConfig.Builder("https://...")
       required: no arguments

error: constructor HostPin in class HostPin cannot be applied to given types;
       new HostPin("host", Arrays.asList(...))
       required: String,List<String>,int,boolean,boolean,Integer
```

these are **API breaking changes** introduced in `2.0`, not metadata
errors. v2 replaced the single-URL constructor with a multi-Config-API
DSL, and `HostPin` gained four optional fields. Update your Java code
following the patterns in the guide's
[section 2b](GUIDE.md#2b-initialize-v2-dsl--java-consumers), or read
the DSL reference below. If migrating
to v2 isn't an option right now, pin the dependency to the latest
`1.x` release.

## Single Config API

Simplest setup — one backend, one or more vault files.

```kotlin
val config = PinVaultConfig.Builder()
    .configApi("api", "https://api.example.com/") {
        bootstrapPins(listOf(
            // Base64 SHA-256 of the SPKI, 44 characters, no "sha256/" prefix
            HostPin("api.example.com", listOf("AAAA…=", "BBBB…="))
        ))
        signaturePublicKey(SIGNING_KEY)   // or allowUnsigned() for tests
    }
    .vaultFile("flags") {
        configApi("api")
        endpoint("api/v1/vault/flags")
    }
    .build()

PinVault.init(context, config)
```

Block-level setters (inside `.configApi(id, url) { … }`):

| Setter | Purpose |
|---|---|
| `bootstrapPins(list)` | Pins compiled into the APK for the first connection |
| `configEndpoint(path)` | Overrides default `api/v1/certificate-config` |
| `healthEndpoint(path)` | Overrides default `health` |
| `signaturePublicKey(pem)` | Enables ECDSA signature verification on config responses |
| `clientKeystore(bytes, password)` | mTLS client P12 |
| `enrollmentEndpoint(path)` | Overrides `api/v1/client-certs/enroll` |
| `clientCertEndpoint(path)` | Overrides `api/v1/client-certs` |
| `vaultReportEndpoint(path)` | Overrides `api/v1/vault/report` |
| `clientCertLabel(label)` | Isolation namespace for multiple certs |
| `wantPinsFor(vararg hosts)` | Server-side pin scoping (least-privilege) |

Top-level setters (on the outer `Builder`):

| Setter | Purpose |
|---|---|
| `maxRetryCount(n)` | Default: 3; kept within 1–10 (applied to Config API blocks since 2.17.0) |
| `updateIntervalHours(n)` / `updateIntervalMinutes(n)` | Periodic refresh cadence |
| `deviceAlias(name)` | Human-readable device label |
| `vaultFile(key) { … }` | Register a vault file |
| `staticPins(config)` | Offline mode |

## Multi-Config-API

Register multiple Config APIs and bind each vault file to a specific one:

```kotlin
val config = PinVaultConfig.Builder()
    .configApi("prod-tls", "https://host:8091") {
        bootstrapPins(prodTlsPins)
        signaturePublicKey(SIGNING_KEY)
        wantPinsFor("cdn.example.com", "api.example.com")
    }
    .configApi("secure-mtls", "https://host:8092") {
        bootstrapPins(secureMtlsPins)
        signaturePublicKey(SIGNING_KEY)
        clientKeystore(p12Bytes, devicePassword)
        wantPinsFor("internal.acme.com")
    }
    .vaultFile("feature-flags") {
        configApi("prod-tls")
        endpoint("api/v1/vault/feature-flags")
        accessPolicy(VaultFileAccessPolicy.PUBLIC)
    }
    .vaultFile("production-secrets") {
        configApi("secure-mtls")
        endpoint("api/v1/vault/production-secrets")
        storage(StorageStrategy.ENCRYPTED_FILE)
        accessPolicy(VaultFileAccessPolicy.TOKEN)
        accessToken { tokenForSecrets() }
        encryption(VaultFileEncryption.END_TO_END)
    }
    .build()

PinVault.init(context, config)
```

At runtime:

- `PinVault.fetchFile("feature-flags")` routes to the `prod-tls`
  pin-verified `OkHttpClient`.
- `PinVault.fetchFile("production-secrets")` routes to `secure-mtls`
  (mTLS handshake + token header + server-side RSA-OAEP + AES-GCM encryption
  + local Keystore-backed decryption).

Each Config API has its own pin-verified client, its own namespaced
`CertificateConfigStore` (no hostname collisions), and its own independent
bootstrap + init flow.

## Access policies

Register vault files with a server-enforced access policy:

| Policy | Device headers | Server check |
|---|---|---|
| `PUBLIC` | None | None (demo/test only) |
| `API_KEY` | None — the library never sends `X-API-Key`, so a device cannot fetch such a file (401) | Global admin key (server-side tooling only) |
| `TOKEN` | `X-Device-Id` + `X-Vault-Token` | Exact `(configApiId, key, deviceId)` triple match |
| `TOKEN_MTLS` | Same as `TOKEN` + mTLS cert | Same + cert CN must equal `X-Device-Id` |

**How tokens are issued**: Admin calls
`POST /api/v1/config-apis/{configApiId}/vault/{key}/tokens` on the management
port with `{"deviceId": "…"}`. The plaintext is returned once; the server
stores only SHA-256. Admin delivers the plaintext to the device out-of-band (QR code,
enrollment response, secure channel). A new token for the same
`(configApi, key, deviceId)` triple replaces the previous one — the old
token becomes invalid automatically.

## End-to-end encryption

Server wraps the file with the device's RSA public key before sending:

```kotlin
.vaultFile("top-secret-model") {
    configApi("secure-mtls")
    endpoint("api/v1/vault/top-secret-model")
    storage(StorageStrategy.ENCRYPTED_FILE)
    accessPolicy(VaultFileAccessPolicy.TOKEN)
    accessToken { /* … */ }
    encryption(VaultFileEncryption.END_TO_END)
}
```

On first init PinVault:

1. Generates (or loads) an Android Keystore-backed RSA 2048 key pair
   (StrongBox if available).
2. Registers the public key with every Config API in the config.
3. When fetching an E2E file, the server wraps the content with that public
   key; the library decrypts via `VaultFileDecryptor` using the Keystore
   private key.

Hybrid scheme: fresh AES-256-GCM session key per response, RSA-OAEP-SHA256
wraps the session key. See `crypto/VaultFileDecryptor.kt` for the envelope
format.

## Server-side pin scoping

Declare which hosts the device actually uses:

```kotlin
.configApi("prod-tls", "https://host:8091") {
    bootstrapPins(listOf(HostPin("host:8091", listOf("primaryPin…", "backupPin…"))))
    signaturePublicKey(SIGNING_KEY)
    wantPinsFor("cdn.example.com", "api.example.com")
}
```

The library sends `?hosts=cdn.example.com,api.example.com` with `X-Device-Id`
to the config endpoint. The server returns only pins for hostnames that
appear in both:

- the client's `wantPinsFor` request
- the `device_host_acl` table (+ `default_host_acl` fallback)

Hostnames the client asked for but is not authorized for are logged as
"unauthorized host request" events. Admin manages per-device ACLs and
defaults via the web UI (Config API detail → Vault → "Cihaz ACL yönet").

## Offline mode (no server)

```kotlin
val config = PinVaultConfig.static(
    HostPin("api.example.com", listOf("pin1", "pin2"))
)
PinVault.init(context, config)
```

No Config API is contacted. The library uses the embedded pins directly.
Vault files are ignored in this mode.

## Custom backend

Implement `CertificateConfigApi` and pass it to `PinVault.init`. For a block
with `signaturePublicKey(...)` (2.2 on), also implement `SignedConfigSource`
and return the signed envelope as your backend serves it; PinVault verifies it
like its own fetches. Without it, `init` returns `Failed` unless the block
calls `allowUnsigned()`.

```kotlin
class MyBackendApi : CertificateConfigApi, SignedConfigSource {
    // Signed blocks: the envelope, verified by PinVault. fetchConfig is then
    // not called. fetchScopedSignedConfig(...) is the wantPinsFor variant
    // (default: fetchSignedConfig).
    override suspend fun fetchSignedConfig(currentVersion: Int): SignedConfigResponse {
        val body = myBackend.getSignedPins(currentVersion)   // {"payload": "...", "signature": "..."}
        return SignedConfigResponse(payload = body.payload, signature = body.signature)
    }

    override suspend fun fetchConfig(currentVersion: Int): CertificateConfig { /* … */ }
    override suspend fun downloadHostClientCert(hostname: String): ByteArray { /* … */ }
    override suspend fun downloadVaultFile(endpoint: String): ByteArray { /* … */ }
    override suspend fun enroll(
        token: String?, deviceId: String?, deviceAlias: String?, deviceUid: String?
    ): EnrollmentResult { /* … */ }
    override suspend fun healthCheck(): Boolean { /* … */ }

    // Optional V2 overrides (defaults delegate to the methods above):
    // The library checks what this returns (signature, view, versions);
    // calling it yourself gets the server's answer unchecked.
    override suspend fun fetchScopedConfig(
        currentVersion: Int, hosts: List<String>?, deviceId: String?
    ): CertificateConfig { /* send hosts + deviceId to your backend */ }

    override suspend fun downloadVaultFileWithMeta(
        endpoint: String, currentVersion: Int, deviceId: String?, accessToken: String?
    ): VaultFetchResponse { /* return bytes + version + encryption header */ }

    override suspend fun registerDevicePublicKey(
        deviceId: String, publicKeyPem: String
    ) { /* register for E2E support */ }
}
```

More detail, including Java: [Custom `CertificateConfigApi`](GUIDE.md#custom-certificateconfigapi-bring-your-own-backend).
