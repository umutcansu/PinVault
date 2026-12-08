# pinvault_flutter example

A small app over the plugin: **Start** (offline static pins by default,
`_remoteConfig()` for the repo's demo-server), **Fetch** and **WebSocket**.

## Tests against the demo-server

Start the repo's demo-server (`.claude/launch.json` → `demo-server-espresso`,
or `API_KEY=admin-key-123 ALLOW_DEMO_SECRETS=true ../gradlew run` in
`demo-server/`).

**End to end (debug)** — `integration_test/demo_server_test.dart`: guard,
signed config, pinned and refused requests, connection events, WebSocket
failures, enrollment with a one-time token, vault files (public, token, wrong
token), the mTLS Config API (enroll first, config over mTLS, revocation
heard as `REENROLL_REQUIRED`) and — with `scripts/wss_echo_server.sh`
running and `--dart-define=PINVAULT_WS_PORT=8765 --dart-define=PINVAULT_WS_PIN=…`
— a pinned WebSocket that sends, receives and closes. It sets up its own tokens and files over the management API and
removes them afterwards.

```sh
flutter test integration_test/demo_server_test.dart -d emulator-5554 \
  --dart-define=PINVAULT_SIGNING_KEY=$(curl -s localhost:8090/api/v1/signing-key | jq -r .publicKey)
```

On the iOS simulator add
`--dart-define=PINVAULT_HOST=192.168.1.80 --dart-define=PINVAULT_PINNED_PORT=8444 --dart-define=PINVAULT_UNPINNED_PORT=8443`
(the Mac's LAN address and the mock host its config pins).

**Dio and package:http** — `lib/network_libraries/` holds the two adapters
the plugin README shows (`PinVaultDioAdapter`, `PinVaultHttpClient`).
`test/network_libraries_test.dart` checks how they map requests, answers and
refusals (no device). `integration_test/network_libraries_test.dart` runs
both against the demo-server: the pinned port answers, the other port's
certificate is refused, and after `regenerate-cert` gives the pinned mock host
a new certificate the next request recovers. It changes that host's
certificate on the server; the same `--dart-define` values as above:

```sh
flutter test integration_test/network_libraries_test.dart -d emulator-5554 \
  --dart-define=PINVAULT_SIGNING_KEY=$(curl -s localhost:8090/api/v1/signing-key | jq -r .publicKey)
```

**Screen-lock vault files (Android emulator)** — `scripts/screen_lock_check.sh [serial]`
puts a temporary PIN on the emulator, runs the `unlockFile` test (the file
never opens with `loadFile`; the prompt is answered with the PIN), and removes
the PIN again. It refuses to run on an emulator that already has a lock. On the iOS
simulator, enroll Face ID (`xcrun simctl spawn <udid> notifyutil -s
com.apple.BiometricKit.enrollmentChanged 1` and `-p` the same name) and post
`com.apple.BiometricKit_Sim.pearl.match` while the test waits at the prompt.

**Release build (Android)** — `scripts/release_check.sh [serial]` builds a
release APK (R8 on) with a native security file for the local demo-server,
runs `integration_test/release_check.dart` as the app and prints its results:
Dart cannot add relaxations, change pins or add Config APIs; the signed config
loads; a relaxation the file allows stays on. Exits non-zero unless every
check passes.
