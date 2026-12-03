#!/bin/sh
# Builds the example in release mode with a native security file for the
# local demo-server, runs integration_test/release_check.dart on an Android
# device, and prints its results. The security file is removed afterwards.
#
# The file relaxes one block (allowUnsigned), which a release build keeps only
# with the app's native acknowledgement (2.14.0). So the app is built twice:
# without it (every start must be refused, naming the line to add) and with it
# (the manifest placeholder in android/app/build.gradle.kts).
#
#   scripts/release_check.sh [device-serial]     (default: emulator-5554)
set -eu
cd "$(dirname "$0")/.."
serial=${1:-emulator-5554}
host=10.0.2.2
key=$(curl -sf http://localhost:8090/api/v1/signing-key | python3 -c 'import json,sys; print(json.load(sys.stdin)["publicKey"])')
assets=android/app/src/main/assets
file=$assets/pinvault_security.json
mkdir -p "$assets"
trap 'rm -f "$file"; rmdir "$assets" 2>/dev/null || true' EXIT
pins="[{\"hostname\":\"$host\",\"sha256\":[\"ziA0hyMDbayVXZ0g8AkkJz+wmKPZYjMAwb+GdNg5HYM=\",\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"]},{\"hostname\":\"$host:8093\",\"sha256\":[\"WnVy/WigjwYatqBdJv6lM32kkpxMxYXwzgdlyrvVrTU=\",\"TOZS0AAIaxwCKUEIKWb3X/4h0S27clD6Aijou32QiQo=\"]}]"
# A release build runs every Config API the file declares; the checks start one
# block at a time (both share one URL, with different trust settings), so both
# are "optional": the app may start without either.
cat > "$file" <<JSON
{"configApis": [
  {"id": "default-tls", "optional": true, "url": "https://$host:8091/", "bootstrapPins": $pins,
   "signaturePublicKeys": ["$key"], "serverScope": "default-tls"},
  {"id": "unsigned-tls", "optional": true, "url": "https://$host:8091/", "bootstrapPins": $pins,
   "allowUnsigned": true}
]}
JSON
# run <acknowledged: true|false>: build, install, start, print the checks; 0 only when every check passed.
run() {
  flutter build apk --release -t integration_test/release_check.dart \
    --dart-define=PINVAULT_HOST=$host --dart-define=PINVAULT_ACKNOWLEDGED="$1" || return 1
  adb -s "$serial" install -r build/app/outputs/flutter-apk/app-release.apk >/dev/null || return 1
  adb -s "$serial" shell pm clear com.example.example >/dev/null
  adb -s "$serial" logcat -c
  adb -s "$serial" shell am start -n com.example.example/.MainActivity >/dev/null
  for _ in $(seq 1 60); do
    if adb -s "$serial" logcat -d -s flutter | grep -q 'PVRC DONE'; then break; fi
    sleep 1
  done
  adb -s "$serial" logcat -d -s flutter | grep 'PVRC' | sed 's/^.*PVRC/PVRC/'
  adb -s "$serial" logcat -d -s flutter | awk '/PVRC DONE/ { split($NF, n, "/"); ok = (n[1] == n[2]) } END { exit !ok }'
}
status=0
echo "== without the native acknowledgement"
run false || status=1
echo "== with it"
export ORG_GRADLE_PROJECT_pinvaultAcceptFileRelaxations="unsigned-tls:allowUnsigned"
run true || status=1
exit $status
