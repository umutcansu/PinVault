#!/bin/sh
# The React Native and Flutter bridges each carry their own copy of the
# language-neutral bridge code. These files are meant to be the same on both
# sides, apart from the package line and the word for the host language (JS /
# Dart): a fix made in one copy and not the other shows up here.
#
#   sh scripts/check-bridge-drift.sh        exit 1 when a pair differs
#
# ConfigParser, NativeSecurity, ConfigFieldPolicy and the environment guards
# differ on purpose (React Native's networking keys) and are not compared.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
rn_android="$root/pinvault-react-native/android/src/main/java/io/github/umutcansu/pinvault/reactnative"
fl_android="$root/pinvault_flutter/android/src/main/kotlin/io/github/umutcansu/pinvault/flutter"
rn_ios="$root/pinvault-react-native/ios/Core"
fl_ios="$root/pinvault_flutter/ios/pinvault_flutter/Sources/pinvault_flutter/Core"

normalized() {
    sed -e 's/^package io\.github\.umutcansu\.pinvault\.reactnative$/package BRIDGE/' \
        -e 's/^package io\.github\.umutcansu\.pinvault\.flutter$/package BRIDGE/' \
        -e 's/\([^A-Za-z0-9_]\)JS\([^A-Za-z0-9_]\)/\1HOST\2/g' -e 's/\([^A-Za-z0-9_]\)JS$/\1HOST/' \
        -e 's/\([^A-Za-z0-9_]\)Dart\([^A-Za-z0-9_]\)/\1HOST\2/g' -e 's/\([^A-Za-z0-9_]\)Dart$/\1HOST/' "$1"
}

failed=0
compare() {
    a="$1/$3"; b="$2/$3"
    for f in "$a" "$b"; do
        if [ ! -f "$f" ]; then echo "MISSING $f"; failed=1; return; fi
    done
    tmp_a=$(mktemp); tmp_b=$(mktemp)
    normalized "$a" > "$tmp_a"; normalized "$b" > "$tmp_b"
    if ! diff "$tmp_a" "$tmp_b" > /dev/null; then
        echo "DIFFERS $3"
        echo "  < ${a#$root/}"
        echo "  > ${b#$root/}"
        diff "$tmp_a" "$tmp_b" | sed 's/^/  /'
        failed=1
    fi
    rm -f "$tmp_a" "$tmp_b"
}

for f in VaultTokenStore.kt ResultMapper.kt StrictJson.kt PinnedFetch.kt; do compare "$rn_android" "$fl_android" "$f"; done
for f in VaultTokenStore.swift ResultMapper.swift StrictJSON.swift PinnedFetch.swift; do compare "$rn_ios" "$fl_ios" "$f"; done

if [ "$failed" -ne 0 ]; then
    echo "The bridge copies above have drifted: make the same change in both."
    exit 1
fi
echo "Bridge copies agree (8 pairs)."
