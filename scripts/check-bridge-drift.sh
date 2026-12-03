#!/bin/sh
# The React Native and Flutter bridges each carry their own copy of the
# language-neutral bridge code. These files are meant to be the same on both
# sides, apart from the package line and the word for the host language (JS /
# Dart): a fix made in one copy and not the other shows up here.
#
#   sh scripts/check-bridge-drift.sh            exit 1 when a pair differs
#   sh scripts/check-bridge-drift.sh --update   accept today's deliberate differences
#
# ConfigParser, NativeSecurity and ConfigFieldPolicy differ on purpose (React
# Native's networking keys, wording). They are held to the differences recorded in
# scripts/bridge-drift-expected/: the lines that differ today, without their
# positions, so the same change made in both copies passes and a change made in
# one copy only shows up. After a deliberate change to one side, look at what the
# check prints, then run it with --update and commit the recorded file.
# The environment guards are not compared.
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

# The three files that differ on purpose: only the recorded differences are allowed.
expected_dir="$root/scripts/bridge-drift-expected"
update=0; [ "${1:-}" = "--update" ] && update=1
compare_recorded() {
    a="$1/$3"; b="$2/$3"; recorded="$expected_dir/$3.diff"
    for f in "$a" "$b"; do
        if [ ! -f "$f" ]; then echo "MISSING $f"; failed=1; return; fi
    done
    tmp_a=$(mktemp); tmp_b=$(mktemp); now=$(mktemp)
    normalized "$a" > "$tmp_a"; normalized "$b" > "$tmp_b"
    # Only the differing lines ("< React Native", "> Flutter"), not where they are.
    diff "$tmp_a" "$tmp_b" | grep '^[<>]' > "$now"
    if [ "$update" -eq 1 ]; then
        mkdir -p "$expected_dir"; cp "$now" "$recorded"
    elif [ ! -f "$recorded" ]; then
        echo "NOT RECORDED $3 (run with --update once)"; failed=1
    elif ! diff "$recorded" "$now" > /dev/null; then
        echo "DIFFERS IN A NEW WAY $3"
        echo "  React Native: ${a#$root/}"
        echo "  Flutter:      ${b#$root/}"
        echo "  (- no longer differs, + differs now; '<' is the React Native line, '>' the Flutter one)"
        diff "$recorded" "$now" | grep '^[<>]' | sed -e 's/^< /  - /' -e 's/^> /  + /'
        failed=1
    fi
    rm -f "$tmp_a" "$tmp_b" "$now"
}
for f in ConfigParser.kt NativeSecurity.kt ConfigFieldPolicy.kt; do compare_recorded "$rn_android" "$fl_android" "$f"; done
for f in ConfigParser.swift NativeSecurity.swift ConfigFieldPolicy.swift; do compare_recorded "$rn_ios" "$fl_ios" "$f"; done

if [ "$failed" -ne 0 ]; then
    echo "The bridge copies above have drifted: make the same change in both"
    echo "(or, for a deliberate difference in ConfigParser / NativeSecurity / ConfigFieldPolicy, run with --update)."
    exit 1
fi
[ "$update" -eq 1 ] && echo "Recorded today's differences in ${expected_dir#$root/}/."
echo "Bridge copies agree (8 identical pairs, 6 pairs with only their recorded differences)."
