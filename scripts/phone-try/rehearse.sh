#!/usr/bin/env bash
# Runs phone-try.sh on an emulator that is set up like a phone in use. Takes the folders for --files and --certificates, the
# APK of Firefox, and what to rehearse: whole, wrong-pin or broken-off. CI does the three at the same time.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=scripts/adb-limit.sh
. scripts/adb-limit.sh
trap stop_frozen_emulator EXIT
[ "$(adb shell getprop ro.boot.qemu < /dev/null | tr -d '\r')" = 1 ] || { echo "This is not an emulator." >&2; exit 1; }
files=$1 certificates=$2 firefox=$3 what=$4
out=build/phone-try-out
rm -rf "$out"
mkdir -p "$out"
sh scripts/emulator-ready.sh settle
adb shell settings put global hide_error_dialogs 1 < /dev/null
adb shell settings put secure show_ime_with_hard_keyboard 1 < /dev/null
adb shell settings put system screen_off_timeout 60000 < /dev/null
adb shell locksettings set-pin 1234 < /dev/null
printf '1234\n' > "$out/pin"
printf '9999\n' > "$out/wrong-pin"
ADB_LIMIT=300 adb install "$firefox"
python3 -I scripts/phone-try/first-start-of-firefox.py "$out"
sh scripts/emulator-ready.sh windows
cat > "$out/unlock.sh" <<'UNLOCK'
#!/bin/sh
adb shell input keyevent KEYCODE_WAKEUP
adb shell dumpsys window policy | grep -q 'showing=true' || exit 0
adb shell wm dismiss-keyguard
sleep 2
adb shell input text 1234
adb shell input keyevent KEYCODE_ENTER
sleep 2
UNLOCK
chmod +x "$out/unlock.sh"
export ANDROID_SERIAL
ANDROID_SERIAL=$(adb get-serialno < /dev/null)

others=com.google.android.gms/.auth.api.credentials.credman.service.PasswordAndPasskeyService
adb shell settings put secure autofill_service com.google.android.gms/.autofill.service.AutofillService < /dev/null
adb shell settings put secure credential_service $others < /dev/null
adb shell settings put secure credential_service_primary $others < /dev/null
state() {
  local name
  for name in autofill_service credential_service credential_service_primary; do adb shell settings get secure $name < /dev/null; done
  adb reverse --list < /dev/null
  adb shell pm path org.kysecurity.vault.dev.test < /dev/null || true
  adb shell 'ls /sdcard/Download /data/local/tmp' < /dev/null
  docker ps -aq
  docker network ls -q
}
state > "$out/state-before.txt"
same() {
  state > "$out/state-after.txt"
  diff "$out/state-before.txt" "$out/state-after.txt" || { echo "NOT AS BEFORE: $1" >&2; exit 1; }
}
try() { # folder, file with the PIN, more
  local name=$1 pin=$2
  shift 2
  "$files/phone-try.sh" --files "$files" --certificates "$certificates" --pin-file "$out/$pin" --out "$out/$name" \
    --unlock "$out/unlock.sh" --lock /tmp/phone-try-rehearsal.lock "$@"
}

failed=
case $what in
  whole)
    try whole pin || failed=yes
    same "whole"
    if try refused pin; then echo "It removed an app that was there." >&2; failed=yes; fi
    same "refused"
    ;;
  wrong-pin)
    if try wrong-pin wrong-pin; then echo "A wrong PIN went unnoticed." >&2; failed=yes; fi
    same "wrong PIN"
    grep -q 'the PIN screen stayed after one try' "$out/wrong-pin/result.txt" || failed=yes
    ;;
  broken-off)
    set -m
    try broken-off pin > "$out/broken-off.txt" 2>&1 &
    job=$!
    for _ in $(seq 400); do
      if grep -q 'filled in an app …' "$out/broken-off.txt"; then break; fi
      sleep 1
    done
    sleep 5
    kill -INT -- -$job
    wait $job || true
    cat "$out/broken-off.txt"
    same "broken off"
    grep -q 'passed: settings are as before' "$out/broken-off.txt" || failed=yes
    ;;
  *) echo "Unknown: $what" >&2; exit 2 ;;
esac
rm -f "$out/pin" "$out/wrong-pin"
[ -z "$failed" ] || { echo "The rehearsal failed: $what" >&2; exit 1; }
echo "The rehearsal went well: $what"
