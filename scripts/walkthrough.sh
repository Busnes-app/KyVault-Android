#!/usr/bin/env bash
# Walks through the app on an emulator, against the server of test-server.sh. Build both APKs first; see ci.yml.
# Pictures and what was on screen at a failure go to build/walkthrough.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=scripts/adb-limit.sh
. scripts/adb-limit.sh
trap stop_frozen_emulator EXIT

# It sets a PIN and removes the app with all it holds, so never on somebody's phone.
if [ "$(adb shell getprop ro.boot.qemu < /dev/null | tr -d '\r')" != 1 ]; then
  echo "This is not an emulator." >&2
  exit 1
fi
package=org.kysecurity.vault.dev
out=build/walkthrough
codes=$(cat build/test-server/codes)
rm -rf "$out"
mkdir -p "$out"

sh scripts/emulator-ready.sh settle
for setting in "global hide_error_dialogs 1" "global stay_on_while_plugged_in 7" "system screen_off_timeout 1800000" \
  "secure lock_screen_lock_after_timeout 1800000" "secure immersive_mode_confirmations confirmed" "secure show_ime_with_hard_keyboard 0"; do
  # shellcheck disable=SC2086 # three words
  adb shell settings put $setting < /dev/null
done
adb shell svc power stayon true < /dev/null
adb shell input keyevent KEYCODE_WAKEUP < /dev/null
adb shell wm dismiss-keyguard < /dev/null || true
adb shell locksettings set-pin 1234 < /dev/null

for name in $package $package.test; do adb uninstall "$name" > /dev/null 2>&1 || true; done
ADB_LIMIT=180 adb install app/build/outputs/apk/debug/app-debug.apk
ADB_LIMIT=180 adb install -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
sh scripts/emulator-ready.sh windows

collect() {
  adb pull "/sdcard/Android/data/$package/files/pictures/." "$out" > /dev/null || true
  adb logcat -d -v time > "$out/logcat.txt" || true
}

# `am instrument` ends with 0 even when a test fails, so its words are read. The rest still runs, to say all in one go.
failed=
part() {
  echo "== $1"
  adb shell am force-stop $package < /dev/null
  ADB_LIMIT=300 adb shell am instrument -w -e class "org.kysecurity.vault.app.Walkthrough#$1" \
    -e server 10.0.2.2:8443 -e codes "$codes" $package.test/androidx.test.runner.AndroidJUnitRunner < /dev/null | tee "$out/$1.txt"
  if ! grep -q '^OK (1 test)' "$out/$1.txt"; then
    echo "FAILED: $1" >&2
    failed="$failed $1"
  fi
}

part a_signIn
if [ -n "$failed" ]; then collect; exit 1; fi
part b_findAndShow
part c_addAndChange
part ca_withoutRoom
part d_lockAndLook
printf '%s\r\n' 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp' \
  'Coast,1,login,"Lighthouse, north","Two lines
and ""quotes""",Boat: 7,0,https://lighthouse.example.test,keeper,import-Secret-1,' \
  ',,note,Tide table,High at noon,,0,,,,' > "$out/import.csv"
printf '%s\n' 'Attached from phone' > "$out/note-attach.txt"
python3 - "$out/import-encrypted.json" <<'PY'
import base64, hashlib, hmac, json, os, subprocess, sys
pw, salt = b"export-pass-123", "krotri-walkthrough-salt"
master = hashlib.pbkdf2_hmac("sha256", pw, salt.encode(), 100_000, 32)
enc_k = hmac.new(master, b"enc\x01", hashlib.sha256).digest()
mac_k = hmac.new(master, b"mac\x01", hashlib.sha256).digest()
def seal(plain: bytes) -> str:
    iv = os.urandom(16)
    ct = subprocess.check_output(["openssl", "enc", "-aes-256-cbc", "-K", enc_k.hex(), "-iv", iv.hex()], input=plain)
    mac = hmac.new(mac_k, iv + ct, hashlib.sha256).digest()
    return f"2.{base64.b64encode(iv).decode()}|{base64.b64encode(ct).decode()}|{base64.b64encode(mac).decode()}"
payload = json.dumps({"encrypted": False, "folders": [], "items": [{
    "type": 1, "name": "Harbour Beacon", "favorite": False, "reprompt": 0,
    "login": {"username": "beacon-user", "password": "import-Encrypted-1", "uris": [{"uri": "https://beacon.example.test"}]},
}]}).encode()
with open(sys.argv[1], "w") as f:
    json.dump({
        "encrypted": True, "passwordProtected": True, "salt": salt, "kdfType": 0, "kdfIterations": 100_000,
        "encKeyValidation_DO_NOT_EDIT": seal(b"walkthrough-check"), "data": seal(payload),
    }, f)
PY
adb push "$out/import.csv" /sdcard/Download/import.csv
adb push "$out/note-attach.txt" /sdcard/Download/note-attach.txt
adb push "$out/import-encrypted.json" /sdcard/Download/import-encrypted.json
part da_filesAndArchive
part db_largeText
adb shell pm disable $package.test/org.kysecurity.vault.forms.PageForm < /dev/null
part e_fillInAnApp
adb shell pm enable $package.test/org.kysecurity.vault.forms.PageForm < /dev/null
part f_fillInABrowser
part fa_passkeys
adb shell cmd connectivity airplane-mode enable < /dev/null
part g_offline
adb shell cmd connectivity airplane-mode disable < /dev/null
for _ in $(seq 30); do adb shell ping -c 1 -W 1 10.0.2.2 < /dev/null > /dev/null 2>&1 && break; sleep 1; done
part ga_draft
part h_signInAgain
part ha_withoutSession
part hb_damagedKey
part i_signOut
part j_secondStep
collect

# Nothing of the vault may be in the log of the phone. The test tool itself writes down what it types and looks for.
if grep -vE ' D/(UiDevice|UiObject2)\( *[0-9]+\): ' "$out/logcat.txt" | grep -E 'Quiet-Harbour-52|ticket-Lantern-7|drawer-Secret-1|form-Secret-1|web-Secret-1|import-Secret-1|import-Encrypted-1|export-pass-123|only-Secret-1|correct horse battery'; then
  echo "Contents of the vault are in the log." >&2
  exit 1
fi
if [ -n "$failed" ]; then
  echo "Failed:$failed" >&2
  exit 1
fi
echo "All parts passed."
