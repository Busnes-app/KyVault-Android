#!/usr/bin/env bash
# Tries the app on a real phone that is in use, against a vault server that lives only as long as this script.
#
#   ANDROID_SERIAL=… phone-try.sh --files DIR --certificates DIR --pin-file FILE --out DIR [--unlock PROGRAM] [--lock FILE] [--replace-app]
#
#   --files         vault-try.apk, vault-test.apk, vault.apk, page.html and ca.pem, as CI builds them
#   --certificates  server.crt and server.key for localhost, signed by ca.pem; only read, by the proxy
#   --pin-file      the PIN of the phone; read when Android asks for it, never shown
#   --out           a new folder for what the parts said and their pictures
#   --unlock        opens the lock screen; run before each part
#   --lock          held while the phone is used, for machines where several people's tests share it
#   --replace-app   go on although the app is installed already. Its data on the phone goes away.
#   --try-chrome    also try filling in with Chrome (requires Chrome's "Autofill using another service" setting).
#
# On the phone it installs the app and a test app, and changes which app fills in and which one has the passkeys (three
# settings). They are put back at the end, also after an error or Ctrl-C, and shown before and after.
# Left behind on purpose: the ordinary build of the app, new and empty. It does not touch the screen lock, the
# network, other apps or their files, and never restarts the phone.
set -uo pipefail
umask 077

package=org.kysecurity.vault.dev
page_package=$package.test/org.kysecurity.vault.forms.PageForm
server_image=vaultwarden/server:1.38.0@sha256:56a42f2a8c00a9cdc4ba9e4bcbbe752799d2fa602544b380aa487ca1013ff950
proxy_image=caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
own=krotri-vault-try
remote=/data/local/tmp/$own
server_port=8443
page_port=8480

say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
stop() { say "STOPPED: $*" >&2; exit 2; }

files='' certificates='' pin_file='' out='' unlock='' lock='' replace='' try_chrome=''
while [ $# -gt 0 ]; do
  case $1 in
    --files) files=${2:?}; shift ;;
    --certificates) certificates=${2:?}; shift ;;
    --pin-file) pin_file=${2:?}; shift ;;
    --out) out=${2:?}; shift ;;
    --unlock) unlock=${2:?}; shift ;;
    --lock) lock=${2:?}; shift ;;
    --replace-app) replace=yes ;;
    --try-chrome) try_chrome=yes ;;
    *) stop "Unknown: $1" ;;
  esac
  shift
done
: "${ANDROID_SERIAL:?Say which phone}"
export ANDROID_SERIAL
for tool in adb docker curl timeout flock openssl; do command -v "$tool" > /dev/null || stop "$tool is missing"; done
for name in vault-try.apk vault-test.apk vault.apk page.html ca.pem; do [ -s "$files/$name" ] || stop "No $name in --files"; done
for name in server.crt server.key; do [ -s "$certificates/$name" ] || stop "No $name in --certificates"; done
[ -s "$pin_file" ] || stop "No --pin-file"
[ -n "$out" ] && [ ! -e "$out" ] || stop "--out must be a folder that is not there yet"
mkdir -p "$out" || exit 2
files=$(cd "$files" && pwd) certificates=$(cd "$certificates" && pwd) out=$(cd "$out" && pwd)
work=$(mktemp -d) || exit 2

# Every call has a time limit, and none keeps the lock (9) when it outlives this script.
the_adb=$(command -v adb)
adb() { timeout -k 5 "${LIMIT:-60}" "$the_adb" "$@" < /dev/null 9>&-; }
ask() { adb shell "$@" | tr -d '\r'; }

results=()
failed=
result() { # point, passed / failed / not tested, remark
  results+=("$2: $1${3:+ ($3)}")
  [ "$2" != failed ] || failed=yes
  say "== $2: $1${3:+ ($3)}"
}

# --- what is put back at the end ---

settings_read=
declare -A before
names=(autofill_service credential_service credential_service_primary)
setting() { ask settings get secure "$1"; }

put_back() {
  [ -n "$settings_read" ] || return 0
  local name
  for name in "${names[@]}"; do
    [ "$(setting "$name")" != "${before[$name]}" ] || continue
    if [ "${before[$name]}" = null ]; then adb shell settings delete secure "$name" > /dev/null
    else adb shell "settings put secure $name '${before[$name]}'"; fi
  done
}

routes=()
remove_route() { adb reverse --remove "tcp:$1" > /dev/null 2>&1; }
containers=
instrument=
installed=
saved_file=$own-$(openssl rand -hex 6).txt

finish() {
  local status=$? name port same=yes left place
  trap '' INT TERM HUP
  trap - EXIT
  say "Clearing up"
  [ -z "$instrument" ] || kill "$instrument" 2> /dev/null
  if [ -n "$settings_read" ]; then
    adb shell am force-stop $package
    adb shell am force-stop $package.test
    put_back
  fi
  for port in ${routes[@]+"${routes[@]}"}; do remove_route "$port"; done
  if [ -n "$installed" ]; then
    mkdir -p "$out/pictures"
    adb pull "/sdcard/Android/data/$package/files/pictures/." "$out/pictures" > /dev/null 2>&1
    # The file has a name of its own, made up for this run.
    ask "find /sdcard/ -path /sdcard/Android -prune -o -type f -name $saved_file -print" > "$work/saved"
    while read -r place; do [ -z "$place" ] || adb shell "rm -f '$place'"; done < "$work/saved"
    adb shell rm -rf "$remote"
    adb uninstall $package.test > /dev/null 2>&1
    adb uninstall $package > /dev/null 2>&1
    if LIMIT=240 adb install "$files/vault.apk" > "$out/install.txt" 2>&1; then
      ask am start -W -n $package/org.kysecurity.vault.app.MainActivity >> "$out/install.txt"
      sleep 5
      if [ -n "$(ask pidof $package)" ]; then result "ordinary build installed and started; it stays on the phone" passed
      else result "ordinary build installed and started" failed "it ended by itself"; fi
      adb shell input keyevent KEYCODE_HOME
    else
      result "ordinary build installed and started" failed "see install.txt"
    fi
    left=$(ask pm path $package.test)
    if [ -z "$left" ]; then result "test app removed" passed; else result "test app removed" failed "$left"; fi
  fi
  if [ -n "$settings_read" ]; then
    # Removing an app that had one of the settings may have changed it once more.
    put_back
    for name in "${names[@]}"; do
      say "after:  $name = $(setting "$name")"
      [ "$(setting "$name")" = "${before[$name]}" ] || same=
    done
    if [ -n "$same" ]; then result "settings are as before" passed
    else result "settings are as before" failed "the values from before are in $out/settings-before.txt"; fi
  fi
  if [ -n "$containers" ]; then
    timeout 60 docker rm -f -v $own-proxy $own-server > /dev/null 2>&1
    timeout 60 docker network rm $own > /dev/null 2>&1
    left=$(docker ps -aq --filter "label=$own"; docker network ls -q --filter "label=$own")
    if [ -z "$left" ]; then result "test server removed" passed; else result "test server removed" failed; fi
  fi
  rm -rf "$work"
  if [ ${#results[@]} -gt 0 ]; then
    printf '\n--- Result ---\n'
    printf '%s\n' "${results[@]}" | tee "$out/result.txt"
  fi
  [ "$status" -ne 0 ] || [ -z "$failed" ] || status=1
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

# --- the test server ---

[ -z "$(docker ps -aq --filter "name=^$own-"; docker network ls -q --filter "name=^$own\$")" ] ||
  stop "Containers or a network named $own are there already: is this script running twice?"
for image in $server_image $proxy_image; do
  docker image inspect "$image" > /dev/null 2>&1 || timeout 900 docker pull -q "$image" || stop "No image $image"
done
cat > "$work/Caddyfile" <<CADDY
{
	auto_https off
	admin off
}
:8443 {
	tls /tls/server.crt /tls/server.key
	reverse_proxy $own-server:80
}
:8080 {
	root * /page
	rewrite * /page.html
	file_server
}
CADDY
containers=yes
docker network create --label $own $own > /dev/null || stop "No network"
docker run -d --name $own-server --label $own --network $own --memory 700m --memory-swap 700m \
  -e DOMAIN=https://localhost:$server_port -e I_REALLY_WANT_VOLATILE_STORAGE=true $server_image > /dev/null || stop "The server does not start"
docker run -d --name $own-proxy --label $own --network $own --memory 300m --memory-swap 300m \
  -p 127.0.0.1:$server_port:8443 -p 127.0.0.1:$page_port:8080 -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v "$certificates/server.crt:/tls/server.crt:ro" -v "$certificates/server.key:/tls/server.key:ro" \
  -v "$files/page.html:/page/page.html:ro" $proxy_image > /dev/null || stop "The proxy does not start"
answers=
for _ in $(seq 40); do
  if curl -fsS --max-time 5 --cacert "$files/ca.pem" https://localhost:$server_port/alive > /dev/null 2>&1 &&
    curl -fsS --max-time 5 http://localhost:$page_port/ > /dev/null 2>&1; then answers=yes; break; fi
  sleep 1
done
if [ -z "$answers" ]; then
  docker logs --tail 5 $own-proxy >&2
  stop "The test server does not answer"
fi
say "The test server answers"

# --- the phone ---

"$the_adb" start-server > /dev/null 2>&1
if [ -n "$lock" ]; then
  exec 9>> "$lock" || stop "No lock"
  flock -w 600 9 || stop "Somebody else is using the phone"
fi
[ "$(ask getprop sys.boot_completed)" = 1 ] || stop "The phone does not answer"
say "Phone: $(ask getprop ro.product.model), Android $(ask getprop ro.build.version.release), API $(ask getprop ro.build.version.sdk), $(ask getprop ro.product.cpu.abi), language $(ask getprop persist.sys.locale)"
[ -z "$(ask pm path $package.test)" ] || stop "$package.test is installed already"
if [ -n "$(ask pm path $package)" ] && [ -z "$replace" ]; then
  stop "$package is installed already. With --replace-app it is removed with its data."
fi
there=$(adb reverse --list)
for port in $server_port $page_port; do
  if [[ $there == *" tcp:$port "* ]]; then stop "The phone has a route for port $port already"; fi
done
declare -A found
for name in "${names[@]}"; do
  found[$name]=$(setting "$name")
  [ -n "${found[$name]}" ] || stop "Could not read the setting $name"
  case ${found[$name]} in
    *"$package/"*) stop "$name still names this app" ;;
    *[!A-Za-z0-9._/:\$]*) stop "The setting $name is not one this script can put back" ;;
  esac
  before[$name]=${found[$name]}
  say "before: $name = ${before[$name]}" | tee -a "$out/settings-before.txt"
done
settings_read=yes

[ -z "$unlock" ] || timeout 60 "$unlock" < /dev/null 9>&- > /dev/null 2>&1 || stop "The lock screen did not open"
installed=yes
adb uninstall $package > /dev/null 2>&1
LIMIT=240 adb install "$files/vault-try.apk" > "$out/install-try.txt" 2>&1 || stop "The app could not be installed: $(tail -n 1 "$out/install-try.txt")"
LIMIT=240 adb install -t "$files/vault-test.apk" >> "$out/install-try.txt" 2>&1 || stop "The test app could not be installed: $(tail -n 1 "$out/install-try.txt")"
# This part of the test app says it is a browser. It is one only while a part needs that.
adb shell pm disable $page_package > /dev/null
adb shell mkdir -p $remote
route() { adb reverse "tcp:$1" "tcp:$1" > /dev/null && routes+=("$1"); }
for port in $server_port $page_port; do route "$port" || stop "No route to the test server"; done

email=try-$(openssl rand -hex 6)@example.test
password=$(openssl rand -hex 16)
# By a file: the phone writes every command in its log.
printf '%s\n' "$password" | timeout -k 5 30 "$the_adb" shell "cat > $remote/password" 9>&- || stop "The phone did not take the password of the test account"

# --- Android's question for the PIN ---

# The window that has the focus: its number and its name.
focus() { ask dumpsys window displays | sed -n 's/.*mCurrentFocus=Window{\([0-9a-f]*\) [^ ]* \([^}]*\)}.*/\1 \2/p' | sed -n 1p; }
owner() {
  ask dumpsys window windows | awk -v window="Window{$1 " '
    /Window #/ { here = index($0, window) > 0 }
    here && match($0, / package=[^ ]+/) && !done { print substr($0, RSTART + 9, RLENGTH - 9); done = 1 }'
}

fatal=
answered=' '
# One try for each question, and only on Android's own PIN screen. If it stays, the PIN is not tried again at all.
answer() {
  local id name now
  read -r id name <<< "$(focus)"
  if [ "$name" != BiometricPrompt ] || [ "$(owner "$id")" != com.android.systemui ]; then
    fatal="the PIN was not typed: \"$name\" is not Android's PIN screen"
    return 1
  fi
  if [[ $answered == *" $id "* ]]; then fatal="the same PIN screen asked again"; return 1; fi
  answered+="$id "
  { printf 'input text '; cat "$pin_file"; printf '\ninput keyevent KEYCODE_ENTER\n'; } | timeout -k 5 30 "$the_adb" shell > /dev/null 2>&1 9>&-
  for _ in $(seq 40); do
    now=$(focus)
    if [ -n "$now" ] && [ "${now%% *}" != "$id" ]; then
      adb shell touch "$remote/done-$1"
      return 0
    fi
    sleep 0.5
  done
  fatal="the PIN screen stayed after one try"
  return 1
}

# --- the parts ---

leaks=0
part() { # name of the test, what it shows
  local test=$1 point=$2 remark asked last='' since status=0 turn=0
  if [ -n "$fatal" ]; then result "$point" "not tested" "stopped before: $fatal"; return 1; fi
  if [ -n "$unlock" ] && ! timeout 60 "$unlock" < /dev/null 9>&- > /dev/null 2>&1; then
    result "$point" "not tested" "the lock screen did not open"
    return 1
  fi
  say "$point …"
  since=$(ask date "'+%m-%d %H:%M:%S.000'")
  adb shell "rm -f $remote/asked-* $remote/done-*"
  LIMIT=480 adb shell am instrument -w -e class "org.kysecurity.vault.app.PhoneTry#$test" -e wait 45000 -e answers $remote \
    -e pictured com.android.credentialmanager,com.google.android.gms,org.mozilla.firefox,com.android.chrome -e server localhost:$server_port \
    -e page http://localhost:$page_port/ -e email "$email" -e file "$saved_file" \
    $package.test/androidx.test.runner.AndroidJUnitRunner > "$out/$test.txt" 2>&1 &
  instrument=$!
  while kill -0 $instrument 2> /dev/null; do
    asked=$(ask ls $remote | sed -n 's/^asked-//p' | tail -n 1)
    if [ -n "$asked" ] && [ "$asked" != "$last" ]; then
      last=$asked
      if ! answer "$asked"; then
        adb shell am force-stop $package
        break
      fi
    fi
    # Counts as use, so that the screen does not go off while the app is working. It types nothing.
    turn=$((turn + 1))
    [ $((turn % 10)) -ne 0 ] || adb shell input keyevent KEYCODE_WAKEUP
    sleep 0.5
  done
  wait $instrument 2> /dev/null
  instrument=
  if [ -n "$fatal" ]; then result "$point" failed "$fatal"; return 1; fi
  # Counted and thrown away: the log of the phone has other apps in it. The test tool itself writes down what it types.
  leaks=$((leaks + $(adb logcat -d -v time -T "$since" 2> /dev/null | grep -avE ' [VDI]/(UiDevice|UiObject2|By|Until|QueryController|InteractionController)' |
    grep -acE "Quiet-Harbour-52|ticket-Lantern-7|form-Secret-1|web-Secret-1|$password")))
  if grep -q '^OK (1 test)' "$out/$test.txt"; then
    result "$point" passed
  else
    status=1
    remark=$(grep -m 1 -E '^[a-z][A-Za-z0-9_.$]*(Error|Exception)' "$out/$test.txt" || grep -m 1 -E 'Error|crashed' "$out/$test.txt")
    result "$point" failed "${remark:0:200}"
    # Only what our own app said when it crashed.
    adb logcat -b crash -d -v threadtime -T "$since" 2> /dev/null | awk -v ours="Process: $package" '
      { lines[NR] = $0; pid[NR] = $3 } index($0, ours) { mine[$3] = 1 }
      END { for (i = 1; i <= NR; i++) if (pid[i] in mine) print lines[i] }' >> "$out/$test.txt"
  fi
  return $status
}
fresh() { adb shell am force-stop $package; }
# Android forgets who fills in when that app is stopped by force, so this comes after fresh.
fills() { adb shell settings put secure autofill_service $package/org.kysecurity.vault.app.FillService; sleep 2; }

skip() { local point; for point in "$@"; do result "$point" "not tested" "needs a part that failed"; done; }

first='first start and sign-in'
restart='app restarted, unlocked with the PIN, locked and unlocked again'
attached='attached file saved and read'
in_app='filled in an app'
in_test='filled in a test browser, nothing offered to another site'
in_firefox='filled in Firefox'
in_chrome='filled in Chrome'
passkeys='passkey made and used, with a test browser'
without='server unreachable: vault opens, an edit is kept'
back='server back: the unsaved edit is there after a restart and is saved'
sign_out='signed out'

fresh
if part a_prepare 'accounts made on the test server' && { fresh; part b_firstStart "$first"; }; then
  fresh; part c_restartAndUnlock "$restart"
  fresh; part d_attachedFile "$attached"
  fresh; fills; part e_fillInAnApp "$in_app"
  if [ -n "$(ask pm path org.mozilla.firefox)" ]; then fresh; fills; part g_fillInFirefox "$in_firefox"
  else result "$in_firefox" "not tested" "not installed"; fi
  if [ -n "$try_chrome" ] && [ -n "$(ask pm path com.android.chrome)" ]; then fresh; fills; part g2_fillInChrome "$in_chrome"
  elif [ -z "$try_chrome" ]; then result "$in_chrome" "not tested" "pass --try-chrome once Chrome uses another autofill service"
  else result "$in_chrome" "not tested" "not installed"; fi
  adb shell pm enable $page_package > /dev/null
  fresh; fills
  if ! part f_fillInATestBrowser "$in_test"; then
    skip "$passkeys"
  elif [ "$(ask pm has-feature android.software.credentials)" != true ]; then
    result "$passkeys" "not tested" "this phone has no passkey service"
  else
    put_back
    fresh
    for name in credential_service credential_service_primary; do
      adb shell settings put secure $name $package/org.kysecurity.vault.app.PasskeyService
    done
    sleep 2
    part h_passkeys "$passkeys"
  fi
  adb shell pm disable $page_package > /dev/null
  put_back
  fresh
  remove_route $server_port
  if part i_withoutServer "$without"; then
    route $server_port
    fresh; part j_unsavedEdit "$back"
  else
    route $server_port
    skip "$back"
  fi
  fresh; part k_signOut "$sign_out"
else
  skip "$restart" "$attached" "$in_app" "$in_firefox" "$in_chrome" "$in_test" "$passkeys" "$without" "$back" "$sign_out"
fi
if [ "$leaks" -eq 0 ]; then result "nothing of the vault in the phone's log" passed
else result "nothing of the vault in the phone's log" failed "$leaks lines"; fi
for point in 'fingerprint or face' 'phone without any network' 'passkeys in Firefox or Chrome' 'a Krotri account'; do
  result "$point" "not tested" "not part of this try-out"
done
