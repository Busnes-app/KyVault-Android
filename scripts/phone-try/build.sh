#!/usr/bin/env bash
# build.sh CA.pem DIR: builds what phone-try.sh needs, for a test server whose certificate is signed by CA.pem.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
apk=app/build/outputs/apk
mkdir -p "$2"
# The ordinary build first: it trusts no test server and allows no screenshots.
./gradlew :app:assembleDebug
cp $apk/debug/app-debug.apk "$2/vault.apk"
rm -rf build/phone-try-res
scripts/trust-authority.sh "$1" build/phone-try-res
./gradlew :app:assembleDebug :app:assembleDebugAndroidTest -PtestServer=build/phone-try-res -PallowScreenshots=true
cp $apk/debug/app-debug.apk "$2/vault-try.apk"
cp $apk/androidTest/debug/app-debug-androidTest.apk "$2/vault-test.apk"
cp "$1" "$2/ca.pem"
cp scripts/phone-try/page.html scripts/phone-try.sh "$2/"
(cd "$2" && sha256sum ca.pem page.html phone-try.sh vault.apk vault-test.apk vault-try.apk > SHA256SUMS)
cat "$2/SHA256SUMS"
