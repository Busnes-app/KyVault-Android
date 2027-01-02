# Krotri Vault for Android

A password manager for Krotri accounts and for people's own Vaultwarden-compatible servers. MIT, public.

## Clean room: no GPL code or images

The app is written from public documentation, published standards, our own MIT repositories and what a running server
answers. Keep it that way:

- Never open, search or copy `KyVault-for-Android`, `KyVault-web`, `KyVault-backend`, anything under `github.com/bitwarden`,
  `dani-garcia/vaultwarden`, or another GPL, AGPL or LGPL password manager. That includes their issues, tests, strings, icons and
  screenshots, and what you remember of them. No Bitwarden SDK, not even for test vectors.
- A server may be run and asked as a black box. Its source may not be read.
- `KyVault-iOS` is the model for encryption, items, server calls and look. Check a file's licence header before taking from it.
- Libraries need a permissive licence (Apache-2.0, MIT, BSD, ISC). `./gradlew checkLicences` fails on others.
  After changing one, run `writeContents` and look at the change in `contents.txt`.
- Images are drawn by us.

## This repository is public

No secrets, keys, real accounts, private server names or addresses of people in code, tests, commits or CI logs. Report a
weakness to the owner, never in an issue or a commit message.

## Layout

| Folder | What is in it |
| --- | --- |
| `kit` | Encryption, item model, server API, session, code and password tools. Plain Kotlin without Android |
| `app` | The Android app: screens in Compose, keys in the Keystore, the offline copy. Thin where it can be; logic with rules goes in `kit` |
| `kit/src/test/resources/vectors` | Test vectors shared with the iPhone app and the Krotri servers. Do not edit them to make a test pass |
| `scripts` | Tools that renew files, the test server, and the walkthrough on an emulator |

## Contracts

- A failed request, timeout, outage, expired session, 401, 403 or changed password never deletes the offline vault or its
  keys. Only the person's own sign-out does.
- One account never touches another account's data.
- Saving an item keeps every field the app does not know. `ItemContent` holds the original and changes only what was edited.
- Contents, keys, passwords and tokens never reach logs, exceptions, `toString()`, notifications, the recents view, screenshots
  or backups.
- A login is never offered to a site or app it does not belong to. When in doubt, offer nothing.
  An app is known by its signing certificate, never by its name alone, and only a trusted browser is believed about a site.
  People link an app with a login inside the vault, never on the page that fills in, and that page shows no other logins.
- "Saved" is said only once the server and this phone's copy have it. An unsaved edit survives a lock and the end of the app.
  A user key is removed only when nothing on the phone is sealed for it any more.
- Encryption that is unknown or damaged is reported as such, never guessed at. No weaker settings than the ones last seen.
- The app has no export of the vault. The owner decided that; don't bring it back without them.
- No Google Play services, no Firebase, no analytics. Android 12 (API 31) and later.
- The package is `org.kysecurity.vault` and builds carry the suffix `.dev` until the owner decides otherwise.
- Releases, tags, signing keys and store entries need the owner.

## Build and test

Needs JDK 21 or later and the Android SDK.

```sh
./gradlew :kit:test checkLicences
./gradlew :app:lintDebug :app:lintRelease :app:assembleRelease :app:checkExportedComponentsRelease
```

CI also starts a real vault server (`scripts/test-server.sh`), runs `ServerTests` against it and walks through the app on an
emulator (`scripts/walkthrough.sh`). The walkthrough refuses to run on a real phone: it sets a PIN and removes the app.
Its pictures are in the `walkthrough` artifact of the CI run.

`gradle/verification-metadata.xml` holds a checksum for every library and build tool. After changing a version run
`./gradlew --write-verification-metadata sha256 <the tasks CI runs>` on your own machine and commit the result. Never add that
flag in CI: it has to fail on a file nobody recorded.

Signed release builds are produced by `.github/workflows/release.yml` on `v*` tags from a CI-passing `main` commit in the
protected `release` environment (using `KYVAULT_KEYSTORE_BASE64`, `KYVAULT_STORE_PASSWORD`, `KYVAULT_KEY_ALIAS`,
`KYVAULT_KEY_PASSWORD`, and optional `PLAY_SERVICE_ACCOUNT_JSON`). Locally, setting `KYVAULT_KEYSTORE` and the same three
variables signs `:app:assembleRelease` and `:app:bundleRelease`; without them, release builds stay unsigned.
