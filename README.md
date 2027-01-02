# Krotri Vault for Android

A password manager for Krotri accounts and for your own Vaultwarden-compatible server, written in Kotlin from the ground up.

**It is being built, and there is no release yet.** What is in the code so far:

- Sign-in with a master password on your own server, with a second step, and with a Krotri account through the browser
- Unlock with fingerprint, face or the device lock; the keys are held by the Android Keystore
- The whole vault offline, encrypted on the phone
- Logins, cards, identities, bank accounts and notes, with search, folders, favourites, archive and trash
- Filling in logins in apps and browsers, after a tap and only where they belong; an app has to be added to its login first
- An unsaved edit survives a lock and the end of the app
- A login saved for one port, such as `https://host:8443`, is filled in only after you also add the address without the port:
  Android does not tell an app the port of a website
- Passkeys: made, kept and used through Android's own sheet, on phones with Android 14 or later that have Android's passkey service (not all do)
- Attached files of up to 50 MB: attached, removed, saved to a place you choose without encryption, and opened from there
- One-time codes and a password generator
- Import from plain or encrypted JSON files and CSV files of other password managers and browsers. The vault itself can't be exported
- Light and dark

Tried on one real phone (Android 14): sign-in with a Krotri account on Krotri's test servers, and with a master password on a test server; syncing, opening the vault without a network, saving an attached file, and filling in logins in an app and in Firefox. Not tried on a real phone: passkeys (this phone has no Android passkey service), fingerprint or face, and filling in with Chrome.

Developers: see [AGENTS.md](AGENTS.md) for the layout, the build and the rules.

## Where the code comes from

The app was written from the public description of the protocol, from our own iPhone app and from what the server accepts. It
contains no code from Bitwarden's apps or SDK, and changes must keep it that way.

## License

[MIT](LICENSE). Parts by others keep their own licences:

- Libraries: listed with their licences in [`contents.txt`](app/src/main/res/raw/contents.txt)
- Space Grotesk typeface: [SIL Open Font License 1.1](app/src/main/res/raw/space_grotesk_ofl.txt)
- EFF word list: [CC BY 4.0](kit/src/main/resources/org/kysecurity/vault/WORDLIST-LICENSE.txt)
- Public suffix list: [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/)

Krotri, built on Ky Technologies.
