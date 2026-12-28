# Krotri Vault for Android

A password manager for Krotri accounts and for your own Vaultwarden-compatible server, written in Kotlin from the ground up.

**There is no app to install yet.** So far this repository holds the part underneath, `kit`: encryption, the item model, the
server API, sign-in, one-time codes and the password generator, all with tests.

Developers: see [AGENTS.md](AGENTS.md) for the layout, the build and the rules.

## Where the code comes from

The app was written from the public description of the protocol, from our own iPhone app and from what the server accepts. It
contains no code from Bitwarden's apps or SDK, and changes must keep it that way.

## License

[MIT](LICENSE). Parts by others keep their own licences:

- Libraries: listed with their licences in [`contents.txt`](kit/contents.txt)
- EFF word list: [CC BY 4.0](kit/src/main/resources/org/kysecurity/vault/WORDLIST-LICENSE.txt)
- Public suffix list: [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/)

Krotri, built on Ky Technologies.
