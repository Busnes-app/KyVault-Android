# A file attached by a web vault

`a.bin.sealed` is what a test server kept after a known file had been attached on its own web page, and `entry.json` is what
its API says about that file. The account was made for this and thrown away with the server. The keys open nothing else.

The known file is 1000 bytes long: byte `i` is `i % 251`.

## How the layout was worked out

1. In CI, a server was started from its public container image (`scripts/test-server.sh`) with a new account and one login.
2. Three known files (1000, 1024 and 3,000,000 bytes) were attached on the server's web page in a browser, by its fields and
   buttons alone. The scripts of the page were not opened.
3. The encrypted files were fetched from the server, and the login with its `attachments` through the API.
4. The `key` of each file opens with the user key, like every other sealed value, and gives 64 bytes: 32 to encrypt with and
   32 for the HMAC.
5. The files are 57, 65 and 65 bytes longer than the known ones. That is the padding of AES-CBC and 49 bytes more: room for an
   IV of 16, an HMAC-SHA256 of 32 and one byte.
6. All orders of IV, HMAC and data were tried, behind 0, 1 and 2 leading bytes, with the HMAC over the data alone and over IV
   and data. One of them fits, for all three files, and gives back the known bytes:

| Bytes | What |
| --- | --- |
| 1 | `2`, the kind, as in the values that begin with `2.` |
| 16 | IV |
| 32 | HMAC-SHA256 over IV and data |
| the rest | AES-256-CBC with PKCS#7 padding |

`FormatTests.aFileFromAWebVault` opens the file kept here. Files without a `key` of their own, or with another first byte, have
not been seen, and the app says that it can't open them.
