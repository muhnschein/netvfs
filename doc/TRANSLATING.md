# Translating

Account pages speak every language Sailfish OS ships; same 39 as Lautta, Piirit and Salama. English is source.

## Language selection

`translations/netvfs-<lang>.ts` compiles (`lrelease -idbased`, `translations/translations.pro`) to `netvfs-<lang>.qm` in `/usr/share/translations`, shipped in `netvfs`. Plugin `org.netvfs.accounts` (`installTranslations`, `src/qml/translations.cpp`) installs `netvfs_eng_en.qm` (built from sources), then catalogue for system locale over it: `-pt_BR` Brazil, `-pt` Portugal, `-de` every German locale. No catalogue or missing message → English.

## Files

- `netvfs-<lang>.ts`: one language. `language` attribute = `<lang>`.
- No committed English catalogue: build writes `netvfs.ts` from `src/qml` and `accounts/ui`.

Never edit string list by hand. `make translations` regenerates all catalogues in one lupdate run: new string lands unfinished everywhere, removed string leaves everywhere. New language: write header to `translations/netvfs-<lang>.ts`, add `<lang>` to `Languages` in `tests/unit/qml/translations/tst_qmltranslations.cpp`, run `make translations`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE TS>
<TS version="2.1" language="<lang>"></TS>
```

## Gates

- `tests/unit/qml/translations/tst_qmltranslations.cpp` (`make check-unit`): catalogue per language; each has exactly source ids and sources, own `language`, none unfinished or empty, placeholders kept; regenerating changes none; each compiles without lrelease warning; locale installs right one, country before language; missing message → English.
- `tools/ci/check-rpm.sh`: RPM ships one `.qm` per catalogue.

Changed English string fails build until every catalogue has it again. Cost paid 39 times: get English right once.

## Filling a catalogue

- Register, address form, button style, quotes: Lautta's catalogue of same language first (`translations/harbour-lautta-<lang>.ts` in [Lautta](https://github.com/muhnschein/lautta)), then Piirit's and Salama's. Their word where they translate same English (Cancel, Done, Server, Password, Settings); Lautta's access levels verbatim.
- Sailfish OS words for Settings, Accounts, Backup, Sign in, Description, Advanced.
- One term per concept: server, account, share, key, certificate, fingerprint, sign-in details, identity.
- String naming another label uses that label's translation verbatim (*Settings › Accounts › Apps using network locations*, *Update sign-in details*).
- Kept as is: `%1`, `~/.ssh/authorized_keys`, `sftp://`, `smb://`, `C$`, `Ed25519`, `ECDSA`, `SMB 3`, SFTP, SMB, WebDAV, FTPS, Nextcloud.
- Security warnings keep exact meaning: never softer, never stronger.
