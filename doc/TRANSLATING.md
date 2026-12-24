# Translating

Account pages and access request notification speak every language Sailfish OS ships; same 39 as Lautta, Piirit and Salama. English is source.

## Language selection

`translations/netvfs-<lang>.ts` compiles (`lrelease -idbased`, `translations/translations.pro`) to `netvfs-<lang>.qm` in `/usr/share/translations`, shipped in `netvfs`. Plugin `org.netvfs.accounts` (`installTranslations`, `src/qml/translations.cpp`) installs `netvfs_eng_en.qm` (built from sources), then catalogue for system locale over it: `-pt_BR` Brazil, `-pt` Portugal, `-de` every German locale. No catalogue or missing message → English.

Bridge process loads no catalogue at start: each access request reads same two files (`accessRequest`, `src/bridge/ffi/accessrequest.cpp`), so idle bridge keeps none in memory. Language from `LANG`, which systemd's user manager gets from `/var/lib/environment/nemo/locale.conf`.

## Files

- `netvfs-<lang>.ts`: one language. `language` attribute = `<lang>`.
- No committed English catalogue: build writes `netvfs.ts` from `src/qml`, `accounts/ui` and `src/bridge/ffi`.

Never edit string list by hand. `make translations` regenerates all catalogues in one lupdate run: new string lands unfinished everywhere, removed string leaves everywhere. New language: write header to `translations/netvfs-<lang>.ts`, add `<lang>` to `Languages` in `tests/unit/qml/translations/tst_qmltranslations.cpp`, run `make translations`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE TS>
<TS version="2.1" language="<lang>"></TS>
```

## Gates

- `tests/unit/qml/translations/tst_qmltranslations.cpp` (`make check-unit`): catalogue per language; each has exactly source ids and sources, own `language`, none unfinished or empty, placeholders kept; regenerating changes none; each compiles without lrelease warning; locale installs right one, country before language; missing message → English.
- `tests/bridge/ffi/tst_bridgeffi.cpp`, `rust/netvfs-bridge/tests/notifications.rs`: access request in system language, English fallback.
- `tools/ci/check-rpm.sh`: RPM ships one `.qm` per catalogue.

Changed English string fails build until every catalogue has it again. Cost paid 39 times: get English right once.

## Filling a catalogue

- Sailfish OS first: its account pages (`settings-accounts-<lang>.qm`, `settings-backup-<lang>.qm` in package `all-translations-pack`) decide terms, address form, button style, punctuation. Same English there → its translation verbatim. Similar English → same pattern.
- No Sailfish OS text: Lautta's catalogue of same language (`translations/harbour-lautta-<lang>.ts` in [Lautta](https://github.com/muhnschein/lautta)); access levels verbatim from there.
- Short, as Sailfish OS writes. No explanation English lacks.
- One term per concept: server, account, share, key, certificate, fingerprint, sign-in credentials.
- String naming another label uses that label's translation verbatim (*Settings | Accounts | App access*, *Update sign-in credentials*).
- Kept as is: `%1`, `~/.ssh/authorized_keys`, `sftp://`, `smb://`, `C$`, `Ed25519`, `ECDSA`, `SMB 3`, SFTP, SMB, WebDAV, FTPS, Nextcloud.
- Security warnings keep exact meaning: never softer, never stronger.
