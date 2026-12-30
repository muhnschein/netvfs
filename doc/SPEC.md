# netvfs: what it is and the rules it keeps

What code can't show: platform contract, trust model, budgets, limits, open questions. Details: code and tests.

## Goals

1. SFTP, SMB, WebDAV or FTPS account in *Settings → Accounts* shows up as target in stock *Settings → Backup*: manual and scheduled backup, list, restore, as for Nextcloud.
2. Same accounts reusable by a file browser, sandboxed Harbour app included (Lautta), without weakening any backup guarantee and without handing it secrets, pins or local paths.
3. Backends give what a file manager needs: full metadata, lossless names, streamed listings, clear rename/remove semantics, symlinks, random-access handles, resume, server copy, space info. Plus a local backend.
4. SMB browsable: server mode (shares as top folders), share enumeration, explicit security profiles.

Non-goals: share sheet, Gallery, folder sync, photo upload, FUSE or kernel mount, sync engine, transfer queue, cache or UI inside netvfs (consumers' job); SFOS < 5.2, non-aarch64; SSH agent, certificates, FIDO keys, jump hosts, `~/.ssh`; SMB other than 3.1.1, Kerberos, DFS; encrypting archive at rest; async backend API (blocking, thread-confined model keeps backends simple and cancel testable).

## Platform

- SFOS 5.2.0.18 aarch64: Qt 5.6.3, gcc 13.4 / glibc 2.41, OpenSSH 10.3p1 reference peer, libaccounts-qt5 1.17, signon-qt5 8.61, buteo-syncfw-qt5 0.11.11, jolla-settings-accounts 0.6.15 (closed), jolla-vault 1.1.46 (closed), sailfish-account-nextcloud 1.1.3 (reference backup account).
- Not Harbour: uses privileged account and sync APIs. Lautta is Harbour; netvfs is what platform would have to ship for it.
- Accounts&SSO documented as slated for replacement, no roadmap; Jolla still added Mastodon on it in 5.2: supported path for now.
- SFTP, SMB, WebDAV and FTPS clients: own Rust code in `libnetvfs-rs.so`; no protocol or crypto library of platform. WebDAV and FTPS trust system CAs (`ca-certificates`) or a pinned key.

## Stack

```
 Settings → Accounts        Settings → Backup         Lautta (Sailjail, Harbour)
 jolla-settings             jolla-vault               consumer
   account UI QML             sailfish-backup           │ p2p D-Bus on socket in app's
   org.netvfs.accounts        │ D-Bus                   │ own data folder
        │                     msyncd ─ buteo-oopp-runner│
        │                       6 Buteo plugins       netvfs-bridge (per consumer,
        │                       (provider × op)         systemd socket activation)
        │                          │                    ├ netvfs-accounts (setgid privileged)
        └──────────────┬───────────┘                    │ libnetvfs-bridge-ffi.so
                    libnetvfs (C++: accounts, credentials, session, ops, discovery)
     ┌───────────┬───────────┼───────────┬───────────┐
sftp plugin  smb plugin  webdav plugin  ftps plugin  local plugin
     └───────────┴─────┬─────┴───────────┘
  libnetvfs-rs.so (Rust: netvfs-sftp, netvfs-smb, netvfs-webdav, netvfs-ftps; mDNS decoder for libnetvfs)
 accounts db + signond (secrets)      UDisks2 (drives, via bridge)
```

| Process | Loads | Sandbox |
|---|---|---|
| `jolla-settings` | account UI QML, its C++ QML plugin | none |
| `buteo-oopp-runner` (from `msyncd`) | one Buteo plugin per run | none; `msyncd` holds accounts privilege |
| `sailfish-backup` | nothing of ours | — |
| `netvfs-bridge` | `libnetvfs-bridge-ffi.so`, libnetvfs, backends | none; user's own groups |
| `netvfs-accounts` | SQLite only | setgid `privileged`, self-confined |
| consumers (Lautta, Alcedo) | nothing of ours | Sailjail |

Packages: `netvfs` (library, backends, `libnetvfs-rs.so`, account UI, providers, `<p>-files` services, `netvfs-cli`), `netvfs-backup` (backup services, Buteo plugins and profiles; only package depending on Buteo), `netvfs-bridge` (bridge, FFI library, helper, systemd generator, `consumers/*.conf`; nothing requires it, so only devices with a sandboxed consumer carry the setgid helper), `netvfs-devel`. All require exact same `%{version}-%{release}` of `netvfs`. Bridge install or upgrade stops running bridges; next connection starts new one.

Reproducible: same commit, same RPMs, byte for byte. Build time and file dates = commit time (`SOURCE_DATE_EPOCH`), fixed build host, build from copy of tracked files (version from spec, not git tags), no build path in Rust binaries, every input pinned (SDK image by digest, Rust toolchain, `rust/Cargo.lock`). `tools/verify-rpm.sh` rebuilds and compares; CI job "RPMs rebuild byte for byte" runs it in hand-started CI runs, required before a release (`doc/VERIFYING.md`).

## Lautta with and without netvfs

- Without netvfs: Lautta is a plain Harbour file manager on local folders; no trace of bridge in UI.
- With `netvfs-bridge`: `consumers/lautta.conf` registers it. Lautta sees netvfs accounts whose *Files* service is on, at the level user allows per account, nearby servers (mDNS) as hints to add an account, and memory cards / USB drives with mount and unmount. It links nothing of netvfs, needs no extra Sailjail permission, never sees or asks for a secret, pin or local path outside its sandbox. Account changes hand off to Settings.
- Harbour consumer can't install outside own paths, so registration files ship with netvfs: `lautta.conf`, `alcedo.conf` (`harbour-alcedo`, `.local/share/io.github.muhnschein/alcedo`, `full`).

## Backup platform contract

Platform finds and drives a backup account purely by names and keys:

- Provider `/usr/share/accounts/providers/<p>.provider`; no `user-group:` tag = visible to all. UI from `/usr/share/accounts/ui/<p>.qml`, `<p>-settings.qml`, `<p>-update.qml`; root types from closed `com.jolla.settings.accounts 1.0` (`AccountCreationAgent`, `AccountSettingsAgent`, `AccountCredentialsAgent`, `AccountBusyPage`, `StandardAccountSettingsPullDownMenu`). Closed: use only these; no `OnlineSync*`, `AccountFactory` (assume HTTP), no `StandardAccountSettingsDisplay`.
- Backup page lists every enabled account with enabled service of type `storage`; no allow-list. Label `<provider name> (<default_credentials_username>)`. `CredentialsNeedUpdate` → "not signed in", not queried. Queried only while connection manager says *online* (see limits).
- Names: service `<p>-backup`; sync profile templates `<p>.Backup`, `<p>.BackupQuery`, `<p>.BackupRestore`; platform makes per-account `<p>.Backup-<accountId>`; client profile `<name>` loads `/usr/lib64/buteo-plugins-qt5/oopp/lib<name>-client.so`. Profile keys mirror Nextcloud's, incl. `Sync Transport = HTTP` (platform reads as "network").
- `org.sailfishos.backup` on session bus, `/sailfishbackup`: `backupFileDeviceId()` (per-device remote subfolder), `createBackupForSyncProfile(s) → s` (local archive path), `setCloudBackups(s, as)`, signals `cloudBackupStatusChanged(i, s)`, `cloudBackupError`, `cloudRestoreStatusChanged`, `cloudRestoreError`. Restore target in profile key `sfos-backuprestore-file`.
- Credentials: signond password identity (`UserName`, `Secret`) via `Account::createSignInCredentials()`. `Account::remove()` deletes only identities referenced by `segregated_credentials` keys. Stock `AccountAuthenticator` rejects accounts without `server_address` or with empty password: not used. Device restore re-creates accounts without secrets and sets `CredentialsNeedUpdate`. Private keys live in signond only, never a path.
- Attention: `AuthFailed` / `ServerIdentityChanged` → `netvfs/attention` = `auth-failed` / `server-identity-changed`, `CredentialsNeedUpdate = true`, `CredentialsNeedUpdateFrom = <p>-backup`. Only "needs attention" channel platform has; update flow, good backup and good *Test connection* clear all three (each proves stored secret and trusted server). Update flow tries stored secret first when attention is set or a new identity was accepted.
- Backup run: pre-flight (connect, identity, auth, `makePath`, drop `*.partial` and `*.part` older than 24 h) before archive is built; upload on fresh connection to `.partial`, then rename; local archive deleted either way. Query lists regular files not ending `.partial` or `.part`. Restore downloads to `<local>.partial`, renames. Temporary suffix `.partial`, not `.part`: Nextcloud refuses every name ending `.part` or `.filepart`; `.part` still counted as partial because netvfs 2.0.0 and before left those. Internet-connectivity drops ignored (LAN server). `cleanUp()` after account delete removes nothing on server. Exactly one `success()` or `error()` per run.

## Accounts: Backup vs Files

Second service per provider `<p>-files`, type `netvfs-files` (not `storage`, so Backup doesn't list it). Session open refuses (`SecurityPolicy`) configs a service may not use:

| Configuration | Backup | Files |
|---|---|---|
| SMB `strict`, `signed` | yes | yes |
| SMB `guest` | no | with `allow_insecure` |
| SMB unknown profile | no | no |
| SMB without share (server mode) | no | yes |
| `allow_insecure=true` | no | yes |
| `auth_mode=interactive` | no | yes |
| else | yes | yes |

Secrets read only by Buteo plugins (in msyncd), the bridge and Settings (account UI: *Test connection* and *Update sign-in credentials* sign in with the stored secret). Interactive and guest accounts may have no secret. Settings no longer offers `interactive` (nothing answers its prompts: netvfs#52); accounts made before keep it and fail sign-in.

## Bridge: sandboxed consumers

Trust model: bridge acts on netvfs accounts for a consumer, at the level the user allowed per account. Never acts on local paths, never discloses secrets or pins, never changes accounts (hands off to Settings). Only netvfs part reachable from a sandbox.

- Registration: `/usr/share/netvfs/consumers/<id>.conf` (`Id`, `DisplayName`, `Executable`, `DataDir`, `Access`). User generator makes `netvfs-bridge@<id>.socket`, `.service`, `.path`. Registered app that is not installed: no bridge starts, Settings leaves it out.
- Rendezvous: Sailjail always whitelists app's own `~/.local/share/<Org>/<App>`. Socket `%h/<DataDir>/netvfs/bridge.sock`, mode 0600, dir 0700. `.path` unit re-creates socket when app's data is cleared or app reinstalled. Socket unit has no start limit: each data clear plus app start restarts it; Sailfish's default (3 per 180 s) refuses the 4th. Bridge writes nothing else there. Fallback idea if fragile: call into consumer's own D-Bus name, hand over socketpair.
- One bridge per consumer, socket activated, idle exit 30 s after last client and job, once no access request shown (exit would withdraw it; tap needs running bridge to open Settings). SIGTERM (systemd stop: update, removal, logout): withdraws shown request, exits 0. Runs with user's groups: everything parsing server data stays outside `privileged`. No Qt in binary; backends' Qt loop on main thread via FFI library.
- Peer check every connection: `SO_PEERCRED` uid = own uid; `/proc/<pid>/exe` (via pidfd, start-time reads around open against pid reuse) same file as registered `Executable`, or same size and bytes: Sailjail's `firejail --private-bin` runs a tmpfs copy at another inode. Else closed silently, warning logged.
- Access per consumer and account, in `~/.config/netvfs/bridge.conf`; only Settings writes it, bridge watches it; watch failed or ended → bridge reads it before each call. `[Consent] <id>=ask|<level>|denied` once decided: for accounts without own choice (`ask`: they wait for user). `[Access] <id>\<accountId>=<level>|denied`. Legacy `granted` = `full`.
- Levels: `full`; `read-add` (read, add new items); `read`; `add` (see folders, add new items). Add levels never change or remove what others put there; app's own items (created by it, kept 24 h in bridge's `added` file) it may finish, resume, rename, remove. Failed create: own (being written) only when lookup without following links on same connection right before found nothing; create that never got a connection changes nothing. Consumer file `Access=` = level app asks for (default `read`), shown in request.
- Request: first `Hello` while undecided or an account waits for a choice: notification "*Lautta* wants to use your accounts" in system language (`doc/TRANSLATING.md`), no buttons. Tap → Settings entry `accounts/netvfs_access`, listed nowhere (`handoff.conf` `OpenAccessRequest`): dialog, level per account, all "Not allowed" at first, new accounts "Ask me"; once decided only accounts waiting. Several apps waiting: Settings opens the one whose request was shown or tapped last (newest modification time of `~/.cache/netvfs/bridge/<id>`; tap removes `notification` there before Settings opens). *App access* in pulley menu of any account's settings changes levels any time. `RequestConsent` posts an open request again under same id (banner returns, one entry in Events); `Hello` does not. Shown request's notification id kept in `~/.cache/netvfs/bridge/<id>/notification` until answered or withdrawn; next start closes one a crash left behind.
- Until decided: no locations, location calls `PermissionDenied`. `GetConsent`/`ConsentChanged`: `unknown`/`decided`. Denied account: not listed, its calls `PermissionDenied` detail `denied`. Same for account switched off or with Files off, and for every account until first list succeeds; `NotFound` = account deleted (consumer may forget it). `ListLocations` info `access` = level. Call level forbids: `PermissionDenied`, detail = level word, before any network work. `Discover`, `AddAccount` allowed once decided. Narrowing any level or undeciding closes all consumer's connections at once. Drives and `OpenStorageSettings` need no decision (show no network locations; polkit lets any user process do same).
- Scope: Files-enabled accounts, discovery results. Nothing else. Consumer passes no credentials and answers no sign-in or identity question: every location is an account set up in Settings.
- Local files: consumer passes fds. Bridge checks type (regular or FIFO) and access mode before any network work; `pread`/`pwrite` at explicit offsets; never fsyncs, renames, deletes, opens a local path.
- Secrets: asked from signond only after server identity accepted, same step as auth.
- Identity: error plus attention, fixed in Settings only.
- Handoff: Settings account page, add-account flow, Settings → Storage, access request, via platform settings D-Bus per `/usr/share/netvfs/bridge/handoff.conf`. Sandboxed app can't: jolla-settings has no URL scheme, `com.jolla.settings.ui` open only to a few platform apps' profiles.
- Drives: consumer can't reach UDisks2. Bridge lists SD (`flash_sd` medium) and USB block devices with mountable filesystem or locked LUKS, not `HintSystem`/`HintIgnore`; internal eMMC (`flash_mmc`) never. Mount with `auth.no_user_interaction` (UDisks2 picks `/run/media/<user>`); acts only on a drive `ListDrives` lists now. Locked LUKS: `Unsupported`, Settings unlocks; no passphrase through bridge. `Mount` that UDisks2 answers with `Failed` or `OptionNotPermitted` (file system the kernel lacks or vendor forbids, damaged one): `Unsupported`, detail starts with file system type. Polkit on 5.2 allows mount and unmount-others to anyone; eject and power-off need `auth_admin`: not offered. System bus only on first drive call.
- Location ids opaque: `account:<n>`.
- `GetFeatures` names extras (`storage-settings`, `drives`, `network`, `check`, `search`, `replace-if-unchanged`) so consumer shows an action only where it works; unknown names ignored.
- `Check`: ≤ 1024 folders and ≤ 1 MiB body per call (other calls ≤ 128 KiB), each with etag and modification time consumer knows. Bridge stats each, lists only changed ones: etag differs when folder has one, else time differs or is < 2 s old (racy). One `CheckBatch` result per folder, by index; changed folder's listing streamed under flow budget, long one spans results of same index, failure part way adds error result after them. Error that drops connection (`ConnectionLost`, `Timeout`, `NetworkUnreachable`, `Canceled`) ends job; other errors fail that folder only. Access level per folder: folder itself as `Stat`, listing as `List`. For consumers keeping a name index: one D-Bus call per batch, one request per unchanged folder.
- `Search`: location with capability `Search` only; server matches names below a folder, bridge streams `WalkBatch` with paths below it, ≤ 2000 results. Paths leaving the folder dropped in backend and bridge.
- `Upload` with `ifEtag`, or `ifMtimeMs` and `ifSize` (feature `replace-if-unchanged`): replaces a file only while it still is that version, else `TargetChanged` (`changed`, `deleted`), file untouched. For apps that save a document in place. Bridge does whole replacement, since separate `Stat`, `Upload`, `Rename` leaves check to app and gap as long as upload. Looks before anything is sent, then: location with capability `ConditionalReplace` (Nextcloud): server compares as it replaces. Others: temporary name beside file, size checked, permission bits kept where server reports them (not SMB: server default applies), look, then rename: change within those few requests lost; result is new file (owner, ACLs, hard links gone). Pipe needs `size`: app dying mid-save closes pipe too, end of data alone would pass for complete file. `JobFinished` carries new version, also on failure that may have come after replacement, so app tells own save from someone else's. Link refused: rename would replace link, not file. Location with neither `ConditionalReplace` nor `AtomicReplace` (SFTP without `posix-rename@openssh.com`, e.g. SFTPGo) refused: old file moved aside first, connection lost between both renames leaves no file under its name. Rename failed and file gone (WsgiDAV deletes target, then moves): temporary file kept, only copy left on server. Contract text at `Upload` in `org.netvfs.Bridge1.xml`.
- `GetNetwork`/`NetworkChanged`: kind of Connman's first connected service that is no VPN (`wifi`, `ethernet`, `mobile`, `other`, `none`; `unknown` without Connman). Sandboxed consumer can't ask Connman (needs `Connman` permission). System bus only on first call; asks Connman again only on a `State` change of a service or the manager (signal strength changes every few seconds: ignored), debounced 500 ms, told only on change. No consent needed: names no network, no location.

### Accounts helper `netvfs-accounts`

Accounts DB (`~/.local/share/system/privileged/Accounts/`) readable by group `privileged` only. Helper setgid `privileged` (`%attr(2755,root,privileged)`, group from `sailfish-setup`), one run per request: `list` (Files accounts, plus ids of accounts switched off), `files <id>`, `attention <id> <state> [pin]`. Never reads or returns a secret, never clears attention (except marks 2.0.2 and before stored under a BLOB key, which libaccounts can't clear: exactly those keys, global settings of netvfs accounts only, deleted at next run), never touches an account bridge wouldn't list, links no backend, no Qt/GLib/libaccounts.

Any process can start it, so it trusts nothing of caller:

- Env: keeps only `LANG`, `LANGUAGE`, `LC_*`, `TZ`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`; `HOME` from passwd of real uid; signal only on bus of `/run/user/<uid>`: `dbus/user_bus_socket` (Sailfish OS), else `bus`; never `DBUS_SESSION_BUS_ADDRESS`. Core limit 0.
- Confinement, first thing, single-threaded: only fds 0–2, umask 077, default signals, Landlock best effort (ABI 1–7: read-only system dirs and `/run/user/<uid>`, read-write `/dev/null` and DB folder; no exec, TCP, device ioctls, foreign signals or abstract sockets), `no_new_privs`, seccomp EPERM for exec, ptrace, non-`AF_UNIX` sockets, namespaces, mounts, modules, BPF, io_uring, userfaultfd, perf, keyrings, set-id modes (`clone3`, `openat2`: ENOSYS so glibc falls back). Drops group (`setresgid`) before writing answer. Jolla Phone 2026 kernel 6.12: seccomp yes, Landlock no.
- Bridge service has no `NoNewPrivileges=` (would void setgid). invoker's `privileges.d` can't be used: doesn't pass socket-activated fd.
- Changes: libaccounts writers send `AccountChanged`; bridge relists 200 ms after last one, and right after own attention write (set-id helper may fail to signal). Helper failure: warning, last list kept, up to 4 more tries after 1, 4, 16, 64 s (else switched-off account stays usable); new change starts over; doesn't hold up idle exit.

## Security rules

- Server identity checked before any credential is sent (SFTP host key, WebDAV and FTPS certificate; SMB has none to pin).
- Algorithm lists fixed in code; no setting weakens SSH algorithms or SMB dialect. Never automatic downgrade or retry with weaker profile, dialect, auth method.
- Private keys generated on device or imported once, signond only, never written to disk. Never reads `~/.ssh`, system SSH config, agent, Samba config, `NTLM_USER_FILE`, `krb5.conf`.
- Secrets in memory only during an operation, wiped (best effort).
- Every parser of server data is Rust in `libnetvfs-rs.so`; every count and length capped before allocating; each has a fuzz target.
- Bridge attack surface: zbus parser within inbound limits, plus own validation: paths normalized, numbers range-checked, fds validated, drives only from own list.
- Plugins hidden visibility, `--exclude-libs,ALL`; `libnetvfs-rs.so` exports only `nvr_get`; no package links libssh or libcrypto. Crates locked, `cargo deny`; advisories resolved before release; interop rerun after every bump.
- `.partial` and probe files carry nothing device-identifying beyond platform's backup names.
- SMB code ships only while: every mutant of `crypto.rs` caught, known-answer tests pass with published 3.1.1 vectors, full interop suite incl. fail-closed cases passes, interop clean under ASan/UBSan.

### SFTP

- KEX `mlkem768x25519-sha256`, `curve25519-sha256`; ciphers `chacha20-poly1305`, `aes256-gcm`, `aes128-gcm`; host keys Ed25519, ECDSA P-256/384/521, `rsa-sha2-512/256`. No `ssh-rsa` SHA-1, DSA, CBC, finite-field DH, certificates, compression. `sftp` subsystem only; no shell, exec, server-opened channels. One SSH connection per backend.
- Trust on first use: no pin → `ServerIdentityUnknown`, UI shows algorithm and full `SHA256:` fingerprint (as `ssh-keygen -lf`), explicit accept. Mismatch → disconnect before any auth request, `ServerIdentityChanged`. Pinned key narrows host-key list to its type; server without that type retried once unrestricted so caller sees current key. Never silent re-pin, never by background plugin: only update flow.
- Auth: `none` first to learn methods. Without prompter: stored password answers one non-echo keyboard-interactive prompt only; partial success (2FA) = `AuthFailed` naming multi-factor. Denied → message names accepted methods.
- Keys: generate Ed25519; import Ed25519, ECDSA (OpenSSH, PKCS#8 incl. encrypted, SEC1). KDF cost capped before trying passphrase: bcrypt ≤ 1024 rounds, PBKDF2 ≤ 1,000,000, scrypt ≤ 64 MiB, parallelism 4; over: `Unsupported`, detail `too costly`, own headline in Settings. Cost unreadable or KDF unknown: refused. PKCS#8 encryption other than PBES2 with AES and PBKDF2 (HMAC-SHA-2) or scrypt (PBES1, PKCS#12, 3DES, HMAC-SHA-1): refused naming re-encryption, never called wrong passphrase. Public key, PuTTY key, file without a key: details `public key`, `putty key`, `not a key`, own headline each.
- Key install: line into `~/.ssh/authorized_keys`, `home/.ssh` when start folder takes no `.ssh`; then sign-in with the key. `AuthFailed` → same key added as RFC 4716 block (ProFTPD `mod_sftp` reads only that); still refused → block taken out, detail `key not accepted`. File read again before each write: others' changes stay.
- Caps: listing ≤ 200,000 entries.
- OpenSSH answers a read-only disk, a used-up quota and a move between disks with the same `SSH_FX_FAILURE`. After it: `statvfs@openssh.com` says read-only → `ReadOnlyFilesystem`, too little space → `NoSpace`; rename into another folder → `Unsupported`, so caller copies and deletes (SMB: `STATUS_NOT_SAME_DEVICE`).
- Rename that changes only case on a server that ignores case: `posix-rename@openssh.com`; plain rename finds the item itself and refuses.

### WebDAV

- HTTPS only: TLS 1.3 (rustls, ring), ALPN `http/1.1`, HTTP/1.1. `dav://`, `http://` refused before any packet. No TLS 1.2, no plain HTTP, no HTTP/2.
- Trust: certificate chain valid for host under system CAs → no pin, no prompt. Else identity `tls-spki-sha256` (SHA-256 of leaf's SubjectPublicKeyInfo; any X.509 version, extensions not checked): no pin → `ServerIdentityUnknown`, explicit accept; UI shows leaf's name (CN, else first SAN DNS name), expiry and SHA-256 of whole certificate (as browsers show), pin stays key; pinned key then required on every connection, chain and name not checked. Mismatch → `ServerIdentityChanged` before any request. Re-pin only by update flow; accepted certificate valid under system CAs → pin dropped, account back on system trust (else every renewal with a new key blocks it).
- Auth: Basic only, over TLS only; 401 → `AuthFailed`. Server cookies (Nextcloud session) kept in memory per connected backend, never stored, sent back on every request; at most 16, `Set-Cookie` over 4 KiB dropped. Once server took them along with Basic, cookies alone stand in: Nextcloud skips its per-request password check. Streamed upload goes on cookies alone only once they passed on that connection. 401 → cookies dropped; request without streamed body sent once more with Basic, which then goes along again. No redirects followed (3xx → `ProtocolError`); `PROPFIND` answered 301 sent once more to same path with `/` added, `Location` unread: Apache (`mod_dir`, on by default) wants it after a folder's name. First ask stays without it: kind unknown, and `/` after a file's name is 400 there. Account folder (`base_path`) checked at sign-in: must be a collection; quota there → space info.
- Keep-alive: read (`GET`, `HEAD`, `OPTIONS`, `PROPFIND`, `SEARCH`) dropped unanswered on reused connection sent once more on new one. Write never sent twice (server may have done it; exceptions: folder `COPY` and `Destination` below): goes on new connection when old one idle ≥ 1 s; dropped → `ConnectionLost`.
- Multistatus parsed as it arrives, never held whole; listing hands entries on in batches as they are parsed. Caps: body ≤ 128 MiB (200,000 responses of some 600 bytes), ≤ 200,000 responses, text ≤ 32 KiB, depth ≤ 32, href ≤ 8 KiB, one tag, text run, comment or declaration ≤ 68 KiB on the wire (refused before read whole); error body ≤ 64 KiB.
- File still being processed (oCIS checks each upload in the background; `425 Too Early`, in a multistatus `propstat` too): `stat` of that file, so also rename, copy, remove, read, download and the size check after upload, waits for it (0.1 s doubling to 2 s, at most the request timeout), then `Locked` "still processing". Listings show it at once, without size or date.
- Folder copy: target looked up first (taken → `AlreadyExists`, as for files). oCIS answers plain 500 to `COPY` of a folder holding a file still processed and leaves a half copy. Plain 500 to folder `COPY`: target deleted (absent before, so server's leftover), files still processed in source tree waited for (same budget), `COPY` sent once more; second failure → leftover deleted, error as answered. Any other answer deletes nothing: target may be a finished copy or another client's. `MOVE` of such a folder works on oCIS: not retried.
- Folder with content removed by one `DELETE` on it (capability `RecursiveDelete`; `rm -r`, bridge `RemoveTree`, whose counts then hold that folder only): file by file costs one request each and fills Nextcloud's trash with single files. Answer may take request timeout plus 10 min; failed member in a 207 → its error, 405 or 501 as `PermissionDenied`: `Unsupported` would start file by file delete of what is left. Cancel drops the connection; server may still finish.
- Storing takes time: answer to `PUT`, `COPY`, `MOVE` may take request timeout plus 1 s per 5 MB, 30 min at most (folder or unknown size: 30 min), counted once whole body is sent. TCP keep-alive (30 s) ends a wait for a server that is gone after 2 min. Call cut before its answer (cancel) closes connection at once.
- `Destination` is `https://…`. nginx (400) and Apache (502) behind a proxy that ends TLS speak plain HTTP and refuse that scheme: answer came within 5 s (later 502: proxy gave up, server may still be at it) and order not carried out all the same (`MOVE`: source as before; `COPY`: target as before) → same `MOVE` or `COPY` once more with `http://…` in that header only (request itself stays on TLS); succeeded → kept for the connection. Not for ownCloud family: reads only the path.
- Create-only upload (`CreateNew`): name looked up first (taken → `AlreadyExists`, no `PUT`), then `PUT` with `If-None-Match: *`. nginx, oCIS, rclone, SFTPGo ignore that header and replace. Race between lookup and `PUT` stays on those. Failed `PUT`: same parent check as other calls (nginx: 500 into missing folder → `NotFound`).
- Replacing on Nextcloud (known by `Search`): shares, favourite, tags, versions hang on file id. `MOVE` over a file gives it a new id; plain `PUT` over it writes in place, cut upload destroys old content. So upload over an existing file, one of unknown size and one over 64 MiB goes to `…/remote.php/dav/uploads/<user>/<own name>/00001`, `00002`, …, then `MOVE` of `.file` there onto target (`OC-Total-Length`, `X-OC-MTime`): server fills target only once whole upload is there, id stays. Pieces of 64 MiB, larger only where 10,000 (Nextcloud's limit) would not do: servers and proxies limit one request (Apache 1 GiB, Cloudflare 100 MB), Nextcloud's own apps cut up too. Hence capability `AtomicPut`; new file of known size up to 64 MiB: plain `PUT` (cut one leaves nothing). Refused `PUT` or `MOVE` → staged data deleted; proxy gave up on `MOVE` (502, 504, 524) → staged folder looked up until server removes it (request timeout plus storing time), then target of right size and date, with another etag than file replaced (looked up before upload) = done, else error stays: old file or another client's of same size must not pass for new one (also when new one has same size and date: Nextcloud's etag stays then). Date for that: `X-OC-MTime` always goes with this `MOVE`, time of `MOVE` where caller names none; cut upload: server clears its folder after a day. Other servers: no `AtomicPut`, temporary name and rename. Server-side `COPY` over a file still gives a new id.
- Replacing a known version (`ConditionalReplace`, Nextcloud only): `If: <target path> (["etag"])` on that last `MOVE`. Nextcloud checks `If-Match` there against staged file, not target: always 412. Tagged `If` is checked against target, target locked meanwhile: other etag 412, target gone 404 → `TargetChanged`. Nextcloud keeps etag of file written again within same second (its scanner compares whole-second dates), even at other size: size and date looked at once more right before `MOVE`. Other servers can't be told apart by what they say of themselves: Apache honours `If`, oCIS and nginx ignore it and replace, rclone, SFTPGo and lighttpd refuse even right etag → temporary name and rename there. Apache's etag is weak (`W/`) while file is a second old: `W/` never compared.
- Backups: `backups_path` below account folder (`base_path`).
- ownCloud family: sign-in PROPFIND also asks `oc:fileid` (`http://owncloud.org/ns`); answered → capabilities `DeepETags` (folder etag changes with anything below it; their sync relies on it) and `SetModifiedOnUpload` (`PUT` carries `X-OC-MTime`, whole seconds; times ≤ one day after 1970, which Nextcloud refuses with 400, left out). Other servers: no way to set a time (`getlastmodified` is protected), upload gets server's time. Not true for changes made behind the server's back on external storage until the server rescans.
- Search: capability `Search` only when base path is `…/remote.php/dav/files/<user>…` and `OPTIONS` on `…/remote.php/dav/` answers `DASL` with `DAV:basicsearch` (RFC 5323; one request per sign-in, ownCloud family only). `SEARCH` there: scope = folder, depth infinity, `like` on `displayname` with `%`, `_`, `\` escaped, `nresults` limit. Answer = multistatus, same parser and caps; result kept only if its href lies below the folder asked. Tested against own fake server and real Nextcloud (CI interop `tests/interop/nextcloud`).

### FTPS

- Explicit TLS only: `AUTH TLS` on the plain greeting, then TLS 1.3 (netvfs-tls). `ftp://` refused before any packet; no implicit TLS (990), no TLS 1.2, no plain data. `PBSZ 0` + `PROT P` required, else `SecurityPolicy`. Trust as WebDAV; no `USER` before identity check.
- Data: `EPSV` only, to control connection's peer address; 425 to `EPSV` (proftpd: two sessions raced for one port) → `EPSV` again, 3 tries; each data connection a TLS client of its own, resuming control session (servers require it). Control connection, quiet during a transfer: TCP keep-alive every 60 s, else routers forget it (FRITZ!Box after 15 min) and end reply never comes. `TYPE I`. Listings `MLSD`/`MLST` only (FEAT without `MLST` → `Unsupported`); no `LIST` parsing, no `PASV`. `OPTS UTF8 ON` when offered. Empty path = login folder, sent as `.`; `/` = server's root (ProFTPD and Pure-FTPd as Debian and Ubuntu ship them do not lock users into home folder).
- Reads `REST` + `RETR`; writes `STOR` whole, no resume, no handles. FEAT lists `MFMT` → capability `SetModifiedOnUpload`: after `STOR`, `MFMT YYYYMMDDHHMMSS <path>` (UTC, whole seconds; times before 1970 or after 9999 left out); refusal fails upload, as SFTP and SMB. Download stopped early (range read, cancel) ends with `ABOR` and TLS close, upload with TLS close only (part sent stays; proftpd answers `ABOR` during `STOR` with garbage); never a dropped data connection: proftpd then ends session. Server drops data connection during `STOR` (full disk) → error is its reply on control connection, `ConnectionLost` only when that names none; `no space left` or `quota exceeded` in any refusal → `NoSpace` (SFTPGo: 550; Pure-FTPd names no reason: 451 → `ProtocolError`). Cancel token tripped: call returns at once, data connection kept; next command first ends it (server may be gone). No TLS ticket left (TLS 1.3 uses each once; proftpd issues none on upload connections) → fresh session first, unless sign-in brought none (Pure-FTPd: no resumption, no reuse check). Fresh sign-in refused as one connection too many → old session closed first, then once more; refused session's tickets dropped (they resume no other). 530 naming a `maximum number` (ProFTPD's `MaxClients…`) → `TooManyConnections`, no wrong password. Other canceled call: next command first reads replies still owed. Timeout, 421, half-sent command or half-read reply ends connection (`ConnectionLost`).
- Move into another folder refused with no reason (451, 450, 550; text names neither missing right nor read-only disk), source still there, target name free → `Unsupported`: other disk of the server (Pure-FTPd `Invalid cross-device link`); caller copies and deletes.
- Links: some servers describe a link's target in `MLST` (SFTPGo; ProFTPD without `ShowSymlinks` line), only parent's `MLSD` shows link. So `lstat` of a folder, and `remove_file` where `MLST` says folder, look name up in parent's `MLSD`; else deleting link to a folder empties that folder. Listing under 5 s old will do (folders above last listed one kept, dropped with connection) while `MLST` gives same `unique` and `modify` as listing did, so tree with many folders is listed once. Not listed, or parent not listable or cut short → folder with `TARGET_UNKNOWN`; `RemoveTree` refuses to go into it (`Unsupported`), other uses take it as folder. `remove_file` sends `DELE` even where `MLST` finds nothing: ProFTPD, SFTPGo answer 550 for link to nothing. Link followed (`stat` with follow, download, parent checks, listing asked for link targets): `SIZE` answers size → file, else `CWD` into it answered 2xx → folder, else `TARGET_UNKNOWN`; its own size (length of link text) never bounds a read. `CWD` moves the session: login folder's name from `PWD` once per session, next command goes back there first, also after a cancel. No `PWD` answer → no `CWD`. Listing: at most 128 links followed, one request per linked file, three per linked folder; rest `TARGET_UNKNOWN`. ProFTPD without `ShowSymlinks` calls linked file a file of mode 0777 with size of link text → such files under 4 KiB asked by `SIZE`. Not solved: SFTPGo lists links as small files; link's own date shown.
- Caps: reply line ≤ 8 KiB, reply ≤ 64 KiB, listing ≤ 32 MiB, ≤ 200,000 entries. Listing whose end reply says `truncated` (Pure-FTPd: `226 Output truncated to 10000 matches`, its default `-L 10000:5`) → `ProtocolError`, never shown as whole folder.
- Backups: `backups_path` relative to login folder, or absolute.

### SMB

SMB 3.1.1 only, NEGOTIATE offers 0x0311 alone, preauth SHA-512; ciphers AES-128-GCM, AES-256-GCM; signing AES-128-CMAC. Anything else picked → refused.

| Profile | Signing | Encryption | Auth |
|---|---|---|---|
| `strict` (default) | required | every request after SESSION_SETUP, every response must be encrypted | NTLMv2 |
| `signed` | required | where server marks session or share | NTLMv2 |
| `guest` | none | none (marked server refused) | NTLMSSP anonymous; Files only, with insecure consent |

- No host key: final SESSION_SETUP response signed with session key (MS-SMB2 3.2.5.3.1) proves server knows password. After that: unencrypted/unsigned response, other session's, unsolicited, compressed, or a request ends connection.
- IS_GUEST / IS_NULL session refused outside `guest` → `AuthFailed`: Samba's `map to guest = bad user` answers an unknown user so; user `/GUEST` refused (sspi skips mechListMIC); password `$NTLM$…` refused (sspi takes it for NT hash).
- Final SPNEGO token "accepted" without mechListMIC (ksmbd) passes, wrong mechListMIC refused: only NTLM offered, so no choice to protect, and signature of the final response is checked first.
- ACCESS_DENIED at TREE_CONNECT: with a common cipher or as guest → `PermissionDenied`; without a cipher the share may need encryption → `SecurityPolicy`.
- Remaining risk: unencrypted signed connection can't verify interim STATUS_PENDING (MS-SMB2 3.2.5.1.3): ≤ 8 per request, credits capped 8192. Every server contacted gets an NTLMv2 response → offline guessing; password should be strong and unique (creation dialog says so). NTLM-disabled servers unusable. No multichannel, DFS (`Unsupported` "DFS referral"), Kerberos, compression, oplocks, leases, AES-CCM, GMAC.
- Server mode: no `share` → root lists disk shares via srvsvc over IPC$ (saved `shares` first, `$` shares with `show_admin_shares`); ≤ 4 shares connected, least recently used without open handles dropped. Non-disk share (pipe, print) by path or as `share` option: tree disconnected, NotFound (server mode) or sign-in refused (share mode).
- Names: `\ : * ? " < > |`, control chars, trailing space or dot → `InvalidName` before any request.
- Caps: listing ≤ 200,000 directory records (`.` and `..` count), ≤ 4,096 per QUERY_DIRECTORY answer; more → `ProtocolError`.
- Canceled upload: write handle's CLOSE awaited ≤ 0.5 s, then left detached. Samba holds CLOSE until WRITEs in flight end; a delete before that only marks the file delete-pending, still listed.
- Links (junctions, symbolic links): remove, rename and `lstat` open the link itself (FILE_OPEN_REPARSE_POINT), never what it points to; a link to a folder removed as a file goes as a folder open. Server follows junctions on other opens; symbolic link there (STATUS_STOPPED_ON_SYMLINK, left to client) → `Unsupported`, no client-side following. Samba follows links itself and lists a linked folder as a plain folder (4.13–4.23; up to 4.21 `lstat` too) → on Samba (object id of the file system carries its magic) backend looks into each listed folder: `..` with another file id than the listing folder (4.21+: 0 for share root), or listing folder itself → link to a folder. Two folders with one id side by side: link is the one server's `lstat` names; server that names none (up to 4.21) → listed as folders with target type `Directory` (copied, deleted with the folder that holds both), `lstat` says link with `TARGET_UNKNOWN`: neither is deleted on its own; `lstat` without it → link for certain, tree delete never walks in. Folders with ids all different: names with ids kept 5 s, spares listing the parent per `lstat`; other name or id → listed again. Parent not listable → folder with `TARGET_UNKNOWN`, tree delete refuses it. Samba up to 4.21 removes a linked folder only while target is empty → `DirectoryNotEmpty`, contents stay.

## Budgets

- `cancel()` from any thread ends in-flight call with `Canceled` within 2 s on healthy connection (Rust: 1 s grace then call dropped).
- Connection lost in `connect`, before a session exists (SSH banner and key exchange, TLS handshake, FTP greeting) → `NetworkUnreachable` on SFTP, WebDAV, FTPS; later → `ConnectionLost`. SMB `connect` sends nothing; hang-up on NEGOTIATE → `SecurityPolicy`.
- Timeouts: connect 15 s, single request 60 s (WebDAV: each wait: each body chunk sent or read, answer head after body; long transfer fails only when server stalls); no automatic retry in library (bridge's one read retry: Budgets pools line; WebDAV folder `COPY` once more after plain 500: WebDAV section). SMB: any response restarts the limit of all open requests (4 MiB in flight on a slow line), timeout ends connection. SFTP and SMB sync every 64 MiB written: one sync at the end outlasts the limit on a slow disk.
- Transfers stream in bounded memory. SFTP: 16 requests in flight, chunks ≤ 256 KiB (32 KiB without `limits@openssh.com`), read-ahead ≤ 4 MiB. SMB: ≤ 4 MiB in flight, chunks ≤ 1 MiB. WebDAV: one request per connection at a time, chunks 256 KiB; read handle read in order, or after `ReadAhead`, asks for twice as much each time, ≤ 4 MiB and ≤ what lately arrived in 1 s, rest kept in memory. FTPS: one transfer per connection, chunks 256 KiB.
- Backend calls block; one thread at a time per backend; owner keeps event loop running.
- Bridge per consumer: 64 concurrent requests, 16 handles, 8 jobs, `ListBatch` ≤ 512 entries or 1 MiB, `Read` ≤ 1 MiB; over → `TooManyConnections` + `retryAfterMs`. Message header > 2 MiB or > 2 fds closes connection before body; ≤ 16 received messages waiting. Outgoing in order, only as fast as consumer reads: batches pause at 4 MiB unwritten, reading stops at 64 queued.
- Pools per location: lanes interactive 1, bulk 2, stream ≤ 1 (`RemoveTree`: bulk; on WebDAV interactive while both bulk ones are busy, else one request waits for running uploads to end); ≤ 4 per host; idle connection closed after 1 min. Connection the server already closed (backend `isAlive` false: no request, no wait) replaced before next call. Connection unused ≥ 5 s: one keep-alive before next call, answer due in 5 s, else replaced (phone changed networks, server's end silently gone). Failed connect answers every lane and queued call without a new try: 60 s when sign-in refused (servers lock out after few wrong tries), else 2 s if attempt took ≥ 1 s (no timeout per call), quicker failure not held (server may be back); relist that finds account's attention cleared ends it. Read-only call (`Stat`, `List`, `OpenRead`, `Walk`, `Search`, `Check`, capabilities, links, space, checksums) failing `ConnectionLost` on reused connection before anything reached consumer: run once more on new connection; writes never. Server gone without closing and still down (power cut): call fails on request timeout. `LocationsChanged` ≤ every 250 ms, only on real change. `JobProgress` ≤ 4 Hz. Drives relist 200 ms after first UDisks2 signal of a burst; UDisks2 call ≤ 60 s.
- Discovery (own mDNS on 224.0.0.251 / ff02::fb, no avahi): PTR for `_sftp-ssh._tcp`, `_ssh._tcp`, `_smb._tcp`; backoff 1, 2, 4 … 60 s; only while a consumer asks; never connects. Answers decoded in `libnetvfs-rs.so` (`dns_decode`); without it every answer dropped. Bridge lists one entry per provider, host and port, without servers of accounts app may use (same provider; same name, or account's host resolves to an announced address); list emptied when last app stops asking.
- `.local` server names: system resolver (Sailfish OS: no mDNS) and own A question to 224.0.0.251, asked each second for 3 s on default route's network.
- Battery: no polling, no timer without work; bridge idle exit; backups when Buteo schedules.
- Bridge memory: glibc capped at 2 malloc arenas; heap trimmed (`malloc_trim`) each time no connection, job, request or handle is left.
- Soak (bridge under mixed load over SFTP, SMB, WebDAV, FTPS; `tests/soak/run.sh`, weekly 2 h): after 10 min warm-up RSS grows < 1 MiB/h; fds and threads at each idle point back to warm-up's lowest; idle exit fires after last client.

## Confirm on device

| Check | If it fails |
|---|---|
| Plugins load `libnetvfs-rs.so` and connect | fix install paths |
| Provider without `user-group` shows in *Add account* | add group and `manage-groups` scriptlets as Nextcloud |
| Account in *Settings → Backup* as `SFTP (user@host)`, `SMB (user@host/share)` | adjust `default_credentials_username` |
| Plugin reads and deletes archive from `createBackupForSyncProfile` | follow reference exactly |
| Account delete removes signond identity | remove identity in settings agent before `accountDeletionRequested()` |
| ≤ 5 kB single-line secret round-trips signond | store key in Sailfish Secrets, reference in signond |
| After device restore account shows not signed in | set `CredentialsNeedUpdate` when identity missing |
| `msyncd` loads plugins after `%post` restart | document reboot |
| `backupFileDeviceId()` on replacement device; restore finds old device's backups | "restore from another device's folder" picker later |
| Backup page schedules and runs profile unattended | none; reference path |
| signond ACL lets bridge and Settings read `createSignInCredentials("netvfs", …)` identities | ACL with msyncd's, bridge's and Settings' tokens only, never `*` |
| Settings D-Bus entry points for account page and creation flow | adjust `handoff.conf` |

Acceptance: account per auth mode (wrong input: specific message, no account); backup, list, restore byte-identical; scheduled with screen off; server unreachable: connection error, nothing left locally; upload cut: no file without `.partial`, stale part removed after 24 h; changed host key or password: fails before auth, not signed in, update flow fixes; account delete: profiles and identity gone, server files untouched; device restore: account present, flagged, usable after update.

## Risks and limits

- Agent base types closed; stable Nextcloud (2019) to Mastodon (2026) but can change. Only listed members used.
- Accounts&SSO may be replaced: coupling kept to UI files, QML plugin, two core classes.
- Own SMB client: ships behind gate above.
- Backup page talks to storage accounts only while *online*: NAS on LAN without internet unusable from stock UI; unfixable from plugin.
- New or restored device needs a way in before restore: password, imported key, or new key someone authorises.
- Archive protected in transit, not at rest. Plugin sits on both paths: client-side encryption possible later without platform change.

## Roadmap

- Rust rewrite continues on user's go: libnetvfs core, local backend, ops, discovery, account UI glue, Buteo plugins, `netvfs-cli` still C++.
- SDK target ships rustc 1.95 → drop cross job, spec runs cargo, OBS/Chum rebuild possible.
- Restore from another device's folder (if `backupFileDeviceId()` check fails).
- Client-side archive encryption.
- Platform adoption: something like netvfs shipped by Jolla, so Harbour apps get network locations without a third-party bridge.
- qmake stays until platform moves past Qt 5.6.
