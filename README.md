# netvfs

![netvfs - Network shares for Sailfish OS](art/cover.png)

[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=muhnschein_netvfs&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=muhnschein_netvfs)[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=muhnschein_netvfs&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=muhnschein_netvfs)[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=muhnschein_netvfs&metric=coverage)](https://sonarcloud.io/summary/new_code?id=muhnschein_netvfs)[![Lines of Code](https://sonarcloud.io/api/project_badges/measure?project=muhnschein_netvfs&metric=ncloc)](https://sonarcloud.io/summary/new_code?id=muhnschein_netvfs)

## Overview

netvfs adds SFTP, SMB, WebDAV and FTPS servers to Sailfish OS as a platform service:

- **Accounts.** SFTP, SMB, WebDAV and FTPS appear in *Settings → Accounts*, next to the
  stock account types. Passwords and keys stay in the system's credential
  store.
- **Backups.** The same accounts appear as targets in *Settings → Backup*.
  Backup, scheduled backup and restore work as they do for Nextcloud.
- **Files for apps.** Sandboxed apps such as
  [Lautta](https://github.com/muhnschein/lautta) browse the accounts'
  servers through a bridge, as far as you allow each app. They link nothing
  from netvfs, need no extra permission, and never see a secret.

The SFTP client is for OpenSSH servers; the SMB client speaks SMB 3.1.1 only
(Samba, Windows); the WebDAV client (Nextcloud, Apache and others) uses HTTPS
with TLS 1.3 only; the FTPS client needs explicit TLS 1.3 and MLSD (proftpd,
pure-ftpd and others, but not vsftpd). All are written in Rust.

## Where it sits

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/stack-dark.png">
  <img alt="netvfs between Settings, the Sailfish OS services, sandboxed apps such as Lautta, and SFTP, SMB, WebDAV and FTPS servers" src=".github/readme/stack-light.png" width="880">
</picture>

- An account is made and edited only in Settings. Apps hand off to Settings
  for that; the bridge never changes an account.
- Apps reach only servers set up as accounts. The bridge takes no server
  address, password or one-time code from an app.
- The first time an app asks, netvfs posts a notification. Tapping it opens
  Settings, where you choose per account what the app may do: full access,
  read and add, read only, add only, or not allowed. Every account starts at
  not allowed. *App access* in the pulley menu of an account's settings
  changes it later.
- An app's nearby-server list is a hint only: it leads to adding an account
  in Settings.
- The bridge serves one app over a socket in that app's own data folder,
  checks that the program on the other end is that app, and exits when idle.
  It reads and writes local files only through descriptors the app opened.
- A sandboxed app cannot mount drives, so the bridge also lists, mounts and
  unmounts memory cards and USB drives, as *Settings → Storage* does.

## Packages

| Package | For |
|---|---|
| `netvfs` | the accounts, the library, `netvfs-cli` |
| `netvfs-backup` | backups to SFTP, SMB, WebDAV and FTPS (comes with `netvfs`, can be removed) |
| `netvfs-bridge` | apps such as Lautta |
| `netvfs-devel` | building against the library (not on the phone; not attached to releases) |

Install `netvfs`, `netvfs-backup` and `netvfs-bridge` from the same build, in
one go.

## Limitations

- We never roll our own crypto: the cryptography comes from established Rust
  crates.
- Only modern crypto wherever possible: SSH only with Curve25519/hybrid PQC
  key exchange, AEAD ciphers; SMB 3.1.1 only; WebDAV and FTPS over TLS 1.3 only.
- No folder sync, no mounting servers as file systems.
- No one-time codes or two-factor sign-in for SFTP yet.
- Not for the Jolla Store: it installs system files and a setgid helper.

## Installing

Needs Sailfish OS 5.2 on an aarch64 phone, with developer mode on. Download
`netvfs`, `netvfs-backup` and `netvfs-bridge` from the
[latest release](https://github.com/muhnschein/netvfs/releases/latest) and
install them together:

```
$ devel-su pkcon install-local netvfs-[0-9]*.aarch64.rpm netvfs-backup-*.aarch64.rpm netvfs-bridge-*.aarch64.rpm
```

## Building

The device packages, built in the Sailfish OS SDK image (needs Docker):

```
$ git clone https://github.com/muhnschein/netvfs.git
$ cd netvfs
$ git submodule update --init --depth 1
$ export SDK_IMAGE=mirror.gcr.io/coderus/sailfishos-platform-sdk-aarch64:5.2.0.15
$ export TARGET=SailfishOS-5.2.0.15-aarch64
$ tools/ci/build-rpm.sh
```

Everything else runs on the host:

```
# Host dependencies on Ubuntu 24.04.
$ ./tools/ci/install-host-deps.sh
$ ./tools/ci/cargo-tool.sh cargo-nextest 0.9.148

# Rust checks, C++ unit tests, bridge tests, and interop tests against
# OpenSSH, Samba, Apache, nginx, Nextcloud and ProFTPD containers (those need Docker).
$ make check
```

## Attributions

* [russh](https://github.com/Eugeny/russh), for SSH in Rust.
* [sspi-rs](https://github.com/Devolutions/sspi-rs), for NTLM sign-in.
* [ring](https://github.com/briansmith/ring) and
  [RustCrypto](https://github.com/RustCrypto), for the cryptography.
* [rustls](https://github.com/rustls/rustls), for TLS, and
  [hyper](https://github.com/hyperium/hyper), for WebDAV's HTTP.
* Jolla's Nextcloud account, for showing how a backup account plugs into
  Sailfish OS. netvfs's backup plugin is adapted from it.
* [Inter](https://rsms.me/inter/), the typeface of the lettering on the cover
  and the account icons.

## License

Licensed LGPL-2.1-or-later, see the LICENSE file for details. The backup
plugin parts adapted from Jolla are BSD-3-Clause; each file says so. The lettering
on the cover and the account icons is Inter, SIL Open Font License 1.1.

Copyright © netvfs contributors.
