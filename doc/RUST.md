# Rust in netvfs

Rust parts:

- `netvfs-accounts` (package netvfs-bridge): setgid accounts helper. Requests `list`, `files <id>`, `attention <id> <state> [pin]`; `QDataStream` answer on stdout. Process with group `privileged` links libc, libgcc_s, libsqlite3 only: no Qt, GLib, libaccounts, GIO modules. All `unsafe` in `sandbox.rs` (descriptors, set-id, Landlock, seccomp).
- `netvfs-bridge` (package netvfs-bridge): only netvfs process a sandboxed consumer reaches. Everything a consumer sends decoded and checked in Rust: zbus p2p server with own inbound limits, peer check, argument validation, consent, locations, jobs. Reaches backends through `libnetvfs-bridge-ffi.so` (`src/bridge/ffi`, C ABI `netvfs_bridge_ffi.h`, one export), `dlopen`ed from `/usr/lib64/netvfs`. Binary links libc, libgcc_s, libm only. Protocol = `tests/bridge/contract`.
- `libnetvfs-rs.so` (package netvfs): Rust backends `sftp`, `smb` (own SMB 3.1.1 client), `webdav` (HTTP/1.1 over TLS 1.3 only), `ftps` (explicit TLS 1.3 only), `mem` (tests); mDNS decoder (`dns_decode`) for libnetvfs's discovery. C++ plugins (`src/backends/rs` shim) and libnetvfs (`Dns::decode`) `dlopen` it from `/usr/lib64/netvfs`; C ABI `src/backends/rs/netvfs_rs.h`: `nvr_get()` returns one table.

Rest is C++.

## Layout

| Path | What |
|---|---|
| `rust/Cargo.toml` | workspace: version, `rust-version`, lints, profiles |
| `rust/netvfs-accounts/` | helper: `db.rs` libaccounts database, `gvariant.rs`, `qvariant.rs`/`wire.rs` answer, `policy.rs`/`store.rs`/`serve.rs` requests, `dbus.rs` `AccountChanged`, `sandbox.rs` confinement, `bin/probe.rs` tests only |
| `rust/netvfs-bridge-proto/` | `org.netvfs.Bridge1`: names, method table, signals, served XML, error names, limits, client; `fake/` (feature `fake`) fake bridge and replayer, also lautta's test bridge (git dependency pinned by commit) |
| `rust/netvfs-vfs/` | shared by bridge and backends: backend types, async `Backend`/`ReadHandle`/`WriteHandle`, `CancelToken`, `Status`, `nvb_*` types of both C ABIs (`abi.rs`), `net.rs` name lookup (`.local`: system resolver and own mDNS question, `net/mdns.rs`, first address wins) and TCP connect all backends share (every address of a server, next one 250 ms after the last or at once when it failed, first connection wins: RFC 8305), `dns.rs` mDNS decoder (pure, fuzzed: `dns_message`); no `unsafe` |
| `rust/netvfs-bridge/src/ffi/` | C ABI client: `raw.rs` table, `loader.rs` `dlopen` (`NETVFS_BRIDGE_FFI` for tests), `conn.rs` handles, `callback.rs` trampolines, `marshal.rs`, `discovery.rs` |
| `rust/netvfs-bridge/src/server/` | socket front: listener, peer check, sessions, inbound limits (2 MiB, 2 fds), dispatch, `args.rs`/`paths.rs` validation, `encode.rs`, `flow.rs` outgoing budget |
| `rust/netvfs-bridge/src/core/` | task owning state: sessions, consent, quotas, discovery, connection states, drives, method handlers |
| `rust/netvfs-bridge/src/locations/`, `jobs/` | visible locations, pools and lanes, worker threads owning backend connections; listings, walks, folder checks (`check.rs`), searches, removals, transfers (`fdio.rs`: consumer's fds) |
| `rust/netvfs-bridge/src/accounts/`, `drives/` | helper as bridge runs it; memory cards and USB drives via UDisks2 (`classify.rs` pure, fuzzed) |
| `rust/netvfs-bridge/src/network/` | kind of network via Connman (`classify.rs` pure, `connman.rs` client) |
| `rust/netvfs-bridge/src/sys/` | libc calls: socket, peer creds, pidfd, fds, inotify, `flock` |
| `rust/netvfs-backend/` | `libnetvfs-rs.so`: `ffi/` table, `runtime.rs` tokio runtime and cancel cut, `erased.rs`, `providers.rs`, `mem/` (feature `testing`) |
| `rust/netvfs-sftp/` | `policy.rs` algorithms, `session.rs`, `auth.rs`, `keys.rs`, `wire.rs`/`proto.rs`/`client.rs` SFTP v3, `remote.rs`, `io.rs`, `backend.rs`; `authorized_keys.rs` duplicate check for C++ key install (pure, fuzzed: `authorized_keys`) |
| `rust/netvfs-smb/` | `transport`, `msg/` codecs, `negotiate`, `auth` (sspi), `crypto`, `conn`, `session`, `fs`, `files`, `rpc` (srvsvc), `names`, `status`, `profile`, `backend` |
| `rust/netvfs-tls/` | TLS client for TLS-based backends: rustls with ring, TLS 1.3 only, system CAs, SPKI pins (`tls-spki-sha256`) |
| `rust/netvfs-webdav/` | `http.rs` connection (hyper), `xml.rs` multistatus parser and `SEARCH` body, `paths.rs`, `status.rs`, `io.rs` transfers, `backend.rs`; `fake.rs` test server |
| `rust/netvfs-ftps/` | `ctrl.rs` control and data connections, `reply.rs`, `mlsx.rs` MLSD/MLST facts, `backend.rs`; `fake.rs` test server |
| `rust/netvfs-faults/` | tests only, never shipped: `lib.rs` TCP proxy that stalls, resets, half-closes or paces connections at byte counts; `matrix.rs` fault cases over any `Backend` (no mutants: runs only from backend crates' tests), `matrix/verdict.rs` what holds for every outcome; `Blackhole`: loopback address that never answers a connect |
| `src/bridge/rust/rust.pro`, `src/backends/rs/rs.pro` | qmake targets running cargo |
| `rust/fuzz/` | cargo-fuzz targets (nightly, outside workspace) |

## Dependencies

Why each is here; new one → line here.

- `libc`: syscalls. `rusqlite` (system libsqlite3, not bundled): helper's database.
- `zbus` 6 (`tokio`, `p2p`; bridge also `bus-impl`, protocol crate also `proxy`, its `fake` also `service`), `tokio`, `futures-lite` (in zbus's tree): bridge and protocol crate. zbus 6 has no tokio socket: bridge's own halves (`server/stream`, `sys/socket`), bytes and descriptors in one `recvmsg`/`sendmsg`.
- `serde`: protocol crate. `serde_json`, `sha2`: test-only features (`fake`, `testing`).
- `zeroize`: secrets.
- `socket2` (in tokio's tree): shares UDP port 5353 with other mDNS programs, which std and tokio cannot ask for.
- `russh` exactly 0.67.1 (default features off; `ring`, `kex-mlkem`, `key-ecdsa`, `key-rsa`, `key-encryption`, `cipher-aes-gcm`: what `policy.rs` offers and key files need): SSH transport; netvfs links no OpenSSL. Shares RustCrypto versions with `sspi`: `cargo deny` fails when one bump splits them. `data-encoding`, `pkcs8` (in russh's tree): key files; encrypted PKCS#8 PEM decoded here, parameters checked, same DER to russh's `decode_pkcs8`.
- `sspi` 0.24 (default features off): NTLMv2 in SPNEGO, incl. RC4 of NTLM key exchange. No Kerberos. `secrecy` (in its tree): its session key type.
- `rustls` 0.23 (default features off, `ring`, `std`; TLS 1.2 code not built), `tokio-rustls`, `rustls-webpki` (certificate checks, SPKI): TLS for WebDAV and FTPS. `rustls-native-certs`: system CA store (`/etc/pki`, `SSL_CERT_FILE`). No OpenSSL. `der` 0.8 (in russh's tree): SPKI of a certificate webpki refuses (X.509 v1, unknown critical extension), for its pin; name and expiry of an untrusted certificate, for trust prompt. `socket2` (tokio's own): TCP keep-alive of FTPS' control connection, which tokio cannot switch on.
- `hyper` 1 (`client`, `http1`), `hyper-util` (`tokio`), `http`, `http-body`, `http-body-util`, `bytes`, `httpdate`: WebDAV's HTTP/1.1; no HTTP/2, no redirects followed. `quick-xml` 0.43 (`async-tokio`): multistatus parser, reads answer as it arrives (no DTD, own caps).
- `aes`, `aes-gcm`, `cmac`, `hmac`, `sha2`, `getrandom`: SMB 3.1.1 crypto, only in `netvfs-smb`'s `crypto.rs` (fence: `tools/ci/check-crypto-fence.sh`). `md-5`, `rc4`: one test.

`rust/deny.toml`: second versions of `syn`, `getrandom`, each with reason; no advisory ignored. `icu_provider` banned: `idna_adapter` held at 1.1 (plain `cargo update` moves it to 1.2, about 20 ICU crates more), so update with `-p`.

## Toolchain

- Rust 1.95, edition 2024: rustc `sailfishos/rust` merges next. `rust-version` 1.95; `rust/rust-toolchain.toml` pins 1.95.0. Weekly `scheduled.yml` adds current stable's clippy.
- `tools/ci/check-lockfile.sh` (in `make check-rust`): lockfile cargo 1.95 reads, no crate needing newer Rust; plus `cargo +1.95.0 check --locked`. Update: `cd rust && cargo update -p <crate>` (resolver v3 prefers fitting `rust-version`).

## Cross build

No SDK target ships rustc 1.95: RPM job builds Rust with host cargo against SDK's compiler and sysroot; spec only installs binaries (so no OBS/Chum rebuild). Host needs `libc6-i386`. Target runs: `qemu-aarch64` 11.0.3, pinned by sha256. QEMU before 10.0.3 deadlocks some children of multi-threaded guests before `execve` (fork skips `fd_trans` lock): keep ≥ 10.0.3.

| Step | Script |
|---|---|
| Lift `/opt/cross`, host libs and target sysroot from pinned 5.2.0.15 SDK image; binutils names, linker wrapper, unversioned `libsqlite3.so` | `tools/ci/lift-sdk.sh <image> <target> <dir>` |
| `cargo build --release` for `aarch64-unknown-linux-gnu`: PIE, full RELRO, `-z now`, NX stack, cargo home mapped to `/cargo` (reproducible); `libnetvfs-rs.so` with `--profile rs-release` (no PIE) | `tools/ci/cross-build.sh <dir> rust/prebuilt` |
| Pinned `qemu-aarch64` (Ubuntu `qemu-user` .deb from Launchpad librarian, sha256 checked) into `<dir>` | `tools/ci/fetch-qemu.sh <dir>` |
| Workspace tests for target under `<dir>/qemu-aarch64` (confinement tests native only) | `tools/ci/cross-build.sh <dir> <out> test` |
| Cross-built helper answers `list`/`files` byte for byte as host build; bridge starts, loads its C ABI | `tools/ci/cross-smoke.sh` |
| NEEDED libs, GLIBC floor, PIE, RELRO, BIND_NOW, NX of packaged binaries; `libnetvfs-bridge-ffi.so` exports only `nvb_ffi_get`; `libnetvfs-rs.so` exports only `nvr_get`, links only libc, libgcc_s, libm, libpthread, libdl, ld.so | `tools/ci/check-linked-libs.sh`, `check-ffi-lib.sh`, `check-rs-lib.sh` (from `check-rpm.sh`, `make check-packaging`) |

`tools/ci/build-rpm.sh` cross-builds itself when `rust/prebuilt` is empty. Once SDK ships 1.95: drop cross job, spec runs cargo (`rust.pro` builds unless `NETVFS_RUST_PREBUILT`).

## Build

- `src/bridge/rust/rust.pro`: one `cargo build --release --locked` for bridge and helper, copied to build tree's `libexec/netvfs` (C++ tests run them there), installed to `/usr/libexec/netvfs`. qmake vars: `NETVFS_CARGO`, `NETVFS_RUST_TARGET`, `NETVFS_CARGO_FLAGS`, `NETVFS_RUST_PREBUILT` (RPM: `rust/prebuilt`).
- `src/backends/rs/rs.pro`: `cargo build --profile rs-release -p netvfs-backend --lib` → build tree's `lib/netvfs`, installed to `/usr/lib64/netvfs`.
- Profiles: binaries abort on panic; library must unwind so table function reports panic as Internal, and cargo sets `panic` per profile. Hence `rs-release` (release + unwind + fat LTO) and `rs-test` (dev + unwind, `--features testing`, for C++ tests).

## libnetvfs-rs.so rules

- No version handshake: library and plugins ship in one package.
- Shim and libnetvfs (`rsloader.cpp`, compiled into each) open it `RTLD_NOW | RTLD_LOCAL` on first use (`NETVFS_RS_LIB` for tests); missing → Internal "netvfs Rust backends not installed", `Dns::decode` false.
- Every result one `malloc`ed block freed (key material wiped) by table's `free`; `catch_unwind` around every function; nothing unwinds into C.
- One tokio runtime per process, workers `nvr-io-0`, `nvr-io-1`. Table functions `block_on` on caller's thread; callbacks run there before return.
- One call per connection at a time, any thread; overlap or call from own callback → Internal "The connection is busy: one call at a time, none from a callback".
- Busy `read_close`, `commit`, `abort` keep their handle, busy `conn_free` frees nothing. Holds only when freeing call is the refused one: one that runs first frees memory under the other. Caller's rule: freeing call never overlaps another call on its handle or connection.
- `cancel` from any thread trips `CancelToken`; call missing it dropped 1 s later (`GRACE`) → Canceled, so 2 s cancel bound holds. Teardown runs with token tripped; `reset_cancel` clears.
- Shim: C++ callback exceptions stay in C++ (Internal "A callback of the Rust backend failed"); capabilities fixed after `authenticate`.

## Lints

Workspace `rust/Cargo.toml`: clippy `all`, `pedantic` deny plus picked nursery and restriction lints, same list as Lautta (keep both in step); no panics or silent overflow in shipped code (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `string_slice`, …; tests exempt from the panic, `indexing_slicing`, `arithmetic_side_effects` and `print_*` lints only, via `rust/clippy.toml` and module `allow`); no `std::thread::sleep` outside a function that allows it (`disallowed_methods`); rustc `unsafe_code` (allowed only in helper's `sandbox`, bridge's `ffi` and `sys`, backend's `ffi`; netvfs-smb forbids), `missing_docs`, `unused_qualifications`, `trivial_casts`, `unsafe_op_in_unsafe_fn`; `undocumented_unsafe_blocks`, `unnecessary_safety_comment`: every `unsafe` block has `// SAFETY:`, nothing else has. `allow` at one function or file, never crate-wide. No `warnings = "deny"` in the table: breaks mutant and nightly fuzz builds; gate passes `-D warnings`.

## Tests

`make check-rust` (in `make check`): fmt, clippy, `cargo doc` (warnings denied), `cargo nextest` (profile `ci`, no retries), doc tests, lockfile, 1.95, crypto fence. Needs `./tools/ci/cargo-tool.sh cargo-nextest 0.9.148`.

- `make check-rust-ffi`: netvfs-bridge tests again with `NETVFS_BRIDGE_FFI`, `NETVFS_BRIDGE_FFI_FAKE`, `NETVFS_BACKEND_PATH`, `NETVFS_RS_LIB` into build tree, so `ffi`, `backend`, `server`, `process`, `contract`, `notifications`, `accounts`, `load` run instead of skipping. `SANITIZE=1`: preloads gcc ASan/UBSan.
- `rust/netvfs-bridge/tests/load.rs`: three `netvfs-bridge` processes (consumers) on `mem`, each at 8 jobs, 16 handles (backends with `ReadHandles`; FTPS has none), 64 requests: over a limit `TooManyConnections`, interactive `List` answers while downloads hold bulk lanes, bytes compared, no leftover, idle exit; `VmHWM` ≤ start RSS + `mem` store + SPEC budgets (not under a sanitizer). Asserts no timings. Weekly against SFTP, SMB, WebDAV, FTPS: `dbus-run-session -- tools/ci/bridge-load.sh <build>` (secrets in signond, accounts in `NETVFS_BRIDGE_LOAD_ACCOUNTS`).
- `rust/netvfs-bridge/tests/ffi.rs`: own harness (`init` needs main thread; 30 s hang fails). `check-rust-ffi` runs it per test under nextest, then all tests in one process (`cargo test --test ffi`): no test may leave a thread running into next one's heap measure.
- `rust/netvfs-backend/tests/ffi.rs`: table against `mem`, process per test.
- `tests/bridge/accounts`: helper answers byte for byte vs C++ reference helper (`referencehelper.cpp`), read back by `referencedecoder.cpp`; live libaccounts-qt sees attention write.
- `tests/bridge/contract` (`tst_contract`), `tests/bridge/process`, `tests/bridge/ffi`, `tests/backends/rs` (`tst_rsshim`, also `SANITIZE=1`), `tests/unit/sftp`: C++ side, `make check-unit`.
- Interop: `rust/netvfs-sftp/tests/openssh.rs` (OpenSSH 10.3p1, 9.6p1, 8.9p1; `NETVFS_SFTP_INTEROP_CONFIG` from `tests/interop/sftp/run.sh`), `rust/netvfs-smb/tests/samba.rs` (`NETVFS_INTEROP_SMB_*` from `tests/interop/smb/run.sh`, whose `tst_conformance` also covers a share with NAS Mac settings: `catia fruit streams_xattr`), `windows.rs` (CI job "SMB against Windows"), `rust/netvfs-webdav/tests/apache.rs` (Apache httpd mod_dav; `NETVFS_INTEROP_WEBDAV_*` from `tests/interop/webdav/run.sh`), `nextcloud.rs` (Nextcloud 33.0.12 and 35.0.4, oldest and newest supported; weekly job its `stable` tag: `DeepETags`, `Search`, app password, quota, read-only share; `NETVFS_INTEROP_NEXTCLOUD_*` from `tests/interop/nextcloud/run.sh`, which also runs `tst_conformance` on each; weekly `tests/interop/nextcloud/fpm.sh`: Apache `mod_proxy_fcgi` and php-fpm, `AllowOverride None`, server stores chunked upload empty, `netvfs-cli` round trip), `rust/netvfs-ftps/tests/server.rs` (proftpd 1.3.8 mod_tls; `NETVFS_INTEROP_FTPS_*` from `tests/interop/ftps/run.sh`). `tests/interop/nginx/run.sh`: nginx 1.24 with `dav_ext`, `netvfs-cli` round trip and `tst_conformance`, no Rust test. Same for `tests/interop/<suite>/run.sh`: `sftpgo` (SFTPGo 2.7 portable mode: SFTP, FTPS, WebDAV), `rclone` (1.71 `serve webdav`, `serve sftp`), `lighttpd` (1.4 `mod_webdav`), `ocis` (ownCloud oCIS 8.2, each upload held in processing 1 s), `pureftpd` (Pure-FTPd 1.0.50), `proftpd-sftp` (ProFTPD 1.3.8 `mod_sftp`), `sftp-chroot` (OpenSSH 9.6 `internal-sftp` in `ChrootDirectory`, as NAS systems set it up), `dropbear` (Dropbear 2022.83, OpenSSH `sftp-server`). `tests/interop/vsftpd/run.sh`: vsftpd 3.0.5 has no `MLSD`; `netvfs-cli` pins clear `Unsupported` refusal, nothing written. Without settings: pass at once, say skipped. `tests/interop/run.sh`: at most two suites per core at once (`NETVFS_INTEROP_JOBS`), longest first, so quick ones connect after the image builds; log lines carry the time. `NETVFS_INTEROP_SKIP="name ..."`: it skips those suites, says so; PR sanitizer job skips `nextcloud` (about 13 min, PHP per request; WebDAV paths stay covered by Apache and nginx under ASan), weekly CI run keeps it.
- Soak: `netvfs-soak` (netvfs-bridge bin, feature `test-bins`): own bridge, browse, upload, download, ranges, copy across, cancels, clients leaving mid-download; samples RSS, fds, threads per minute and at idle points (`samples.tsv`, `summary.txt`). `rust/netvfs-bridge/tests/soak.rs`: fake backend, rounds mode. `tests/soak/run.sh BUILD MINUTES OUT`: four interop servers, secrets in signond on private session bus (`netvfs-soak-secret`), accounts via `netvfs-accounts-fake` (`credentials` record); weekly `scheduled.yml` job, 120 min. Phone: CI artifact `netvfs-soak-aarch64`, harness `netvfs_soak`.
- Mutants: `tools/ci/rust-mutants.sh diff <base> [<ffi-libs dir> [<k>/<n>]]` (PR CI, 25 mutants per shard, 12 shards at most: `shards <base> 25 12`; starts interop servers itself), `crate <package>` (`mutants.yml`: every crate on 1st of each month, 12 shards each, 6 jobs at once so PR CI keeps runners; by hand for a new crate; crate list from `packages <package | all>`), `interop <package> <base|all> <k>/<n> <command>` (mutant vs custom command). CI runs both under `tools/ci/memory-cap.sh 12G` (systemd scope, no swap): mutant whose test loops while allocating gets its test killed and counts as caught; without cap it takes runner down, shard lost. Exclusions with proof: `rust/.cargo/mutants.toml`. Curated lists: `tests/mutations/*.json`.
- Fuzz: `rust/fuzz`, `./tools/ci/rust-fuzz.sh <seconds> [<k>/<n>] [<ffi-libs dir>]` (nightly; PR CI: 3 parts, 60 s each; `fuzz.yml`: 15 min each Tuesday and Friday); after each run `cargo fuzz cmin` shrinks corpus; scheduled runs save corpora (Rust and C++ harnesses) in actions cache per part, every run restores newest (cache dropped after 7 days unused, hence twice weekly); finds stay as seeds in `rust/fuzz/seeds/<target>`. `live_bridge`: call sequences (handles, jobs, odd fds, cancels, held requests, disconnects) against in-process bridge on `mem`; fails on panic, hang, more handles or jobs than limits (bridge counters, accepted calls), closing another session's handle, leftover op, fd or pipe end still held. Needs FFI libraries: script builds them into given dir when its part runs `live_bridge`; skipped without dir.
- Network faults: `netvfs-faults` proxy between backend and server. `matrix.rs`: each call (connect, sign in, list, read, write, rename) under stall plus cancel, reset, half-close, slow link; per protocol the error names are pinned, for every protocol later connections read what was written, renamed file exists once, cut upload never looks whole, nothing stray stays, dead connection ends its call with a name bridge drops connections for (`locations/worker.rs` `drops_connection`). Call alive 2 s after cancel = `(cut)` in its row: only `runtime.rs` cut ends it. WebDAV, FTPS: fake servers (`src/backend/tests/faults.rs`, in `make check-rust`); SFTP, SMB: `tests/faults.rs` against OpenSSH 10.3p1 and Samba `strict` (interop settings as above). Asserts results and bytes, never durations.
- Network faults through the bridge: `rust/netvfs-bridge/tests/faults.rs` (`tests/interop/bridge/run.sh`, in `make check-interop`; without `NETVFS_BRIDGE_FAULTS_ACCOUNTS` skipped). Real bridge and backends, one `netvfs-faults` proxy per test between bridge and server; servers, secrets and accounts table from `tests/soak/servers.sh` (shared with `tests/soak/run.sh`). `List`, `Download`, `Upload` under stall plus `Cancel`, reset of every connection, one reset, half-close, slow link: error names the consumer sees pinned per protocol, next call works, seed file unchanged, file left by a failed upload named in its row and never longer or other than what was sent, bridge idle-exits. One reset fails no `List` (`locations/worker.rs` `retrying`). FTPS tests run one at a time (file lock on the accounts table): proftpd refuses one of two `EPSV` sent at the same moment with 425.
- Weekly ASan: `tools/ci/rust-sanitize.sh <nightly> [<ffi-libs dir>]`. rustc's LLVM ASan runtime in test binary; `ffi-libs.sh <dir> --asan` builds C++ libs with clang of rustc's LLVM major (`install-clang.sh`), `-fsanitize=address` only, binaries `--export-dynamic`. Qt uninstrumented; LSan `tools/sanitizer/lsan.supp`.
- `make coverage`: `-C instrument-coverage`; helper writes counters only to `NETVFS_RUST_COVERAGE_DIR`; bridge writes on exit, so C++ tests let it idle-exit.
- `cargo deny`: CI "Rust supply chain", advisories weekly. CodeQL: `.github/codeql/` (Rust query `hard-coded-cryptographic-value` with planted-case test).

## Choices

- Hand-written FFI bindings from frozen headers, no bindgen (no libclang at build); tests pin LP64 sizes and offsets.
- Landlock, seccomp via raw syscalls: small, handles Landlock ABI 1–7, no crate in privileged process.
- Helper's D-Bus: minimal client (`Hello`, `RequestName`, `GetId`, one signal), not zbus (no async runtime in privileged process).
- Rust backends as one library behind thin C++ plugins: libnetvfs, C++ users and bridge's C ABI keep one backend interface.
