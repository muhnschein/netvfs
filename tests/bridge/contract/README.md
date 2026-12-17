# netvfs-bridge protocol contract

Shared with consumers: lautta tests against this crate's fake bridge, which replays these files, and reads `names/written.json` through `fake::replay::contract_dir()`.

- `org.netvfs.Bridge1.xml`: introspection data bridge serves. Copy in `rust/netvfs-bridge-proto/org.netvfs.Bridge1.xml`; crate's `tests/contract.rs` fails when copies, method table or signals differ; `tst_contract` when running bridge serves anything else or reply/signal signature differs.
- `*.json`: golden message sequences, replayed against `netvfs-bridge` by `tst_contract` (libdbus, C++) and `rust/netvfs-bridge/tests/contract.rs` (zbus), with in-memory FakeBackend behind one account `account:1` (provider `fake`, name `Fake 1`, host `fake.example`); and against fake bridge by protocol crate's `tests/contract.rs`.

## Sequence format

```json
{
  "description": "...",
  "consent": "unknown | denied | full | read-add | read | add",
  "files": { "path/in/the/fake/server": "content" },
  "steps": [
    { "call": "Stat", "sig": "saybs", "args": [...], "reply": [...] },
    { "call": "Stat", "sig": "saybs", "args": [...], "error": "org.netvfs.Error.NotFound" },
    { "signal": "ListDone", "args": [...] }
  ]
}
```

Steps in order, one connection. `call` waits for reply; `signal` waits for next signal of that name (others may arrive between).

Values: numbers for `y q u i x`; `true`/`false` for `b`; strings for `s`; `{"bytes": "text"}` (UTF-8) or `{"hex": "00ff"}` for `ay`; arrays for arrays and structs; objects for `a{sv}` (integers sent as `x`).

Matching: `"*"` anything; `"$name"` binds on first use, equal afterwards, substituted in later `args`; object matches keys it lists; array ending in `"..."` matches prefix.

## Written names

`names/written.json`: temporary names consumers write before renaming without replace. `tests/conformance` writes, renames, lists and removes each on every interop server; each consumer checks its own name functions against it (netvfs: `Transfer::partName` in the same test).
