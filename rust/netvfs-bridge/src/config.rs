// SPDX-License-Identifier: LGPL-2.1-or-later
//! Consumer registration, the environment the bridge reads, and derived paths.
//!
//! A consumer file `/usr/share/netvfs/consumers/<id>.conf`:
//!
//! ```ini
//! [Consumer]
//! Id=lautta
//! DisplayName=Lautta
//! Executable=/usr/bin/harbour-lautta
//! DataDir=.local/share/org.netvfs/lautta
//! Access=full
//! ```
//!
//! `Access` is the level the app asks for (`full`, `read-add`, `read`, `add`); missing or unknown: `read`. The user decides per account.
//!
//! is valid only when both readers accept it: the C++ reader (`ConsentStore::parseConsumerFile`, a strict line reader, not `QSettings`) and the systemd generator (`netvfs-bridge-generator.c`) that made the bridge's units. The bridge thus serves exactly the consumers the generator set up: same consumers folder checks (`NETVFS_CONSUMERS_DIR`), file inside it after resolving links, values within the generator's buffers, no control characters in `DisplayName`.

use crate::consent::Level;
use crate::status::Status;
use netvfs_bridge_proto::ErrorName;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The consumers folder of the package.
pub const CONSUMERS_DIR: &str = "/usr/share/netvfs/consumers";
/// The installed accounts helper.
pub const ACCOUNTS_HELPER: &str = "/usr/libexec/netvfs/netvfs-accounts";
/// The installed translation catalogues.
pub const TRANSLATIONS_DIR: &str = "/usr/share/translations";
/// Idle exit: 30 s after the last client left, no job runs and no access request is shown.
pub const IDLE_EXIT_MS: u64 = 30_000;

const MAX_ID: usize = 64;
const MAX_VALUE: usize = 1024;
const MAX_FILE_BYTES: u64 = 16 * 1024;
const GENERATOR_LINE: usize = 2047;
const MAX_CONSUMERS_DIR: usize = 2048;

const VARIABLES: [&str; 9] = [
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "NETVFS_CONSUMERS_DIR",
    "NETVFS_ACCOUNTS_HELPER",
    "NETVFS_BRIDGE_IDLE_EXIT_MS",
    "NETVFS_TRANSLATIONS",
    "QT_LOGGING_RULES",
];

/// A registered consumer (`NetVfs::ConsumerInfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerInfo {
    /// `[a-z0-9-]{1,64}`, the file name's stem.
    pub id: String,
    /// Non-empty, no control characters.
    pub display_name: String,
    /// Absolute, `[A-Za-z0-9._/+-]`, no empty, `.` or `..` component.
    pub executable: String,
    /// Relative to `$HOME`, same characters and components.
    pub data_dir: String,
    /// The level it asks for.
    pub access: Level,
}

/// `ConsumerInfo::isValidId`: `[a-z0-9-]{1,64}`.
#[must_use]
pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+')
}

fn has_clean_components(path: &str) -> bool {
    path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// `ConsumerInfo::isValidDataDir`.
#[must_use]
pub fn is_valid_data_dir(dir: &str) -> bool {
    !dir.is_empty()
        && dir.len() <= MAX_VALUE
        && !dir.starts_with('/')
        && dir.bytes().all(is_path_char)
        && has_clean_components(dir)
}

/// `ConsumerInfo::isValidExecutable`.
#[must_use]
pub fn is_valid_executable(executable: &str) -> bool {
    executable.len() <= MAX_VALUE
        && executable.bytes().all(is_path_char)
        && executable.strip_prefix('/').is_some_and(has_clean_components)
}

/// The environment, captured once (tests build their own).
#[derive(Clone, Debug, Default)]
pub struct Env {
    vars: BTreeMap<&'static str, OsString>,
}

impl Env {
    /// The process's values of the variables the bridge reads.
    #[must_use]
    pub fn from_process() -> Self {
        let vars = VARIABLES.iter().filter_map(|name| std::env::var_os(name).map(|v| (*name, v))).collect();
        Self { vars }
    }

    /// This environment with `name` set to `value`.
    #[must_use]
    pub fn with(mut self, name: &'static str, value: impl Into<OsString>) -> Self {
        self.vars.insert(name, value.into());
        self
    }

    fn get(&self, name: &str) -> Option<&OsStr> {
        self.vars.get(name).map(OsString::as_os_str)
    }

    fn non_empty(&self, name: &str) -> Option<&OsStr> {
        self.get(name).filter(|v| !v.is_empty())
    }

    /// `QDir::homePath()`: `$HOME`, or `/`.
    #[must_use]
    pub fn home(&self) -> PathBuf {
        PathBuf::from(self.non_empty("HOME").unwrap_or_else(|| OsStr::new("/")))
    }

    /// `QStandardPaths::GenericConfigLocation`: `$XDG_CONFIG_HOME` or `~/.config`.
    #[must_use]
    pub fn config_home(&self) -> PathBuf {
        self.non_empty("XDG_CONFIG_HOME").map_or_else(|| self.home().join(".config"), PathBuf::from)
    }

    /// `QStandardPaths::GenericDataLocation`: `$XDG_DATA_HOME` or `~/.local/share`.
    #[must_use]
    pub fn data_home(&self) -> PathBuf {
        self.non_empty("XDG_DATA_HOME").map_or_else(|| self.home().join(".local/share"), PathBuf::from)
    }

    /// `QStandardPaths::GenericCacheLocation`: `$XDG_CACHE_HOME` or `~/.cache`.
    #[must_use]
    pub fn cache_home(&self) -> PathBuf {
        self.non_empty("XDG_CACHE_HOME").map_or_else(|| self.home().join(".cache"), PathBuf::from)
    }

    /// The id of `consumer`'s shown access request: `~/.cache/netvfs/bridge/<id>/notification`.
    #[must_use]
    pub fn notification_file(&self, consumer: &str) -> PathBuf {
        self.cache_home().join("netvfs/bridge").join(consumer).join("notification")
    }

    /// The consent file: `~/.config/netvfs/bridge.conf`.
    #[must_use]
    pub fn consent_file(&self) -> PathBuf {
        self.config_home().join("netvfs/bridge.conf")
    }

    /// What `consumer` added at an add level: `~/.local/share/netvfs/bridge/<id>/added`.
    #[must_use]
    pub fn added_file(&self, consumer: &str) -> PathBuf {
        self.data_home().join("netvfs/bridge").join(consumer).join("added")
    }

    /// The accounts helper: `NETVFS_ACCOUNTS_HELPER` when set (tests; even empty, as `qEnvironmentVariableIsSet`), else the installed one.
    #[must_use]
    pub fn accounts_helper(&self) -> PathBuf {
        self.get("NETVFS_ACCOUNTS_HELPER").map_or_else(|| PathBuf::from(ACCOUNTS_HELPER), PathBuf::from)
    }

    /// The translation catalogues: `NETVFS_TRANSLATIONS` when set (tests), else the installed ones.
    #[must_use]
    pub fn translations_dir(&self) -> PathBuf {
        self.non_empty("NETVFS_TRANSLATIONS").map_or_else(|| PathBuf::from(TRANSLATIONS_DIR), PathBuf::from)
    }

    /// The consumers folder: `NETVFS_CONSUMERS_DIR` when the generator would take it (absolute, at most 2048 bytes, no control character, no `..` component), else the package's.
    #[must_use]
    pub fn consumers_dir(&self) -> PathBuf {
        match self.non_empty("NETVFS_CONSUMERS_DIR") {
            Some(dir) if is_acceptable_consumers_dir(dir.as_bytes()) => PathBuf::from(dir),
            _ => PathBuf::from(CONSUMERS_DIR),
        }
    }

    /// The idle exit: `NETVFS_BRIDGE_IDLE_EXIT_MS` when a positive `int` (`qEnvironmentVariableIntValue`, tests), else 30 s.
    #[must_use]
    pub fn idle_exit_ms(&self) -> u64 {
        self.get("NETVFS_BRIDGE_IDLE_EXIT_MS")
            .and_then(|v| qt_env_int(v.as_bytes()))
            .and_then(|ms| u64::try_from(ms).ok())
            .filter(|ms| *ms > 0)
            .unwrap_or(IDLE_EXIT_MS)
    }

    /// `QT_LOGGING_RULES`.
    #[must_use]
    pub fn logging_rules(&self) -> Option<String> {
        self.get("QT_LOGGING_RULES").map(|v| v.to_string_lossy().into_owned())
    }
}

fn is_acceptable_consumers_dir(dir: &[u8]) -> bool {
    dir.first() == Some(&b'/')
        && dir.len() <= MAX_CONSUMERS_DIR
        && !dir.iter().any(|b| *b < 0x20 || *b == 0x7f)
        && !dir.split(|b| *b == b'/').any(|part| part == b"..")
}

fn qt_env_int(value: &[u8]) -> Option<i32> {
    if value.len() > 13 {
        return None;
    }
    let text = value.trim_ascii();
    let (negative, text) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let (radix, digits) = if let Some(hex) = text.strip_prefix(b"0x").or_else(|| text.strip_prefix(b"0X")) {
        (16, hex)
    } else if text.len() > 1 && text.first() == Some(&b'0') {
        (8, text.get(1..).unwrap_or_default())
    } else {
        (10, text)
    };
    let magnitude = i64::from_str_radix(std::str::from_utf8(digits).ok()?, radix).ok()?;
    if digits.first().is_some_and(|b| !b.is_ascii_alphanumeric()) {
        return None;
    }
    i32::try_from(if negative { magnitude.checked_neg()? } else { magnitude }).ok()
}

fn invalid(path: &Path, why: &str) -> Status {
    Status::new(ErrorName::InvalidName, format!("Invalid consumer file {}: {why}", path.display()))
}

fn unreadable(path: &Path) -> Status {
    Status::new(ErrorName::NotFound, format!("Cannot read consumer file {}", path.display()))
}

/// `ConsentStore::loadConsumer`: loads and validates `<consumers>/<id>.conf`.
///
/// # Errors
/// `InvalidName` for a bad id or file, `NotFound` when unreadable.
pub fn load_consumer(env: &Env, id: &str) -> Result<ConsumerInfo, Status> {
    if !is_valid_id(id) {
        return Err(Status::new(ErrorName::InvalidName, "Invalid consumer id"));
    }
    let dir = env.consumers_dir();
    let path = dir.join(format!("{id}.conf"));
    let base = dir.canonicalize().map_err(|_e| unreadable(&path))?;
    let resolved = path.canonicalize().map_err(|_e| unreadable(&path))?;
    if resolved.parent().is_none_or(|parent| !parent.starts_with(&base)) {
        return Err(invalid(&path, "is not a file of the consumers folder"));
    }
    let size = std::fs::metadata(&resolved).map_err(|_e| unreadable(&path))?.len();
    if size > MAX_FILE_BYTES {
        return Err(invalid(&path, "too large"));
    }
    let content = std::fs::read(&resolved).map_err(|_e| unreadable(&path))?;
    let info = parse_consumer(&content, id).map_err(|why| invalid(&path, why))?;
    check_as_generator(&content, id).map_err(|why| invalid(&path, why))?;
    Ok(info)
}

/// Every valid consumer in the consumers folder, sorted by id; invalid files are skipped with a warning.
#[must_use]
pub fn consumers(env: &Env) -> Vec<ConsumerInfo> {
    let Ok(entries) = std::fs::read_dir(env.consumers_dir()) else { return Vec::new() };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension() == Some(OsStr::new("conf")))
        .filter(|p| p.file_name().is_some_and(|n| !n.as_bytes().starts_with(b".")))
        .collect();
    files.sort();
    files
        .iter()
        .filter_map(|path| {
            let stem = path.file_stem().and_then(OsStr::to_str).unwrap_or_default();
            let loaded = if is_valid_id(stem) {
                load_consumer(env, stem)
            } else {
                Err(invalid(path, "Id must match [a-z0-9-]+ and the file name"))
            };
            loaded.map_err(|e| crate::log::warning(format_args!("{}", e.message))).ok()
        })
        .collect()
}

fn parse_consumer(content: &[u8], stem: &str) -> Result<ConsumerInfo, &'static str> {
    let mut info = ConsumerInfo {
        id: String::new(),
        display_name: String::new(),
        executable: String::new(),
        data_dir: String::new(),
        access: Level::Read,
    };
    let mut in_group = false;
    for raw in content.split(|b| *b == b'\n') {
        let decoded = String::from_utf8_lossy(raw);
        let line = decoded.trim();
        if line.starts_with('[') {
            in_group = line == "[Consumer]";
            continue;
        }
        let Some((key, value)) = line.split_once('=').filter(|_| in_group) else {
            continue;
        };
        let slot = match key.trim() {
            "Access" => {
                info.access = Level::parse(value.trim()).unwrap_or(Level::Read);
                continue;
            }
            "Id" => &mut info.id,
            "DisplayName" => &mut info.display_name,
            "Executable" => &mut info.executable,
            "DataDir" => &mut info.data_dir,
            _ => continue,
        };
        value.trim().clone_into(slot);
    }
    if !is_valid_id(&info.id) || info.id != stem {
        return Err("Id must match [a-z0-9-]+ and the file name");
    }
    if info.display_name.is_empty() {
        return Err("DisplayName is empty");
    }
    if !is_valid_executable(&info.executable) {
        return Err("Executable must be an absolute path");
    }
    if !is_valid_data_dir(&info.data_dir) {
        return Err("DataDir must be relative to the home folder, without \"..\"");
    }
    Ok(info)
}

fn check_as_generator(content: &[u8], stem: &str) -> Result<(), &'static str> {
    let mut fields: [&[u8]; 4] = [b""; 4];
    let mut in_group = false;
    for chunk in fgets_lines(content) {
        let line = chunk.split(|b| *b == 0).next().unwrap_or_default();
        let s = trim_generator(line);
        if s.first() == Some(&b'[') {
            in_group = s == b"[Consumer]";
            continue;
        }
        let Some(eq) = s.iter().position(|b| *b == b'=').filter(|_| in_group) else { continue };
        let key = trim_generator(s.get(..eq).unwrap_or_default());
        let value = trim_generator(s.get(eq.saturating_add(1)..).unwrap_or_default());
        let (slot, limit) = match key {
            b"Id" => (0, MAX_ID),
            b"DisplayName" => (1, MAX_VALUE),
            b"Executable" => (2, MAX_VALUE),
            b"DataDir" => (3, MAX_VALUE),
            _ => continue,
        };
        if value.len() > limit {
            return Err("has a value that is too long");
        }
        if let Some(field) = fields.get_mut(slot) {
            *field = value;
        }
    }
    let [id, display_name, _, _] = fields;
    if id != stem.as_bytes() {
        return Err("Id must match [a-z0-9-]+ and the file name");
    }
    if display_name.is_empty() || display_name.iter().any(|b| *b < 0x20 || *b == 0x7f) {
        return Err("DisplayName is empty or has control characters");
    }
    Ok(())
}

fn fgets_lines(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = content;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let newline = rest.iter().position(|b| *b == b'\n').map_or(rest.len(), |p| p.saturating_add(1));
        let (line, tail) = rest.split_at(newline.min(GENERATOR_LINE));
        rest = tail;
        Some(line)
    })
}

fn trim_generator(s: &[u8]) -> &[u8] {
    let start = s.iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    let s = s.get(start..).unwrap_or_default();
    let end = s
        .len()
        .saturating_sub(s.iter().rev().take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')).count());
    s.get(..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const LAUTTA: &str = "[Consumer]\nId=lautta\nDisplayName=Lautta, the browser\n\
                          Executable=/usr/bin/harbour-lautta\nDataDir=.local/share/org.netvfs/lautta\n";

    fn consumer(id: &str, display: &str, executable: &str, data_dir: &str) -> String {
        format!("[Consumer]\nId={id}\nDisplayName={display}\nExecutable={executable}\nDataDir={data_dir}\n")
    }

    fn env_for(dir: &TempDir) -> Env {
        Env::default().with("NETVFS_CONSUMERS_DIR", dir.path())
    }

    #[test]
    fn consumers_case() {
        let dir = TempDir::new();
        dir.write("lautta.conf", LAUTTA);
        dir.write("dotdot.conf", consumer("dotdot", "X", "/usr/bin/x", ".local/../../etc"));
        dir.write("absolute.conf", consumer("absolute", "X", "/usr/bin/x", "/etc"));
        dir.write("mismatch.conf", consumer("other", "X", "/usr/bin/x", "a"));
        dir.write("relexe.conf", consumer("relexe", "X", "bin/x", "a"));
        dir.write("percent.conf", consumer("percent", "X", "/usr/bin/x", "a%h"));
        let env = env_for(&dir);
        let list = consumers(&env);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "lautta");
        assert_eq!(list[0].display_name, "Lautta, the browser");
        let info = load_consumer(&env, "lautta").unwrap();
        assert_eq!(info.data_dir, ".local/share/org.netvfs/lautta");
        assert_eq!(info.executable, "/usr/bin/harbour-lautta");
        load_consumer(&env, "dotdot").unwrap_err();
        assert_eq!(
            load_consumer(&env, "../x").unwrap_err(),
            Status::new(ErrorName::InvalidName, "Invalid consumer id")
        );
        assert!(!is_valid_id("Lautta"));
        assert!(!is_valid_data_dir("a//b"));
        assert!(is_valid_executable("/usr/bin/harbour-lautta"));
        assert!(!is_valid_executable("/usr/../bin/sh"));
        assert!(!is_valid_executable("/"));
        assert!(is_valid_executable("/a"));
    }

    #[test]
    fn readers_keep_to_their_group() {
        let other = format!("{LAUTTA}[Other]\nId=other\nDisplayName=Other\nExecutable=x\nDataDir=/x\n");
        let info = parse_consumer(other.as_bytes(), "lautta").unwrap();
        assert_eq!((info.id.as_str(), info.display_name.as_str()), ("lautta", "Lautta, the browser"));
        check_as_generator(other.as_bytes(), "lautta").unwrap();
        let commented = format!("#Id=x\n;DisplayName=\n=y\n{LAUTTA}# Id=x\n");
        assert_eq!(parse_consumer(commented.as_bytes(), "lautta").unwrap(), info);
        check_as_generator(commented.as_bytes(), "lautta").unwrap();
        assert_eq!(
            parse_consumer(LAUTTA.as_bytes(), "other").unwrap_err(),
            "Id must match [a-z0-9-]+ and the file name"
        );
        check_as_generator(LAUTTA.as_bytes(), "other").unwrap_err();
        for (key, long) in [("Executable", format!("/{}", "a".repeat(1024))), ("DataDir", "a".repeat(1025))] {
            let text = format!("{LAUTTA}{key}={long}\n");
            assert_eq!(
                check_as_generator(text.as_bytes(), "lautta"),
                Err("has a value that is too long"),
                "{key}"
            );
        }
    }

    #[test]
    fn listing_skips_other_files() {
        let dir = TempDir::new();
        dir.write("lautta.conf", LAUTTA);
        dir.write("lautta.bak", LAUTTA);
        std::fs::create_dir(dir.join("folder.conf")).unwrap();
        let ids: Vec<String> = consumers(&env_for(&dir)).into_iter().map(|c| c.id).collect();
        assert_eq!(ids, ["lautta"]);
        let padded = format!("{LAUTTA}{}", "#".repeat(16 * 1024 - LAUTTA.len() - 1)) + "\n";
        assert_eq!(padded.len(), 16 * 1024);
        dir.write("lautta.conf", &padded);
        load_consumer(&env_for(&dir), "lautta").unwrap();
        dir.write("lautta.conf", padded + "\n");
        assert_eq!(load_consumer(&env_for(&dir), "lautta").unwrap_err().name, ErrorName::InvalidName);
    }

    #[test]
    fn generator_consumers() {
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/bridge/generator/consumers")
            .canonicalize()
            .unwrap();
        let env = Env::default().with("NETVFS_CONSUMERS_DIR", &shipped);
        let ids: Vec<String> = consumers(&env).into_iter().map(|c| c.id).collect();
        assert_eq!(ids, ["lautta", "photos"]);
        assert_eq!(load_consumer(&env, "photos").unwrap().display_name, "Photo 100% Sync");
        for id in ["absolute", "escape", "mismatch", "newline", "specifier"] {
            assert_eq!(load_consumer(&env, id).unwrap_err().name, ErrorName::InvalidName, "{id}");
        }
    }

    #[test]
    fn shipped_consumers() {
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/bridge/data");
        let dir = TempDir::new();
        let copied = ["alcedo", "lautta"].map(|id| {
            let file = format!("{id}.conf");
            std::fs::copy(shipped.join(&file), dir.join(&file)).unwrap();
            load_consumer(&env_for(&dir), id).unwrap()
        });
        let consumer = |id: &str, display_name: &str, data_dir: &str| ConsumerInfo {
            id: id.into(),
            display_name: display_name.into(),
            executable: format!("/usr/bin/harbour-{id}"),
            data_dir: data_dir.into(),
            access: Level::Full,
        };
        assert_eq!(
            copied,
            [
                consumer("alcedo", "Alcedo", ".local/share/io.github.muhnschein/alcedo"),
                consumer("lautta", "Lautta", ".local/share/org.netvfs/lautta"),
            ]
        );
    }

    #[test]
    fn asked_levels() {
        let asked =
            |line: &str| parse_consumer(format!("{LAUTTA}{line}").as_bytes(), "lautta").unwrap().access;
        assert_eq!(asked(""), Level::Read);
        assert_eq!(asked("Access=full\n"), Level::Full);
        assert_eq!(asked("Access = read-add \n"), Level::ReadAdd);
        assert_eq!(asked("Access=read\n"), Level::Read);
        assert_eq!(asked("Access=add\n"), Level::Add);
        assert_eq!(asked("Access=add\nAccess=full\n"), Level::Full);
        assert_eq!(asked("Access=granted\n"), Level::Read);
        assert_eq!(asked("Access=Full\n"), Level::Read);
        assert_eq!(asked("[Other]\nAccess=full\n"), Level::Read);
        check_as_generator(format!("{LAUTTA}Access=full\n").as_bytes(), "lautta").unwrap();
    }

    #[test]
    fn messages() {
        let dir = TempDir::new();
        let env = env_for(&dir);
        let path = dir.join("x.conf");
        let invalid = |why: &str| {
            Status::new(ErrorName::InvalidName, format!("Invalid consumer file {}: {why}", path.display()))
        };
        assert_eq!(
            load_consumer(&env, "x").unwrap_err(),
            Status::new(ErrorName::NotFound, format!("Cannot read consumer file {}", path.display()))
        );
        for (content, why) in [
            (consumer("y", "X", "/x/y", "a"), "Id must match [a-z0-9-]+ and the file name"),
            (consumer("x", " ", "/x/y", "a"), "DisplayName is empty"),
            (consumer("x", "X", "/", "a"), "Executable must be an absolute path"),
            (consumer("x", "X", "/x/y", ""), "DataDir must be relative to the home folder, without \"..\""),
            (consumer("x", "A\u{7f}B", "/x/y", "a"), "DisplayName is empty or has control characters"),
            (consumer("x", &"d".repeat(1025), "/x/y", "a"), "has a value that is too long"),
            (format!("{}\n{}", consumer("x", "X", "/x/y", "a"), "#".repeat(16 * 1024)), "too large"),
        ] {
            dir.write("x.conf", &content);
            assert_eq!(load_consumer(&env, "x").unwrap_err(), invalid(why), "{content:?}");
        }
        dir.write("x.conf", consumer("x", &"d".repeat(1024), "/x/y", "a"));
        assert_eq!(load_consumer(&env, "x").unwrap().display_name.len(), 1024);
    }

    #[test]
    fn both_readers_must_accept() {
        let dir = TempDir::new();
        let env = env_for(&dir);
        let load = |content: &str| {
            dir.write("x.conf", content);
            load_consumer(&env, "x")
        };
        let ok = consumer("x", "X", "/x/y", "a");
        load(&ok).unwrap();
        load(&consumer("x", "X\u{b}", "/x/y", "a")).unwrap_err();
        load(&ok.replace("Id=x", "\u{a0}Id=x")).unwrap_err();
        assert_eq!(load(&consumer("x", "X\u{a0}", "/x/y", "a")).unwrap().display_name, "X");
        let crlf =
            format!("; c\r\n[Other]\r\nId=y\r\n{}\r\nKey=v\r\n=v\r\nnoequals\r\n", ok.replace('\n', "\r\n"));
        assert_eq!(load(&crlf).unwrap().id, "x");
        let split = format!("{ok}# {}Id=evil\n", "x".repeat(GENERATOR_LINE - 2));
        assert!(load(&split).unwrap_err().message.ends_with("Id must match [a-z0-9-]+ and the file name"));
        load(&format!("{ok}# {}Id=evil\n", "x".repeat(GENERATOR_LINE - 1))).unwrap();
        load(&ok.replace("Id=x", "Id=x\0z")).unwrap_err();
        load(&format!("{ok}DisplayName=\0\n")).unwrap_err();
        load(&consumer("x", "X", &format!("/{}", "a".repeat(1023)), "a")).unwrap();
        load(&consumer("x", "X", &format!("/{}", "a".repeat(1024)), "a")).unwrap_err();
    }

    #[test]
    fn folder_and_links() {
        let dir = TempDir::new();
        let outside = TempDir::new();
        outside.write("x.conf", consumer("x", "X", "/x/y", "a"));
        std::os::unix::fs::symlink(outside.join("x.conf"), dir.join("x.conf")).unwrap();
        let env = env_for(&dir);
        assert_eq!(
            load_consumer(&env, "x").unwrap_err().message.rsplit(": ").next(),
            Some("is not a file of the consumers folder")
        );
        dir.write("sub/y.conf", consumer("y", "Y", "/x/y", "a"));
        std::os::unix::fs::symlink("sub/y.conf", dir.join("y.conf")).unwrap();
        assert_eq!(load_consumer(&env, "y").unwrap().id, "y");
        std::os::unix::fs::symlink(".", dir.join("z.conf")).unwrap();
        load_consumer(&env, "z").unwrap_err();
        dir.write(".hidden.conf", "");
        dir.write("Upper.conf", consumer("Upper", "X", "/x/y", "a"));
        assert_eq!(consumers(&env).iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["y"]);
        let missing = Env::default().with("NETVFS_CONSUMERS_DIR", dir.join("missing"));
        assert_eq!(consumers(&missing).len(), 0);
        assert_eq!(load_consumer(&missing, "y").unwrap_err().name, ErrorName::NotFound);
    }

    #[test]
    fn consumers_dir_override() {
        let dir = |v: &str| Env::default().with("NETVFS_CONSUMERS_DIR", v).consumers_dir();
        assert_eq!(dir("/tmp/c"), Path::new("/tmp/c"));
        assert_eq!(dir(""), Path::new(CONSUMERS_DIR));
        assert_eq!(dir("relative"), Path::new(CONSUMERS_DIR));
        assert_eq!(dir("/tmp/../etc"), Path::new(CONSUMERS_DIR));
        assert_eq!(dir("/tmp/..x/a.."), Path::new("/tmp/..x/a.."));
        assert_eq!(dir("/tmp/\u{1}"), Path::new(CONSUMERS_DIR));
        assert_eq!(dir("/tmp/\u{7f}"), Path::new(CONSUMERS_DIR));
        assert_eq!(dir("/tmp/a b"), Path::new("/tmp/a b"));
        assert_eq!(dir("/tmp/\u{1f}"), Path::new(CONSUMERS_DIR));
        assert_eq!(dir(&format!("/{}", "a".repeat(2047))).as_os_str().len(), 2048);
        assert_eq!(dir(&format!("/{}", "a".repeat(2048))), Path::new(CONSUMERS_DIR));
        assert_eq!(Env::default().consumers_dir(), Path::new(CONSUMERS_DIR));
    }

    #[test]
    fn paths() {
        let env = Env::default().with("HOME", "/home/u");
        assert_eq!(env.consent_file(), Path::new("/home/u/.config/netvfs/bridge.conf"));
        let xdg = env.clone().with("XDG_CONFIG_HOME", "/c").with("XDG_DATA_HOME", "/d");
        assert_eq!(xdg.consent_file(), Path::new("/c/netvfs/bridge.conf"));
        assert_eq!(env.added_file("lautta"), Path::new("/home/u/.local/share/netvfs/bridge/lautta/added"));
        assert_eq!(xdg.added_file("p"), Path::new("/d/netvfs/bridge/p/added"));
        assert_eq!(
            env.notification_file("lautta"),
            Path::new("/home/u/.cache/netvfs/bridge/lautta/notification")
        );
        let cache = env.clone().with("XDG_CACHE_HOME", "/k");
        assert_eq!(cache.notification_file("p"), Path::new("/k/netvfs/bridge/p/notification"));
        assert_eq!(env.clone().with("XDG_CACHE_HOME", "").cache_home(), Path::new("/home/u/.cache"));
        let empty = Env::default().with("HOME", "").with("XDG_CONFIG_HOME", "");
        assert_eq!(empty.consent_file(), Path::new("/.config/netvfs/bridge.conf"));
        assert_eq!(env.accounts_helper(), Path::new(ACCOUNTS_HELPER));
        assert_eq!(env.clone().with("NETVFS_ACCOUNTS_HELPER", "/b/h").accounts_helper(), Path::new("/b/h"));
        assert_eq!(env.clone().with("NETVFS_ACCOUNTS_HELPER", "").accounts_helper(), Path::new(""));
        assert_eq!(env.translations_dir(), Path::new("/usr/share/translations"));
        assert_eq!(
            env.clone().with("NETVFS_TRANSLATIONS", "").translations_dir(),
            Path::new(TRANSLATIONS_DIR)
        );
        assert_eq!(env.clone().with("NETVFS_TRANSLATIONS", "/t").translations_dir(), Path::new("/t"));
        assert_eq!(env.logging_rules(), None);
        assert_eq!(env.with("QT_LOGGING_RULES", "a=b").logging_rules().as_deref(), Some("a=b"));
        let process = Env::from_process();
        assert_eq!(process.get("HOME"), std::env::var_os("HOME").as_deref());
        assert_eq!(process.get("PATH"), None);
    }

    #[test]
    fn idle_exit() {
        let idle = |v: &str| Env::default().with("NETVFS_BRIDGE_IDLE_EXIT_MS", v).idle_exit_ms();
        assert_eq!(Env::default().idle_exit_ms(), 30_000);
        assert_eq!(idle("500"), 500);
        assert_eq!(idle(" 500 "), 500);
        assert_eq!(idle("+500"), 500);
        assert_eq!(idle("0x1f4"), 500);
        assert_eq!(idle("0764"), 500);
        for bad in ["", "0", "-5", "abc", "5x", "08", "0x", "0x-5", "2147483648", "00000000000500"] {
            assert_eq!(idle(bad), 30_000, "{bad:?}");
        }
        assert_eq!(qt_env_int(b"-0x10"), Some(-16));
        assert_eq!(qt_env_int(b"0"), Some(0));
        assert_eq!(qt_env_int(b"   0000000500"), Some(320));
        assert_eq!(qt_env_int(b"    0000000500"), None);
        assert_eq!(qt_env_int(b"2147483647"), Some(i32::MAX));
        assert_eq!(qt_env_int(b"-2147483648"), Some(i32::MIN));
    }
}
