// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stdout)]

use netvfs_bridge::testutil::{TempDir, TestChild};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const SOAK: &str = env!("CARGO_BIN_EXE_netvfs-soak");
const BRIDGE: &str = env!("CARGO_BIN_EXE_netvfs-bridge");
const HELPER: &str = env!("CARGO_BIN_EXE_netvfs-accounts-fake");
const FFI_VARIABLES: [&str; 2] = ["NETVFS_BRIDGE_FFI", "NETVFS_BACKEND_PATH"];
const HANG: Duration = Duration::from_mins(5);
const TWO_FAKES: &str = "account\t1\tfake\tFake 1\tfake.example\t0\tuser\t/\t\n\
                         account\t2\tfake\tFake 2\tother.example\t0\tuser\t/\t\n";

fn have_ffi() -> bool {
    let missing = FFI_VARIABLES.iter().any(|v| std::env::var_os(v).is_none());
    if missing {
        println!("skipped: {} not set (make check-rust-ffi sets them)", FFI_VARIABLES.join(", "));
    }
    !missing
}

struct Run {
    code: Option<i32>,
    summary: String,
    samples: String,
    stderr: String,
}

fn soak(dir: &TempDir, accounts: &str, seed: &str, args: &[&str]) -> Run {
    soak_with(dir, Path::new(BRIDGE), accounts, seed, args)
}

fn soak_with(dir: &TempDir, bridge: &Path, accounts: &str, seed: &str, args: &[&str]) -> Run {
    let tmp = dir.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let out = dir.join("out");
    let mut command = Command::new(SOAK);
    command
        .arg("--bridge")
        .arg(bridge)
        .arg("--out")
        .arg(&out)
        .args(args)
        .env("HOME", dir.join("home"))
        .env("TMPDIR", &tmp)
        .env("NETVFS_ACCOUNTS_HELPER", HELPER)
        .env("NETVFS_FAKE_ACCOUNTS", dir.write("accounts", accounts))
        .env("NETVFS_FAKE_SEED", dir.write("seed", seed))
        .env("NETVFS_BRIDGE_IDLE_EXIT_MS", "500")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("stderr")).unwrap());
    let mut child = TestChild::spawn(&mut command).unwrap();
    let status = child.wait_timeout(HANG).expect("netvfs-soak ends");
    let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
    let run = Run {
        code: status.code(),
        summary: read(&out.join("summary.txt")),
        samples: read(&out.join("samples.tsv")),
        stderr: read(&dir.join("stderr")),
    };
    assert!(std::fs::read_dir(&tmp).unwrap().next().is_none(), "work folder left: {}", run.stderr);
    run
}

fn idle_rows(samples: &str) -> Vec<Vec<String>> {
    samples
        .lines()
        .skip(1)
        .map(|l| l.split('\t').map(str::to_owned).collect::<Vec<_>>())
        .filter(|f| f.get(2).map(String::as_str) == Some("idle"))
        .collect()
}

#[test]
fn a_short_soak_on_two_fake_locations_passes() {
    if !have_ffi() {
        return;
    }
    let dir = TempDir::new();
    let args = ["--rounds", "3", "--warm-up-rounds", "1", "--expect-locations", "2", "--no-rss-verdict"];
    let run = soak(&dir, TWO_FAKES, "credentials user -\n", &[&args[..], &["--quiet-seconds", "1"]].concat());
    assert_eq!(run.code, Some(0), "{}\n{}", run.summary, run.stderr);
    for line in [
        "verdict: pass",
        "rounds: 3",
        "locations: account:1 fake, account:2 fake",
        "moved: 110886912 bytes in 36 jobs, 12 cancels, 6 clients left mid-download",
        "rss_limit_mib_per_hour: not judged",
    ] {
        assert!(run.summary.lines().any(|l| l == line), "{line}\n{}", run.summary);
    }
    assert!(run.summary.lines().any(|l| l.starts_with("idle_exit: exit 0 after ")), "{}", run.summary);
    assert!(!run.summary.contains("failure:"), "{}", run.summary);
    let rows = idle_rows(&run.samples);
    let rounds: Vec<(&str, &str, &str)> =
        rows.iter().map(|r| (r[1].as_str(), r[3].as_str(), r[4].as_str())).collect();
    assert_eq!(rounds, [("0", "1", "1"), ("1", "0", "1"), ("2", "0", "1")]);
    assert!(rows.iter().all(|r| r[5].parse::<u64>().unwrap() > 0 && r[7].parse::<u64>().unwrap() > 0));
    let after_warm_up = format!("rss_kib_after_warm_up: first {} last {}", rows[1][5], rows[2][5]);
    assert!(run.summary.lines().any(|l| l == after_warm_up), "{after_warm_up}\n{}", run.summary);
    std::fs::read(dir.join("out/bridge.log")).unwrap();
}

#[test]
fn a_refused_sign_in_fails_the_soak() {
    if !have_ffi() {
        return;
    }
    let dir = TempDir::new();
    let args = ["--rounds", "2", "--warm-up-rounds", "1", "--quiet-seconds", "1", "--expect-locations", "2"];
    let run = soak(&dir, TWO_FAKES, "credentials someone-else -\n", &args);
    assert_eq!(run.code, Some(1), "{}\n{}", run.summary, run.stderr);
    assert!(run.summary.starts_with("verdict: fail\n"), "{}", run.summary);
    assert!(
        run.summary.lines().any(|l| l == "failure: Capabilities account:1: AuthFailed"),
        "{}",
        run.summary
    );
    assert!(run.summary.contains("idle_exit: not seen"), "{}", run.summary);
    assert_eq!(idle_rows(&run.samples), Vec::<Vec<String>>::new());
}

#[test]
fn more_locations_than_expected_fail_before_any_write() {
    if !have_ffi() {
        return;
    }
    let dir = TempDir::new();
    let args = ["--rounds", "2", "--warm-up-rounds", "1", "--quiet-seconds", "1", "--expect-locations", "1"];
    let run = soak(&dir, TWO_FAKES, "credentials user -\n", &args);
    assert_eq!(run.code, Some(1), "{}\n{}", run.summary, run.stderr);
    assert!(run.summary.lines().any(|l| l == "failure: 2 locations listed, 1 expected"), "{}", run.summary);
    assert!(run.summary.lines().any(|l| l == "locations: "), "{}", run.summary);
    assert!(
        run.summary.lines().any(|l| l == "moved: 0 bytes in 0 jobs, 0 cancels, 0 clients left mid-download"),
        "{}",
        run.summary
    );
}

#[test]
fn a_bridge_that_ends_with_an_error_instead_of_an_idle_exit_fails_the_soak() {
    if !have_ffi() {
        return;
    }
    let dir = TempDir::new();
    let wrapper = dir.write("bridge", format!("#!/bin/sh\n'{BRIDGE}' \"$@\"\nexit 3\n"));
    std::fs::set_permissions(&wrapper, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let args = [
        "--rounds",
        "2",
        "--warm-up-rounds",
        "1",
        "--quiet-seconds",
        "1",
        "--expect-locations",
        "2",
        "--no-rss-verdict",
    ];
    let run = soak_with(&dir, &wrapper, TWO_FAKES, "credentials user -\n", &args);
    assert_eq!(run.code, Some(1), "{}\n{}", run.summary, run.stderr);
    assert!(
        run.summary
            .lines()
            .any(|l| l == "failure: netvfs-bridge ended with exit status: 3 instead of an idle exit"),
        "{}",
        run.summary
    );
    assert!(run.summary.contains("idle_exit: not seen"), "{}", run.summary);
}

#[test]
fn usage_errors_exit_with_2() {
    for args in [&[][..], &["--bridge", BRIDGE], &["--bridge", BRIDGE, "--out", "/x", "--rounds", "1"]] {
        let out = Command::new(SOAK).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("netvfs-soak: usage: netvfs-soak --bridge PATH")
        );
    }
}
