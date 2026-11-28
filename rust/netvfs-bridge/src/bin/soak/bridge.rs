// SPDX-License-Identifier: LGPL-2.1-or-later

use netvfs_bridge_proto::Connection;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub const CONSUMER: &str = "netvfs-soak";
const POLL: Duration = Duration::from_millis(20);

pub fn consumer_conf(executable: &Path) -> String {
    format!(
        "[Consumer]\nId={CONSUMER}\nDisplayName=netvfs soak\nExecutable={}\nDataDir=.local/share/{CONSUMER}\n\
         Access=full\n",
        executable.display()
    )
}

pub fn consent_conf() -> String {
    format!("[Consent]\n{CONSUMER}=full\n")
}

#[derive(Debug)]
pub struct Bridge {
    child: Child,
    pub socket: PathBuf,
    pub log: PathBuf,
}

impl Bridge {
    pub fn spawn(program: &Path, work: &Path) -> io::Result<Self> {
        let consumers = work.join("consumers");
        let config = work.join("config");
        std::fs::create_dir_all(&consumers)?;
        std::fs::create_dir_all(config.join("netvfs"))?;
        std::fs::write(consumers.join(format!("{CONSUMER}.conf")), consumer_conf(&std::env::current_exe()?))?;
        std::fs::write(config.join("netvfs/bridge.conf"), consent_conf())?;
        let socket = work.join("bridge.sock");
        let log = work.join("bridge.log");
        let child = Command::new(program)
            .arg("--listen")
            .arg(format!("unix:path={}", socket.display()))
            .arg(CONSUMER)
            .env("NETVFS_CONSUMERS_DIR", &consumers)
            .env("XDG_CONFIG_HOME", &config)
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_PID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log)?)
            .spawn()?;
        Ok(Self { child, socket, log })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn exited(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    pub async fn connect(&mut self, timeout: Duration) -> io::Result<Connection> {
        let end = Instant::now().checked_add(timeout).unwrap_or_else(Instant::now);
        loop {
            if let Some(status) = self.exited() {
                return Err(io::Error::other(format!(
                    "netvfs-bridge ended with {status} before it listened"
                )));
            }
            if let Ok(conn) = netvfs_bridge_proto::connect(&self.socket).await {
                return Ok(conn);
            }
            if Instant::now() >= end {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "netvfs-bridge did not listen"));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    pub async fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let end = Instant::now().checked_add(timeout).unwrap_or_else(Instant::now);
        loop {
            if let Some(status) = self.exited() {
                return Some(status);
            }
            if Instant::now() >= end {
                return None;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    pub fn log_tail(&self, lines: usize) -> String {
        let text =
            std::fs::read(&self.log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let all: Vec<&str> = text.lines().collect();
        all.get(all.len().saturating_sub(lines)..).unwrap_or_default().join("\n")
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        if self.exited().is_none() {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn configuration_files() {
        assert_eq!(
            consumer_conf(Path::new("/usr/bin/netvfs-soak")),
            "[Consumer]\nId=netvfs-soak\nDisplayName=netvfs soak\nExecutable=/usr/bin/netvfs-soak\n\
             DataDir=.local/share/netvfs-soak\nAccess=full\n"
        );
        assert_eq!(consent_conf(), "[Consent]\nnetvfs-soak=full\n");
    }

    fn work(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("netvfs-soak-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("fake-bridge.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test]
    async fn a_bridge_that_quits_before_listening() {
        let dir = work("quits");
        let program = script(&dir, "echo one >&2; echo two >&2; echo \"$1 $3\" >&2; exit 3");
        let mut quits = Bridge::spawn(&program, &dir).unwrap();
        let error = quits.connect(Duration::from_secs(30)).await.unwrap_err();
        assert!(error.to_string().contains("ended with exit status: 3 before it listened"), "{error}");
        assert_eq!(quits.wait_exit(Duration::from_secs(30)).await.unwrap().code(), Some(3));
        assert_eq!(quits.log_tail(2), "two\n--listen netvfs-soak");
        assert_eq!(quits.log_tail(9), "one\ntwo\n--listen netvfs-soak");
        assert_eq!(
            std::fs::read_to_string(dir.join("consumers/netvfs-soak.conf")).unwrap(),
            consumer_conf(&std::env::current_exe().unwrap())
        );
        assert_eq!(std::fs::read_to_string(dir.join("config/netvfs/bridge.conf")).unwrap(), consent_conf());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_bridge_that_never_listens_times_out_and_is_killed_on_drop() {
        let dir = work("hangs");
        let program = script(&dir, "echo \"$NETVFS_CONSUMERS_DIR|$XDG_CONFIG_HOME\" >&2; exec sleep 600");
        let mut hangs = Bridge::spawn(&program, &dir).unwrap();
        let end = Instant::now() + Duration::from_secs(30);
        while hangs.log_tail(1).is_empty() && Instant::now() < end {
            tokio::time::sleep(POLL).await;
        }
        assert_eq!(
            hangs.log_tail(1),
            format!("{}|{}", dir.join("consumers").display(), dir.join("config").display())
        );
        let error = hangs.connect(Duration::from_millis(300)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let pid = hangs.pid();
        drop(hangs);
        let state = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        assert!(state.is_empty() || state.contains("State:\tZ"), "{state}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
