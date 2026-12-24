// SPDX-License-Identifier: LGPL-2.1-or-later
//! Nearby-server discovery runs only while a session asked (`Discover(true)`); results go to askers as `NearbyChanged`, at most every 250 ms.
//! In the bridge [`FfiNearby`] runs the C++ `Discovery` on the Qt thread; tests use a fake.

use super::CoreLink;
use crate::ffi::{Discovery, Ffi, FoundServer};
use crate::server::SessionId;
use netvfs_bridge_proto::WireNearby;
use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

/// From a change to its `NearbyChanged`.
pub const NEARBY_DELAY: Duration = Duration::from_millis(250);

/// Starts and stops the discovery of nearby servers.
pub trait NearbySource {
    /// Starts (`true`) or stops it.
    fn set_running(&mut self, on: bool);
}

/// The server of an account the app may use.
#[derive(Clone, Copy, Debug)]
pub struct AccountServer<'a> {
    /// The account's backend.
    pub provider: &'a str,
    /// The account's server name or address.
    pub host: &'a str,
}

fn plain_host(host: &str) -> String {
    host.trim_matches(['[', ']']).trim_end_matches('.').to_lowercase()
}

/// Who discovers, what was found and when to tell them.
pub struct Nearby {
    source: Box<dyn NearbySource>,
    running: bool,
    discovering: BTreeSet<SessionId>,
    services: Vec<FoundServer>,
    resolved: HashMap<String, Vec<IpAddr>>,
    due: Option<Instant>,
}

impl std::fmt::Debug for Nearby {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nearby")
            .field("running", &self.running)
            .field("discovering", &self.discovering)
            .field("services", &self.services.len())
            .field("due", &self.due)
            .finish_non_exhaustive()
    }
}

impl Nearby {
    /// Nothing discovering yet.
    #[must_use]
    pub fn new(source: Box<dyn NearbySource>) -> Self {
        Self {
            source,
            running: false,
            discovering: BTreeSet::new(),
            services: Vec::new(),
            resolved: HashMap::new(),
            due: None,
        }
    }

    /// `Discover(on)` of `session` at `now`.
    pub fn set_discovering(&mut self, session: SessionId, on: bool, now: Instant) {
        if on {
            if !self.discovering.insert(session) {
                return;
            }
            if !self.running {
                self.running = true;
                self.source.set_running(true);
            }
            self.schedule(now);
        } else if self.discovering.remove(&session) && self.discovering.is_empty() && self.running {
            self.running = false;
            self.source.set_running(false);
            self.services.clear();
            self.resolved.clear();
            self.due = None;
        }
    }

    /// Whether the discovery runs.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.running
    }

    /// Whether `session` asked for the discovery.
    #[must_use]
    pub fn is_discovering(&self, session: SessionId) -> bool {
        self.discovering.contains(&session)
    }

    /// The discovery's current list (after a found, updated or lost service), at `now`.
    pub fn changed(&mut self, services: Vec<FoundServer>, now: Instant) {
        if self.running {
            self.services = services;
            self.schedule(now);
        }
    }

    /// The accounts the app may use changed, at `now`.
    pub fn accounts_changed(&mut self, now: Instant) {
        if self.running {
            self.schedule(now);
        }
    }

    /// The server names of `accounts` whose addresses decide whether a found server is one of them; each once per run.
    pub fn hosts_to_resolve(&mut self, accounts: &[AccountServer<'_>]) -> Vec<String> {
        let mut hosts = Vec::new();
        for account in accounts {
            let host = plain_host(account.host);
            if host.parse::<IpAddr>().is_err()
                && !self.resolved.contains_key(&host)
                && self
                    .services
                    .iter()
                    .any(|s| s.server.provider == account.provider && !self.is_account(s, *account))
            {
                self.resolved.insert(host.clone(), Vec::new());
                hosts.push(host);
            }
        }
        hosts
    }

    /// The addresses of a host from [`Self::hosts_to_resolve`], at `now`.
    pub fn host_resolved(&mut self, host: &str, addresses: Vec<IpAddr>, now: Instant) {
        if let Some(known) = self.resolved.get_mut(host) {
            *known = addresses;
            self.schedule(now);
        }
    }

    fn is_account(&self, found: &FoundServer, account: AccountServer<'_>) -> bool {
        let host = plain_host(account.host);
        found.server.provider == account.provider
            && (host == plain_host(&found.server.host)
                || host.parse().is_ok_and(|address| found.addresses.contains(&address))
                || self
                    .resolved
                    .get(&host)
                    .is_some_and(|all| all.iter().any(|a| found.addresses.contains(a))))
    }

    fn schedule(&mut self, now: Instant) {
        if self.due.is_none() {
            self.due = now.checked_add(NEARBY_DELAY);
        }
    }

    /// When the next report is due.
    #[must_use]
    pub const fn due(&self) -> Option<Instant> {
        self.due
    }

    /// The report is due: who gets it and the servers found, without those of `accounts`.
    pub fn report(&mut self, accounts: &[AccountServer<'_>]) -> (Vec<SessionId>, Vec<WireNearby>) {
        self.due = None;
        let new = self.services.iter().filter(|s| !accounts.iter().any(|a| self.is_account(s, *a)));
        (self.discovering.iter().copied().collect(), new.map(|s| s.server.clone()).collect())
    }
}

thread_local! {
    static DISCOVERIES: RefCell<HashMap<u64, Discovery>> = RefCell::new(HashMap::new());
}

/// The C++ discovery on the Qt thread, made on first start and freed when this goes.
#[derive(Debug)]
pub struct FfiNearby {
    ffi: Ffi,
    link: CoreLink,
    id: u64,
}

impl FfiNearby {
    /// Discovery through `ffi`, results to `link`.
    #[must_use]
    pub fn new(ffi: Ffi, link: CoreLink) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self { ffi, link, id: NEXT.fetch_add(1, Ordering::Relaxed) }
    }
}

impl NearbySource for FfiNearby {
    fn set_running(&mut self, on: bool) {
        let (ffi, link, id) = (self.ffi, self.link.clone(), self.id);
        if !self.ffi.post(move || set_running_on_qt_thread(ffi, id, link, on)) {
            crate::log::warning(format_args!("Cannot reach the discovery of nearby servers"));
        }
    }
}

impl Drop for FfiNearby {
    fn drop(&mut self) {
        let id = self.id;
        let _queued = self.ffi.post(move || {
            DISCOVERIES.with_borrow_mut(|d| d.remove(&id));
        });
    }
}

fn set_running_on_qt_thread(ffi: Ffi, id: u64, link: CoreLink, on: bool) {
    DISCOVERIES.with_borrow_mut(|discoveries| {
        let discovery = match discoveries.entry(id) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                if !on {
                    return;
                }
                let found = move |items| {
                    let _told = link.nearby(items);
                };
                match Discovery::new(ffi, found) {
                    Ok(discovery) => e.insert(discovery),
                    Err(status) => {
                        crate::log::warning(format_args!("Cannot discover nearby servers: {status}"));
                        return;
                    }
                }
            }
        };
        discovery.set_running(on);
    });
}

/// The discoveries alive on this thread (tests, on the Qt thread).
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn live_discoveries() -> usize {
    DISCOVERIES.with_borrow(HashMap::len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<bool>>>);

    impl NearbySource for Recorder {
        fn set_running(&mut self, on: bool) {
            self.0.lock().unwrap().push(on);
        }
    }

    fn nearby() -> (Nearby, Recorder) {
        let recorder = Recorder::default();
        (Nearby::new(Box::new(recorder.clone())), recorder)
    }

    fn server(name: &str) -> WireNearby {
        WireNearby { name: name.into(), provider: "smb".into(), host: "h".into(), port: 445 }
    }

    fn found(name: &str) -> FoundServer {
        FoundServer { server: server(name), addresses: Vec::new() }
    }

    fn nas() -> FoundServer {
        let server = WireNearby { host: "NAS.local.".into(), ..server("nas") };
        FoundServer { server, addresses: vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()] }
    }

    fn account<'a>(provider: &'a str, host: &'a str) -> AccountServer<'a> {
        AccountServer { provider, host }
    }

    #[test]
    fn a_server_of_an_account_is_left_out() {
        let (mut n, _rec) = nearby();
        let now = Instant::now();
        n.set_discovering(SessionId(1), true, now);
        n.changed(vec![nas(), found("other")], now);
        for host in ["nas.local", "Nas.Local.", "192.0.2.7", "[2001:DB8::7]", "2001:db8::7"] {
            assert_eq!(n.report(&[account("smb", host)]).1, [server("other")], "{host}");
        }
        for (provider, host) in [("sftp", "nas.local"), ("smb", "nas"), ("smb", "192.0.2.8"), ("smb", "")] {
            assert_eq!(n.report(&[account(provider, host)]).1.len(), 2, "{provider} {host}");
        }
        assert_eq!(n.report(&[]).1.len(), 2);
    }

    #[test]
    fn an_account_under_another_name_is_found_by_its_address() {
        let (mut n, _rec) = nearby();
        let now = Instant::now();
        n.set_discovering(SessionId(1), true, now);
        let accounts = [account("sftp", "nas.home"), account("smb", "192.0.2.7"), account("smb", "Nas.Home")];
        assert!(n.hosts_to_resolve(&accounts).is_empty());
        n.changed(vec![nas()], now);
        assert!(n.hosts_to_resolve(&[account("smb", "nas.local")]).is_empty());
        assert_eq!(n.report(&accounts[2..]).1.len(), 1);
        assert_eq!(n.hosts_to_resolve(&accounts), ["nas.home"]);
        assert!(n.hosts_to_resolve(&accounts).is_empty());
        n.host_resolved("never.asked", vec!["192.0.2.7".parse().unwrap()], now);
        assert_eq!(n.due(), None);
        n.host_resolved("nas.home", vec!["192.0.2.1".parse().unwrap(), "192.0.2.7".parse().unwrap()], now);
        assert_eq!(n.due(), now.checked_add(NEARBY_DELAY));
        assert!(n.report(&accounts[2..]).1.is_empty());
        assert_eq!(n.report(&accounts[..1]).1.len(), 1);
        assert_eq!(n.report(&[]).1.len(), 1);
    }

    #[test]
    fn servers_and_addresses_are_forgotten_when_the_last_session_stops() {
        let (mut n, _rec) = nearby();
        let now = Instant::now();
        let accounts = [account("smb", "nas.home")];
        n.set_discovering(SessionId(1), true, now);
        n.changed(vec![nas()], now);
        assert_eq!(n.hosts_to_resolve(&accounts), ["nas.home"]);
        n.set_discovering(SessionId(1), false, now);
        assert_eq!(n.due(), None);
        n.accounts_changed(now);
        n.changed(vec![nas()], now);
        assert_eq!(n.due(), None);
        n.set_discovering(SessionId(1), true, now);
        assert!(n.report(&[]).1.is_empty());
        n.changed(vec![nas()], now);
        assert_eq!(n.hosts_to_resolve(&accounts), ["nas.home"]);
        let _told = n.report(&[]);
        n.accounts_changed(now);
        assert_eq!(n.due(), now.checked_add(NEARBY_DELAY));
    }

    #[test]
    fn runs_while_a_session_discovers() {
        let (mut n, rec) = nearby();
        let now = Instant::now();
        let (a, b) = (SessionId(1), SessionId(2));
        assert!(!n.is_running() && n.due().is_none());
        n.set_discovering(a, false, now);
        assert!(rec.0.lock().unwrap().is_empty());
        n.set_discovering(a, true, now);
        assert!(n.is_running() && n.is_discovering(a) && !n.is_discovering(b));
        assert_eq!(n.due(), now.checked_add(NEARBY_DELAY));
        n.set_discovering(a, true, now);
        n.set_discovering(b, true, now);
        assert_eq!(*rec.0.lock().unwrap(), [true]);
        n.set_discovering(a, false, now);
        assert!(n.is_running());
        n.set_discovering(b, false, now);
        assert!(!n.is_running());
        n.set_discovering(b, false, now);
        assert_eq!(*rec.0.lock().unwrap(), [true, false]);
        n.set_discovering(b, true, now);
        assert_eq!(*rec.0.lock().unwrap(), [true, false, true]);
        assert!(format!("{n:?}").contains("running: true"));
    }

    #[test]
    fn reports_go_to_who_discovers_at_most_every_delay() {
        let (mut n, _rec) = nearby();
        let t0 = Instant::now();
        n.set_discovering(SessionId(3), true, t0);
        let (to, list) = n.report(&[]);
        assert_eq!((to, list.len()), (vec![SessionId(3)], 0));
        assert_eq!(n.due(), None);
        let t1 = t0.checked_add(Duration::from_millis(10)).unwrap();
        n.changed(vec![found("a")], t1);
        let t2 = t0.checked_add(Duration::from_millis(100)).unwrap();
        n.changed(vec![found("a"), found("b")], t2);
        assert_eq!(n.due(), t1.checked_add(NEARBY_DELAY));
        n.set_discovering(SessionId(4), true, t2);
        assert_eq!(n.due(), t1.checked_add(NEARBY_DELAY));
        let (to, list) = n.report(&[]);
        assert_eq!(to, [SessionId(3), SessionId(4)]);
        assert_eq!(list, [server("a"), server("b")]);
    }
}
