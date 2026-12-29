// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines,
    clippy::assertions_on_result_states
)]

#[path = "../../netvfs-vfs/tests/wait/mod.rs"]
mod testwait;

use netvfs_bridge::accounts::{Attention, Value};
use netvfs_bridge::consent::{Choice, Consent, Level, NewAccounts};
const FULL: Choice = Choice::Allow(Level::Full);
use netvfs_bridge::core::MAINTENANCE_INTERVAL;
use netvfs_bridge::core::nearby::{self, NearbySource as _};
use netvfs_bridge::ffi::FoundServer;
use netvfs_bridge::handoff::HandoffArg;
use netvfs_bridge::server::ListenAddress;
use netvfs_bridge::testing::{
    self, ACCOUNT_LOC, FakeAccounts, FakeDrives, Fixture, Harness, Setup, Test, WAIT, block_on, error_name,
    wait_disconnected, wait_for, wait_signal,
};
use netvfs_bridge::testutil::TempDir;
use netvfs_bridge::{Deps, Services};
use netvfs_bridge_proto::Fd;
use netvfs_bridge_proto::limits::{
    MAX_CHECK_ETAG, MAX_CHECK_ITEMS, MAX_HANDLES, MAX_JOBS, MAX_LIST_BATCH, MAX_REQUESTS, POOL_PER_HOST,
};
use netvfs_bridge_proto::{
    Connection, ErrorName, Opts, OptsBuilder, Signal, SignalStream, WireCheckItem, WireCheckResult, value_str,
};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::AsFd as _;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

const TESTS: &[(&str, Test)] = &[
    ("hello_first", hello_first),
    ("hello_and_locations", hello_and_locations),
    ("consent_unknown_then_decided", consent_unknown_then_decided),
    ("nothing_allowed", nothing_allowed),
    ("new_account_asks_again", new_account_asks_again),
    (
        "an_account_switched_off_is_denied_and_a_deleted_one_is_gone",
        an_account_switched_off_is_denied_and_a_deleted_one_is_gone,
    ),
    ("a_failed_account_listing_keeps_the_last_accounts", a_failed_account_listing_keeps_the_last_accounts),
    (
        "no_account_is_called_gone_before_the_first_listing",
        no_account_is_called_gone_before_the_first_listing,
    ),
    (
        "an_account_switched_off_is_cut_off_although_the_first_listing_fails",
        an_account_switched_off_is_cut_off_although_the_first_listing_fails,
    ),
    (
        "a_listing_that_keeps_failing_does_not_keep_the_bridge_running",
        a_listing_that_keeps_failing_does_not_keep_the_bridge_running,
    ),
    ("revocation_mid_job", revocation_mid_job),
    ("narrowing_closes_widening_keeps", narrowing_closes_widening_keeps),
    ("read_level", read_level),
    ("read_add_level", read_add_level),
    ("add_level", add_level),
    (
        "failed_creates_leave_existing_items_to_their_owner",
        failed_creates_leave_existing_items_to_their_owner,
    ),
    ("creates_that_never_ran_change_no_ownership", creates_that_never_ran_change_no_ownership),
    ("creates_at_full_level_look_nothing_up", creates_at_full_level_look_nothing_up),
    ("list_streams_batches", list_streams_batches),
    (
        "a_folder_of_100000_entries_arrives_whole_in_list_batches",
        a_folder_of_100000_entries_arrives_whole_in_list_batches,
    ),
    ("zbus_send_ordering", zbus_send_ordering),
    ("cancel_job", cancel_job),
    ("disconnect_cancels_jobs", disconnect_cancels_jobs),
    ("idle_exit", idle_exit),
    (
        "no_idle_exit_happens_while_a_client_is_in_its_handshake",
        no_idle_exit_happens_while_a_client_is_in_its_handshake,
    ),
    ("a_refused_peer_does_not_keep_the_bridge_running", a_refused_peer_does_not_keep_the_bridge_running),
    ("metadata_and_namespace", metadata_and_namespace),
    ("path_validation", path_validation),
    ("handles", handles),
    ("handle_limit", handle_limit),
    ("request_limit", request_limit),
    ("job_limit", job_limit),
    ("upload_and_download_regular", upload_and_download_regular),
    ("only_a_known_version_is_replaced", only_a_known_version_is_replaced),
    ("a_replacement_cut_short_leaves_the_old_version", a_replacement_cut_short_leaves_the_old_version),
    (
        "replacing_a_known_version_needs_the_right_to_rewrite",
        replacing_a_known_version_needs_the_right_to_rewrite,
    ),
    ("transfer_through_pipes", transfer_through_pipes),
    ("fd_validation", fd_validation),
    ("walk_remove_tree_copy_across", walk_remove_tree_copy_across),
    ("walk_batch_limit", walk_batch_limit),
    (
        "reads_run_once_more_when_a_reused_connection_is_lost",
        reads_run_once_more_when_a_reused_connection_is_lost,
    ),
    (
        "writes_and_reads_already_answering_are_not_run_again",
        writes_and_reads_already_answering_are_not_run_again,
    ),
    ("account_identity_changed_sets_attention", account_identity_changed_sets_attention),
    ("account_keyboard_interactive_is_not_relayed", account_keyboard_interactive_is_not_relayed),
    ("peer_check_refuses", peer_check_refuses),
    ("discovery", discovery),
    ("a_nearby_server_of_an_account_is_left_out", a_nearby_server_of_an_account_is_left_out),
    ("handoff", handoff),
    ("storage_settings", storage_settings),
    ("drives", drives),
    ("network", network),
    ("check", check),
    ("check_limits_and_access", check_limits_and_access),
    ("search", search),
    ("locations_changed", locations_changed),
    ("connection_states", connection_states),
    ("connection_states_of_idle_connections", connection_states_of_idle_connections),
    ("maintenance_runs_only_while_connections_are_open", maintenance_runs_only_while_connections_are_open),
    (
        "heap_is_trimmed_once_each_time_the_last_connection_closes",
        heap_is_trimmed_once_each_time_the_last_connection_closes,
    ),
    ("ffi_nearby_lives_on_the_qt_thread", ffi_nearby_lives_on_the_qt_thread),
    ("cancel_copy_across", cancel_copy_across),
    ("cancel_pending_job", cancel_pending_job),
    ("pending_job_runs_once_another_account_is_idle", pending_job_runs_once_another_account_is_idle),
    ("idle_exit_after_a_tap", idle_exit_after_a_tap),
    ("debug_output", debug_output),
];

fn main() -> ExitCode {
    testing::run_main("netvfs-bridge-server-test", TESTS)
}

#[allow(clippy::unnecessary_wraps, reason = "compared with error_name")]
fn name(e: ErrorName) -> Option<String> {
    Some(e.dbus_name().to_owned())
}

fn no_opts() -> Opts {
    Opts::new()
}

fn hello_first(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.client().await;
        let early = c.proxy().get_consent().await;
        assert_eq!(error_name(&early), name(ErrorName::ProtocolError));
        assert_eq!(c.proxy().hello("t").await.unwrap(), env!("CARGO_PKG_VERSION"));
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        assert!(c.proxy().hello("t").await.is_ok());
        assert_eq!(f.prompt.state().shown, 0);
    });
}

fn hello_and_locations(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let locations = c.proxy().list_locations().await.unwrap();
        assert_eq!(locations.len(), 1);
        let l = &locations[0];
        assert_eq!((l.id.as_str(), l.provider.as_str(), l.name.as_str()), (ACCOUNT_LOC, "fake", "Fake 1"));
        let caps = c.proxy().capabilities(ACCOUNT_LOC).await.unwrap();
        assert!(caps.flags.iter().any(|f| f == "ReadHandles"), "{caps:?}");
        assert_eq!(error_name(&c.proxy().capabilities("account:9").await), name(ErrorName::NotFound));
        assert_eq!(f.prompt.state().shown, 0);
        let counters = f.probe().counters().await.unwrap();
        assert_eq!((counters.sessions, counters.requests, counters.pools), (1, 0, 1));
    });
}

const ACCESS_CONF: &str =
    "[OpenAccessRequest]\nService=a.b\nPath=/c\nInterface=a.b\nMethod=showPage\nArguments=s:system/access\n";

fn choices(new_accounts: NewAccounts, accounts: &[(i32, Choice)]) -> Consent {
    Consent { new_accounts: Some(new_accounts), accounts: accounts.iter().copied().collect() }
}

fn at(level: Level) -> Consent {
    Consent::all(Choice::Allow(level))
}

async fn access_of(c: &Connection, loc: &str) -> Option<String> {
    let locations = c.proxy().list_locations().await.unwrap();
    let info = &locations.iter().find(|l| l.id == loc)?.info;
    Some(String::try_from(info.get("access").expect("an access").try_clone().unwrap()).unwrap())
}

fn refusal<T: std::fmt::Debug>(result: Result<T, zbus::Error>) -> (Option<String>, String) {
    let name = error_name(&result);
    match result.map_err(netvfs_bridge_proto::BridgeError::from) {
        Err(netvfs_bridge_proto::BridgeError::Remote { detail, .. }) => (name, detail.unwrap_or_default()),
        other => panic!("not refused: {other:?}"),
    }
}

fn consent_unknown_then_decided(h: &Harness) {
    let setup =
        Setup { consent: Consent::unknown(), handoff_conf: Some(ACCESS_CONF.to_owned()), ..Setup::default() };
    let f = Fixture::start(h, setup);
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        assert_eq!(f.prompt.state().shown, 1);
        assert_eq!(f.prompt.state().display_name, "Test");
        assert_eq!(c.proxy().get_consent().await.unwrap(), "unknown");
        assert!(c.proxy().list_locations().await.unwrap().is_empty());
        let stat = c.proxy().stat(ACCOUNT_LOC, b"/x", true, "").await;
        assert_eq!(error_name(&stat), name(ErrorName::PermissionDenied));
        assert_eq!(error_name(&c.proxy().discover(true).await), name(ErrorName::PermissionDenied));
        c.proxy().hello("t").await.unwrap();
        c.proxy().hello("t").await.unwrap();
        assert_eq!(f.prompt.state().shown, 1, "an app start leaves the open request alone");
        c.proxy().request_consent().await.unwrap();
        assert_eq!(f.prompt.state().shown, 2);
        assert_eq!(f.launcher.calls(), []);
        f.tap_prompt();
        assert!(wait_for(WAIT, || !f.launcher.calls().is_empty()).await);
        let calls = f.launcher.calls();
        assert_eq!(
            (calls[0].method.as_str(), calls[0].arguments.as_slice()),
            ("showPage", &[HandoffArg::Str("system/access".to_owned())][..])
        );
        c.proxy().request_consent().await.unwrap();
        assert_eq!(f.prompt.state().shown, 3, "asked again until decided");
        f.set_consent(&choices(NewAccounts::Ask, &[(1, Choice::Allow(Level::ReadAdd))]));
        let changed = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::ConsentChanged(_))).await;
        assert!(matches!(changed, Some(Signal::ConsentChanged(ref v)) if v == "decided"), "{changed:?}");
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(access_of(&c, ACCOUNT_LOC).await.as_deref(), Some("read-add"));
        assert_eq!(f.prompt.state().withdrawn, 1);
        assert!(!f.prompt.state().visible);
        c.proxy().request_consent().await.unwrap();
        assert_eq!(f.prompt.state().shown, 3, "nothing waits for the user");
    });
}

fn nothing_allowed(h: &Harness) {
    let f = Fixture::new(h, Consent::all(Choice::Deny));
    block_on(async {
        let c = f.hello_client().await;
        assert_eq!(f.prompt.state().shown, 0);
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        assert!(c.proxy().list_locations().await.unwrap().is_empty());
        let list = c.proxy().list(ACCOUNT_LOC, b"", "", 0).await;
        assert_eq!(refusal(list), (name(ErrorName::PermissionDenied), "denied".to_owned()));
        assert_eq!(error_name(&c.proxy().stat("account:9", b"/", true, "").await), name(ErrorName::NotFound));
        c.proxy().discover(true).await.unwrap();
        c.proxy().request_consent().await.unwrap();
        assert_eq!(f.prompt.state().shown, 0);
    });
}

fn new_account_asks_again(h: &Harness) {
    let f = Fixture::new(h, choices(NewAccounts::Ask, &[(1, FULL)]));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        assert_eq!(f.prompt.state().shown, 0);
        f.accounts.state().accounts.push(FakeAccounts::fake_account(2));
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(f.prompt.state().shown, 1);
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        assert_eq!(access_of(&c, ACCOUNT_LOC).await.as_deref(), Some("full"));
        assert_eq!(access_of(&c, "account:2").await, None);
        let stat = c.proxy().stat("account:2", b"/", true, "").await;
        assert_eq!(refusal(stat), (name(ErrorName::PermissionDenied), "denied".to_owned()));
        f.set_consent(&choices(NewAccounts::Ask, &[(1, FULL), (2, Choice::Allow(Level::Read))]));
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(access_of(&c, "account:2").await.as_deref(), Some("read"));
        assert!(!f.prompt.state().visible);
        f.accounts.state().accounts.push(FakeAccounts::fake_account(3));
        f.accounts_changed();
        assert!(wait_for(WAIT, || f.prompt.state().visible).await);
        f.accounts.state().accounts.truncate(2);
        f.accounts_changed();
        assert!(wait_for(WAIT, || !f.prompt.state().visible).await);
    });
}

fn an_account_switched_off_is_denied_and_a_deleted_one_is_gone(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        {
            let mut state = f.accounts.state();
            state.accounts.clear();
            state.off = vec![1];
        }
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert!(c.proxy().list_locations().await.unwrap().is_empty());
        let off = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(refusal(off), (name(ErrorName::PermissionDenied), "denied".to_owned()));
        {
            let mut state = f.accounts.state();
            state.off.clear();
            state.accounts.push(FakeAccounts::fake_account(2));
        }
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(error_name(&c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await), name(ErrorName::NotFound));
    });
}

fn a_failed_account_listing_keeps_the_last_accounts(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        f.accounts.state().list_fails = true;
        f.accounts_changed();
        assert!(wait_for(WAIT, || f.accounts.state().failed_lists >= 1).await);
        assert!(c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await.is_ok());
        assert_eq!(c.proxy().list_locations().await.unwrap().len(), 1);
        {
            let mut state = f.accounts.state();
            state.accounts = vec![FakeAccounts::fake_account(2)];
            state.list_fails = false;
        }
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(error_name(&c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await), name(ErrorName::NotFound));
    });
}

fn no_account_is_called_gone_before_the_first_listing(h: &Harness) {
    let f = Fixture::start(h, Setup { hold_start: true, ..Setup::default() });
    f.accounts.state().list_fails = true;
    f.release_start();
    block_on(async {
        let c = f.hello_client().await;
        let unknown = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(refusal(unknown), (name(ErrorName::PermissionDenied), "denied".to_owned()));
        assert!(f.accounts.state().failed_lists >= 1);
        let mut signals = c.signals();
        f.accounts.state().list_fails = false;
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        assert!(c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await.is_ok());
    });
}

fn an_account_switched_off_is_cut_off_although_the_first_listing_fails(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await.unwrap();
        assert_eq!(h.fake.live_backends(), 1);
        {
            let mut state = f.accounts.state();
            state.accounts.clear();
            state.off = vec![1];
            state.list_fails = true;
        }
        f.accounts_changed();
        assert!(wait_for(WAIT, || f.accounts.state().failed_lists >= 1).await);
        f.accounts.state().list_fails = false;
        assert!(wait_for(WAIT, || h.fake.live_backends() == 0).await);
        let off = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(refusal(off), (name(ErrorName::PermissionDenied), "denied".to_owned()));
    });
}

fn a_listing_that_keeps_failing_does_not_keep_the_bridge_running(h: &Harness) {
    let setup = Setup { hold_start: true, idle_exit: Duration::from_millis(300), ..Setup::default() };
    let mut f = Fixture::start(h, setup);
    f.accounts.state().list_fails = true;
    f.release_start();
    block_on(async {
        assert_eq!(f.wait_exit(WAIT).await, Some(ExitCode::SUCCESS));
        assert!(f.accounts.state().failed_lists >= 1);
    });
}

async fn slow_download(f: &Fixture, c: &Connection) -> (u32, std::io::PipeReader) {
    f.harness.fake.add_file(b"/big", &vec![b'x'; 4 << 20]);
    f.harness.fake.set_chunk_delay_ms(50);
    let (reader, writer) = std::io::pipe().unwrap();
    let job = c.proxy().download(ACCOUNT_LOC, b"/big", Fd::from(writer.as_fd()), &no_opts()).await.unwrap();
    drop(writer);
    (job, reader)
}

fn revocation_mid_job(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let (_job, reader) = slow_download(&f, &c).await;
        let probe = f.probe();
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == 1).await.unwrap().jobs, 1);
        let started = Instant::now();
        f.set_consent(&Consent::all(Choice::Deny));
        assert!(wait_disconnected(&mut signals, Duration::from_secs(3)).await);
        let after =
            probe.wait_until(Duration::from_secs(3), |n| n.jobs == 0 && n.sessions == 0).await.unwrap();
        assert_eq!((after.jobs, after.sessions, after.pools), (0, 0, 0));
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
        drop(reader);
        let again = f.hello_client().await;
        assert!(again.proxy().list_locations().await.unwrap().is_empty());
        assert_eq!(again.proxy().get_consent().await.unwrap(), "decided");
    });
}

fn narrowing_closes_widening_keeps(h: &Harness) {
    let f = Fixture::new(h, at(Level::Read));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let (_job, reader) = slow_download(&f, &c).await;
        let probe = f.probe();
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == 1).await.unwrap().jobs, 1);
        f.set_consent(&at(Level::ReadAdd));
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(access_of(&c, ACCOUNT_LOC).await.as_deref(), Some("read-add"));
        assert_eq!(probe.counters().await.unwrap().jobs, 1, "widening keeps the work");
        f.set_consent(&at(Level::Add));
        assert!(wait_disconnected(&mut signals, Duration::from_secs(3)).await);
        let after =
            probe.wait_until(Duration::from_secs(3), |n| n.jobs == 0 && n.sessions == 0).await.unwrap();
        assert_eq!((after.jobs, after.sessions, after.pools), (0, 0, 1));
        drop(reader);
        let again = f.hello_client().await;
        assert_eq!(access_of(&again, ACCOUNT_LOC).await.as_deref(), Some("add"));
    });
}

async fn put(c: &Connection, signals: &mut SignalStream, path: &[u8], content: &[u8], opts: &Opts) -> String {
    put_at(c, signals, ACCOUNT_LOC, path, content, opts).await
}

async fn put_at(
    c: &Connection,
    signals: &mut SignalStream,
    loc: &str,
    path: &[u8],
    content: &[u8],
    opts: &Opts,
) -> String {
    let dir = TempDir::new();
    let local = temp_file(&dir, "put", content);
    let fd = File::open(&local).unwrap();
    match c.proxy().upload(loc, path, Fd::from(fd.as_fd()), opts).await {
        Ok(job) => finished(signals, job).await.0,
        Err(e) => error_name(&Err::<(), _>(e))
            .unwrap_or_default()
            .trim_start_matches("org.netvfs.Error.")
            .to_owned(),
    }
}

fn read_level(h: &Harness) {
    let f = Fixture::new(h, at(Level::Read));
    let fake = h.fake;
    fake.add_file(b"/docs/a.txt", b"hello");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let p = c.proxy();
        assert_eq!(access_of(&c, ACCOUNT_LOC).await.as_deref(), Some("read"));
        assert_eq!(p.stat(ACCOUNT_LOC, b"/docs/a.txt", true, "").await.unwrap().size, 5);
        p.capabilities(ACCOUNT_LOC).await.unwrap();
        p.space_info(ACCOUNT_LOC, b"/").await.unwrap();
        let refused = (name(ErrorName::PermissionDenied), "read".to_owned());
        assert_eq!(refusal(p.make_dir(ACCOUNT_LOC, b"/docs/new", true).await), refused);
        assert_eq!(refusal(p.rename(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/b", false).await), refused);
        assert_eq!(refusal(p.remove_file(ACCOUNT_LOC, b"/docs/a.txt").await), refused);
        assert_eq!(refusal(p.remove_file(ACCOUNT_LOC, b"/docs/none").await), refused);
        assert_eq!(refusal(p.remove_dir(ACCOUNT_LOC, b"/docs").await), refused);
        let mode = OptsBuilder::new().int("mode", 0o700).build();
        assert_eq!(refusal(p.set_attributes(ACCOUNT_LOC, b"/docs", &mode).await), refused);
        assert_eq!(refusal(p.make_symlink(ACCOUNT_LOC, b"t", b"/docs/l").await), refused);
        assert_eq!(
            refusal(p.server_copy(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/c", &no_opts()).await),
            refused
        );
        assert_eq!(refusal(p.remove_tree(ACCOUNT_LOC, b"/docs").await), refused);
        assert_eq!(put(&c, &mut signals, b"/docs/up", b"x", &no_opts()).await, "PermissionDenied");
        let dir = TempDir::new();
        let target = temp_file(&dir, "down", b"");
        let wr = OpenOptions::new().write(true).open(&target).unwrap();
        let job = p.download(ACCOUNT_LOC, b"/docs/a.txt", Fd::from(wr.as_fd()), &no_opts()).await.unwrap();
        drop(wr);
        assert_eq!(finished(&mut signals, job).await.0, "");
        assert_eq!(std::fs::read(&target).unwrap(), b"hello");
        assert!(fake.exists(b"/docs/a.txt") && !fake.exists(b"/docs/new") && !fake.exists(b"/docs/up"));
    });
}

fn read_add_level(h: &Harness) {
    let f = Fixture::new(h, at(Level::ReadAdd));
    let fake = h.fake;
    fake.add_file(b"/docs/a.txt", b"hello");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let p = c.proxy();
        let refused = (name(ErrorName::PermissionDenied), "read-add".to_owned());
        p.make_dir(ACCOUNT_LOC, b"/docs/new", true).await.unwrap();
        assert_eq!(refusal(p.remove_dir(ACCOUNT_LOC, b"/docs/new").await), refused, "folders are never own");
        assert_eq!(put(&c, &mut signals, b"/docs/.t.part", b"new", &no_opts()).await, "");
        assert_eq!(p.stat(ACCOUNT_LOC, b"/docs/.t.part", true, "").await.unwrap().size, 3);
        let mtime = OptsBuilder::new().int("mtimeMs", 5000).build();
        p.set_attributes(ACCOUNT_LOC, b"/docs/.t.part", &mtime).await.unwrap();
        let resume = OptsBuilder::new().str("disposition", "resume").int("offset", 3).build();
        assert_eq!(
            put(&c, &mut signals, b"/docs/.t.part", b"newmore", &resume).await,
            "PermissionDenied",
            "written"
        );
        assert_eq!(refusal(p.rename(ACCOUNT_LOC, b"/docs/.t.part", b"/docs/a.txt", true).await), refused);
        let taken = p.rename(ACCOUNT_LOC, b"/docs/.t.part", b"/docs/a.txt", false).await;
        assert_eq!(error_name(&taken), name(ErrorName::AlreadyExists));
        p.rename(ACCOUNT_LOC, b"/docs/.t.part", b"/docs/t.txt", false).await.unwrap();
        assert_eq!(fake.file_data(b"/docs/t.txt").as_deref(), Some(&b"new"[..]));
        assert_eq!(refusal(p.remove_file(ACCOUNT_LOC, b"/docs/t.txt").await), refused, "finished");
        assert_eq!(refusal(p.rename(ACCOUNT_LOC, b"/docs/t.txt", b"/docs/u", false).await), refused);
        assert_eq!(refusal(p.remove_file(ACCOUNT_LOC, b"/docs/a.txt").await), refused);
        fake.fail_op("lstat", ErrorName::PermissionDenied);
        assert_eq!(
            refusal(p.remove_file(ACCOUNT_LOC, b"/docs/a.txt").await),
            refused,
            "whatever the look found"
        );
        let missing = p.remove_file(ACCOUNT_LOC, b"/docs/.gone.part").await;
        assert_eq!(error_name(&missing), name(ErrorName::NotFound));
        assert_eq!(put(&c, &mut signals, b"/docs/a.txt", b"x", &no_opts()).await, "AlreadyExists");
        assert_eq!(
            refusal(p.remove_file(ACCOUNT_LOC, b"/docs/a.txt").await),
            refused,
            "not taken by a refusal"
        );
        let truncate = OptsBuilder::new().str("disposition", "truncate").build();
        assert_eq!(put(&c, &mut signals, b"/docs/a.txt", b"x", &truncate).await, "PermissionDenied");
        assert_eq!(fake.file_data(b"/docs/a.txt").as_deref(), Some(&b"hello"[..]));
        p.server_copy(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/a2.txt", &no_opts()).await.unwrap();
        p.remove_file(ACCOUNT_LOC, b"/docs/a2.txt").await.unwrap();
        let replace = OptsBuilder::new().bool("replace", true).build();
        assert_eq!(
            refusal(p.server_copy(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/t.txt", &replace).await),
            refused
        );
        assert_eq!(refusal(p.remove_tree(ACCOUNT_LOC, b"/docs/new").await), refused);
        assert_eq!(refusal(p.make_hardlink(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/h").await), refused);
        fake.fail_op("upload", ErrorName::ConnectionLost);
        assert_eq!(put(&c, &mut signals, b"/docs/.cut.part", b"abc", &no_opts()).await, "ConnectionLost");
        let added = std::fs::read_to_string(f.dir.join("added")).unwrap();
        assert!(added.contains(" P account:1 2f646f63732f2e6375742e70617274\n"), "{added}");
        if fake.exists(b"/docs/.cut.part") {
            p.remove_file(ACCOUNT_LOC, b"/docs/.cut.part").await.unwrap();
        } else {
            assert_eq!(
                error_name(&p.remove_file(ACCOUNT_LOC, b"/docs/.cut.part").await),
                name(ErrorName::NotFound)
            );
        }
        assert!(!std::fs::read_to_string(f.dir.join("added")).unwrap().contains("2e6375742e70617274"));
    });
}

async fn add_second_account(f: &Fixture, c: &Connection, signals: &mut SignalStream) {
    f.accounts.state().accounts.push(FakeAccounts::fake_account(2));
    f.accounts_changed();
    while c.proxy().list_locations().await.unwrap().len() < 2 {
        let changed = wait_signal(signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await;
        assert!(changed.is_some(), "account 2 never came");
    }
}

fn added_as(f: &Fixture, loc: &str, path: &[u8]) -> Option<String> {
    let hex = path.iter().fold(String::new(), |mut hex, b| {
        std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}")).unwrap();
        hex
    });
    let text = std::fs::read_to_string(f.dir.join("added")).unwrap_or_default();
    text.lines().find_map(|line| match line.split(' ').collect::<Vec<_>>()[..] {
        [_, state, l, p] if l == loc && p == hex => Some(state.to_owned()),
        _ => None,
    })
}

async fn left_alone(
    f: &Fixture,
    c: &Connection,
    signals: &mut SignalStream,
    (loc, path): (&str, &[u8]),
    level: Level,
    content: &[u8],
) {
    let what = String::from_utf8_lossy(path).into_owned();
    let refused = (name(ErrorName::PermissionDenied), level.as_str().to_owned());
    assert_eq!(added_as(f, loc, path), None, "{what} added");
    let truncate = OptsBuilder::new().str("disposition", "truncate").build();
    assert_eq!(
        put_at(c, signals, loc, path, b"taken", &truncate).await,
        "PermissionDenied",
        "{what} rewritten"
    );
    assert_eq!(refusal(c.proxy().remove_file(loc, path).await), refused, "{what} removed");
    let moved = [path, b".moved"].concat();
    assert_eq!(refusal(c.proxy().rename(loc, path, &moved, false).await), refused, "{what} renamed");
    if !level.reads() {
        assert_eq!(refusal(c.proxy().open_read(loc, path, "").await), refused, "{what} read");
    }
    assert_eq!(f.harness.fake.file_data(path).as_deref(), Some(content), "{what}");
}

fn failed_creates_leave_existing_items_to_their_owner(h: &Harness) {
    let f = Fixture::new(h, at(Level::Add));
    let fake = h.fake;
    for file in [&b"/in/a.txt"[..], b"/in/b.txt", b"/in/c.txt"] {
        fake.add_file(file, b"theirs");
    }
    fake.add_symlink(b"/in/l", b"/in/none");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let p = c.proxy();
        add_second_account(&f, &c, &mut signals).await;
        for error in [ErrorName::Canceled, ErrorName::Timeout, ErrorName::ConnectionLost] {
            fake.fail_op("upload", error);
            assert_eq!(put(&c, &mut signals, b"/in/a.txt", b"x", &no_opts()).await, error.as_str());
            left_alone(&f, &c, &mut signals, (ACCOUNT_LOC, b"/in/a.txt"), Level::Add, b"theirs").await;
        }
        fake.fail_op("upload", ErrorName::Canceled);
        assert_eq!(put(&c, &mut signals, b"/in/l", b"x", &no_opts()).await, "Canceled");
        assert_eq!(added_as(&f, ACCOUNT_LOC, b"/in/l"), None, "a link that points nowhere is there");
        assert_eq!(put(&c, &mut signals, b"/in/.s.part", b"s", &no_opts()).await, "");
        fake.fail_op("copy", ErrorName::Canceled);
        let copied = p.server_copy(ACCOUNT_LOC, b"/in/.s.part", b"/in/b.txt", &no_opts()).await;
        assert_eq!(error_name(&copied), name(ErrorName::Canceled));
        left_alone(&f, &c, &mut signals, (ACCOUNT_LOC, b"/in/b.txt"), Level::Add, b"theirs").await;
        fake.fail_op("copy", ErrorName::ConnectionLost);
        let copied = p.server_copy(ACCOUNT_LOC, b"/in/.s.part", b"/in/.b.part", &no_opts()).await;
        assert_eq!(error_name(&copied), name(ErrorName::ConnectionLost));
        assert_eq!(added_as(&f, ACCOUNT_LOC, b"/in/.b.part").as_deref(), Some("P"));
        fake.fail_op("upload", ErrorName::ConnectionLost);
        let job = p
            .copy_across(ACCOUNT_LOC, b"/in/.s.part", "account:2", b"/in/.c.part", &no_opts())
            .await
            .unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "ConnectionLost");
        assert_eq!(added_as(&f, "account:2", b"/in/.c.part").as_deref(), Some("P"));
        fake.fail_op("upload", ErrorName::ConnectionLost);
        let job =
            p.copy_across(ACCOUNT_LOC, b"/in/.s.part", "account:2", b"/in/c.txt", &no_opts()).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "ConnectionLost");
        left_alone(&f, &c, &mut signals, ("account:2", b"/in/c.txt"), Level::Add, b"theirs").await;
    });
}

fn creates_that_never_ran_change_no_ownership(h: &Harness) {
    let f = Fixture::new(h, at(Level::ReadAdd));
    let fake = h.fake;
    for file in [&b"/docs/a.txt"[..], b"/docs/b.txt", b"/docs/c.txt", b"/docs/q.txt"] {
        fake.add_file(file, b"theirs");
    }
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let p = c.proxy();
        add_second_account(&f, &c, &mut signals).await;
        fake.fail_op("connect", ErrorName::ConnectionLost);
        assert_eq!(put(&c, &mut signals, b"/docs/a.txt", b"x", &no_opts()).await, "ConnectionLost");
        fake.fail_op("connect", ErrorName::ConnectionLost);
        let copied = p.server_copy(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/b.txt", &no_opts()).await;
        assert_eq!(error_name(&copied), name(ErrorName::ConnectionLost));
        fake.fail_op("connect", ErrorName::ConnectionLost);
        let job = p
            .copy_across(ACCOUNT_LOC, b"/docs/a.txt", "account:2", b"/docs/c.txt", &no_opts())
            .await
            .unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "ConnectionLost");
        left_alone(&f, &c, &mut signals, (ACCOUNT_LOC, b"/docs/a.txt"), Level::ReadAdd, b"theirs").await;
        left_alone(&f, &c, &mut signals, (ACCOUNT_LOC, b"/docs/b.txt"), Level::ReadAdd, b"theirs").await;
        left_alone(&f, &c, &mut signals, ("account:2", b"/docs/c.txt"), Level::ReadAdd, b"theirs").await;

        let (_first, first) = slow_download(&f, &c).await;
        let (_second, second) = slow_download(&f, &c).await;
        let dir = TempDir::new();
        let local = File::open(temp_file(&dir, "q", b"x")).unwrap();
        let queued =
            p.upload(ACCOUNT_LOC, b"/docs/q.txt", Fd::from(local.as_fd()), &no_opts()).await.unwrap();
        p.cancel(queued).await.unwrap();
        drop((first, second));
        assert_eq!(finished(&mut signals, queued).await.0, "Canceled");
        left_alone(&f, &c, &mut signals, (ACCOUNT_LOC, b"/docs/q.txt"), Level::ReadAdd, b"theirs").await;
    });
}

fn creates_at_full_level_look_nothing_up(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let fake = h.fake;
    fake.add_file(b"/a.txt", b"a");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        assert_eq!(put(&c, &mut signals, b"/new.txt", b"x", &no_opts()).await, "");
        c.proxy().server_copy(ACCOUNT_LOC, b"/a.txt", b"/copy.txt", &no_opts()).await.unwrap();
        assert_eq!(fake.file_data(b"/copy.txt").as_deref(), Some(&b"a"[..]));
        assert_eq!((fake.log_count("lstat"), fake.log_count("stat")), (0, 0));
    });
}

fn add_level(h: &Harness) {
    let f = Fixture::new(h, at(Level::Add));
    let fake = h.fake;
    fake.add_file(b"/in/a.txt", b"hello");
    fake.add_file(b"/in/sub/b.txt", b"b");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let proxy = c.proxy();
        let refused = (name(ErrorName::PermissionDenied), "add".to_owned());
        let request = proxy.list(ACCOUNT_LOC, b"/in", "", 0).await.unwrap();
        let mut names = Vec::new();
        loop {
            match wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::ListBatch { .. } | Signal::ListDone { .. })
            })
            .await
            {
                Some(Signal::ListBatch { req, entries }) if req == request => {
                    names.extend(entries.into_iter().map(|entry| entry.name));
                }
                Some(Signal::ListDone { req, error, .. }) if req == request => {
                    assert_eq!(error, "");
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(names, [b"sub".to_vec()]);
        assert_eq!(proxy.stat(ACCOUNT_LOC, b"/in/sub", true, "").await.unwrap().name, b"sub");
        assert_eq!(refusal(proxy.stat(ACCOUNT_LOC, b"/in/a.txt", true, "").await), refused);
        assert_eq!(
            error_name(&proxy.stat(ACCOUNT_LOC, b"/in/none", true, "").await),
            name(ErrorName::NotFound)
        );
        assert_eq!(refusal(proxy.open_read(ACCOUNT_LOC, b"/in/a.txt", "").await), refused);
        assert_eq!(refusal(proxy.checksum(ACCOUNT_LOC, b"/in/a.txt", "md5").await), refused);
        assert_eq!(refusal(proxy.read_link(ACCOUNT_LOC, b"/in/a.txt").await), refused);
        assert_eq!(put(&c, &mut signals, b"/in/.n.part", b"mine", &no_opts()).await, "");
        let (handle, size) = proxy.open_read(ACCOUNT_LOC, b"/in/.n.part", "").await.unwrap();
        assert_eq!(size, 4);
        proxy.close(handle).await.unwrap();
        assert_eq!(proxy.stat(ACCOUNT_LOC, b"/in/.n.part", true, "").await.unwrap().size, 4);
        proxy.rename(ACCOUNT_LOC, b"/in/.n.part", b"/in/n.txt", false).await.unwrap();
        assert_eq!(refusal(proxy.stat(ACCOUNT_LOC, b"/in/n.txt", true, "").await), refused);
        assert_eq!(put(&c, &mut signals, b"/in/a.txt", b"x", &no_opts()).await, "AlreadyExists");
        proxy.make_dir(ACCOUNT_LOC, b"/in/sub/new", true).await.unwrap();
        let job = proxy.walk(ACCOUNT_LOC, b"/in", &no_opts()).await.unwrap();
        let mut paths = Vec::new();
        loop {
            match wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::WalkBatch { .. } | Signal::JobFinished { .. })
            })
            .await
            {
                Some(Signal::WalkBatch { job: id, entries }) if id == job => {
                    paths.extend(entries.into_iter().map(|item| item.path));
                }
                Some(Signal::JobFinished { job: id, error, .. }) if id == job => {
                    assert_eq!(error, "");
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        paths.sort();
        assert_eq!(paths, [b"/in/sub".to_vec(), b"/in/sub/new".to_vec()]);
        assert_eq!(fake.file_data(b"/in/n.txt").as_deref(), Some(&b"mine"[..]));
    });
}

fn list_streams_batches(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    for i in 0..1000 {
        f.harness.fake.add_file(format!("/many/f{i:04}").as_bytes(), b"x");
    }
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let request = c.proxy().list(ACCOUNT_LOC, b"/many", "bulk", 100).await.unwrap();
        let (mut total, mut batches) = (0, 0);
        loop {
            let s = wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::ListBatch { .. } | Signal::ListDone { .. })
            })
            .await
            .expect("ListDone");
            match s {
                Signal::ListBatch { req, entries } => {
                    assert_eq!(req, request);
                    assert!(!entries.is_empty() && entries.len() <= 100, "{}", entries.len());
                    total += entries.len();
                    batches += 1;
                }
                Signal::ListDone { req, error, .. } => {
                    assert_eq!((req, error.as_str()), (request, ""));
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(total, 1000);
        assert!(batches >= 10, "{batches}");
        let missing = c.proxy().list(ACCOUNT_LOC, b"/nope", "", 0).await.unwrap();
        assert!(missing > request);
        let done = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::ListDone { .. })).await;
        assert!(
            matches!(done, Some(Signal::ListDone { req, ref error, .. }) if req == missing && error == "NotFound")
        );
        let counters = f.probe().counters().await.unwrap();
        assert_eq!((counters.requests, counters.ops), (0, 0));
    });
}

fn a_folder_of_100000_entries_arrives_whole_in_list_batches(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    for i in 0..100_000 {
        f.harness.fake.add_file(format!("/wide/f{i:06}").as_bytes(), b"");
    }
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let request = c.proxy().list(ACCOUNT_LOC, b"/wide", "", 0).await.unwrap();
        let mut names = Vec::new();
        loop {
            let s = wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::ListBatch { req, .. } | Signal::ListDone { req, .. } if *req == request)
            })
            .await
            .expect("ListDone");
            match s {
                Signal::ListBatch { entries, .. } => {
                    assert_ne!(entries.len(), 0);
                    names.extend(entries.into_iter().map(|e| e.name));
                }
                Signal::ListDone { error, .. } => {
                    assert_eq!(error, "");
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        names.sort();
        let want: Vec<Vec<u8>> = (0..100_000).map(|i| format!("f{i:06}").into_bytes()).collect();
        assert_eq!(names.len(), want.len());
        assert!(names == want, "names differ");
        let counters = f.probe().counters().await.unwrap();
        assert_eq!((counters.requests, counters.ops), (0, 0));
    });
}

#[derive(Debug, PartialEq, Eq)]
enum Arrived {
    Reply(u32),
    Batch(u32),
    Done(u32),
}

async fn next_arrival(stream: &mut zbus::MessageStream, serial: std::num::NonZeroU32) -> Arrived {
    use futures_lite::StreamExt as _;
    loop {
        let message = tokio::time::timeout(WAIT, stream.next()).await.expect("a message").unwrap().unwrap();
        let header = message.header();
        match message.message_type() {
            zbus::message::Type::MethodReturn if header.reply_serial() == Some(serial) => {
                return Arrived::Reply(message.body().deserialize().unwrap());
            }
            zbus::message::Type::Error if header.reply_serial() == Some(serial) => {
                panic!("List failed: {message:?}");
            }
            zbus::message::Type::Signal => match header.member().map(zbus::names::MemberName::as_str) {
                Some("ListBatch") => {
                    let (req, _): (u32, Vec<netvfs_bridge_proto::WireEntry>) =
                        message.body().deserialize().unwrap();
                    return Arrived::Batch(req);
                }
                Some("ListDone") => {
                    let (req, _, _): (u32, String, String) = message.body().deserialize().unwrap();
                    return Arrived::Done(req);
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn zbus_send_ordering(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    for i in 0..3 {
        h.fake.add_file(format!("/o/f{i}").as_bytes(), b"x");
    }
    block_on(async {
        let c = f.hello_client().await;
        let z = c.zbus();
        let mut stream = zbus::MessageStream::from(z);
        for round in 0..1000 {
            let call = zbus::Message::method_call(netvfs_bridge_proto::OBJECT_PATH, "List")
                .interface(netvfs_bridge_proto::INTERFACE)
                .build(&(ACCOUNT_LOC, b"/o".to_vec(), "", 1_u32))
                .unwrap();
            let serial = call.primary_header().serial_num();
            z.send(&call).await.unwrap();
            let Arrived::Reply(req) = next_arrival(&mut stream, serial).await else {
                panic!("round {round}: a signal before the reply");
            };
            let mut got = Vec::new();
            loop {
                let arrived = next_arrival(&mut stream, serial).await;
                let done = arrived == Arrived::Done(req);
                got.push(arrived);
                if done {
                    break;
                }
            }
            let want = [Arrived::Batch(req), Arrived::Batch(req), Arrived::Batch(req), Arrived::Done(req)];
            assert_eq!(got, want, "round {round}");
        }
    });
}

fn cancel_job(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let (job, _reader) = slow_download(&f, &c).await;
        assert_eq!(error_name(&c.proxy().cancel(0).await), name(ErrorName::NotFound));
        assert_eq!(error_name(&c.proxy().cancel(job + 1).await), name(ErrorName::NotFound));
        c.proxy().cancel(job).await.unwrap();
        let finished = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::JobFinished { .. })).await;
        match finished {
            Some(Signal::JobFinished { job: id, error, .. }) => {
                assert_eq!((id, error.as_str()), (job, "Canceled"));
            }
            other => panic!("{other:?}"),
        }
        c.proxy().cancel(job).await.unwrap();
        let counters = f.probe().wait_until(WAIT, |n| n.jobs == 0 && n.ops == 0).await.unwrap();
        assert_eq!((counters.jobs, counters.ops), (0, 0));
    });
}

fn disconnect_cancels_jobs(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let (_job, _reader) = slow_download(&f, &c).await;
        let probe = f.probe();
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == 1).await.unwrap().jobs, 1);
        c.close().await;
        drop(c);
        let after =
            probe.wait_until(Duration::from_secs(3), |n| n.jobs == 0 && n.sessions == 0).await.unwrap();
        assert_eq!((after.jobs, after.sessions, after.requests), (0, 0, 0));
    });
}

async fn no_idle_exit_while_connected(window: Duration) {
    tokio::time::sleep(window).await;
}

fn idle_exit(h: &Harness) {
    let mut f = Fixture::with_idle_exit(h, Consent::all(FULL), Duration::from_millis(300));
    block_on(async {
        let c = f.hello_client().await;
        no_idle_exit_while_connected(Duration::from_millis(600)).await;
        assert!(f.probe().counters().await.is_some());
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        c.close().await;
        drop(c);
        let started = Instant::now();
        assert_eq!(f.wait_exit(Duration::from_secs(5)).await, Some(ExitCode::SUCCESS));
        assert!(started.elapsed() >= Duration::from_millis(250), "{:?}", started.elapsed());
        assert!(f.probe().counters().await.is_none());
        assert!(netvfs_bridge_proto::connect(&f.socket).await.is_err());
    });
}

fn no_idle_exit_happens_while_a_client_is_in_its_handshake(h: &Harness) {
    let mut f = Fixture::with_idle_exit(h, Consent::all(FULL), Duration::from_millis(300));
    block_on(async {
        let c = f.hello_client().await;
        let mut raw = tokio::net::UnixStream::connect(&f.socket).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut raw, b"\0").await.unwrap();
        let probe = f.probe();
        assert_eq!(probe.wait_until(WAIT, |n| n.connecting == 1).await.unwrap().connecting, 1);
        c.close().await;
        drop(c);
        assert_eq!(probe.wait_until(WAIT, |n| n.sessions == 0).await.unwrap().sessions, 0);
        assert_eq!(f.wait_exit(Duration::from_secs(1)).await, None, "exited during the handshake");
        drop(raw);
        assert_eq!(f.wait_exit(Duration::from_secs(5)).await, Some(ExitCode::SUCCESS));
    });
}

fn a_refused_peer_does_not_keep_the_bridge_running(h: &Harness) {
    let setup = Setup {
        executable: Some("/bin/sh".to_owned()),
        idle_exit: Duration::ZERO,
        hold_start: true,
        ..Setup::default()
    };
    let mut f = Fixture::start(h, setup);
    block_on(async {
        assert!(netvfs_bridge_proto::connect(&f.socket).await.is_err(), "refused");
        f.release_start();
        assert_eq!(f.wait_exit(Duration::from_secs(5)).await, Some(ExitCode::SUCCESS));
    });
}

async fn finished(
    signals: &mut SignalStream,
    job: u32,
) -> (String, String, std::collections::HashMap<String, zbus::wire::OwnedVariant>) {
    match wait_signal(signals, WAIT, |s| matches!(s, Signal::JobFinished { job: j, .. } if *j == job)).await {
        Some(Signal::JobFinished { error, message, extra, .. }) => (error, message, extra),
        other => panic!("{other:?}"),
    }
}

fn count(extra: &std::collections::HashMap<String, zbus::wire::OwnedVariant>, key: &str) -> i64 {
    i64::try_from(&extra[key]).unwrap()
}

fn metadata_and_namespace(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let fake = h.fake;
    fake.add_file(b"/docs/a.txt", b"hello");
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        let entry = p.stat(ACCOUNT_LOC, b"/docs/a.txt", true, "").await.unwrap();
        assert_eq!((entry.name.as_slice(), entry.size), (&b"a.txt"[..], 5));
        assert_eq!(error_name(&p.stat(ACCOUNT_LOC, b"/docs/zz", true, "").await), name(ErrorName::NotFound));
        p.make_dir(ACCOUNT_LOC, b"/docs/new", true).await.unwrap();
        assert!(fake.exists(b"/docs/new"));
        assert_eq!(
            error_name(&p.make_dir(ACCOUNT_LOC, b"/docs/new", true).await),
            name(ErrorName::AlreadyExists)
        );
        p.make_dir(ACCOUNT_LOC, b"/docs/new", false).await.unwrap();
        fake.add_file(b"/docs/b.txt", b"b");
        let no_replace = p.rename(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/b.txt", false).await;
        assert_eq!(error_name(&no_replace), name(ErrorName::AlreadyExists));
        p.rename(ACCOUNT_LOC, b"/docs/a.txt", b"/docs/b.txt", true).await.unwrap();
        assert_eq!(fake.file_data(b"/docs/b.txt").as_deref(), Some(&b"hello"[..]));
        p.remove_file(ACCOUNT_LOC, b"/docs/b.txt").await.unwrap();
        assert!(!fake.exists(b"/docs/b.txt"));
        p.remove_dir(ACCOUNT_LOC, b"/docs/new").await.unwrap();
        assert!(!fake.exists(b"/docs/new"));
        p.set_attributes(ACCOUNT_LOC, b"/docs", &OptsBuilder::new().int("mode", 0o700).build())
            .await
            .unwrap();
        assert_eq!(fake.node_mode(b"/docs"), Some(0o700));
        let calls = fake.log_count("");
        p.set_attributes(ACCOUNT_LOC, b"/docs/none", &no_opts()).await.unwrap();
        assert_eq!(fake.log_count(""), calls);
        p.make_symlink(ACCOUNT_LOC, b"../t", b"/docs/l").await.unwrap();
        assert_eq!(p.read_link(ACCOUNT_LOC, b"/docs/l").await.unwrap(), b"../t");
        let (free, total, used) = p.space_info(ACCOUNT_LOC, b"/").await.unwrap();
        assert_eq!((free, total), (1 << 40, 1 << 41));
        assert!(used >= -1);
        fake.add_file(b"/docs/c", b"abc");
        p.server_copy(ACCOUNT_LOC, b"/docs/c", b"/docs/d", &no_opts()).await.unwrap();
        assert_eq!(fake.file_data(b"/docs/d").as_deref(), Some(&b"abc"[..]));
        let replace = OptsBuilder::new().bool("replace", false).build();
        assert_eq!(
            error_name(&p.server_copy(ACCOUNT_LOC, b"/docs/c", b"/docs/d", &replace).await),
            name(ErrorName::AlreadyExists)
        );
        p.make_hardlink(ACCOUNT_LOC, b"/docs/c", b"/docs/h").await.unwrap();
        assert_eq!(fake.file_data(b"/docs/h").as_deref(), Some(&b"abc"[..]));
        assert_eq!(p.checksum(ACCOUNT_LOC, b"/docs/c", "sha256").await.unwrap().len(), 32);
        assert_eq!(error_name(&p.stat("account:99", b"/", true, "").await), name(ErrorName::NotFound));
        let counters = f.probe().counters().await.unwrap();
        assert_eq!(counters.requests, 0);
    });
}

fn path_validation(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        assert_eq!(error_name(&p.stat(ACCOUNT_LOC, b"a/../b", true, "").await), name(ErrorName::InvalidName));
        assert_eq!(error_name(&p.remove_file(ACCOUNT_LOC, b"a\0b").await), name(ErrorName::InvalidName));
        assert_eq!(h.fake.log_count("remove"), 0);
        assert_eq!(h.fake.log_count("connect"), 0);
    });
}

fn handles(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.add_file(b"/v.bin", b"0123456789");
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        let probe = f.probe();
        let (handle, size) = p.open_read(ACCOUNT_LOC, b"/v.bin", "stream").await.unwrap();
        assert_eq!(size, 10);
        assert_eq!(probe.counters().await.unwrap().handles, 1);
        assert_eq!(p.read(handle, 3, 4).await.unwrap().0, b"3456");
        p.read_ahead(handle, 0, 100).await.unwrap();
        assert_eq!(p.read(handle, 8, 1 << 20).await.unwrap().0, b"89");
        assert_eq!(p.read(handle, 10, 5).await.unwrap().0, b"");
        assert_eq!(
            error_name(&p.read(handle, 0, (1 << 20) + 1).await).as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
        let (second, _) = p.open_read(ACCOUNT_LOC, b"/v.bin", "").await.unwrap();
        assert_ne!(second, handle);
        p.close(handle).await.unwrap();
        assert_eq!(probe.counters().await.unwrap().handles, 1);
        assert_eq!(error_name(&p.read(handle, 0, 1).await), name(ErrorName::NotFound));
        assert_eq!(error_name(&p.read_ahead(handle, 0, 1).await), name(ErrorName::NotFound));
        assert_eq!(error_name(&p.close(handle).await), name(ErrorName::NotFound));
        assert_eq!(error_name(&p.open_read(ACCOUNT_LOC, b"/none", "").await), name(ErrorName::NotFound));
        assert_eq!(probe.counters().await.unwrap().handles, 1);
        p.disconnect(ACCOUNT_LOC).await.unwrap();
        assert_eq!(error_name(&p.read(second, 0, 1).await), name(ErrorName::ConnectionLost));
        assert_eq!(error_name(&p.read_ahead(second, 0, 1).await), name(ErrorName::ConnectionLost));
        p.close(second).await.unwrap();
        assert_eq!(probe.counters().await.unwrap().handles, 0);
        assert_eq!(error_name(&p.disconnect("account:9").await), name(ErrorName::NotFound));
    });
}

fn handle_limit(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.add_file(b"/v.bin", b"x");
    block_on(async {
        let c = f.hello_client().await;
        for _ in 0..MAX_HANDLES {
            c.proxy().open_read(ACCOUNT_LOC, b"/v.bin", "").await.unwrap();
        }
        let over = c.proxy().open_read(ACCOUNT_LOC, b"/v.bin", "").await;
        assert_eq!(error_name(&over), name(ErrorName::TooManyConnections));
        let probe = f.probe();
        assert_eq!(probe.counters().await.unwrap().handles, MAX_HANDLES);
        let c2 = f.hello_client().await;
        c.close().await;
        drop(c);
        let after = probe.wait_until(WAIT, |n| n.handles == 0).await.unwrap();
        assert_eq!((after.handles, after.requests), (0, 0));
        assert_eq!(
            error_name(&c2.proxy().open_read(ACCOUNT_LOC, b"/none", "").await),
            name(ErrorName::NotFound)
        );
        assert_eq!(probe.counters().await.unwrap().handles, 0);
    });
}

fn request_limit(h: &Harness) {
    let f = Fixture::start(h, Setup { hang_accounts: true, ..Setup::default() });
    block_on(async {
        let c = f.hello_client().await;
        let mut pending = Vec::new();
        for _ in 0..MAX_REQUESTS {
            let proxy = c.proxy().clone();
            pending.push(tokio::spawn(async move { proxy.stat(ACCOUNT_LOC, b"/x", true, "").await }));
        }
        let probe = f.probe();
        assert_eq!(
            probe.wait_until(WAIT, |n| n.requests == MAX_REQUESTS).await.unwrap().requests,
            MAX_REQUESTS
        );
        let over = c.proxy().stat(ACCOUNT_LOC, b"/x", true, "").await;
        assert_eq!(error_name(&over), name(ErrorName::TooManyConnections));
        let over = netvfs_bridge_proto::BridgeError::from(over.unwrap_err());
        assert!(format!("{over:?}").contains("1000"), "{over:?}");
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        c.close().await;
        drop(c);
        let after = probe.wait_until(Duration::from_secs(5), |n| n.requests == 0).await.unwrap();
        assert_eq!(after.requests, 0);
        for p in pending {
            assert!(p.await.unwrap().is_err());
        }
    });
}

fn job_limit(h: &Harness) {
    let f = Fixture::start(h, Setup { hang_accounts: true, ..Setup::default() });
    block_on(async {
        let c = f.hello_client().await;
        let mut jobs = Vec::new();
        for _ in 0..MAX_JOBS {
            jobs.push(c.proxy().remove_tree(ACCOUNT_LOC, b"/x").await.unwrap());
        }
        jobs.dedup();
        assert_eq!(jobs.len(), MAX_JOBS);
        let probe = f.probe();
        assert_eq!(probe.counters().await.unwrap().jobs, MAX_JOBS);
        assert_eq!(
            error_name(&c.proxy().remove_tree(ACCOUNT_LOC, b"/x").await),
            name(ErrorName::TooManyConnections)
        );
        let (reader, writer) = std::io::pipe().unwrap();
        assert_eq!(
            error_name(&c.proxy().download(ACCOUNT_LOC, b"/x", Fd::from(writer.as_fd()), &no_opts()).await),
            name(ErrorName::TooManyConnections)
        );
        drop((reader, writer));
        let mut signals = c.signals();
        c.proxy().cancel(jobs[0]).await.unwrap();
        let (error, _, _) = finished(&mut signals, jobs[0]).await;
        assert_eq!(error, "Canceled");
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == MAX_JOBS - 1).await.unwrap().jobs, MAX_JOBS - 1);
        c.close().await;
        drop(c);
        assert_eq!(probe.wait_until(Duration::from_secs(5), |n| n.jobs == 0).await.unwrap().jobs, 0);
    });
}

fn temp_file(dir: &TempDir, name: &str, data: &[u8]) -> std::path::PathBuf {
    dir.write(name, data)
}

fn upload_and_download_regular(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let dir = TempDir::new();
    let local = temp_file(&dir, "up.bin", b"0123456789");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let mut rd = File::open(&local).unwrap();
        rd.seek(SeekFrom::Start(7)).unwrap();
        let opts = OptsBuilder::new().int("offset", 2).int("size", 5).build();
        let job = c.proxy().upload(ACCOUNT_LOC, b"/up.bin", Fd::from(rd.as_fd()), &opts).await.unwrap();
        let (error, message, extra) = finished(&mut signals, job).await;
        assert_eq!(error, "", "{message}");
        assert_eq!(count(&extra, "bytes"), 5);
        assert_eq!(h.fake.file_data(b"/up.bin").as_deref(), Some(&b"23456"[..]));
        assert_eq!(rd.stream_position().unwrap(), 7);
        let rd2 = File::open(&local).unwrap();
        let job = c.proxy().upload(ACCOUNT_LOC, b"/up.bin", Fd::from(rd2.as_fd()), &no_opts()).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "AlreadyExists");

        h.fake.add_file(b"/down.bin", b"abcdefgh");
        let target = temp_file(&dir, "down.bin", b"........");
        let wr = OpenOptions::new().write(true).open(&target).unwrap();
        let opts = OptsBuilder::new().int("offset", 3).build();
        let job = c.proxy().download(ACCOUNT_LOC, b"/down.bin", Fd::from(wr.as_fd()), &opts).await.unwrap();
        drop(wr);
        let (error, message, extra) = finished(&mut signals, job).await;
        assert_eq!(error, "", "{message}");
        assert_eq!(count(&extra, "bytes"), 5);
        assert_eq!(std::fs::read(&target).unwrap(), b"...defgh");
        let unwritable = OpenOptions::new().write(true).open("/proc/self/mem").unwrap();
        let fd = Fd::from(unwritable.as_fd());
        let job = c.proxy().download(ACCOUNT_LOC, b"/down.bin", fd, &no_opts()).await.unwrap();
        let (error, message, _) = finished(&mut signals, job).await;
        assert_eq!((error.as_str(), message.as_str()), ("Internal", "Cannot write the local file"));
        let wr = OpenOptions::new().write(true).open(&target).unwrap();
        let job = c.proxy().download(ACCOUNT_LOC, b"/none", Fd::from(wr.as_fd()), &no_opts()).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "NotFound");
        assert_eq!(f.probe().wait_until(WAIT, |n| n.jobs == 0).await.unwrap().jobs, 0);
    });
}

async fn names_in(c: &Connection, dir: &[u8]) -> Vec<Vec<u8>> {
    let mut signals = c.signals();
    let request = c.proxy().list(ACCOUNT_LOC, dir, "", 0).await.unwrap();
    let mut names = Vec::new();
    loop {
        match wait_signal(&mut signals, WAIT, |_| true).await.unwrap() {
            Signal::ListBatch { req, entries } if req == request => {
                names.extend(entries.into_iter().map(|e| e.name));
            }
            Signal::ListDone { req, error, .. } if req == request => {
                assert_eq!(error, "");
                return names;
            }
            _ => {}
        }
    }
}

async fn version_of(c: &Connection, path: &[u8]) -> OptsBuilder {
    let now = c.proxy().stat(ACCOUNT_LOC, path, false, "").await.unwrap();
    OptsBuilder::new().str("disposition", "truncate").int("ifMtimeMs", now.mtime_ms).int("ifSize", now.size)
}

fn only_a_known_version_is_replaced(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.add_file(b"/docs/a.txt", b"old");
    let dir = TempDir::new();
    let local = File::open(temp_file(&dir, "a.txt", b"newer")).unwrap();
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let known = version_of(&c, b"/docs/a.txt").await.int("mtimeMs", 1_600_000_000_000).build();
        let upload = || c.proxy().upload(ACCOUNT_LOC, b"/docs/a.txt", Fd::from(local.as_fd()), &known);
        let (error, message, extra) = finished(&mut signals, upload().await.unwrap()).await;
        assert_eq!(error, "", "{message}");
        let written = (count(&extra, "bytes"), count(&extra, "size"), count(&extra, "mtimeMs"));
        assert_eq!(written, (5, 5, 1_600_000_000_000));
        assert!(!extra.contains_key("etag"), "{extra:?}");
        assert_eq!(h.fake.file_data(b"/docs/a.txt").as_deref(), Some(&b"newer"[..]));

        let (error, _, extra) = finished(&mut signals, upload().await.unwrap()).await;
        assert_eq!(error, "TargetChanged");
        assert_eq!(value_str(&extra["detail"]).as_deref(), Some("changed"));
        assert!(!extra.contains_key("size"), "{extra:?}");
        c.proxy().remove_file(ACCOUNT_LOC, b"/docs/a.txt").await.unwrap();
        let (error, _, extra) = finished(&mut signals, upload().await.unwrap()).await;
        assert_eq!(error, "TargetChanged");
        assert_eq!(value_str(&extra["detail"]).as_deref(), Some("deleted"));
        assert_eq!(h.fake.file_data(b"/docs/a.txt"), None);
    });
}

fn a_replacement_cut_short_leaves_the_old_version(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.add_file(b"/docs/a.txt", b"old");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let endless = version_of(&c, b"/docs/a.txt").await.build();
        let known = version_of(&c, b"/docs/a.txt").await.int("size", 8192).build();
        for lost in [false, true] {
            let (reader, mut writer) = std::io::pipe().unwrap();
            let fd = Fd::from(reader.as_fd());
            let refused = c.proxy().upload(ACCOUNT_LOC, b"/docs/a.txt", fd, &endless).await;
            assert_eq!(error_name(&refused).as_deref(), Some("org.freedesktop.DBus.Error.InvalidArgs"));
            let fd = Fd::from(reader.as_fd());
            let job = c.proxy().upload(ACCOUNT_LOC, b"/docs/a.txt", fd, &known).await.unwrap();
            writer.write_all(&[b'n'; 4096]).unwrap();
            wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::JobProgress { .. })).await.unwrap();
            if lost {
                let other = f.hello_client().await;
                drop((c, writer));
                assert_eq!(f.probe().wait_until(WAIT, |n| n.jobs == 0).await.unwrap().jobs, 0);
                assert_eq!(names_in(&other, b"/docs").await, [b"a.txt"]);
                break;
            }
            c.proxy().cancel(job).await.unwrap();
            assert_eq!(finished(&mut signals, job).await.0, "Canceled");
            assert_eq!(names_in(&c, b"/docs").await, [b"a.txt"]);
        }
        assert_eq!(h.fake.file_data(b"/docs/a.txt").as_deref(), Some(&b"old"[..]));
    });
}

fn replacing_a_known_version_needs_the_right_to_rewrite(h: &Harness) {
    let f = Fixture::new(h, at(Level::ReadAdd));
    h.fake.add_file(b"/docs/a.txt", b"old");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let known = version_of(&c, b"/docs/a.txt").await.build();
        let refused = name(ErrorName::PermissionDenied).unwrap();
        let refused = refused.trim_start_matches("org.netvfs.Error.");
        assert_eq!(put(&c, &mut signals, b"/docs/a.txt", b"newer", &known).await, refused);
        assert_eq!(h.fake.file_data(b"/docs/a.txt").as_deref(), Some(&b"old"[..]));
    });
}

fn transfer_through_pipes(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let (up_reader, mut up_writer) = std::io::pipe().unwrap();
        up_writer.write_all(b"streamed").unwrap();
        drop(up_writer);
        let job = c
            .proxy()
            .upload(ACCOUNT_LOC, b"/fifo.bin", Fd::from(up_reader.as_fd()), &no_opts())
            .await
            .unwrap();
        drop(up_reader);
        let (error, message, _) = finished(&mut signals, job).await;
        assert_eq!(error, "", "{message}");
        assert_eq!(h.fake.file_data(b"/fifo.bin").as_deref(), Some(&b"streamed"[..]));

        let (mut down_reader, down_writer) = std::io::pipe().unwrap();
        let job = c
            .proxy()
            .download(ACCOUNT_LOC, b"/fifo.bin", Fd::from(down_writer.as_fd()), &no_opts())
            .await
            .unwrap();
        drop(down_writer);
        let (error, message, _) = finished(&mut signals, job).await;
        assert_eq!(error, "", "{message}");
        let mut data = Vec::new();
        down_reader.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"streamed");
    });
}

fn fd_validation(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.add_file(b"/a", b"a");
    let dir = TempDir::new();
    let local = temp_file(&dir, "l", b"l");
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        let folder = File::open(dir.path()).unwrap();
        let denied = name(ErrorName::PermissionDenied);
        assert_eq!(
            error_name(&p.upload(ACCOUNT_LOC, b"/x", Fd::from(folder.as_fd()), &no_opts()).await),
            denied
        );
        let read_only = File::open(&local).unwrap();
        assert_eq!(
            error_name(&p.download(ACCOUNT_LOC, b"/a", Fd::from(read_only.as_fd()), &no_opts()).await),
            denied
        );
        let write_only = OpenOptions::new().write(true).open(&local).unwrap();
        assert_eq!(
            error_name(&p.upload(ACCOUNT_LOC, b"/x", Fd::from(write_only.as_fd()), &no_opts()).await),
            denied
        );
        assert_eq!(
            error_name(&p.upload("account:9", b"/x", Fd::from(write_only.as_fd()), &no_opts()).await),
            denied
        );
        let (reader, writer) = std::io::pipe().unwrap();
        assert_eq!(
            error_name(&p.upload("account:9", b"/x", Fd::from(reader.as_fd()), &no_opts()).await),
            name(ErrorName::NotFound)
        );
        assert_eq!(
            error_name(&p.download("account:9", b"/x", Fd::from(writer.as_fd()), &no_opts()).await),
            name(ErrorName::NotFound)
        );
        let counters = f.probe().counters().await.unwrap();
        assert_eq!(counters.jobs, 0);
        assert_eq!(h.fake.log_count("connect"), 0);
        assert!(!h.fake.exists(b"/x"));
    });
}

fn walk_remove_tree_copy_across(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    f.accounts.state().accounts.push(FakeAccounts::fake_account(2));
    let mut elsewhere = FakeAccounts::fake_account(3);
    "other.example".clone_into(&mut elsewhere.params.host);
    f.accounts.state().accounts.push(elsewhere);
    f.accounts_changed();
    let fake = h.fake;
    fake.add_file(b"/t/a/1", b"1");
    fake.add_file(b"/t/a/2", b"22");
    fake.add_file(b"/t/b", b"333");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let probe = f.probe();
        let job = c.proxy().walk(ACCOUNT_LOC, b"/t", &no_opts()).await.unwrap();
        let mut paths = Vec::new();
        loop {
            match wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::WalkBatch { .. } | Signal::JobFinished { .. })
            })
            .await
            {
                Some(Signal::WalkBatch { job: j, entries }) => {
                    assert_eq!(j, job);
                    paths.extend(entries.into_iter().map(|e| String::from_utf8(e.path).unwrap()));
                }
                Some(Signal::JobFinished { job: j, error, extra, .. }) => {
                    assert_eq!((j, error.as_str()), (job, ""));
                    assert_eq!(count(&extra, "entries"), 4);
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        paths.sort();
        assert_eq!(paths, ["/t/a", "/t/a/1", "/t/a/2", "/t/b"]);

        let opts = OptsBuilder::new().bool("recursive", true).build();
        let job = c.proxy().copy_across(ACCOUNT_LOC, b"/t", "account:2", b"/copy", &opts).await.unwrap();
        let (error, message, _) = finished(&mut signals, job).await;
        assert_eq!(error, "", "{message}");
        assert_eq!(fake.file_data(b"/copy/a/2").as_deref(), Some(&b"22"[..]));
        let job = c.proxy().copy_across(ACCOUNT_LOC, b"/t", "account:2", b"/copy", &opts).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "AlreadyExists");
        assert_eq!(
            error_name(&c.proxy().copy_across("account:9", b"/t", "account:2", b"/c", &opts).await),
            name(ErrorName::NotFound)
        );
        assert_eq!(
            error_name(&c.proxy().copy_across(ACCOUNT_LOC, b"/t", "account:9", b"/c", &opts).await),
            name(ErrorName::NotFound)
        );

        for (into, dest) in [(ACCOUNT_LOC, &b"/t/a/inner"[..]), ("account:2", b"/t"), (ACCOUNT_LOC, b"/t/")] {
            assert_eq!(
                error_name(&c.proxy().copy_across(ACCOUNT_LOC, b"/t", into, dest, &opts).await),
                name(ErrorName::InvalidName)
            );
        }
        assert!(fake.file_data(b"/t/a/inner/b").is_none());
        fake.add_symlink(b"/lnk", b"t");
        for into in [ACCOUNT_LOC, "account:2"] {
            let job = c.proxy().copy_across(ACCOUNT_LOC, b"/lnk", into, b"/t/a/x", &opts).await.unwrap();
            assert_eq!(finished(&mut signals, job).await.0, "InvalidName");
            assert!(!fake.exists(b"/t/a/x"));
        }
        let job = c.proxy().copy_across(ACCOUNT_LOC, b"/t", "account:3", b"/t", &opts).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "AlreadyExists");
        let file_only = OptsBuilder::new().bool("recursive", false).build();
        let job =
            c.proxy().copy_across(ACCOUNT_LOC, b"/t/b", ACCOUNT_LOC, b"/t/b", &file_only).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "AlreadyExists");

        let job = c.proxy().remove_tree(ACCOUNT_LOC, b"/t").await.unwrap();
        let (error, _, extra) = finished(&mut signals, job).await;
        assert_eq!(error, "");
        assert_eq!((count(&extra, "files"), count(&extra, "dirs")), (0, 1));
        assert!(!fake.exists(b"/t") && !fake.exists(b"/t/a/1"));
        fake.fail_op("removeTreeNative", ErrorName::Unsupported);
        let job = c.proxy().remove_tree("account:2", b"/copy").await.unwrap();
        let (error, _, extra) = finished(&mut signals, job).await;
        assert_eq!(error, "");
        assert_eq!((count(&extra, "files"), count(&extra, "dirs")), (3, 2));
        assert!(!fake.exists(b"/copy"));
        assert_eq!(error_name(&c.proxy().remove_tree("account:9", b"/t").await), name(ErrorName::NotFound));
        assert_eq!(
            error_name(&c.proxy().walk("account:9", b"/t", &no_opts()).await),
            name(ErrorName::NotFound)
        );
        let counters = probe.wait_until(WAIT, |n| n.jobs == 0 && n.copy_jobs == 0).await.unwrap();
        assert_eq!((counters.jobs, counters.copy_jobs), (0, 0));
    });
}

async fn listed(signals: &mut SignalStream, request: u32) -> (usize, String) {
    let mut entries = 0;
    loop {
        match wait_signal(
            signals,
            WAIT,
            |s| matches!(s, Signal::ListBatch { req, .. } | Signal::ListDone { req, .. } if *req == request),
        )
        .await
        {
            Some(Signal::ListBatch { entries: batch, .. }) => entries += batch.len(),
            Some(Signal::ListDone { error, .. }) => return (entries, error),
            other => panic!("{other:?}"),
        }
    }
}

fn reads_run_once_more_when_a_reused_connection_is_lost(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let fake = h.fake;
    fake.add_file(b"/r/a.txt", b"abc");
    fake.add_file(b"/r/b.txt", b"1");
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        let mut signals = c.signals();
        assert_eq!(p.stat(ACCOUNT_LOC, b"/r/a.txt", true, "interactive").await.unwrap().size, 3);
        let connects = fake.log_count("connect");
        fake.fail_op("stat", ErrorName::ConnectionLost);
        assert_eq!(p.stat(ACCOUNT_LOC, b"/r/a.txt", true, "interactive").await.unwrap().size, 3);
        fake.fail_op("list", ErrorName::ConnectionLost);
        let request = p.list(ACCOUNT_LOC, b"/r", "interactive", 0).await.unwrap();
        assert_eq!(listed(&mut signals, request).await, (2, String::new()));
        fake.fail_op("openRead", ErrorName::ConnectionLost);
        let (handle, size) = p.open_read(ACCOUNT_LOC, b"/r/a.txt", "interactive").await.unwrap();
        assert_eq!((size, p.read(handle, 0, 3).await.unwrap().0), (3, b"abc".to_vec()));
        fake.fail_op("lstat", ErrorName::ConnectionLost);
        let job = p.check(ACCOUNT_LOC, &[folder(b"/r", b"", -1)], "interactive").await.unwrap();
        let (results, error, _) = checked(&mut signals, job).await;
        assert_eq!((error.as_str(), results.len(), results[0].children.len()), ("", 1, 2));
        assert_eq!(fake.log_count("connect"), connects + 4);
        fake.fail_op("stat", ErrorName::Timeout);
        assert_eq!(
            error_name(&p.stat(ACCOUNT_LOC, b"/r/a.txt", true, "interactive").await),
            name(ErrorName::Timeout)
        );
        assert_eq!(fake.log_count("connect"), connects + 4);
    });
}

fn writes_and_reads_already_answering_are_not_run_again(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let fake = h.fake;
    for i in 0..300 {
        fake.add_file(format!("/m/f{i:03}").as_bytes(), b"x");
    }
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        let mut signals = c.signals();
        p.make_dir(ACCOUNT_LOC, b"/w", false).await.unwrap();
        fake.fail_op("makeDir", ErrorName::ConnectionLost);
        assert_eq!(
            error_name(&p.make_dir(ACCOUNT_LOC, b"/w/x", false).await),
            name(ErrorName::ConnectionLost)
        );
        assert!(!fake.exists(b"/w/x"));
        assert_eq!(fake.log_count("makeDir"), 2);
        assert_eq!(p.stat(ACCOUNT_LOC, b"/m", true, "interactive").await.unwrap().name, b"m");
        let connects = fake.log_count("connect");
        fake.fail_op("more:m@100", ErrorName::ConnectionLost);
        let request = p.list(ACCOUNT_LOC, b"/m", "interactive", 100).await.unwrap();
        assert_eq!(listed(&mut signals, request).await, (100, "ConnectionLost".to_owned()));
        assert_eq!(p.stat(ACCOUNT_LOC, b"/m", true, "interactive").await.unwrap().name, b"m");
        let mut items = vec![folder(b"/m", b"", -1); 64];
        items.push(folder(b"/n", b"", -1));
        fake.fail_op("lstat:n", ErrorName::ConnectionLost);
        let job = p.check(ACCOUNT_LOC, &items, "interactive").await.unwrap();
        let (results, error, _) = checked(&mut signals, job).await;
        assert_eq!(error, "ConnectionLost");
        assert_ne!(results, Vec::new());
        assert_eq!(fake.log_count("lstat:n"), 1);
        assert_eq!(p.stat(ACCOUNT_LOC, b"/m", true, "interactive").await.unwrap().name, b"m");
        assert_eq!(fake.log_count("connect"), connects + 2);
    });
}

fn walk_batch_limit(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    for i in 0..700 {
        h.fake.add_file(format!("/w/f{i}").as_bytes(), b"x");
    }
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let job = c.proxy().walk(ACCOUNT_LOC, b"/w", &no_opts()).await.unwrap();
        let mut total = 0;
        loop {
            match wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::WalkBatch { .. } | Signal::JobFinished { .. })
            })
            .await
            {
                Some(Signal::WalkBatch { entries, .. }) => {
                    assert!(entries.len() <= MAX_LIST_BATCH as usize, "{}", entries.len());
                    total += entries.len();
                }
                Some(Signal::JobFinished { job: j, error, .. }) => {
                    assert_eq!((j, error.as_str()), (job, ""));
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(total, 700);
    });
}

const PIN_A: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==";
const PIN_B: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB==";

fn account_identity_changed_sets_attention(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.set_identity_pin(PIN_A);
    f.accounts.state().accounts[0]
        .params
        .options
        .push(("host_key".to_owned(), Value::String(PIN_B.to_owned())));
    f.accounts_changed();
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let stat = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(error_name(&stat), name(ErrorName::ServerIdentityChanged));
        assert!(wait_for(WAIT, || !f.accounts.state().attention.is_empty()).await);
        let (id, attention, pin) = f.accounts.state().attention[0].clone();
        assert_eq!((id, attention), (1, Attention::ServerIdentityChanged));
        assert_eq!(pin, PIN_A);
        assert_eq!(h.fake.log_count("authenticate"), 0);
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, failed(ErrorName::ServerIdentityChanged));
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        f.accounts.state().files_error =
            Some(netvfs_bridge::Status::new(ErrorName::NotFound, "No such account"));
        c.proxy().disconnect(ACCOUNT_LOC).await.unwrap();
        let stat = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(error_name(&stat), name(ErrorName::NotFound));
    });
}

fn account_keyboard_interactive_is_not_relayed(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    h.fake.set_otp(b"123456");
    block_on(async {
        let c = f.hello_client().await;
        let stat = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(error_name(&stat), name(ErrorName::AuthFailed));
        assert_eq!(h.fake.log_count("answers:"), 0);
        assert_eq!(f.probe().counters().await.unwrap().requests, 0);
    });
}

fn peer_check_refuses(h: &Harness) {
    let f = Fixture::start(h, Setup { executable: Some("/bin/sh".to_owned()), ..Setup::default() });
    block_on(async {
        if let Ok(c) = netvfs_bridge_proto::connect(&f.socket).await {
            assert!(c.proxy().hello("x").await.is_err());
        }
        let counters = f.probe().counters().await.unwrap();
        assert_eq!(counters.sessions, 0);
    });
}

fn discovery(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        c.proxy().discover(true).await.unwrap();
        assert_eq!(f.nearby.calls(), [true]);
        let first = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::NearbyChanged(_))).await;
        assert!(matches!(first, Some(Signal::NearbyChanged(ref l)) if l.is_empty()), "{first:?}");
        let server = netvfs_bridge_proto::WireNearby {
            name: "nas".to_owned(),
            provider: "smb".to_owned(),
            host: "nas.local".to_owned(),
            port: 445,
        };
        assert!(f.link().nearby(vec![FoundServer { server: server.clone(), addresses: vec![] }]));
        let found = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::NearbyChanged(_))).await;
        assert!(matches!(found, Some(Signal::NearbyChanged(ref l)) if *l == [server.clone()]), "{found:?}");
        let other = f.hello_client().await;
        let mut other_signals = other.signals();
        assert!(f.link().nearby(vec![]));
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::NearbyChanged(_))).await.is_some());
        let heard = wait_signal(&mut other_signals, Duration::from_millis(400), |s| {
            matches!(s, Signal::NearbyChanged(_))
        })
        .await;
        assert!(heard.is_none(), "{heard:?}");
        c.proxy().discover(false).await.unwrap();
        assert_eq!(f.nearby.calls(), [true, false]);
        assert!(!f.probe().counters().await.unwrap().discovering);
        c.proxy().discover(true).await.unwrap();
        assert!(f.probe().counters().await.unwrap().discovering);
        c.close().await;
        let stopped = f.probe().wait_until(WAIT, |n| !n.discovering).await.unwrap();
        assert!(!stopped.discovering);
        assert_eq!(f.nearby.calls(), [true, false, true, false]);
    });
}

fn a_nearby_server_of_an_account_is_left_out(h: &Harness) {
    let f = Fixture::new(h, choices(NewAccounts::Set(FULL), &[(2, Choice::Deny)]));
    let server = |name: &str, host: &str| netvfs_bridge_proto::WireNearby {
        name: name.to_owned(),
        provider: "fake".to_owned(),
        host: host.to_owned(),
        port: 1,
    };
    let (nas, other) = (server("nas", "fake.example"), server("other", "other.local"));
    let found = vec![
        FoundServer { server: nas.clone(), addresses: vec![Ipv4Addr::LOCALHOST.into()] },
        FoundServer { server: other.clone(), addresses: vec![] },
    ];
    let account = |id: i32, host: &str| {
        let mut account = FakeAccounts::fake_account(id);
        host.clone_into(&mut account.params.host);
        account
    };
    f.accounts.state().accounts.push(account(2, "other.local"));
    f.accounts_changed();
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        c.proxy().discover(true).await.unwrap();
        assert!(f.link().nearby(found));
        let lists = |wanted: Vec<netvfs_bridge_proto::WireNearby>| move |s: &Signal| matches!(s, Signal::NearbyChanged(l) if *l == wanted);
        assert!(wait_signal(&mut signals, WAIT, lists(vec![other.clone()])).await.is_some());
        f.accounts.state().accounts.clear();
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, lists(vec![nas, other.clone()])).await.is_some());
        f.accounts.state().accounts.push(account(3, "localhost"));
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, lists(vec![other])).await.is_some());
    });
}

const HANDOFF_CONF: &str = "[OpenAccountSettings]\nService=a.b\nPath=/c\nInterface=a.b\nMethod=show\nArguments=i:{accountId}\n[AddAccount]\nService=a.b\nPath=/c\nInterface=a.b\nMethod=add\nArguments=s:{provider}\n";

fn handoff(h: &Harness) {
    let f = Fixture::start(h, Setup { handoff_conf: Some(HANDOFF_CONF.to_owned()), ..Setup::default() });
    block_on(async {
        let c = f.hello_client().await;
        c.proxy().open_account_settings(ACCOUNT_LOC).await.unwrap();
        c.proxy().add_account("smb").await.unwrap();
        let calls = f.launcher.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            (calls[0].method.as_str(), calls[0].arguments.as_slice()),
            ("show", &[HandoffArg::Int(1)][..])
        );
        assert_eq!(calls[1].arguments, [HandoffArg::Str("smb".to_owned())]);
        assert_eq!(
            error_name(&c.proxy().open_account_settings("account:7").await),
            name(ErrorName::NotFound)
        );
    });
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        assert_eq!(
            error_name(&c.proxy().open_account_settings(ACCOUNT_LOC).await),
            name(ErrorName::Unsupported)
        );
        assert_eq!(error_name(&c.proxy().add_account("smb").await), name(ErrorName::Unsupported));
        assert_eq!(
            c.proxy().get_features().await.unwrap(),
            ["drives", "network", "check", "search", "replace-if-unchanged"]
        );
        assert_eq!(error_name(&c.proxy().open_storage_settings().await), name(ErrorName::Unsupported));
        assert_eq!(f.launcher.calls().len(), 0);
    });
}

const STORAGE_CONF: &str =
    "[OpenStorageSettings]\nService=a.b\nPath=/c\nInterface=a.b\nMethod=page\nArguments=s:system/storage\n";

fn storage_settings(h: &Harness) {
    for consent in [Consent::unknown(), Consent::all(Choice::Deny), Consent::all(FULL)] {
        let setup = Setup {
            consent: consent.clone(),
            handoff_conf: Some(STORAGE_CONF.to_owned()),
            ..Setup::default()
        };
        let f = Fixture::start(h, setup);
        block_on(async {
            let c = f.client().await;
            assert_eq!(error_name(&c.proxy().get_features().await), name(ErrorName::ProtocolError));
            c.proxy().hello("t").await.unwrap();
            assert_eq!(
                c.proxy().get_features().await.unwrap(),
                ["storage-settings", "drives", "network", "check", "search", "replace-if-unchanged"]
            );
            c.proxy().open_storage_settings().await.unwrap();
            let calls = f.launcher.calls();
            assert_eq!(calls.len(), 1, "{consent:?}");
            assert_eq!(
                (calls[0].method.as_str(), calls[0].arguments.as_slice()),
                ("page", &[HandoffArg::Str("system/storage".to_owned())][..])
            );
            if consent.is_decided() {
                assert_eq!(error_name(&c.proxy().add_account("smb").await), name(ErrorName::Unsupported));
            } else {
                assert_eq!(
                    error_name(&c.proxy().add_account("smb").await),
                    name(ErrorName::PermissionDenied)
                );
            }
        });
    }
}

fn drives(h: &Harness) {
    let f = Fixture::new(h, Consent::unknown());
    f.drives.state().drives = vec![FakeDrives::card("mmcblk1p1", "CARD"), FakeDrives::card("sda1", "")];
    block_on(async {
        let c = f.client().await;
        assert_eq!(error_name(&c.proxy().list_drives().await), name(ErrorName::ProtocolError));
        c.proxy().hello("t").await.unwrap();
        let quiet = f.client().await;
        let mut quiet_signals = quiet.signals();
        let mut signals = c.signals();
        let listed = c.proxy().list_drives().await.unwrap();
        let shown: Vec<_> = listed.iter().map(|d| (d.id.as_str(), d.label.as_str())).collect();
        assert_eq!(shown, [("mmcblk1p1", "CARD"), ("sda1", "")]);
        assert_eq!(listed[0].mount_point, b"");
        assert_eq!(value_str(&listed[0].info["kind"]).as_deref(), Some("sd"));
        assert_eq!(c.proxy().mount("sda1").await.unwrap(), b"/run/media/user/sda1");
        assert_eq!(c.proxy().list_drives().await.unwrap()[1].mount_point, b"/run/media/user/sda1");
        c.proxy().unmount("sda1").await.unwrap();
        assert_eq!(error_name(&c.proxy().mount("sdz9").await), name(ErrorName::NotFound));
        let bad = c.proxy().mount("../sda1").await;
        assert_eq!(error_name(&bad).as_deref(), Some("org.freedesktop.DBus.Error.InvalidArgs"));
        f.drives.state().error = Some(netvfs_bridge::Status::new(ErrorName::Locked, "UDisks2 failed"));
        assert_eq!(error_name(&c.proxy().unmount("mmcblk1p1").await), name(ErrorName::Locked));
        let calls = f.drives.state().calls.clone();
        let expected = [(true, "sda1"), (false, "sda1"), (true, "sdz9"), (false, "mmcblk1p1")];
        assert_eq!(calls, expected.map(|(mount, id)| (mount, id.to_owned())));
        assert_eq!(f.probe().counters().await.unwrap().requests, 0);
        f.drives_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::DrivesChanged)).await.is_some());
        let heard = wait_signal(&mut quiet_signals, Duration::from_millis(200), |_| true).await;
        assert!(heard.is_none(), "{heard:?}");
        assert_eq!(
            c.proxy().get_features().await.unwrap(),
            ["drives", "network", "check", "search", "replace-if-unchanged"]
        );
    });
}

fn network(h: &Harness) {
    let f = Fixture::new(h, Consent::unknown());
    block_on(async {
        let c = f.client().await;
        assert_eq!(error_name(&c.proxy().get_network().await), name(ErrorName::ProtocolError));
        c.proxy().hello("t").await.unwrap();
        let quiet = f.client().await;
        let mut quiet_signals = quiet.signals();
        let mut signals = c.signals();
        assert_eq!(c.proxy().get_network().await.unwrap(), "wifi", "needs no consent");
        f.set_network("mobile");
        match wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::NetworkChanged(_))).await {
            Some(Signal::NetworkChanged(kind)) => assert_eq!(kind, "mobile"),
            other => panic!("{other:?}"),
        }
        assert_eq!(c.proxy().get_network().await.unwrap(), "mobile");
        let heard = wait_signal(&mut quiet_signals, Duration::from_millis(200), |_| true).await;
        assert!(heard.is_none(), "{heard:?}");
        assert_eq!(f.probe().counters().await.unwrap().requests, 0);
    });
}

async fn checked(
    signals: &mut SignalStream,
    job: u32,
) -> (Vec<WireCheckResult>, String, std::collections::HashMap<String, zbus::wire::OwnedVariant>) {
    let mut results = Vec::new();
    loop {
        match wait_signal(signals, WAIT, |s| {
            matches!(s, Signal::CheckBatch { job: j, .. } | Signal::JobFinished { job: j, .. } if *j == job)
        })
        .await
        {
            Some(Signal::CheckBatch { results: batch, .. }) => results.extend(batch),
            Some(Signal::JobFinished { error, extra, .. }) => return (results, error, extra),
            other => panic!("{other:?}"),
        }
    }
}

fn folder(path: &[u8], etag: &[u8], mtime_ms: i64) -> WireCheckItem {
    WireCheckItem { path: path.to_vec(), etag: etag.to_vec(), mtime_ms }
}

fn check(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let fake = h.fake;
    fake.add_file(b"/c/a/1", b"1");
    fake.add_file(b"/c/a/2", b"22");
    fake.add_file(b"/c/b/3", b"333");
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        let mut signals = c.signals();
        let old = OptsBuilder::new().int("mtimeMs", 1_700_000_000_000).build();
        for dir in [&b"/c/a"[..], b"/c/b"] {
            p.set_attributes(ACCOUNT_LOC, dir, &old).await.unwrap();
        }
        let items = [folder(b"/c/a", b"", -1), folder(b"/c/gone", b"", -1), folder(b"/c/b", b"", -1)];
        let job = p.check(ACCOUNT_LOC, &items, "").await.unwrap();
        let (results, error, extra) = checked(&mut signals, job).await;
        assert_eq!(error, "");
        assert_eq!((count(&extra, "folders"), count(&extra, "listed")), (3, 2));
        let seen: Vec<String> = results
            .iter()
            .map(|r| {
                let mut names: Vec<String> =
                    r.children.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
                names.sort_unstable();
                format!("{} {:?} {} {}", r.index, r.error, r.listed, names.join(","))
            })
            .collect();
        assert_eq!(seen, ["0 \"\" true 1,2", "1 \"NotFound\" false ", "2 \"\" true 3"]);
        assert_eq!(results[0].entry.mtime_ms, 1_700_000_000_000);
        assert_eq!(results[0].entry.name, b"a");

        let known = [
            folder(b"/c/a", b"", results[0].entry.mtime_ms),
            folder(b"/c/b", b"", results[2].entry.mtime_ms - 1),
        ];
        let job = p.check(ACCOUNT_LOC, &known, "bulk").await.unwrap();
        let (results, error, extra) = checked(&mut signals, job).await;
        assert_eq!(error, "");
        assert_eq!((count(&extra, "folders"), count(&extra, "listed")), (2, 1));
        let listed: Vec<(bool, usize)> = results.iter().map(|r| (r.listed, r.children.len())).collect();
        assert_eq!(listed, [(false, 0), (true, 1)], "only the folder whose date differs is listed");
        assert_eq!(f.probe().counters().await.unwrap().jobs, 0);
    });
}

fn check_limits_and_access(h: &Harness) {
    let invalid = Some("org.freedesktop.DBus.Error.InvalidArgs".to_owned());
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let p = c.proxy();
        assert_eq!(error_name(&p.check(ACCOUNT_LOC, &[], "").await), invalid);
        let many = vec![folder(b"/x", b"", -1); MAX_CHECK_ITEMS + 1];
        assert_eq!(error_name(&p.check(ACCOUNT_LOC, &many, "").await), invalid);
        let long = [folder(b"/x", &vec![b'e'; MAX_CHECK_ETAG + 1], -1)];
        assert_eq!(error_name(&p.check(ACCOUNT_LOC, &long, "").await), invalid);
        assert_eq!(error_name(&p.check(ACCOUNT_LOC, &[folder(b"/x", b"", i64::MIN)], "").await), invalid);
        assert_eq!(error_name(&p.check(ACCOUNT_LOC, &[folder(b"/x", b"", -1)], "fast").await), invalid);
        assert_eq!(
            error_name(&p.check("account:9", &[folder(b"/x", b"", -1)], "").await),
            name(ErrorName::NotFound)
        );
        let full = vec![folder(b"/x", &vec![b'e'; MAX_CHECK_ETAG], 0); 1];
        assert!(p.check(ACCOUNT_LOC, &full, "").await.is_ok(), "limits are inclusive");
    });
    let f = Fixture::new(h, Consent::unknown());
    block_on(async {
        let c = f.hello_client().await;
        let refused = c.proxy().check(ACCOUNT_LOC, &[folder(b"/x", b"", -1)], "").await;
        assert_eq!(error_name(&refused), name(ErrorName::PermissionDenied), "Check needs consent");
    });
    let f = Fixture::new(h, Consent::all(Choice::Allow(Level::Add)));
    h.fake.add_file(b"/add/file", b"1");
    h.fake.add_file(b"/add/sub/file", b"1");
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let job = c.proxy().check(ACCOUNT_LOC, &[folder(b"/add", b"", -1)], "").await.unwrap();
        let (results, error, _) = checked(&mut signals, job).await;
        assert_eq!(error, "");
        let names: Vec<&[u8]> = results[0].children.iter().map(|e| e.name.as_slice()).collect();
        assert_eq!(names, [&b"sub"[..]], "add access sees folders only");
        let items = [folder(b"/add/file", b"", -1), folder(b"/add/sub", b"", -1)];
        let job = c.proxy().check(ACCOUNT_LOC, &items, "").await.unwrap();
        let (results, error, _) = checked(&mut signals, job).await;
        assert_eq!(error, "");
        let seen: Vec<(u32, &str, i64)> =
            results.iter().map(|r| (r.index, r.error.as_str(), r.entry.mtime_ms)).collect();
        assert_eq!(seen[0], (0, "PermissionDenied", 0), "add access sees nothing of a file it did not add");
        assert_eq!((seen[1].0, seen[1].1), (1, ""));
        assert_eq!(put(&c, &mut signals, b"/mine", b"1", &no_opts()).await, "");
        h.fake.reset();
        h.fake.set_credentials("user", b"");
        h.fake.add_file(b"/mine/file", b"1");
        h.fake.add_file(b"/mine/sub/file", b"1");
        let job = c.proxy().check(ACCOUNT_LOC, &[folder(b"/mine", b"", -1)], "").await.unwrap();
        let (results, error, _) = checked(&mut signals, job).await;
        assert_eq!((error.as_str(), results[0].error.as_str()), ("", ""));
        let names: Vec<&[u8]> = results[0].children.iter().map(|e| e.name.as_slice()).collect();
        assert_eq!(names, [&b"sub"[..]], "where its own file was, add access sees folders only");
    });
}

fn search(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let fake = h.fake;
    fake.add_file(b"/s/Tax/tax-2026.pdf", b"12");
    fake.add_file(b"/s/other.txt", b"1");
    fake.add_file(b"/taxi.jpg", b"1");
    block_on(async {
        let client = f.hello_client().await;
        let p = client.proxy();
        let mut signals = client.signals();
        let job = p.search(ACCOUNT_LOC, b"/s", "TAX", &no_opts()).await.unwrap();
        let mut found = Vec::new();
        let extra = loop {
            match wait_signal(&mut signals, WAIT, |s| {
                matches!(s, Signal::WalkBatch { .. } | Signal::JobFinished { .. })
            })
            .await
            {
                Some(Signal::WalkBatch { job: j, entries }) => {
                    assert_eq!(j, job);
                    found.extend(entries.into_iter().map(|e| {
                        (
                            String::from_utf8(e.path).unwrap(),
                            String::from_utf8(e.entry.name).unwrap(),
                            e.entry.size,
                        )
                    }));
                }
                Some(Signal::JobFinished { job: j, error, extra, .. }) => {
                    assert_eq!((j, error.as_str()), (job, ""));
                    break extra;
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(count(&extra, "entries"), 2);
        assert_eq!(
            found,
            [
                ("Tax".to_owned(), "Tax".to_owned(), -1),
                ("Tax/tax-2026.pdf".to_owned(), "tax-2026.pdf".to_owned(), 2)
            ]
        );
        let limited = OptsBuilder::new().int("limit", 1).build();
        let job = p.search(ACCOUNT_LOC, b"/", "tax", &limited).await.unwrap();
        let (error, _, extra) = finished(&mut signals, job).await;
        assert_eq!((error.as_str(), count(&extra, "entries")), ("", 1));
        let job = p.search(ACCOUNT_LOC, b"/gone", "tax", &no_opts()).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "NotFound");
        assert_eq!(
            error_name(&p.search("account:9", b"/s", "x", &no_opts()).await),
            name(ErrorName::NotFound)
        );
        let invalid = Some("org.freedesktop.DBus.Error.InvalidArgs".to_owned());
        assert_eq!(error_name(&p.search(ACCOUNT_LOC, b"/s", "", &no_opts()).await), invalid);
        assert_eq!(f.probe().counters().await.unwrap().jobs, 0);
    });
    let f = Fixture::new(h, Consent::unknown());
    block_on(async {
        let c = f.hello_client().await;
        let refused = c.proxy().search(ACCOUNT_LOC, b"/s", "x", &no_opts()).await;
        assert_eq!(error_name(&refused), name(ErrorName::PermissionDenied), "Search needs consent");
    });
    let f = Fixture::new(h, at(Level::Add));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let job = c.proxy().search(ACCOUNT_LOC, b"/s", "tax", &no_opts()).await.unwrap();
        let (error, _, extra) = finished(&mut signals, job).await;
        assert_eq!((error.as_str(), count(&extra, "entries")), ("", 1), "add access finds folders only");
    });
}

fn locations_changed(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let quiet = f.client().await;
        let mut quiet_signals = quiet.signals();
        let mut signals = c.signals();
        f.accounts.state().accounts.push(FakeAccounts::fake_account(5));
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(c.proxy().list_locations().await.unwrap().len(), 2);
        let heard = wait_signal(&mut quiet_signals, Duration::from_millis(200), |_| true).await;
        assert!(heard.is_none(), "{heard:?}");
        c.proxy().capabilities("account:5").await.unwrap();
        assert_eq!(f.probe().counters().await.unwrap().pools, 1);
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(state_of(&c, "account:5").await, connected());
        f.accounts.state().accounts.truncate(1);
        f.accounts_changed();
        assert!(wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await.is_some());
        assert_eq!(f.probe().counters().await.unwrap().pools, 0);
        assert_eq!(error_name(&c.proxy().capabilities("account:5").await), name(ErrorName::NotFound));
    });
}

async fn state_of(c: &Connection, loc: &str) -> (String, Option<String>) {
    let locations = c.proxy().list_locations().await.unwrap();
    let info = &locations.iter().find(|l| l.id == loc).expect("listed").info;
    let text = |key: &str| info.get(key).map(|v| String::try_from(v.try_clone().unwrap()).unwrap());
    (text("state").expect("a state"), text("stateError"))
}

fn connected() -> (String, Option<String>) {
    ("connected".to_owned(), None)
}

fn disconnected() -> (String, Option<String>) {
    ("disconnected".to_owned(), None)
}

fn failed(e: ErrorName) -> (String, Option<String>) {
    ("failed".to_owned(), Some(e.as_str().to_owned()))
}

fn is_locations_changed(s: &Signal) -> bool {
    matches!(s, Signal::LocationsChanged)
}

const QUIET: Duration = Duration::from_millis(750);

fn connection_states(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, disconnected());
        c.proxy().capabilities(ACCOUNT_LOC).await.unwrap();
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, connected());
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await.unwrap();
        assert_eq!(
            error_name(&c.proxy().stat(ACCOUNT_LOC, b"/none", true, "").await),
            name(ErrorName::NotFound)
        );
        let before = h.fake.live_backends();
        c.proxy().stat(ACCOUNT_LOC, b"/", true, "bulk").await.unwrap();
        assert!(h.fake.live_backends() > before, "a second connection");
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, connected());
        let heard = wait_signal(&mut signals, QUIET, is_locations_changed).await;
        assert!(heard.is_none(), "{heard:?}");
        c.proxy().disconnect(ACCOUNT_LOC).await.unwrap();
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, disconnected());
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        h.fake.fail_op("connect", ErrorName::NetworkUnreachable);
        let stat = c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await;
        assert_eq!(error_name(&stat), name(ErrorName::NetworkUnreachable));
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, failed(ErrorName::NetworkUnreachable));
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await.unwrap();
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, connected());
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        let other = f.hello_client().await;
        assert_eq!(state_of(&other, ACCOUNT_LOC).await, connected());
        c.proxy().disconnect(ACCOUNT_LOC).await.unwrap();
        h.fake.fail_op("connect", ErrorName::Timeout);
        assert_eq!(error_name(&c.proxy().stat(ACCOUNT_LOC, b"/", true, "").await), name(ErrorName::Timeout));
        assert_eq!(state_of(&other, ACCOUNT_LOC).await, failed(ErrorName::Timeout));
        c.proxy().disconnect(ACCOUNT_LOC).await.unwrap();
        assert_eq!(state_of(&other, ACCOUNT_LOC).await, disconnected());
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        let mut more = 0;
        while wait_signal(&mut signals, QUIET, is_locations_changed).await.is_some() {
            more += 1;
            assert!(more < 3, "LocationsChanged keeps coming");
        }
        c.proxy().disconnect(ACCOUNT_LOC).await.unwrap();
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, disconnected());
        let heard = wait_signal(&mut signals, QUIET, is_locations_changed).await;
        assert!(heard.is_none(), "{heard:?}");
    });
}

fn heap_is_trimmed_once_each_time_the_last_connection_closes(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    block_on(async {
        let c = f.hello_client().await;
        let probe = f.probe();
        assert_eq!(probe.counters().await.unwrap().trims, 0);
        for round in 1..=2 {
            c.proxy().capabilities(ACCOUNT_LOC).await.unwrap();
            assert_eq!(probe.counters().await.unwrap().trims, round - 1, "trimmed with a live connection");
            c.proxy().disconnect(ACCOUNT_LOC).await.unwrap();
            let after = probe.wait_until(WAIT, |n| n.trims == round).await.unwrap();
            assert_eq!(after.trims, round);
            c.proxy().list_locations().await.unwrap();
            assert_eq!(probe.counters().await.unwrap().trims, round, "trimmed again while quiet");
        }
    });
}

fn connection_states_of_idle_connections(h: &Harness) {
    let setup = Setup { connection_idle: Duration::from_millis(100), ..Setup::default() };
    let f = Fixture::start(h, setup);
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        c.proxy().capabilities(ACCOUNT_LOC).await.unwrap();
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, connected());
        assert!(wait_signal(&mut signals, WAIT, is_locations_changed).await.is_some());
        let changed = wait_signal(&mut signals, MAINTENANCE_INTERVAL + WAIT, is_locations_changed).await;
        assert!(changed.is_some(), "no LocationsChanged after the idle close");
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, disconnected());
        assert!(wait_for(WAIT, || h.fake.live_backends() == 0).await);
        h.fake.fail_op("connect", ErrorName::NetworkUnreachable);
        let caps = c.proxy().capabilities(ACCOUNT_LOC).await;
        assert_eq!(error_name(&caps), name(ErrorName::NetworkUnreachable));
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, failed(ErrorName::NetworkUnreachable));
        c.proxy().capabilities(ACCOUNT_LOC).await.unwrap();
        assert!(wait_for(MAINTENANCE_INTERVAL + WAIT, || h.fake.live_backends() == 0).await);
        assert_eq!(state_of(&c, ACCOUNT_LOC).await, disconnected());
    });
}

fn maintenance_runs_only_while_connections_are_open(h: &Harness) {
    let setup = Setup { connection_idle: Duration::from_millis(100), ..Setup::default() };
    let f = Fixture::start(h, setup);
    block_on(async {
        let c = f.hello_client().await;
        let probe = f.probe();
        assert!(!probe.counters().await.unwrap().maintenance_armed, "armed without a connection");
        c.proxy().capabilities(ACCOUNT_LOC).await.unwrap();
        let open = probe.counters().await.unwrap();
        assert_eq!((open.pools, open.maintenance_armed), (1, true));
        let closed =
            probe.wait_until(MAINTENANCE_INTERVAL * 3 + WAIT, |n| !n.maintenance_armed).await.unwrap();
        assert!(!closed.maintenance_armed, "still armed after the idle connection closed");
        assert_eq!(h.fake.live_backends(), 0);
    });
}

fn live_discoveries(h: &Harness) -> usize {
    let (tx, rx) = std::sync::mpsc::channel();
    assert!(h.ffi.post(move || {
        let _sent = tx.send(nearby::live_discoveries());
    }));
    rx.recv_timeout(WAIT).unwrap()
}

fn ffi_nearby_lives_on_the_qt_thread(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let mut source = nearby::FfiNearby::new(h.ffi, f.link().clone());
    assert_eq!(live_discoveries(h), 0);
    source.set_running(false);
    assert_eq!(live_discoveries(h), 0);
    source.set_running(true);
    assert_eq!(live_discoveries(h), 1);
    source.set_running(false);
    assert_eq!(live_discoveries(h), 1);
    source.set_running(true);
    assert_eq!(live_discoveries(h), 1);
    drop(source);
    assert_eq!(live_discoveries(h), 0);
}

fn cancel_copy_across(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    f.accounts.state().accounts.push(FakeAccounts::fake_account(2));
    f.accounts_changed();
    h.fake.add_file(b"/big", &vec![b'x'; 4 << 20]);
    h.fake.set_chunk_delay_ms(50);
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let probe = f.probe();
        let job =
            c.proxy().copy_across(ACCOUNT_LOC, b"/big", "account:2", b"/copy", &no_opts()).await.unwrap();
        assert_eq!(probe.wait_until(WAIT, |n| n.copy_jobs == 1).await.unwrap().copy_jobs, 1);
        let progress = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::JobProgress { .. })).await;
        assert!(matches!(progress, Some(Signal::JobProgress { job: j, .. }) if j == job), "{progress:?}");
        c.proxy().cancel(job).await.unwrap();
        assert_eq!(finished(&mut signals, job).await.0, "Canceled");
        let after = probe.wait_until(WAIT, |n| n.copy_jobs == 0 && n.jobs == 0).await.unwrap();
        assert_eq!((after.copy_jobs, after.jobs), (0, 0));
    });
}

fn cancel_pending_job(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let mut accounts = f.accounts.state();
    accounts.accounts.push(FakeAccounts::fake_account(2));
    accounts.accounts.push(FakeAccounts::fake_account(3));
    drop(accounts);
    f.accounts_changed();
    h.fake.add_file(b"/big", &vec![b'x'; 4 << 20]);
    h.fake.set_chunk_delay_ms(50);
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let probe = f.probe();
        testwait::eventually_async("accounts 2 and 3", async || {
            c.proxy().list_locations().await.unwrap().len() >= 3
        })
        .await;
        let mut pipes = Vec::new();
        let mut download = async |loc: &str| {
            let (reader, writer) = std::io::pipe().unwrap();
            let job = c.proxy().download(loc, b"/big", Fd::from(writer.as_fd()), &no_opts()).await.unwrap();
            pipes.push(reader);
            job
        };
        for loc in [ACCOUNT_LOC, ACCOUNT_LOC, "account:2", "account:2"] {
            download(loc).await;
        }
        assert_eq!(POOL_PER_HOST, 4);
        let pending = download("account:3").await;
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == 5).await.unwrap().jobs, 5);
        c.proxy().cancel(pending).await.unwrap();
        assert_eq!(finished(&mut signals, pending).await.0, "Canceled");
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == 4).await.unwrap().jobs, 4);
        drop(pipes);
    });
}

fn pending_job_runs_once_another_account_is_idle(h: &Harness) {
    let f = Fixture::new(h, Consent::all(FULL));
    let mut accounts = f.accounts.state();
    accounts.accounts.push(FakeAccounts::fake_account(2));
    accounts.accounts.push(FakeAccounts::fake_account(3));
    drop(accounts);
    f.accounts_changed();
    h.fake.add_file(b"/big", &vec![b'x'; 4 << 20]);
    block_on(async {
        let c = f.hello_client().await;
        let mut signals = c.signals();
        let probe = f.probe();
        testwait::eventually_async("accounts 2 and 3", async || {
            c.proxy().list_locations().await.unwrap().len() >= 3
        })
        .await;
        let mut pipes = Vec::new();
        let mut download = async |loc: &str| {
            let (reader, writer) = std::io::pipe().unwrap();
            let job = c.proxy().download(loc, b"/big", Fd::from(writer.as_fd()), &no_opts()).await.unwrap();
            pipes.push(reader);
            job
        };
        for loc in [ACCOUNT_LOC, ACCOUNT_LOC, "account:2", "account:2"] {
            download(loc).await;
        }
        assert_eq!(POOL_PER_HOST, 4);
        let pending = download("account:3").await;
        assert_eq!(probe.wait_until(WAIT, |n| n.jobs == 5).await.unwrap().jobs, 5);
        assert!(wait_for(WAIT, || h.fake.live_backends() == 4).await);
        let readers: Vec<_> = pipes
            .into_iter()
            .map(|mut pipe| {
                std::thread::spawn(move || std::io::copy(&mut pipe, &mut std::io::sink()).unwrap())
            })
            .collect();
        assert_eq!(finished(&mut signals, pending).await.0, "");
        for reader in readers {
            assert_eq!(reader.join().unwrap(), 4 << 20);
        }
    });
}

fn idle_exit_after_a_tap(h: &Harness) {
    let mut f = Fixture::with_idle_exit(h, Consent::unknown(), Duration::from_millis(300));
    block_on(async {
        let c = f.hello_client().await;
        assert_eq!(f.prompt.state().shown, 1);
        c.close().await;
        drop(c);
        f.tap_prompt();
        assert_eq!(f.wait_exit(Duration::from_secs(5)).await, Some(ExitCode::SUCCESS));
        assert_eq!(f.stored_consent(), Consent::unknown(), "the bridge never decides");
    });
}

fn debug_output(h: &Harness) {
    let mut f = Fixture::new(h, Consent::all(FULL));
    let link = f.link().clone();
    assert_eq!(format!("{link:?}"), "CoreLink { closed: false }");
    let services = Services {
        accounts: Rc::new(f.accounts.clone()),
        prompt: Box::new(f.prompt.clone()),
        nearby: Box::new(f.nearby.clone()),
        launcher: Box::new(f.launcher.clone()),
        drives: Rc::new(f.drives.clone()),
        network: Rc::new(f.network.clone()),
    };
    assert_eq!(format!("{services:?}"), "Services { prompt_shown: false, .. }");
    let deps = Deps {
        ffi: h.ffi,
        listen: ListenAddress::parse("unix:path=/nowhere").unwrap(),
        services: Box::new(|_| panic!("never served")),
    };
    let text = format!("{deps:?}");
    assert!(text.starts_with("Deps { ffi: ") && text.ends_with(", .. }"), "{text}");
    assert!(text.contains("/nowhere"), "{text}");
    assert_eq!(f.stop(), Some(ExitCode::SUCCESS));
    assert_eq!(format!("{link:?}"), "CoreLink { closed: true }");
}
