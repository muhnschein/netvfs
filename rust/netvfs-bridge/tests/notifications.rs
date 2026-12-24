// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::panic
)]

use futures_lite::StreamExt;
use netvfs_bridge::Status;
use netvfs_bridge::consent::{Choice, Consent, ConsentStore, Level, NewAccounts};
use netvfs_bridge::ffi::AccessRequest;
use netvfs_bridge::prompt::{ConsentPrompt, NotificationPrompt, PromptEvent};
use netvfs_bridge::testing::{BridgeRun, WAIT, wait_for, wait_signal};
use netvfs_bridge::testutil::{TempDir, TestBus, TestChild};
use netvfs_bridge_proto::{Signal, SignalStream};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use zbus::message::Type;
use zbus::names::BusName;
use zbus::wire::OwnedVariant;
use zbus::{Connection, Message, MessageStream};

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const INTERFACE: &str = "org.freedesktop.Notifications";

type NotifyArgs = (String, u32, String, String, String, Vec<String>, HashMap<String, OwnedVariant>, i32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Id,
    Error,
    NotAnId,
}

struct Fake {
    conn: Connection,
    calls: mpsc::UnboundedReceiver<Message>,
    answer: Arc<Mutex<Answer>>,
}

impl Fake {
    async fn start(bus: &TestBus) -> Self {
        let conn = bus.connect().await;
        conn.request_name(SERVICE).await.unwrap();
        let (sender, calls) = mpsc::unbounded_channel();
        let answer = Arc::new(Mutex::new(Answer::Id));
        let mut stream = MessageStream::from(&conn);
        let (server, mode) = (conn.clone(), Arc::clone(&answer));
        tokio::spawn(async move {
            let mut next = 7_u32;
            while let Some(Ok(message)) = stream.next().await {
                if message.message_type() != Type::MethodCall {
                    continue;
                }
                if message.header().member().unwrap().as_str() == "Notify" {
                    let args: NotifyArgs = message.body().deserialize().unwrap();
                    let header = message.header();
                    let mode = *mode.lock().unwrap();
                    match mode {
                        Answer::Id if args.1 != 0 => server.reply(&header, &args.1).await.unwrap(),
                        Answer::Id => {
                            server.reply(&header, &next).await.unwrap();
                            next += 1;
                        }
                        Answer::Error => {
                            server.reply_error(&header, "org.example.Failed", &"no").await.unwrap();
                        }
                        Answer::NotAnId => server.reply(&header, &"seven").await.unwrap(),
                    }
                }
                sender.send(message).unwrap();
            }
        });
        Self { conn, calls, answer }
    }

    async fn next_call(&mut self) -> Message {
        tokio::time::timeout(WAIT, self.calls.recv()).await.unwrap().unwrap()
    }

    async fn notify(&mut self) -> NotifyArgs {
        let call = self.next_call().await;
        assert_eq!(call.header().member().unwrap().as_str(), "Notify");
        call.body().deserialize().unwrap()
    }

    async fn close(&mut self) -> u32 {
        let call = self.next_call().await;
        assert_eq!(call.header().member().unwrap().as_str(), "CloseNotification");
        assert!(call.header().primary().flags().contains(zbus::message::Flags::NO_REPLY_EXPECTED));
        call.body().deserialize().unwrap()
    }

    async fn action(&self, id: u32, action: &str) {
        emit(&self.conn, None, "ActionInvoked", &(id, action)).await;
    }

    async fn closed(&self, id: u32) {
        emit(&self.conn, None, "NotificationClosed", &(id, 2_u32)).await;
    }
}

async fn emit<B>(conn: &Connection, to: Option<&str>, member: &str, body: &B)
where
    B: zbus::export::serde::Serialize + zbus::wire::DynamicType,
{
    conn.emit_signal(to.map(|n| BusName::try_from(n).unwrap()), PATH, INTERFACE, member, body).await.unwrap();
}

struct Setup {
    bus: TestBus,
    fake: Fake,
    prompt: NotificationPrompt,
    client: Connection,
    events: mpsc::UnboundedReceiver<PromptEvent>,
    shown: PathBuf,
    _dir: TempDir,
}

fn texts(app: &str) -> Result<AccessRequest, Status> {
    if app == "unreadable" {
        return Err(Status::internal("no texts"));
    }
    Ok(AccessRequest {
        heading: "Pääsy".to_owned(),
        summary: format!("{app} haluaa"),
        body: "Kosketa".to_owned(),
    })
}

fn start_keeping(
    bus: Option<Connection>,
    shown: PathBuf,
) -> (NotificationPrompt, mpsc::UnboundedReceiver<PromptEvent>) {
    let (sender, events) = mpsc::unbounded_channel();
    let prompt = NotificationPrompt::start(bus, shown, texts, move |event| {
        sender.send(event).ok();
    });
    (prompt, events)
}

fn start(
    bus: Option<Connection>,
    dir: &TempDir,
) -> (NotificationPrompt, mpsc::UnboundedReceiver<PromptEvent>) {
    start_keeping(bus, dir.join("cache/notification"))
}

async fn setup_with(kept: Option<&str>) -> Option<Setup> {
    let bus = TestBus::start()?;
    let fake = Fake::start(&bus).await;
    let client = bus.connect().await;
    let dir = TempDir::new();
    let shown = dir.join("cache/notification");
    if let Some(kept) = kept {
        std::fs::create_dir_all(dir.join("cache")).unwrap();
        std::fs::write(&shown, kept).unwrap();
    }
    let (prompt, events) = start_keeping(Some(client.clone()), shown.clone());
    Some(Setup { bus, fake, prompt, client, events, shown, _dir: dir })
}

async fn setup() -> Option<Setup> {
    setup_with(None).await
}

fn kept(shown: &Path) -> Option<String> {
    std::fs::read_to_string(shown).ok()
}

async fn forgotten(shown: &Path) {
    assert!(wait_for(WAIT, || !shown.exists()).await, "still kept: {:?}", kept(shown));
}

async fn next_event(events: &mut mpsc::UnboundedReceiver<PromptEvent>) -> PromptEvent {
    tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn a_tap_opens() {
    let Some(mut s) = setup().await else { return };
    assert!(!s.prompt.is_shown());
    s.prompt.show("Lautta");
    assert!(s.prompt.is_shown());
    let (app, replaces, icon, summary, body, actions, hints, timeout) = s.fake.notify().await;
    assert_eq!(
        (app.as_str(), replaces, icon.as_str(), summary.as_str(), body.as_str(), timeout),
        ("Pääsy", 0, "", "Lautta haluaa", "Kosketa", 0)
    );
    assert_eq!(actions, ["default", ""]);
    assert_eq!(hints.len(), 2);
    assert_eq!(String::try_from(hints["category"].try_clone().unwrap()).unwrap(), "x-nemo.general");
    assert_eq!(u8::try_from(&hints["urgency"]).unwrap(), 1);
    s.fake.action(7, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
    assert!(!s.prompt.is_shown());

    for (id, action) in [(8, "allow"), (9, "")] {
        s.prompt.show("Lautta");
        assert_eq!(s.fake.notify().await.1, 0);
        s.fake.action(id, action).await;
        assert_eq!(next_event(&mut s.events).await, PromptEvent::Dismissed);
        assert!(!s.prompt.is_shown());
    }
}

#[tokio::test]
async fn closed_and_stale_signals() {
    let Some(mut s) = setup().await else { return };
    s.prompt.show("A");
    s.fake.notify().await;
    s.fake.closed(6).await;
    s.fake.action(8, "").await;
    s.fake.action(0, "").await;
    emit(&s.fake.conn, None, "ActionInvoked", &7_u32).await;
    emit(&s.fake.conn, None, "NotificationClosed", &(7_u32, "x")).await;
    emit(&s.fake.conn, None, "ActionInvoked2", &(7_u32, "default")).await;
    s.fake.action(7, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
    s.prompt.show("A");
    s.fake.notify().await;
    s.fake.closed(7).await;
    s.fake.closed(8).await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Dismissed);
    assert!(!s.prompt.is_shown());
    s.fake.action(8, "default").await;
    s.prompt.show("A");
    s.fake.notify().await;
    s.fake.action(9, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
    assert_eq!(s.events.try_recv(), Err(mpsc::error::TryRecvError::Empty));
}

#[tokio::test]
async fn withdraw_closes_the_notification() {
    let Some(mut s) = setup().await else { return };
    s.prompt.withdraw();
    s.prompt.show("A");
    s.fake.notify().await;
    s.prompt.withdraw();
    assert!(!s.prompt.is_shown());
    assert_eq!(s.fake.close().await, 7);
    s.prompt.withdraw();
    s.fake.action(7, "default").await;
    s.prompt.show("A");
    assert_eq!(s.fake.notify().await.1, 0);
    s.fake.action(8, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);

    s.prompt.show("B");
    s.prompt.withdraw();
    assert!(!s.prompt.is_shown());
    s.fake.notify().await;
    assert_eq!(s.fake.close().await, 9);
    s.fake.action(9, "default").await;

    s.prompt.show("C");
    s.fake.notify().await;
    drop(s.prompt);
    assert_eq!(s.fake.close().await, 10);
    s.events.try_recv().unwrap_err();
}

#[tokio::test]
async fn the_shown_id_is_kept_until_answered_or_withdrawn() {
    let Some(mut s) = setup().await else { return };
    s.prompt.show("A");
    s.fake.notify().await;
    assert!(wait_for(WAIT, || kept(&s.shown).is_some()).await);
    assert_eq!(kept(&s.shown).as_deref(), Some("7"));
    s.prompt.withdraw();
    assert_eq!(s.fake.close().await, 7);
    forgotten(&s.shown).await;

    s.prompt.show("A");
    s.fake.notify().await;
    assert!(wait_for(WAIT, || kept(&s.shown).is_some()).await);
    assert_eq!(kept(&s.shown).as_deref(), Some("8"));
    s.fake.action(8, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
    assert_eq!(kept(&s.shown), None);

    s.prompt.show("A");
    s.fake.notify().await;
    assert!(wait_for(WAIT, || kept(&s.shown).is_some()).await);
    s.fake.closed(9).await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Dismissed);
    assert_eq!(kept(&s.shown), None);
}

#[tokio::test]
async fn a_start_closes_the_notification_left_behind() {
    let Some(mut s) = setup_with(Some("41\n")).await else { return };
    assert_eq!(s.fake.close().await, 41);
    forgotten(&s.shown).await;
    s.prompt.show("A");
    assert_eq!(s.fake.notify().await.1, 0);
}

#[tokio::test]
async fn an_unreadable_id_left_behind_is_dropped_without_a_call() {
    for kept in ["seven", "0"] {
        let Some(mut s) = setup_with(Some(kept)).await else { return };
        forgotten(&s.shown).await;
        s.prompt.show("A");
        assert_eq!(s.fake.next_call().await.header().member().unwrap().as_str(), "Notify", "{kept}");
    }
}

#[tokio::test]
async fn without_a_bus_the_id_left_behind_stays_for_a_later_start() {
    let dir = TempDir::new();
    let shown = dir.join("notification");
    std::fs::write(&shown, "41").unwrap();
    let (mut prompt, mut events) = start_keeping(None, shown.clone());
    prompt.show("A");
    assert_eq!(next_event(&mut events).await, PromptEvent::Dismissed);
    assert_eq!(kept(&shown).as_deref(), Some("41"));
}

#[tokio::test]
async fn close_returns_once_the_withdrawal_is_sent() {
    let Some(mut s) = setup().await else { return };
    s.prompt.show("A");
    s.fake.notify().await;
    tokio::time::timeout(WAIT, s.prompt.close()).await.unwrap();
    assert_eq!(kept(&s.shown), None);
    assert_eq!(s.fake.close().await, 7);
    let Some(mut idle) = setup().await else { return };
    tokio::time::timeout(WAIT, idle.prompt.close()).await.unwrap();
    tokio::time::timeout(Duration::from_millis(300), idle.fake.calls.recv()).await.unwrap_err();
}

#[tokio::test]
async fn show_replaces() {
    let Some(mut s) = setup().await else { return };
    s.prompt.show("A");
    s.fake.notify().await;
    s.prompt.show("B");
    let args = s.fake.notify().await;
    assert_eq!((args.1, args.3.as_str()), (7, "B haluaa"));
    s.fake.action(7, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
}

#[tokio::test]
async fn other_senders_are_ignored() {
    let Some(mut s) = setup().await else { return };
    s.prompt.show("A");
    s.fake.notify().await;
    let other = s.bus.connect().await;
    let to = s.client.unique_name().unwrap().to_string();
    emit(&other, Some(&to), "ActionInvoked", &(7_u32, "default")).await;
    emit(&other, None, "ActionInvoked", &(7_u32, "default")).await;
    emit(&other, Some(&to), "NotificationClosed", &(7_u32, 1_u32)).await;
    other
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus.Peer"),
            "Ping",
            &(),
        )
        .await
        .unwrap();
    assert!(s.prompt.is_shown());
    s.fake.action(7, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
}

#[tokio::test]
async fn failures_dismiss() {
    let Some(mut s) = setup().await else { return };
    for answer in [Answer::Error, Answer::NotAnId] {
        *s.fake.answer.lock().unwrap() = answer;
        s.prompt.show("A");
        assert!(s.prompt.is_shown());
        assert_eq!(next_event(&mut s.events).await, PromptEvent::Dismissed);
        assert!(!s.prompt.is_shown());
        s.fake.notify().await;
    }
    *s.fake.answer.lock().unwrap() = Answer::Id;
    s.prompt.show("A");
    s.fake.notify().await;
    s.fake.action(7, "default").await;
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Opened);
}

#[tokio::test]
async fn a_question_without_texts_is_dismissed_unposted() {
    let Some(mut s) = setup().await else { return };
    s.prompt.show("unreadable");
    assert_eq!(next_event(&mut s.events).await, PromptEvent::Dismissed);
    assert!(!s.prompt.is_shown());
    s.prompt.show("A");
    assert_eq!(s.fake.notify().await.3, "A haluaa");
}

#[tokio::test]
async fn no_service() {
    let Some(bus) = TestBus::start() else { return };
    let dir = TempDir::new();
    let (mut prompt, mut events) = start(Some(bus.connect().await), &dir);
    prompt.show("A");
    assert_eq!(next_event(&mut events).await, PromptEvent::Dismissed);
    assert!(!prompt.is_shown());
    prompt.show("A");
    prompt.withdraw();
    prompt.show("A");
    assert_eq!(next_event(&mut events).await, PromptEvent::Dismissed);
    assert!(!prompt.is_shown());
    prompt.show("A");
    assert_eq!(next_event(&mut events).await, PromptEvent::Dismissed);
    assert_eq!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty));
}

#[tokio::test]
async fn no_bus() {
    let dir = TempDir::new();
    let (mut prompt, mut events) = start(None, &dir);
    prompt.show("A");
    assert_eq!(next_event(&mut events).await, PromptEvent::Dismissed);
    assert!(!prompt.is_shown());
    prompt.withdraw();
    prompt.show("A");
    prompt.withdraw();
    prompt.show("A");
    assert_eq!(next_event(&mut events).await, PromptEvent::Dismissed);
    assert_eq!(events.try_recv(), Err(mpsc::error::TryRecvError::Empty));
}

const BRIDGE: &str = env!("CARGO_BIN_EXE_netvfs-bridge");

type OnBus = (TestBus, Fake, BridgeRun, TestChild, netvfs_bridge_proto::Connection);

async fn bridge_on_bus() -> Option<OnBus> {
    bridge_speaking("en_GB.UTF-8").await
}

async fn bridge_speaking(lang: &str) -> Option<OnBus> {
    if ["NETVFS_BRIDGE_FFI", "NETVFS_BACKEND_PATH", "NETVFS_TRANSLATIONS"]
        .iter()
        .any(|v| std::env::var_os(v).is_none())
    {
        return None;
    }
    let bus = TestBus::start()?;
    let fake = Fake::start(&bus).await;
    let mut run = BridgeRun::new(Path::new(BRIDGE), "notified");
    run.with_session_bus(bus.address());
    run.command.env_remove("LANGUAGE").env_remove("LC_ALL").env_remove("LC_MESSAGES").env("LANG", lang);
    let child = run.spawn();
    let client = run.client().await;
    client.proxy().hello("notifications").await.unwrap();
    assert_eq!(client.proxy().get_consent().await.unwrap(), "unknown");
    Some((bus, fake, run, child, client))
}

fn stored(run: &BridgeRun) -> Consent {
    ConsentStore::new(run.consent_file()).consent(&run.consumer)
}

async fn consent_changed(signals: &mut SignalStream) -> String {
    match wait_signal(signals, WAIT, |s| matches!(s, Signal::ConsentChanged(_))).await {
        Some(Signal::ConsentChanged(consent)) => consent,
        other => panic!("{other:?}"),
    }
}

async fn logged(run: &BridgeRun, text: &str) {
    let seen = wait_for(WAIT, || run.log().contains(text)).await;
    assert!(seen, "not logged: {text}\n{}", run.log());
}

#[tokio::test]
async fn a_tapped_notification_opens_the_request() {
    let Some((_bus, mut fake, run, _child, client)) = bridge_on_bus().await else { return };
    client.proxy().request_consent().await.unwrap();
    let (heading, _, _, summary, body, actions, _, _) = fake.notify().await;
    assert_eq!(
        (heading.as_str(), summary.as_str(), body.as_str()),
        ("App access", "Process test wants to use your accounts", "Tap to choose what it can access")
    );
    assert_eq!(actions, ["default", ""]);
    fake.action(7, "default").await;
    logged(&run, "Cannot open the access request").await;
    assert_eq!(stored(&run), Consent::unknown(), "the bridge never decides");
    assert_eq!(client.proxy().get_consent().await.unwrap(), "unknown");
    client.proxy().request_consent().await.unwrap();
    assert_eq!(fake.notify().await.1, 0, "asked again until decided");
}

#[tokio::test]
async fn the_request_speaks_the_phones_language() {
    for (lang, expected) in [
        (
            "fi_FI.UTF-8",
            (
                "Sovellusten käyttöoikeudet",
                "Process test haluaa käyttää tilejäsi",
                "Valitse koskettamalla, mihin se pääsee",
            ),
        ),
        (
            "pt_BR.UTF-8",
            (
                "Acesso de aplicativos",
                "Process test solicita acesso às suas contas",
                "Toque para escolher o que o aplicativo pode acessar",
            ),
        ),
    ] {
        let Some((_bus, mut fake, _run, _child, client)) = bridge_speaking(lang).await else { return };
        client.proxy().request_consent().await.unwrap();
        let (heading, _, _, summary, body, ..) = fake.notify().await;
        assert_eq!((heading.as_str(), summary.as_str(), body.as_str()), expected, "{lang}");
    }
}

#[tokio::test]
async fn a_decision_in_settings_withdraws_the_request() {
    let Some((_bus, mut fake, run, _child, client)) = bridge_on_bus().await else { return };
    let mut signals = client.signals();
    client.proxy().request_consent().await.unwrap();
    fake.notify().await;
    let decided =
        Consent { new_accounts: Some(NewAccounts::Ask), accounts: [(1, Choice::Allow(Level::Read))].into() };
    ConsentStore::new(run.consent_file()).set_consent(&run.consumer, &decided).unwrap();
    assert_eq!(consent_changed(&mut signals).await, "decided");
    assert_eq!(fake.close().await, 7);
    assert_eq!(client.proxy().get_consent().await.unwrap(), "decided");
    client.proxy().request_consent().await.unwrap();
    tokio::time::timeout(Duration::from_millis(300), fake.calls.recv()).await.unwrap_err();
}

#[tokio::test]
async fn a_closed_notification_leaves_consent_unknown() {
    let Some((_bus, mut fake, run, _child, client)) = bridge_on_bus().await else { return };
    let mut signals = client.signals();
    client.proxy().request_consent().await.unwrap();
    fake.notify().await;
    fake.closed(7).await;
    let mut asked_again = None;
    for _ in 0..50 {
        client.proxy().request_consent().await.unwrap();
        if let Ok(Some(call)) = tokio::time::timeout(Duration::from_millis(100), fake.calls.recv()).await {
            asked_again = Some(call);
            break;
        }
    }
    let call = asked_again.expect("no second question after the dismissal");
    assert_eq!(call.header().member().unwrap().as_str(), "Notify");
    let (_, replaces, ..): NotifyArgs = call.body().deserialize().unwrap();
    assert_eq!(replaces, 0);
    assert_eq!(stored(&run), Consent::unknown());
    assert_eq!(client.proxy().get_consent().await.unwrap(), "unknown");
    ConsentStore::new(run.consent_file()).set_consent(&run.consumer, &Consent::all(Choice::Deny)).unwrap();
    assert_eq!(consent_changed(&mut signals).await, "decided");
    assert_eq!(fake.close().await, 8);
}

fn terminate(child: &mut TestChild) {
    let pid = child.child().id().to_string();
    assert!(std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
}

fn kept_by(run: &BridgeRun) -> PathBuf {
    run.dir.join(&format!("home/.cache/netvfs/bridge/{}/notification", run.consumer))
}

#[tokio::test]
async fn sigterm_withdraws_the_request_and_exits() {
    let Some((_bus, mut fake, run, mut child, client)) = bridge_on_bus().await else { return };
    client.proxy().request_consent().await.unwrap();
    fake.notify().await;
    assert!(wait_for(WAIT, || kept(&kept_by(&run)).is_some()).await);
    assert_eq!(kept(&kept_by(&run)).as_deref(), Some("7"));
    terminate(&mut child);
    assert_eq!(fake.close().await, 7);
    let mut status = None;
    let exited = wait_for(WAIT, || {
        status = child.child().try_wait().unwrap();
        status.is_some()
    });
    assert!(exited.await, "the bridge still runs after SIGTERM\n{}", run.log());
    assert!(status.unwrap().success(), "{status:?}\n{}", run.log());
    assert_eq!(kept(&kept_by(&run)), None);
}

#[tokio::test]
async fn a_restart_closes_the_request_a_killed_bridge_left_behind() {
    let Some((_bus, mut fake, mut run, mut child, client)) = bridge_on_bus().await else { return };
    client.proxy().request_consent().await.unwrap();
    fake.notify().await;
    assert!(wait_for(WAIT, || kept(&kept_by(&run)).is_some()).await);
    child.child().kill().unwrap();
    child.child().wait().unwrap();
    drop(client);
    std::fs::remove_file(&run.socket).unwrap();
    let _restarted = run.spawn();
    assert_eq!(fake.close().await, 7);
    assert!(wait_for(WAIT, || kept(&kept_by(&run)).is_none()).await);
}
