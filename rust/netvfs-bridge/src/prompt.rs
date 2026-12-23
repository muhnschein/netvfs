// SPDX-License-Identifier: LGPL-2.1-or-later
//! Telling the user that a consumer asks for access to the accounts. The notification decides nothing: tapping it opens the request in Settings, where the user chooses per account.
//!
//! [`NotificationPrompt`] posts an `org.freedesktop.Notifications` notification "<DisplayName> wants to use your accounts" in the system's language with only the `default` action, reported through `ActionInvoked`. Unverified on device: lipstick on Sailfish OS 5.2 emitting `ActionInvoked` for a tap to a process owning no bus name; Settings › Accounts › App access always works.

use crate::Status;
use crate::ffi::AccessRequest;
use futures_lite::StreamExt;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use zbus::names::OwnedUniqueName;
use zbus::wire::Variant;
use zbus::{Connection, Message, MessageStream};

const SERVICE: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const INTERFACE: &str = "org.freedesktop.Notifications";
const DEFAULT: &str = "default";
const NEVER_EXPIRES: i32 = 0;
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

/// What became of a shown question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptEvent {
    /// The user tapped it.
    Opened,
    /// Closed without a tap, or could not be shown.
    Dismissed,
}

/// The consent question.
pub trait ConsentPrompt {
    /// Shows (or replaces) the question for `display_name`.
    fn show(&mut self, display_name: &str);
    /// Removes a shown question.
    fn withdraw(&mut self);
    /// Whether a question is shown and unanswered.
    fn is_shown(&self) -> bool;
    /// Withdraws a shown question before the bridge exits; ready once the withdrawal is sent.
    fn close(&mut self) -> Pin<Box<dyn Future<Output = ()>>> {
        self.withdraw();
        Box::pin(std::future::ready(()))
    }
}

#[derive(Debug, Default)]
struct Shared {
    shown: bool,
    generation: u64,
}

#[derive(Debug)]
enum Command {
    Show { generation: u64, display_name: String },
    Withdraw { generation: u64 },
    Close { done: oneshot::Sender<()> },
}

/// The question as a session-bus notification. Calls run on a task of their own: `show` returns at once and [`is_shown`](ConsentPrompt::is_shown) is true until answered, closed, withdrawn, or unpostable (reports [`PromptEvent::Dismissed`]). The shown notification's id is kept in a file, so a start after a crash closes the one left behind.
#[derive(Debug)]
pub struct NotificationPrompt {
    shared: Arc<Mutex<Shared>>,
    commands: mpsc::UnboundedSender<Command>,
}

impl NotificationPrompt {
    /// Starts the prompt on the current tokio runtime. `bus`: session bus (`None`: every question is dismissed); `shown`: file keeping the shown notification's id; `texts`: what the question for a display name says; `events` receives outcomes.
    pub fn start(
        bus: Option<Connection>,
        shown: PathBuf,
        texts: impl Fn(&str) -> Result<AccessRequest, Status> + Send + 'static,
        events: impl Fn(PromptEvent) + Send + 'static,
    ) -> Self {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (commands, receiver) = mpsc::unbounded_channel();
        let actor = Actor {
            bus,
            shown,
            texts: Box::new(texts),
            events: Box::new(events),
            shared: Arc::clone(&shared),
            generation: 0,
            id: 0,
            owner: None,
            signals: None,
        };
        let left_behind = kept_id(&actor.shown);
        tokio::spawn(actor.run(left_behind, receiver));
        Self { shared, commands }
    }

    fn request(&self, shown: bool, command: impl FnOnce(u64) -> Command) {
        let generation = {
            let mut shared = lock(&self.shared);
            shared.generation = shared.generation.wrapping_add(1);
            shared.shown = shown;
            shared.generation
        };
        self.commands.send(command(generation)).ok();
    }
}

impl ConsentPrompt for NotificationPrompt {
    fn show(&mut self, display_name: &str) {
        let display_name = display_name.to_owned();
        self.request(true, |generation| Command::Show { generation, display_name });
    }

    fn withdraw(&mut self) {
        if self.is_shown() {
            self.request(false, |generation| Command::Withdraw { generation });
        }
    }

    fn is_shown(&self) -> bool {
        lock(&self.shared).shown
    }

    fn close(&mut self) -> Pin<Box<dyn Future<Output = ()>>> {
        self.withdraw();
        let (done, closed) = oneshot::channel();
        self.commands.send(Command::Close { done }).ok();
        Box::pin(async move {
            drop(tokio::time::timeout(NOTIFY_TIMEOUT, closed).await);
        })
    }
}

impl Drop for NotificationPrompt {
    fn drop(&mut self) {
        self.withdraw();
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

type Texts = dyn Fn(&str) -> Result<AccessRequest, Status> + Send;

struct Actor {
    bus: Option<Connection>,
    shown: PathBuf,
    texts: Box<Texts>,
    events: Box<dyn Fn(PromptEvent) + Send>,
    shared: Arc<Mutex<Shared>>,
    generation: u64,
    id: u32,
    owner: Option<OwnedUniqueName>,
    signals: Option<MessageStream>,
}

impl Actor {
    async fn run(mut self, left_behind: Option<u32>, mut commands: mpsc::UnboundedReceiver<Command>) {
        if let Some(id) = left_behind {
            close_left_behind(self.bus.clone(), id, self.shown.clone()).await;
        }
        loop {
            tokio::select! {
                biased;
                command = commands.recv() => match command {
                    Some(Command::Show { generation, display_name }) => self.show(generation, &display_name).await,
                    Some(Command::Withdraw { generation }) => self.withdraw(generation).await,
                    Some(Command::Close { done }) => {
                        done.send(()).ok();
                        break;
                    }
                    None => break,
                },
                message = next_signal(&mut self.signals) => self.on_signal(&message),
            }
        }
    }

    async fn show(&mut self, generation: u64, display_name: &str) {
        self.generation = generation;
        let Some(bus) = self.bus.clone() else {
            return self.failed("no session bus");
        };
        if self.signals.is_none() {
            self.signals = subscribe(&bus).await;
        }
        let AccessRequest { heading, summary, body } = match (self.texts)(display_name) {
            Ok(texts) => texts,
            Err(status) => return self.failed(&status.message),
        };
        let hints =
            HashMap::from([("category", Variant::from("x-nemo.general")), ("urgency", Variant::U8(1))]);
        let actions: &[&str] = &[DEFAULT, ""];
        let body = (heading, self.id, "", summary, body, actions, hints, NEVER_EXPIRES);
        let call = bus.call_method(Some(SERVICE), PATH, Some(INTERFACE), "Notify", &body);
        match tokio::time::timeout(NOTIFY_TIMEOUT, call).await {
            Ok(Ok(reply)) => match reply.body().deserialize::<u32>() {
                Ok(id) => {
                    if id != self.id {
                        remember(&self.shown, id);
                    }
                    self.id = id;
                    self.owner = reply.header().sender().map(|name| name.to_owned().into());
                }
                Err(e) => self.failed(&e.to_string()),
            },
            Ok(Err(e)) => self.failed(&e.to_string()),
            Err(_elapsed) => self.failed("no answer in time"),
        }
    }

    fn failed(&self, reason: &str) {
        crate::log::warning(format_args!("Cannot post the consent notification: {reason}"));
        self.finish(PromptEvent::Dismissed);
    }

    fn finish(&self, event: PromptEvent) {
        let current = {
            let mut shared = lock(&self.shared);
            let current = shared.generation == self.generation;
            if current {
                shared.shown = false;
            }
            current
        };
        if current {
            (self.events)(event);
        }
    }

    async fn withdraw(&mut self, generation: u64) {
        self.generation = generation;
        let id = std::mem::take(&mut self.id);
        if let (Some(bus), true) = (&self.bus, id != 0)
            && close_notification(bus, id).await
        {
            forget(&self.shown);
        }
    }

    fn on_signal(&mut self, message: &Message) {
        let header = message.header();
        if self.id == 0 || self.owner.as_deref() != header.sender() {
            return;
        }
        let body = message.body();
        let event = match header.member().map(zbus::names::MemberName::as_str) {
            Some("ActionInvoked") => match body.deserialize::<(u32, String)>() {
                Ok((id, action)) if id == self.id => {
                    if action == DEFAULT {
                        PromptEvent::Opened
                    } else {
                        PromptEvent::Dismissed
                    }
                }
                _ => return,
            },
            Some("NotificationClosed") => match body.deserialize::<(u32, u32)>() {
                Ok((id, _reason)) if id == self.id => PromptEvent::Dismissed,
                _ => return,
            },
            _ => return,
        };
        self.id = 0;
        forget(&self.shown);
        self.finish(event);
    }
}

fn kept_id(shown: &Path) -> Option<u32> {
    let text = std::fs::read_to_string(shown).ok()?;
    match text.trim().parse::<u32>() {
        Ok(id) if id != 0 => Some(id),
        _ => {
            forget(shown);
            None
        }
    }
}

async fn close_left_behind(bus: Option<Connection>, id: u32, shown: PathBuf) {
    if let Some(bus) = bus
        && close_notification(&bus, id).await
    {
        forget(&shown);
    }
}

async fn close_notification(bus: &Connection, id: u32) -> bool {
    let sent = async {
        let message = Message::method_call(PATH, "CloseNotification")
            .destination(SERVICE)
            .interface(INTERFACE)
            .with_flags(zbus::message::Flags::NO_REPLY_EXPECTED)
            .build(&id)?;
        bus.send(&message).await
    };
    match sent.await {
        Ok(()) => true,
        Err(e) => {
            crate::log::warning(format_args!("Cannot withdraw the consent notification: {e}"));
            false
        }
    }
}

fn remember(shown: &Path, id: u32) {
    let saved = shown.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| {
        crate::savefile::save(shown, id.to_string().as_bytes(), crate::savefile::Mode::KeepOrDefault)
    });
    if let Err(e) = saved {
        crate::log::warning(format_args!("Cannot keep the consent notification's id: {e}"));
    }
}

fn forget(shown: &Path) {
    std::fs::remove_file(shown).ok();
}

async fn subscribe(bus: &Connection) -> Option<MessageStream> {
    let rule = format!("type='signal',sender='{SERVICE}',path='{PATH}',interface='{INTERFACE}'");
    match MessageStream::for_match_rule(rule.as_str(), bus, None).await {
        Ok(stream) => Some(stream),
        Err(e) => {
            crate::log::warning(format_args!("Cannot watch the consent notification: {e}"));
            None
        }
    }
}

async fn next_signal(signals: &mut Option<MessageStream>) -> Message {
    loop {
        let Some(stream) = signals else {
            return std::future::pending().await;
        };
        match stream.next().await {
            Some(Ok(message)) => return message,
            Some(Err(_)) => (),
            None => *signals = None,
        }
    }
}
