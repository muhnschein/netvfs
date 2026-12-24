// SPDX-License-Identifier: LGPL-2.1-or-later
use std::pin::pin;

use netvfs_vfs::{Entry, EntryFlags, EntryType, ErrorName, ListSink, Status};

use super::*;
use crate::fake::{self, FT, Peer, Req, close_body, created_body, pair};
use crate::msg::file::FileId;
use crate::wire::Writer;

const T: Duration = Duration::from_secs(20);
const TREE: Target = Target { tree_id: 3, encrypt: false };
const REPARSE: u32 = 0x0020_0000;
const SAMBA: u32 = 0x536D_4261;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shows {
    Folder,
    Link,
}

pub(crate) struct Share {
    shows: Shows,
    folders: Vec<&'static str>,
    files: Vec<&'static str>,
    links: Vec<(&'static str, &'static str)>,
    unreadable: &'static str,
    unlistable: Option<&'static str>,
    above_root: u64,
    open: Vec<(String, bool)>,
    listed: Vec<String>,
}

impl Share {
    fn new(
        shows: Shows,
        folders: &[&'static str],
        files: &[&'static str],
        links: &[(&'static str, &'static str)],
    ) -> Self {
        Self {
            shows,
            folders: folders.to_vec(),
            files: files.to_vec(),
            links: links.to_vec(),
            unreadable: "none",
            unlistable: None,
            above_root: 100,
            open: vec![],
            listed: vec![],
        }
    }

    fn resolved(&self, path: &str) -> String {
        let mut at = String::new();
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            at = join(&at, part);
            if let Some((_, to)) = self.links.iter().find(|(from, _)| *from == at) {
                at = (*to).to_owned();
            }
        }
        at
    }

    fn id(&self, path: &str) -> u64 {
        let at = self.resolved(path);
        let of = self.folders.iter().chain(&self.files).position(|p| *p == at);
        of.map_or(7, |i| u64::try_from(i).unwrap().saturating_add(100))
    }

    fn is_folder(&self, path: &str) -> bool {
        let at = self.resolved(path);
        at.is_empty() || self.folders.iter().any(|f| *f == at)
    }

    fn is_link(&self, path: &str) -> bool {
        let at = join(&self.resolved(above(path)), last(path));
        self.links.iter().any(|(from, _)| *from == at)
    }

    fn inside(&self, path: &str) -> Vec<&'static str> {
        let at = self.resolved(path);
        let all = self.folders.iter().chain(&self.files).chain(self.links.iter().map(|(from, _)| from));
        all.filter(|p| above(p) == at && !p.is_empty()).copied().collect()
    }

    fn records(&self, path: &str, room: usize) -> Vec<u8> {
        let at = self.resolved(path);
        let above = if at.is_empty() { self.above_root } else { self.id(above(&at)) };
        let mut shown = vec![(".", self.id(&at), 0x10), ("..", above, 0x10)];
        for p in self.inside(&at) {
            shown.push((last(p), self.id(p), if self.is_folder(p) { 0x10 } else { 0x20 }));
        }
        let mut out: Vec<Vec<u8>> = vec![];
        for (name, id, attributes) in shown {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let mut r = vec![0u8; name.len().saturating_add(104).next_multiple_of(8)];
            r[24..32].copy_from_slice(&FT.to_le_bytes());
            r[56..60].copy_from_slice(&u32::to_le_bytes(attributes));
            r[60..64].copy_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
            r[96..104].copy_from_slice(&id.to_le_bytes());
            r[104..][..name.len()].copy_from_slice(&name);
            if out.concat().len().saturating_add(r.len()) > room {
                break;
            }
            out.push(r);
        }
        let more = out.len().saturating_sub(1);
        for r in out.iter_mut().take(more) {
            let len = u32::try_from(r.len()).unwrap();
            r[..4].copy_from_slice(&len.to_le_bytes());
        }
        buffer(&out.concat())
    }

    fn create(&mut self, b: &[u8]) -> std::result::Result<(u32, usize), NtStatus> {
        let (access, options) = (le32(&b[24..28]), le32(&b[40..44]));
        let len = usize::from(u16::from_le_bytes([b[46], b[47]]));
        let name: Vec<u16> = b[56..][..len].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let path = String::from_utf16_lossy(&name);
        let itself = self.shows == Shows::Link && options & REPARSE != 0 && self.is_link(&path);
        if itself && access & access::READ_DATA != 0 {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        let folder = self.is_folder(&path);
        if !folder && !self.files.contains(&self.resolved(&path).as_str()) {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        if path == self.unreadable && access & access::READ_DATA != 0 {
            return Err(NtStatus::ACCESS_DENIED);
        }
        if folder && !itself && options & options::NON_DIRECTORY != 0 {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }
        if !folder && options & options::DIRECTORY != 0 {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }
        self.open.push((path, itself));
        let attributes = if itself {
            0x400
        } else if folder {
            0x10
        } else {
            0x20
        };
        Ok((attributes, self.open.len().saturating_sub(1)))
    }

    fn remove(&mut self, (path, itself): &(String, bool)) -> std::result::Result<Vec<u8>, NtStatus> {
        if !itself && self.is_folder(path) && !self.inside(path).is_empty() {
            return Err(NtStatus::DIRECTORY_NOT_EMPTY);
        }
        self.links.retain(|(from, _)| from != path);
        self.folders.retain(|p| p != path);
        self.files.retain(|p| p != path);
        Ok(vec![2, 0])
    }

    pub(crate) fn answer(&mut self, reqs: &[Req]) -> Vec<Vec<u8>> {
        let mut opened = Err(NtStatus::FILE_CLOSED);
        let msgs = reqs
            .iter()
            .map(|req| {
                let b = req.body();
                let body = match req.command() {
                    Command::Create => match self.create(b) {
                        Ok((attributes, at)) => {
                            opened = Ok(at);
                            Ok(created_body(attributes, 0, [u8::try_from(at % 250).unwrap(); 16]))
                        }
                        Err(status) => {
                            opened = Err(status);
                            Err(status)
                        }
                    },
                    Command::QueryDirectory if b[3] == 0 => Err(NtStatus::NO_MORE_FILES),
                    Command::QueryDirectory => opened.and_then(|at| {
                        let (path, _) = self.open[at].clone();
                        let room = usize::try_from(le32(&b[28..32])).unwrap();
                        if room > DOTS_BUFFER {
                            if self.unlistable == Some(path.as_str()) {
                                return Err(NtStatus::ACCESS_DENIED);
                            }
                            self.listed.push(path.clone());
                        }
                        Ok(self.records(&path, room))
                    }),
                    Command::QueryInfo if b[2..4] == [2, 8] => opened.map(|_| object_id(SAMBA)),
                    Command::QueryInfo => opened
                        .map(|_| buffer(&[0x400u32.to_le_bytes(), 0xA000_000Cu32.to_le_bytes()].concat())),
                    Command::SetInfo => opened.and_then(|at| {
                        let open = self.open[at].clone();
                        self.remove(&open)
                    }),
                    Command::Close if related(req) => opened.map(|_| close_body()),
                    Command::Close => Ok(close_body()),
                    other => panic!("{other:?}"),
                };
                match body {
                    Ok(body) => fake::response(req, NtStatus::SUCCESS, &body, 8),
                    Err(status) => fake::error(req, status, 8),
                }
            })
            .collect();
        fake::chain(msgs)
    }
}

fn related(req: &Req) -> bool {
    let id: FileId = req.body()[8..24].try_into().unwrap();
    id == RELATED_FILE_ID
}

fn buffer(info: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(9).u16(72).u32(u32::try_from(info.len()).unwrap()).bytes(info);
    w.into_vec()
}

fn object_id(magic: u32) -> Vec<u8> {
    let mut info = vec![0u8; 64];
    info[16..20].copy_from_slice(&magic.to_le_bytes());
    buffer(&info)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_owned() } else { format!(r"{dir}\{name}") }
}

fn above(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(dir, _)| dir)
}

fn last(path: &str) -> &str {
    path.rsplit_once('\\').map_or(path, |(_, name)| name)
}

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

async fn started() -> (Conn, Peer) {
    let (client, peer) = pair().await;
    let conn = Conn::start(client, T);
    conn.set_limits(1 << 20, true);
    conn.grant(512);
    (conn, peer)
}

pub(crate) async fn on<T>(peer: &mut Peer, share: &mut Share, call: impl Future<Output = T>) -> T {
    let mut call = pin!(call);
    loop {
        tokio::select! {
            biased;
            r = &mut call => return r,
            reqs = peer.recv() => peer.send(&share.answer(&reqs), false).await,
        }
    }
}

#[derive(Default)]
pub(crate) struct Kinds(Vec<(String, EntryType, EntryType)>);

impl ListSink for Kinds {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        self.0.extend(
            batch.iter().map(|e| (String::from_utf8(e.name.clone()).unwrap(), e.kind, e.target_kind)),
        );
        true
    }
}

impl Kinds {
    pub(crate) fn linked(&self) -> Vec<&str> {
        self.of(EntryType::Symlink, EntryType::Directory)
    }

    fn either(&self) -> Vec<&str> {
        self.of(EntryType::Directory, EntryType::Directory)
    }

    fn of(&self, kind: EntryType, target: EntryType) -> Vec<&str> {
        self.0.iter().filter(|(_, k, t)| (*k, *t) == (kind, target)).map(|(name, ..)| name.as_str()).collect()
    }
}

async fn list(share: &mut Share, links: &Links, dir: &str) -> Kinds {
    let (conn, mut peer) = started().await;
    let mut kinds = Kinds::default();
    let c = CancelToken::new();
    let dir = units(dir);
    on(&mut peer, share, fs::list(&conn, TREE, Some(links), &dir, 10, &mut kinds, &c)).await.unwrap();
    kinds
}

async fn is_linked(share: &mut Share, links: &Links, path: &str) -> bool {
    let (conn, mut peer) = started().await;
    let c = CancelToken::new();
    let path = units(path);
    let info = on(&mut peer, share, fs::lstat(&conn, TREE, Some(links), &path, &c)).await.unwrap();
    info.is_link()
}

async fn remove_file(share: &mut Share, path: &str) -> Result<()> {
    let (conn, mut peer) = started().await;
    let c = CancelToken::new();
    let path = units(path);
    on(&mut peer, share, fs::remove_file(&conn, TREE, Some(&Links::default()), &path, &c)).await
}

pub(crate) fn music(shows: Shows) -> Share {
    Share::new(
        shows,
        &["", "Music", r"Music\Album", "Site", r"Site\real"],
        &[r"Music\Album\1.ogg", r"Site\index.html"],
        &[(r"Site\media", "Music"), (r"Site\pic", r"Site\index.html")],
    )
}

fn siblings(shows: Shows) -> Share {
    Share::new(shows, &["", "Music", "Other"], &[r"Music\a.ogg"], &[("Musik", "Music")])
}

const BOTH: [Shows; 2] = [Shows::Folder, Shows::Link];

#[tokio::test]
async fn a_linked_folder_is_listed_as_a_link_to_a_folder() {
    for shows in BOTH {
        let kinds = list(&mut music(shows), &Links::default(), "Site").await;
        let row = |name: &str, kind, target| (name.to_owned(), kind, target);
        assert_eq!(
            kinds.0,
            [
                row("index.html", EntryType::File, EntryType::Unknown),
                row("pic", EntryType::File, EntryType::Unknown),
                row("real", EntryType::Directory, EntryType::Unknown),
                row("media", EntryType::Symlink, EntryType::Directory),
            ],
            "{shows:?}"
        );
    }
}

#[tokio::test]
async fn folders_reached_through_a_link_are_listed_as_folders() {
    let kinds = list(&mut music(Shows::Folder), &Links::default(), r"Site\media").await;
    assert_eq!(kinds.0, [("Album".to_owned(), EntryType::Directory, EntryType::Unknown)]);
}

#[tokio::test]
async fn a_link_to_a_folder_beside_it_is_told_apart_only_where_the_server_shows_it() {
    let old = list(&mut siblings(Shows::Folder), &Links::default(), "").await;
    assert_eq!(old.either(), ["Music", "Musik"]);
    assert_eq!(old.linked(), [""; 0]);
    let new = list(&mut siblings(Shows::Link), &Links::default(), "").await;
    assert_eq!(new.linked(), ["Musik"]);
    assert_eq!(new.either(), [""; 0]);
}

#[tokio::test]
async fn two_links_to_one_folder_elsewhere_are_links() {
    for shows in BOTH {
        let links = &[(r"Site\a", "Music"), (r"Site\b", "Music")];
        let mut share = Share::new(shows, &["", "Music", "Site"], &[r"Music\1.ogg"], links);
        assert_eq!(list(&mut share, &Links::default(), "Site").await.linked(), ["a", "b"], "{shows:?}");
        assert!(is_linked(&mut share, &Links::default(), r"Site\b").await, "{shows:?}");
    }
}

#[tokio::test]
async fn a_link_to_the_share_root_is_a_link() {
    for shows in BOTH {
        for above_root in [0, 100] {
            let share = || {
                let links = &[(r"Docs\Site\all", ""), ("here", "")];
                let mut share = Share::new(
                    shows,
                    &["", "Docs", r"Docs\Site", r"Docs\Site\real"],
                    &[r"Docs\a.txt"],
                    links,
                );
                share.above_root = above_root;
                share
            };
            assert_eq!(list(&mut share(), &Links::default(), r"Docs\Site").await.linked(), ["all"]);
            assert_eq!(list(&mut share(), &Links::default(), "").await.linked(), ["here"]);
            for link in ["here", r"Docs\Site\all"] {
                assert!(is_linked(&mut share(), &Links::default(), link).await, "{shows:?} {link}");
            }
            for folder in ["", "Docs", r"Docs\Site\real"] {
                assert!(!is_linked(&mut share(), &Links::default(), folder).await, "{shows:?} {folder}");
            }
        }
    }
}

#[tokio::test]
async fn a_folder_that_cannot_be_looked_into_stays_a_folder() {
    let mut share = music(Shows::Folder);
    share.unreadable = r"Site\real";
    assert_eq!(list(&mut share, &Links::default(), "Site").await.linked(), ["media"]);
}

#[tokio::test]
async fn servers_without_file_ids_list_no_links() {
    let (conn, mut peer) = started().await;
    let c = CancelToken::new();
    let entry = DirEntry {
        name: units("a"),
        times: file::Times::default(),
        size: 0,
        attributes: attributes::DIRECTORY,
        ea_size: 0,
        file_id: 0,
    };
    let folders = [entry.clone(), DirEntry { name: units("b"), ..entry }];
    let mut share = Share::new(Shows::Folder, &["", "a", "b"], &[], &[]);
    let links = Links::default();
    let looked = among(&conn, TREE, &links, (&[], 0), &folders, &c);
    assert_eq!(on(&mut peer, &mut share, looked).await, Ok(vec![Shown::Folder; 2]));
}

#[tokio::test]
async fn lstat_describes_a_linked_folder_as_a_link() {
    for shows in BOTH {
        for (path, linked) in [
            ("", false),
            ("Music", false),
            ("Site", false),
            (r"Site\real", false),
            (r"Site\index.html", false),
            (r"Site\media", true),
            (r"Site\media\Album", false),
        ] {
            assert_eq!(
                is_linked(&mut music(shows), &Links::default(), path).await,
                linked,
                "{shows:?} {path}"
            );
        }
        assert!(is_linked(&mut siblings(shows), &Links::default(), "Musik").await);
        assert_eq!(is_linked(&mut siblings(shows), &Links::default(), "Music").await, shows == Shows::Folder);
        assert!(!is_linked(&mut siblings(shows), &Links::default(), "Other").await);
    }
}

#[tokio::test]
async fn each_of_three_names_of_one_folder_may_be_a_link() {
    let links = &[("Musik", "Music"), ("Musique", "Music")];
    let mut share = Share::new(Shows::Folder, &["", "Music"], &[], links);
    assert_eq!(list(&mut share, &Links::default(), "").await.either(), ["Music", "Musik", "Musique"]);
    for path in ["Music", "Musik", "Musique"] {
        assert!(is_linked(&mut share, &Links::default(), path).await, "{path}");
    }
}

#[tokio::test]
async fn lstat_looks_only_into_what_the_server_shows_as_a_folder() {
    let mut share = music(Shows::Link);
    is_linked(&mut share, &Links::default(), r"Site\index.html").await;
    assert_eq!(share.open.len(), 1);
    is_linked(&mut share, &Links::default(), r"Site\media").await;
    assert_eq!(share.open.len(), 3);
}

async fn is_unsettled(share: &mut Share, path: &str) -> bool {
    let (conn, mut peer) = started().await;
    let (c, links, path) = (CancelToken::new(), Links::default(), units(path));
    let info = on(&mut peer, share, fs::lstat(&conn, TREE, Some(&links), &path, &c)).await.unwrap();
    let entry = info.entry(vec![]);
    (entry.kind, entry.flags) == (EntryType::Directory, EntryFlags::TARGET_UNKNOWN)
}

#[tokio::test]
async fn a_folder_in_one_that_cannot_be_listed_may_be_a_link() {
    let mut share = music(Shows::Folder);
    assert!(!is_unsettled(&mut share, r"Site\real").await);
    share.unreadable = "Site";
    assert!(is_unsettled(&mut share, r"Site\media").await);
    assert!(is_unsettled(&mut share, r"Site\real").await);
    let mut share = siblings(Shows::Folder);
    share.unlistable = Some("");
    assert!(is_unsettled(&mut share, "Musik").await);
}

#[tokio::test]
async fn a_folder_without_two_names_of_one_folder_is_listed_once_for_lstat() {
    let links = Links::default();
    let mut share = music(Shows::Folder);
    assert!(!is_linked(&mut share, &links, r"Site\real").await);
    assert!(!is_linked(&mut share, &links, r"Site\real").await);
    assert_eq!(share.listed, ["Site"]);
    let links = Links::default();
    let mut share = music(Shows::Folder);
    list(&mut share, &links, "Site").await;
    assert!(!is_linked(&mut share, &links, r"Site\real").await);
    assert_eq!(share.listed, ["Site"]);
}

#[tokio::test]
async fn a_folder_with_two_names_of_one_folder_is_listed_for_each_lstat() {
    let links = Links::default();
    let mut share = siblings(Shows::Folder);
    for path in ["Music", "Other", "Musik"] {
        is_linked(&mut share, &links, path).await;
    }
    list(&mut share, &links, "").await;
    is_linked(&mut share, &links, "Music").await;
    assert_eq!(share.listed, [""; 5]);
}

#[tokio::test]
async fn a_link_made_after_its_folder_was_listed_is_told_apart() {
    let links = Links::default();
    let mut share = Share::new(Shows::Folder, &["", "Music", "Other"], &[r"Music\a.ogg"], &[]);
    assert_eq!(list(&mut share, &links, "").await.either(), [""; 0]);
    share.links.push(("Musik", "Music"));
    let (conn, mut peer) = started().await;
    let c = CancelToken::new();
    let path = units("Musik");
    let info = on(&mut peer, &mut share, fs::lstat(&conn, TREE, Some(&links), &path, &c)).await.unwrap();
    let entry = info.entry(vec![]);
    assert_eq!(
        (entry.kind, entry.target_kind, entry.flags),
        (EntryType::Symlink, EntryType::Directory, EntryFlags::TARGET_UNKNOWN)
    );
}

fn folder(name: &str, file_id: u64) -> DirEntry {
    DirEntry {
        name: units(name),
        times: file::Times::default(),
        size: 0,
        attributes: attributes::DIRECTORY,
        ea_size: 0,
        file_id,
    }
}

#[tokio::test(start_paused = true)]
async fn what_a_folder_holds_is_remembered_for_five_seconds() {
    let links = Links::default();
    let (a, b) = (units("a"), units("b"));
    let knows = |path: &str, id| links.is_distinct(&units(path), id);
    assert!(!knows(r"a\x", 1));
    links.note(&a, &[folder("x", 1), folder("y", 2)]);
    assert!(knows(r"a\x", 1) && knows(r"a\y", 2));
    assert!(!knows(r"a\x", 2) && !knows(r"a\z", 1) && !knows(r"b\x", 1) && !knows("x", 1));
    tokio::time::advance(Duration::from_millis(4_999)).await;
    assert!(knows(r"a\x", 1));
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(!knows(r"a\x", 1));
    links.note(&a, &[folder("x", 1)]);
    links.note(&b, &[folder("x", 3)]);
    assert!(knows(r"a\x", 1) && knows(r"b\x", 3));
    links.note(&a, &[folder("x", 1), folder("z", 1)]);
    assert!(!knows(r"a\x", 1) && knows(r"b\x", 3));
    links.note(&b, &[]);
    assert!(!knows(r"b\x", 3));
}

#[tokio::test(start_paused = true)]
async fn what_is_remembered_of_folders_stays_small() {
    let links = Links::default();
    let kept = || links.distinct.lock().unwrap().len();
    for i in 1..=MAX_DISTINCT {
        links.note(&units(&i.to_string()), &[folder("x", 1)]);
        assert_eq!(kept(), i);
    }
    links.note(&units("a"), &[]);
    assert_eq!(kept(), MAX_DISTINCT);
    links.note(&units("a"), &[folder("x", 1)]);
    assert_eq!(kept(), 1);
    let many: Vec<_> = (2..=u64::try_from(MAX_NAMES).unwrap()).map(|i| folder(&i.to_string(), i)).collect();
    links.note(&units("b"), &many);
    assert_eq!(kept(), 2);
    links.note(&units("c"), &[folder("x", 1)]);
    assert_eq!(kept(), 1);
    assert!(links.is_distinct(&units(r"c\x"), 1));
}

#[tokio::test]
async fn folders_are_looked_into_side_by_side() {
    let (conn, mut peer) = started().await;
    let c = CancelToken::new();
    let paths: Vec<_> = (0..=LOOKS).map(|_| units("Music")).collect();
    let mut share = music(Shows::Folder);
    let (r, ()) = tokio::join!(look_into(&conn, TREE, &paths, &c), async {
        for looks in [LOOKS, 1] {
            let mut asked = vec![];
            for _ in 0..looks {
                asked.push(peer.recv().await);
            }
            for reqs in asked {
                peer.send(&share.answer(&reqs), false).await;
            }
        }
    });
    let seen = r.unwrap();
    assert_eq!(seen, vec![Some(Dots { own: share.id("Music"), above: Some(share.id("")) }); LOOKS + 1]);
}

#[tokio::test]
async fn removing_a_linked_folder_never_touches_what_it_leads_to() {
    let mut share = music(Shows::Folder);
    let e = remove_file(&mut share, r"Site\media").await.unwrap_err();
    assert!(matches!(&e, Error::Local(s) if s.name == ErrorName::DirectoryNotEmpty), "{e:?}");
    assert_eq!((share.links.len(), share.folders.len(), share.files.len()), (2, 5, 2));
    let mut share = music(Shows::Link);
    assert_eq!(remove_file(&mut share, r"Site\media").await, Ok(()));
    assert_eq!((share.links.len(), share.folders.len(), share.files.len()), (1, 5, 2));
    let mut share = music(Shows::Folder);
    share.links.push((r"Site\empty", r"Site\real"));
    assert_eq!(remove_file(&mut share, r"Site\empty").await, Ok(()));
    assert_eq!((share.links.len(), share.folders.len(), share.files.len()), (2, 5, 2));
}

#[tokio::test]
async fn removing_a_real_folder_as_a_file_is_refused() {
    let mut share = music(Shows::Folder);
    let e = remove_file(&mut share, r"Site\real").await;
    assert_eq!(e, Err(Error::Local(Status::new(ErrorName::IsADirectory, "remove: a folder"))));
    assert_eq!(share.folders.len(), 5);
}

#[tokio::test]
async fn only_a_samba_share_is_searched_for_links() {
    for (answer, samba) in [(Some(SAMBA), true), (Some(0), false), (None, false)] {
        let (conn, mut peer) = started().await;
        let c = CancelToken::new();
        let (r, ()) = tokio::join!(of_share(&conn, TREE, &c), async {
            let reqs = peer.recv().await;
            let cmds: Vec<Command> = reqs.iter().map(Req::command).collect();
            assert_eq!(cmds, [Command::Create, Command::QueryInfo, Command::Close]);
            assert_eq!(&reqs[1].body()[2..4], [2, 8]);
            let info = answer.map_or_else(
                || fake::error(&reqs[1], NtStatus(0xC000_0010), 1),
                |magic| fake::response(&reqs[1], NtStatus::SUCCESS, &object_id(magic), 1),
            );
            let msgs = vec![
                fake::response(&reqs[0], NtStatus::SUCCESS, &created_body(0x10, 0, [1; 16]), 1),
                info,
                fake::response(&reqs[2], NtStatus::SUCCESS, &close_body(), 1),
            ];
            peer.send(&fake::chain(msgs), false).await;
        });
        assert_eq!(r.unwrap().is_some(), samba, "{answer:?}");
    }
}
