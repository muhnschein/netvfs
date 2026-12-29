// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::assertions_on_result_states, clippy::arithmetic_side_effects)]

use super::{
    AttributeChanges, Call, CheckItem, CopyOpts, DECODE_MAX_ELEMENTS, Disposition, ErrorName, Lane, MAX_ID,
    MAX_OFFSET, MAX_PATH, MAX_READ, MAX_READ_AHEAD, MAX_TIME_MS, MIN_TIME_MS, Message, Status, TransferOpts,
    Variant, WalkOpts, decode, decoder, is_valid_location_id, is_valid_token, lane_hint, location_id,
};
use super::{MAX_CHECK_ETAG, Version};
use netvfs_bridge_proto::limits::MAX_CALL_BODY;
use netvfs_bridge_proto::methods::{INTERFACE, METHODS, OBJECT_PATH};
use std::collections::HashMap;
use std::os::fd::AsFd as _;
use zbus::export::serde::Serialize;
use zbus::wire::{DynamicType, Fd, ObjectPath, Signature};

const LOC: &str = "account:1";

pub(crate) fn message<B: Serialize + DynamicType>(member: &str, body: &B) -> Message {
    Message::method_call(OBJECT_PATH, member).interface(INTERFACE).build(body).unwrap()
}

fn validate<B: Serialize + DynamicType>(member: &str, body: &B) -> Result<Call, Status> {
    decode(&message(member, body))
}

fn error<B: Serialize + DynamicType>(member: &str, body: &B) -> ErrorName {
    validate(member, body).unwrap_err().name
}

type Map<'a> = HashMap<&'a str, Variant<'a>>;

fn map<'a>(pairs: &[(&'a str, Variant<'a>)]) -> Map<'a> {
    pairs.iter().map(|(k, v)| (*k, v.try_clone().unwrap())).collect()
}

fn none() -> Map<'static> {
    HashMap::new()
}

fn null_fd() -> std::fs::File {
    std::fs::File::open("/dev/null").unwrap()
}

fn valid_message(name: &str) -> Message {
    let fd = null_fd();
    let fd = Fd::from(fd.as_fd());
    let p: &[u8] = b"a";
    match name {
        "Hello" => message(name, &("x",)),
        "GetConsent"
        | "RequestConsent"
        | "GetFeatures"
        | "ListLocations"
        | "OpenStorageSettings"
        | "ListDrives"
        | "GetNetwork" => message(name, &()),
        "Check" => message(name, &(LOC, vec![(p, p, -1i64)], "")),
        "Search" => message(name, &(LOC, p, "x", none())),
        "Mount" | "Unmount" => message(name, &("mmcblk1p1",)),
        "Capabilities" | "Disconnect" | "OpenAccountSettings" => message(name, &(LOC,)),
        "Discover" => message(name, &(true,)),
        "List" => message(name, &(LOC, p, "", 0u32)),
        "Stat" => message(name, &(LOC, p, true, "")),
        "ReadLink" | "SpaceInfo" | "RemoveFile" | "RemoveDir" | "RemoveTree" => message(name, &(LOC, p)),
        "Checksum" => message(name, &(LOC, p, "sha256")),
        "MakeDir" => message(name, &(LOC, p, false)),
        "Rename" => message(name, &(LOC, p, p, false)),
        "SetAttributes" | "Walk" => message(name, &(LOC, p, none())),
        "MakeSymlink" | "MakeHardlink" => message(name, &(LOC, p, p)),
        "ServerCopy" => message(name, &(LOC, p, p, none())),
        "OpenRead" => message(name, &(LOC, p, "")),
        "Read" => message(name, &(1u32, 0i64, 1u32)),
        "ReadAhead" => message(name, &(1u32, 0i64, 1i64)),
        "Close" | "Cancel" => message(name, &(1u32,)),
        "Upload" | "Download" => message(name, &(LOC, p, fd, none())),
        "CopyAcross" => message(name, &(LOC, p, "account:2", p, none())),
        "AddAccount" => message(name, &("sftp",)),
        other => panic!("no body for {other}"),
    }
}

#[test]
fn every_method_decodes_to_its_variant() {
    for info in &METHODS {
        let call = decode(&valid_message(info.name)).unwrap_or_else(|e| panic!("{}: {e}", info.name));
        assert_eq!(call.name(), info.name);
        assert_eq!(call.method(), info);
        assert_eq!(call.lane(), info.lane, "{}", info.name);
        assert_eq!(call.needs_consent(), info.needs_consent);
        assert_eq!(decoder(info.name)(&valid_message(info.name).body()).unwrap().name(), info.name);
    }
    assert_eq!(
        decoder("Frobnicate")(&valid_message("Hello").body()).unwrap_err().name,
        ErrorName::Unsupported
    );
}

#[test]
fn check_takes_folders_with_the_version_known() {
    let p: &[u8] = b"/Docs/";
    let etag: &[u8] = b"e1";
    let none: &[u8] = b"";
    let call = validate("Check", &(LOC, vec![(p, etag, 5i64), (p, none, -1i64)], "interactive")).unwrap();
    let Call::Check { loc, items, lane } = call else { panic!() };
    assert_eq!((loc.as_str(), lane), (LOC, Lane::Interactive));
    assert_eq!(
        items,
        [
            CheckItem { path: super::normalize(b"/Docs").unwrap(), etag: b"e1".to_vec(), mtime_ms: Some(5) },
            CheckItem { path: super::normalize(b"/Docs").unwrap(), etag: Vec::new(), mtime_ms: None },
        ]
    );
    let lane_of = |lane: &str| validate("Check", &(LOC, vec![(p, none, -1i64)], lane)).map(|c| c.lane());
    assert_eq!(lane_of("").unwrap(), Lane::Bulk);
    assert_eq!(lane_of("fast").unwrap_err().message, "Unknown lane");
    let message_of =
        |items: Vec<(&[u8], &[u8], i64)>| validate("Check", &(LOC, items, "")).unwrap_err().message;
    assert_eq!(message_of(Vec::new()), "Check takes 1 to 1024 folders");
    let item = (p, none, -1i64);
    assert_eq!(message_of(vec![item; super::MAX_CHECK_ITEMS + 1]), "Check takes 1 to 1024 folders");
    assert!(validate("Check", &(LOC, vec![(none, none, -1i64); super::MAX_CHECK_ITEMS], "")).is_ok());
    let long = vec![b'e'; MAX_CHECK_ETAG + 1];
    assert_eq!(message_of(vec![(p, &long[..], -1)]), "Etag too long");
    assert!(validate("Check", &(LOC, vec![(p, &long[1..], -1i64)], "")).is_ok());
    assert_eq!(message_of(vec![(p, none, MIN_TIME_MS - 1)]), "Modification time out of range");
    assert_eq!(message_of(vec![(p, none, MAX_TIME_MS + 1)]), "Modification time out of range");
    for edge in [MIN_TIME_MS, -2, 0, MAX_TIME_MS] {
        let Call::Check { items, .. } = validate("Check", &(LOC, vec![(p, none, edge)], "")).unwrap() else {
            panic!()
        };
        assert_eq!(items[0].mtime_ms, Some(edge));
    }
    assert_eq!(error("Check", &(LOC, vec![(&b"docs/../etc"[..], none, -1i64)], "")), ErrorName::InvalidName);
    assert_eq!(error("Check", &("no loc", vec![item], "")), ErrorName::ProtocolError);
}

#[test]
fn search_takes_a_text_and_a_limit() {
    let p: &[u8] = b"/Docs/";
    let Call::Search { loc, path, text, limit } = validate("Search", &(LOC, p, "tax 2026", none())).unwrap()
    else {
        panic!()
    };
    assert_eq!((loc.as_str(), path.as_bytes(), text.as_str(), limit), (LOC, &b"/Docs"[..], "tax 2026", 2000));
    let limited = |n: i64| validate("Search", &(LOC, p, "x", map(&[("limit", Variant::from(n))])));
    assert!(matches!(limited(1).unwrap(), Call::Search { limit: 1, .. }));
    assert!(matches!(limited(2000).unwrap(), Call::Search { limit: 2000, .. }));
    assert_eq!(limited(0).unwrap_err().message, "Option \"limit\" is out of range");
    assert_eq!(limited(2001).unwrap_err().message, "Option \"limit\" is out of range");
    let message_of = |text: &str| validate("Search", &(LOC, p, text, none())).unwrap_err().message;
    assert_eq!(message_of(""), "Search needs a text");
    assert_eq!(message_of(&"x".repeat(257)), "Argument 2 is too long");
    assert!(validate("Search", &(LOC, p, "x".repeat(256), none())).is_ok());
    let unknown = validate("Search", &(LOC, p, "x", map(&[("depth", Variant::from(1i64))]))).unwrap_err();
    assert_eq!(unknown.message, "Unknown option \"depth\"");
    assert_eq!(error("Search", &(LOC, &b"docs/../etc"[..], "x", none())), ErrorName::InvalidName);
    assert_eq!(validate("Search", &(LOC, p, "x", none())).unwrap().lane(), Lane::Bulk);
}

#[test]
fn signatures_and_counts() {
    assert!(matches!(validate("Hello", &("x",)).unwrap(), Call::Hello { ref client } if client == "x"));
    let wrong = validate("Hello", &(1u32,)).unwrap_err();
    assert_eq!((wrong.name, wrong.message.as_str()), (ErrorName::ProtocolError, "Hello takes (s)"));
    assert_eq!(error("Hello", &()), ErrorName::ProtocolError);
    assert_eq!(error("Hello", &("x", 2u32)), ErrorName::ProtocolError);
    assert_eq!(error("Hello", &(ObjectPath::try_from("/x").unwrap(),)), ErrorName::ProtocolError);
    assert_eq!(error("Hello", &(Signature::try_from("s").unwrap(),)), ErrorName::ProtocolError);
    assert_eq!(error("Frobnicate", &()), ErrorName::Unsupported);
    let nameless = Message::method_call(OBJECT_PATH, "Hello").build(&("x",)).unwrap();
    assert_eq!(decode(&nameless).unwrap().name(), "Hello");
    validate("Stat", &(LOC, b"a".as_slice(), true, "")).unwrap();
    assert_eq!(error("Download", &(LOC, b"a".as_slice(), 5i32, none())), ErrorName::ProtocolError);
    let fd = null_fd();
    let with_fd = message("Download", &(LOC, b"a".as_slice(), Fd::from(fd.as_fd()), none()));
    assert!(Message::from_parts(with_fd.data().to_vec(), &mut vec![]).is_err());
    let mut bytes = message("Hello", &("x",)).data().to_vec();
    let at = bytes.len() - 2;
    assert_eq!(bytes[at], b'x');
    bytes[at] = 0xff;
    let malformed = decode(&Message::from_parts(bytes, &mut vec![]).unwrap()).unwrap_err();
    assert_eq!(malformed.name, ErrorName::ProtocolError);
    assert!(malformed.message.starts_with("Malformed arguments"), "{}", malformed.message);
}

#[test]
fn paths_of_one_and_two_path_calls() {
    let bad: [&[u8]; 4] = [b"docs/../etc", b"./a", b"a\0b", &[b'a'; MAX_PATH + 1]];
    for raw in bad {
        assert_eq!(error("RemoveFile", &(LOC, raw)), ErrorName::InvalidName);
        assert_eq!(error("Rename", &(LOC, b"ok".as_slice(), raw, false)), ErrorName::InvalidName);
        assert_eq!(error("Rename", &(LOC, raw, b"ok".as_slice(), false)), ErrorName::InvalidName);
        assert_eq!(error("MakeHardlink", &(LOC, b"ok".as_slice(), raw)), ErrorName::InvalidName);
        assert_eq!(error("MakeHardlink", &(LOC, raw, b"ok".as_slice())), ErrorName::InvalidName);
        assert_eq!(error("ServerCopy", &(LOC, raw, b"ok".as_slice(), none())), ErrorName::InvalidName);
        assert_eq!(error("ServerCopy", &(LOC, b"ok".as_slice(), raw, none())), ErrorName::InvalidName);
        assert_eq!(error("CopyAcross", &(LOC, raw, LOC, b"ok".as_slice(), none())), ErrorName::InvalidName);
        assert_eq!(error("CopyAcross", &(LOC, b"ok".as_slice(), LOC, raw, none())), ErrorName::InvalidName);
        assert_eq!(error("MakeSymlink", &(LOC, b"t".as_slice(), raw)), ErrorName::InvalidName);
    }
    let Call::RemoveFile { path, .. } = validate("RemoveFile", &(LOC, b"/docs//a/".as_slice())).unwrap()
    else {
        panic!()
    };
    assert_eq!(path.as_bytes(), b"/docs/a");
    let Call::Rename { from, to, replace, .. } =
        validate("Rename", &(LOC, b"a/".as_slice(), b"//b".as_slice(), true)).unwrap()
    else {
        panic!()
    };
    assert_eq!((from.as_bytes(), to.as_bytes(), replace), (b"a".as_slice(), b"/b".as_slice(), true));
    assert_eq!(error("RemoveFile", &(LOC, "a")), ErrorName::ProtocolError);
}

#[test]
fn numbers() {
    let p = b"".as_slice();
    assert!(matches!(validate("List", &(LOC, p, "", 0u32)).unwrap(), Call::List { batch: 256, .. }));
    assert!(matches!(validate("List", &(LOC, p, "", 512u32)).unwrap(), Call::List { batch: 512, .. }));
    assert!(matches!(validate("List", &(LOC, p, "", 1u32)).unwrap(), Call::List { batch: 1, .. }));
    let big = validate("List", &(LOC, p, "", 513u32)).unwrap_err();
    assert_eq!((big.name, big.message.as_str()), (ErrorName::ProtocolError, "Batch size above 512"));
    assert!(matches!(validate("Read", &(1u32, 0i64, MAX_READ)).unwrap(), Call::Read { max: MAX_READ, .. }));
    assert_eq!(validate("Read", &(1u32, 0i64, MAX_READ + 1)).unwrap_err().message, "Read size above 1 MiB");
    assert_eq!(validate("Read", &(1u32, -1i64, 1u32)).unwrap_err().message, "Argument 2 is out of range");
    assert_eq!(error("Read", &(1u32, MAX_OFFSET + 1, 1u32)), ErrorName::ProtocolError);
    assert!(matches!(
        validate("Read", &(7u32, MAX_OFFSET, 1u32)).unwrap(),
        Call::Read { handle: 7, offset: MAX_OFFSET, max: 1 }
    ));
    assert!(matches!(
        validate("ReadAhead", &(1u32, 3i64, 1i64 << 40)).unwrap(),
        Call::ReadAhead { handle: 1, offset: 3, bytes: MAX_READ_AHEAD }
    ));
    assert!(matches!(validate("ReadAhead", &(1u32, 0i64, 5i64)).unwrap(), Call::ReadAhead { bytes: 5, .. }));
    assert_eq!(
        validate("ReadAhead", &(1u32, 0i64, -5i64)).unwrap_err().message,
        "Argument 3 is out of range"
    );
    assert_eq!(
        validate("ReadAhead", &(1u32, -1i64, 5i64)).unwrap_err().message,
        "Argument 2 is out of range"
    );
    assert!(matches!(validate("Close", &(9u32,)).unwrap(), Call::Close { handle: 9 }));
    assert!(matches!(validate("Cancel", &(4u32,)).unwrap(), Call::Cancel { id: 4 }));
}

#[test]
fn attribute_options() {
    let p = b"a".as_slice();
    let opts = map(&[
        ("mode", Variant::from(0o644i32)),
        ("mtimeMs", Variant::from(1000i64)),
        ("atimeMs", Variant::from(7u8)),
    ]);
    let Call::SetAttributes { changes, .. } = validate("SetAttributes", &(LOC, p, opts)).unwrap() else {
        panic!()
    };
    assert_eq!(changes, AttributeChanges { mode: Some(0o644), mtime_ms: Some(1000), atime_ms: Some(7) });
    let refuse =
        |pairs: &[(&str, Variant<'_>)]| validate("SetAttributes", &(LOC, p, map(pairs))).unwrap_err().message;
    assert_eq!(refuse(&[("mode", Variant::from(0o10000i32))]), "Option \"mode\" is out of range");
    assert_eq!(refuse(&[("mode", Variant::from(-1i32))]), "Option \"mode\" is out of range");
    assert_eq!(refuse(&[("mode", Variant::from("644"))]), "Option \"mode\" must be an integer");
    assert_eq!(refuse(&[("owner", Variant::from(1i32))]), "Unknown option \"owner\"");
    assert_eq!(refuse(&[("mtimeMs", Variant::from(MAX_TIME_MS + 1))]), "Option \"mtimeMs\" is out of range");
    assert_eq!(refuse(&[("atimeMs", Variant::from(MIN_TIME_MS - 1))]), "Option \"atimeMs\" is out of range");
    let edges = map(&[
        ("mode", Variant::Variant(Box::new(Variant::Variant(Box::new(Variant::from(0o7777u16)))))),
        ("mtimeMs", Variant::from(MIN_TIME_MS)),
        ("atimeMs", Variant::from(u64::try_from(MAX_TIME_MS).unwrap())),
    ]);
    let Call::SetAttributes { changes, .. } = validate("SetAttributes", &(LOC, p, edges)).unwrap() else {
        panic!()
    };
    assert_eq!(
        changes,
        AttributeChanges { mode: Some(0o7777), mtime_ms: Some(MIN_TIME_MS), atime_ms: Some(MAX_TIME_MS) }
    );
    assert_eq!(refuse(&[("mode", Variant::from(u64::MAX))]), "Option \"mode\" must be an integer");
    assert_eq!(refuse(&[("mode", Variant::from(true))]), "Option \"mode\" must be an integer");
    assert_eq!(refuse(&[("mode", Variant::from(-1i16))]), "Option \"mode\" is out of range");
    let small = validate("SetAttributes", &(LOC, p, map(&[("mode", Variant::from(0o644i16))]))).unwrap();
    assert!(matches!(small, Call::SetAttributes { changes: AttributeChanges { mode: Some(0o644), .. }, .. }));
    assert_eq!(
        refuse(&[("zzz", Variant::from(1i32)), ("aaa", Variant::from(1i32))]),
        "Unknown option \"aaa\""
    );
    let long_key = "k".repeat(300);
    assert_eq!(
        refuse(&[(long_key.as_str(), Variant::from(1i32))]),
        format!("Unknown option \"{}\"", "k".repeat(256))
    );
}

#[test]
fn transfer_options() {
    let p = b"a".as_slice();
    let file = null_fd();
    let fd = || Fd::from(file.as_fd());
    let upload = map(&[
        ("offset", Variant::from(10i64)),
        ("size", Variant::from(5i64)),
        ("disposition", Variant::from("resume")),
        ("createMode", Variant::from(0o600i32)),
        ("lane", Variant::from("stream")),
        ("mtimeMs", Variant::from(99i64)),
    ]);
    let Call::Upload { opts, lane, .. } = validate("Upload", &(LOC, p, fd(), upload)).unwrap() else {
        panic!()
    };
    assert_eq!(
        opts,
        TransferOpts {
            offset: 10,
            size: 5,
            disposition: Disposition::Resume,
            create_mode: Some(0o600),
            mtime_ms: Some(99),
            only_if: None
        }
    );
    assert_eq!(lane, Lane::Stream);
    let upload_err =
        |pairs: &[(&str, Variant<'_>)]| validate("Upload", &(LOC, p, fd(), map(pairs))).unwrap_err().message;
    let download_err = |pairs: &[(&str, Variant<'_>)]| {
        validate("Download", &(LOC, p, fd(), map(pairs))).unwrap_err().message
    };
    assert_eq!(upload_err(&[("disposition", Variant::from("resume"))]), "Resume needs an offset");
    assert_eq!(
        upload_err(&[("disposition", Variant::from("append"))]),
        "Option \"disposition\" must be create, truncate or resume"
    );
    assert_eq!(
        upload_err(&[("disposition", Variant::from(1i32))]),
        "Option \"disposition\" must be create, truncate or resume"
    );
    assert_eq!(upload_err(&[("size", Variant::from(-2i64))]), "Option \"size\" is out of range");
    assert_eq!(upload_err(&[("offset", Variant::from(-1i64))]), "Option \"offset\" is out of range");
    assert_eq!(upload_err(&[("offset", Variant::from(MAX_OFFSET + 1))]), "Option \"offset\" is out of range");
    assert_eq!(upload_err(&[("size", Variant::from(MAX_OFFSET + 1))]), "Option \"size\" is out of range");
    assert_eq!(upload_err(&[("lane", Variant::from(1i32))]), "Option \"lane\" must be a string");
    assert_eq!(upload_err(&[("lane", Variant::from("fast"))]), "Unknown lane");
    assert_eq!(
        upload_err(&[("createMode", Variant::from(0o10000i32))]),
        "Option \"createMode\" is out of range"
    );
    assert_eq!(
        upload_err(&[("mtimeMs", Variant::from(MAX_TIME_MS + 1))]),
        "Option \"mtimeMs\" is out of range"
    );
    let truncate = map(&[
        ("disposition", Variant::from("truncate")),
        ("size", Variant::from(-1i64)),
        ("lane", Variant::from("")),
    ]);
    let Call::Upload { opts, lane, .. } = validate("Upload", &(LOC, p, fd(), truncate)).unwrap() else {
        panic!()
    };
    assert_eq!((opts.disposition, opts.size, lane), (Disposition::Truncate, -1, Lane::Bulk));
    let create = map(&[("disposition", Variant::from("create"))]);
    let Call::Upload { opts, .. } = validate("Upload", &(LOC, p, fd(), create)).unwrap() else { panic!() };
    assert_eq!(opts, TransferOpts::default());
    for key in ["createMode", "disposition", "mtimeMs"] {
        assert_eq!(download_err(&[(key, Variant::from(0o600i32))]), format!("Unknown option \"{key}\""));
    }
    let Call::Download { opts, lane, .. } = validate(
        "Download",
        &(LOC, p, fd(), map(&[("offset", Variant::from(7u32)), ("size", Variant::from(3u8))])),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!((opts.offset, opts.size, lane), (7, 3, Lane::Bulk));
    assert_eq!(download_err(&[("offset", Variant::from(u64::MAX))]), "Option \"offset\" must be an integer");
    let Call::Download { lane, .. } =
        validate("Download", &(LOC, p, fd(), map(&[("lane", Variant::from("interactive"))]))).unwrap()
    else {
        panic!()
    };
    assert_eq!(lane, Lane::Interactive);
}

#[test]
fn tree_options() {
    let p = b"".as_slice();
    let walk = map(&[
        ("maxDepth", Variant::from(3i32)),
        ("followSymlinks", Variant::from(true)),
        ("postOrder", Variant::from(true)),
    ]);
    let Call::Walk { opts, .. } = validate("Walk", &(LOC, p, walk)).unwrap() else { panic!() };
    assert_eq!(opts, WalkOpts { max_depth: 3, follow_symlinks: true, post_order: true });
    let Call::Walk { opts, .. } = validate("Walk", &(LOC, p, none())).unwrap() else { panic!() };
    assert_eq!(opts, WalkOpts::default());
    let walk_err =
        |pairs: &[(&str, Variant<'_>)]| validate("Walk", &(LOC, p, map(pairs))).unwrap_err().message;
    assert_eq!(walk_err(&[("maxDepth", Variant::from(5000i32))]), "Option \"maxDepth\" is out of range");
    assert_eq!(walk_err(&[("maxDepth", Variant::from(-2i32))]), "Option \"maxDepth\" is out of range");
    assert!(validate("Walk", &(LOC, p, map(&[("maxDepth", Variant::from(4096i32))]))).is_ok());
    assert!(validate("Walk", &(LOC, p, map(&[("maxDepth", Variant::from(-1i32))]))).is_ok());
    assert_eq!(
        walk_err(&[("followSymlinks", Variant::from(1i32))]),
        "Option \"followSymlinks\" must be a boolean"
    );
    assert_eq!(walk_err(&[("postOrder", Variant::from("yes"))]), "Option \"postOrder\" must be a boolean");
    assert_eq!(walk_err(&[("depth", Variant::from(1i32))]), "Unknown option \"depth\"");

    let copy = map(&[("recursive", Variant::from(true)), ("replace", Variant::from(true))]);
    let Call::ServerCopy { opts, .. } =
        validate("ServerCopy", &(LOC, b"a".as_slice(), b"b".as_slice(), copy)).unwrap()
    else {
        panic!()
    };
    assert_eq!(opts, CopyOpts { recursive: true, replace: true });
    let copy_err = |pairs: &[(&str, Variant<'_>)]| {
        validate("ServerCopy", &(LOC, b"a".as_slice(), b"b".as_slice(), map(pairs))).unwrap_err().message
    };
    assert_eq!(copy_err(&[("recursive", Variant::from(1i32))]), "Option \"recursive\" must be a boolean");
    assert_eq!(copy_err(&[("replace", Variant::from(1i32))]), "Option \"replace\" must be a boolean");
    assert_eq!(copy_err(&[("force", Variant::from(true))]), "Unknown option \"force\"");
    let Call::CopyAcross { loc, dest_loc, dest_path, opts, .. } = validate(
        "CopyAcross",
        &(LOC, b"a".as_slice(), "account:2", b"b/".as_slice(), map(&[("replace", Variant::from(true))])),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!((loc.as_str(), dest_loc.as_str(), dest_path.as_bytes()), (LOC, "account:2", b"b".as_slice()));
    assert_eq!(opts, CopyOpts { recursive: false, replace: true });
    assert_eq!(
        error("CopyAcross", &(LOC, b"a".as_slice(), "Bad", b"b".as_slice(), none())),
        ErrorName::ProtocolError
    );
}

#[test]
fn lanes_and_links() {
    let p = b"a".as_slice();
    assert_eq!(validate("Stat", &(LOC, p, true, "fast")).unwrap_err().message, "Unknown lane");
    assert_eq!(validate("Stat", &(LOC, p, true, "bulk")).unwrap().lane(), Lane::Bulk);
    assert!(matches!(
        validate("Stat", &(LOC, p, false, "")).unwrap(),
        Call::Stat { follow: false, lane: Lane::Interactive, .. }
    ));
    assert_eq!(validate("List", &(LOC, p, "stream", 0u32)).unwrap().lane(), Lane::Stream);
    assert_eq!(error("List", &(LOC, p, "x", 0u32)), ErrorName::ProtocolError);
    assert_eq!(validate("OpenRead", &(LOC, p, "")).unwrap().lane(), Lane::Stream);
    assert_eq!(validate("OpenRead", &(LOC, p, "bulk")).unwrap().lane(), Lane::Bulk);
    assert_eq!(error("OpenRead", &(LOC, p, "x")), ErrorName::ProtocolError);
    assert!(matches!(validate("MakeDir", &(LOC, p, true)).unwrap(), Call::MakeDir { exclusive: true, .. }));
    assert!(matches!(validate("Discover", &(false,)).unwrap(), Call::Discover { on: false }));
    let Call::MakeSymlink { target, link, .. } =
        validate("MakeSymlink", &(LOC, b"../x".as_slice(), b"l/".as_slice())).unwrap()
    else {
        panic!()
    };
    assert_eq!((target.as_slice(), link.as_bytes()), (b"../x".as_slice(), b"l".as_slice()));
    let target_err = |t: &[u8]| validate("MakeSymlink", &(LOC, t, b"l".as_slice())).unwrap_err();
    assert_eq!(target_err(b"").name, ErrorName::InvalidName);
    assert_eq!(target_err(b"a\0").message, "Invalid link target");
    assert_eq!(target_err(&[b'a'; MAX_PATH + 1]).name, ErrorName::InvalidName);
    assert!(validate("MakeSymlink", &(LOC, &[b'a'; MAX_PATH][..], b"l".as_slice())).is_ok());
}

#[test]
fn identifiers() {
    assert!(is_valid_location_id("account:12"));
    assert!(is_valid_location_id("account:3-1"));
    assert!(is_valid_location_id("a-b"));
    assert!(!is_valid_location_id("Account:1"));
    assert!(!is_valid_location_id("a/b"));
    assert!(!is_valid_location_id(""));
    assert!(is_valid_location_id(&"a".repeat(MAX_ID)));
    assert!(!is_valid_location_id(&"a".repeat(MAX_ID + 1)));
    assert!(is_valid_token("sha256", 32));
    assert!(is_valid_token("x-1", 32));
    assert!(!is_valid_token("SHA256", 32));
    assert!(!is_valid_token("a:b", 32));
    assert!(!is_valid_token("", 32));
    assert!(is_valid_token(&"a".repeat(32), 32));
    assert!(!is_valid_token(&"a".repeat(33), 32));
    let checksum = validate("Checksum", &(LOC, b"a".as_slice(), "md 5")).unwrap_err();
    assert_eq!(checksum.message, "Argument 3 is not a valid name");
    assert_eq!(
        validate("Checksum", &(LOC, b"a".as_slice(), "a".repeat(33))).unwrap_err().message,
        "Argument 3 is too long"
    );
    assert!(
        matches!(validate("Checksum", &(LOC, b"a".as_slice(), "md5")).unwrap(), Call::Checksum { ref algorithm, .. } if algorithm == "md5")
    );
    assert_eq!(validate("AddAccount", &("../sftp",)).unwrap_err().message, "Argument 1 is not a valid name");
    assert!(
        matches!(validate("AddAccount", &("smb",)).unwrap(), Call::AddAccount { ref provider } if provider == "smb")
    );
    assert!(matches!(validate("Mount", &("sda1",)).unwrap(), Call::Mount { ref drive } if drive == "sda1"));
    assert!(
        matches!(validate("Unmount", &("dm_2d3",)).unwrap(), Call::Unmount { ref drive } if drive == "dm_2d3")
    );
    for bad in ["", "../sda1", "sda1/x", "sd a", "x".repeat(65).as_str()] {
        assert_eq!(validate("Mount", &(bad,)).unwrap_err().message, "Invalid drive id", "{bad}");
        assert_eq!(validate("Unmount", &(bad,)).unwrap_err().message, "Invalid drive id", "{bad}");
    }
    assert_eq!(error("Mount", &(1u32,)), ErrorName::ProtocolError);
    assert_eq!(validate("Capabilities", &("",)).unwrap_err().message, "Invalid location id");
    assert_eq!(error("Disconnect", &("a b",)), ErrorName::ProtocolError);
    assert_eq!(location_id("account:1".to_owned()).unwrap().as_str(), "account:1");
    assert_eq!(lane_hint("", Lane::Bulk).unwrap(), Lane::Bulk);
    assert!(validate("Hello", &("é".repeat(256),)).is_ok());
    assert_eq!(validate("Hello", &("x".repeat(257),)).unwrap_err().message, "Argument 1 is too long");
    assert_eq!(validate("Hello", &("😀".repeat(129),)).unwrap_err().message, "Argument 1 is too long");
}

#[test]
fn body_size_limit() {
    let p = b"a".as_slice();
    let bytes = |n: usize| map(&[("mode", Variant::from(vec![1u8; n]))]);
    let at_limit = message("SetAttributes", &(LOC, p, bytes(1)));
    let overhead = at_limit.body().len() - 1;
    let fits = validate("SetAttributes", &(LOC, p, bytes(MAX_CALL_BODY - overhead))).unwrap_err();
    assert_eq!(fits.message, "Option \"mode\" must be an integer");
    let over = validate("SetAttributes", &(LOC, p, bytes(MAX_CALL_BODY - overhead + 1))).unwrap_err();
    assert_eq!((over.name, over.message.as_str()), (ErrorName::ProtocolError, "Arguments too large"));
}

#[test]
fn a_check_of_1024_folders_with_200_byte_paths_is_accepted() {
    let path = [b"/".as_slice(), &[b'a'; 199]].concat();
    let items = vec![(path, Vec::<u8>::new(), -1i64); super::MAX_CHECK_ITEMS];
    assert!(message("Check", &(LOC, &items, "")).body().len() > MAX_CALL_BODY);
    assert!(validate("Check", &(LOC, items, "")).is_ok());
}

#[test]
fn a_check_body_may_take_up_to_one_mib() {
    let path = [b"/".as_slice(), &[b'a'; 999]].concat();
    let mut items = vec![(path, Vec::<u8>::new(), -1i64); super::MAX_CHECK_ITEMS];
    let size = |items: &[(Vec<u8>, Vec<u8>, i64)]| message("Check", &(LOC, items, "")).body().len();
    let below = netvfs_bridge_proto::limits::MAX_CHECK_BODY - 3;
    let padded = (below - size(&items)) / 8;
    for item in &mut items[..padded] {
        item.1 = vec![b'e'; 8];
    }
    assert_eq!(size(&items), below);
    assert!(validate("Check", &(LOC, &items, "")).is_ok());
    items[padded].1 = vec![b'e'; 8];
    assert_eq!(size(&items), netvfs_bridge_proto::limits::MAX_CHECK_BODY + 5);
    let over = validate("Check", &(LOC, items, "")).unwrap_err();
    assert_eq!((over.name, over.message.as_str()), (ErrorName::ProtocolError, "Arguments too large"));
}

fn six_levels() -> Variant<'static> {
    Variant::from(vec![vec![vec![vec![vec![vec![1i32]]]]]])
}

fn seven_levels() -> Variant<'static> {
    Variant::from(vec![vec![vec![vec![vec![vec![vec![1i32]]]]]]])
}

#[test]
fn variant_depth_and_element_limits() {
    let p = b"a".as_slice();
    let opts = |v: Variant<'static>| map(&[("mode", v)]);
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(six_levels()))).unwrap_err().message,
        "Option \"mode\" must be an integer"
    );
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(seven_levels()))).unwrap_err().message,
        "Argument too complex"
    );
    let mut deep_variant = Variant::from(1i32);
    for _ in 0..7 {
        deep_variant = Variant::Variant(Box::new(deep_variant));
    }
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(deep_variant))).unwrap_err().message,
        "Argument too complex"
    );
    let mut ok_variant = Variant::from(0o644i32);
    for _ in 0..5 {
        ok_variant = Variant::Variant(Box::new(ok_variant));
    }
    assert!(validate("SetAttributes", &(LOC, p, opts(ok_variant))).is_ok());
    let many = Variant::from(vec![1i32; DECODE_MAX_ELEMENTS + 1]);
    assert_eq!(validate("SetAttributes", &(LOC, p, opts(many))).unwrap_err().message, "Argument too complex");
    let fits = Variant::from(vec![1i32; DECODE_MAX_ELEMENTS]);
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(fits))).unwrap_err().message,
        "Option \"mode\" must be an integer"
    );
    let bytes = Variant::from(vec![1u8; DECODE_MAX_ELEMENTS + 1]);
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(bytes))).unwrap_err().message,
        "Option \"mode\" must be an integer"
    );
    let dict: HashMap<String, i32> = (0..=DECODE_MAX_ELEMENTS).map(|i| (i.to_string(), 1)).collect();
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(Variant::from(dict)))).unwrap_err().message,
        "Argument too complex"
    );
    let structure = Variant::from((1i32, six_levels()));
    assert_eq!(
        validate("SetAttributes", &(LOC, p, opts(structure))).unwrap_err().message,
        "Argument too complex"
    );
    let names: Vec<String> = (0..=DECODE_MAX_ELEMENTS).map(|i| i.to_string()).collect();
    let keys: Map<'_> = names.iter().map(|k| (k.as_str(), Variant::from(1i32))).collect();
    assert_eq!(validate("SetAttributes", &(LOC, p, keys)).unwrap_err().message, "Argument too complex");
    let keys: Map<'_> = names[1..].iter().map(|k| (k.as_str(), Variant::from(1i32))).collect();
    assert_eq!(keys.len(), DECODE_MAX_ELEMENTS);
    assert!(validate("SetAttributes", &(LOC, p, keys)).unwrap_err().message.starts_with("Unknown option"));
}

#[test]
fn a_version_to_replace_is_an_etag_or_a_date_with_a_size() {
    let file = null_fd();
    let upload = |disposition: &'static str, pairs: &[(&'static str, Variant<'_>)]| {
        let mut opts = map(pairs);
        opts.insert("disposition", Variant::from(disposition));
        let call = validate("Upload", &(LOC, &b"a"[..], Fd::from(file.as_fd()), opts))?;
        let Call::Upload { opts, .. } = call else { panic!("{call:?}") };
        Ok::<_, Status>(opts.only_if)
    };
    let etag = |len: usize| ("ifEtag", Variant::from(vec![b'e'; len]));
    let time = |ms: i64| ("ifMtimeMs", Variant::from(ms));
    let size = |bytes: i64| ("ifSize", Variant::from(bytes));
    let version = |etag: &[u8], mtime_ms, size| Some(Version { etag: etag.to_vec(), mtime_ms, size });
    assert_eq!(upload("truncate", &[]).unwrap(), None);
    assert_eq!(upload("truncate", &[etag(2)]).unwrap(), version(b"ee", None, None));
    assert_eq!(upload("truncate", &[time(7), size(0)]).unwrap(), version(b"", Some(7), Some(0)));
    let unknown_date = upload("truncate", &[etag(1), time(-1), size(3)]).unwrap();
    assert_eq!(unknown_date, version(b"e", None, Some(3)));
    let unknown_size = upload("truncate", &[etag(1), time(7), size(-1)]).unwrap();
    assert_eq!(unknown_size, version(b"e", Some(7), None));
    let longest = upload("truncate", &[etag(MAX_CHECK_ETAG)]).unwrap().unwrap();
    assert_eq!(longest.etag.len(), MAX_CHECK_ETAG);

    let refused = |disposition, pairs: &[_]| upload(disposition, pairs).unwrap_err().message;
    for disposition in ["create", "resume"] {
        let pairs = [etag(1), ("offset", Variant::from(1i64))];
        assert_eq!(refused(disposition, &pairs), "A version needs the disposition truncate");
    }
    for pairs in [&[etag(0)][..], &[time(7)], &[size(3)], &[time(-1), size(3)], &[time(7), size(-1)]] {
        assert_eq!(refused("truncate", pairs), "A version needs ifEtag, or ifMtimeMs and ifSize");
    }
    assert_eq!(refused("truncate", &[etag(MAX_CHECK_ETAG + 1)]), "Etag too long");
    let text = ("ifEtag", Variant::from("e"));
    assert_eq!(refused("truncate", &[text]), "Option \"ifEtag\" must be bytes");
    assert_eq!(refused("truncate", &[size(-2)]), "Option \"ifSize\" is out of range");
    assert_eq!(refused("truncate", &[size(MAX_OFFSET + 1)]), "Option \"ifSize\" is out of range");
    assert_eq!(refused("truncate", &[time(MAX_TIME_MS + 1)]), "Option \"ifMtimeMs\" is out of range");
    let download = validate("Download", &(LOC, &b"a"[..], Fd::from(file.as_fd()), map(&[etag(1)])));
    assert_eq!(download.unwrap_err().message, "Unknown option \"ifEtag\"");
}

#[test]
fn a_version_through_a_pipe_needs_a_size() {
    let (pipe, _writer) = std::io::pipe().unwrap();
    let upload = |size: i64| {
        let truncate = ("disposition", Variant::from("truncate"));
        let opts = map(&[truncate, ("ifEtag", Variant::from(b"e".to_vec())), ("size", Variant::from(size))]);
        validate("Upload", &(LOC, &b"a"[..], Fd::from(pipe.as_fd()), opts)).map(drop)
    };
    assert!(upload(0).is_ok());
    let refused = upload(-1).unwrap_err().message;
    assert_eq!(refused, "A version needs size when the content comes from a pipe");
}
