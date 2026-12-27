// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::arithmetic_side_effects, reason = "tests")]
use super::*;

fn ms(xml: &str) -> String {
    format!(r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">{xml}</d:multistatus>"#)
}

fn response(href: &str, props: &str, status: &str) -> String {
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{props}</d:prop>\
         <d:status>{status}</d:status></d:propstat></d:response>"
    )
}

fn one(xml: &str) -> Response {
    let mut all = parse(ms(xml).as_bytes()).unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn malformed(body: &str) {
    let e = parse(body.as_bytes()).unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError, "{body}");
}

#[test]
fn a_file_and_a_folder() {
    let body = ms(&[
        response(
            "/dav/d/",
            "<d:resourcetype><d:collection/></d:resourcetype><d:getetag>\"e1\"</d:getetag>",
            "HTTP/1.1 200 OK",
        ),
        response(
            "/dav/d/f%20x.txt",
            "<d:resourcetype/><d:getcontentlength> 12 </d:getcontentlength>\
             <d:getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</d:getlastmodified>\
             <d:getcontenttype>text/plain</d:getcontenttype><d:getetag>W/\"e2\"</d:getetag>",
            "HTTP/1.1 200 OK",
        ),
    ]
    .concat());
    let all = parse(body.as_bytes()).unwrap();
    assert_eq!(
        all,
        vec![
            Response {
                path: b"/dav/d/".to_vec(),
                props: Props { collection: true, etag: b"\"e1\"".to_vec(), ..Props::default() }
            },
            Response {
                path: b"/dav/d/f x.txt".to_vec(),
                props: Props {
                    collection: false,
                    length: Some(12),
                    modified_ms: Some(784_111_777_000),
                    etag: b"W/\"e2\"".to_vec(),
                    content_type: "text/plain".to_owned(),
                    ..Props::default()
                }
            },
        ]
    );
}

#[test]
fn any_prefix_or_default_namespace_is_dav() {
    let body = r#"<multistatus xmlns="DAV:"><response><href>/a</href><propstat><prop>
        <x:resourcetype xmlns:x="DAV:"><x:collection/></x:resourcetype></prop>
        <status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#;
    let all = parse(body.as_bytes()).unwrap();
    assert_eq!(all.len(), 1);
    assert!(all[0].props.collection);
}

#[test]
fn other_namespaces_are_not_dav() {
    let r = one(&response(
        "/a",
        r#"<o:resourcetype xmlns:o="urn:other"><o:collection/></o:resourcetype>
           <o:getcontentlength xmlns:o="urn:other">5</o:getcontentlength><d:collection/>"#,
        "HTTP/1.1 200 OK",
    ));
    assert_eq!(r.props, Props::default());
}

#[test]
fn only_2xx_propstats_count() {
    let r = one("<d:response><d:href>/x</d:href>\
         <d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength></d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat>\
         <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype><d:getetag>e</d:getetag></d:prop>\
         <d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>\
         <d:propstat><d:prop><d:getcontenttype>a/b</d:getcontenttype></d:prop></d:propstat></d:response>");
    assert_eq!(r.props, Props { length: Some(5), ..Props::default() });
}

#[test]
fn a_propstat_too_early_marks_the_file_as_processing() {
    let r = one(&response("/f", "<d:getcontentlength/>", "HTTP/1.1 425 TOO EARLY"));
    assert_eq!(r.props, Props { processing: true, ..Props::default() });
    let r = one(&response("/f", "<d:getcontentlength/>", "HTTP/1.1 424 Failed Dependency"));
    assert_eq!(r.props, Props::default());
}

#[test]
fn later_2xx_propstats_add_to_earlier_ones() {
    let r = one("<d:response><d:href>/x</d:href>\
         <d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength><d:getetag>a</d:getetag></d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat>\
         <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype><d:getetag>b</d:getetag>\
         <d:getcontenttype>t/u</d:getcontenttype></d:prop><d:status>HTTP/1.1 204 x</d:status></d:propstat>\
         </d:response>");
    assert_eq!(
        r.props,
        Props {
            collection: true,
            length: Some(5),
            etag: b"b".to_vec(),
            content_type: "t/u".to_owned(),
            ..Props::default()
        }
    );
}

#[test]
fn failed_responses_and_bad_hrefs_are_left_out() {
    let body = ms(&[
        "<d:response><d:href>/gone</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
        "<d:response><d:href>/a</d:href><d:href>/b</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>",
        &response("relative", "", "HTTP/1.1 200 OK"),
        &response("/bad%zz", "", "HTTP/1.1 200 OK"),
        &response("/nul%00", "", "HTTP/1.1 200 OK"),
        "<d:response><d:propstat><d:prop/><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
        &response("/kept", "", "HTTP/1.1 200 OK"),
        "<d:response><d:href>/ok</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>",
    ]
    .concat());
    let paths: Vec<Vec<u8>> = parse(body.as_bytes()).unwrap().into_iter().map(|r| r.path).collect();
    assert_eq!(paths, vec![b"/kept".to_vec(), b"/ok".to_vec()]);
}

#[tokio::test]
async fn responses_left_out_are_reported_but_absent_ones() {
    let body = ms(&[
        "<d:response><d:href>/gone</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
        "<d:response><d:href>/locked</d:href><d:status>HTTP/1.1 403 Forbidden</d:status></d:response>",
        "<d:response><d:href>/a</d:href><d:href>/b</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>",
        "<d:response><d:href>/a</d:href><d:href>/b</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
        &response("relative", "", "HTTP/1.1 200 OK"),
        "<d:response><d:href>/bad%zz</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
        &response("/nul%00", "", "HTTP/1.1 200 OK"),
        "<d:response><d:propstat><d:prop/><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
        &response("/kept", "", "HTTP/1.1 200 OK"),
    ]
    .concat());
    let mut kept = Vec::new();
    let mut hidden = Vec::new();
    read(
        body.as_bytes(),
        |r| {
            kept.push(r.path);
            Ok(())
        },
        |path| hidden.push(path.map(<[u8]>::to_vec)),
    )
    .await
    .unwrap();
    assert_eq!(kept, [b"/kept".to_vec()]);
    assert_eq!(hidden, [Some(b"/locked".to_vec()), None, None, None, None, None, None]);
}

#[test]
fn entities_cdata_and_absolute_hrefs() {
    let r = one(&response(
        "https://nas:8443/a&amp;b&#x20;c<![CDATA[&d]]>",
        "<d:getetag>&quot;&lt;x&gt;&apos;&#65;&quot;</d:getetag>",
        "HTTP/1.1 200 OK",
    ));
    assert_eq!(r.path, b"/a&b c&d");
    assert_eq!(r.props.etag, b"\"<x>'A\"");
}

#[test]
fn values_that_do_not_parse_are_unknown() {
    let r = one(&response(
        "/x",
        "<d:getcontentlength>-1</d:getcontentlength><d:getlastmodified>yesterday</d:getlastmodified>",
        "HTTP/1.1 200 OK",
    ));
    assert_eq!((r.props.length, r.props.modified_ms), (None, None));
    let r = one(&response(
        "/x",
        "<d:getlastmodified>Thu, 01 Jan 1970 00:00:00 GMT</d:getlastmodified>",
        "HTTP/1.1 200 OK",
    ));
    assert_eq!(r.props.modified_ms, Some(0));
}

#[test]
fn quotas() {
    let r = one(&response(
        "/",
        "<d:quota-available-bytes>100</d:quota-available-bytes><d:quota-used-bytes> 23 </d:quota-used-bytes>",
        "HTTP/1.1 200 OK",
    ));
    assert_eq!((r.props.quota_available, r.props.quota_used), (Some(100), Some(23)));
    let r = one(&response("/", "<d:quota-available-bytes>-3</d:quota-available-bytes>", "HTTP/1.1 200 OK"));
    assert_eq!((r.props.quota_available, r.props.quota_used), (None, None));
}

#[test]
fn owncloud_servers_are_known_by_their_file_id() {
    let oc = |inner: &str| {
        format!(
            r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:x="urn:x">{inner}</d:multistatus>"#
        )
    };
    let first = |body: String| parse(body.as_bytes()).unwrap().remove(0).props;
    assert!(first(oc(&response("/", "<oc:fileid>42</oc:fileid>", "HTTP/1.1 200 OK"))).owncloud);
    assert!(!first(oc(&response("/", "<oc:fileid/>", "HTTP/1.1 200 OK"))).owncloud, "an empty id");
    assert!(!first(oc(&response("/", "<oc:fileid> </oc:fileid>", "HTTP/1.1 200 OK"))).owncloud);
    assert!(!first(oc(&response("/", "<oc:fileid>42</oc:fileid>", "HTTP/1.1 404 Not Found"))).owncloud);
    assert!(!first(oc(&response("/", "<x:fileid>42</x:fileid>", "HTTP/1.1 200 OK"))).owncloud);
    assert!(!first(oc(&response("/", "<d:fileid>42</d:fileid>", "HTTP/1.1 200 OK"))).owncloud);
    assert!(!first(oc(&response("/", "<oc:id>42</oc:id>", "HTTP/1.1 200 OK"))).owncloud);
    let two = "<d:response><d:href>/</d:href>\
        <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>\
        <d:propstat><d:prop><oc:fileid>7</oc:fileid></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>";
    let p = first(oc(two));
    assert!(p.owncloud && p.collection, "props of several propstats add up");
}

#[test]
fn search_bodies_scope_escape_and_limit() {
    let body = search_body("/files/al%20ice/Docs", "a<b>&\"c'", 7);
    assert!(body.contains("<d:href>/files/al%20ice/Docs</d:href><d:depth>infinity</d:depth>"), "{body}");
    assert!(body.contains("<d:literal>%a&lt;b&gt;&amp;&quot;c&apos;%</d:literal>"), "{body}");
    assert!(body.contains("<d:nresults>7</d:nresults>"));
    assert!(body.contains("<d:like><d:prop><d:displayname/></d:prop>"));
    assert_eq!(like_pattern("50%_off\\"), "%50\\%\\_off\\\\%");
    assert_eq!(like_pattern(""), "%%");
    assert_eq!(like_pattern("ä b"), "%ä b%");
    let mut reader = NsReader::from_reader(body.as_bytes());
    let mut names = Vec::new();
    loop {
        match reader.read_resolved_event().unwrap() {
            (ns, Event::Start(e) | Event::Empty(e)) => {
                assert_eq!(ns, ResolveResult::Bound(DAV));
                let local = e.local_name();
                let name: &str = local.as_ref();
                names.push(name.to_owned());
            }
            (_, Event::Eof) => break,
            _ => {}
        }
    }
    assert_eq!(names[..3], ["searchrequest", "basicsearch", "select"]);
    for needed in
        ["resourcetype", "getcontentlength", "getlastmodified", "getetag", "scope", "where", "limit"]
    {
        assert!(names.iter().any(|n| n == needed), "{needed}");
    }
    let hostile = search_body("/x</d:href><d:href>/files/bob", "y", 1);
    assert_eq!(hostile.matches("<d:href>").count(), 1, "a scope cannot add elements");
}

#[test]
fn status_lines() {
    assert_eq!(status_code("HTTP/1.1 207 Multi-Status"), Some(207));
    assert_eq!(status_code("HTTP/1.1"), None);
    assert_eq!(status_code("HTTP/1.1 x"), None);
    assert!(ok_status("HTTP/1.1 200 OK") && ok_status("HTTP/1.1 299 x"));
    assert!(!ok_status("HTTP/1.1 199 x") && !ok_status("HTTP/1.1 300 x") && !ok_status(""));
}

#[test]
fn an_empty_multistatus_is_no_entries() {
    assert_eq!(parse(ms("").as_bytes()).unwrap(), Vec::new());
    assert_eq!(parse(br#"<d:multistatus xmlns:d="DAV:"/>"#).unwrap(), Vec::new());
}

#[test]
fn malformed_bodies() {
    malformed("");
    malformed("<html><body>Login</body></html>");
    malformed(r#"<d:prop xmlns:d="DAV:"/>"#);
    malformed(r#"<multistatus xmlns="urn:not-dav"/>"#);
    let whole = ms(&response("/a", "", "HTTP/1.1 200 OK"));
    malformed(std::str::from_utf8(&whole.as_bytes()[..60]).unwrap());
    malformed(&format!("{}{}", ms(""), ms("")));
    malformed(&format!(r#"<!DOCTYPE x [<!ENTITY a "b">]>{}"#, ms("")));
    malformed(&ms(&response("/a&ent;", "", "HTTP/1.1 200 OK")));
    malformed(&ms(&response("/a&#0;", "", "HTTP/1.1 200 OK")));
    malformed(&ms("<d:response></d:propstat>"));
    malformed("<d:multistatus xmlns:d=\"DAV:\">\u{0}</d:multistatus>\u{ff}<");
}

#[test]
fn a_refused_body_says_what_is_wrong_with_it() {
    let detail = |body: &str| parse(body.as_bytes()).unwrap_err().detail;
    assert_eq!(detail(&ms(&response("/a&#0;", "", "HTTP/1.1 200 OK"))), "invalid character reference");
    let tag = detail(&ms("<d:response></d:propstat>"));
    assert!(tag.contains("d:propstat"), "{tag}");
}

#[test]
fn properties_count_only_in_their_place() {
    let ok = "<d:status>HTTP/1.1 200 OK</d:status>";
    let r = one(&format!(
        "<d:response><d:href>/x</d:href><d:propstat><d:prop><x:wrap xmlns:x=\"urn:x\">\
         <d:resourcetype><d:collection/></d:resourcetype></x:wrap></d:prop>{ok}</d:propstat></d:response>"
    ));
    assert!(!r.props.collection, "a collection outside resourcetype of a prop");
    let r = one(&format!(
        "<d:response><d:href>/x</d:href><d:propstat><x:wrap xmlns:x=\"urn:x\"><d:prop>\
         <d:getcontentlength>9</d:getcontentlength></d:prop></x:wrap>{ok}</d:propstat></d:response>"
    ));
    assert_eq!(r.props.length, None, "a prop outside a propstat");
    let r = one(&format!(
        "<d:response><d:href>/x</d:href>\
         <d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength></d:prop>{ok}</d:propstat>\
         <d:propstat><d:prop><d:getcontentlength>9</d:getcontentlength></d:prop></d:propstat></d:response>"
    ));
    assert_eq!(r.props.length, Some(5), "a propstat without status");
}

#[test]
fn caps_hold() {
    let deep = format!("{}{}", "<x>".repeat(MAX_DEPTH), "</x>".repeat(MAX_DEPTH));
    malformed(&ms(&deep));
    let shallow = format!("{}{}", "<x>".repeat(MAX_DEPTH - 1), "</x>".repeat(MAX_DEPTH - 1));
    parse(ms(&shallow).as_bytes()).unwrap();

    let long = "a".repeat(32 * 1024);
    let r = one(&response("/x", &format!("<d:getcontenttype>{long}</d:getcontenttype>"), "HTTP/1.1 200 OK"));
    assert_eq!(r.props.content_type.len(), 32 * 1024);
    malformed(&ms(&response(
        "/x",
        &format!("<d:getcontenttype>{long}b</d:getcontenttype>"),
        "HTTP/1.1 200 OK",
    )));

    let empty = "<d:response/>";
    parse(ms(&empty.repeat(MAX_RESPONSES)).as_bytes()).unwrap();
    malformed(&ms(&empty.repeat(MAX_RESPONSES + 1)));
}

#[test]
fn request_bodies_are_well_formed_propfinds() {
    for body in [PROPFIND_ENTRY, PROPFIND_QUOTA] {
        let mut reader = NsReader::from_reader(body.as_bytes());
        let mut names = Vec::new();
        loop {
            match reader.read_resolved_event().unwrap() {
                (ns, Event::Start(e) | Event::Empty(e)) => {
                    let local = e.local_name();
                    let name: &str = local.as_ref();
                    if name == "fileid" {
                        assert_eq!(ns, ResolveResult::Bound(OWNCLOUD));
                        assert_eq!(body, PROPFIND_QUOTA, "only the sign-in probe asks for it");
                    } else {
                        assert_eq!(ns, ResolveResult::Bound(DAV));
                    }
                    names.push(e.local_name().as_ref().to_owned());
                }
                (_, Event::Eof) => break,
                _ => {}
            }
        }
        assert_eq!(names[..2], ["propfind".to_owned(), "prop".to_owned()]);
        assert!(names.contains(&"resourcetype".to_owned()));
    }
    assert!(PROPFIND_ENTRY.contains("getlastmodified") && PROPFIND_QUOTA.contains("quota-used-bytes"));
}

async fn failure_of(body: &str) -> Result<Option<u16>, Status> {
    first_failure(body.as_bytes()).await
}

fn member(status: &str) -> String {
    format!("<d:response><d:href>/x</d:href><d:status>{status}</d:status></d:response>")
}

#[tokio::test]
async fn the_first_failed_response_gives_its_code() {
    let body =
        ms(&[member("HTTP/1.1 200 OK"), member("HTTP/1.1 423 Locked"), member("HTTP/1.1 403 Forbidden")]
            .concat());
    assert_eq!(failure_of(&body).await.unwrap(), Some(423));
}

#[tokio::test]
async fn a_failed_response_counts_without_a_valid_href() {
    let body = ms("<d:response><d:status>HTTP/1.1 409 Conflict</d:status></d:response>");
    assert_eq!(failure_of(&body).await.unwrap(), Some(409));
    let body = ms(&member("HTTP/1.1 404 Not Found").replace("/x", "/bad%zz"));
    assert_eq!(failure_of(&body).await.unwrap(), Some(404));
}

#[tokio::test]
async fn a_failed_response_without_a_code_is_500() {
    assert_eq!(failure_of(&ms(&member("failed"))).await.unwrap(), Some(500));
    assert_eq!(failure_of(&ms(&member(""))).await.unwrap(), Some(500));
}

#[tokio::test]
async fn no_failed_response_is_no_failure() {
    assert_eq!(failure_of(&ms("")).await.unwrap(), None);
    assert_eq!(failure_of(&ms(&member("HTTP/1.1 204 No Content"))).await.unwrap(), None);
    let propstat_only = ms(&response("/a", "", "HTTP/1.1 404 Not Found"));
    assert_eq!(failure_of(&propstat_only).await.unwrap(), None);
}

#[tokio::test]
async fn a_failure_of_an_earlier_response_does_not_leak_into_a_later_one() {
    let body =
        ms(&[member("HTTP/1.1 200 OK"), "<d:response><d:href>/y</d:href></d:response>".to_owned()].concat());
    assert_eq!(failure_of(&body).await.unwrap(), None);
}

#[tokio::test]
async fn a_malformed_body_has_no_failure_to_give() {
    assert_eq!(failure_of("<html/>").await.unwrap_err().name, ErrorName::ProtocolError);
    let whole = ms(&member("HTTP/1.1 423 Locked"));
    let cut = std::str::from_utf8(&whole.as_bytes()[..70]).unwrap();
    assert_eq!(failure_of(cut).await.unwrap_err().name, ErrorName::ProtocolError);
}

async fn taken_by(body: &str) -> (Result<(), Status>, usize) {
    let mut rest = body.as_bytes();
    let result = read(&mut rest, |_| Ok(()), |_| {}).await;
    (result, body.len() - rest.len())
}

#[tokio::test]
async fn text_at_its_cap_with_every_line_end_crlf_is_read() {
    let crlf = "\r\n".repeat(MAX_TEXT);
    let body =
        ms(&response("/x", &format!("<d:getcontenttype>{crlf}</d:getcontenttype>"), "HTTP/1.1 200 OK"));
    let (result, taken) = taken_by(&body).await;
    result.unwrap();
    assert_eq!(taken, body.len());
}

#[tokio::test]
async fn an_oversized_text_tag_comment_or_doctype_is_refused_before_it_is_read_whole() {
    let huge = "a".repeat(4 * 1024 * 1024);
    for (what, body) in [
        (
            "text",
            ms(&response("/x", &format!("<d:getcontenttype>{huge}</d:getcontenttype>"), "HTTP/1.1 200 OK")),
        ),
        ("tag", ms(&format!(r#"<d:response x="{huge}"/>"#))),
        ("comment", ms(&format!("<!--{huge}-->"))),
        ("doctype", format!("<!DOCTYPE {huge}>{}", ms(""))),
    ] {
        let (result, taken) = taken_by(&body).await;
        let e = result.unwrap_err();
        assert_eq!(e.name, ErrorName::ProtocolError, "{what}");
        assert!(e.detail.contains("markup too long"), "{what}: {}", e.detail);
        assert!(taken < 128 * 1024, "{what}: {taken} bytes taken");
    }
}

#[tokio::test]
async fn a_plain_read_of_one_event_stops_at_its_cap() {
    use tokio::io::AsyncReadExt;
    let body = vec![b'a'; 2 * MAX_EVENT];
    let mut bounded = PerEvent { body: body.as_slice(), taken: 0 };
    let mut out = Vec::new();
    let e = bounded.read_to_end(&mut out).await.unwrap_err();
    assert_eq!((out.len(), e.to_string().as_str()), (MAX_EVENT, "markup too long"));
}

#[tokio::test]
async fn parse_and_read_agree_on_the_markup_cap() {
    for shape in [
        |n: usize| ms(&format!("<!--{}-->", "a".repeat(n - 7))),
        |n: usize| ms(&format!("<d:response x=\"{}\"/>", "a".repeat(n - 18))),
        |n: usize| ms(&format!("<?p {}?>", "a".repeat(n - 5))),
    ] {
        let mut seen = Vec::new();
        for len in MAX_EVENT - 8..MAX_EVENT + 8 {
            let body = shape(len);
            let parsed = parse(body.as_bytes()).map(drop);
            let (read, _) = taken_by(&body).await;
            assert_eq!(parsed.is_ok(), read.is_ok(), "{len}: {parsed:?} {read:?}");
            seen.push(read.is_ok());
        }
        assert!(seen.contains(&true) && seen.contains(&false), "{seen:?}");
    }
}
