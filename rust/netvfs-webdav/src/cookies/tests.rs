// SPDX-License-Identifier: LGPL-2.1-or-later
use super::*;
use std::time::Duration;

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_hours(500_000)).unwrap()
}

fn jar(lines: &[&str]) -> Jar {
    let mut j = Jar::default();
    for l in lines {
        j.take(l.as_bytes(), now());
    }
    j
}

fn sent(j: &Jar) -> Option<String> {
    j.header().map(|v| v.to_str().unwrap().to_owned())
}

#[test]
fn nextclouds_session_cookies_come_back_without_their_attributes() {
    let j = jar(&[
        "oc8ftp8g8o3n=s3ss10n; path=/; secure; HttpOnly; SameSite=Lax",
        "oc_sessionPassphrase=a%2Bb%3D; path=/; secure; HttpOnly; SameSite=Lax",
        "__Host-nc_sameSiteCookielax=true; path=/; httponly;secure; expires=Fri, 31-Dec-2100 23:59:59 GMT; SameSite=lax",
    ]);
    assert_eq!(
        sent(&j).as_deref(),
        Some("oc8ftp8g8o3n=s3ss10n; oc_sessionPassphrase=a%2Bb%3D; __Host-nc_sameSiteCookielax=true")
    );
    assert!(j.header().unwrap().is_sensitive());
}

#[test]
fn a_cookie_of_the_same_name_replaces_the_old_value() {
    let j = jar(&["a=1", "b=2", "a=3"]);
    assert_eq!(sent(&j).as_deref(), Some("a=3; b=2"));
}

#[test]
fn spaces_around_name_and_value_and_quotes_around_the_value_go() {
    let j = jar(&["  a = \"x y\"", " b =\"quoted\" ; Path=/"]);
    assert_eq!(sent(&j).as_deref(), Some("b=quoted"));
}

#[test]
fn an_expired_cookie_is_removed_and_never_kept() {
    let j = jar(&[
        "a=1",
        "b=2",
        "c=3",
        "a=deleted; Max-Age=0",
        "b=deleted; expires=Thu, 01 Jan 1970 00:00:01 GMT",
    ]);
    assert_eq!(sent(&j).as_deref(), Some("c=3"));
    let j = jar(&["n=1; max-age=-5", "m=1; Expires=Sun, 06 Nov 1994 08:49:37 GMT"]);
    assert_eq!(sent(&j), None);
}

#[test]
fn a_future_or_unreadable_expiry_keeps_the_cookie() {
    let j = jar(&[
        "a=1; Max-Age=60",
        "b=2; Expires=Fri, 31 Dec 2100 23:59:59 GMT",
        "c=3; Max-Age=soon",
        "d=4; Expires=later",
    ]);
    assert_eq!(sent(&j).as_deref(), Some("a=1; b=2; c=3; d=4"));
}

#[test]
fn the_first_expiry_attribute_decides() {
    let j = jar(&["a=1; Max-Age=60; Max-Age=0", "b=1; Max-Age=0; Max-Age=60"]);
    assert_eq!(sent(&j).as_deref(), Some("a=1"));
}

#[test]
fn unusable_cookies_change_nothing() {
    let long = format!("l={}", "v".repeat(MAX_SET_COOKIE));
    let j = jar(&[
        "a=1",
        "no pair",
        "=empty name",
        "b c=space in name",
        "d=a,b",
        "e=\\",
        "f=é",
        "=v",
        "g h=v",
        "i,=v",
        "j\"=v",
        "k\\=v",
        "é=v",
        &long,
        "a; Max-Age=0",
    ]);
    assert_eq!(sent(&j).as_deref(), Some("a=1"));
    let fits = format!("l={}", "v".repeat(MAX_SET_COOKIE - 2));
    assert_eq!(jar(&[&fits]).header().map(|v| v.len()), Some(MAX_SET_COOKIE));
}

#[test]
fn an_empty_value_is_kept() {
    assert_eq!(sent(&jar(&["a="])).as_deref(), Some("a="));
}

#[test]
fn at_most_max_cookies_are_kept_and_known_names_still_change() {
    let mut j = Jar::default();
    for n in 0..MAX_COOKIES + 3 {
        j.take(format!("c{n}=v").as_bytes(), now());
    }
    j.take(b"c0=new", now());
    let line = sent(&j).unwrap();
    assert_eq!(line.split("; ").count(), MAX_COOKIES);
    assert!(line.starts_with("c0=new; c1=v"));
    assert!(!line.contains(&format!("c{MAX_COOKIES}=")));
}

#[test]
fn clear_forgets_everything() {
    let mut j = jar(&["a=1", "b=2"]);
    j.clear();
    assert_eq!(j.header(), None);
}
