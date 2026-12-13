// SPDX-License-Identifier: LGPL-2.1-or-later
//! The cookies one connected backend keeps from its server (Nextcloud's session), in memory only: name and value of
//! each `Set-Cookie`, sent back on every later request to the same server. Attributes other than an expiry
//! (`Max-Age` ≤ 0, `Expires` in the past) are ignored: one origin, every path.

use http::HeaderValue;
use std::time::SystemTime;

/// Cookies kept at most; a new name beyond is dropped.
pub const MAX_COOKIES: usize = 16;
/// Longest `Set-Cookie` value read; a longer one is dropped.
pub const MAX_SET_COOKIE: usize = 4096;

/// The kept cookies.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Jar {
    cookies: Vec<(Vec<u8>, Vec<u8>)>,
}

fn token(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| c.is_ascii_graphic() && !matches!(c, b';' | b',' | b'"' | b'=' | b'\\'))
}

fn value_ok(b: &[u8]) -> bool {
    b.iter().all(|c| c.is_ascii_graphic() && !matches!(c, b';' | b',' | b'"' | b'\\'))
}

fn unquote(b: &[u8]) -> &[u8] {
    b.strip_prefix(b"\"").and_then(|v| v.strip_suffix(b"\"")).unwrap_or(b)
}

fn split_at(b: &[u8], at: u8) -> (&[u8], Option<&[u8]>) {
    let mut parts = b.splitn(2, |c| *c == at);
    (parts.next().unwrap_or_default(), parts.next())
}

fn expired(attributes: &[u8], now: SystemTime) -> bool {
    for attribute in attributes.split(|c| *c == b';') {
        let (key, value) = split_at(attribute, b'=');
        let key = key.trim_ascii();
        let value = value.unwrap_or_default().trim_ascii();
        if key.eq_ignore_ascii_case(b"max-age") {
            return std::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .is_some_and(|s| s <= 0);
        }
        if key.eq_ignore_ascii_case(b"expires")
            && let Some(at) = std::str::from_utf8(value).ok().and_then(|v| httpdate::parse_http_date(v).ok())
            && at <= now
        {
            return true;
        }
    }
    false
}

impl Jar {
    /// Keeps the cookie of one `Set-Cookie` value, replacing one of the same name; removes it when expired. Values
    /// over [`MAX_SET_COOKIE`], without `=`, with an empty or unusable name or an unusable value change nothing.
    pub fn take(&mut self, set_cookie: &[u8], now: SystemTime) {
        if set_cookie.len() > MAX_SET_COOKIE {
            return;
        }
        let (pair, attributes) = split_at(set_cookie, b';');
        let (name, Some(value)) = split_at(pair, b'=') else { return };
        let name = name.trim_ascii();
        let value = unquote(value.trim_ascii());
        if !token(name) || !value_ok(value) {
            return;
        }
        let at = self.cookies.iter().position(|(n, _)| n == name);
        if expired(attributes.unwrap_or_default(), now) {
            if let Some(at) = at {
                self.cookies.remove(at);
            }
            return;
        }
        match at {
            Some(at) => {
                if let Some(c) = self.cookies.get_mut(at) {
                    c.1 = value.to_vec();
                }
            }
            None if self.cookies.len() < MAX_COOKIES => self.cookies.push((name.to_vec(), value.to_vec())),
            None => {}
        }
    }

    /// Whether no cookie is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Forgets every cookie.
    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// The `Cookie` value: `name=value` pairs joined by `; `; `None` when empty.
    #[must_use]
    pub fn header(&self) -> Option<HeaderValue> {
        if self.cookies.is_empty() {
            return None;
        }
        let mut line = Vec::new();
        for (name, value) in &self.cookies {
            if !line.is_empty() {
                line.extend_from_slice(b"; ");
            }
            line.extend_from_slice(name);
            line.push(b'=');
            line.extend_from_slice(value);
        }
        let mut value = HeaderValue::from_bytes(&line).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

#[cfg(test)]
mod tests;
