// SPDX-License-Identifier: LGPL-2.1-or-later
//! The keys of an OpenSSH `authorized_keys` file as the server sends it.

const SPACE: &[u8] = b" \t\n\x0B\x0C\r";
const KEY_TYPES: [&[u8]; 3] = [b"ssh-", b"ecdsa-", b"sk-"];

fn key_part(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut fields = line.split(|b| SPACE.contains(b)).filter(|f| !f.is_empty());
    let mut kind = fields.next()?;
    for blob in fields {
        if KEY_TYPES.iter().any(|t| kind.starts_with(t)) {
            return Some((kind, blob));
        }
        kind = blob;
    }
    None
}

/// Whether a line of `file` holds the key of `line`, options and comments aside; `None` when `line` is not one key line.
#[must_use]
pub fn contains(file: &[u8], line: &[u8]) -> Option<bool> {
    if line.contains(&b'\n') {
        return None;
    }
    let key = key_part(line)?;
    Some(file.split(|b| *b == b'\n').any(|present| key_part(present) == Some(key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] = b"ssh-ed25519 AAAAC3Nza sailfish-backup";

    #[test]
    fn the_same_key_with_options_or_another_comment_is_present() {
        assert_eq!(contains(b"no-pty ssh-ed25519 AAAAC3Nza old comment", LINE), Some(true));
        assert_eq!(contains(b"ssh-rsa AAAAB3 other\n\tssh-ed25519\x0BAAAAC3Nza\r\n", LINE), Some(true));
        assert_eq!(contains(b"ssh-ed25519\x0CAAAAC3Nza", LINE), Some(true));
        assert_eq!(
            contains(b"from=\"x\" sk-ssh-ed25519@openssh.com AAAAGn", b"sk-ssh-ed25519@openssh.com AAAAGn"),
            Some(true)
        );
        assert_eq!(
            contains(b"ecdsa-sha2-nistp256 AAAAE2 a", b"  ecdsa-sha2-nistp256   AAAAE2  "),
            Some(true)
        );
    }

    #[test]
    fn another_key_or_type_is_absent() {
        assert_eq!(contains(b"", LINE), Some(false));
        assert_eq!(contains(b"ssh-rsa AAAAB3 other", LINE), Some(false));
        assert_eq!(contains(b"ssh-ed25519 AAAAC3NzaX", LINE), Some(false));
        assert_eq!(contains(b"ssh-rsa AAAAC3Nza", LINE), Some(false));
        assert_eq!(contains(b"# ssh-ed25519\nAAAAC3Nza", LINE), Some(false));
        assert_eq!(contains(b"ssh-ed25519", LINE), Some(false));
        assert_eq!(contains(b"AAAAC3Nza ssh-ed25519", LINE), Some(false));
    }

    #[test]
    fn the_first_key_type_field_of_a_line_is_its_key() {
        assert_eq!(contains(b"ssh-ed25519 AAAAC3Nza ssh-rsa AAAAB3", b"ssh-rsa AAAAB3"), Some(false));
        assert_eq!(contains(b"opt ssh-x ssh-ed25519 AAAAC3Nza", LINE), Some(false));
        assert_eq!(contains(b"ssh-ed25519 AAAAC3Nza", b"opt ssh-ed25519 AAAAC3Nza"), Some(true));
    }

    #[test]
    fn a_line_that_is_not_one_key_is_none() {
        assert_eq!(contains(b"ssh-ed25519 AAAAC3Nza", b"garbage"), None);
        assert_eq!(contains(b"", b""), None);
        assert_eq!(contains(b"", b"ssh-ed25519"), None);
        assert_eq!(contains(b"", b"ssh-ed25519 AAAAC3Nza\nssh-rsa X"), None);
        assert_eq!(contains(b"", b"rsa-sha2-256 AAAAB3"), None);
    }
}
