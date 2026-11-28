// SPDX-License-Identifier: LGPL-2.1-or-later
use super::{FILE, MOVED, Outcome, Stage, Trouble};
use netvfs_vfs::ErrorName;

pub(super) fn unsound(stage: Stage, trouble: Trouble, outcome: &Outcome) -> Option<&'static str> {
    let size = |name: &str| outcome.left.iter().find(|(n, _)| n == name).map(|(_, size)| *size);
    let moved = u64::try_from(MOVED.len()).ok();
    let whole = u64::try_from(FILE).unwrap_or(u64::MAX);
    let slow = trouble == Trouble::Slow;
    let renamed = match (size("from"), size("to")) {
        (from, None) if from == moved => false,
        (None, to) if to == moved => true,
        _ => return Some("the renamed file is lost, doubled or changed"),
    };
    let up = size("up");
    let known = usize::from(up.is_some()).saturating_add(1);
    let dead = outcome.next.as_ref().is_some_and(Result::is_err);
    let dropped = matches!(
        outcome.call,
        Err(ErrorName::Canceled
            | ErrorName::ConnectionLost
            | ErrorName::Timeout
            | ErrorName::NetworkUnreachable)
    );
    if dead && !dropped {
        Some("the connection is dead after a result the bridge keeps connections for")
    } else if outcome.tripped == slow {
        Some("the trouble did not bite, or bit a slow link")
    } else if !outcome.intact {
        Some("a later connection reads other bytes than were written")
    } else if renamed && stage != Stage::Rename || !renamed && stage == Stage::Rename && slow {
        Some("the rename is not what the stage asked for")
    } else if outcome.left.len() != known {
        Some("the folder holds entries the case did not make")
    } else if stage != Stage::Write && up.is_some() {
        Some("an upload exists without the write stage")
    } else if stage == Stage::Write && slow && up != Some(whole) {
        Some("the slow upload is not whole")
    } else if matches!(trouble, Trouble::Reset | Trouble::HalfClose) && up.is_some_and(|size| size >= whole) {
        Some("an upload cut at 64 KiB looks whole")
    } else if up.is_some_and(|size| size > whole) {
        Some("the upload is longer than its source")
    } else {
        None
    }
}

pub(super) fn brief(stage: Stage, outcome: &Outcome) -> String {
    let name = |result: &Result<(), ErrorName>| result.map_or_else(ErrorName::as_str, |()| "Ok");
    let cut = if outcome.cut { " (cut)" } else { "" };
    let next = outcome.next.as_ref().map_or_else(String::new, |next| format!(", then {}", name(next)));
    format!("{stage:?}: {}{cut}{next}", name(&outcome.call))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHOLE: u64 = 256 * 1024;

    fn sound(trouble: Trouble) -> Outcome {
        Outcome {
            call: Ok(()),
            tripped: trouble != Trouble::Slow,
            cut: false,
            next: Some(Ok(())),
            left: vec![("from".to_owned(), 21)],
            intact: true,
        }
    }

    fn with(trouble: Trouble, left: &[(&str, u64)]) -> Outcome {
        Outcome {
            left: left.iter().map(|(name, size)| ((*name).to_owned(), *size)).collect(),
            ..sound(trouble)
        }
    }

    const RENAME: Option<&str> = Some("the renamed file is lost, doubled or changed");
    const ASKED: Option<&str> = Some("the rename is not what the stage asked for");

    #[test]
    fn an_outcome_that_breaks_nothing_is_sound() {
        for trouble in Trouble::ALL {
            assert_eq!(unsound(Stage::List, trouble, &sound(trouble)), None);
        }
    }

    #[test]
    fn the_renamed_file_must_exist_once_with_its_bytes() {
        let reset = Trouble::Reset;
        assert_eq!(unsound(Stage::Rename, reset, &with(reset, &[])), RENAME);
        assert_eq!(unsound(Stage::Rename, reset, &with(reset, &[("from", 21), ("to", 21)])), RENAME);
        assert_eq!(unsound(Stage::Rename, reset, &with(reset, &[("from", 20)])), RENAME);
        assert_eq!(unsound(Stage::Rename, reset, &with(reset, &[("to", 22)])), RENAME);
        assert_eq!(unsound(Stage::Rename, reset, &with(reset, &[("to", 21)])), None);
        assert_eq!(unsound(Stage::Rename, reset, &with(reset, &[("from", 21)])), None);
    }

    #[test]
    fn a_rename_happens_only_in_its_stage_and_always_on_a_slow_link() {
        let slow = Trouble::Slow;
        assert_eq!(unsound(Stage::List, slow, &with(slow, &[("to", 21)])), ASKED);
        assert_eq!(unsound(Stage::Rename, slow, &with(slow, &[("from", 21)])), ASKED);
        assert_eq!(unsound(Stage::Rename, slow, &with(slow, &[("to", 21)])), None);
    }

    #[test]
    fn a_dead_connection_needs_a_result_the_bridge_drops_connections_for() {
        let dead = Some("the connection is dead after a result the bridge keeps connections for");
        let after = |call: Result<(), ErrorName>, next: Result<(), ErrorName>| {
            unsound(Stage::List, Trouble::Reset, &Outcome { call, next: Some(next), ..sound(Trouble::Reset) })
        };
        assert_eq!(after(Err(ErrorName::AuthFailed), Err(ErrorName::ConnectionLost)), dead);
        assert_eq!(after(Ok(()), Err(ErrorName::ConnectionLost)), dead);
        assert_eq!(after(Err(ErrorName::AuthFailed), Ok(())), None);
        for dropped in [
            ErrorName::Canceled,
            ErrorName::ConnectionLost,
            ErrorName::Timeout,
            ErrorName::NetworkUnreachable,
        ] {
            assert_eq!(after(Err(dropped), Err(ErrorName::ConnectionLost)), None);
        }
        let never_signed_in =
            Outcome { call: Err(ErrorName::AuthFailed), next: None, ..sound(Trouble::Reset) };
        assert_eq!(unsound(Stage::SignIn, Trouble::Reset, &never_signed_in), None);
    }

    #[test]
    fn the_trouble_must_bite_unless_the_link_is_only_slow() {
        let bite = Some("the trouble did not bite, or bit a slow link");
        let tripped =
            |trouble, tripped| unsound(Stage::List, trouble, &Outcome { tripped, ..sound(trouble) });
        assert_eq!(tripped(Trouble::Stall, false), bite);
        assert_eq!(tripped(Trouble::Slow, true), bite);
    }

    #[test]
    fn later_connections_must_read_what_was_written() {
        let changed = Outcome { intact: false, ..sound(Trouble::Reset) };
        assert_eq!(
            unsound(Stage::Read, Trouble::Reset, &changed),
            Some("a later connection reads other bytes than were written")
        );
    }

    #[test]
    fn nothing_stray_stays_and_an_upload_exists_only_after_the_write_stage() {
        let reset = Trouble::Reset;
        assert_eq!(
            unsound(Stage::List, reset, &with(reset, &[("from", 21), ("stray", 1)])),
            Some("the folder holds entries the case did not make")
        );
        assert_eq!(
            unsound(Stage::Write, reset, &with(reset, &[("from", 21), ("up", 1), ("stray", 1)])),
            Some("the folder holds entries the case did not make")
        );
        assert_eq!(
            unsound(Stage::List, reset, &with(reset, &[("from", 21), ("up", 1)])),
            Some("an upload exists without the write stage")
        );
    }

    #[test]
    fn an_upload_is_whole_on_a_slow_link_and_never_looks_whole_when_cut() {
        let upload = |trouble, size: Option<u64>| {
            let mut left = vec![("from", 21)];
            left.extend(size.map(|size| ("up", size)));
            unsound(Stage::Write, trouble, &with(trouble, &left))
        };
        let slow = Some("the slow upload is not whole");
        let cut = Some("an upload cut at 64 KiB looks whole");
        assert_eq!(upload(Trouble::Slow, Some(WHOLE)), None);
        assert_eq!(upload(Trouble::Slow, Some(WHOLE - 1)), slow);
        assert_eq!(upload(Trouble::Slow, None), slow);
        for trouble in [Trouble::Reset, Trouble::HalfClose] {
            assert_eq!(upload(trouble, Some(WHOLE)), cut);
            assert_eq!(upload(trouble, Some(WHOLE - 1)), None);
            assert_eq!(upload(trouble, None), None);
        }
        assert_eq!(upload(Trouble::Stall, Some(WHOLE)), None);
        assert_eq!(upload(Trouble::Stall, Some(WHOLE + 1)), Some("the upload is longer than its source"));
    }

    #[test]
    fn a_row_names_the_stage_the_call_its_cut_and_the_next_call() {
        let base = sound(Trouble::Stall);
        assert_eq!(brief(Stage::List, &base), "List: Ok, then Ok");
        let cut = Outcome {
            call: Err(ErrorName::Canceled),
            cut: true,
            next: Some(Err(ErrorName::ConnectionLost)),
            ..sound(Trouble::Stall)
        };
        assert_eq!(brief(Stage::Read, &cut), "Read: Canceled (cut), then ConnectionLost");
        let lost = Outcome { call: Err(ErrorName::ConnectionLost), next: None, ..sound(Trouble::Reset) };
        assert_eq!(brief(Stage::Connect, &lost), "Connect: ConnectionLost");
    }
}
