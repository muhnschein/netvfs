// SPDX-License-Identifier: LGPL-2.1-or-later

use std::path::PathBuf;
use std::time::Duration;

pub const USAGE: &str = "usage: netvfs-soak --bridge PATH --out DIR \
(--minutes N --warm-up-minutes N | --rounds N --warm-up-rounds N) \
[--expect-locations N] [--max-rss-growth MIB-PER-HOUR | --no-rss-verdict] [--quiet-seconds N]";

const DEFAULT_RSS_GROWTH_MIB_PER_HOUR: f64 = 1.0;
const DEFAULT_QUIET: Duration = Duration::from_secs(35);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Length {
    Time { total: Duration, warm_up: Duration },
    Rounds { total: u32, warm_up: u32 },
}

impl Length {
    pub fn is_warm_up(self, round: u32, since_start: Duration) -> bool {
        match self {
            Self::Time { warm_up, .. } => since_start < warm_up,
            Self::Rounds { warm_up, .. } => round < warm_up,
        }
    }

    pub fn is_done(self, rounds_done: u32, since_start: Duration) -> bool {
        match self {
            Self::Time { total, warm_up } => {
                since_start >= total && since_start >= warm_up && rounds_done > 0
            }
            Self::Rounds { total, .. } => rounds_done >= total,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    pub bridge: PathBuf,
    pub out: PathBuf,
    pub length: Length,
    pub expect_locations: usize,
    pub max_rss_growth_mib_per_hour: Option<f64>,
    pub quiet: Duration,
}

fn minutes(text: &str) -> Option<Duration> {
    text.parse::<u64>().ok().map(Duration::from_mins)
}

pub fn parse(args: &[String]) -> Option<Options> {
    let mut bridge = None;
    let mut out = None;
    let mut time = (None, None);
    let mut rounds = (None, None);
    let mut expect_locations = 1;
    let mut rss = Some(DEFAULT_RSS_GROWTH_MIB_PER_HOUR);
    let mut rss_flags = 0_u8;
    let mut quiet = DEFAULT_QUIET;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        if flag == "--no-rss-verdict" {
            rss = None;
            rss_flags = rss_flags.saturating_add(1);
            continue;
        }
        let value = rest.next()?;
        match flag.as_str() {
            "--bridge" => bridge = Some(PathBuf::from(value)),
            "--out" => out = Some(PathBuf::from(value)),
            "--minutes" => time.0 = Some(minutes(value)?),
            "--warm-up-minutes" => time.1 = Some(minutes(value)?),
            "--rounds" => rounds.0 = Some(value.parse::<u32>().ok()?),
            "--warm-up-rounds" => rounds.1 = Some(value.parse::<u32>().ok()?),
            "--expect-locations" => expect_locations = value.parse::<usize>().ok().filter(|n| *n > 0)?,
            "--quiet-seconds" => quiet = Duration::from_secs(value.parse::<u64>().ok()?),
            "--max-rss-growth" => {
                rss = Some(value.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0)?);
                rss_flags = rss_flags.saturating_add(1);
            }
            _ => return None,
        }
    }
    let length = match (time, rounds) {
        ((Some(total), Some(warm_up)), (None, None)) => Length::Time { total, warm_up },
        ((None, None), (Some(total), Some(warm_up))) if total > warm_up => Length::Rounds { total, warm_up },
        _ => return None,
    };
    if rss_flags > 1 {
        return None;
    }
    Some(Options {
        bridge: bridge?,
        out: out?,
        length,
        expect_locations,
        max_rss_growth_mib_per_hour: rss,
        quiet,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    fn p(args: &str) -> Option<Options> {
        parse(&args.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
    }

    #[test]
    fn time_run() {
        let o = p("--bridge /b --out /o --minutes 120 --warm-up-minutes 10").unwrap();
        assert_eq!(o.bridge, PathBuf::from("/b"));
        assert_eq!(o.out, PathBuf::from("/o"));
        assert_eq!(
            o.length,
            Length::Time { total: Duration::from_hours(2), warm_up: Duration::from_mins(10) }
        );
        assert_eq!(o.expect_locations, 1);
        assert_eq!(o.max_rss_growth_mib_per_hour, Some(1.0));
        assert_eq!(o.quiet, Duration::from_secs(35));
    }

    #[test]
    fn rounds_run() {
        let o = p("--out /o --rounds 5 --warm-up-rounds 2 --bridge /b --expect-locations 4 --no-rss-verdict")
            .unwrap();
        assert_eq!(o.length, Length::Rounds { total: 5, warm_up: 2 });
        assert_eq!(o.expect_locations, 4);
        assert_eq!(o.max_rss_growth_mib_per_hour, None);
        let o = p("--out /o --rounds 3 --warm-up-rounds 1 --bridge /b --max-rss-growth 2.5").unwrap();
        assert_eq!(o.max_rss_growth_mib_per_hour, Some(2.5));
        let o = p("--out /o --rounds 3 --warm-up-rounds 1 --bridge /b --quiet-seconds 2").unwrap();
        assert_eq!(o.quiet, Duration::from_secs(2));
    }

    #[test]
    fn bad_command_lines() {
        for args in [
            "",
            "--bridge /b --out /o",
            "--bridge /b --minutes 1 --warm-up-minutes 0",
            "--out /o --minutes 1 --warm-up-minutes 0",
            "--bridge /b --out /o --minutes 1",
            "--bridge /b --out /o --rounds 2",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 2",
            "--bridge /b --out /o --minutes 1 --warm-up-minutes 0 --rounds 2 --warm-up-rounds 1",
            "--bridge /b --out /o --minutes x --warm-up-minutes 0",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds -1",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --expect-locations 0",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --max-rss-growth 0",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --max-rss-growth inf",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --max-rss-growth 1 --no-rss-verdict",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --other 1",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --quiet-seconds -1",
            "--bridge /b --out /o --rounds 2 --warm-up-rounds 1 --bridge",
        ] {
            assert_eq!(p(args), None, "{args}");
        }
    }

    #[test]
    fn warm_up_and_end_by_time() {
        let l = Length::Time { total: Duration::from_mins(20), warm_up: Duration::from_mins(10) };
        assert!(l.is_warm_up(50, Duration::from_secs(599)));
        assert!(!l.is_warm_up(0, Duration::from_mins(10)));
        assert!(!l.is_done(3, Duration::from_secs(1199)));
        assert!(l.is_done(3, Duration::from_mins(20)));
        assert!(!l.is_done(0, Duration::from_mins(30)));
        let short = Length::Time { total: Duration::from_mins(5), warm_up: Duration::from_mins(10) };
        assert!(!short.is_done(9, Duration::from_mins(9)));
        assert!(short.is_done(9, Duration::from_mins(10)));
    }

    #[test]
    fn warm_up_and_end_by_rounds() {
        let l = Length::Rounds { total: 4, warm_up: 2 };
        assert!(l.is_warm_up(1, Duration::from_hours(5)));
        assert!(!l.is_warm_up(2, Duration::ZERO));
        assert!(!l.is_done(3, Duration::from_hours(5)));
        assert!(l.is_done(4, Duration::ZERO));
    }
}
