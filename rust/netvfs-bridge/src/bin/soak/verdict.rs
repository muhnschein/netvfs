// SPDX-License-Identifier: LGPL-2.1-or-later

use crate::procfs::Usage;
use std::fmt::Write as _;
use std::time::Duration;

const KIB_PER_MIB: f64 = 1024.0;
const SECONDS_PER_HOUR: f64 = 3600.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Idle,
    Minute,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Minute => "minute",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub at: Duration,
    pub round: u32,
    pub kind: Kind,
    pub warm_up: bool,
    pub settled: bool,
    pub usage: Usage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline {
    pub fds: u64,
    pub threads: u64,
}

pub fn baseline(samples: &[Sample]) -> Option<Baseline> {
    let warm: Vec<&Sample> = samples.iter().filter(|s| s.kind == Kind::Idle && s.warm_up).collect();
    Some(Baseline {
        fds: warm.iter().map(|s| s.usage.fds).min()?,
        threads: warm.iter().map(|s| s.usage.threads).min()?,
    })
}

pub fn settled(usage: &Usage, baseline: &Baseline) -> bool {
    usage.fds <= baseline.fds && usage.threads <= baseline.threads
}

#[allow(clippy::cast_precision_loss, reason = "seconds and KiB of a soak run stay far below 2^52")]
pub fn rss_slope_mib_per_hour(samples: &[Sample]) -> Option<f64> {
    let points: Vec<(f64, f64)> = samples
        .iter()
        .filter(|s| s.kind == Kind::Idle && !s.warm_up)
        .map(|s| (s.at.as_secs_f64() / SECONDS_PER_HOUR, s.usage.rss_kib as f64 / KIB_PER_MIB))
        .collect();
    if points.len() < 2 {
        return None;
    }
    let n = points.len() as f64;
    let mean_t = points.iter().map(|p| p.0).sum::<f64>() / n;
    let spread: f64 = points.iter().map(|p| (p.0 - mean_t).powi(2)).sum();
    if spread <= 0.0 {
        return None;
    }
    let covariance: f64 = points.iter().map(|p| (p.0 - mean_t) * p.1).sum();
    Some(covariance / spread)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub failures: Vec<String>,
    pub baseline: Option<Baseline>,
    pub rss_slope_mib_per_hour: Option<f64>,
}

impl Verdict {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

pub fn judge(samples: &[Sample], max_rss_growth_mib_per_hour: Option<f64>, errors: &[String]) -> Verdict {
    let mut failures: Vec<String> = errors.to_vec();
    let baseline = baseline(samples);
    let judged: Vec<&Sample> = samples.iter().filter(|s| s.kind == Kind::Idle && !s.warm_up).collect();
    if baseline.is_none() {
        failures.push("no idle point in the warm-up".to_owned());
    }
    if judged.is_empty() {
        failures.push("no idle point after the warm-up".to_owned());
    }
    if let Some(base) = baseline {
        for s in judged.iter().filter(|s| !s.settled || !settled(&s.usage, &base)) {
            failures.push(format!(
                "round {}: {} fds and {} threads at the idle point, baseline {} and {}",
                s.round, s.usage.fds, s.usage.threads, base.fds, base.threads
            ));
        }
    }
    let slope = rss_slope_mib_per_hour(samples);
    if let Some(limit) = max_rss_growth_mib_per_hour {
        match slope {
            Some(slope) if slope >= limit => {
                failures.push(format!("RSS grows {slope:.3} MiB/h after the warm-up, limit {limit} MiB/h"));
            }
            Some(_) => {}
            None => failures.push("too few idle points after the warm-up to judge RSS".to_owned()),
        }
    }
    Verdict { failures, baseline, rss_slope_mib_per_hour: slope }
}

pub fn samples_tsv(samples: &[Sample]) -> String {
    let mut out = String::from("seconds\tround\tkind\twarm_up\tsettled\trss_kib\thwm_kib\tfds\tthreads\n");
    for s in samples {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            s.at.as_secs(),
            s.round,
            s.kind.as_str(),
            u8::from(s.warm_up),
            u8::from(s.settled),
            s.usage.rss_kib,
            s.usage.hwm_kib,
            s.usage.fds,
            s.usage.threads
        )
        .ok();
    }
    out
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    fn idle(minute: u64, warm_up: bool, rss_kib: u64, fds: u64, threads: u64) -> Sample {
        Sample {
            at: Duration::from_mins(minute),
            round: u32::try_from(minute).unwrap(),
            kind: Kind::Idle,
            warm_up,
            settled: true,
            usage: Usage { rss_kib, hwm_kib: rss_kib, threads, fds },
        }
    }

    fn run(growth_kib_per_minute: u64) -> Vec<Sample> {
        (0..120).map(|m| idle(m, m < 10, 20_000 + m * growth_kib_per_minute, 9, 4)).collect()
    }

    #[test]
    fn slope_of_a_straight_line() {
        let slope = rss_slope_mib_per_hour(&run(16)).unwrap();
        assert!((slope - 0.9375).abs() < 1e-9, "{slope}");
        let flat = rss_slope_mib_per_hour(&run(0)).unwrap();
        assert!(flat.abs() < 1e-9, "{flat}");
    }

    #[test]
    fn slope_ignores_warm_up_and_minute_samples() {
        let mut samples = run(0);
        for s in samples.iter_mut().take(10) {
            s.usage.rss_kib = 1;
        }
        samples.push(Sample { kind: Kind::Minute, ..idle(119, false, 900_000, 9, 4) });
        assert!(rss_slope_mib_per_hour(&samples).unwrap().abs() < 1e-9);
    }

    #[test]
    fn slope_needs_two_points_at_two_times() {
        assert_eq!(rss_slope_mib_per_hour(&[idle(11, false, 5, 1, 1)]), None);
        assert_eq!(rss_slope_mib_per_hour(&[idle(11, false, 5, 1, 1), idle(11, false, 9, 1, 1)]), None);
        assert_eq!(rss_slope_mib_per_hour(&[idle(1, true, 5, 1, 1), idle(2, true, 9, 1, 1)]), None);
        let two =
            rss_slope_mib_per_hour(&[idle(11, false, 1024, 1, 1), idle(71, false, 2048, 1, 1)]).unwrap();
        assert!((two - 1.0).abs() < 1e-9, "{two}");
    }

    #[test]
    fn steady_run_passes() {
        let v = judge(&run(0), Some(1.0), &[]);
        assert!(v.passed(), "{:?}", v.failures);
        assert_eq!(v.baseline, Some(Baseline { fds: 9, threads: 4 }));
    }

    #[test]
    fn growth_at_the_limit_fails() {
        assert!(judge(&run(17), Some(1.0), &[]).passed());
        let v = judge(&run(18), Some(1.0), &[]);
        assert_eq!(v.failures, ["RSS grows 1.055 MiB/h after the warm-up, limit 1 MiB/h"]);
        assert!(judge(&run(18), None, &[]).passed());
        assert!(!judge(&run(16), Some(0.9), &[]).passed());
        assert!(judge(&run(16), Some(0.94), &[]).passed());
    }

    #[test]
    fn baseline_is_the_lowest_warm_up_idle_point() {
        let mut samples = run(0);
        samples[3].usage.fds = 7;
        samples[5].usage.threads = 3;
        samples.push(Sample { kind: Kind::Minute, ..idle(4, true, 1, 1, 1) });
        assert_eq!(baseline(&samples), Some(Baseline { fds: 7, threads: 3 }));
        let v = judge(&samples, None, &[]);
        assert_eq!(v.failures.len(), 110, "every later idle point is above it");
    }

    #[test]
    fn one_fd_or_thread_over_the_baseline_fails() {
        let mut samples = run(0);
        samples[50].usage.fds = 10;
        samples[70].usage.threads = 5;
        let v = judge(&samples, None, &[]);
        assert_eq!(
            v.failures,
            [
                "round 50: 10 fds and 4 threads at the idle point, baseline 9 and 4",
                "round 70: 9 fds and 5 threads at the idle point, baseline 9 and 4"
            ]
        );
    }

    #[test]
    fn unsettled_idle_point_fails_even_when_counts_look_fine() {
        let mut samples = run(0);
        samples[60].settled = false;
        assert_eq!(judge(&samples, None, &[]).failures.len(), 1);
        samples[60].settled = true;
        samples[5].settled = false;
        assert!(judge(&samples, None, &[]).passed(), "warm-up points are not judged");
    }

    #[test]
    fn errors_and_missing_points_fail() {
        let v = judge(&run(0), None, &["round 3: bytes differ".to_owned()]);
        assert_eq!(v.failures, ["round 3: bytes differ"]);
        let v = judge(&[], Some(1.0), &[]);
        assert_eq!(
            v.failures,
            [
                "no idle point in the warm-up",
                "no idle point after the warm-up",
                "too few idle points after the warm-up to judge RSS"
            ]
        );
        let only_warm: Vec<Sample> = run(0).into_iter().take(10).collect();
        assert_eq!(judge(&only_warm, None, &[]).failures, ["no idle point after the warm-up"]);
        let only_late: Vec<Sample> = run(0).into_iter().skip(10).collect();
        assert_eq!(judge(&only_late, None, &[]).failures, ["no idle point in the warm-up"]);
    }

    #[test]
    fn tsv() {
        let s = Sample { kind: Kind::Minute, settled: false, ..idle(2, true, 300, 8, 5) };
        assert_eq!(
            samples_tsv(&[s, idle(3, false, 301, 9, 6)]),
            "seconds\tround\tkind\twarm_up\tsettled\trss_kib\thwm_kib\tfds\tthreads\n\
             120\t2\tminute\t1\t0\t300\t300\t8\t5\n180\t3\tidle\t0\t1\t301\t301\t9\t6\n"
        );
    }
}
