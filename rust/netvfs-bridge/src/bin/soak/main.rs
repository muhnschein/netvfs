// SPDX-License-Identifier: LGPL-2.1-or-later
//! netvfs-soak (feature `test-bins`): starts `netvfs-bridge` as consumer `netvfs-soak` and runs rounds of uploads, downloads, range reads, copies across locations, cancels and a client that leaves mid-download on every location the bridge lists, checking every byte. Idle point after each round: all locations disconnected, fds and threads back to baseline, one bridge maintenance pass later (heap trimmed) the bridge's RSS, fds and threads. Fails on wrong bytes, a hang, a leftover, fds or threads above the warm-up baseline, RSS growth over the limit, or no idle exit. Writes `samples.tsv`, `summary.txt`, `bridge.log` to `--out`. Exit codes: 0 passed, 1 failed, 2 usage error.

mod bridge;
mod data;
mod deadline;
mod options;
mod procfs;
mod router;
mod verdict;
mod work;

use bridge::Bridge;
use deadline::Deadline;
use options::{Length, Options};
use procfs::{Process, Usage};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use verdict::{Kind, Sample, Verdict};
use work::{Client, Place, Stats};

const LISTEN_GUARD: Duration = Duration::from_mins(1);
const LOCATIONS_GUARD: Duration = Duration::from_mins(1);
const SETTLE_GUARD: Duration = Duration::from_mins(3);
const IDLE_EXIT_GUARD: Duration = Duration::from_mins(5);
const SAMPLE_EVERY: Duration = Duration::from_mins(1);
const POLL: Duration = Duration::from_millis(200);
const TRIM_WAIT: Duration = netvfs_bridge::core::MAINTENANCE_INTERVAL.saturating_add(Duration::from_secs(1));
const LOG_LINES: usize = 40;

#[derive(Debug)]
struct Shared {
    started: Instant,
    length: Length,
    round: AtomicU32,
    samples: Mutex<Vec<Sample>>,
}

impl Shared {
    fn sample(&self, kind: Kind, round: u32, settled: bool, usage: Usage) -> Sample {
        let warm_up = self.length.is_warm_up(round, self.started.elapsed());
        self.sample_as(kind, round, warm_up, settled, usage)
    }

    fn sample_as(&self, kind: Kind, round: u32, warm_up: bool, settled: bool, usage: Usage) -> Sample {
        let s = Sample { at: self.started.elapsed(), round, kind, warm_up, settled, usage };
        self.samples.lock().unwrap_or_else(PoisonError::into_inner).push(s);
        s
    }

    fn samples(&self) -> Vec<Sample> {
        self.samples.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

#[derive(Debug, Default)]
struct Report {
    places: Vec<Place>,
    rounds: u32,
    errors: Vec<String>,
    idle_exit: Option<String>,
}

fn say(line: &str) {
    writeln!(std::io::stderr(), "netvfs-soak: {line}").ok();
}

async fn locations(client: &Client, want: usize) -> Result<Vec<netvfs_bridge_proto::WireLocation>, String> {
    let end = Deadline::after(LOCATIONS_GUARD);
    loop {
        let mut listed = client
            .conn
            .proxy()
            .list_locations()
            .await
            .map_err(|e| format!("ListLocations: {}", work::bare_name(&e)))?;
        match listing(listed.len(), want, end.passed()) {
            Listing::Ready => {
                listed.sort_by(|a, b| a.id.cmp(&b.id));
                return Ok(listed);
            }
            Listing::Wait => tokio::time::sleep(POLL).await,
            Listing::Wrong => return Err(format!("{} locations listed, {want} expected", listed.len())),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Listing {
    Ready,
    Wait,
    Wrong,
}

fn listing(listed: usize, want: usize, passed: bool) -> Listing {
    match listed.cmp(&want) {
        std::cmp::Ordering::Equal => Listing::Ready,
        std::cmp::Ordering::Less if !passed => Listing::Wait,
        _ => Listing::Wrong,
    }
}

fn judged_against(base: Option<verdict::Baseline>, warm_up: bool) -> Option<verdict::Baseline> {
    if warm_up { None } else { base }
}

async fn idle_point(
    client: &Client,
    places: &[Place],
    process: &Process,
    shared: &Shared,
    round: u32,
    quiet: Duration,
) -> Result<Sample, String> {
    for place in places {
        client.disconnect(&place.id).await?;
    }
    let read = || process.usage().map_err(|e| format!("cannot read the bridge's /proc: {e}"));
    let warm_up = shared.length.is_warm_up(round, shared.started.elapsed());
    let base = verdict::baseline(&shared.samples());
    let Some(base) = judged_against(base, warm_up) else {
        tokio::time::sleep(quiet).await;
        return Ok(shared.sample_as(Kind::Idle, round, warm_up, true, read()?));
    };
    let end = Deadline::after(SETTLE_GUARD);
    loop {
        let usage = read()?;
        if verdict::settled(&usage, &base) {
            tokio::time::sleep(TRIM_WAIT).await;
            let usage = read()?;
            return Ok(shared.sample_as(Kind::Idle, round, warm_up, verdict::settled(&usage, &base), usage));
        }
        if end.passed() {
            return Ok(shared.sample_as(Kind::Idle, round, warm_up, false, usage));
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn one_round(
    client: &Client,
    socket: &Path,
    places: &[Place],
    round: u32,
    stats: &Arc<Stats>,
) -> Vec<String> {
    let mut tasks = JoinSet::new();
    for (i, here) in places.iter().enumerate() {
        let there =
            places.get(i.saturating_add(1).checked_rem(places.len()).unwrap_or(0)).unwrap_or(here).clone();
        let (client, socket, here, stats) =
            (client.clone(), socket.to_path_buf(), here.clone(), Arc::clone(stats));
        tasks.spawn(async move {
            client
                .round(&socket, &here, &there, round, &stats)
                .await
                .map_err(|e| format!("round {round}, {}: {e}", here.id))
        });
    }
    let mut errors = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => errors.push(e),
            Err(e) => errors.push(format!("round {round}: a task failed: {e}")),
        }
    }
    errors.sort();
    errors
}

async fn tidy(client: &Client, places: &[Place], error: String) -> String {
    for place in places {
        if let Err(e) = client.clear(place).await {
            say(&format!("cannot tidy up: {e}"));
        }
    }
    error
}

async fn soak(
    options: &Options,
    work: &Path,
    shared: &Arc<Shared>,
    stats: &Arc<Stats>,
    report: &mut Report,
) -> Result<(), String> {
    let mut bridge = Bridge::spawn(&options.bridge, work)
        .map_err(|e| format!("cannot start {}: {e}", options.bridge.display()))?;
    let result = soak_with(options, &mut bridge, shared, stats, report).await;
    if let Err(e) = &result {
        say(&format!("bridge log tail:\n{}", bridge.log_tail(LOG_LINES)));
        report.errors.push(e.clone());
    }
    Ok(())
}

async fn soak_with(
    options: &Options,
    bridge: &mut Bridge,
    shared: &Arc<Shared>,
    stats: &Arc<Stats>,
    report: &mut Report,
) -> Result<(), String> {
    let conn = bridge.connect(LISTEN_GUARD).await.map_err(|e| e.to_string())?;
    let client = Client::hello(conn).await?;
    let process = Process::new(Path::new("/proc"), bridge.pid());
    let run = format!("netvfs-soak-{}", std::process::id());
    for (index, location) in locations(&client, options.expect_locations).await?.iter().enumerate() {
        let place = match client.place(location, index, &run).await {
            Ok(place) => place,
            Err(e) => return Err(tidy(&client, &report.places, e).await),
        };
        say(&format!("{} ({}) at {}", place.id, place.provider, String::from_utf8_lossy(&place.run_dir)));
        report.places.push(place);
    }
    let sampling = Arc::new(AtomicBool::new(true));
    let sampler = {
        let (shared, sampling, process) = (Arc::clone(shared), Arc::clone(&sampling), process.clone());
        tokio::spawn(async move {
            let mut every = tokio::time::interval(SAMPLE_EVERY);
            every.tick().await;
            while sampling.load(Ordering::Relaxed) {
                every.tick().await;
                if let Ok(usage) = process.usage() {
                    shared.sample(Kind::Minute, shared.round.load(Ordering::Relaxed), true, usage);
                }
            }
        })
    };
    let mut round = 0_u32;
    let outcome = loop {
        if options.length.is_done(round, shared.started.elapsed()) {
            break Ok(());
        }
        shared.round.store(round, Ordering::Relaxed);
        let errors = one_round(&client, &bridge.socket, &report.places, round, stats).await;
        if !errors.is_empty() {
            report.errors.extend(errors);
            break Err(format!("round {round} failed"));
        }
        if let Some(status) = bridge.exited() {
            break Err(format!("netvfs-bridge ended with {status} in round {round}"));
        }
        let s = idle_point(&client, &report.places, &process, shared, round, options.quiet).await?;
        say(&format!(
            "round {round}: rss {} KiB, fds {}, threads {}{}",
            s.usage.rss_kib,
            s.usage.fds,
            s.usage.threads,
            if s.warm_up {
                " (warm-up)"
            } else if s.settled {
                ""
            } else {
                " (not settled)"
            }
        ));
        round = round.saturating_add(1);
        report.rounds = round;
    };
    sampling.store(false, Ordering::Relaxed);
    sampler.abort();
    if let Err(e) = outcome {
        return Err(tidy(&client, &report.places, e).await);
    }
    for place in &report.places {
        client.clear(place).await?;
        client.disconnect(&place.id).await?;
    }
    client.conn.close().await;
    let since = Instant::now();
    report.idle_exit = Some(match bridge.wait_exit(IDLE_EXIT_GUARD).await {
        Some(status) if status.success() => format!("exit 0 after {} s", since.elapsed().as_secs()),
        Some(status) => return Err(format!("netvfs-bridge ended with {status} instead of an idle exit")),
        None => return Err(format!("no idle exit within {IDLE_EXIT_GUARD:?} of the last client leaving")),
    });
    Ok(())
}

fn summary(
    options: &Options,
    verdict: &Verdict,
    report: &Report,
    samples: &[Sample],
    stats: &Stats,
) -> String {
    let mut out = String::new();
    let idle: Vec<&Sample> = samples.iter().filter(|s| s.kind == Kind::Idle && !s.warm_up).collect();
    let peak = samples.iter().map(|s| s.usage.hwm_kib).max().unwrap_or(0);
    let lines = [
        format!("verdict: {}", if verdict.passed() { "pass" } else { "fail" }),
        format!("length: {:?}", options.length),
        format!("rounds: {}", report.rounds),
        format!(
            "locations: {}",
            report.places.iter().map(|p| format!("{} {}", p.id, p.provider)).collect::<Vec<_>>().join(", ")
        ),
        format!(
            "moved: {} bytes in {} jobs, {} cancels, {} clients left mid-download",
            stats.bytes.load(Ordering::Relaxed),
            stats.jobs.load(Ordering::Relaxed),
            stats.cancels.load(Ordering::Relaxed),
            stats.disconnects.load(Ordering::Relaxed)
        ),
        format!(
            "rss_growth_mib_per_hour: {}",
            verdict.rss_slope_mib_per_hour.map_or_else(|| "n/a".to_owned(), |s| format!("{s:.3}"))
        ),
        format!(
            "rss_limit_mib_per_hour: {}",
            options.max_rss_growth_mib_per_hour.map_or_else(|| "not judged".to_owned(), |l| l.to_string())
        ),
        format!(
            "rss_kib_after_warm_up: first {} last {}",
            idle.first().map_or(0, |s| s.usage.rss_kib),
            idle.last().map_or(0, |s| s.usage.rss_kib)
        ),
        format!("peak_hwm_kib: {peak}"),
        format!(
            "baseline: {}",
            verdict
                .baseline
                .map_or_else(|| "n/a".to_owned(), |b| format!("{} fds, {} threads", b.fds, b.threads))
        ),
        format!("idle_exit: {}", report.idle_exit.as_deref().unwrap_or("not seen")),
    ];
    for line in lines
        .iter()
        .chain(verdict.failures.iter().map(|f| format!("failure: {f}")).collect::<Vec<_>>().iter())
    {
        writeln!(out, "{line}").ok();
    }
    out
}

fn run(options: &Options) -> Result<bool, String> {
    std::fs::create_dir_all(&options.out)
        .map_err(|e| format!("cannot create {}: {e}", options.out.display()))?;
    let work: PathBuf = std::env::temp_dir().join(format!("netvfs-soak-{}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    let shared = Arc::new(Shared {
        started: Instant::now(),
        length: options.length,
        round: AtomicU32::new(0),
        samples: Mutex::new(Vec::new()),
    });
    let stats = Arc::new(Stats::default());
    let mut report = Report::default();
    runtime.block_on(soak(options, &work, &shared, &stats, &mut report))?;
    drop(runtime);
    std::fs::copy(work.join("bridge.log"), options.out.join("bridge.log")).ok();
    std::fs::remove_dir_all(&work).ok();
    let samples = shared.samples();
    let mut errors = report.errors.clone();
    if report.idle_exit.is_none() && errors.is_empty() {
        errors.push("no idle exit".to_owned());
    }
    let verdict = verdict::judge(&samples, options.max_rss_growth_mib_per_hour, &errors);
    let text = summary(options, &verdict, &report, &samples, &stats);
    let write = |name: &str, data: &str| {
        std::fs::write(options.out.join(name), data).map_err(|e| format!("cannot write {name}: {e}"))
    };
    write("samples.tsv", &verdict::samples_tsv(&samples))?;
    write("summary.txt", &text)?;
    std::io::stderr().write_all(text.as_bytes()).ok();
    Ok(verdict.passed())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(options) = options::parse(&args) else {
        say(options::USAGE);
        return ExitCode::from(2);
    };
    match run(&options) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            say(&e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_many_locations_fail_at_once_and_too_few_only_after_the_deadline() {
        assert_eq!(listing(2, 2, false), Listing::Ready);
        assert_eq!(listing(2, 2, true), Listing::Ready);
        assert_eq!(listing(1, 2, false), Listing::Wait);
        assert_eq!(listing(1, 2, true), Listing::Wrong);
        assert_eq!(listing(3, 2, false), Listing::Wrong);
        assert_eq!(listing(3, 2, true), Listing::Wrong);
    }

    #[test]
    fn an_idle_point_keeps_the_warm_up_it_started_in() {
        let shared = Shared {
            started: Instant::now(),
            length: Length::Time { total: Duration::from_hours(2), warm_up: Duration::from_hours(1) },
            round: AtomicU32::new(0),
            samples: Mutex::new(Vec::new()),
        };
        let usage = Usage { rss_kib: 7, hwm_kib: 8, fds: 9, threads: 4 };
        let after = shared.sample_as(Kind::Idle, 3, false, true, usage);
        let during = shared.sample(Kind::Idle, 3, false, usage);
        assert_eq!(
            (after.warm_up, after.round, after.kind, after.settled, after.usage),
            (false, 3, Kind::Idle, true, usage)
        );
        assert_eq!((during.warm_up, during.settled), (true, false));
        assert_eq!(shared.samples(), vec![after, during]);
    }

    #[test]
    fn idle_points_are_judged_against_the_baseline_only_after_the_warm_up() {
        let base = verdict::Baseline { fds: 9, threads: 4 };
        assert_eq!(judged_against(Some(base), false), Some(base));
        assert_eq!(judged_against(Some(base), true), None);
        assert_eq!(judged_against(None, false), None);
    }
}
