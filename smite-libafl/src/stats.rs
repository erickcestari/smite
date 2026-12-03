//! AFL++-format `fuzzer_stats`, `plot_data` and `fuzz_bitmap`, so smitebot,
//! the orchestrator and `smite-evaluation.py` read `LibAFL` runs unchanged.
//!
//! Definitions follow afl-fuzz-stats.c: `edges_found` counts map entries ever
//! hit, `execs_per_sec` is all executions over the run time, and the run time
//! starts once the seeds are loaded.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// AFL++ `STATS_UPDATE_SEC`-like cadence for `fuzzer_stats` and `plot_data`.
const STATS_INTERVAL: Duration = Duration::from_secs(5);
/// `fuzz_bitmap` is large and only read at the end, so write it rarely.
const BITMAP_INTERVAL: Duration = Duration::from_secs(60);

/// AFL++'s header (afl-fuzz-init.c), which `smite-evaluation.py` parses.
const PLOT_HEADER: &str = "# relative_time, cycles_done, cur_item, corpus_count, \
    pending_total, pending_favs, map_size, saved_crashes, saved_hangs, max_depth, \
    execs_per_sec, total_execs, edges_found, total_crashes, servers_count";

/// A snapshot of the campaign counters.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    pub executions: u64,
    pub cycles_done: u64,
    pub corpus_count: usize,
    /// Corpus entries not yet fuzzed.
    pub pending_total: usize,
    pub saved_crashes: usize,
    pub saved_hangs: u64,
    pub total_crashes: u64,
    pub total_timeouts: u64,
    pub edges_found: usize,
    pub map_size: usize,
}

pub struct AflStats {
    dir: PathBuf,
    exec_timeout: Duration,
    start: Instant,
    start_unix: u64,
    last_find: Option<Instant>,
    last_corpus_count: usize,
    last_stats: Option<Instant>,
    last_bitmap: Option<Instant>,
    plot: File,
    plot_window: (Instant, u64),
}

impl AflStats {
    /// Starts the run clock and creates `plot_data` with its header.
    pub fn start(dir: &Path, exec_timeout: Duration) -> io::Result<Self> {
        let mut plot = File::create(dir.join("plot_data"))?;
        writeln!(plot, "{PLOT_HEADER}")?;
        let start = Instant::now();
        Ok(Self {
            dir: dir.to_path_buf(),
            exec_timeout,
            start,
            start_unix: unix_now(),
            last_find: None,
            last_corpus_count: 0,
            last_stats: None,
            last_bitmap: None,
            plot,
            plot_window: (start, 0),
        })
    }

    /// Whether [`Self::write`] has anything due.
    pub fn due(&self) -> bool {
        self.last_stats
            .is_none_or(|at| at.elapsed() >= STATS_INTERVAL)
    }

    /// Writes `fuzzer_stats` and a `plot_data` row, plus `fuzz_bitmap` when it
    /// is due or `last` is set. `history` is the coverage history map.
    pub fn write(&mut self, counters: &Counters, history: &[u8], last: bool) -> io::Result<()> {
        let now = Instant::now();
        if counters.corpus_count > self.last_corpus_count {
            self.last_corpus_count = counters.corpus_count;
            self.last_find = Some(now);
        }
        self.write_fuzzer_stats(counters, now)?;
        self.write_plot_row(counters, now)?;
        if last
            || self
                .last_bitmap
                .is_none_or(|at| at.elapsed() >= BITMAP_INTERVAL)
        {
            write_atomically(&self.dir.join("fuzz_bitmap"), &virgin_bitmap(history))?;
            self.last_bitmap = Some(now);
        }
        self.last_stats = Some(now);
        Ok(())
    }

    fn write_fuzzer_stats(&self, c: &Counters, now: Instant) -> io::Result<()> {
        let run_time = now.duration_since(self.start);
        let execs_per_sec = per_sec(c.executions, run_time);
        let last_find = self.last_find.map_or(0, |at| {
            self.start_unix + at.duration_since(self.start).as_secs()
        });
        let bitmap_cvg = percent(c.edges_found, c.map_size);
        let text = format!(
            "start_time        : {start}\n\
             last_update       : {update}\n\
             run_time          : {run}\n\
             fuzzer_pid        : {pid}\n\
             cycles_done       : {cycles}\n\
             execs_done        : {execs}\n\
             execs_per_sec     : {execs_per_sec:.2}\n\
             corpus_count      : {corpus}\n\
             pending_total     : {pending}\n\
             bitmap_cvg        : {bitmap_cvg:.2}%\n\
             saved_crashes     : {crashes}\n\
             saved_hangs       : {hangs}\n\
             total_crashes     : {total_crashes}\n\
             total_tmout       : {total_timeouts}\n\
             last_find         : {last_find}\n\
             exec_timeout      : {timeout}\n\
             edges_found       : {edges}\n\
             total_edges       : {map_size}\n\
             afl_banner        : smite-libafl\n",
            start = self.start_unix,
            update = unix_now(),
            run = run_time.as_secs(),
            pid = std::process::id(),
            cycles = c.cycles_done,
            execs = c.executions,
            corpus = c.corpus_count,
            pending = c.pending_total,
            crashes = c.saved_crashes,
            hangs = c.saved_hangs,
            total_crashes = c.total_crashes,
            total_timeouts = c.total_timeouts,
            timeout = self.exec_timeout.as_millis(),
            edges = c.edges_found,
            map_size = c.map_size,
        );
        write_atomically(&self.dir.join("fuzzer_stats"), text.as_bytes())
    }

    fn write_plot_row(&mut self, c: &Counters, now: Instant) -> io::Result<()> {
        let (window_start, window_execs) = self.plot_window;
        let execs_per_sec = per_sec(
            c.executions.saturating_sub(window_execs),
            now.duration_since(window_start),
        );
        self.plot_window = (now, c.executions);
        writeln!(
            self.plot,
            "{}, {}, 0, {}, {}, 0, {:.2}%, {}, {}, 0, {execs_per_sec:.2}, {}, {}, {}, 0",
            now.duration_since(self.start).as_secs(),
            c.cycles_done,
            c.corpus_count,
            c.pending_total,
            percent(c.edges_found, c.map_size),
            c.saved_crashes,
            c.saved_hangs,
            c.executions,
            c.edges_found,
            c.total_crashes,
        )?;
        self.plot.flush()
    }
}

/// AFL's virgin-map encoding: 0xff never hit, other values hit.
fn virgin_bitmap(history: &[u8]) -> Vec<u8> {
    history.iter().map(|&bits| !bits).collect()
}

#[expect(clippy::cast_precision_loss, reason = "display-only ratio")]
fn per_sec(count: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 { count as f64 / secs } else { 0.0 }
}

#[expect(clippy::cast_precision_loss, reason = "display-only ratio")]
fn percent(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Readers poll these files, so never expose a half-written one.
fn write_atomically(path: &Path, contents: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    file.write_all(contents)?;
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_stats(dir: &Path) -> Vec<(String, String)> {
        fs::read_to_string(dir.join("fuzzer_stats"))
            .unwrap()
            .lines()
            .map(|line| {
                let (k, v) = line.split_once(':').unwrap();
                (k.trim().to_string(), v.trim().to_string())
            })
            .collect()
    }

    #[test]
    fn writes_files_smite_evaluation_parses() {
        let dir = tempfile::tempdir().unwrap();
        let mut stats = AflStats::start(dir.path(), Duration::from_millis(2000)).unwrap();
        assert!(stats.due());
        let counters = Counters {
            executions: 10,
            corpus_count: 3,
            edges_found: 2,
            map_size: 4,
            saved_crashes: 1,
            ..Counters::default()
        };
        stats.write(&counters, &[0, 0b10, 0, 0b1], true).unwrap();
        assert!(!stats.due());

        let fields = read_stats(dir.path());
        let get = |key: &str| &fields.iter().find(|(k, _)| k == key).unwrap().1;
        assert_eq!(get("edges_found"), "2");
        assert_eq!(get("saved_crashes"), "1");
        assert_eq!(get("bitmap_cvg"), "50.00%");
        assert!(get("execs_per_sec").parse::<f64>().is_ok());

        let plot = fs::read_to_string(dir.path().join("plot_data")).unwrap();
        let mut lines = plot.lines();
        let header: Vec<&str> = lines.next().unwrap()[2..].split(", ").collect();
        let row: Vec<&str> = lines.next().unwrap().split(", ").collect();
        assert_eq!(header.len(), row.len());
        let column = |name: &str| row[header.iter().position(|h| *h == name).unwrap()];
        assert_eq!(column("relative_time"), "0");
        assert_eq!(column("edges_found"), "2");

        let bitmap = fs::read(dir.path().join("fuzz_bitmap")).unwrap();
        assert_eq!(bitmap, [0xff, !0b10, 0xff, !0b1]);
    }
}
