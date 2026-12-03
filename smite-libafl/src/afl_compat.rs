//! Executor wrapper for the parts of AFL++'s loop that `LibAFL` lacks: hang
//! confirmation, per-execution stats, and the `-V` deadline.
//!
//! Stats are written per execution rather than from a stage, because a stage
//! runs once per scheduled entry, which is minutes apart on slow targets.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use libafl::corpus::Corpus;
use libafl::executors::{Executor, ExitKind, HasObservers, SetTimeout};
use libafl::feedbacks::MapFeedbackMetadata;
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::observers::MapObserver;
use libafl::schedulers::powersched::SchedulerMetadata;
use libafl::state::{HasCorpus, HasExecutions, HasSolutions};
use libafl::{Error, HasMetadata, HasNamedMetadata};
use libafl_bolts::tuples::{Handle, MatchName, RefIndexable};

use crate::executor::EdgesObserver;
use crate::signal;
use crate::stats::{AflStats, Counters};

/// AFL++ `KEEP_UNIQUE_HANG`: stop saving hangs past this many.
const MAX_SAVED_HANGS: u64 = 500;

pub struct AflCompatExecutor<E> {
    inner: E,
    edges: Handle<EdgesObserver>,
    map_size: usize,
    exec_timeout: Duration,
    hang_timeout: Duration,
    hangs_dir: PathBuf,
    /// Map entries seen in any timed-out run (AFL++ `virgin_tmout`).
    timeout_coverage: Vec<bool>,
    saved_hangs: u64,
    total_crashes: u64,
    total_timeouts: u64,
    stats: Option<AflStats>,
    deadline: Option<Instant>,
}

impl<E> AflCompatExecutor<E>
where
    E: HasObservers,
    E::Observers: MatchName,
{
    pub fn new(
        inner: E,
        edges: Handle<EdgesObserver>,
        exec_timeout: Duration,
        hang_timeout: Duration,
        hangs_dir: PathBuf,
    ) -> Self {
        let map_size = inner.observers()[&edges].as_ref().usable_count();
        Self {
            inner,
            edges,
            map_size,
            exec_timeout,
            hang_timeout,
            hangs_dir,
            timeout_coverage: vec![false; map_size],
            saved_hangs: 0,
            total_crashes: 0,
            total_timeouts: 0,
            stats: None,
            deadline: None,
        }
    }

    /// Starts the run clock (after seed loading, as AFL++ does) and writes the
    /// first `fuzzer_stats`, which the orchestrator takes as the boot signal.
    pub fn start_fuzzing<S>(
        &mut self,
        state: &S,
        stats_dir: &Path,
        duration: Option<Duration>,
    ) -> Result<(), Error>
    where
        S: HasExecutions
            + HasCorpus<BytesInput>
            + HasSolutions<BytesInput>
            + HasMetadata
            + HasNamedMetadata,
    {
        self.stats = Some(AflStats::start(stats_dir, self.exec_timeout)?);
        self.deadline = duration.map(|d| Instant::now() + d);
        self.write_stats(state, false)
    }

    fn write_stats<S, I>(&mut self, state: &S, last: bool) -> Result<(), Error>
    where
        S: HasExecutions + HasCorpus<I> + HasSolutions<I> + HasMetadata + HasNamedMetadata,
    {
        let Some(writer) = self.stats.as_mut() else {
            return Ok(());
        };
        let coverage = state
            .named_metadata::<MapFeedbackMetadata<u8>>(self.edges.name())
            .ok();
        let counters = Counters {
            executions: *state.executions(),
            cycles_done: state
                .metadata::<SchedulerMetadata>()
                .map_or(0, SchedulerMetadata::queue_cycles),
            corpus_count: state.corpus().count(),
            pending_total: state
                .corpus()
                .ids()
                .filter(|&id| {
                    state
                        .corpus()
                        .get(id)
                        .is_ok_and(|tc| tc.borrow().scheduled_count() == 0)
                })
                .count(),
            saved_crashes: state.solutions().count(),
            saved_hangs: self.saved_hangs,
            total_crashes: self.total_crashes,
            total_timeouts: self.total_timeouts,
            edges_found: coverage.map_or(0, |c| c.num_covered_map_indexes),
            map_size: self.map_size,
        };
        let history = coverage.map_or(&[][..], |c| &c.history_map);
        writer.write(&counters, history, last)?;
        Ok(())
    }

    /// Records the run's map in the timeout coverage; true if any entry is new.
    fn new_timeout_coverage(&mut self) -> bool {
        let map = self.inner.observers()[&self.edges].as_ref().to_vec();
        let mut new = false;
        for (seen, hits) in self.timeout_coverage.iter_mut().zip(map) {
            if hits != 0 && !*seen {
                *seen = true;
                new = true;
            }
        }
        new
    }
}

impl<E: HasObservers> HasObservers for AflCompatExecutor<E> {
    type Observers = E::Observers;

    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        self.inner.observers()
    }

    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        self.inner.observers_mut()
    }
}

impl<E, EM, I, S, Z> Executor<EM, I, S, Z> for AflCompatExecutor<E>
where
    E: Executor<EM, I, S, Z> + HasObservers + SetTimeout,
    E::Observers: MatchName,
    I: HasTargetBytes,
    S: HasExecutions + HasCorpus<I> + HasSolutions<I> + HasMetadata + HasNamedMetadata,
{
    fn run_target(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error> {
        let expired = self.deadline.is_some_and(|at| Instant::now() >= at);
        if expired || signal::stop_requested() {
            self.write_stats(state, true)?;
            return Err(Error::shutting_down());
        }

        let mut kind = self.inner.run_target(fuzzer, state, mgr, input)?;
        match kind {
            ExitKind::Crash => self.total_crashes += 1,
            ExitKind::Timeout => {
                self.total_timeouts += 1;
                kind = self.confirm_hang(fuzzer, state, mgr, input)?;
            }
            _ => {}
        }

        if self.stats.as_ref().is_some_and(AflStats::due) {
            self.write_stats(state, false)?;
        }
        Ok(kind)
    }
}

impl<E> AflCompatExecutor<E>
where
    E: HasObservers + SetTimeout,
    E::Observers: MatchName,
{
    /// AFL++'s timeout path (`save_if_interesting`): a timeout with new
    /// timeout coverage is re-run with the hang timeout; a crash then counts
    /// as a crash, a second timeout is saved to `hangs/`. Timeouts never reach
    /// the corpus.
    fn confirm_hang<EM, I, S, Z>(
        &mut self,
        fuzzer: &mut Z,
        state: &mut S,
        mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error>
    where
        E: Executor<EM, I, S, Z>,
        I: HasTargetBytes,
        S: HasExecutions,
    {
        if self.saved_hangs >= MAX_SAVED_HANGS || !self.new_timeout_coverage() {
            return Ok(ExitKind::Timeout);
        }
        if self.hang_timeout > self.exec_timeout {
            self.inner.set_timeout(self.hang_timeout);
            let rerun = self.inner.run_target(fuzzer, state, mgr, input);
            self.inner.set_timeout(self.exec_timeout);
            match rerun? {
                ExitKind::Timeout => {}
                ExitKind::Crash => {
                    self.total_crashes += 1;
                    return Ok(ExitKind::Crash);
                }
                _ => return Ok(ExitKind::Timeout),
            }
        }
        let name = format!("id:{:06},execs:{}", self.saved_hangs, state.executions());
        fs::write(self.hangs_dir.join(name), &*input.target_bytes())?;
        self.saved_hangs += 1;
        Ok(ExitKind::Timeout)
    }
}
