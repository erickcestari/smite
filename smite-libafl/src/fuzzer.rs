//! Wires the components into a fuzzer that mirrors `afl-fuzz -p explore` with
//! the IR custom mutator: weighted queue selection with the explore power
//! schedule, favored-entry culling, calibration, trim, then mutation.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use libafl::corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus};
use libafl::events::SimpleEventManager;
use libafl::feedbacks::{
    AflMapFeedback, CrashFeedback, ExitKindFeedback, MapFeedback, TimeFeedback,
};
use libafl::fuzzer::{Fuzzer, StdFuzzer};
use libafl::inputs::BytesInput;
use libafl::monitors::SimpleMonitor;
use libafl::mutators::{HavocScheduledMutator, havoc_mutations};
use libafl::observers::{CanTrack, HitcountsMapObserver, StdMapObserver, TimeObserver};
use libafl::schedulers::powersched::PowerSchedule;
use libafl::schedulers::{IndexesLenTimeMinimizerScheduler, StdWeightedScheduler};
use libafl::stages::{CalibrationStage, StdPowerMutationalStage};
use libafl::state::{HasCorpus, HasExecutions, HasMaxSize, StdState};
use libafl::{Error, feedback_and_fast, feedback_or};
use libafl_bolts::current_nanos;
use libafl_bolts::rands::StdRand;
use libafl_bolts::simd::MaxReducer;
use libafl_bolts::tuples::{Handled, tuple_list};
use smite_libnyx::{Libnyx, NyxVm};

use crate::afl_compat::AflCompatExecutor;
use crate::cli::{Args, MutatorKind};
use crate::executor::{NyxAuxObserver, NyxExecutor};
use crate::feedbacks::{CrashLogFeedback, EdgePresenceIsNovel, OkLogic};
use crate::mutator::IrMutator;
use crate::signal;
use crate::trim::IrTrimStage;

/// Name of the coverage map; also the name of its feedback's history metadata.
const EDGES: &str = "edges";

struct OutputDirs {
    stats: PathBuf,
    queue: PathBuf,
    crashes: PathBuf,
    hangs: PathBuf,
    workdir: PathBuf,
}

impl OutputDirs {
    /// AFL++'s layout for a runner named `default`, so the orchestrator's
    /// paths (`afl-out/default/...`, `afl-out/workdir`) work unchanged.
    fn create(output: &std::path::Path) -> Result<Self, Error> {
        // QEMU-Nyx resolves the workdir from its own cwd, so it must be absolute.
        let output = std::path::absolute(output)?;
        let stats = output.join("default");
        let dirs = Self {
            queue: stats.join("queue"),
            crashes: stats.join("crashes"),
            hangs: stats.join("hangs"),
            workdir: output.join("workdir"),
            stats,
        };
        if dirs.stats.join("fuzzer_stats").exists() {
            return Err(Error::illegal_argument(format!(
                "{} already holds a campaign; resuming is not supported",
                dirs.stats.display()
            )));
        }
        for dir in [&dirs.queue, &dirs.crashes, &dirs.hangs] {
            fs::create_dir_all(dir)?;
        }
        Ok(dirs)
    }
}

/// Boots the VM, loads the seeds and fuzzes until the deadline or a signal.
pub fn run(args: &Args) -> Result<(), Error> {
    signal::install_handlers();
    let seeds = seed_files(&args.input)?;
    let dirs = OutputDirs::create(&args.output)?;

    let vm = boot_vm(args, &dirs.workdir)?;

    // SAFETY: the bitmap is mapped once at boot and lives as long as `vm`,
    // which the executor below owns together with this observer.
    let edges = HitcountsMapObserver::new(unsafe {
        StdMapObserver::from_mut_ptr(EDGES, vm.bitmap_ptr(), vm.bitmap_size())
    })
    .track_indices();
    let time = TimeObserver::new("time");
    let aux = NyxAuxObserver::default();
    let (edges_handle, aux_handle) = (edges.handle(), aux.handle());

    // AFL++ novelty: a new hit-count bucket on any edge (OR of bucket bits).
    let map_feedback = AflMapFeedback::new(&edges);
    let calibration = CalibrationStage::new(&map_feedback);
    let mut feedback = feedback_and_fast!(
        ExitKindFeedback::<OkLogic>::new(),
        feedback_or!(map_feedback, TimeFeedback::new(&time))
    );
    let mut objective = feedback_and_fast!(
        CrashFeedback::new(),
        MapFeedback::<_, EdgePresenceIsNovel, _, MaxReducer>::with_name("crash_edges", &edges),
        CrashLogFeedback::new(aux_handle.clone(), dirs.crashes.clone())
    );

    let seed = args.seed.unwrap_or_else(current_nanos);
    log::info!("rng seed {seed}");
    let mut state = StdState::new(
        StdRand::with_seed(seed),
        queue_corpus(&dirs.queue)?,
        OnDiskCorpus::with_meta_format_and_prefix(&dirs.crashes, None, None, false)?,
        &mut feedback,
        &mut objective,
    )?;

    let scheduler = IndexesLenTimeMinimizerScheduler::new(
        &edges,
        StdWeightedScheduler::with_schedule(&mut state, &edges, Some(PowerSchedule::explore())),
    );
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
    let mut mgr = SimpleEventManager::new(SimpleMonitor::new(|line: &str| log::info!("{line}")));

    let nyx = NyxExecutor::new(
        vm,
        tuple_list!(edges, time, aux),
        aux_handle,
        args.exec_timeout(),
    );
    state.set_max_size(nyx.max_input_len());
    let mut executor = AflCompatExecutor::new(
        nyx,
        edges_handle.clone(),
        args.exec_timeout(),
        args.hang_timeout(),
        dirs.hangs.clone(),
    );

    // AFL++ queues every seed, interesting or not.
    state.load_initial_inputs_by_filenames_forced(&mut fuzzer, &mut executor, &mut mgr, &seeds)?;
    executor.start_fuzzing(
        &state,
        &dirs.stats,
        args.duration_secs.map(Duration::from_secs),
    )?;
    log::info!("fuzzing with {} seeds", state.corpus().count());

    let result = match (args.mutator, args.no_trim) {
        (MutatorKind::Ir, false) => fuzzer.fuzz_loop(
            &mut tuple_list!(
                calibration,
                IrTrimStage::new(edges_handle),
                StdPowerMutationalStage::new(IrMutator::default())
            ),
            &mut executor,
            &mut state,
            &mut mgr,
        ),
        (MutatorKind::Ir, true) => fuzzer.fuzz_loop(
            &mut tuple_list!(
                calibration,
                StdPowerMutationalStage::new(IrMutator::default())
            ),
            &mut executor,
            &mut state,
            &mut mgr,
        ),
        (MutatorKind::Havoc, _) => fuzzer.fuzz_loop(
            &mut tuple_list!(
                calibration,
                StdPowerMutationalStage::new(HavocScheduledMutator::new(havoc_mutations()))
            ),
            &mut executor,
            &mut state,
            &mut mgr,
        ),
    };
    match result {
        Err(Error::ShuttingDown) => {
            log::info!("stopped after {} executions", state.executions());
            Ok(())
        }
        other => other,
    }
}

/// The queue, without lock files: those only matter when processes share it.
fn queue_corpus(dir: &std::path::Path) -> Result<InMemoryOnDiskCorpus<BytesInput>, Error> {
    InMemoryOnDiskCorpus::with_meta_format_and_prefix(dir, None, None, false)
}

/// Seed files in `dir`, listed up front so a bad seed dir fails before the
/// slow VM boot. `LibAFL`'s directory walk would skip a hidden `dir` (such as
/// the orchestrator's `.default-seeds`) entirely.
fn seed_files(dir: &std::path::Path) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let hidden = entry.file_name().to_string_lossy().starts_with('.');
        let metadata = entry.metadata()?;
        if !hidden && metadata.is_file() && metadata.len() > 0 {
            files.push(entry.path());
        }
    }
    if files.is_empty() {
        return Err(Error::illegal_argument(format!(
            "no seed files in {}",
            dir.display()
        )));
    }
    files.sort();
    Ok(files)
}

/// Loads libnyx and boots the VM from the sharedir, as `afl-fuzz -X` does.
fn boot_vm(args: &Args, workdir: &std::path::Path) -> Result<NyxVm<'static>, Error> {
    // Leaked so the VM can borrow it for the process lifetime; libnyx stays
    // loaded until exit either way.
    let libnyx: &'static Libnyx = Box::leak(Box::new(
        Libnyx::load(&args.libnyx).map_err(Error::illegal_argument)?,
    ));
    log::info!("booting Nyx VM from {}", args.sharedir.display());
    // The executor sets the exact timeout; boot only takes whole seconds.
    let boot_timeout = u8::try_from(args.exec_timeout().as_secs().max(1)).unwrap_or(u8::MAX);
    libnyx
        .boot(
            &std::path::absolute(&args.sharedir)?,
            workdir,
            args.input_buffer_size,
            0,
            boot_timeout,
        )
        .map_err(Error::illegal_state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_files_reads_hidden_dirs_but_skips_hidden_and_empty_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".default-seeds");
        fs::create_dir(&dir).unwrap();
        assert!(seed_files(&dir).is_err());

        fs::write(dir.join("b"), [0]).unwrap();
        fs::write(dir.join("a"), [1, 2]).unwrap();
        fs::write(dir.join("empty"), []).unwrap();
        fs::write(dir.join(".state"), [3]).unwrap();
        fs::create_dir(dir.join("sub")).unwrap();
        assert_eq!(seed_files(&dir).unwrap(), [dir.join("a"), dir.join("b")]);
    }
}
