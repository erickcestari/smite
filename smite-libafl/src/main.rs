//! `LibAFL` fuzzer for smite scenarios running in Nyx VMs.
//!
//! A drop-in for the `afl-fuzz -X` runs in `scripts/smite-orchestrator.py`: it
//! takes the same sharedir and seeds and writes the same files (`fuzzer_stats`,
//! `plot_data`, `fuzz_bitmap`, `queue/`, `crashes/`, `hangs/`), so AFL++ and
//! `LibAFL` campaigns can be compared with the same tooling.

mod afl_compat;
mod cli;
mod executor;
mod feedbacks;
mod fuzzer;
mod mutator;
mod signal;
mod stats;
mod trim;

use std::process::ExitCode;

use clap::Parser;

/// Prefix of the fatal-error line; the orchestrator scans logs for it.
const FATAL_MARKER: &str = "[smite-libafl] FATAL";

fn main() -> ExitCode {
    let args = cli::Args::parse();
    let level = if std::env::var_os("RUST_LOG").is_some() {
        simple_logger::init_with_env()
    } else {
        simple_logger::init_with_level(log::Level::Info)
    };
    level.expect("logger initializes once");

    match fuzzer::run(&args) {
        // A signal before fuzzing started surfaces here as a shutdown too.
        Ok(()) | Err(libafl::Error::ShuttingDown) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{FATAL_MARKER}: {e}");
            ExitCode::FAILURE
        }
    }
}
