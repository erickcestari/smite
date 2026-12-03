//! Command-line interface, mirroring the `afl-fuzz` flags the orchestrator uses.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};

/// Nyx maps the input buffer page by page and aborts on a partial page.
const NYX_PAGE_SIZE: u32 = 4096;

#[derive(Debug, Parser)]
#[command(about = "LibAFL fuzzer for smite scenarios in Nyx VMs")]
pub struct Args {
    /// Seed corpus directory.
    #[arg(short = 'i', long)]
    pub input: PathBuf,

    /// Output directory: results go to `<OUTPUT>/default`, Nyx scratch to `<OUTPUT>/workdir`.
    #[arg(short = 'o', long)]
    pub output: PathBuf,

    /// Per-execution timeout in milliseconds.
    #[arg(short = 't', long = "timeout", default_value_t = 2000)]
    pub exec_timeout_ms: u64,

    /// Timeout for re-running a timed-out input before saving it as a hang
    /// (AFL++ `AFL_HANG_TMOUT`), in milliseconds.
    #[arg(long = "hang-timeout", default_value_t = 4000)]
    pub hang_timeout_ms: u64,

    /// Stop after fuzzing this many seconds, counted once the seeds are loaded
    /// (AFL++ `-V`). Runs until interrupted when omitted.
    #[arg(short = 'V', long = "duration")]
    pub duration_secs: Option<u64>,

    /// RNG seed. Defaults to the current time.
    #[arg(short = 's', long)]
    pub seed: Option<u64>,

    /// How inputs are mutated: `ir` for IR scenarios, `havoc` for byte scenarios.
    #[arg(short = 'm', long, value_enum, default_value_t = MutatorKind::Ir)]
    pub mutator: MutatorKind,

    /// Disable the IR trim stage.
    #[arg(long)]
    pub no_trim: bool,

    /// Path to AFL++'s `libnyx.so`.
    #[arg(long)]
    pub libnyx: PathBuf,

    /// Nyx input buffer size in bytes, length prefix included. Default matches
    /// AFL++'s `MAX_FILE`.
    #[arg(long, default_value_t = 1 << 20, value_parser = parse_input_buffer_size)]
    pub input_buffer_size: u32,

    /// Nyx sharedir prepared by `scripts/setup-nyx.sh`.
    pub sharedir: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum MutatorKind {
    Ir,
    Havoc,
}

impl Args {
    pub fn exec_timeout(&self) -> Duration {
        Duration::from_millis(self.exec_timeout_ms)
    }

    pub fn hang_timeout(&self) -> Duration {
        Duration::from_millis(self.hang_timeout_ms)
    }
}

fn parse_input_buffer_size(s: &str) -> Result<u32, String> {
    let size: u32 = s.parse().map_err(|e| format!("{e}"))?;
    if size == 0 || !size.is_multiple_of(NYX_PAGE_SIZE) {
        return Err(format!(
            "must be a positive multiple of {NYX_PAGE_SIZE} (QEMU-Nyx maps whole pages)"
        ));
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_buffer_size_must_be_whole_pages() {
        assert_eq!(parse_input_buffer_size("1048576"), Ok(1 << 20));
        assert!(parse_input_buffer_size("0").is_err());
        assert!(parse_input_buffer_size("4097").is_err());
        assert!(parse_input_buffer_size("x").is_err());
    }
}
