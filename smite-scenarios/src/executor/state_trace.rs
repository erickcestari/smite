//! Abstract protocol state of an execution, recorded after each step so a
//! campaign's distinct states can be counted on the host or used as feedback.
//!
//! An execution renders as one line, split into chunks that each fit a Nyx
//! hprintf:
//!
//! ```text
//! smite-state v1 <input hash> <chunk>/<chunks> <outcome> <payload chunk>
//! ```
//!
//! The payload chunks concatenate to steps `<op>=<state>` separated by spaces.
//! A state is one token per channel, sorted and comma-separated, or `-` if
//! there are none. A token is a phase followed by flags in this order:
//!
//! - `o` / `a`: negotiation, `open_channel` sent / `accept_channel` received
//! - `f` / `s`: channel, `funding_created` sent / `funding_signed` received
//! - `R` / `r`: `channel_ready` sent / received
//! - `m`: funding transaction mined
//! - `!`: funding outpoint does not pay the negotiated output
//! - `x`: we sent a signature the peer must reject
//! - `p`: funding mined before `funding_created`
//! - `d`: `shutdown` sent
//! - `h<n>`: HTLCs we added, not yet committed, rounded down to a power of
//!   two or to BOLT 2's limit of 483, so each extra HTLC is not a new state

use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use bitcoin::Txid;
use smite::bolt::{ChannelId, TemporaryChannelId};
use smite::channel_state::{ChannelState, CommitmentUpdate};
use smite::noise::ConnectionError;
use smite::pending_channel::PendingChannel;

use super::ExecuteError;

/// Format version, bumped whenever the meaning of a token changes.
const VERSION: &str = "v2";

/// Longest line [`emit`] sends. QEMU-Nyx silently truncates an hprintf to the
/// 2686 bytes left in its 4 KiB aux buffer.
const MAX_LINE_LEN: usize = 2048;

/// Room reserved in each line for the `<chunk>/<chunks>` field.
const CHUNK_INDEX_LEN: usize = 24;

/// BOLT 2's upper bound on `max_accepted_htlcs`.
const MAX_ACCEPTED_HTLCS: usize = 483;

/// The executor state an abstract state is computed from.
pub struct StateView<'a> {
    pub channel_states: &'a HashMap<ChannelId, ChannelState>,
    pub negotiations: &'a HashMap<TemporaryChannelId, PendingChannel>,
    pub mined_txids: &'a HashSet<Txid>,
}

/// The steps of one execution: each operation that may change the protocol
/// state, and the abstract state after it.
#[derive(Default)]
pub struct StateTrace {
    steps: Vec<(String, String)>,
    /// Channels we sent `shutdown` on, which the executor does not track.
    shutdowns: HashSet<ChannelId>,
}

impl StateTrace {
    /// Records `op` and the abstract state it left.
    pub fn record(&mut self, op: String, view: &StateView) {
        let state = self.abstract_state(view);
        self.steps.push((op, state));
    }

    /// Records that we sent `shutdown` on `channel_id`.
    pub fn on_shutdown(&mut self, channel_id: ChannelId) {
        self.shutdowns.insert(channel_id);
    }

    /// Records the final state as an `end` step if it differs from the last
    /// one, which happens when an operation fails after changing the state.
    pub fn finish(&mut self, view: &StateView) {
        let state = self.abstract_state(view);
        let last = self.steps.last().map_or("-", |(_, s)| s.as_str());
        if state != last {
            self.steps.push(("end".to_string(), state));
        }
    }

    /// Yields each step as `(previous state, op, state)`, starting from `-`.
    pub fn transitions(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        let previous = std::iter::once("-").chain(self.steps.iter().map(|(_, s)| s.as_str()));
        previous
            .zip(&self.steps)
            .map(|(prev, (op, state))| (prev, op.as_str(), state.as_str()))
    }

    /// Renders the trace as lines of at most [`MAX_LINE_LEN`] bytes.
    ///
    /// # Panics
    ///
    /// Panics if `input_hash` or `outcome` contain a space, which would break
    /// the line's fields.
    #[must_use]
    pub fn render(&self, input_hash: &str, outcome: &str) -> Vec<String> {
        assert!(
            !input_hash.contains(' ') && !outcome.contains(' '),
            "header fields must not contain spaces"
        );
        let payload = self
            .steps
            .iter()
            .map(|(op, state)| format!("{op}={state}"))
            .collect::<Vec<_>>()
            .join(" ");
        debug_assert!(payload.is_ascii(), "tokens are ASCII");

        let header_len = format!("smite-state {VERSION} {input_hash}  {outcome} ").len();
        let budget = MAX_LINE_LEN - header_len - CHUNK_INDEX_LEN;
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.as_bytes().chunks(budget).collect()
        };
        chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                let chunk = std::str::from_utf8(chunk).expect("payload is ASCII");
                format!(
                    "smite-state {VERSION} {input_hash} {}/{} {outcome} {chunk}",
                    i + 1,
                    chunks.len()
                )
            })
            .collect()
    }

    fn abstract_state(&self, view: &StateView) -> String {
        let mut tokens: Vec<String> = view
            .negotiations
            .values()
            .filter(|pending| !pending.funding_built)
            .map(|pending| {
                if pending.accept_channel.is_some() {
                    "a"
                } else {
                    "o"
                }
                .to_string()
            })
            .collect();
        tokens.extend(
            view.channel_states
                .iter()
                .map(|(id, state)| self.channel_token(id, state, view.mined_txids)),
        );
        if tokens.is_empty() {
            return "-".to_string();
        }
        tokens.sort_unstable();
        tokens.join(",")
    }

    fn channel_token(
        &self,
        channel_id: &ChannelId,
        state: &ChannelState,
        mined_txids: &HashSet<Txid>,
    ) -> String {
        let mut token = String::from(if state.funding_signed_received {
            "s"
        } else {
            "f"
        });
        let flags = [
            ('R', state.next_holder_per_commitment_point().is_some()),
            ('r', state.received_channel_ready_point.is_some()),
            (
                'm',
                mined_txids.contains(&state.config.funding_outpoint.txid),
            ),
            ('!', !state.is_funding_outpoint_valid),
            ('x', state.sent_invalid_signature),
            ('p', state.was_funding_mined_prematurely),
            ('d', self.shutdowns.contains(channel_id)),
        ];
        token.extend(flags.iter().filter(|(_, set)| *set).map(|(flag, _)| flag));
        let htlcs = state
            .counterparty_commitment_updates()
            .pending_commit
            .iter()
            .filter(|update| matches!(update, CommitmentUpdate::AddHtlc(_)))
            .count();
        if htlcs > 0 {
            write!(token, "h{}", round_htlcs(htlcs)).expect("writing to a String cannot fail");
        }
        token
    }
}

/// Rounds a positive HTLC count down to a power of two, or to
/// [`MAX_ACCEPTED_HTLCS`] at and past the limit.
fn round_htlcs(n: usize) -> usize {
    assert!(n > 0, "no HTLC token for zero HTLCs");
    if n >= MAX_ACCEPTED_HTLCS {
        MAX_ACCEPTED_HTLCS
    } else {
        1 << n.ilog2()
    }
}

/// Names how an execution ended, for the line's `<outcome>` field.
#[must_use]
pub fn outcome(result: &Result<(), ExecuteError>) -> String {
    let Err(e) = result else {
        return "ok".to_string();
    };
    match e {
        ExecuteError::Connection(ConnectionError::Io(io))
            if matches!(
                io.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            "timeout".to_string()
        }
        ExecuteError::Connection(_) => "conn".to_string(),
        ExecuteError::Decode(_) => "decode".to_string(),
        ExecuteError::UnexpectedMessage { got, .. } => format!("unexpected-{}", got.as_u16()),
        ExecuteError::PeerError(_) => "peer-error".to_string(),
        ExecuteError::InsufficientFunds(_) => "funds".to_string(),
        ExecuteError::Violation(_) => "violation".to_string(),
    }
}

/// Sends `lines` to the host: through hprintf under Nyx, which reaches a file
/// only when afl-fuzz runs with `AFL_NYX_LOG`, otherwise through the log.
pub fn emit(lines: &[String]) {
    #[cfg(feature = "nyx")]
    if std::env::var_os("SMITE_NYX").is_some() {
        for line in lines {
            // SAFETY: `line` is valid for `line.len()` bytes for the duration
            // of the call, which copies it.
            unsafe {
                smite_nyx_sys::nyx_println(line.as_ptr().cast(), line.len());
            }
        }
        return;
    }
    for line in lines {
        log::info!(target: "state_trace", "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::round_htlcs;

    #[test]
    fn round_htlcs_keeps_the_bolt_limit_apart() {
        let counts = [1, 2, 3, 4, 7, 8, 482, 483, 500];
        assert_eq!(counts.map(round_htlcs), [1, 2, 2, 4, 4, 8, 256, 483, 483]);
    }
}
