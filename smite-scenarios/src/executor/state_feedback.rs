//! Protocol state as fuzzer feedback: each transition of a [`StateTrace`] sets
//! one byte of the Nyx feedback map, so AFL++ keeps an input that reaches a new
//! transition even when it hits no new edge in the target.

use super::state_trace::StateTrace;

/// Writes `trace` to the Nyx feedback map. Does nothing outside Nyx.
///
/// # Panics
///
/// Panics under Nyx if `nyx_init` has not run.
pub fn record(trace: &StateTrace) {
    #[cfg(feature = "nyx")]
    if std::env::var_os("SMITE_NYX").is_some() {
        let mut len = 0;
        // SAFETY: the runner called nyx_init before the scenario started, the
        // map stays mapped for the life of the process, and this is its only
        // reference.
        let map = unsafe {
            let ptr = smite_nyx_sys::nyx_feedback_map(&raw mut len);
            assert!(!ptr.is_null(), "nyx_init has not run");
            std::slice::from_raw_parts_mut(ptr, len)
        };
        mark(map, trace);
    }
    #[cfg(not(feature = "nyx"))]
    let _ = trace;
}

/// Sets the byte of each transition in `trace`.
///
/// # Panics
///
/// Panics if `map` is empty.
pub fn mark(map: &mut [u8], trace: &StateTrace) {
    assert!(!map.is_empty(), "feedback map is empty");
    for (prev, op, state) in trace.transitions() {
        // Set rather than count: AFL++ hit counts would reward repeating a
        // transition.
        map[index(prev, op, state, map.len())] = 1;
    }
}

/// FNV-1a of the transition, stable across builds so map indices from
/// different campaigns stay comparable.
fn index(prev: &str, op: &str, state: &str, len: usize) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in [prev, op, state] {
        // The separator keeps ("ab", "c") and ("a", "bc") apart.
        for byte in part.bytes().chain(std::iter::once(0)) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    usize::try_from(hash % len as u64).expect("index is below len")
}
