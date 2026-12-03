//! Trim session shared by every fuzzing engine front end.

use super::{
    CommonSubexpressionEliminator, DeadCodeEliminator, MinimizeSession, Minimizer, Truncator,
};
use crate::Program;

/// Shrinks a corpus entry: a [`Truncator`] prefix search, then one
/// [`DeadCodeEliminator`] + [`CommonSubexpressionEliminator`] cleanup of the
/// shortest accepted prefix, if that cleanup changes anything.
pub struct TrimSession {
    truncator: Truncator,
    cleanup: Cleanup,
    /// Encoded length of the input the session started from.
    input_len: usize,
    accepted_any: bool,
}

enum Cleanup {
    /// Still truncating.
    Pending,
    Offered(Program),
    Accepted(Program),
    Done,
}

impl TrimSession {
    /// Starts a session for an encoded program. Returns `None` when there is
    /// nothing to trim: the input does not decode or has no instructions.
    #[must_use]
    pub fn from_bytes(input: &[u8]) -> Option<Self> {
        let program: Program = postcard::from_bytes(input).ok()?;
        if program.instructions.is_empty() {
            return None;
        }
        let mut session = Self {
            truncator: Truncator::new(program),
            cleanup: Cleanup::Pending,
            input_len: input.len(),
            accepted_any: false,
        };
        session.start_cleanup_if_truncated();
        Some(session)
    }

    /// Whether the pending candidate is the cleanup rather than a prefix.
    #[must_use]
    pub fn is_cleanup(&self) -> bool {
        matches!(self.cleanup, Cleanup::Offered(_))
    }

    /// Encodes the pending candidate into `out`. Returns `false` when there is
    /// none or it does not encode smaller than the input; report such a
    /// candidate as rejected without running it, as AFL++ does.
    pub fn encode_candidate(&self, out: &mut Vec<u8>) -> bool {
        let Some(candidate) = self.candidate() else {
            out.clear();
            return false;
        };
        crate::strategy::encode_bounded(candidate, out, self.input_len - 1)
    }

    /// The last accepted program, or `None` if no candidate was accepted.
    #[must_use]
    pub fn into_accepted(self) -> Option<Program> {
        self.accepted_any.then(|| match self.cleanup {
            Cleanup::Accepted(program) => program,
            _ => self.truncator.program().clone(),
        })
    }

    fn start_cleanup_if_truncated(&mut self) {
        if self.truncator.candidate().is_some() {
            return;
        }
        let mut cleaned = self.truncator.program().clone();
        let dce_changed = DeadCodeEliminator.minimize(&mut cleaned);
        let cse_changed = CommonSubexpressionEliminator.minimize(&mut cleaned);
        self.cleanup = if dce_changed || cse_changed {
            Cleanup::Offered(cleaned)
        } else {
            Cleanup::Done
        };
    }
}

impl MinimizeSession for TrimSession {
    fn candidate(&self) -> Option<&Program> {
        match &self.cleanup {
            Cleanup::Pending => self.truncator.candidate(),
            Cleanup::Offered(program) => Some(program),
            Cleanup::Accepted(_) | Cleanup::Done => None,
        }
    }

    fn feedback(&mut self, accepted: bool) {
        match std::mem::replace(&mut self.cleanup, Cleanup::Done) {
            Cleanup::Pending => {
                self.cleanup = Cleanup::Pending;
                self.truncator.feedback(accepted);
                self.start_cleanup_if_truncated();
            }
            Cleanup::Offered(program) if accepted => self.cleanup = Cleanup::Accepted(program),
            Cleanup::Offered(_) => {}
            finished @ (Cleanup::Accepted(_) | Cleanup::Done) => {
                self.cleanup = finished;
                return;
            }
        }
        self.accepted_any |= accepted;
    }

    fn program(&self) -> &Program {
        match &self.cleanup {
            Cleanup::Accepted(program) => program,
            _ => self.truncator.program(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Operation, ProgramBuilder};

    fn encode(program: &Program) -> Vec<u8> {
        postcard::to_allocvec(program).expect("encode")
    }

    fn mine_blocks(n: u8) -> Program {
        let mut builder = ProgramBuilder::new();
        for blocks in 1..=n {
            builder.append(Operation::MineBlocks(blocks), &[]);
        }
        builder.build()
    }

    #[test]
    fn nothing_to_trim_for_garbage_or_empty_programs() {
        assert!(TrimSession::from_bytes(&[]).is_none());
        assert!(TrimSession::from_bytes(&[0xff; 16]).is_none());
        assert!(TrimSession::from_bytes(&encode(&ProgramBuilder::new().build())).is_none());
    }

    #[test]
    fn prefix_search_follows_feedback_then_stops() {
        let program = mine_blocks(8);
        let mut session = TrimSession::from_bytes(&encode(&program)).expect("trimmable");
        // Coverage depends on the first three instructions only.
        for prefix_len in [4, 2, 3] {
            let candidate = session.candidate().expect("candidate");
            assert_eq!(candidate.instructions, program.instructions[..prefix_len]);
            assert!(!session.is_cleanup());
            session.feedback(prefix_len >= 3);
        }
        assert!(session.candidate().is_none());
        assert_eq!(
            session.into_accepted().expect("accepted").instructions,
            program.instructions[..3]
        );
    }

    #[test]
    fn cleanup_runs_on_the_last_accepted_prefix() {
        let mut builder = ProgramBuilder::new();
        let channel_id = builder.append(Operation::LoadChannelId([0; 32]), &[]);
        let script = builder.append(Operation::LoadBytes(vec![0x51]), &[]);
        for blocks in 1..=6 {
            builder.append(Operation::MineBlocks(blocks), &[]);
        }
        builder.append(Operation::SendShutdown, &[channel_id, script]);
        let program = builder.build();

        for cleanup_accepted in [false, true] {
            let mut session = TrimSession::from_bytes(&encode(&program)).expect("trimmable");
            for (prefix_len, accepted) in [(4, true), (2, false), (3, false)] {
                assert_eq!(
                    session.candidate().expect("prefix").instructions,
                    program.instructions[..prefix_len]
                );
                session.feedback(accepted);
            }
            // Without SendShutdown both loads in the accepted prefix are dead.
            assert!(session.is_cleanup());
            assert_eq!(
                session.candidate().expect("cleanup").instructions,
                program.instructions[2..4]
            );
            session.feedback(cleanup_accepted);
            assert!(session.candidate().is_none());
            let expected = if cleanup_accepted { 2..4 } else { 0..4 };
            assert_eq!(
                session.program().instructions,
                program.instructions[expected]
            );
        }
    }

    #[test]
    fn cleanup_runs_even_when_every_prefix_is_rejected() {
        let mut builder = ProgramBuilder::new();
        builder.append(Operation::LoadAmount(100), &[]);
        let program = {
            for blocks in 1..=7 {
                builder.append(Operation::MineBlocks(blocks), &[]);
            }
            builder.build()
        };
        let mut session = TrimSession::from_bytes(&encode(&program)).expect("trimmable");
        while !session.is_cleanup() {
            session.feedback(false);
        }
        assert_eq!(
            session.candidate().expect("cleanup").instructions,
            program.instructions[1..]
        );
        session.feedback(false);
        assert!(session.into_accepted().is_none());
    }

    #[test]
    fn candidates_must_encode_smaller_than_the_input() {
        let program = mine_blocks(1);
        let input = encode(&program);
        let mut session = TrimSession::from_bytes(&input).expect("trimmable");
        let mut out = Vec::new();
        assert!(session.encode_candidate(&mut out));
        assert!(out.len() < input.len());
        assert_eq!(out, encode(&ProgramBuilder::new().build()));
        session.feedback(true);
        assert!(!session.encode_candidate(&mut out));
        assert_eq!(out, Vec::<u8>::new());
    }
}
