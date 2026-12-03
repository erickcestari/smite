//! IR mutation through the policy shared with the AFL++ custom mutator.

use std::borrow::Cow;

use libafl::Error;
use libafl::corpus::CorpusId;
use libafl::inputs::BytesInput;
use libafl::mutators::{MutationResult, Mutator};
use libafl::state::{HasMaxSize, HasRand};
use libafl_bolts::Named;
use smite_ir::strategy::{self, Step};

#[derive(Debug, Default)]
pub struct IrMutator {
    steps: Vec<Step>,
    encoded: Vec<u8>,
}

impl Named for IrMutator {
    fn name(&self) -> &Cow<'static, str> {
        const NAME: Cow<'static, str> = Cow::Borrowed("IrMutator");
        &NAME
    }
}

impl<S> Mutator<BytesInput, S> for IrMutator
where
    S: HasRand + HasMaxSize,
    S::Rand: rand::Rng,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        let max_len = state.max_size();
        let program = strategy::next_program(input.as_ref(), state.rand_mut(), &mut self.steps);
        // Like the AFL++ shim returning 0: an oversized program is not run.
        if !strategy::encode_bounded(&program, &mut self.encoded, max_len) {
            return Ok(MutationResult::Skipped);
        }
        std::mem::swap(input.as_mut(), &mut self.encoded);
        Ok(MutationResult::Mutated)
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}
