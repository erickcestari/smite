//! Mutation policy shared by every fuzzing engine front end.
//!
//! The AFL++ custom mutator and the `LibAFL` fuzzer both call [`next_program`],
//! so an engine comparison measures the engine, not the mutation policy.

use rand::{Rng, RngExt};

use crate::generators::AnyGenerator;
use crate::mutators::{
    GeneratorInsertionMutator, InputSwapMutator, InstructionDeleteMutator,
    InstructionReorderMutator, OperationParamMutator,
};
use crate::{Generator, Mutator, Program, ProgramBuilder};

/// One in this many calls with a decodable input still generates from scratch.
pub const FRESH_ONE_IN: u32 = 20;

/// Stacked mutations per call are `1 << k` for `k` in `0..=MAX_STACK_LOG2`.
pub const MAX_STACK_LOG2: u32 = 4;

/// What [`next_program`] did to produce its result, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Fresh,
    OperationParam,
    InputSwap,
    InstructionDelete,
    InstructionReorder,
    GeneratorInsertion,
}

impl Step {
    /// The stacked mutators, picked uniformly by [`mutate_stacked`].
    const MUTATIONS: [Self; 5] = [
        Self::OperationParam,
        Self::InputSwap,
        Self::InstructionDelete,
        Self::InstructionReorder,
        Self::GeneratorInsertion,
    ];

    /// Short name used in AFL++ queue file names.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::OperationParam => "op-param",
            Self::InputSwap => "input-swap",
            Self::InstructionDelete => "instr-delete",
            Self::InstructionReorder => "instr-reorder",
            Self::GeneratorInsertion => "gen-insert",
        }
    }

    fn apply(self, program: &mut Program, rng: &mut impl Rng) {
        match self {
            Self::Fresh => unreachable!("fresh generation is not a stacked mutation"),
            Self::OperationParam => OperationParamMutator.mutate(program, rng),
            Self::InputSwap => InputSwapMutator.mutate(program, rng),
            Self::InstructionDelete => InstructionDeleteMutator.mutate(program, rng),
            Self::InstructionReorder => InstructionReorderMutator.mutate(program, rng),
            Self::GeneratorInsertion => {
                GeneratorInsertionMutator::new(AnyGenerator::choose(rng)).mutate(program, rng)
            }
        };
    }
}

/// Produces the next program to execute from `input`, an encoded [`Program`].
///
/// Generates from scratch when `input` is empty, fails to decode, or with
/// probability `1/FRESH_ONE_IN`; otherwise applies [`mutate_stacked`]. `steps`
/// is overwritten with what was done.
pub fn next_program(input: &[u8], rng: &mut impl Rng, steps: &mut Vec<Step>) -> Program {
    if !input.is_empty()
        && rng.random_range(0..FRESH_ONE_IN) != 0
        && let Ok(mut program) = postcard::from_bytes::<Program>(input)
    {
        mutate_stacked(&mut program, rng, steps);
        return program;
    }
    generate_fresh(rng, steps)
}

/// Generates a program from one generator, picked by weight.
pub fn generate_fresh(rng: &mut impl Rng, steps: &mut Vec<Step>) -> Program {
    let mut builder = ProgramBuilder::new();
    AnyGenerator::choose(rng).generate(&mut builder, rng);
    steps.clear();
    steps.push(Step::Fresh);
    builder.build()
}

/// Applies `1 << k` uniformly picked mutations, `k` uniform in `0..=MAX_STACK_LOG2`,
/// mixing small tweaks with larger leaps like AFL++'s havoc stage.
pub fn mutate_stacked(program: &mut Program, rng: &mut impl Rng, steps: &mut Vec<Step>) {
    steps.clear();
    let stack = 1u32 << rng.random_range(0..=MAX_STACK_LOG2);
    for _ in 0..stack {
        let step = Step::MUTATIONS[rng.random_range(0..Step::MUTATIONS.len())];
        step.apply(program, rng);
        steps.push(step);
    }
}

/// Encodes `program` into `out`, replacing its contents. Returns `false` if
/// encoding fails or the result is longer than `max_len`.
pub fn encode_bounded(program: &Program, out: &mut Vec<u8>, max_len: usize) -> bool {
    let mut buf = std::mem::take(out);
    buf.clear();
    match postcard::to_extend(program, buf) {
        Ok(buf) => {
            *out = buf;
            out.len() <= max_len
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::SmallRng;

    use super::*;
    use crate::generators::OpenChannelGenerator;

    fn seed_program_bytes() -> Vec<u8> {
        let mut builder = ProgramBuilder::new();
        OpenChannelGenerator.generate(&mut builder, &mut SmallRng::seed_from_u64(0));
        postcard::to_allocvec(&builder.build()).expect("encode")
    }

    #[test]
    fn empty_or_undecodable_input_generates_fresh() {
        let mut rng = SmallRng::seed_from_u64(0);
        let mut steps = Vec::new();
        for input in [&[][..], &[0xff; 16][..]] {
            for _ in 0..32 {
                next_program(input, &mut rng, &mut steps);
                assert_eq!(steps, [Step::Fresh]);
            }
        }
    }

    #[test]
    fn decodable_input_is_mutated_with_a_power_of_two_stack() {
        let mut rng = SmallRng::seed_from_u64(1);
        let mut steps = Vec::new();
        let input = seed_program_bytes();
        let mut stacked = 0;
        for _ in 0..200 {
            next_program(&input, &mut rng, &mut steps);
            if steps == [Step::Fresh] {
                continue;
            }
            stacked += 1;
            assert!(steps.len().is_power_of_two() && steps.len() <= 1 << MAX_STACK_LOG2);
            assert!(!steps.contains(&Step::Fresh));
        }
        // 1 in 20 generates fresh; 200 tries leave well over 150 stacked.
        assert!(stacked > 150, "only {stacked} stacked mutations");
    }

    #[test]
    fn encode_bounded_reports_oversize_but_still_encodes() {
        let program: Program = postcard::from_bytes(&seed_program_bytes()).expect("decode");
        let mut out = vec![1, 2, 3];
        assert!(encode_bounded(&program, &mut out, usize::MAX));
        assert_eq!(out, seed_program_bytes());
        let len = out.len();
        assert!(!encode_bounded(&program, &mut out, len - 1));
    }
}
