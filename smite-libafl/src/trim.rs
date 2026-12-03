//! IR trimming with AFL++'s acceptance rule: a candidate replaces the corpus
//! entry only if it exits normally with the same classified coverage map.

use std::borrow::Cow;

use libafl::corpus::{Corpus, HasCurrentCorpusId};
use libafl::executors::{ExitKind, HasObservers};
use libafl::feedbacks::MapIndexesMetadata;
use libafl::fuzzer::{ExecutesInput, HasScheduler};
use libafl::inputs::BytesInput;
use libafl::observers::MapObserver;
use libafl::schedulers::RemovableScheduler;
use libafl::stages::{Restartable, Stage};
use libafl::state::{HasCorpus, HasCurrentTestcase};
use libafl::{Error, HasMetadata};
use libafl_bolts::tuples::{Handle, MatchName};
use libafl_bolts::{Named, hash_std, impl_serdeany};
use serde::{Deserialize, Serialize};
use smite_ir::minimizers::{MinimizeSession, TrimSession};

use crate::executor::EdgesObserver;

/// Marks a corpus entry that has been through trimming (AFL++ `trim_done`).
#[derive(Debug, Serialize, Deserialize)]
#[expect(
    clippy::unsafe_derive_deserialize,
    reason = "the unsafe code is impl_serdeany's type registry"
)]
pub struct IrTrimmedMetadata;

impl_serdeany!(IrTrimmedMetadata);

pub struct IrTrimStage {
    edges: Handle<EdgesObserver>,
    encoded: Vec<u8>,
}

impl IrTrimStage {
    pub fn new(edges: Handle<EdgesObserver>) -> Self {
        Self {
            edges,
            encoded: Vec::new(),
        }
    }
}

impl Named for IrTrimStage {
    fn name(&self) -> &Cow<'static, str> {
        const NAME: Cow<'static, str> = Cow::Borrowed("IrTrimStage");
        &NAME
    }
}

/// Hash of the classified map, and the indices it covers.
fn coverage<O: MapObserver<Entry = u8>>(map: &O) -> (u64, Vec<usize>) {
    let entries = map.to_vec();
    let indices = entries
        .iter()
        .enumerate()
        .filter_map(|(i, &hits)| (hits != 0).then_some(i))
        .collect();
    (hash_std(&entries), indices)
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for IrTrimStage
where
    E: HasObservers,
    E::Observers: MatchName,
    S: HasCorpus<BytesInput> + HasCurrentTestcase<BytesInput> + HasCurrentCorpusId,
    Z: ExecutesInput<E, EM, BytesInput, S> + HasScheduler<BytesInput, S>,
    Z::Scheduler: RemovableScheduler<BytesInput, S>,
{
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        let Some(id) = state.current_corpus_id()? else {
            return Err(Error::illegal_state(
                "trim stage ran without a current entry",
            ));
        };
        {
            let mut testcase = state.current_testcase_mut()?;
            if testcase.has_metadata::<IrTrimmedMetadata>() {
                return Ok(());
            }
            testcase.add_metadata(IrTrimmedMetadata);
        }
        let original = state.current_input_cloned()?;
        let Some(mut session) = TrimSession::from_bytes(original.as_ref()) else {
            return Ok(());
        };

        // AFL++ compares against the checksum stored at calibration; one run
        // here stands in for it.
        if fuzzer.execute_input(state, executor, manager, &original)? != ExitKind::Ok {
            return Ok(());
        }
        let (baseline, indices) = coverage(executor.observers()[&self.edges].as_ref());

        while session.candidate().is_some() {
            let accepted = session.encode_candidate(&mut self.encoded) && {
                let candidate = BytesInput::new(self.encoded.clone());
                fuzzer.execute_input(state, executor, manager, &candidate)? == ExitKind::Ok
                    && coverage(executor.observers()[&self.edges].as_ref()).0 == baseline
            };
            session.feedback(accepted);
        }
        let Some(trimmed) = session.into_accepted() else {
            return Ok(());
        };
        let trimmed = postcard::to_allocvec(&trimmed)
            .map_err(|e| Error::serialize(format!("encoding trimmed program: {e}")))?;
        log::debug!(
            "trimmed corpus entry {id}: {} -> {} bytes",
            original.as_ref().len(),
            trimmed.len()
        );

        // Update in place: `Corpus::replace` would drop the scheduler's
        // per-entry metadata and break the weighted scheduler.
        let previous = {
            let mut testcase = state.corpus().get(id)?.borrow_mut();
            let previous = testcase.clone();
            testcase.set_input(BytesInput::new(trimmed));
            state.corpus().store_input_from(&testcase)?;
            if !testcase.has_metadata::<MapIndexesMetadata>() {
                testcase.add_metadata(MapIndexesMetadata::new(indices));
            }
            previous
        };
        fuzzer.scheduler_mut().on_replace(state, id, &previous)
    }
}

impl<S> Restartable<S> for IrTrimStage {
    // Nyx runs the target out of process, so the fuzzer itself never restarts mid-stage.
    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}
