//! Feedbacks that make `LibAFL` keep what AFL++ keeps.

use std::borrow::Cow;
use std::fs;
use std::path::PathBuf;

use libafl::Error;
use libafl::corpus::{Corpus, Testcase};
use libafl::executors::ExitKind;
use libafl::feedbacks::{ExitKindLogic, Feedback, IsNovel, StateInitializer};
use libafl::state::{HasCorpus, HasExecutions, HasSolutions};
use libafl_bolts::Named;
use libafl_bolts::tuples::{Handle, MatchNameRef};

use crate::executor::NyxAuxObserver;

/// Accepts only normal exits: AFL++ never queues a crash or a timeout, and
/// does not let them update the coverage history.
#[derive(Debug, Clone, Copy)]
pub struct OkLogic;

impl ExitKindLogic for OkLogic {
    const NAME: Cow<'static, str> = Cow::Borrowed("OkFeedback");

    fn check_exit_kind(kind: &ExitKind) -> Result<bool, Error> {
        Ok(matches!(kind, ExitKind::Ok))
    }
}

/// A map entry is novel the first time it is hit at all, ignoring hit counts:
/// AFL++'s `simplify_trace` + `virgin_crash` dedup of crashes.
#[derive(Debug, Clone, Copy)]
pub struct EdgePresenceIsNovel;

impl IsNovel<u8> for EdgePresenceIsNovel {
    fn is_novel(old: u8, new: u8) -> bool {
        old == 0 && new != 0
    }
}

/// Names a new crash like AFL++ and writes its Nyx report to
/// `crashes/<name>.log`, as AFL++ does in Nyx mode.
pub struct CrashLogFeedback {
    aux: Handle<NyxAuxObserver>,
    crashes_dir: PathBuf,
}

impl CrashLogFeedback {
    pub fn new(aux: Handle<NyxAuxObserver>, crashes_dir: PathBuf) -> Self {
        Self { aux, crashes_dir }
    }
}

impl Named for CrashLogFeedback {
    fn name(&self) -> &Cow<'static, str> {
        const NAME: Cow<'static, str> = Cow::Borrowed("CrashLogFeedback");
        &NAME
    }
}

impl<S> StateInitializer<S> for CrashLogFeedback {}

impl<EM, I, OT, S> Feedback<EM, I, OT, S> for CrashLogFeedback
where
    OT: MatchNameRef,
    S: HasSolutions<I> + HasCorpus<I> + HasExecutions,
{
    fn is_interesting(
        &mut self,
        _state: &mut S,
        _manager: &mut EM,
        _input: &I,
        _observers: &OT,
        _exit_kind: &ExitKind,
    ) -> Result<bool, Error> {
        Ok(true)
    }

    fn append_metadata(
        &mut self,
        state: &mut S,
        _manager: &mut EM,
        observers: &OT,
        testcase: &mut Testcase<I>,
    ) -> Result<(), Error> {
        let src = state.corpus().current().map_or(0, usize::from);
        let name = format!(
            "id:{:06},src:{src:06},execs:{}",
            state.solutions().count(),
            state.executions()
        );
        let report = observers
            .get(&self.aux)
            .and_then(NyxAuxObserver::report)
            .unwrap_or_default();
        fs::write(self.crashes_dir.join(format!("{name}.log")), report)?;
        *testcase.filename_mut() = Some(name);
        Ok(())
    }
}
