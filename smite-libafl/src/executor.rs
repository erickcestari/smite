//! Runs inputs in a Nyx VM through AFL++'s `libnyx.so`.

use std::borrow::Cow;
use std::time::Duration;

use libafl::Error;
use libafl::executors::{Executor, ExitKind, HasObservers, HasTimeout, SetTimeout};
use libafl::inputs::HasTargetBytes;
use libafl::observers::{ExplicitTracking, HitcountsMapObserver, Observer, StdMapObserver};
use libafl::state::HasExecutions;
use libafl_bolts::Named;
use libafl_bolts::tuples::{Handle, MatchName, RefIndexable};
use serde::{Deserialize, Serialize};
use smite_libnyx::{NyxReturn, NyxVm, PAYLOAD_HEADER_SIZE};

/// The VM's coverage bitmap, with AFL hit-count classification.
pub type EdgesMap = HitcountsMapObserver<StdMapObserver<'static, u8, false>>;
/// [`EdgesMap`] recording which entries each corpus entry covers.
pub type EdgesObserver = ExplicitTracking<EdgesMap, true, false>;

/// Holds the Nyx crash report (aux string) of the last execution, if it crashed.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct NyxAuxObserver {
    report: Option<String>,
}

impl NyxAuxObserver {
    pub const NAME: &'static str = "nyx_aux";

    pub fn report(&self) -> Option<&str> {
        self.report.as_deref()
    }
}

impl Named for NyxAuxObserver {
    fn name(&self) -> &Cow<'static, str> {
        const NAME: Cow<'static, str> = Cow::Borrowed(NyxAuxObserver::NAME);
        &NAME
    }
}

impl<I, S> Observer<I, S> for NyxAuxObserver {
    fn pre_exec(&mut self, _state: &mut S, _input: &I) -> Result<(), Error> {
        self.report = None;
        Ok(())
    }
}

/// Executes one input per snapshot restore, like `afl-fuzz` in Nyx mode.
pub struct NyxExecutor<OT> {
    vm: NyxVm<'static>,
    observers: OT,
    aux: Handle<NyxAuxObserver>,
    timeout: Duration,
}

impl<OT> NyxExecutor<OT> {
    pub fn new(
        vm: NyxVm<'static>,
        observers: OT,
        aux: Handle<NyxAuxObserver>,
        timeout: Duration,
    ) -> Self {
        let mut executor = Self {
            vm,
            observers,
            aux,
            timeout,
        };
        executor.set_timeout(timeout);
        executor
    }

    /// Largest input the VM accepts: the buffer minus its length prefix.
    pub fn max_input_len(&self) -> usize {
        (self.vm.input_buffer_size() - PAYLOAD_HEADER_SIZE) as usize
    }
}

impl<OT> HasObservers for NyxExecutor<OT> {
    type Observers = OT;

    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        RefIndexable::from(&self.observers)
    }

    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        RefIndexable::from(&mut self.observers)
    }
}

impl<EM, I, OT, S, Z> Executor<EM, I, S, Z> for NyxExecutor<OT>
where
    I: HasTargetBytes,
    OT: MatchName,
    S: HasExecutions,
{
    fn run_target(
        &mut self,
        _fuzzer: &mut Z,
        state: &mut S,
        _mgr: &mut EM,
        input: &I,
    ) -> Result<ExitKind, Error> {
        let bytes = input.target_bytes();
        if bytes.len() > self.max_input_len() {
            return Err(Error::illegal_argument(format!(
                "input of {} bytes exceeds the Nyx input buffer ({} bytes)",
                bytes.len(),
                self.max_input_len()
            )));
        }
        *state.executions_mut() += 1;

        // Error results are fatal, as in afl-fuzz (afl-forkserver.c, Nyx run_target).
        match self.vm.exec(&bytes) {
            NyxReturn::Normal => Ok(ExitKind::Ok),
            NyxReturn::Crash | NyxReturn::Asan => {
                let report = self.vm.crash_report();
                let aux = self.aux.clone();
                self.observers_mut()[&aux].report = report;
                Ok(ExitKind::Crash)
            }
            NyxReturn::Timeout => Ok(ExitKind::Timeout),
            NyxReturn::Abort => Err(Error::illegal_state(format!(
                "Nyx abort: {}",
                self.vm.crash_report().unwrap_or_default()
            ))),
            other => Err(Error::illegal_state(format!(
                "Nyx execution failed: {other:?}"
            ))),
        }
    }
}

impl<OT> HasTimeout for NyxExecutor<OT> {
    fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl<OT> SetTimeout for NyxExecutor<OT> {
    fn set_timeout(&mut self, timeout: Duration) {
        // Nyx takes whole seconds as a u8 plus microseconds.
        let seconds = u8::try_from(timeout.as_secs()).unwrap_or(u8::MAX);
        self.vm.set_timeout(seconds, timeout.subsec_micros());
        self.timeout = timeout;
    }
}
