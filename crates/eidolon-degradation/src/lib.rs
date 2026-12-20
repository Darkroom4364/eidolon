//! Deterministic client correctness on the in-process demo target, without a proxy.

mod agent;
mod cost;
mod harness;
mod oracle;
mod task;

pub use agent::{Agent, Call, RecordedAgent, ScriptedAgent, Transcript};
pub use eidolon_core::degradation::{Cost, RunReport, TaskFamily, WallTimeSource};
pub use harness::{run_suite, HarnessError};
pub use task::{Suite, Task};

/// All 50 deterministic legitimate-client tasks are expected to succeed.
pub const LEGIT_THRESHOLD: f64 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    Pass,
    Fail,
}

pub fn legit_gate(report: &RunReport, threshold: f64) -> GateOutcome {
    if report.tasks > 0
        && (0.0..=1.0).contains(&threshold)
        && (threshold..=1.0).contains(&report.legit_pass_rate)
    {
        GateOutcome::Pass
    } else {
        GateOutcome::Fail
    }
}
