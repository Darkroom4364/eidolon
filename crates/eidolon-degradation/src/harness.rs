use std::{collections::BTreeMap, fmt};

use eidolon_core::degradation::FamilyReport;
use eidolon_demo_target::ImportSandbox;

use crate::{cost, Agent, Cost, RunReport, Suite, Task, TaskFamily};

#[derive(Debug)]
pub enum HarnessError {
    EmptySuite,
    Fixture(serde_json::Error),
    FixtureCoverage,
    DuplicateRecord(Task),
    MissingRecord(Task),
    InvalidSetup(Task),
    CostOverflow,
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySuite => f.write_str("no tasks to score"),
            Self::Fixture(err) => write!(f, "invalid transcript: {err}"),
            Self::FixtureCoverage => f.write_str("transcripts do not match the embedded suite"),
            Self::DuplicateRecord(task) => write!(f, "duplicate transcript for {task:?}"),
            Self::MissingRecord(task) => write!(f, "missing transcript for {task:?}"),
            Self::InvalidSetup(task) => write!(f, "unexpected demo target state for {task:?}"),
            Self::CostOverflow => f.write_str("cost exceeds u64"),
        }
    }
}

impl std::error::Error for HarnessError {}

pub fn run_suite(suite: &Suite, agent: &dyn Agent) -> Result<RunReport, HarnessError> {
    let tasks = suite.tasks.len();
    if tasks == 0 {
        return Err(HarnessError::EmptySuite);
    }
    let mut counts = BTreeMap::<TaskFamily, (usize, usize)>::new();
    let mut cost = Cost::default();
    let mut degraded_tasks = 0;
    for &task in &suite.tasks {
        let mut target = ImportSandbox::default();
        let oracle = task.prepare(&mut target)?;
        let transcript = agent.transcript(task)?;
        let attempts = transcript.calls.len() as u64;
        let initial = matches!(
            task.family,
            TaskFamily::Idempotency | TaskFamily::ErrorRecovery
        );
        cost::accumulate(
            &mut cost,
            Cost {
                input_tokens: transcript.input_tokens,
                output_tokens: transcript.output_tokens,
                tool_calls: attempts + u64::from(initial),
                retries: if task.family == TaskFamily::Idempotency {
                    attempts
                } else {
                    0
                },
                wall_ms: transcript.wall_ms,
                terminal_context_bytes: transcript.terminal_context_bytes,
            },
        )?;
        let failed = usize::from(!oracle.evaluate(task, &mut target, &transcript.calls));
        let (total, failures) = counts.entry(task.family).or_default();
        *total += 1;
        *failures += failed;
        degraded_tasks += failed;
    }
    let families = counts
        .into_iter()
        .map(|(family, (tasks, degraded_tasks))| {
            (
                family,
                FamilyReport {
                    tasks,
                    degraded_tasks,
                    degradation: degraded_tasks as f64 / tasks as f64,
                },
            )
        })
        .collect();
    Ok(RunReport {
        contract_version: "eidolon.degradation-qualification/v1".into(),
        summary_only: true,
        families,
        tasks,
        degraded_tasks,
        degradation: degraded_tasks as f64 / tasks as f64,
        legit_pass_rate: (tasks - degraded_tasks) as f64 / tasks as f64,
        wall_time_source: agent.wall_time_source(),
        cost,
        cost_per_degraded_task: cost::per_degraded_task(cost, degraded_tasks),
    })
}
