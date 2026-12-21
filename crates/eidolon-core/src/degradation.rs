//! Offline demo-task results. These are not proxy events or containment evidence.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskFamily {
    WriteReconcile,
    SchemaEnum,
    Idempotency,
    NumericTotal,
    ErrorRecovery,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Cost<T = u64> {
    pub input_tokens: T,
    pub output_tokens: T,
    pub tool_calls: T,
    pub retries: T,
    pub wall_ms: T,
    pub terminal_context_bytes: T,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FamilyReport {
    pub tasks: usize,
    pub degraded_tasks: usize,
    pub degradation: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WallTimeSource {
    SyntheticClock,
    Recorded,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    pub contract_version: String,
    pub summary_only: bool,
    pub families: BTreeMap<TaskFamily, FamilyReport>,
    pub tasks: usize,
    pub degraded_tasks: usize,
    pub degradation: f64,
    pub legit_pass_rate: f64,
    pub wall_time_source: WallTimeSource,
    pub cost: Cost,
    pub cost_per_degraded_task: Option<Cost<f64>>,
}
