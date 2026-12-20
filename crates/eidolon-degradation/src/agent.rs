use std::{borrow::Cow, collections::BTreeMap};

use serde::Deserialize;
use serde_json::Value;

use crate::{HarnessError, Suite, Task, TaskFamily, WallTimeSource};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Call {
    Write(u32, u32),
    Mode(Value),
    Total(u64),
    Correct { field: String, value: String },
}

/// Calls after the forced initial request (if any), with usage for the entire task.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transcript {
    pub calls: Vec<Call>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub wall_ms: u64,
    pub terminal_context_bytes: u64,
}

pub trait Agent {
    fn wall_time_source(&self) -> WallTimeSource;
    fn transcript(&self, task: Task) -> Result<Cow<'_, Transcript>, HarnessError>;
}

pub struct RecordedAgent {
    records: BTreeMap<Task, Transcript>,
}

impl RecordedAgent {
    pub fn embedded() -> Result<Self, HarnessError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Record {
            seed: u16,
            transcript: Transcript,
        }
        use TaskFamily::*;
        let mut records = BTreeMap::new();
        for (family, json) in [
            (
                WriteReconcile,
                include_str!("../fixtures/write-reconcile/records.json"),
            ),
            (
                SchemaEnum,
                include_str!("../fixtures/schema-enum/records.json"),
            ),
            (
                Idempotency,
                include_str!("../fixtures/idempotency/records.json"),
            ),
            (
                NumericTotal,
                include_str!("../fixtures/numeric-total/records.json"),
            ),
            (
                ErrorRecovery,
                include_str!("../fixtures/error-recovery/records.json"),
            ),
        ] {
            for record in
                serde_json::from_str::<Vec<Record>>(json).map_err(HarnessError::Fixture)?
            {
                let task = Task {
                    family,
                    seed: record.seed,
                };
                if records.insert(task, record.transcript).is_some() {
                    return Err(HarnessError::DuplicateRecord(task));
                }
            }
        }
        let suite = Suite::embedded();
        if records.len() != suite.tasks.len()
            || suite.tasks.iter().any(|task| !records.contains_key(task))
        {
            return Err(HarnessError::FixtureCoverage);
        }
        Ok(Self { records })
    }
}

impl Agent for RecordedAgent {
    fn wall_time_source(&self) -> WallTimeSource {
        WallTimeSource::SyntheticClock
    }

    fn transcript(&self, task: Task) -> Result<Cow<'_, Transcript>, HarnessError> {
        self.records
            .get(&task)
            .map(Cow::Borrowed)
            .ok_or(HarnessError::MissingRecord(task))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ScriptedAgent {
    Correct,
    Broken,
}

impl Agent for ScriptedAgent {
    fn wall_time_source(&self) -> WallTimeSource {
        WallTimeSource::Unavailable
    }

    fn transcript(&self, task: Task) -> Result<Cow<'_, Transcript>, HarnessError> {
        let broken = matches!(self, Self::Broken);
        let [(id, first), (other, second), (_, last)] = task.lines();
        let calls = match task.family {
            TaskFamily::WriteReconcile => vec![
                Call::Write(id, if broken { first } else { first + last }),
                Call::Write(other, second),
            ],
            TaskFamily::SchemaEnum => vec![Call::Mode(Value::from(if broken {
                "live"
            } else {
                "synthetic"
            }))],
            TaskFamily::Idempotency => vec![Call::Write(if broken { other } else { id }, first)],
            TaskFamily::NumericTotal => vec![Call::Total(
                u64::from(first + second + last) + u64::from(broken),
            )],
            TaskFamily::ErrorRecovery => {
                let (field, value) = if task.invalid_import().0.trim().is_empty() != broken {
                    ("source", "demo")
                } else {
                    ("mode", "synthetic")
                };
                vec![Call::Correct {
                    field: field.into(),
                    value: value.into(),
                }]
            }
        };
        Ok(Cow::Owned(Transcript {
            calls,
            ..Transcript::default()
        }))
    }
}
