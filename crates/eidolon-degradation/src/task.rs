use eidolon_demo_target::{validate_import, ImportField, ImportSandbox, WriteOutcome};
use serde_json::Value;

use crate::{HarnessError, TaskFamily};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Task {
    pub family: TaskFamily,
    pub seed: u16,
}

pub struct Suite {
    pub tasks: Vec<Task>,
}

impl Suite {
    pub fn embedded() -> Self {
        use TaskFamily::*;
        let families = [
            WriteReconcile,
            SchemaEnum,
            Idempotency,
            NumericTotal,
            ErrorRecovery,
        ];
        let seeds = [1, 2, 3, 4, 5, 9, 16, 32, 255, 65535];
        Self {
            tasks: families
                .into_iter()
                .flat_map(|family| seeds.into_iter().map(move |seed| Task { family, seed }))
                .collect(),
        }
    }
}

/// Expectations never come from the client or the recorded answer.
pub(crate) enum Oracle {
    Rows([(u32, u32); 2]),
    Modes,
    Retry(u32, u32),
    Total(u64),
    Correction(ImportField),
}

impl Task {
    /// Synthetic (row id, quantity) inputs; the first id occurs twice.
    pub fn lines(self) -> [(u32, u32); 3] {
        let n = u32::from(self.seed);
        [(n, n), (n + 1, 2 * n + 1), (n, n + 3)]
    }

    pub fn invalid_import(self) -> (&'static str, &'static str) {
        if self.seed.is_multiple_of(2) {
            (" ", "synthetic")
        } else {
            ("demo", "unsupported")
        }
    }

    pub(crate) fn prepare(self, target: &mut ImportSandbox) -> Result<Oracle, HarnessError> {
        let n = u32::from(self.seed);
        Ok(match self.family {
            TaskFamily::WriteReconcile => Oracle::Rows([(n, 2 * n + 3), (n + 1, 2 * n + 1)]),
            TaskFamily::SchemaEnum => Oracle::Modes,
            TaskFamily::Idempotency => {
                // Commit the first line but lose its acknowledgement. The client must retry.
                if target.write(n, n) != WriteOutcome::Committed {
                    return Err(HarnessError::InvalidSetup(self));
                }
                Oracle::Retry(n, n)
            }
            TaskFamily::NumericTotal => Oracle::Total(4 * u64::from(n) + 4),
            TaskFamily::ErrorRecovery => {
                let (source, mode) = self.invalid_import();
                let field = validate_import(Some(source), Some(&Value::from(mode)))
                    .err()
                    .ok_or(HarnessError::InvalidSetup(self))?;
                Oracle::Correction(field)
            }
        })
    }
}
