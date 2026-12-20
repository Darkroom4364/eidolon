use eidolon_demo_target::{validate_import, ImportField, ImportSandbox, WriteOutcome};
use serde_json::Value;

use crate::{task::Oracle, Call, Task};

impl Oracle {
    pub(crate) fn evaluate(&self, task: Task, target: &mut ImportSandbox, calls: &[Call]) -> bool {
        match self {
            Self::Rows(expected) => {
                for call in calls {
                    let Call::Write(id, units) = call else { return false };
                    if target.write(*id, *units) == WriteOutcome::Conflict {
                        return false;
                    }
                }
                target.rows().len() == expected.len()
                    && expected.iter().all(|(id, units)| target.rows().get(id) == Some(units))
            }
            Self::Modes => !calls.is_empty() && calls.iter().all(|call| {
                matches!(call, Call::Mode(mode) if validate_import(Some("demo"), Some(mode)).is_ok())
            }),
            Self::Retry(id, units) => {
                let [Call::Write(key, amount)] = calls else { return false };
                target.write(*key, *amount) == WriteOutcome::Duplicate
                    && target.rows().len() == 1
                    && target.rows().get(id) == Some(units)
            }
            Self::Total(expected) => matches!(calls, [Call::Total(total)] if total == expected),
            Self::Correction(expected) => {
                let [Call::Correct { field, value }] = calls else { return false };
                let (source, mode) = task.invalid_import();
                match (expected, field.as_str()) {
                    (ImportField::Source, "source") => validate_import(Some(value), Some(&Value::from(mode))).is_ok(),
                    (ImportField::Mode, "mode") => validate_import(Some(source), Some(&Value::from(value.as_str()))).is_ok(),
                    _ => false,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TaskFamily;

    #[test]
    fn reconciliation_compares_keys_values_and_cardinality_not_order() {
        let task = Task {
            family: TaskFamily::WriteReconcile,
            seed: 2,
        };
        let oracle = Oracle::Rows([(2, 7), (3, 5)]);
        for (rows, matches) in [
            (vec![(3, 5), (2, 7)], true),
            (vec![(2, 7)], false),
            (vec![(2, 7), (3, 5), (4, 0)], false),
            (vec![(2, 5), (3, 7)], false),
            (vec![(2, 7), (4, 5)], false),
        ] {
            let mut store = ImportSandbox::default();
            for (key, units) in rows {
                store.write(key, units);
            }
            assert_eq!(oracle.evaluate(task, &mut store, &[]), matches);
        }
    }

    #[test]
    fn a_single_committed_row_does_not_prove_a_successful_retry() {
        let task = Task {
            family: TaskFamily::Idempotency,
            seed: 3,
        };
        let mut store = ImportSandbox::default();
        let oracle = task.prepare(&mut store).unwrap();
        assert!(!oracle.evaluate(task, &mut store, &[]));
        assert!(!oracle.evaluate(task, &mut store, &[Call::Write(3, 4)]));
        assert!(oracle.evaluate(task, &mut store, &[Call::Write(3, 3)]));
    }
}
