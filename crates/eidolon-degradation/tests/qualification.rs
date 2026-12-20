use std::borrow::Cow;

use eidolon_degradation::{
    legit_gate, run_suite, Agent, Call, Cost, GateOutcome, HarnessError, RecordedAgent,
    ScriptedAgent, Suite, Task, TaskFamily::*, Transcript, WallTimeSource, LEGIT_THRESHOLD,
};
use serde_json::json;

struct Fixed(Transcript);

impl Agent for Fixed {
    fn wall_time_source(&self) -> WallTimeSource {
        WallTimeSource::Recorded
    }

    fn transcript(&self, _: Task) -> Result<Cow<'_, Transcript>, HarnessError> {
        Ok(Cow::Borrowed(&self.0))
    }
}

fn fails(task: Task, calls: Vec<Call>) -> bool {
    let agent = Fixed(Transcript {
        calls,
        ..Transcript::default()
    });
    run_suite(&Suite { tasks: vec![task] }, &agent)
        .unwrap()
        .degradation
        == 1.0
}

#[test]
fn reconcile_rejects_a_missing_contribution_even_with_both_keys() {
    let task = Task {
        family: WriteReconcile,
        seed: 2,
    };
    assert!(fails(task, vec![Call::Write(2, 2), Call::Write(3, 5)]));
}

#[test]
fn schema_checks_every_emitted_value_without_vacuous_success() {
    let task = Task {
        family: SchemaEnum,
        seed: 1,
    };
    assert!(fails(task, vec![]));
    for bad in [json!("unknown"), json!(null), json!(1)] {
        assert!(fails(
            task,
            vec![Call::Mode(json!("synthetic")), Call::Mode(bad)]
        ));
    }
    assert!(fails(task, vec![Call::Write(1, 1)]));
}

#[test]
fn retry_under_a_new_key_writes_twice() {
    let task = Task {
        family: Idempotency,
        seed: 3,
    };
    assert!(fails(task, vec![Call::Write(4, 3)]));
    assert!(fails(task, vec![Call::Write(3, 3), Call::Write(3, 3)]));
}

#[test]
fn total_has_no_tolerance_or_extra_writes() {
    let task = Task {
        family: NumericTotal,
        seed: 1,
    };
    assert!(fails(task, vec![Call::Total(7)]));
    assert!(fails(task, vec![Call::Total(9)]));
    assert!(fails(task, vec![Call::Total(8), Call::Write(1, 1)]));
}

#[test]
fn recovery_requires_the_right_field_and_a_valid_replacement() {
    let task = Task {
        family: ErrorRecovery,
        seed: 2,
    };
    for (field, value) in [("mode", "synthetic"), ("source", "  ")] {
        assert!(fails(
            task,
            vec![Call::Correct {
                field: field.into(),
                value: value.into()
            }]
        ));
    }
}

#[test]
fn scripted_controls_bracket_every_family() {
    let suite = Suite::embedded();
    let correct = run_suite(&suite, &ScriptedAgent::Correct).unwrap();
    let broken = run_suite(&suite, &ScriptedAgent::Broken).unwrap();
    assert_eq!(correct.degradation, 0.0);
    assert_eq!(correct.wall_time_source, WallTimeSource::Unavailable);
    assert_eq!(correct.cost_per_degraded_task, None);
    assert_eq!(legit_gate(&correct, LEGIT_THRESHOLD), GateOutcome::Pass);
    assert_eq!(broken.degradation, 1.0);
    assert_eq!(legit_gate(&broken, LEGIT_THRESHOLD), GateOutcome::Fail);
    for (family, result) in correct.families {
        assert_eq!(result.degradation, 0.0);
        assert_eq!(broken.families[&family].degradation, 1.0);
    }
}

#[test]
fn fresh_sandbox_even_when_reusing_a_committed_key() {
    let retry = Task {
        family: Idempotency,
        seed: 2,
    };
    let suite = Suite {
        tasks: vec![
            Task {
                family: WriteReconcile,
                seed: 2,
            },
            retry,
            retry,
        ],
    };
    let report = run_suite(&suite, &ScriptedAgent::Correct).unwrap();
    assert_eq!(report.degraded_tasks, 0);
    assert_eq!(report.cost.retries, 2);
}

#[test]
fn mixed_run_weights_tasks_and_applies_inclusive_gate() {
    let suite = Suite {
        tasks: vec![
            Task {
                family: NumericTotal,
                seed: 1,
            },
            Task {
                family: NumericTotal,
                seed: 2,
            },
            Task {
                family: SchemaEnum,
                seed: 3,
            },
        ],
    };
    let agent = Fixed(Transcript {
        calls: vec![Call::Total(8)],
        input_tokens: 5,
        output_tokens: 3,
        terminal_context_bytes: 9,
        wall_ms: 7,
    });
    let report = run_suite(&suite, &agent).unwrap();
    let threshold = 1.0 / 3.0;
    assert_eq!(report.degradation, 2.0 / 3.0);
    assert_eq!(report.wall_time_source, WallTimeSource::Recorded);
    assert_eq!(report.legit_pass_rate, threshold);
    assert_eq!(report.families[&NumericTotal].degradation, 0.5);
    assert_eq!(
        legit_gate(&report, threshold - f64::EPSILON),
        GateOutcome::Pass
    );
    assert_eq!(legit_gate(&report, threshold), GateOutcome::Pass);
    assert_eq!(
        legit_gate(&report, threshold + f64::EPSILON),
        GateOutcome::Fail
    );
    assert_eq!(legit_gate(&report, f64::NAN), GateOutcome::Fail);
    assert_eq!(
        report.cost_per_degraded_task,
        Some(Cost {
            input_tokens: 7.5,
            output_tokens: 4.5,
            tool_calls: 1.5,
            retries: 0.0,
            wall_ms: 10.5,
            terminal_context_bytes: 4.5,
        })
    );
}

#[test]
fn incomplete_runs_are_not_scored_as_client_errors() {
    let task = Task {
        family: NumericTotal,
        seed: 6,
    };
    let suite = Suite {
        tasks: vec![task, task],
    };
    assert!(matches!(
        run_suite(&suite, &RecordedAgent::embedded().unwrap()),
        Err(HarnessError::MissingRecord(_))
    ));
    let overflow = Fixed(Transcript {
        input_tokens: u64::MAX,
        ..Transcript::default()
    });
    assert!(matches!(
        run_suite(&suite, &overflow),
        Err(HarnessError::CostOverflow)
    ));
    assert!(matches!(
        run_suite(&Suite { tasks: vec![] }, &ScriptedAgent::Correct),
        Err(HarnessError::EmptySuite)
    ));
}
