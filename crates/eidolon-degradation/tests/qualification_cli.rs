use std::process::Command;

use eidolon_degradation::{RunReport, TaskFamily::*};

const BIN: &str = env!("CARGO_BIN_EXE_degradation-qualify");

#[test]
fn replay_is_one_repeatable_summary_without_transcript_data() {
    let run = || {
        let output = Command::new(BIN).output().unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        output.stdout
    };
    let bytes = run();
    assert_eq!(bytes, run());
    assert_eq!(bytes.last(), Some(&b'\n'));
    assert_eq!(bytes.iter().filter(|&&byte| byte == b'\n').count(), 1);
    let report: RunReport = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        report.contract_version,
        "eidolon.degradation-qualification/v1"
    );
    assert!(report.summary_only);
    assert_eq!(report.tasks, 50);
    assert_eq!(report.degradation, 0.0);
    assert_eq!(report.legit_pass_rate, 1.0);
    assert_eq!(report.cost_per_degraded_task, None);
    assert_eq!(report.cost.retries, 10);
    assert_eq!(report.cost.tool_calls, 89);
    assert_eq!(report.cost.wall_ms, 89);
    assert_eq!(
        report.cost.terminal_context_bytes,
        br#"{"correct":{"field":"mode","value":"synthetic"}}"#.len() as u64
    );
    for family in [
        WriteReconcile,
        SchemaEnum,
        Idempotency,
        NumericTotal,
        ErrorRecovery,
    ] {
        let result = &report.families[&family];
        assert_eq!(result.tasks, 10);
        assert_eq!(result.degraded_tasks, 0);
    }
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["wall_time_source"], "synthetic_clock");
    assert_eq!(json, serde_json::to_value(report).unwrap());
    for private in [
        "transcript",
        "seed",
        "\"synthetic\"",
        "\"calls\"",
        "\"source\"",
    ] {
        assert!(!String::from_utf8_lossy(&bytes).contains(private));
    }
}

#[test]
fn unsupported_input_cannot_produce_a_qualification() {
    let output = Command::new(BIN).arg("--input").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
