use std::{env, error::Error, io::Write, process::ExitCode};

use eidolon_degradation::{
    legit_gate, run_suite, GateOutcome, RecordedAgent, Suite, LEGIT_THRESHOLD,
};

fn qualify() -> Result<GateOutcome, Box<dyn Error>> {
    let report = run_suite(&Suite::embedded(), &RecordedAgent::embedded()?)?;
    let mut artifact = serde_json::to_vec(&report)?;
    artifact.push(b'\n');
    std::io::stdout().write_all(&artifact)?;
    Ok(legit_gate(&report, LEGIT_THRESHOLD))
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    if let Some(arg) = args.next() {
        if (arg == "-h" || arg == "--help") && args.next().is_none() {
            println!("Usage: degradation-qualify\nReplay embedded demo tasks and emit one JSONL summary.");
            return ExitCode::SUCCESS;
        }
        eprintln!("error: degradation-qualify accepts no arguments");
        return ExitCode::from(2);
    }
    match qualify() {
        Ok(GateOutcome::Pass) => return ExitCode::SUCCESS,
        Ok(GateOutcome::Fail) => eprintln!("error: legitimate client failed qualification"),
        Err(err) => eprintln!("error: {err}"),
    }
    ExitCode::FAILURE
}
