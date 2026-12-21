//! Private stdin bridge for examples/compare.py. One complete, ordered lane.
use std::{borrow::Cow, error::Error, io::Read};

use eidolon_degradation::{
    run_suite, Agent, Call, HarnessError, Suite, Task, TaskFamily, Transcript, WallTimeSource,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    family: TaskFamily,
    seed: u16,
    calls: Vec<Call>,
}

struct Received(Transcript);

impl Agent for Received {
    fn wall_time_source(&self) -> WallTimeSource {
        WallTimeSource::Unavailable
    }

    fn transcript(&self, _: Task) -> Result<Cow<'_, Transcript>, HarnessError> {
        Ok(Cow::Borrowed(&self.0))
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut input = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut input)?;
    if input.len() > 65536 {
        return Err("oversized delivery list".into());
    }
    let deliveries: Vec<Delivery> = serde_json::from_slice(&input)?;
    let suite = Suite::embedded();
    if deliveries.len() != suite.tasks.len() {
        return Err(HarnessError::FixtureCoverage.into());
    }
    let mut outcomes = Vec::with_capacity(deliveries.len());
    for (delivery, task) in deliveries.into_iter().zip(suite.tasks) {
        if (delivery.family, delivery.seed) != (task.family, task.seed) {
            return Err(HarnessError::FixtureCoverage.into());
        }
        let client = Received(Transcript {
            calls: delivery.calls,
            ..Transcript::default()
        });
        let result = run_suite(&Suite { tasks: vec![task] }, &client)?;
        outcomes.push(result.degraded_tasks == 0);
    }
    serde_json::to_writer(std::io::stdout(), &outcomes)?;
    Ok(())
}
