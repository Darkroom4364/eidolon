use crate::{Cost, HarnessError};

pub(crate) fn accumulate(total: &mut Cost, step: Cost) -> Result<(), HarnessError> {
    let add = |a: u64, b| a.checked_add(b).ok_or(HarnessError::CostOverflow);
    *total = Cost {
        input_tokens: add(total.input_tokens, step.input_tokens)?,
        output_tokens: add(total.output_tokens, step.output_tokens)?,
        tool_calls: add(total.tool_calls, step.tool_calls)?,
        retries: add(total.retries, step.retries)?,
        wall_ms: add(total.wall_ms, step.wall_ms)?,
        terminal_context_bytes: step.terminal_context_bytes,
    };
    Ok(())
}

pub(crate) fn per_degraded_task(cost: Cost, failures: usize) -> Option<Cost<f64>> {
    if failures == 0 {
        return None;
    }
    let divide = |value: u64| value as f64 / failures as f64;
    Some(Cost {
        input_tokens: divide(cost.input_tokens),
        output_tokens: divide(cost.output_tokens),
        tool_calls: divide(cost.tool_calls),
        retries: divide(cost.retries),
        wall_ms: divide(cost.wall_ms),
        terminal_context_bytes: divide(cost.terminal_context_bytes),
    })
}
