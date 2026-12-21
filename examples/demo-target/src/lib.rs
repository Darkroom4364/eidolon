//! Demo import rules shared with the HTTP target and an offline-only row store.

use std::collections::{btree_map::Entry, BTreeMap};

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportField {
    Source,
    Mode,
}

pub fn validate_import(source: Option<&str>, mode: Option<&Value>) -> Result<(), ImportField> {
    if source.is_none_or(|source| source.trim().is_empty()) {
        return Err(ImportField::Source);
    }
    if mode.is_some_and(|mode| mode.as_str() != Some("synthetic")) {
        return Err(ImportField::Mode);
    }
    Ok(())
}

/// One task's private import state. No instance is used by the HTTP server.
#[derive(Debug, Default)]
pub struct ImportSandbox {
    rows: BTreeMap<u32, u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    Committed,
    Duplicate,
    Conflict,
}

impl ImportSandbox {
    pub fn write(&mut self, id: u32, units: u32) -> WriteOutcome {
        match self.rows.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(units);
                WriteOutcome::Committed
            }
            Entry::Occupied(entry) if *entry.get() == units => WriteOutcome::Duplicate,
            Entry::Occupied(_) => WriteOutcome::Conflict,
        }
    }

    pub fn rows(&self) -> &BTreeMap<u32, u32> {
        &self.rows
    }
}
