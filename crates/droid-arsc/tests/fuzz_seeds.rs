// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Checks the starting corpus of the fuzzing target, and writes it to disk
//! for the nightly fuzzing workflow.

#![cfg(test)]

mod support;

use std::collections::HashSet;
use std::path::PathBuf;

use droid_arsc::table::{ResourceTable, TableLimits};
use support::seeds::{self, MAX_SEED_LEN};

/// Directory the ignored test writes the seeds to.
const SEEDS_DIR_VAR: &str = "DROID_FUZZ_SEEDS_DIR";

#[test]
fn seeds_are_distinct_and_load() {
    let seeds = seeds::all();
    let mut names = HashSet::new();
    let mut contents = HashSet::new();
    for (name, data) in &seeds {
        assert!(names.insert(*name), "duplicate seed name {name}");
        assert!(contents.insert(data.clone()), "duplicate seed {name}");
        assert!(data.len() <= MAX_SEED_LEN, "{name} is {} bytes", data.len());
        let table = ResourceTable::parse(data.clone(), TableLimits::default());
        assert!(!table.packages().is_empty(), "{name} has no package");
    }
}

#[test]
#[ignore = "writes files; run by the fuzzing workflow with DROID_FUZZ_SEEDS_DIR set"]
fn write_fuzz_seeds() {
    let dir = PathBuf::from(
        std::env::var_os(SEEDS_DIR_VAR).expect("DROID_FUZZ_SEEDS_DIR names the output directory"),
    );
    std::fs::create_dir_all(&dir).unwrap();
    for (name, data) in seeds::all() {
        std::fs::write(dir.join(name), data).unwrap();
    }
}
