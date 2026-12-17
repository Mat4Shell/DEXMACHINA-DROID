// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Worst cases of the reader of resource tables: inputs of about 1 MiB built
//! to make it materialize as much as possible, or work as long as possible,
//! checked against a budget of time and memory.
//!
//! The budget, for each input:
//!
//! - the footprint of the table (`ResourceTable::footprint`, the memory it
//!   holds besides the bytes of the file) is at most `FOOTPRINT_FACTOR` times
//!   the length of the input, plus `FOOTPRINT_SLACK` bytes;
//! - reading takes at most `TIME_BUDGET`, in the unoptimized build that
//!   `cargo test` uses (well under a second locally for each input);
//! - on Linux, the peak resident memory of the test process grows by at most
//!   `PEAK_BUDGET_KIB` over the whole test, inputs included.
//!
//! This file holds a single test, so that no other test shares the process
//! whose peak memory it reads.

#![cfg(test)]

mod support;

use std::time::{Duration, Instant};

use droid_arsc::table::{AnomalyKind, ResourceTable, TableLimits};
use support::*;

const INPUT_LEN: usize = 1 << 20;
const FOOTPRINT_FACTOR: usize = 16;
const FOOTPRINT_SLACK: usize = 64 * 1024;
const TIME_BUDGET: Duration = Duration::from_secs(5);
const PEAK_BUDGET_KIB: u64 = 256 * 1024;

/// The smallest type Android accepts: a header of 24 bytes whose
/// configuration declares 4 bytes, and no entry.
fn tiny_type(id: u8) -> Vec<u8> {
    type_with_config(id, 0, &4u32.to_le_bytes(), &[])
}

/// Copies of `unit` after `prefix`, up to about `INPUT_LEN` bytes.
fn fill(prefix: Vec<Vec<u8>>, unit: &[u8]) -> Vec<Vec<u8>> {
    let mut chunks = prefix;
    let mut len: usize = chunks.iter().map(Vec::len).sum();
    while len.checked_add(unit.len()).unwrap() < INPUT_LEN {
        chunks.push(unit.to_vec());
        len = len.checked_add(unit.len()).unwrap();
    }
    chunks
}

/// A type of 65535 entries that all share one reference, then as many tiny
/// types of the same specification as the input holds: every lookup visits
/// all of them.
fn many_types_per_lookup() -> Vec<u8> {
    let entry = value_entry(0, TYPE_REFERENCE, 0x7f01_0000);
    let mut big = type_chunk(1, 0, Config::sdk(1), &[Some(entry)]);
    // Make every offset of the dense type point at the only entry.
    let count: u32 = 0xffff;
    let offsets = vec![0u8; usize::try_from(count).unwrap().checked_mul(4).unwrap()];
    let header_len: usize = 84;
    let entries = big.split_off(header_len.checked_add(4).unwrap());
    big.truncate(header_len);
    put32(&mut big, 12, count);
    put32(
        &mut big,
        16,
        u32::try_from(header_len.checked_add(offsets.len()).unwrap()).unwrap(),
    );
    big.extend_from_slice(&offsets);
    big.extend_from_slice(&entries);
    let size = u32::try_from(big.len()).unwrap();
    put32(&mut big, 4, size);
    let prefix = vec![spec_chunk(1, &vec![0; 0xffff]), big];
    table_with(&fill(prefix, &tiny_type(1)))
}

/// As many tiny types as the input holds, all with the same configuration.
fn many_tiny_types() -> Vec<u8> {
    table_with(&fill(vec![spec_chunk(1, &[])], &tiny_type(1)))
}

/// A flag whose name is long, and as many tiny flagged types as the input
/// holds.
fn flagged_long_name() -> Vec<u8> {
    let name = "f".repeat(30_000);
    let flagged = fill(vec![], &tiny_type(1));
    let mut flagged_len: usize = 0;
    let mut kept = Vec::new();
    for unit in flagged {
        flagged_len = flagged_len.checked_add(unit.len()).unwrap();
        if flagged_len > INPUT_LEN.checked_sub(40_000).unwrap() {
            break;
        }
        kept.push(unit);
    }
    table_chunk(
        1,
        &[
            pool_utf8(&[name.as_str()]),
            flag_list(&[0]),
            app_package(&[spec_chunk(1, &[]), flagged_chunk(0, false, &kept)]),
        ],
    )
}

/// Strings that each declare 24576 bytes after a zero byte, laid out 6
/// bytes apart, each used by an entry: they decode to nothing, but Android
/// reads, and the reader keeps, all their bytes.
fn overlapping_empty_strings() -> Vec<u8> {
    let declared: usize = 0x6000;
    let count: usize = 30_000;
    let mut data = Vec::new();
    for _ in 0..count {
        let len = u8::try_from(declared >> 8).unwrap() | 0x80;
        data.extend_from_slice(&[len, 0, len, 0, 0, 0]);
    }
    data.resize(
        data.len()
            .checked_add(declared)
            .unwrap()
            .checked_add(8)
            .unwrap(),
        0,
    );
    let offsets: Vec<u32> = (0..count)
        .map(|i| u32::try_from(i.checked_mul(6).unwrap()).unwrap())
        .collect();
    let values: Vec<Option<Vec<u8>>> = (0..count)
        .map(|i| Some(value_entry(0, TYPE_STRING, u32::try_from(i).unwrap())))
        .collect();
    table_chunk(
        1,
        &[
            pool_raw(&offsets, &data, true),
            app_package(&[
                spec_chunk(1, &vec![0; count]),
                type_chunk(1, 0, Config::new(), &values),
            ]),
        ],
    )
}

/// Unknown chunks of 8 bytes, each an anomaly.
fn unknown_chunks() -> Vec<u8> {
    table_with(&fill(vec![], &chunk(0x0299, &[], &[])))
}

/// Maps whose parents chain through every map of a type of 65535 entries,
/// and references that chain the same way.
fn long_chains() -> Vec<u8> {
    let count: u32 = 20_000;
    let maps: Vec<Option<Vec<u8>>> = (0..count)
        .map(|i| {
            Some(map_entry(
                0,
                0x7f03_0000 | (i.checked_add(1).unwrap() % count),
                &[],
            ))
        })
        .collect();
    let references: Vec<Option<Vec<u8>>> = (0..count)
        .map(|i| {
            Some(value_entry(
                0,
                TYPE_REFERENCE,
                0x7f01_0000 | (i.checked_add(1).unwrap() % count),
            ))
        })
        .collect();
    let flags = vec![0; usize::try_from(count).unwrap()];
    table_with(&[
        spec_chunk(1, &flags),
        type_chunk(1, 0, Config::new(), &references),
        spec_chunk(3, &flags),
        type_chunk(3, 0, Config::new(), &maps),
    ])
}

/// By-name maps of 16 bytes, each naming as its target the same name of
/// 28 KiB: the reader compares names on their first characters only.
fn by_name_maps_of_a_long_target() -> Vec<u8> {
    let long = "p".repeat(0x7000);
    let maps = fill(vec![], &by_name_map(1, &[]));
    table_chunk(
        1,
        &[
            pool_utf8(&standard_global_strings()),
            package_chunk(
                u32::from(APP),
                PACKAGE_NAME,
                &["string"],
                &["a", long.as_str()],
                &maps,
            ),
        ],
    )
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn current_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Builds one worst-case input.
type Builder = fn() -> Vec<u8>;

#[test]
fn worst_cases_stay_within_budget() {
    let baseline = current_rss_kib();
    let cases: [(&str, Builder); 7] = [
        ("many types per lookup", many_types_per_lookup),
        ("many tiny types", many_tiny_types),
        ("flagged long name", flagged_long_name),
        ("overlapping empty strings", overlapping_empty_strings),
        ("unknown chunks", unknown_chunks),
        ("long chains", long_chains),
        (
            "by-name maps of a long target",
            by_name_maps_of_a_long_target,
        ),
    ];
    for (name, build) in cases {
        let data = build();
        let len = data.len();
        assert!(
            len <= INPUT_LEN.checked_add(65_536).unwrap(),
            "{name}: {len}"
        );
        let started = Instant::now();
        let table = ResourceTable::parse(data, TableLimits::default());
        let elapsed = started.elapsed();
        let footprint = usize::try_from(table.footprint()).unwrap();
        let budget = len
            .checked_mul(FOOTPRINT_FACTOR)
            .and_then(|bytes| bytes.checked_add(FOOTPRINT_SLACK))
            .unwrap();
        let types: usize = table
            .packages()
            .iter()
            .flat_map(|p| p.specs.values())
            .map(|s| s.types.len())
            .sum();
        println!(
            "{name}: {len} bytes, {types} types, {} anomalies, footprint {footprint} bytes, \
             {elapsed:?}",
            table.anomalies().len(),
        );
        assert!(
            footprint <= budget,
            "{name}: footprint {footprint} > {budget}"
        );
        assert!(elapsed <= TIME_BUDGET, "{name}: {elapsed:?}");
        let has = |test: fn(&AnomalyKind) -> bool| table.anomalies().iter().any(|a| test(&a.kind));
        match name {
            // The number of types is a property of the file, reported; the
            // visits it would take are the work of the reader, stopped at its
            // limit without an anomaly.
            "many types per lookup" => {
                assert!(has(|k| matches!(k, AnomalyKind::TypeSpecManyTypes { .. })));
                assert!(table.exhausted().chains.is_some());
            }
            "many tiny types" | "flagged long name" => {
                assert!(has(|k| matches!(k, AnomalyKind::TypeSpecManyTypes { .. })));
            }
            "overlapping empty strings" => {
                assert!(has(|k| matches!(k, AnomalyKind::StringsOverlap { .. })));
                assert!(table.exhausted().strings.is_some());
            }
            "long chains" => {
                assert!(has(|k| matches!(k, AnomalyKind::ParentChainLong { .. })));
                assert!(has(|k| matches!(k, AnomalyKind::ReferenceChainLong { .. })));
            }
            "by-name maps of a long target" => {
                assert!(has(|k| matches!(k, AnomalyKind::ByNameMap)));
            }
            _ => {}
        }
    }
    if let (Some(baseline), Some(peak)) = (baseline, peak_rss_kib()) {
        let growth = peak.saturating_sub(baseline);
        println!("peak resident memory grew by {growth} KiB");
        assert!(growth <= PEAK_BUDGET_KIB, "peak grew by {growth} KiB");
    }
}
