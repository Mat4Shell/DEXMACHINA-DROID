// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Worst cases of the binary XML reader: inputs of about 1 MiB built to make
//! it materialize as much as possible, checked against a budget of time and
//! memory.
//!
//! The budget, for each input:
//!
//! - the footprint of the document (`XmlDocument::footprint`, the memory it
//!   holds) is at most `FOOTPRINT_FACTOR` times the length of the input, plus
//!   `FOOTPRINT_SLACK` bytes; real manifests stay under 4 times their length;
//! - parsing takes at most `TIME_BUDGET`, in the unoptimized build that
//!   `cargo test` uses (a few tens of milliseconds locally);
//! - on Linux, the peak resident memory of the test process grows by at most
//!   `PEAK_BUDGET` over the whole test, inputs included.
//!
//! This file holds a single test, so that no other test shares the process
//! whose peak memory it reads.

#![cfg(test)]

mod support;

use std::time::{Duration, Instant};

use droid_axml::xml::{AnomalyKind, XmlDocument, XmlLimits};
use support::*;

const INPUT_LEN: usize = 1 << 20;
const FOOTPRINT_FACTOR: usize = 16;
const FOOTPRINT_SLACK: usize = 64 * 1024;
const TIME_BUDGET: Duration = Duration::from_secs(5);
const PEAK_BUDGET_KIB: u64 = 256 * 1024;

fn header() -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&1u32.to_le_bytes());
    header.extend_from_slice(&NONE.to_le_bytes());
    header
}

/// An element structure: namespace, name, attribute layout and count.
fn element_ext(name: u32, start: u16, size: u16, count: u16) -> Vec<u8> {
    let mut ext = Vec::new();
    ext.extend_from_slice(&NONE.to_le_bytes());
    ext.extend_from_slice(&name.to_le_bytes());
    ext.extend_from_slice(&start.to_le_bytes());
    ext.extend_from_slice(&size.to_le_bytes());
    ext.extend_from_slice(&count.to_le_bytes());
    ext.extend_from_slice(&[0; 6]);
    ext
}

fn fill(prefix: Vec<Vec<u8>>, unit: &[Vec<u8>]) -> Vec<u8> {
    let mut chunks = prefix;
    let mut len: usize = chunks.iter().map(Vec::len).sum();
    let unit_len: usize = unit.iter().map(Vec::len).sum();
    while len.checked_add(unit_len).unwrap() < INPUT_LEN {
        chunks.extend_from_slice(unit);
        len = len.checked_add(unit_len).unwrap();
    }
    document(&chunks)
}

fn standard_prefix() -> Vec<Vec<u8>> {
    vec![
        pool_utf8(&standard_strings()),
        resource_map(&standard_resource_map()),
    ]
}

/// Elements that each declare 65535 attributes of size 0, all read at the
/// same place.
fn overlapping_attributes() -> Vec<u8> {
    let mut ext = element_ext(S_MANIFEST, 20, 0, u16::MAX);
    ext.extend_from_slice(&Attr::int(S_NS, S_VERSION_CODE, 1).bytes());
    let start = chunk(0x0102, &header(), &ext);
    let end = end_element(NONE, S_MANIFEST, 1);
    fill(standard_prefix(), &[start, end])
}

/// Elements of 65535 identical, well-formed attributes: every attribute is a
/// duplicate for both lookups and out of order for none.
fn duplicate_attributes() -> Vec<u8> {
    let attrs: Vec<Attr> = (0..u16::MAX)
        .map(|_| Attr::int(S_NS, S_VERSION_CODE, 1))
        .collect();
    let element = start_element(NONE, S_MANIFEST, &attrs[..40_000], 1);
    let end = end_element(NONE, S_MANIFEST, 1);
    fill(standard_prefix(), &[element, end])
}

/// The smallest nodes: empty elements.
fn many_nodes() -> Vec<u8> {
    let start = start_element(NONE, S_APPLICATION, &[], 1);
    let end = end_element(NONE, S_APPLICATION, 1);
    let mut prefix = standard_prefix();
    prefix.push(start_element(NONE, S_MANIFEST, &[], 1));
    fill(prefix, &[start, end])
}

/// Strings nested in one another, each the length prefix of the next one
/// plus that string, used by as many elements: their decoded lengths add up
/// to far more than the pool.
fn nested_strings() -> Vec<u8> {
    let mut data = vec![0u8];
    let mut count: u32 = 0;
    while data.len() < 0x7000 {
        let len = data.len().checked_sub(1).unwrap();
        let prefix = [
            0x80 | u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ];
        data.splice(0..0, prefix.iter().chain(prefix.iter()).copied());
        count = count.checked_add(1).unwrap();
    }
    data.extend_from_slice(&[0; 4]);
    data.resize(data.len().next_multiple_of(4), 0);
    let offsets: Vec<u32> = (0..count).map(|k| k.checked_mul(4).unwrap()).collect();
    let mut chunks = vec![pool_raw(&offsets, &data, true)];
    for index in 0..count {
        chunks.push(start_element(NONE, index, &[], 1));
        chunks.push(end_element(NONE, index, 1));
    }
    document(&chunks)
}

/// One long string, used through as many indices as the input can hold.
fn shared_string() -> Vec<u8> {
    let text = vec![b'x'; 30_000];
    let count: u32 = 20_000;
    let mut data = utf8_entry(&text, 30_000);
    data.resize(data.len().next_multiple_of(4), 0);
    let offsets = vec![0u32; usize::try_from(count).unwrap()];
    let mut chunks = vec![pool_raw(&offsets, &data, true)];
    for index in 0..count {
        chunks.push(start_element(NONE, index, &[], 1));
        chunks.push(end_element(NONE, index, 1));
    }
    document(&chunks)
}

/// Strings that each declare 24576 bytes after a zero byte, laid out 6
/// bytes apart, each the name of as many elements as the input holds: they
/// decode to nothing, but Android reads all their bytes, and so did the
/// reader, for each string.
fn nul_led_strings() -> Vec<u8> {
    let declared: usize = 0x6000;
    let count: u32 = 14_000;
    let len = u8::try_from(declared >> 8).unwrap() | 0x80;
    let mut data = Vec::new();
    for _ in 0..count {
        data.extend_from_slice(&[len, 0, len, 0, 0, 0]);
    }
    data.resize(
        data.len()
            .checked_add(declared)
            .unwrap()
            .checked_add(8)
            .unwrap()
            .next_multiple_of(4),
        0,
    );
    let offsets: Vec<u32> = (0..count).map(|k| k.checked_mul(6).unwrap()).collect();
    let mut chunks = vec![pool_raw(&offsets, &data, true)];
    for index in 0..count {
        chunks.push(start_element(NONE, index, &[], 1));
        chunks.push(end_element(NONE, index, 1));
    }
    document(&chunks)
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
    let cases: [(&str, Builder); 6] = [
        ("overlapping attributes", overlapping_attributes),
        ("duplicate attributes", duplicate_attributes),
        ("many nodes", many_nodes),
        ("nested strings", nested_strings),
        ("shared string", shared_string),
        ("strings led by a zero byte", nul_led_strings),
    ];
    for (name, build) in cases {
        let data = build();
        let started = Instant::now();
        let doc = XmlDocument::parse(&data, XmlLimits::default())
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let elapsed = started.elapsed();
        let footprint = doc.footprint();
        let budget = data
            .len()
            .checked_mul(FOOTPRINT_FACTOR)
            .and_then(|bytes| bytes.checked_add(FOOTPRINT_SLACK))
            .unwrap();
        println!(
            "{name}: {} bytes, {} nodes, {} attributes, {} anomalies, {} UTF-16 units, \
             footprint {footprint} bytes, {elapsed:?}",
            data.len(),
            doc.nodes().len(),
            doc.elements()
                .iter()
                .map(|e| e.attributes.len())
                .sum::<usize>(),
            doc.anomalies().len(),
            doc.decoded_units(),
        );
        assert!(
            footprint <= budget,
            "{name}: footprint {footprint} > {budget}"
        );
        assert!(elapsed <= TIME_BUDGET, "{name}: {elapsed:?}");
        if name == "overlapping attributes" {
            assert!(
                doc.anomalies()
                    .iter()
                    .any(|a| matches!(a.kind, AnomalyKind::AttributesTruncated { kept: 1, .. }))
            );
        }
        if name == "nested strings" {
            assert!(doc.decoded_units() <= u64::try_from(data.len()).unwrap());
            assert!(
                doc.anomalies()
                    .iter()
                    .any(|a| matches!(a.kind, AnomalyKind::StringsOverlap { .. }))
            );
            assert!(doc.exhausted().is_some());
        }
        if name == "strings led by a zero byte" {
            // They decode to nothing but cost their bytes: past the string
            // data, they overlap, and the reader stops there.
            assert!(doc.decoded_units() <= u64::try_from(data.len()).unwrap());
            assert!(
                doc.anomalies()
                    .iter()
                    .any(|a| matches!(a.kind, AnomalyKind::StringsOverlap { .. }))
            );
            assert!(doc.exhausted().is_some());
        }
        if name == "shared string" {
            assert_eq!(doc.decoded_units(), 30_000);
        }
    }
    if let (Some(baseline), Some(peak)) = (baseline, peak_rss_kib()) {
        let growth = peak.saturating_sub(baseline);
        println!("peak resident memory grew by {growth} KiB");
        assert!(growth <= PEAK_BUDGET_KIB, "peak grew by {growth} KiB");
    }
}
