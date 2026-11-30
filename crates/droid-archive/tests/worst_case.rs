// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Worst cases of the ZIP reader: inputs of about 1 MiB built to make it
//! materialize as much as possible when it opens the archive, and to make it
//! work as much as possible when every entry is read, checked against a
//! budget of time and memory.
//!
//! The budget, for each input, with the default limits:
//!
//! - the footprint of the archive (`ZipArchive::footprint`, the memory it
//!   holds) is at most `FOOTPRINT_FACTOR` times the length of the input, plus
//!   `FOOTPRINT_SLACK` bytes: a central directory record takes at least 46
//!   bytes of input and carries a bounded number of anomalies (fifteen for
//!   the 50-byte records of `many_anomalies`, about 20 times their length),
//!   while 42 real APKs stay under 0.14 times their length;
//! - the bytes produced by reading every entry, failed reads included, are at
//!   most the compression ratio limit times the length of the input, plus one
//!   entry exempt from that limit (`read::total_budget`);
//! - opening the archive, then reading every entry, takes at most
//!   `TIME_BUDGET`, in the unoptimized build that `cargo test` uses (a few
//!   seconds locally for `distinct_kernels`, which inflates 200 MiB, and less
//!   than a second for the others);
//! - on Linux, the peak resident memory of the test process grows by at most
//!   `PEAK_BUDGET_KIB` over the whole test, inputs included.
//!
//! This file holds a single test, so that no other test shares the process
//! whose peak memory it reads.

#![cfg(test)]

mod support;

use std::time::{Duration, Instant};

use droid_archive::Limits;
use droid_archive::zip::{AnomalyKind, ReadError, ZipArchive};
use support::*;

const INPUT_LEN: usize = 1 << 20;
const FOOTPRINT_FACTOR: usize = 24;
const FOOTPRINT_SLACK: usize = 64 * 1024;
const TIME_BUDGET: Duration = Duration::from_secs(10);
const PEAK_BUDGET_KIB: u64 = 256 * 1024;

const VERSION_UNIX: u16 = 3 << 8;
const MODE_SYMLINK: u32 = 0o120_777 << 16;

/// A central directory record with no local header of its own, pointing at
/// the local header at `offset`.
fn record(name: &[u8], offset: u32) -> EntrySpec {
    EntrySpec {
        central_only: true,
        local_header_offset: Some(offset),
        ..EntrySpec::stored("", b"").with_name_bytes(name)
    }
}

/// Adds `count` records built by `make`, then builds the archive.
fn with_records(
    mut builder: ZipBuilder,
    count: usize,
    make: impl Fn(usize) -> EntrySpec,
) -> Vec<u8> {
    for index in 0..count {
        builder.entries.push(make(index));
    }
    builder.build()
}

/// How many records of `record_len` bytes fit after `base` bytes.
fn records_that_fit(base: usize, record_len: usize) -> usize {
    INPUT_LEN
        .saturating_sub(base)
        .checked_div(record_len)
        .unwrap()
}

/// The smallest central directory records, each carrying as many anomalies
/// as one record can: every record points at the same local header, whose
/// name, method, flags, CRC and sizes it contradicts, under a name that is a
/// duplicate, a traversal, an absolute path and has a backslash, with the
/// encryption flags, an unsupported method and the mode of a symbolic link.
fn many_anomalies() -> Vec<u8> {
    let builder = ZipBuilder::new().entry(EntrySpec::stored("a", b"x"));
    let base = builder.build().len();
    let make = |_| EntrySpec {
        method: 99,
        flags: FLAG_ENCRYPTED | 0x0040,
        crc32: 1,
        compressed_size: 1,
        uncompressed_size: 1 << 20,
        version_made_by: VERSION_UNIX,
        external_attributes: MODE_SYMLINK,
        ..record(b"/..\\", 0)
    };
    with_records(builder, records_that_fit(base, 50), make)
}

/// One deflated entry of 1 MiB of zeros, about 1 KiB compressed, whose data
/// every other record shares: reading every entry would inflate the same
/// bytes once per record, a non-recursive ZIP bomb.
fn shared_kernel() -> Vec<u8> {
    let content = vec![0u8; 1 << 20];
    let kernel = EntrySpec::deflated("k", &content);
    let template = kernel.clone();
    let builder = ZipBuilder::new().entry(kernel);
    let base = builder.build().len();
    let make = |index: usize| {
        let name = format!("{index:06}");
        EntrySpec {
            central_only: true,
            local_header_offset: Some(0),
            ..template.clone().with_name_bytes(name.as_bytes())
        }
    };
    with_records(builder, records_that_fit(base, 52), make)
}

/// Local headers that declare ZIP64 sizes, every 1024 bytes, each with an
/// extra field of 65535 bytes that runs over the next ones, mostly made of
/// empty blocks; every central directory record points at one of them in
/// turn. Parsing the extra field of each local header for each record would
/// walk the same bytes again and again.
fn nested_local_extras() -> Vec<u8> {
    const SPACING: usize = 1024;
    const REGION: usize = 512 * 1024;
    let headers = REGION
        .checked_sub(usize::from(u16::MAX))
        .and_then(|room| room.checked_sub(64))
        .unwrap()
        .checked_div(SPACING)
        .unwrap();
    let mut region = vec![0u8; REGION];
    for k in 0..headers {
        let at = k.checked_mul(SPACING).unwrap();
        let mut header = Vec::new();
        header.extend_from_slice(b"PK\x03\x04");
        header.extend_from_slice(&20u16.to_le_bytes());
        header.extend_from_slice(&[0; 8]);
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&u32::MAX.to_le_bytes());
        header.extend_from_slice(&u32::MAX.to_le_bytes());
        header.extend_from_slice(&2u16.to_le_bytes());
        header.extend_from_slice(&u16::MAX.to_le_bytes());
        header.extend_from_slice(b"ab");
        region[at..at.checked_add(header.len()).unwrap()].copy_from_slice(&header);
    }
    let builder = ZipBuilder {
        before_central_directory: region,
        ..ZipBuilder::new()
    };
    let base = builder.build().len();
    let make = |index: usize| {
        let offset = index
            .checked_rem(headers)
            .unwrap()
            .checked_mul(SPACING)
            .unwrap();
        let name = format!("{index:05}");
        record(name.as_bytes(), u32::try_from(offset).unwrap())
    };
    with_records(builder, records_that_fit(base, 51), make)
}

/// Names of 65535 bytes under `lib/`, then the smallest records, each with a
/// local header that fails: the check of CVE-2026-58995 looks at what the ZIP
/// library makes of each long name.
fn long_names() -> Vec<u8> {
    let mut builder = ZipBuilder::new();
    for k in 0..6 {
        let name = padded_name(&format!("lib/x86/{k}"), ".so", usize::from(u16::MAX));
        builder = builder.entry(EntrySpec::stored(&name, b""));
    }
    let base = builder.build().len();
    with_records(builder, records_that_fit(base, 47), |_| record(b"x", 0))
}

/// Deflated entries of 1 MiB each, exempt from the compression ratio limit,
/// whose data is a stream of two bytes that ends at once: every read fails,
/// after allocating, if nothing prevents it, the declared size.
fn short_streams() -> Vec<u8> {
    let builder = ZipBuilder::new();
    let make = |index: usize| {
        let name = format!("{index:05}");
        EntrySpec {
            method: METHOD_DEFLATED,
            payload: vec![0x03, 0x00],
            compressed_size: 2,
            uncompressed_size: 1 << 20,
            ..EntrySpec::stored(&name, b"").with_name_bytes(name.as_bytes())
        }
    };
    with_records(builder, records_that_fit(0, 2 * 5 + 30 + 46 + 2), make)
}

/// Distinct deflated entries of 1 MiB of zeros, about 1 KiB each: every read
/// succeeds, and together they would expand the input a thousand times.
fn distinct_kernels() -> Vec<u8> {
    let content = vec![0u8; 1 << 20];
    let kernel = EntrySpec::deflated("k", &content);
    let entry_len = kernel.payload.len().checked_add(30 + 46 + 2 * 5).unwrap();
    let make = |index: usize| {
        let name = format!("{index:05}");
        kernel.clone().with_name_bytes(name.as_bytes())
    };
    with_records(ZipBuilder::new(), records_that_fit(0, entry_len), make)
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

fn count(archive: &ZipArchive<'_>, matches: fn(&AnomalyKind) -> bool) -> usize {
    archive
        .anomalies()
        .iter()
        .filter(|anomaly| matches(&anomaly.kind))
        .count()
}

#[test]
fn worst_cases_stay_within_budget() {
    let limits = Limits::default();
    let baseline = current_rss_kib();
    let cases: [(&str, Builder); 6] = [
        ("many anomalies", many_anomalies),
        ("shared kernel", shared_kernel),
        ("nested local extras", nested_local_extras),
        ("long names", long_names),
        ("short streams", short_streams),
        ("distinct kernels", distinct_kernels),
    ];
    for (name, build) in cases {
        let data = build();
        assert!(data.len() <= INPUT_LEN, "{name}: {} bytes", data.len());
        let started = Instant::now();
        let archive =
            ZipArchive::parse(&data, limits).unwrap_or_else(|error| panic!("{name}: {error}"));
        let parsed = started.elapsed();
        let mut read = 0usize;
        let mut shared = 0usize;
        for index in 0..archive.entries().len() {
            match archive.read(index) {
                Ok(_) => read = read.checked_add(1).unwrap(),
                Err(ReadError::SharedData { .. }) => shared = shared.checked_add(1).unwrap(),
                Err(_) => {}
            }
        }
        let elapsed = started.elapsed();
        let footprint = archive.footprint();
        let budget = data
            .len()
            .checked_mul(FOOTPRINT_FACTOR)
            .and_then(|bytes| bytes.checked_add(FOOTPRINT_SLACK))
            .unwrap();
        let input_len = u64::try_from(data.len()).unwrap();
        let output_budget = input_len
            .checked_mul(limits.max_compression_ratio)
            .and_then(|bytes| bytes.checked_add(limits.compression_ratio_min_size))
            .unwrap();
        println!(
            "{name}: {} bytes, {} entries, {} anomalies, footprint {footprint} bytes, \
             {read} entries read, {shared} not read for shared data, {} bytes produced, \
             parsed in {parsed:?}, all read in {elapsed:?}",
            data.len(),
            archive.entries().len(),
            archive.anomalies().len(),
            archive.total_read(),
        );
        assert!(
            footprint <= budget,
            "{name}: footprint {footprint} > {budget}"
        );
        assert!(
            archive.total_read() <= output_budget,
            "{name}: {} bytes produced",
            archive.total_read()
        );
        assert!(elapsed <= TIME_BUDGET, "{name}: {elapsed:?}");
        match name {
            "shared kernel" => {
                assert_eq!(read, 1);
                assert_eq!(shared, archive.entries().len().checked_sub(1).unwrap());
                assert_eq!(
                    count(&archive, |kind| matches!(
                        kind,
                        AnomalyKind::SharedDataUnread { .. }
                    )),
                    shared
                );
                for index in 1..archive.entries().len() {
                    let kinds: Vec<&AnomalyKind> = archive
                        .entry_anomalies(index)
                        .map(|anomaly| &anomaly.kind)
                        .collect();
                    assert!(
                        kinds
                            .iter()
                            .any(|kind| matches!(kind, AnomalyKind::Overlap { .. })),
                        "{index}"
                    );
                }
            }
            "nested local extras" => {
                assert!(
                    count(&archive, |kind| matches!(
                        kind,
                        AnomalyKind::LocalExtraUnread { .. }
                    )) > 0
                );
            }
            "distinct kernels" => {
                assert!(read > 0);
                assert_eq!(shared, 0);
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
