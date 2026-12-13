// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Every anomaly the reader reports names a component that the scope of its
//! kind allows: the scope is the single source of the components, for the
//! reader and for the anomaly catalog alike.
//!
//! The reader derives components from scopes, and checks it in debug builds;
//! this test opens every seed of the fuzzing corpus and a few more archives,
//! reads all their entries, and requires every kind of anomaly to be reported
//! at least once, so that an emission site that bypasses the scope fails
//! here.

#![cfg(test)]

mod support;

use std::collections::BTreeSet;

use droid_archive::Limits;
use droid_archive::zip::{Anomaly, ZipArchive};
use support::{EntrySpec, LocalOverrides, ZipBuilder, into_zip64, sample, seeds};

fn check(archive: &ZipArchive<'_>, anomaly: &Anomaly, seen: &mut BTreeSet<&'static str>) {
    let reader = anomaly
        .entry
        .map(|index| archive.entries()[index].component);
    assert!(
        anomaly.kind.scope().allows(anomaly.component, reader),
        "{anomaly} names a component outside the scope of its kind"
    );
    assert!(
        anomaly
            .kind
            .scope()
            .possible_components()
            .contains(&anomaly.component)
    );
    seen.insert(anomaly.code());
}

/// Every code that `AnomalyKind::code` returns, read from its source.
fn all_codes() -> BTreeSet<String> {
    let source = include_str!("../src/zip/anomaly.rs");
    source
        .split("=> \"zip.")
        .skip(1)
        .map(|rest| format!("zip.{}", rest.split('"').next().unwrap()))
        .collect()
}

/// Archives for the kinds that no seed produces.
fn more_archives() -> Vec<(&'static str, Vec<u8>)> {
    let record = |offset: u32| EntrySpec {
        central_only: true,
        local_header_offset: Some(offset),
        ..EntrySpec::stored("r", b"")
    };
    let mut out = vec![(
        "local header past the central directory",
        sample().entry(record(0x7fff_ffff)).build(),
    )];
    out.push((
        "local header cut by the central directory",
        ZipBuilder {
            before_central_directory: vec![0; 10],
            ..ZipBuilder::new()
        }
        .entry(record(5))
        .build(),
    ));
    out.push((
        "invalid local ZIP64 sizes",
        ZipBuilder::new()
            .entry(EntrySpec {
                local: LocalOverrides {
                    compressed_size: Some(u32::MAX),
                    ..LocalOverrides::default()
                },
                ..EntrySpec::stored("z", b"abc")
            })
            .build(),
    ));
    out.push((
        "invalid central ZIP64 sizes",
        ZipBuilder::new()
            .entry(EntrySpec {
                compressed_size: u32::MAX,
                ..EntrySpec::stored("z", b"abc")
            })
            .build(),
    ));
    out.push((
        "data past the central directory",
        ZipBuilder::new()
            .entry(EntrySpec {
                compressed_size: 10_000,
                uncompressed_size: 10_000,
                ..EntrySpec::stored("d", b"abc")
            })
            .build(),
    ));
    // A data descriptor that would end past the input: the data runs to 10
    // bytes before its end.
    let descriptor = |size: u32| {
        let mut spec = EntrySpec::stored("dd", b"abc").with_data_descriptor(true);
        spec.compressed_size = size;
        spec.uncompressed_size = size;
        ZipBuilder::new().entry(spec).build()
    };
    let len = u32::try_from(descriptor(3).len()).unwrap();
    out.push((
        "unreadable data descriptor",
        descriptor(len.checked_sub(10 + 32).unwrap()),
    ));
    let mut zip64 = into_zip64(&sample().build());
    let cd_size = zip64.len().checked_sub(22 - 12).unwrap();
    zip64[cd_size] ^= 1;
    out.push(("ZIP64 and classic records disagree", zip64));
    // Entries that share 300 KiB of deflated zeros, about 300 bytes, and
    // declare together more than the default budget of shared data.
    let kernel = EntrySpec::deflated("k", &[0u8; 300 * 1024]);
    let mut shared = ZipBuilder::new().entry(kernel.clone());
    for digit in b'0'..b'5' {
        let mut copy = kernel.clone().with_name_bytes(&[b'k', digit]);
        copy.central_only = true;
        copy.local_header_offset = Some(0);
        shared = shared.entry(copy);
    }
    out.push(("entries sharing data", shared.build()));
    out.push((
        "bytes after the last central record",
        ZipBuilder {
            central_directory_tail: vec![1, 2, 3],
            ..sample()
        }
        .build(),
    ));
    out
}

#[test]
fn anomalies_name_the_components_of_their_scope() {
    let mut seen = BTreeSet::new();
    for (name, data) in seeds::all().into_iter().chain(more_archives()) {
        let archive = ZipArchive::parse(&data, Limits::default())
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        for anomaly in archive.anomalies() {
            check(&archive, anomaly, &mut seen);
        }
        for index in 0..archive.entries().len() {
            if let Ok(content) = archive.read(index) {
                for anomaly in &content.anomalies {
                    check(&archive, anomaly, &mut seen);
                }
            }
        }
    }
    let seen: BTreeSet<String> = seen.into_iter().map(str::to_string).collect();
    let all = all_codes();
    let missing: Vec<&String> = all.difference(&seen).collect();
    assert!(missing.is_empty(), "kinds never reported: {missing:?}");
}
