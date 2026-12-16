// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Reads arbitrary bytes as a resource table, resolves its resources, and
//! checks the invariants the reader promises.

#![no_main]

use droid_arsc::table::{
    AnomalyKind, Change, End, Impact, Lookup, MAX_REFERENCE_LOOKUPS, ResourceTable, TYPE_REFERENCE,
    TableLimits, Value, Version,
};
use libfuzzer_sys::fuzz_target;

// Far tighter than the defaults, so that inputs that reach a limit stay
// cheap and the fuzzer spends its time on the reader rather than on long
// chains and strings.
const LIMITS: TableLimits = TableLimits {
    max_string_units: 1 << 14,
    max_chain_visits: 1 << 14,
};
/// What a table may hold, at most, for each byte of input.
const FOOTPRINT_FACTOR: u64 = 16;
const FOOTPRINT_SLACK: u64 = 64 * 1024;
/// Resources resolved for each input.
const MAX_RESOLVED: usize = 64;

fuzz_target!(|data: &[u8]| {
    let len = data.len() as u64;
    let table = ResourceTable::parse(data.to_vec(), LIMITS);
    assert!(table.footprint() <= len * FOOTPRINT_FACTOR + FOOTPRINT_SLACK);

    let mut rejected = false;
    for anomaly in table.anomalies() {
        assert!(anomaly.code().starts_with("arsc."));
        let expected: &[&str] = match anomaly.kind {
            AnomalyKind::StyleOffsetsOverrun { .. } => &["CVE-2026-0056"],
            AnomalyKind::StyleOffsetsOverrunUnchecked { .. } => {
                &["CVE-2026-0056", "CVE-2026-55290"]
            }
            AnomalyKind::PackageIdTooLarge { .. } => &["CVE-2026-0100"],
            AnomalyKind::EntryValueOverread { .. } => &["CVE-2026-58980"],
            AnomalyKind::StagedAliasOverrun { .. } => &["CVE-2021-39664"],
            AnomalyKind::DynamicIdOverflow { .. } => &["CVE-2026-58940"],
            _ => &[],
        };
        assert_eq!(anomaly.known_vulnerabilities(), expected);
        match anomaly.kind {
            AnomalyKind::StyleOffsetsOverrun { .. }
            | AnomalyKind::StyleOffsetsOverrunUnchecked { .. } => {
                assert!(table.anomalies().iter().any(|other| matches!(
                    other.kind,
                    AnomalyKind::StringPoolInvalid { .. }
                )));
            }
            AnomalyKind::StringsOverlap { first, .. } => {
                assert_eq!(table.exhausted().strings.map(|(at, _)| at), Some(first));
                assert!(table.string_skipped(first));
            }
            AnomalyKind::TypeSpecManyTypes { types, .. } => {
                assert!(types > droid_arsc::table::MANY_TYPES);
            }
            AnomalyKind::StagedAliasOverrun { declared, room } => {
                assert!(room < u64::from(declared));
            }
            AnomalyKind::DynamicIdsExhausted { packages, free } => {
                assert!(packages > free);
            }
            AnomalyKind::DynamicIdOverflow { packages } => {
                assert!(packages >= 255);
                assert!(table.anomalies().iter().any(|other| matches!(
                    other.kind,
                    AnomalyKind::DynamicIdsExhausted { .. }
                )));
            }
            AnomalyKind::FlaggedMapItemsOverrun { resource } => {
                assert!(table.anomalies().iter().any(|other| other.kind
                    == AnomalyKind::FlaggedMapItems { resource }));
            }
            AnomalyKind::EntryValueCheckedAsMap { .. } => {
                assert!(table.anomalies().iter().any(|other| matches!(
                    other.kind,
                    AnomalyKind::EntryInvalid { .. }
                )));
            }
            _ => {}
        }
        // A construction that the reference accepts and that a published
        // version fixes is at least a divergence.
        let impact = anomaly.impact();
        if !matches!(impact, Impact::InputRejected | Impact::ItemRejected)
            && anomaly
                .other_versions()
                .iter()
                .any(|other| other.change == Change::Fix)
        {
            assert!(impact <= Impact::Divergence);
        }
        assert!(anomaly.kind.scope().allows(anomaly.component));
        if let Some(offset) = anomaly.offset {
            assert!(offset <= len);
        }
        rejected |= anomaly.impact() == Impact::InputRejected;
        let _ = anomaly.to_string();
    }
    assert_eq!(table.android_accepts(), !rejected);
    // The limits of the reader say what it left undone, without an anomaly.
    if let Some((first, skipped)) = table.exhausted().strings {
        assert!(skipped > 0);
        assert!(table.string_skipped(first));
    }

    let mut resources = Vec::new();
    let mut next_library: u32 = 2;
    for package in table.packages() {
        assert!(package.offset < len);
        if package.id == 0 {
            assert_eq!(package.runtime_id, u8::try_from(next_library).ok());
            next_library += 1;
        } else {
            assert_eq!(package.runtime_id, Some(package.id));
        }
        for (id, spec) in &package.specs {
            assert_eq!(*id, spec.id);
            assert!(spec.offset < len);
            let mut flagged = true;
            for kind in &spec.types {
                assert!(kind.offset + u64::from(kind.size) <= len);
                // Flagged types come first.
                assert!(flagged || kind.flagged.is_none());
                flagged = kind.flagged.is_some();
                let _ = kind.config.to_string();
            }
            if resources.len() < MAX_RESOLVED {
                let kind = spec.id.wrapping_add(package.type_id_offset);
                resources.push(u32::from_be_bytes([package.id, kind, 0, 0]));
                resources.push(u32::from_be_bytes([package.id, kind, 0, 1]));
            }
        }
    }
    let _ = table.versions(1, 64);
    let _ = table.has_flagged_types();
    for resource in resources {
        let _ = table.values_in_all_configs(resource, 16);
        for lookup in [
            Lookup::REFERENCE,
            Lookup {
                version: Version { sdk: 21, minor: 0 },
                flagged: false,
            },
        ] {
            let resolved = table.resolve(
                Value {
                    data_type: TYPE_REFERENCE,
                    data: resource,
                },
                lookup,
            );
            assert!(resolved.steps.len() <= MAX_REFERENCE_LOOKUPS as usize);
            match resolved.end {
                End::Limit => {
                    assert_eq!(resolved.steps.len(), MAX_REFERENCE_LOOKUPS as usize);
                }
                End::Value => assert_ne!(resolved.value.data_type, TYPE_REFERENCE),
                End::Reference | End::Failed(_) => {}
            }
            if let Ok(found) = table.find(resource, lookup) {
                assert!(found.package < table.packages().len());
                assert!(found.entry_offset <= len || found.entry.is_err());
            }
        }
    }
    for index in 0..16 {
        let _ = table.string(index);
        let _ = table.string_problem(index);
    }
});
