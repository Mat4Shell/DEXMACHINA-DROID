// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Constructions that the reference accepts and that a newer version of
//! Android refuses or reads otherwise: each is reported, with the versions
//! that treat it otherwise, and the reader keeps reading as the reference.

#![cfg(test)]

mod support;

use droid_arsc::table::{
    AnomalyKind, ByNameProblem, Change, EntryProblem, Impact, Lookup, Relation, ResourceTable,
    TableLimits, Value,
};
use support::*;

fn parse(data: Vec<u8>) -> ResourceTable {
    let table = ResourceTable::parse(data, TableLimits::default());
    for anomaly in table.anomalies() {
        assert!(anomaly.kind.scope().allows(anomaly.component), "{anomaly}");
    }
    table
}

fn kinds(table: &ResourceTable) -> Vec<&AnomalyKind> {
    table.anomalies().iter().map(|a| &a.kind).collect()
}

fn has(table: &ResourceTable, kind: &AnomalyKind) -> bool {
    table.anomalies().iter().any(|a| a.kind == *kind)
}

fn codes(table: &ResourceTable) -> Vec<&'static str> {
    table.anomalies().iter().map(|a| a.code()).collect()
}

fn value_of(table: &ResourceTable, resource: u32) -> Value {
    table
        .resolve(
            Value {
                data_type: TYPE_REFERENCE,
                data: resource,
            },
            Lookup::REFERENCE,
        )
        .value
}

const RESOURCE: u32 = 0x7f01_0000;

// Entries.

#[test]
fn reports_complex_entries_too_small_for_a_map() {
    let mut entry = value_entry(0, TYPE_INT_DEC, 42);
    put16(&mut entry, 2, ENTRY_COMPLEX);
    let table = parse(one_type(&[Some(entry)], &[0]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::EntryComplexTooSmall { resource: RESOURCE }]
    );
    let anomaly = &table.anomalies()[0];
    assert_eq!(anomaly.impact(), Impact::Divergence);
    let [other] = anomaly.other_versions() else {
        panic!("one other version")
    };
    assert_eq!(other.relation, Relation::Newer);
    assert_eq!(other.change, Change::Fix);
    assert_eq!(other.impact, Impact::ItemRejected);
    // The reference reads it as a value.
    assert_eq!(
        value_of(&table, RESOURCE),
        Value {
            data_type: TYPE_INT_DEC,
            data: 42
        }
    );
}

#[test]
fn tells_large_entries_apart_by_how_newer_versions_check_their_value() {
    // A valid value: newer versions read the same value.
    let table = parse(one_type(
        &[Some(large_entry(16, 0, &res_value(TYPE_INT_DEC, 42)))],
        &[0],
    ));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::EntryValueUnchecked { resource: RESOURCE }]
    );
    assert!(table.anomalies()[0].other_versions().is_empty());

    // A value that declares 4 bytes: newer versions refuse the entry.
    let mut short = res_value(TYPE_INT_DEC, 42);
    put16(&mut short, 0, 4);
    let table = parse(one_type(&[Some(large_entry(16, 0, &short))], &[0]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::EntryValueSizeUnchecked { resource: RESOURCE }]
    );
    assert_eq!(table.anomalies()[0].impact(), Impact::Divergence);
    assert_eq!(
        value_of(&table, RESOURCE),
        Value {
            data_type: TYPE_INT_DEC,
            data: 42
        }
    );

    // A value that declares more bytes than the chunk holds.
    let mut long = res_value(TYPE_INT_DEC, 42);
    put16(&mut long, 0, 0x400);
    let table = parse(one_type(&[Some(large_entry(16, 0, &long))], &[0]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::EntryValueSizeUnchecked { resource: RESOURCE }]
    );
}

#[test]
fn reports_large_entries_that_only_the_map_check_refuses() {
    // The count of items does not fit: the reference refuses the entry,
    // newer versions read its valid value.
    let table = parse(one_type(
        &[Some(large_entry(
            16,
            u32::MAX,
            &res_value(TYPE_INT_DEC, 42),
        ))],
        &[0],
    ));
    assert!(has(
        &table,
        &AnomalyKind::EntryInvalid {
            first: 0,
            count: 1,
            problem: EntryProblem::MapPastEnd
        }
    ));
    assert!(has(
        &table,
        &AnomalyKind::EntryValueCheckedAsMap { resource: RESOURCE }
    ));
    let anomaly = table
        .anomalies()
        .iter()
        .find(|a| a.code() == "arsc.entry.value_checked_as_map")
        .unwrap();
    assert_eq!(anomaly.impact(), Impact::ItemRejected);
    assert_eq!(anomaly.other_versions()[0].impact, Impact::Suspicious);

    // Items that do not start on 4 bytes.
    let table = parse(one_type(
        &[Some(large_entry(18, 0, &res_value(TYPE_INT_DEC, 42)))],
        &[0],
    ));
    assert!(has(
        &table,
        &AnomalyKind::EntryValueCheckedAsMap { resource: RESOURCE }
    ));

    // Without a valid value, both versions refuse it.
    let mut short = res_value(TYPE_INT_DEC, 42);
    put16(&mut short, 0, 4);
    let table = parse(one_type(&[Some(large_entry(16, u32::MAX, &short))], &[0]));
    assert_eq!(codes(&table), ["arsc.entry.invalid"]);
}

#[test]
fn reports_maps_with_flagged_items() {
    let items = [
        (0x0101_0000, TYPE_INT_DEC, 1, 0xffff),
        (0x0101_0001, TYPE_INT_DEC, 2, 0),
    ];
    let table = parse(one_type(&[Some(flagged_map_entry(&items, 2))], &[0]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::FlaggedMapItems { resource: RESOURCE }]
    );
    let anomaly = &table.anomalies()[0];
    assert_eq!(anomaly.impact(), Impact::Informational);
    assert_eq!(anomaly.other_versions()[0].change, Change::Format);

    // Six items of 14 bytes hold seven items of 12: a map that declares seven
    // passes the check of every version, and newer versions read the
    // seventh past the chunk.
    let six: Vec<(u32, u8, u32, u16)> = (0..6)
        .map(|i| (0x0101_0000 | i, TYPE_INT_DEC, i, 0xffff))
        .collect();
    let table = parse(one_type(&[Some(flagged_map_entry(&six, 7))], &[0]));
    assert_eq!(
        kinds(&table),
        [
            &AnomalyKind::FlaggedMapItems { resource: RESOURCE },
            &AnomalyKind::FlaggedMapItemsOverrun { resource: RESOURCE }
        ]
    );
}

// Shared libraries.

fn with_libraries(statics: &[Vec<u8>], libraries: usize) -> Vec<u8> {
    let mut children = vec![pool_utf8(&standard_global_strings())];
    children.extend_from_slice(statics);
    for index in 0..libraries {
        children.push(library_package(&format!("lib{index}")));
    }
    let count = u32::try_from(children.len().saturating_sub(1)).unwrap();
    table_chunk(count, &children)
}

fn dynamic(table: &ResourceTable) -> Vec<&AnomalyKind> {
    kinds(table)
        .into_iter()
        .filter(|kind| **kind != AnomalyKind::DynamicPackage)
        .collect()
}

#[test]
fn gives_shared_libraries_the_identifiers_of_the_reference() {
    let table = parse(with_libraries(
        &[app_package(&standard_package_children())],
        2,
    ));
    assert!(dynamic(&table).is_empty(), "{:?}", kinds(&table));
    let ids: Vec<Option<u8>> = table.packages().iter().map(|p| p.runtime_id).collect();
    assert_eq!(ids, [Some(0x7f), Some(0x02), Some(0x03)]);
    // Their resources are found by the identifiers they were given.
    assert_eq!(
        value_of(&table, 0x0301_0000),
        Value {
            data_type: TYPE_INT_DEC,
            data: 7
        }
    );
}

#[test]
fn reports_shared_libraries_given_a_taken_identifier() {
    // A package of identifier 0x02, then a library: the reference gives the
    // library 0x02 too, and the two share a group.
    let other = package_chunk(
        0x02,
        "com.example.other",
        &["string"],
        &["a"],
        &[spec_chunk(1, &[0])],
    );
    let table = parse(with_libraries(&[other], 1));
    assert_eq!(dynamic(&table), [&AnomalyKind::DynamicIdTaken { id: 0x02 }]);
    let anomaly = table
        .anomalies()
        .iter()
        .find(|a| a.code() == "arsc.package.dynamic_id_taken")
        .unwrap();
    assert_eq!(anomaly.impact(), Impact::Divergence);
    // A lookup in package 0x02 finds the value of the library.
    assert_eq!(
        value_of(&table, 0x0201_0000),
        Value {
            data_type: TYPE_INT_DEC,
            data: 7
        }
    );

    // The 126th library is given 0x7f, that of applications.
    let table = parse(with_libraries(&[app_package(&[])], 126));
    assert_eq!(dynamic(&table), [&AnomalyKind::DynamicIdTaken { id: 0x7f }]);
}

#[test]
fn reports_more_shared_libraries_than_newer_versions_have_identifiers() {
    // With applications at 0x7f, newer versions have 253 identifiers left.
    let table = parse(with_libraries(&[app_package(&[])], 253));
    assert_eq!(dynamic(&table), [&AnomalyKind::DynamicIdTaken { id: 0x7f }]);

    let table = parse(with_libraries(&[app_package(&[])], 254));
    assert_eq!(
        dynamic(&table),
        [
            &AnomalyKind::DynamicIdTaken { id: 0x7f },
            &AnomalyKind::DynamicIdsExhausted {
                packages: 254,
                free: 253
            }
        ]
    );
    assert!(
        table
            .packages()
            .iter()
            .all(|package| package.runtime_id.is_some())
    );
}

#[test]
fn reports_shared_libraries_past_identifier_255() {
    let table = parse(with_libraries(&[], 255));
    assert_eq!(
        dynamic(&table),
        [
            &AnomalyKind::DynamicIdTaken { id: 0x7f },
            &AnomalyKind::DynamicIdsExhausted {
                packages: 255,
                free: 253
            },
            &AnomalyKind::DynamicIdOverflow { packages: 255 }
        ]
    );
    let anomaly = table
        .anomalies()
        .iter()
        .find(|a| a.code() == "arsc.package.dynamic_id_overflow")
        .unwrap();
    assert_eq!(anomaly.known_vulnerabilities(), ["CVE-2026-58940"]);
    assert_eq!(anomaly.other_versions()[0].impact, Impact::InputRejected);
    assert_eq!(table.packages().last().unwrap().runtime_id, None);
}

// By-name maps.

fn with_by_name(keys: &[&str], maps: &[Vec<u8>]) -> Vec<u8> {
    table_chunk(
        1,
        &[
            pool_utf8(&standard_global_strings()),
            package_chunk(u32::from(APP), PACKAGE_NAME, &["string"], keys, maps),
        ],
    )
}

#[test]
fn reports_by_name_maps_instead_of_unknown_chunks() {
    let keys = ["a", "com.example.lib", "lib:string/name", ""];
    let table = parse(with_by_name(
        &keys,
        &[
            by_name_map(1, &[(0x0201_0000, 2)]),
            by_name_map(1, &[(0x0201_0001, 2)]),
        ],
    ));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ByNameMap, &AnomalyKind::ByNameMap]
    );
    assert_eq!(table.anomalies()[0].impact(), Impact::Informational);

    let invalid =
        |maps: &[Vec<u8>]| -> Vec<&'static str> { codes(&parse(with_by_name(&keys, maps))) };
    for (maps, problem) in [
        (
            vec![by_name_map(1, &[(0x0201_0000, 2), (0x0201_0000, 2)])],
            ByNameProblem::DuplicateId,
        ),
        (
            vec![
                by_name_map(1, &[(0x0201_0000, 2)]),
                by_name_map(1, &[(0x0201_0000, 2)]),
            ],
            ByNameProblem::DuplicateId,
        ),
        (
            vec![by_name_map(3, &[(0x0201_0000, 2)])],
            ByNameProblem::EmptyTarget,
        ),
        (
            vec![by_name_map(1, &[(0x0201_0000, 3)])],
            ByNameProblem::EmptyName,
        ),
        (
            vec![by_name_map_declaring(1, 4097, &[])],
            ByNameProblem::TooManyEntries,
        ),
        (
            vec![by_name_map_declaring(1, 2, &[(0x0201_0000, 2)])],
            ByNameProblem::EntriesPastEnd,
        ),
    ] {
        let table = parse(with_by_name(&keys, &maps));
        assert!(
            has(&table, &AnomalyKind::ByNameMapInvalid { problem }),
            "{problem:?}: {:?}",
            kinds(&table)
        );
        assert!(!invalid(&maps).contains(&"arsc.chunk.unknown"));
    }

    // More than 10 target packages.
    let mut keys: Vec<String> = vec!["a".to_string(), "name".to_string()];
    let maps: Vec<Vec<u8>> = (0..11u32)
        .map(|target| {
            keys.push(format!("com.example.lib{target}"));
            by_name_map(target.checked_add(2).unwrap(), &[(0x0201_0000, 1)])
        })
        .collect();
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let table = parse(with_by_name(&keys, &maps));
    assert!(has(
        &table,
        &AnomalyKind::ByNameMapInvalid {
            problem: ByNameProblem::TooManyTargets
        }
    ));
}
