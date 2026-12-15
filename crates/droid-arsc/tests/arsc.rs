// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The reader of resource tables, on tables built byte by byte: a sound table
//! reads without anomaly and resolves like Android, and every construction
//! that Android refuses, reads differently or that is hostile is reported.
//! Together, the tests report every kind of anomaly, and check on every table
//! they read that each anomaly names a component its scope allows.

#![cfg(test)]

mod support;

use droid_arsc::table::{
    AnomalyKind, ChunkProblem, Container, End, EntryProblem, Exhausted, Failure, ListProblem,
    Lookup, MANY_TYPES, MAX_VERSIONS, Missing, PackageProblem, Pool, PoolIgnored, ResourceTable,
    SpecProblem, TableLimits, TypeProblem, Value, Version,
};
use support::*;

fn parse(data: Vec<u8>) -> ResourceTable {
    parse_with(data, TableLimits::default())
}

fn parse_with(data: Vec<u8>, limits: TableLimits) -> ResourceTable {
    let table = ResourceTable::parse(data, limits);
    for anomaly in table.anomalies() {
        assert!(
            anomaly.kind.scope().allows(anomaly.component),
            "{anomaly} names a component outside the scope of its kind"
        );
    }
    table
}

fn codes(table: &ResourceTable) -> Vec<&'static str> {
    table.anomalies().iter().map(|a| a.code()).collect()
}

fn kinds(table: &ResourceTable) -> Vec<&AnomalyKind> {
    table.anomalies().iter().map(|a| &a.kind).collect()
}

fn has(table: &ResourceTable, kind: &AnomalyKind) -> bool {
    table.anomalies().iter().any(|a| a.kind == *kind)
}

fn reference(data: u32) -> Value {
    Value {
        data_type: TYPE_REFERENCE,
        data,
    }
}

const fn version(sdk: u16) -> Lookup {
    Lookup {
        version: Version { sdk, minor: 0 },
        flagged: true,
    }
}

/// The offset of the chunk at `index` of the package, in a table built by
/// `table_with`.
fn child_offset(children: &[Vec<u8>], index: usize) -> usize {
    let global = pool_utf8(&standard_global_strings()).len();
    let before: usize = children[..index].iter().map(Vec::len).sum();
    [
        12,
        global,
        288,
        pool_utf16(&STANDARD_TYPES).len(),
        pool_utf8(&STANDARD_KEYS).len(),
        before,
    ]
    .into_iter()
    .sum()
}

// Sound tables.

#[test]
fn reads_a_sound_table_without_anomaly() {
    let table = parse(standard_table());
    assert_eq!(codes(&table), Vec::<&str>::new());
    assert!(table.android_accepts());
    assert_eq!(table.tables(), 1);
    let package = &table.packages()[0];
    assert_eq!(package.id, APP);
    assert_eq!(package.name, PACKAGE_NAME);
    assert_eq!(package.specs.len(), 4);
    assert_eq!(package.specs[&1].types.len(), 2);
}

#[test]
fn resolves_references_like_android() {
    let table = parse(standard_table());
    let resolved = table.resolve(reference(R_LABEL), Lookup::REFERENCE);
    assert_eq!(resolved.end, End::Value);
    assert_eq!(
        resolved.value,
        Value {
            data_type: TYPE_STRING,
            data: G_APP_NAME
        }
    );
    assert_eq!(resolved.resource, R_APP_NAME);
    assert_eq!(resolved.steps.len(), 2);
    // The flags of the last two lookups: both strings vary with the locale.
    assert_eq!(resolved.flags, 0x0004);
    assert_eq!(table.string(G_APP_NAME), Some("Example"));
}

#[test]
fn selects_the_configuration_of_the_package_installer() {
    let table = parse(standard_table());
    // The installer sets no locale: the French string is never selected.
    let label = table.resolve(reference(R_APP_NAME), Lookup::REFERENCE);
    assert_eq!(label.value.data, G_APP_NAME);
    // The version picks the variant of the file.
    let nsc = table.resolve(reference(R_NSC), Lookup::REFERENCE);
    assert_eq!(nsc.value.data, G_NSC_PATH_V31);
    assert_eq!(nsc.steps[0].config.to_string(), "v31");
    let old = table.resolve(reference(R_NSC), version(30));
    assert_eq!(old.value.data, G_NSC_PATH);
    assert_eq!(
        table.string(G_NSC_PATH),
        Some("res/xml/network_security_config.xml")
    );
    assert_eq!(
        table.versions(24, 64),
        Some(vec![
            Version { sdk: 24, minor: 0 },
            Version { sdk: 31, minor: 0 },
            Version::REFERENCE
        ])
    );
    let all = table.values_in_all_configs(R_NSC, 8).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(table.values_in_all_configs(R_NSC, 1), None);
}

#[test]
fn resolves_a_map_to_a_reference_to_itself() {
    let table = parse(standard_table());
    let theme = table.resolve(reference(R_THEME), Lookup::REFERENCE);
    assert_eq!(theme.end, End::Reference);
    assert_eq!(theme.value, reference(R_THEME));
    assert!(theme.steps[0].map);
}

#[test]
fn stops_on_what_the_table_does_not_hold() {
    let table = parse(standard_table());
    let framework = table.resolve(reference(0x0104_0000), Lookup::REFERENCE);
    assert_eq!(framework.end, End::Failed(Failure::Package(0x0104_0000)));
    let missing = table.resolve(reference(0x7f01_0009), Lookup::REFERENCE);
    assert_eq!(
        missing.end,
        End::Failed(Failure::Missing(0x7f01_0009, Missing::Entry))
    );
    let no_type = table.resolve(reference(0x7f09_0000), Lookup::REFERENCE);
    assert_eq!(
        no_type.end,
        End::Failed(Failure::Missing(0x7f09_0000, Missing::Type))
    );
    let not_a_reference = table.resolve(
        Value {
            data_type: TYPE_INT_DEC,
            data: 3,
        },
        Lookup::REFERENCE,
    );
    assert_eq!(not_a_reference.end, End::Value);
    assert!(not_a_reference.steps.is_empty());
}

#[test]
fn rewrites_references_to_package_zero() {
    let table = parse(one_type(
        &[
            Some(value_entry(0, TYPE_REFERENCE, 0x0001_0001)),
            Some(value_entry(1, TYPE_INT_DEC, 5)),
        ],
        &[0, 0],
    ));
    assert_eq!(codes(&table), Vec::<&str>::new());
    let resolved = table.resolve(reference(0x7f01_0000), Lookup::REFERENCE);
    assert_eq!(resolved.resource, 0x7f01_0001);
    assert_eq!(resolved.value.data, 5);
}

#[test]
fn reads_sparse_offset16_and_compact_entries() {
    for (name, data) in seeds::all() {
        if !["sparse.arsc", "offset16.arsc", "compact.arsc"].contains(&name) {
            continue;
        }
        let table = parse(data);
        assert_eq!(codes(&table), Vec::<&str>::new(), "{name}");
        let at = if name == "offset16.arsc" {
            0x7f01_0001
        } else {
            0x7f01_0000
        };
        let resolved = table.resolve(reference(at), Lookup::REFERENCE);
        assert_eq!(resolved.value.data_type, TYPE_STRING, "{name}");
        assert_eq!(table.string(resolved.value.data), Some("Example"), "{name}");
    }
}

#[test]
fn prefers_density_any_then_scales_down() {
    let densities = |configs: &[u16]| {
        let mut children = vec![spec_chunk(1, &[0x0100])];
        for (i, density) in configs.iter().enumerate() {
            children.push(type_chunk(
                1,
                0,
                Config::density(*density),
                &[Some(value_entry(
                    0,
                    TYPE_INT_DEC,
                    u32::try_from(i).unwrap(),
                ))],
            ));
        }
        let table = parse(table_with(&children));
        table
            .resolve(reference(0x7f01_0000), Lookup::REFERENCE)
            .value
            .data
    };
    assert_eq!(densities(&[120, 480, 0xfffe]), 2);
    assert_eq!(densities(&[480, 240]), 1);
    assert_eq!(densities(&[120, 160]), 1);
    assert_eq!(densities(&[160, 0]), 1);
}

#[test]
fn uses_flagged_types_first() {
    let data = seeds::all()
        .into_iter()
        .find(|(name, _)| *name == "flagged.arsc")
        .unwrap()
        .1;
    let table = parse(data);
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::FlaggedType {
            flag: 1,
            negated: false
        }]
    );
    assert_eq!(table.string(1), Some("com.example.flags.new_ui"));
    let flagged = table.resolve(reference(0x7f01_0000), Lookup::REFERENCE);
    assert_eq!(flagged.value.data, 2);
    assert!(flagged.steps[0].flagged);
    let plain = table.resolve(
        reference(0x7f01_0000),
        Lookup {
            flagged: false,
            ..Lookup::REFERENCE
        },
    );
    assert_eq!(plain.value.data, 0);
    assert!(table.has_flagged_types());
}

#[test]
fn reads_libraries_overlayables_and_framework_aliases() {
    for (name, data) in seeds::all() {
        match name {
            "library.arsc" => {
                let table = parse(data);
                assert_eq!(codes(&table), Vec::<&str>::new());
                assert_eq!(
                    table.packages()[0].libraries,
                    [(0x02, "com.example.lib".to_string())]
                );
            }
            "overlayable.arsc" => assert_eq!(codes(&parse(data)), Vec::<&str>::new()),
            "framework_aliases.arsc" => {
                assert_eq!(codes(&parse(data)), ["arsc.package.framework_id"]);
            }
            _ => {}
        }
    }
}

// Chunks.

#[test]
fn refuses_chunks_that_the_chunk_iterator_refuses() {
    let mut small = standard_table();
    put16(&mut small, 2, 4);
    let table = parse(small);
    assert!(has(
        &table,
        &AnomalyKind::ChunkInvalid {
            container: Container::File,
            problem: ChunkProblem::HeaderTooSmall
        }
    ));
    assert!(has(&table, &AnomalyKind::TableMissing));
    assert!(!table.android_accepts());

    let mut past_end = standard_table();
    let len = u32::try_from(past_end.len()).unwrap();
    put32(&mut past_end, 4, len + 4);
    assert!(has(
        &parse(past_end),
        &AnomalyKind::ChunkInvalid {
            container: Container::File,
            problem: ChunkProblem::PastEnd
        }
    ));

    let mut larger = standard_table();
    put16(&mut larger, 2, 16);
    put32(&mut larger, 4, 12);
    assert!(has(
        &parse(larger),
        &AnomalyKind::ChunkInvalid {
            container: Container::File,
            problem: ChunkProblem::HeaderLargerThanChunk
        }
    ));

    assert!(has(
        &parse(vec![2, 0, 12, 0]),
        &AnomalyKind::ChunkInvalid {
            container: Container::File,
            problem: ChunkProblem::NoRoomForHeader
        }
    ));

    let mut children = standard_package_children();
    // A chunk of 10 bytes, padded so that its package stays aligned.
    children.push([chunk(0x0299, &[], &[0, 0]), vec![0, 0]].concat());
    assert!(has(
        &parse(table_with(&children)),
        &AnomalyKind::ChunkInvalid {
            container: Container::Package,
            problem: ChunkProblem::SizesUnaligned
        }
    ));
}

#[test]
fn reports_lists_that_android_stops_early() {
    let mut children = standard_package_children();
    let mut long = chunk(0x0299, &[], &[0; 8]);
    put32(&mut long, 4, 100);
    children.push(long);
    let table = parse(table_with(&children));
    assert!(has(
        &table,
        &AnomalyKind::ChunksTruncated {
            container: Container::Package,
            len: 16
        }
    ));
    assert!(table.android_accepts());

    let mut trailing = standard_table();
    trailing.extend_from_slice(&[0; 4]);
    assert_eq!(
        kinds(&parse(trailing)),
        [&AnomalyKind::TrailingData {
            container: Container::File,
            len: 4
        }]
    );
}

#[test]
fn ignores_unknown_chunks() {
    let mut children = standard_package_children();
    children.push(chunk(0x0299, &[], &[]));
    assert_eq!(
        kinds(&parse(table_with(&children))),
        [&AnomalyKind::UnknownChunk {
            container: Container::Package,
            chunk_type: 0x0299
        }]
    );
}

#[test]
fn refuses_headers_too_small_for_their_chunk() {
    let mut data = table_chunk(1, &[]);
    put16(&mut data, 2, 8);
    let table = parse(data);
    assert!(has(
        &table,
        &AnomalyKind::HeaderTooSmall {
            chunk_type: RES_TABLE,
            header_size: 8,
            required: 12
        }
    ));
    assert!(!table.android_accepts());
}

// Tables and pools.

#[test]
fn reports_missing_and_repeated_tables() {
    let table = parse(pool_utf8(&["a"]));
    assert!(has(&table, &AnomalyKind::TableMissing));
    // Android loads no package, and fails on every lookup.
    assert!(table.android_accepts());

    let mut twice = standard_table();
    twice.extend_from_slice(&standard_table());
    let table = parse(twice);
    assert!(has(&table, &AnomalyKind::TableRepeated));
    assert!(has(&table, &AnomalyKind::DuplicatePackageId { id: APP }));
    assert!(table.android_accepts());
}

#[test]
fn reports_package_counts_that_differ() {
    let table = parse(table_chunk(
        2,
        &[pool_utf8(&standard_global_strings()), app_package(&[])],
    ));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::PackageCount {
            declared: 2,
            found: 1
        }]
    );
    let table = parse(table_chunk(
        0,
        &[pool_utf8(&standard_global_strings()), app_package(&[])],
    ));
    assert!(has(
        &table,
        &AnomalyKind::PackageInvalid {
            problem: PackageProblem::MoreThanDeclared { declared: 0 }
        }
    ));
    assert!(!table.android_accepts());
}

#[test]
fn reports_missing_ignored_and_invalid_pools() {
    let table = parse(table_chunk(1, &[app_package(&[])]));
    assert_eq!(kinds(&table), [&AnomalyKind::StringPoolMissing]);

    let table = parse(table_chunk(
        1,
        &[
            pool_utf8(&standard_global_strings()),
            pool_utf8(&["hidden"]),
            app_package(&[pool_utf8(&["other"])]),
        ],
    ));
    assert!(has(
        &table,
        &AnomalyKind::StringPoolIgnored {
            reason: PoolIgnored::Repeated
        }
    ));
    assert!(has(
        &table,
        &AnomalyKind::StringPoolIgnored {
            reason: PoolIgnored::Unidentified
        }
    ));

    let mut package = app_package(&[]);
    put32(&mut package, 268, 0);
    let table = parse(table_chunk(
        1,
        &[pool_utf8(&standard_global_strings()), package],
    ));
    assert!(has(
        &table,
        &AnomalyKind::PackagePoolMissing { pool: Pool::Types }
    ));

    let mut global = pool_utf8(&standard_global_strings());
    put32(&mut global, 20, 0xffff);
    let table = parse(table_chunk(1, &[global, app_package(&[])]));
    assert!(codes(&table).contains(&"arsc.string_pool.invalid"));
    assert!(!table.android_accepts());
}

#[test]
fn reports_style_offsets_that_overrun_the_pool() {
    let table = parse(table_chunk(
        1,
        &[overrunning_style_pool(false), app_package(&[])],
    ));
    let found = codes(&table);
    assert!(found.contains(&"arsc.string_pool.style_offsets_overrun"));
    let overrun = table
        .anomalies()
        .iter()
        .find(|a| a.code() == "arsc.string_pool.style_offsets_overrun")
        .unwrap();
    assert_eq!(overrun.known_vulnerabilities(), ["CVE-2026-0056"]);

    let table = parse(table_chunk(
        1,
        &[overrunning_style_pool(true), app_package(&[])],
    ));
    let unchecked = table
        .anomalies()
        .iter()
        .find(|a| a.code() == "arsc.string_pool.style_offsets_overrun_unchecked")
        .unwrap();
    assert_eq!(
        unchecked.known_vulnerabilities(),
        ["CVE-2026-0056", "CVE-2026-55290"]
    );
}

#[test]
fn reports_flags_that_android_cannot_read() {
    let flagged = flagged_chunk(
        0,
        true,
        &[type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_DEC, 1))],
        )],
    );
    let children = vec![
        spec_chunk(1, &[0]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_DEC, 0))],
        ),
        flagged,
    ];
    // No flag list.
    let table = parse(table_with(&children));
    assert!(has(
        &table,
        &AnomalyKind::FlagsInvalid {
            problem: ListProblem::UnknownFlag
        }
    ));
    assert!(!table.android_accepts());
    // A pool that `string8At` cannot read.
    let table = parse(table_chunk(
        1,
        &[
            pool_utf16(&["com.example.flag"]),
            flag_list(&[0]),
            app_package(&children),
        ],
    ));
    assert!(has(
        &table,
        &AnomalyKind::FlagsInvalid {
            problem: ListProblem::UnreadableName
        }
    ));
    assert!(has(
        &table,
        &AnomalyKind::FlaggedType {
            flag: 0,
            negated: true
        }
    ));
    // A name that a UTF-8 pool does not hold.
    let mut children_99 = children.clone();
    children_99[2] = flagged_chunk(
        99,
        false,
        &[type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_DEC, 1))],
        )],
    );
    let table = parse(table_chunk(
        1,
        &[
            pool_utf8(&["a"]),
            flag_list(&[99]),
            app_package(&children_99),
        ],
    ));
    assert_eq!(
        codes(&table),
        ["arsc.type.flagged", "arsc.flags.invalid"],
        "{:?}",
        kinds(&table)
    );
    assert!(!table.android_accepts());
    // An empty pool.
    let table = parse(table_chunk(
        1,
        &[pool_utf8(&[]), flag_list(&[0]), app_package(&children)],
    ));
    assert!(has(
        &table,
        &AnomalyKind::FlagsInvalid {
            problem: ListProblem::EmptyPool
        }
    ));
}

// Packages.

#[test]
fn refuses_packages_that_android_refuses() {
    let global = pool_utf8(&standard_global_strings());
    let table = parse(table_chunk(
        1,
        &[
            global.clone(),
            package_chunk(0x17f, PACKAGE_NAME, &["string"], &["a"], &[]),
        ],
    ));
    let invalid = &table.anomalies()[0];
    assert_eq!(invalid.kind, AnomalyKind::PackageIdTooLarge { id: 0x17f });
    assert!(!table.android_accepts());
    assert_eq!(invalid.known_vulnerabilities(), ["CVE-2026-0100"]);
    let mut package = app_package(&[]);
    put32(&mut package, 284, 300);
    let table = parse(table_chunk(1, &[global, package]));
    assert!(has(
        &table,
        &AnomalyKind::PackageInvalid {
            problem: PackageProblem::TypeIdOffsetTooLarge { offset: 300 }
        }
    ));
}

#[test]
fn reports_dynamic_framework_and_duplicate_packages() {
    let global = pool_utf8(&standard_global_strings());
    let package = |id| package_chunk(id, "p", &["string"], &["a"], &[]);
    let table = parse(table_chunk(1, &[global.clone(), package(0)]));
    assert_eq!(kinds(&table), [&AnomalyKind::DynamicPackage]);
    let table = parse(table_chunk(1, &[global.clone(), package(1)]));
    assert_eq!(kinds(&table), [&AnomalyKind::FrameworkPackageId]);
    let table = parse(table_chunk(2, &[global, package(0x7f), package(0x7f)]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::DuplicatePackageId { id: 0x7f }]
    );
    assert!(table.android_accepts());
}

// Type specifications and types.

#[test]
fn refuses_invalid_type_specifications() {
    let invalid = |spec: Vec<u8>| parse(table_with(&[spec]));
    assert!(has(
        &invalid(spec_chunk(0, &[])),
        &AnomalyKind::TypeSpecInvalid {
            id: 0,
            problem: SpecProblem::IdZero
        }
    ));
    let mut many = spec_chunk(1, &[]);
    put32(&mut many, 12, 0x1_0000);
    assert!(has(
        &invalid(many),
        &AnomalyKind::TypeSpecInvalid {
            id: 1,
            problem: SpecProblem::TooManyEntries
        }
    ));
    let mut short = spec_chunk(1, &[0]);
    put32(&mut short, 12, 5);
    let table = invalid(short);
    assert!(has(
        &table,
        &AnomalyKind::TypeSpecInvalid {
            id: 1,
            problem: SpecProblem::FlagsPastEnd
        }
    ));
    assert!(!table.android_accepts());

    let mut package = app_package(&[spec_chunk(10, &[])]);
    put32(&mut package, 284, 250);
    let table = parse(table_chunk(1, &[pool_utf8(&["a"]), package]));
    assert!(has(
        &table,
        &AnomalyKind::TypeSpecInvalid {
            id: 10,
            problem: SpecProblem::IdOutOfRange
        }
    ));
}

#[test]
fn reports_repeated_specifications_and_their_flags_offset() {
    let table = parse(table_with(&[spec_chunk(1, &[0]), spec_chunk(1, &[0])]));
    assert_eq!(kinds(&table), [&AnomalyKind::TypeSpecRepeated { id: 1 }]);

    let mut header = vec![1, 0, 0, 0];
    u32le(&mut header, 1);
    u32le(&mut header, 0);
    let mut body = Vec::new();
    u32le(&mut body, 0);
    let table = parse(table_with(&[chunk(RES_SPEC, &header, &body)]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::TypeSpecFlagsOffset { header_size: 20 }]
    );
}

#[test]
fn refuses_invalid_types() {
    let entry = || vec![Some(value_entry(0, TYPE_INT_DEC, 1))];
    let check = |kind: Vec<u8>, id: u8, problem: TypeProblem| {
        let table = parse(table_with(&[spec_chunk(1, &[0]), kind]));
        assert!(
            has(&table, &AnomalyKind::TypeInvalid { id, problem }),
            "{problem:?}: {:?}",
            codes(&table)
        );
        assert!(!table.android_accepts());
    };
    check(
        type_chunk(0, 0, Config::new(), &entry()),
        0,
        TypeProblem::IdZero,
    );
    let mut many = type_chunk(1, 0, Config::new(), &entry());
    put32(&mut many, 12, 0x1_0000);
    check(many, 1, TypeProblem::TooManyEntries);
    let mut overlap = type_chunk(1, 0, Config::new(), &entry());
    put32(&mut overlap, 16, 84);
    check(overlap, 1, TypeProblem::OffsetsOverlapEntries);
    let mut past = type_chunk(1, 0, Config::new(), &entry());
    put32(&mut past, 16, 10_000);
    check(past, 1, TypeProblem::EntriesPastEnd);
    let mut unaligned = type_chunk(1, 0, Config::new(), &entry());
    put32(&mut unaligned, 16, 90);
    check(unaligned, 1, TypeProblem::EntriesUnaligned);
    check(
        type_chunk(2, 0, Config::new(), &entry()),
        2,
        TypeProblem::NoSpec,
    );
}

#[test]
fn reports_configurations_larger_than_their_room() {
    let mut config = Config::sdk(31).bytes();
    config.truncate(32);
    let table = parse(table_with(&[
        spec_chunk(1, &[0]),
        type_with_config(1, 0, &config, &[Some(value_entry(0, TYPE_INT_DEC, 1))]),
    ]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ConfigSize {
            declared: 64,
            room: 32,
            past_end: true
        }]
    );
    // Android copies the configuration from the bytes past the header, here
    // the offsets and the entry, and past the end of the file.
    let mut children = vec![
        spec_chunk(1, &[0]),
        type_with_config(1, 0, &config, &[Some(value_entry(0, TYPE_INT_DEC, 1))]),
    ];
    children.extend(standard_package_children().into_iter().skip(3));
    let table = parse(table_with(&children));
    assert!(has(
        &table,
        &AnomalyKind::ConfigSize {
            declared: 64,
            room: 32,
            past_end: false
        }
    ));
}

#[test]
fn reports_sparse_types_that_lookups_misread() {
    let data = seeds::all()
        .into_iter()
        .find(|(name, _)| *name == "sparse_offset16.arsc")
        .unwrap()
        .1;
    let table = parse(data);
    let anomaly = &table.anomalies()[0];
    assert_eq!(anomaly.kind, AnomalyKind::SparseOffset16);
    assert_eq!(anomaly.known_vulnerabilities(), [] as [&str; 0]);

    let mut kind = type_chunk(
        1,
        FLAG_SPARSE,
        Config::new(),
        &[
            Some(value_entry(0, TYPE_INT_DEC, 0)),
            Some(value_entry(1, TYPE_INT_DEC, 1)),
        ],
    );
    put16(&mut kind, 84, 1);
    put16(&mut kind, 88, 0);
    let table = parse(table_with(&[spec_chunk(1, &[0, 0]), kind]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::SparseUnsorted { position: 1 }]
    );
}

#[test]
fn reports_types_past_their_specification_and_repeated_configurations() {
    let two = || {
        vec![
            Some(value_entry(0, TYPE_INT_DEC, 0)),
            Some(value_entry(1, TYPE_INT_DEC, 1)),
        ]
    };
    let table = parse(table_with(&[
        spec_chunk(1, &[0]),
        type_chunk(1, 0, Config::new(), &two()),
    ]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::EntriesPastSpec {
            entry_count: 2,
            spec_count: 1
        }]
    );
    let children = vec![
        spec_chunk(1, &[0, 0]),
        type_chunk(1, 0, Config::new(), &two()),
        type_chunk(1, 0, Config::new(), &two()),
    ];
    let first = u64::try_from(child_offset(&children, 1)).unwrap();
    let table = parse(table_with(&children));
    assert_eq!(kinds(&table), [&AnomalyKind::DuplicateConfig { first }]);
}

// Entries.

#[test]
fn reports_entries_that_android_fails_on() {
    let mut kind = type_chunk(
        1,
        0,
        Config::new(),
        &[
            Some(value_entry(0, TYPE_INT_DEC, 0)),
            Some(value_entry(1, TYPE_INT_DEC, 1)),
        ],
    );
    put32(&mut kind, 84, 2);
    put32(&mut kind, 88, 0x1000);
    let table = parse(table_with(&[spec_chunk(1, &[0, 0]), kind]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::EntryInvalid {
            first: 0,
            count: 2,
            problem: EntryProblem::Unaligned
        }]
    );
    assert!(table.android_accepts());
    let resolved = table.resolve(reference(0x7f01_0000), Lookup::REFERENCE);
    assert_eq!(
        resolved.end,
        End::Failed(Failure::Invalid(0x7f01_0000, EntryProblem::Unaligned))
    );

    let mut small = value_entry(0, TYPE_INT_DEC, 0);
    put16(&mut small, 0, 4);
    let table = parse(one_type(&[Some(small)], &[0]));
    assert!(has(
        &table,
        &AnomalyKind::EntryInvalid {
            first: 0,
            count: 1,
            problem: EntryProblem::TooSmall
        }
    ));
}

#[test]
fn reports_invalid_entries_that_hide_a_valid_fallback() {
    let mut small = value_entry(0, TYPE_INT_DEC, 1);
    put16(&mut small, 0, 4);
    let table = parse(table_with(&[
        spec_chunk(1, &[0]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_DEC, 0))],
        ),
        type_chunk(1, 0, Config::sdk(31), &[Some(small)]),
    ]));
    assert!(has(
        &table,
        &AnomalyKind::EntryMasksFallback {
            resource: 0x7f01_0000
        }
    ));
}

#[test]
fn reports_values_read_without_a_check() {
    // A simple entry of 16 bytes is checked as a map, then read as a value
    // at its end.
    let mut entry = Vec::new();
    u16le(&mut entry, 16);
    u16le(&mut entry, 0);
    u32le(&mut entry, 0);
    u32le(&mut entry, 0);
    u32le(&mut entry, 0);
    entry.extend_from_slice(&res_value(TYPE_INT_DEC, 42));
    let table = parse(one_type(&[Some(entry)], &[0]));
    let anomaly = &table.anomalies()[0];
    assert_eq!(
        anomaly.kind,
        AnomalyKind::EntryValueUnchecked {
            resource: 0x7f01_0000
        }
    );
    assert_eq!(anomaly.resource, Some(0x7f01_0000));
    assert_eq!(
        table
            .resolve(reference(0x7f01_0000), Lookup::REFERENCE)
            .value,
        Value {
            data_type: TYPE_INT_DEC,
            data: 42
        }
    );

    for (name, data) in seeds::all() {
        let (expected, vulnerabilities): (_, &[&str]) = match name {
            "value_overread.arsc" => (
                AnomalyKind::EntryValueOverread {
                    resource: 0x7f01_0000,
                },
                &["CVE-2026-58980"],
            ),
            "compact_complex.arsc" => (
                AnomalyKind::CompactComplex {
                    resource: 0x7f01_0000,
                },
                &[],
            ),
            _ => continue,
        };
        let table = parse(data);
        assert_eq!(kinds(&table), [&expected], "{name}");
        assert_eq!(
            table.anomalies()[0].known_vulnerabilities(),
            vulnerabilities,
            "{name}"
        );
    }
}

// Chains.

fn styles(parents: &[u32]) -> Vec<u8> {
    let entries: Vec<Option<Vec<u8>>> = parents
        .iter()
        .map(|parent| Some(map_entry(0, *parent, &[])))
        .collect();
    table_with(&[
        spec_chunk(3, &vec![0; parents.len()]),
        type_chunk(3, 0, Config::new(), &entries),
    ])
}

fn references(targets: &[u32]) -> Vec<u8> {
    let entries: Vec<Option<Vec<u8>>> = targets
        .iter()
        .map(|target| Some(value_entry(0, TYPE_REFERENCE, *target)))
        .collect();
    one_type(&entries, &vec![0; targets.len()])
}

#[test]
fn reports_cycles_of_parents() {
    let table = parse(styles(&[
        0x7f03_0001,
        0x7f03_0002,
        0x7f03_0000,
        0x7f03_0000,
    ]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ParentCycle {
            resource: 0x7f03_0000
        }]
    );
}

#[test]
fn reports_missing_parents() {
    let table = parse(styles(&[0x7f03_0009, 0x7f01_0000]));
    assert_eq!(
        kinds(&table),
        [
            &AnomalyKind::ParentMissing {
                resource: 0x7f03_0000,
                parent: 0x7f03_0009
            },
            &AnomalyKind::ParentMissing {
                resource: 0x7f03_0001,
                parent: 0x7f01_0000
            }
        ]
    );
}

#[test]
fn reports_long_chains_of_parents() {
    let parents: Vec<u32> = (1..=70).map(|i| 0x7f03_0000 + i).chain([0]).collect();
    let table = parse(styles(&parents));
    // Android follows the chain whatever its length; DROID stops at 64 maps,
    // which the anomaly says: a property of the file, not a limit spent.
    assert_eq!(codes(&table), ["arsc.map.parent_chain_long"]);
    assert_eq!(table.exhausted(), Exhausted::default());
    let short: Vec<u32> = (1..=63).map(|i| 0x7f03_0000 + i).chain([0]).collect();
    assert_eq!(codes(&parse(styles(&short))), Vec::<&str>::new());
}

#[test]
fn reports_cycles_and_long_chains_of_references() {
    let table = parse(references(&[0x7f01_0001, 0x7f01_0002, 0x7f01_0000]));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ReferenceCycle {
            resource: 0x7f01_0000
        }]
    );
    let resolved = table.resolve(reference(0x7f01_0000), Lookup::REFERENCE);
    assert_eq!(resolved.end, End::Limit);
    assert_eq!(resolved.steps.len(), 21);

    // 22 references: Android stops after 21 lookups.
    let long: Vec<u32> = (1..=22).map(|i| 0x7f01_0000 + i).collect();
    let mut targets = long;
    targets.push(0);
    let table = parse(references(&targets));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ReferenceChainLong {
            resource: 0x7f01_0001
        }]
    );
    // Past the length at which DROID stops following, still once.
    let longer: Vec<u32> = (1..=60).map(|i| 0x7f01_0000 + i).chain([0]).collect();
    let table = parse(references(&longer));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ReferenceChainLong {
            resource: 0x7f01_0000
        }]
    );
    // 21 lookups end on a value.
    let fits: Vec<u32> = (1..=20).map(|i| 0x7f01_0000 + i).chain([0]).collect();
    let table = parse(references(&fits));
    assert_eq!(codes(&table), Vec::<&str>::new());
    assert_eq!(
        table.resolve(reference(0x7f01_0000), Lookup::REFERENCE).end,
        End::Reference
    );
}

#[test]
fn reports_references_to_missing_resources() {
    let table = parse(references(&[0x7f01_0009, 0x7f05_0000, 0x0101_0000]));
    assert_eq!(
        kinds(&table),
        [
            &AnomalyKind::ReferenceMissing {
                resource: 0x7f01_0000,
                target: 0x7f01_0009,
                missing: Missing::Entry
            },
            &AnomalyKind::ReferenceMissing {
                resource: 0x7f01_0001,
                target: 0x7f05_0000,
                missing: Missing::Type
            }
        ]
    );
}

#[test]
fn stops_following_chains_at_the_budget() {
    let table = parse_with(
        references(&[0x7f01_0001, 0x7f01_0002, 0x7f01_0003, 0]),
        TableLimits {
            max_chain_visits: 4,
            ..TableLimits::default()
        },
    );
    // The limit measures the work of the reader: no anomaly, but the reader
    // says what it left undone.
    assert_eq!(codes(&table), Vec::<&str>::new());
    assert!(table.exhausted().chains.is_some_and(|visits| visits >= 4));
    assert!(table.exhausted().any());
    let table = parse(references(&[0x7f01_0001, 0x7f01_0002, 0x7f01_0003, 0]));
    assert_eq!(table.exhausted(), Exhausted::default());
}

#[test]
fn reports_type_specifications_with_many_types() {
    let types = |count: u16| -> Vec<u8> {
        let mut children = vec![spec_chunk(1, &[0])];
        for density in 1..=count {
            children.push(type_chunk(
                1,
                0,
                Config::density(density),
                &[Some(value_entry(0, 0x10, u32::from(density)))],
            ));
        }
        table_with(&children)
    };
    let many = u16::try_from(MANY_TYPES.checked_add(1).unwrap()).unwrap();
    let table = parse(types(many));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::TypeSpecManyTypes {
            id: 1,
            types: MANY_TYPES.checked_add(1).unwrap()
        }]
    );
    let table = parse(types(u16::try_from(MANY_TYPES).unwrap()));
    assert_eq!(codes(&table), Vec::<&str>::new());
}

#[test]
fn reports_tables_of_many_versions() {
    let versions = |count: u16| -> Vec<u8> {
        let mut children = vec![spec_chunk(1, &[0])];
        for minor in 1..=count {
            let mut config = Config::sdk(30);
            config.minor = minor;
            children.push(type_chunk(
                1,
                0,
                config,
                &[Some(value_entry(0, 0x10, u32::from(minor)))],
            ));
        }
        // Versions past the reference select nothing, and do not count.
        for sdk in 38..=200 {
            children.push(type_chunk(
                1,
                0,
                Config::sdk(sdk),
                &[Some(value_entry(0, 0x10, u32::from(sdk)))],
            ));
        }
        table_with(&children)
    };
    let many = u16::try_from(MAX_VERSIONS.checked_add(1).unwrap()).unwrap();
    let table = parse(versions(many));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::ManyVersions {
            versions: u64::from(many)
        }]
    );
    assert!(table.versions(1, MAX_VERSIONS).is_none());
    let table = parse(versions(u16::try_from(MAX_VERSIONS).unwrap()));
    assert_eq!(codes(&table), Vec::<&str>::new());
    let resolved = table.versions(1, MAX_VERSIONS).unwrap();
    assert_eq!(resolved.len(), MAX_VERSIONS.checked_add(2).unwrap());
    assert!(
        resolved
            .iter()
            .all(|version| *version <= Version::REFERENCE)
    );
}

// Lists.

#[test]
fn refuses_invalid_lists() {
    let check = |child: Vec<u8>, problem: ListProblem| {
        let table = parse(table_with(&[child]));
        assert!(
            table.anomalies().iter().any(
                |a| matches!(a.kind, AnomalyKind::ListInvalid { problem: p, .. } if p == problem)
            ),
            "{problem:?}: {:?}",
            codes(&table)
        );
        assert!(!table.android_accepts());
    };
    let mut libraries = library_chunk(&[(2, "a")]);
    put32(&mut libraries, 8, 2);
    check(libraries, ListProblem::TooManyEntries);
    check(library_chunk(&[(255, "a")]), ListProblem::PackageIdTooLarge);
    check(
        [
            overlayable_chunk("Theme", "a", &[]),
            overlayable_chunk("Theme", "b", &[]),
        ]
        .concat(),
        ListProblem::DuplicateName,
    );
    let mut policy = overlayable_chunk("Theme", "a", &[R_APP_NAME]);
    put32(&mut policy, 1032 + 12, 9);
    check(policy, ListProblem::TooManyEntries);

    let framework = |aliases: Vec<u8>| {
        parse(table_chunk(
            1,
            &[
                pool_utf8(&["a"]),
                package_chunk(1, "android", &["attr"], &["a"], &[aliases]),
            ],
        ))
    };
    let mut overrun = alias_chunk(&[(0x01ff_0000, 1)]);
    put32(&mut overrun, 8, 3);
    let table = framework(overrun);
    let anomaly = table
        .anomalies()
        .iter()
        .find(|a| {
            a.kind
                == AnomalyKind::StagedAliasOverrun {
                    declared: 3,
                    room: 1,
                }
        })
        .unwrap();
    assert_eq!(anomaly.known_vulnerabilities(), ["CVE-2021-39664"]);
    assert!(!table.android_accepts());
    let table = framework(alias_chunk(&[(0x01ff_0000, 1), (0x01ff_0001, 1)]));
    assert!(has(
        &table,
        &AnomalyKind::ListInvalid {
            chunk_type: RES_STAGED_ALIAS,
            problem: ListProblem::RepeatedFinalized
        }
    ));
    let table = framework(alias_chunk(&[(0x01ff_0000, 1), (0x01ff_0000, 2)]));
    assert!(has(
        &table,
        &AnomalyKind::ListInvalid {
            chunk_type: RES_STAGED_ALIAS,
            problem: ListProblem::RepeatedStaged
        }
    ));
}

#[test]
fn ignores_staged_aliases_outside_the_framework() {
    let table = parse(table_with(&[alias_chunk(&[(0x7fff_0000, 0x7f01_0000)])]));
    assert_eq!(kinds(&table), [&AnomalyKind::StagedAliasIgnored]);
}

// Strings.

fn table_with_strings(entries: Vec<Vec<u8>>, utf8: bool) -> Vec<u8> {
    let count = u32::try_from(entries.len()).unwrap();
    let values: Vec<Option<Vec<u8>>> = (0..count)
        .map(|i| Some(value_entry(0, TYPE_STRING, i)))
        .collect();
    table_chunk(
        1,
        &[
            pool_from_entries(&entries, utf8),
            app_package(&[
                spec_chunk(1, &vec![0; entries.len()]),
                type_chunk(1, 0, Config::new(), &values),
            ]),
        ],
    )
}

#[test]
fn reports_strings_that_android_cannot_read() {
    let table = parse(one_type(&[Some(value_entry(0, TYPE_STRING, 99))], &[0]));
    assert!(codes(&table).contains(&"arsc.string.unreadable"));
    assert_eq!(table.string(99), None);
    assert!(table.string_problem(99).is_some());
}

#[test]
fn reports_badly_encoded_strings() {
    let table = parse(table_with_strings(
        vec![
            utf8_entry(b"res/xml/a.xml\0hidden", 20),
            utf8_entry(&[b'm', 0xc3, b'a', b'n'], 3),
            utf8_entry(b"manifest", 3),
        ],
        true,
    ));
    assert_eq!(
        kinds(&table),
        [
            &AnomalyKind::StringEmbeddedNul {
                index: 0,
                read: 13,
                declared: 20
            },
            &AnomalyKind::StringInvalidUtf8 { index: 1 },
            &AnomalyKind::StringUtf16LengthMismatch {
                index: 2,
                declared: 3,
                actual: 8
            },
        ]
    );
    assert_eq!(table.string(0), Some("res/xml/a.xml"));

    let mut data = vec![0u8; 2];
    data.extend_from_slice(&utf16_entry("odd"));
    let table = parse(table_chunk(
        1,
        &[
            pool_raw(&[3], &data, false),
            app_package(&[
                spec_chunk(1, &[0]),
                type_chunk(1, 0, Config::new(), &[Some(value_entry(0, TYPE_STRING, 0))]),
            ]),
        ],
    ));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::StringOddOffset {
            index: 0,
            offset: 3
        }]
    );
}

#[test]
fn reads_surrogate_pairs_of_three_bytes_like_android() {
    // U+1F4C6 as aapt2 writes it, then a surrogate outside a pair: the same
    // reader as for binary XML, with the same anomaly.
    let pair = [0xed, 0xa0, 0xbd, 0xed, 0xb3, 0x86];
    let table = parse(table_with_strings(
        vec![utf8_entry(&pair, 2), utf8_entry(pair.get(3..).unwrap(), 1)],
        true,
    ));
    assert_eq!(
        kinds(&table),
        [&AnomalyKind::StringInvalidUtf8 { index: 1 }]
    );
    assert_eq!(table.string(0), Some("\u{1f4c6}"));
    assert_eq!(table.string(1), Some("\u{fffd}"));
}

#[test]
fn reports_long_and_extended_strings() {
    let text = vec![b'x'; 0x8000 + 2];
    let mut entry = vec![0x80, 0x02, 0x80, 0x02];
    entry.extend_from_slice(&text);
    entry.push(0);
    let table = parse(table_with_strings(vec![entry], true));
    assert!(has(
        &table,
        &AnomalyKind::StringLengthExtended {
            index: 0,
            declared: 2,
            actual: 0x8002
        }
    ));
    assert!(has(
        &table,
        &AnomalyKind::LongString {
            index: 0,
            len: 0x8002
        }
    ));
}

#[test]
fn stops_decoding_strings_at_the_budget() {
    let table = parse_with(
        standard_table(),
        TableLimits {
            max_string_units: 10,
            ..TableLimits::default()
        },
    );
    // The limit measures the work of the reader: no anomaly, but the reader
    // says what it left undone.
    assert_eq!(codes(&table), Vec::<&str>::new());
    assert_eq!(table.exhausted().strings, Some((G_NSC_PATH, 3)));
    assert_eq!(table.string(G_APP_NAME), Some("Example"));
    assert!(table.string_skipped(G_NSC_PATH));
}

/// Strings that each declare 256 bytes after a zero byte, laid out 6 bytes
/// apart when `overlap`, or each in its own bytes otherwise.
fn strings_declaring_256_bytes(count: usize, overlap: bool) -> Vec<u8> {
    let declared: usize = 0x100;
    let header = [0x81, 0x00, 0x81, 0x00, 0, 0];
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for _ in 0..count {
        offsets.push(u32::try_from(data.len()).unwrap());
        data.extend_from_slice(&header);
        if !overlap {
            data.resize(data.len().checked_add(declared).unwrap(), 0);
        }
    }
    data.resize(
        data.len()
            .checked_add(declared)
            .unwrap()
            .checked_add(8)
            .unwrap(),
        0,
    );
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

#[test]
fn reports_strings_that_overlap() {
    let table = parse(strings_declaring_256_bytes(10, true));
    let overlap: Vec<&AnomalyKind> = kinds(&table)
        .into_iter()
        .filter(|kind| matches!(kind, AnomalyKind::StringsOverlap { .. }))
        .collect();
    // 10 strings 6 bytes apart: 60 bytes of headers and 264 more, while each
    // string reads 256 bytes.
    assert_eq!(
        overlap,
        [&AnomalyKind::StringsOverlap {
            first: 1,
            chars: 324
        }]
    );
    let (first, skipped) = table.exhausted().strings.unwrap();
    assert_eq!((first, skipped), (1, 9));
    // The same strings, each in its own bytes: no overlap, nothing left
    // undone, whatever the order.
    let table = parse(strings_declaring_256_bytes(10, false));
    assert!(!codes(&table).contains(&"arsc.string_pool.strings_overlap"));
    assert_eq!(table.exhausted(), Exhausted::default());
}
