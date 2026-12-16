// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The starting corpus of the fuzzing target: small tables that reach every
//! chunk the reader knows, every kind of entry, and the constructions that
//! the research on the reader of Android identified as hostile.

#![cfg(test)]

use super::*;

/// The largest seed, well under the `max_len` of the fuzzing workflow.
pub const MAX_SEED_LEN: usize = 8192;

/// Every seed, by file name.
pub fn all() -> Vec<(&'static str, Vec<u8>)> {
    let mut seeds = vec![
        ("standard.arsc", standard_table()),
        (
            "utf16_pool.arsc",
            table_chunk(
                1,
                &[
                    pool_utf16(&standard_global_strings()),
                    app_package(&standard_package_children()),
                ],
            ),
        ),
        (
            "sparse.arsc",
            table_with(&[
                spec_chunk(1, &[0, 0, 0]),
                type_chunk(
                    1,
                    FLAG_SPARSE,
                    Config::new(),
                    &[
                        Some(value_entry(0, TYPE_STRING, G_APP_NAME)),
                        None,
                        Some(value_entry(1, TYPE_REFERENCE, R_APP_NAME)),
                    ],
                ),
            ]),
        ),
        (
            "offset16.arsc",
            table_with(&[
                spec_chunk(1, &[0, 0]),
                type_chunk(
                    1,
                    FLAG_OFFSET16,
                    Config::new(),
                    &[None, Some(value_entry(0, TYPE_STRING, G_APP_NAME))],
                ),
            ]),
        ),
        (
            "compact.arsc",
            one_type(&[Some(compact_entry(0, TYPE_STRING, G_APP_NAME))], &[0]),
        ),
        (
            "flagged.arsc",
            table_chunk(
                1,
                &[
                    pool_utf8(&["Example", "com.example.flags.new_ui", "Flagged"]),
                    flag_list(&[1]),
                    app_package(&[
                        spec_chunk(1, &[0]),
                        type_chunk(1, 0, Config::new(), &[Some(value_entry(0, TYPE_STRING, 0))]),
                        flagged_chunk(
                            1,
                            false,
                            &[type_chunk(
                                1,
                                0,
                                Config::new(),
                                &[Some(value_entry(0, TYPE_STRING, 2))],
                            )],
                        ),
                    ]),
                ],
            ),
        ),
        (
            "library.arsc",
            table_with(&[
                library_chunk(&[(0x02, "com.example.lib")]),
                spec_chunk(1, &[0]),
                type_chunk(
                    1,
                    0,
                    Config::new(),
                    &[Some(value_entry(0, TYPE_DYNAMIC_REFERENCE, 0x0201_0000))],
                ),
            ]),
        ),
        (
            "overlayable.arsc",
            table_with(&[
                overlayable_chunk("Theme", "overlay://theme", &[R_APP_NAME]),
                spec_chunk(1, &[0]),
                type_chunk(
                    1,
                    0,
                    Config::new(),
                    &[Some(value_entry(0, TYPE_STRING, G_APP_NAME))],
                ),
            ]),
        ),
        (
            "framework_aliases.arsc",
            table_chunk(
                1,
                &[
                    pool_utf8(&["android"]),
                    package_chunk(
                        1,
                        "android",
                        &["attr"],
                        &["label"],
                        &[
                            alias_chunk(&[(0x01ff_0000, 0x0101_0001)]),
                            spec_chunk(1, &[0, 0]),
                            type_chunk(
                                1,
                                0,
                                Config::new(),
                                &[
                                    Some(value_entry(0, TYPE_INT_DEC, 1)),
                                    Some(value_entry(0, TYPE_INT_DEC, 2)),
                                ],
                            ),
                        ],
                    ),
                ],
            ),
        ),
        (
            "densities.arsc",
            table_with(&[
                spec_chunk(1, &[0x0100]),
                type_chunk(
                    1,
                    0,
                    Config::density(120),
                    &[Some(value_entry(0, TYPE_INT_DEC, 1))],
                ),
                type_chunk(
                    1,
                    0,
                    Config::density(480),
                    &[Some(value_entry(0, TYPE_INT_DEC, 2))],
                ),
                type_chunk(
                    1,
                    0,
                    Config::density(0xfffe),
                    &[Some(value_entry(0, TYPE_INT_DEC, 3))],
                ),
            ]),
        ),
    ];
    seeds.extend(hostile());
    seeds
}

/// Hostile constructions, each a seed of its own.
fn hostile() -> Vec<(&'static str, Vec<u8>)> {
    let cycle = table_with(&[
        spec_chunk(1, &[0, 0]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[
                Some(value_entry(0, TYPE_REFERENCE, 0x7f01_0001)),
                Some(value_entry(1, TYPE_REFERENCE, 0x7f01_0000)),
            ],
        ),
    ]);
    let parents = table_with(&[
        spec_chunk(3, &[0, 0]),
        type_chunk(
            3,
            0,
            Config::new(),
            &[
                Some(map_entry(0, 0x7f03_0001, &[])),
                Some(map_entry(1, 0x7f03_0000, &[])),
            ],
        ),
    ]);
    let mut overread = value_entry(0, TYPE_STRING, G_APP_NAME);
    put16(&mut overread, 0, 16);
    let mut sparse_offset16 = table_with(&[
        spec_chunk(1, &[0]),
        type_chunk(
            1,
            FLAG_SPARSE,
            Config::new(),
            &[Some(value_entry(0, TYPE_STRING, G_APP_NAME))],
        ),
    ]);
    // The type ends the table: 84 bytes of header, 4 of offsets, 16 of entry.
    let type_at = sparse_offset16.len().checked_sub(104).unwrap();
    sparse_offset16[type_at..][9] = FLAG_SPARSE | FLAG_OFFSET16;
    let mut complex_small = value_entry(0, TYPE_INT_DEC, 1);
    put16(&mut complex_small, 2, ENTRY_COMPLEX);
    let flagged_map: Vec<(u32, u8, u32, u16)> = (0..6)
        .map(|i| (0x0101_0000 | i, TYPE_INT_DEC, i, 0xffff))
        .collect();
    let flagged_map = flagged_map_entry(&flagged_map, 7);
    let mut compact_complex = compact_entry(0, TYPE_STRING, G_APP_NAME);
    put16(
        &mut compact_complex,
        2,
        ENTRY_COMPACT | ENTRY_COMPLEX | (u16::from(TYPE_STRING) << 8),
    );
    // Types of 28 bytes of configuration, as many versions as DROID resolves
    // for, and one more.
    let mut versions = vec![spec_chunk(1, &[])];
    for minor in 1..=65u16 {
        let mut config = Config::sdk(30);
        config.minor = minor;
        config.size = 28;
        let bytes = config.bytes();
        versions.push(type_with_config(1, 0, &bytes[..28], &[]));
    }
    // Strings that each declare 64 bytes after a zero byte, 6 bytes apart.
    let mut overlapping = Vec::new();
    for _ in 0..8 {
        overlapping.extend_from_slice(&[0x80, 0x40, 0x80, 0x40, 0, 0]);
    }
    overlapping.resize(overlapping.len().checked_add(72).unwrap(), 0);
    let offsets: Vec<u32> = (0..8u32).map(|i| i.checked_mul(6).unwrap()).collect();
    let values: Vec<Option<Vec<u8>>> = (0..8u32)
        .map(|i| Some(value_entry(0, TYPE_STRING, i)))
        .collect();
    vec![
        ("many_versions.arsc", table_with(&versions)),
        (
            "overlapping_strings.arsc",
            table_chunk(
                1,
                &[
                    pool_raw(&offsets, &overlapping, true),
                    app_package(&[
                        spec_chunk(1, &[0; 8]),
                        type_chunk(1, 0, Config::new(), &values),
                    ]),
                ],
            ),
        ),
        ("reference_cycle.arsc", cycle),
        ("parent_cycle.arsc", parents),
        ("value_overread.arsc", one_type(&[Some(overread)], &[0])),
        (
            "complex_too_small.arsc",
            one_type(&[Some(complex_small)], &[0]),
        ),
        (
            "value_checked_as_map.arsc",
            one_type(
                &[Some(large_entry(16, u32::MAX, &res_value(TYPE_INT_DEC, 1)))],
                &[0],
            ),
        ),
        ("flagged_map.arsc", one_type(&[Some(flagged_map)], &[0])),
        (
            "shared_libraries.arsc",
            table_chunk(
                3,
                &[
                    pool_utf8(&standard_global_strings()),
                    package_chunk(0x02, "com.example.other", &["string"], &["a"], &[]),
                    library_package("lib0"),
                    library_package("lib1"),
                ],
            ),
        ),
        (
            "by_name_map.arsc",
            table_chunk(
                1,
                &[
                    pool_utf8(&standard_global_strings()),
                    package_chunk(
                        u32::from(APP),
                        PACKAGE_NAME,
                        &["string"],
                        &["a", "com.example.lib", "lib:string/name"],
                        &[by_name_map(1, &[(0x0201_0000, 2), (0x0201_0001, 2)])],
                    ),
                ],
            ),
        ),
        ("sparse_offset16.arsc", sparse_offset16),
        (
            "compact_complex.arsc",
            one_type(&[Some(compact_complex)], &[0]),
        ),
        (
            "overrunning_styles.arsc",
            table_chunk(1, &[overrunning_style_pool(true), app_package(&[])]),
        ),
        (
            "package_id_too_large.arsc",
            table_chunk(
                1,
                &[
                    pool_utf8(&["Example"]),
                    package_chunk(0x17f, PACKAGE_NAME, &["string"], &["a"], &[]),
                ],
            ),
        ),
    ]
}
