// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Starting corpus of the binary XML fuzzing target: documents built by the
//! test support, normal ones and the hostile constructions of the tests.

#![cfg(test)]

use super::*;

/// The largest seed, in bytes.
pub const MAX_SEED_LEN: usize = 64 * 1024;

fn with(chunks: Vec<Vec<u8>>, index: usize, chunk: Vec<u8>) -> Vec<u8> {
    let mut chunks = chunks;
    chunks[index] = chunk;
    document(&chunks)
}

pub fn all() -> Vec<(&'static str, Vec<u8>)> {
    let standard = standard_chunks();
    let mut utf16 = standard.clone();
    utf16[0] = pool_utf16(&standard_strings());

    let mut header12 = Vec::new();
    header12.extend_from_slice(&chunk(0x0003, &[0; 4], &standard.concat()));

    let mut trailing = standard_manifest();
    trailing.extend_from_slice(&[0x41; 16]);

    let mut unknown = standard.clone();
    unknown.insert(0, chunk(0x0203, &[], &[0; 4]));
    unknown.insert(4, chunk(0x0150, &[0; 8], &[0; 8]));

    let mut two_pools = standard.clone();
    two_pools.insert(0, pool_utf8(&standard_strings()));
    let mut late_pool = standard.clone();
    late_pool.insert(4, pool_utf8(&standard_strings()));

    let mut big_node_header = standard[3][..16].to_vec();
    big_node_header.extend_from_slice(&[0; 8]);
    big_node_header.extend_from_slice(&standard[3][16..]);
    set_header_size(&mut big_node_header, 24);
    let size = u32::try_from(big_node_header.len()).unwrap();
    set_size(&mut big_node_header, size);

    let layout = start_element_layout(
        NONE,
        S_MANIFEST,
        &[
            Attr::int(S_NS, S_VERSION_CODE, 1),
            Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME),
        ],
        2,
        &[0; 8],
        4,
    );

    let mut decoy = standard_strings();
    decoy[S_NAME as usize] = "decoy".to_string();
    let unsorted = [
        Attr::int(S_NS, S_VERSION_CODE, 1),
        Attr::string(S_NS, S_NAME, S_PACKAGE_NAME),
        Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME),
        Attr::string(NONE, S_PACKAGE, S_APP_CLASS),
    ];

    let mut long = standard_strings();
    long[S_NS as usize] = "x".repeat(40_000);

    let mut unbalanced = standard.clone();
    unbalanced[5] = end_element(NONE, S_PACKAGE, 3);
    unbalanced.insert(7, start_element(NONE, S_APPLICATION, &[], 9));

    let style_doc = |before| {
        document(&[
            overrunning_style_pool(before),
            start_element(NONE, 0, &[], 1),
            end_element(NONE, 0, 1),
        ])
    };

    vec![
        ("standard-utf8.axml", standard_manifest()),
        ("standard-utf16.axml", document(&utf16)),
        ("header-12.axml", header12),
        ("trailing-data.axml", trailing),
        ("unknown-chunks.axml", document(&unknown)),
        ("two-pools.axml", document(&two_pools)),
        ("pool-after-node.axml", document(&late_pool)),
        (
            "node-header-24.axml",
            with(standard.clone(), 3, big_node_header),
        ),
        ("attribute-layout.axml", with(standard.clone(), 3, layout)),
        ("name-mismatch.axml", manifest_with(&decoy, &unsorted)),
        ("long-namespace.axml", manifest_with(&long, &[])),
        ("unbalanced.axml", document(&unbalanced)),
        ("style-overrun.axml", style_doc(false)),
        ("style-overrun-unchecked.axml", style_doc(true)),
        (
            "embedded-nul.axml",
            document(&[
                pool_from_entries(&[utf8_entry(b"manifest\0x", 10)], true),
                start_element(NONE, 0, &[], 1),
                cdata(0, 1),
                end_element(NONE, 0, 1),
            ]),
        ),
    ]
}
