// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Binary XML reader, on documents built byte by byte, including the hostile
//! constructions found while studying how Android reads them.

#![cfg(test)]

mod support;

use droid_axml::xml::{
    AnomalyKind, Child, ChunkProblem, Component, Ignored, Impact, NodeKind, PoolProblem, RETIRED,
    StringProblem, Unbalanced, XmlDocument, XmlError, XmlLimitKind, XmlLimits,
};
use support::*;

/// Parses a document, and checks that every anomaly names a component that
/// the scope of its kind allows, so that every test also checks the emission
/// sites it reaches: together, the tests of this file report every kind.
fn parse(data: &[u8]) -> XmlDocument {
    let doc = XmlDocument::parse(data, XmlLimits::default()).unwrap();
    for anomaly in doc.anomalies() {
        assert!(
            anomaly.kind.scope().allows(anomaly.component),
            "{anomaly} names a component outside the scope of its kind"
        );
    }
    doc
}

fn kinds(doc: &XmlDocument) -> Vec<&AnomalyKind> {
    doc.anomalies().iter().map(|a| &a.kind).collect()
}

fn has(doc: &XmlDocument, predicate: impl Fn(&AnomalyKind) -> bool) -> bool {
    doc.anomalies().iter().any(|a| predicate(&a.kind))
}

fn root_name(doc: &XmlDocument) -> Option<&str> {
    doc.string_ref(doc.root()?.name)
}

fn assert_standard_tree(doc: &XmlDocument) {
    let root = doc.root().unwrap();
    assert_eq!(doc.string_ref(root.name), Some("manifest"));
    assert_eq!(root.attributes.len(), 2);
    let version = &root.attributes[0];
    assert_eq!(doc.string_ref(version.namespace), Some(ANDROID_NS));
    assert_eq!(doc.string_ref(version.name), Some("versionCode"));
    assert_eq!(version.resource_id, ID_VERSION_CODE);
    assert_eq!(version.value.data, 1);
    assert!(version.found_by_id && version.found_by_name);
    let package = &root.attributes[1];
    assert_eq!(package.resource_id, 0);
    assert_eq!(doc.string_ref(package.raw_value), Some("com.example.app"));
    let [Child::Element(app)] = root.children[..] else {
        panic!("unexpected children {:?}", root.children);
    };
    let app = doc.element(app).unwrap();
    assert_eq!(doc.string_ref(app.name), Some("application"));
    assert_eq!(app.attributes[0].resource_id, ID_NAME);
    assert_eq!(
        doc.string_ref(app.attributes[0].raw_value),
        Some("com.example.app.App")
    );
}

#[test]
fn reads_a_standard_manifest_without_anomaly() {
    let doc = parse(&standard_manifest());
    assert!(doc.anomalies().is_empty(), "{:?}", kinds(&doc));
    assert!(doc.android_accepts());
    assert_standard_tree(&doc);
    assert_eq!(doc.roots().len(), 1);
    assert_eq!(doc.nodes().len(), 6);
    assert!(doc.layout().utf8);
    assert_eq!(doc.layout().string_count, 9);
    assert_eq!(doc.resource_map(), [ID_VERSION_CODE, ID_NAME]);
}

#[test]
fn reads_utf16_string_pools() {
    let mut chunks = standard_chunks();
    chunks[0] = pool_utf16(&standard_strings());
    let doc = parse(&document(&chunks));
    assert!(doc.anomalies().is_empty(), "{:?}", kinds(&doc));
    assert!(!doc.layout().utf8);
    assert_standard_tree(&doc);
}

#[test]
fn rejects_inputs_shorter_than_a_header() {
    let error = XmlDocument::parse(&[3, 0, 8, 0], XmlLimits::default()).unwrap_err();
    assert_eq!(error, XmlError::TooShort { len: 4 });
    assert_eq!(error.code(), "axml.error.too_short");
}

#[test]
fn reports_a_wrong_document_type() {
    let mut data = standard_manifest();
    data[0] = 0x02;
    let doc = parse(&data);
    assert!(has(&doc, |k| *k == AnomalyKind::HeaderType { chunk_type: 2 }));
    assert!(!doc.android_accepts());
    assert_standard_tree(&doc);
}

#[test]
fn follows_a_larger_document_header() {
    let body: Vec<u8> = standard_chunks().concat();
    let data = chunk(0x0003, &[0xaa; 4], &body);
    let doc = parse(&data);
    assert_eq!(kinds(&doc), [&AnomalyKind::HeaderSize { header_size: 12 }]);
    assert_eq!(doc.anomalies()[0].impact(), Impact::Divergence);
    assert!(doc.android_accepts());
    assert_standard_tree(&doc);
}

#[test]
fn ignores_data_after_the_declared_end() {
    let mut data = standard_manifest();
    let end = u64::try_from(data.len()).unwrap();
    data.extend_from_slice(b"overlay that Android never reads");
    let doc = parse(&data);
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::TrailingData {
            offset: end,
            len: 32
        }]
    );
    assert!(doc.android_accepts());
    assert_standard_tree(&doc);
}

#[test]
fn reports_a_document_larger_than_its_input() {
    let mut data = standard_manifest();
    let len = u32::try_from(data.len()).unwrap();
    set_size(&mut data, len + 64);
    let doc = parse(&data);
    assert!(has(&doc, |k| matches!(
        k,
        AnomalyKind::HeaderSizeInvalid { size, .. } if *size == len + 64
    )));
    assert!(!doc.android_accepts());
    assert_standard_tree(&doc);
}

#[test]
fn skips_unknown_chunks() {
    let mut chunks = standard_chunks();
    chunks.insert(0, chunk(0x0203, &[], &[1, 2, 3, 4]));
    chunks.insert(4, chunk(0x0150, &[0; 8], &[0; 8]));
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [
            &AnomalyKind::UnknownChunk {
                chunk_type: 0x0203,
                size: 12
            },
            &AnomalyKind::UnknownChunk {
                chunk_type: 0x0150,
                size: 24
            }
        ]
    );
    assert!(doc.android_accepts());
    assert_standard_tree(&doc);
}

#[test]
fn uses_the_last_string_pool_before_the_first_node() {
    let mut decoy = standard_strings();
    decoy[S_MANIFEST as usize] = "decoy".to_string();
    let mut chunks = standard_chunks();
    chunks.insert(0, pool_utf8(&decoy));
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::StringPoolIgnored {
            reason: Ignored::Replaced
        }]
    );
    assert_eq!(doc.anomalies()[0].offset, Some(8));
    assert_eq!(root_name(&doc), Some("manifest"));
}

#[test]
fn ignores_string_pools_after_the_first_node() {
    let mut decoy = standard_strings();
    decoy[S_APPLICATION as usize] = "decoy".to_string();
    let mut chunks = standard_chunks();
    chunks.insert(4, pool_utf8(&decoy));
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::StringPoolIgnored {
            reason: Ignored::AfterFirstNode
        }]
    );
    assert_standard_tree(&doc);
}

#[test]
fn requires_a_string_pool() {
    let mut chunks = standard_chunks();
    chunks.remove(0);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k == AnomalyKind::StringPoolMissing));
    assert!(!doc.android_accepts());
    assert_eq!(doc.string_problem(S_MANIFEST), Some(StringProblem::NoPool));
    assert_eq!(doc.elements().len(), 2);
}

#[test]
fn uses_the_last_resource_map() {
    let mut chunks = standard_chunks();
    chunks.insert(1, resource_map(&[ID_LABEL, ID_LABEL]));
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::ResourceMapIgnored {
            reason: Ignored::Replaced
        }]
    );
    assert_standard_tree(&doc);
}

#[test]
fn reports_a_missing_root_node() {
    let doc = parse(&document(&[
        pool_utf8(&standard_strings()),
        resource_map(&standard_resource_map()),
    ]));
    assert!(has(&doc, |k| matches!(k, AnomalyKind::RootMissing { .. })));
    assert!(!doc.android_accepts());
    assert!(doc.root().is_none());
}

#[test]
fn reports_invalid_chunks() {
    let mut chunks = standard_chunks();
    let mut unaligned = chunk(0x0203, &[], &[0; 6]);
    unaligned.truncate(14);
    chunks.insert(0, unaligned);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::ChunkInvalid {
            chunk_type: 0x0203,
            problem: ChunkProblem::Unaligned
        }));
    assert!(!doc.android_accepts());

    let mut chunks = standard_chunks();
    set_header_size(&mut chunks[3], 12);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::ChunkInvalid {
            chunk_type: 0x0102,
            problem: ChunkProblem::HeaderTooSmall
        }));
    assert!(!doc.android_accepts());
}

#[test]
fn stops_at_a_node_past_the_end() {
    let mut chunks = standard_chunks();
    let last = chunks.len() - 1;
    set_size(&mut chunks[last], 4096);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::ChunkInvalid {
            chunk_type: 0x0101,
            problem: ChunkProblem::PastEnd
        }));
    assert_standard_tree(&doc);
}

#[test]
fn follows_larger_node_headers() {
    let mut chunks = standard_chunks();
    let element = &chunks[3];
    let mut padded = element[..16].to_vec();
    padded.extend_from_slice(&[0xee; 8]);
    padded.extend_from_slice(&element[16..]);
    set_header_size(&mut padded, 24);
    let size = u32::try_from(padded.len()).unwrap();
    set_size(&mut padded, size);
    chunks[3] = padded;
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::NodeHeaderSize { header_size: 24 }]
    );
    assert_standard_tree(&doc);
}

#[test]
fn follows_the_attribute_layout_of_an_element() {
    let mut chunks = standard_chunks();
    chunks[3] = start_element_layout(
        NONE,
        S_MANIFEST,
        &[
            Attr::int(S_NS, S_VERSION_CODE, 1),
            Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME),
        ],
        2,
        &[0xdd; 8],
        4,
    );
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::AttributeLayout {
            attribute_start: 28,
            attribute_size: 24
        }]
    );
    assert!(doc.android_accepts());
    assert_standard_tree(&doc);
}

/// An element whose attributes are declared 16 bytes long: Android reads 20
/// bytes for each, at a stride of 16.
fn short_attributes(extra: usize) -> Vec<u8> {
    let attrs = [
        Attr::int(S_NS, S_VERSION_CODE, 1),
        Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME),
    ];
    let mut ext = Vec::new();
    ext.extend_from_slice(&NONE.to_le_bytes());
    ext.extend_from_slice(&S_MANIFEST.to_le_bytes());
    ext.extend_from_slice(&20u16.to_le_bytes());
    ext.extend_from_slice(&16u16.to_le_bytes());
    ext.extend_from_slice(&2u16.to_le_bytes());
    ext.extend_from_slice(&[0; 6]);
    ext.extend_from_slice(&attrs[0].bytes()[..16]);
    ext.extend_from_slice(&attrs[1].bytes());
    ext.truncate(20 + 32);
    ext.extend(std::iter::repeat_n(0u8, extra));
    let mut header = Vec::new();
    header.extend_from_slice(&2u32.to_le_bytes());
    header.extend_from_slice(&NONE.to_le_bytes());
    chunk(0x0102, &header, &ext)
}

#[test]
fn links_short_attributes_that_overread_to_cve_2026_0076() {
    let mut chunks = standard_chunks();
    chunks[3] = short_attributes(0);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::AttributeSizeSmall { attribute_size: 16 }));
    let overread = doc
        .anomalies()
        .iter()
        .find(|a| matches!(a.kind, AnomalyKind::AttributeOverread { .. }))
        .unwrap();
    assert_eq!(
        overread.kind,
        AnomalyKind::AttributeOverread { overread: 4 }
    );
    assert_eq!(overread.known_vulnerabilities(), ["CVE-2026-0076"]);
    assert_eq!(overread.impact(), Impact::InputRejected);
    assert_eq!(overread.element, Some(0));
    assert!(!doc.android_accepts());
}

#[test]
fn short_attributes_within_their_node_are_not_linked() {
    let mut chunks = standard_chunks();
    chunks[3] = short_attributes(4);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::AttributeSizeSmall { attribute_size: 16 }));
    assert!(!has(&doc, |k| matches!(
        k,
        AnomalyKind::AttributeOverread { .. }
    )));
    assert!(
        doc.anomalies()
            .iter()
            .all(|a| a.known_vulnerabilities().is_empty())
    );
}

#[test]
fn reports_a_feature_flag_without_layout_anomaly() {
    let mut gap = vec![1u8, 1, 0, 0];
    gap.extend_from_slice(&S_PACKAGE_NAME.to_le_bytes());
    let mut chunks = standard_chunks();
    chunks[4] = start_element_layout(
        NONE,
        S_APPLICATION,
        &[Attr::string(S_NS, S_NAME, S_APP_CLASS)],
        3,
        &gap,
        0,
    );
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::FeatureFlag {
            name: Some(S_PACKAGE_NAME),
            negated: true
        }]
    );
    assert_eq!(doc.anomalies()[0].impact(), Impact::Informational);
    assert_standard_tree(&doc);
}

#[test]
fn identifies_attributes_by_resource_identifier() {
    let mut strings = standard_strings();
    strings[S_NAME as usize] = "decoy".to_string();
    let doc = parse(&manifest_with(
        &strings,
        &[Attr::string(S_NS, S_NAME, S_PACKAGE_NAME)],
    ));
    let anomaly = &doc.anomalies()[0];
    assert_eq!(
        anomaly.kind,
        AnomalyKind::AttributeNameMismatch {
            resource_id: ID_NAME,
            expected: "name"
        }
    );
    assert_eq!(anomaly.component, Some(Component::AttributesById));
    assert_eq!(anomaly.impact(), Impact::Divergence);
    assert_eq!((anomaly.element, anomaly.attribute), (Some(0), Some(0)));
    assert_eq!(doc.anomalies().len(), 1);
    assert!(doc.root().unwrap().attributes[0].found_by_id);
}

#[test]
fn reports_framework_attributes_outside_the_android_namespace() {
    let doc = parse(&manifest_with(
        &standard_strings(),
        &[Attr::string(NONE, S_NAME, S_PACKAGE_NAME)],
    ));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::AttributeNamespaceMismatch {
            resource_id: ID_NAME
        }]
    );
}

#[test]
fn reports_android_names_without_their_identifier() {
    let mut strings = standard_strings();
    strings.push("label".to_string());
    let label = u32::try_from(strings.len() - 1).unwrap();
    let doc = parse(&manifest_with(
        &strings,
        &[Attr::string(S_NS, label, S_PACKAGE_NAME)],
    ));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::FrameworkIdMissing { resource_id: 0 }]
    );
    let attribute = &doc.root().unwrap().attributes[0];
    assert!(!attribute.found_by_id);
    assert!(attribute.found_by_name);
}

#[test]
fn reports_unknown_framework_identifiers() {
    let doc = parse(&document(&[
        pool_utf8(&standard_strings()),
        resource_map(&[0x0101_fff0]),
        start_element(NONE, S_MANIFEST, &[Attr::int(S_NS, 0, 1)], 1),
        end_element(NONE, S_MANIFEST, 1),
    ]));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::UnknownFrameworkId {
            resource_id: 0x0101_fff0
        }]
    );
    assert_eq!(doc.anomalies()[0].impact(), Impact::Informational);
}

#[test]
fn reports_attributes_missed_because_they_are_not_sorted() {
    let doc = parse(&manifest_with(
        &standard_strings(),
        &[
            Attr::int(S_NS, S_VERSION_CODE, 1),
            Attr::string(S_NS, S_NAME, S_PACKAGE_NAME),
        ],
    ));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::AttributeUnsorted {
            resource_id: ID_NAME
        }]
    );
    let attributes = &doc.root().unwrap().attributes;
    assert!(attributes[0].found_by_id);
    assert!(!attributes[1].found_by_id);
    assert!(attributes[1].found_by_name);
}

#[test]
fn reports_duplicate_attributes_for_both_lookups() {
    let doc = parse(&manifest_with(
        &standard_strings(),
        &[
            Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME),
            Attr::string(NONE, S_PACKAGE, S_APP_CLASS),
            Attr::int(S_NS, S_VERSION_CODE, 1),
            Attr::int(S_NS, S_VERSION_CODE, 2),
        ],
    ));
    let duplicates: Vec<_> = doc
        .anomalies()
        .iter()
        .filter(|a| matches!(a.kind, AnomalyKind::DuplicateAttribute { .. }))
        .map(|a| (a.attribute, a.component, a.kind.clone()))
        .collect();
    assert_eq!(
        duplicates,
        [
            (
                Some(1),
                Some(Component::AttributesByName),
                AnomalyKind::DuplicateAttribute { first: 0 }
            ),
            (
                Some(3),
                Some(Component::AttributesById),
                AnomalyKind::DuplicateAttribute { first: 2 }
            ),
            (
                Some(3),
                Some(Component::AttributesByName),
                AnomalyKind::DuplicateAttribute { first: 2 }
            ),
        ]
    );
    assert!(!has(&doc, |k| matches!(
        k,
        AnomalyKind::AttributeUnsorted { .. }
    )));
    let attributes = &doc.root().unwrap().attributes;
    assert!(attributes[0].found_by_name && !attributes[1].found_by_name);
    assert!(attributes[2].found_by_id && !attributes[3].found_by_id);
}

#[test]
fn reports_raw_values_that_differ_from_typed_values() {
    let mut differing = Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME);
    differing.raw = S_APP_CLASS;
    let doc = parse(&manifest_with(&standard_strings(), &[differing]));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::RawValueMismatch { missing: false }]
    );
    assert_eq!(
        doc.anomalies()[0].component,
        Some(Component::AttributesByName)
    );

    let mut missing = Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME);
    missing.raw = NONE;
    let doc = parse(&manifest_with(&standard_strings(), &[missing]));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::RawValueMismatch { missing: true }]
    );
}

fn manifest_with_entries(entries: Vec<Vec<u8>>, utf8: bool) -> XmlDocument {
    parse(&document(&[
        pool_from_entries(&entries, utf8),
        start_element(NONE, 0, &[], 1),
        end_element(NONE, 0, 1),
    ]))
}

#[test]
fn reads_utf8_strings_up_to_their_first_zero_byte() {
    let doc = manifest_with_entries(vec![utf8_entry(b"manifest\0hidden", 15)], true);
    assert_eq!(root_name(&doc), Some("manifest"));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::StringEmbeddedNul {
            index: 0,
            read: 8,
            declared: 15
        }]
    );
}

#[test]
fn reports_invalid_utf8_decoded_leniently() {
    let doc = manifest_with_entries(vec![utf8_entry(&[b'm', 0xc3, b'a', b'n'], 3)], true);
    assert_eq!(kinds(&doc), [&AnomalyKind::StringInvalidUtf8 { index: 0 }]);
    assert_eq!(root_name(&doc), Some("m\u{e1}n"));
}

/// U+1F4C6 as a pair of surrogates of three bytes each, as aapt2 writes it.
const SURROGATE_PAIR: [u8; 6] = [0xed, 0xa0, 0xbd, 0xed, 0xb3, 0x86];

#[test]
fn reads_surrogate_pairs_of_three_bytes_like_android() {
    // ART decodes each surrogate to one unit: the pair is the character.
    let doc = manifest_with_entries(vec![utf8_entry(&SURROGATE_PAIR, 2)], true);
    assert_eq!(kinds(&doc), Vec::<&AnomalyKind>::new());
    assert_eq!(root_name(&doc), Some("\u{1f4c6}"));
    // A surrogate outside a pair stays alone in the string.
    let lone = SURROGATE_PAIR.get(..3).unwrap();
    let doc = manifest_with_entries(vec![utf8_entry(lone, 1)], true);
    assert_eq!(kinds(&doc), [&AnomalyKind::StringInvalidUtf8 { index: 0 }]);
    assert_eq!(root_name(&doc), Some("\u{fffd}"));
}

#[test]
fn reports_utf8_strings_with_a_wrong_utf16_length() {
    let doc = manifest_with_entries(vec![utf8_entry(b"manifest", 3)], true);
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::StringUtf16LengthMismatch {
            index: 0,
            declared: 3,
            actual: 8
        }]
    );
    assert_eq!(root_name(&doc), Some("manifest"));
}

#[test]
fn extends_truncated_utf8_lengths_like_android() {
    let text = vec![b'x'; 0x8000 + 2];
    let mut entry = vec![0x80, 0x02, 0x80, 0x02];
    entry.extend_from_slice(&text);
    entry.push(0);
    let doc = manifest_with_entries(vec![entry], true);
    assert!(has(&doc, |k| *k
        == AnomalyKind::StringLengthExtended {
            index: 0,
            declared: 2,
            actual: 0x8002
        }));
    assert!(has(&doc, |k| matches!(
        k,
        AnomalyKind::LongString { len: 0x8002, .. }
    )));
    assert_eq!(root_name(&doc).map(str::len), Some(0x8002));
}

#[test]
fn rounds_odd_utf16_offsets_down() {
    let mut data = vec![0u8; 2];
    data.extend_from_slice(&utf16_entry("manifest"));
    data.extend_from_slice(&[0; 2]);
    let doc = parse(&document(&[
        pool_raw(&[3], &data, false),
        start_element(NONE, 0, &[], 1),
        end_element(NONE, 0, 1),
    ]));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::StringOddOffset {
            index: 0,
            offset: 3
        }]
    );
    assert_eq!(root_name(&doc), Some("manifest"));
}

#[test]
fn reports_strings_that_android_cannot_read() {
    let doc = parse(&manifest_with(
        &standard_strings(),
        &[Attr::string(NONE, S_PACKAGE, 99)],
    ));
    assert!(has(&doc, |k| *k
        == AnomalyKind::StringUnreadable {
            index: 99,
            problem: StringProblem::IndexOutOfRange
        }));
    let anomaly = doc
        .anomalies()
        .iter()
        .find(|a| matches!(a.kind, AnomalyKind::StringUnreadable { .. }))
        .unwrap();
    assert_eq!(anomaly.impact(), Impact::ItemRejected);
    assert!(doc.android_accepts());

    let mut entry = utf8_entry(b"manifest", 8);
    entry.pop();
    entry.push(b'!');
    entry.extend_from_slice(&[0; 3]);
    let doc = manifest_with_entries(vec![entry], true);
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::StringUnreadable {
            index: 0,
            problem: StringProblem::Unterminated
        }]
    );
    assert_eq!(root_name(&doc), None);
}

#[test]
fn reports_very_long_namespace_names() {
    let mut strings = standard_strings();
    strings[S_NS as usize] = "x".repeat(40_000);
    let doc = parse(&manifest_with(&strings, &[]));
    assert!(has(&doc, |k| *k
        == AnomalyKind::LongString {
            index: S_NS,
            len: 40_000
        }));
    assert!(doc.android_accepts());
}

#[test]
fn reports_unbalanced_tags() {
    let mut chunks = standard_chunks();
    chunks[5] = end_element(NONE, S_PACKAGE, 3);
    let doc = parse(&document(&chunks));
    assert_eq!(
        kinds(&doc),
        [&AnomalyKind::ElementUnbalanced {
            problem: Unbalanced::Mismatch { element: 1 }
        }]
    );
    assert_standard_tree(&doc);

    let mut chunks = standard_chunks();
    chunks.insert(7, end_element(NONE, S_MANIFEST, 4));
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::ElementUnbalanced {
            problem: Unbalanced::Unmatched
        }));

    let mut chunks = standard_chunks();
    chunks.remove(6);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::ElementUnbalanced {
            problem: Unbalanced::Unclosed { open: 1 }
        }));
}

#[test]
fn keeps_elements_after_the_root_apart() {
    let mut chunks = standard_chunks();
    chunks.insert(7, start_element(NONE, S_APPLICATION, &[], 9));
    chunks.insert(8, end_element(NONE, S_APPLICATION, 9));
    let doc = parse(&document(&chunks));
    assert_eq!(kinds(&doc), [&AnomalyKind::ElementAfterRoot]);
    assert_eq!(doc.roots().len(), 2);
    assert_standard_tree(&doc);
}

#[test]
fn attaches_text_to_its_element() {
    let mut chunks = standard_chunks();
    chunks.insert(5, cdata(S_PACKAGE_NAME, 3));
    let doc = parse(&document(&chunks));
    assert!(doc.anomalies().is_empty(), "{:?}", kinds(&doc));
    let app = doc.element(1).unwrap();
    let [Child::Text(node)] = app.children[..] else {
        panic!("{:?}", app.children);
    };
    let NodeKind::Text { text, .. } = doc.nodes()[node].kind else {
        panic!();
    };
    assert_eq!(doc.string_ref(text), Some("com.example.app"));
}

fn style_pool_document(strings_before_table: bool) -> XmlDocument {
    parse(&document(&[
        overrunning_style_pool(strings_before_table),
        start_element(NONE, 0, &[], 1),
        end_element(NONE, 0, 1),
    ]))
}

#[test]
fn links_overrunning_style_offsets_to_cve_2026_0056() {
    let doc = style_pool_document(false);
    assert!(has(&doc, |k| *k
        == AnomalyKind::StringPoolInvalid {
            problem: PoolProblem::StyleOffsetsPastEnd
        }));
    let overrun = doc
        .anomalies()
        .iter()
        .find(|a| a.kind == AnomalyKind::StyleOffsetsOverrun { index: 5 })
        .unwrap();
    assert_eq!(overrun.known_vulnerabilities(), ["CVE-2026-0056"]);
    assert!(!has(&doc, |k| matches!(
        k,
        AnomalyKind::StyleOffsetsOverrunUnchecked { .. }
    )));
    assert!(!doc.android_accepts());
    assert_eq!(root_name(&doc), Some("a"));
}

#[test]
fn links_style_offsets_that_pass_the_june_check_to_cve_2026_55290() {
    let doc = style_pool_document(true);
    let overrun = doc
        .anomalies()
        .iter()
        .find(|a| a.kind == AnomalyKind::StyleOffsetsOverrunUnchecked { index: 5 })
        .unwrap();
    assert_eq!(
        overrun.known_vulnerabilities(),
        ["CVE-2026-0056", "CVE-2026-55290"]
    );
    assert!(!has(&doc, |k| matches!(
        k,
        AnomalyKind::StyleOffsetsOverrun { .. }
    )));
    assert_eq!(root_name(&doc), Some("a"));
}

#[test]
fn reports_invalid_string_pools() {
    let mut pool = pool_utf8(&standard_strings());
    let len = pool.len();
    pool[len - 1] = b'!';
    let mut chunks = standard_chunks();
    chunks[0] = pool;
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::StringPoolInvalid {
            problem: PoolProblem::StringsUnterminated
        }));
    assert!(!doc.android_accepts());
    assert_eq!(root_name(&doc), Some("manifest"));
}

#[test]
fn enforces_the_limits() {
    let data = standard_manifest();
    let limits = XmlLimits {
        max_nodes: 3,
        ..XmlLimits::default()
    };
    let error = XmlDocument::parse(&data, limits).unwrap_err();
    assert_eq!(
        error,
        XmlError::LimitExceeded {
            limit: XmlLimitKind::Nodes,
            max: 3
        }
    );
    assert_eq!(error.code(), "axml.limit.nodes");

    let limits = XmlLimits {
        max_attributes: 2,
        ..XmlLimits::default()
    };
    let error = XmlDocument::parse(&data, limits).unwrap_err();
    assert_eq!(error.code(), "axml.limit.attributes");

    let limits = XmlLimits {
        max_string_units: 10,
        ..XmlLimits::default()
    };
    let doc = XmlDocument::parse(&data, limits).unwrap();
    // The limit measures the work of the reader, not the document: no
    // anomaly, but the reader says what it left undone.
    assert_eq!(kinds(&doc), Vec::<&AnomalyKind>::new());
    let (first, skipped) = doc.exhausted().unwrap();
    assert!(skipped > 0);
    assert!(doc.decoded_units() <= 10);
    assert!(doc.string_skipped(first));
    assert_eq!(doc.string(first), None);
    assert_eq!(doc.string_problem(first), None);
    assert_eq!(parse(&data).exhausted(), None);
}

#[test]
fn never_reports_a_retired_code() {
    for retired in RETIRED {
        assert!(retired.code.starts_with("axml."));
        assert!(!retired.replaced_by.is_empty() && !retired.reason.is_empty());
    }
    assert!(
        RETIRED
            .iter()
            .any(|retired| retired.code == "axml.string.decoding_truncated")
    );
}

/// Strings that each declare 64 bytes after a zero byte, 6 bytes apart when
/// `overlap`, each in its own bytes otherwise, each the name of an element.
fn strings_led_by_a_zero_byte(count: u32, overlap: bool) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for _ in 0..count {
        offsets.push(u32::try_from(data.len()).unwrap());
        data.extend_from_slice(&[0x80, 0x40, 0x80, 0x40, 0, 0]);
        if !overlap {
            data.resize(data.len().checked_add(64).unwrap(), 0);
        }
    }
    data.resize(data.len().checked_add(72).unwrap(), 0);
    let mut chunks = vec![pool_raw(&offsets, &data, true)];
    for index in 0..count {
        chunks.push(start_element(NONE, index, &[], 1));
        chunks.push(end_element(NONE, index, 1));
    }
    document(&chunks)
}

#[test]
fn strings_led_by_a_zero_byte_cost_their_bytes() {
    // Each decodes to nothing, but Android reads its 64 bytes, and the
    // reader keeps them: 8 of them, 6 bytes apart, need 512 bytes of the
    // 120 that the string data holds.
    let doc = parse(&strings_led_by_a_zero_byte(8, true));
    let overlap: Vec<&AnomalyKind> = kinds(&doc)
        .into_iter()
        .filter(|k| matches!(k, AnomalyKind::StringsOverlap { .. }))
        .collect();
    assert_eq!(
        overlap,
        [&AnomalyKind::StringsOverlap {
            first: 1,
            chars: 120
        }]
    );
    let anomaly = doc
        .anomalies()
        .iter()
        .find(|a| matches!(a.kind, AnomalyKind::StringsOverlap { .. }))
        .unwrap();
    assert_eq!(anomaly.impact(), Impact::Suspicious);
    assert_eq!(doc.exhausted(), Some((1, 7)));
    assert!(doc.decoded_units() <= 120);
    // The same strings, each in its own bytes: no overlap, nothing left
    // undone.
    let doc = parse(&strings_led_by_a_zero_byte(8, false));
    assert!(!has(&doc, |k| matches!(
        k,
        AnomalyKind::StringsOverlap { .. }
    )));
    assert_eq!(doc.exhausted(), None);
    assert_eq!(doc.decoded_units(), 512);
}

#[test]
fn keeps_only_the_attributes_that_an_element_can_hold() {
    let attr = Attr::int(S_NS, S_VERSION_CODE, 1).bytes();
    let mut ext = Vec::new();
    ext.extend_from_slice(&NONE.to_le_bytes());
    ext.extend_from_slice(&S_MANIFEST.to_le_bytes());
    ext.extend_from_slice(&20u16.to_le_bytes());
    ext.extend_from_slice(&0u16.to_le_bytes());
    ext.extend_from_slice(&u16::MAX.to_le_bytes());
    ext.extend_from_slice(&[0; 6]);
    ext.extend_from_slice(&attr);
    ext.extend_from_slice(&attr);
    let mut header = Vec::new();
    header.extend_from_slice(&2u32.to_le_bytes());
    header.extend_from_slice(&NONE.to_le_bytes());
    let mut chunks = standard_chunks();
    chunks[3] = chunk(0x0102, &header, &ext);
    let doc = parse(&document(&chunks));
    assert!(has(&doc, |k| *k
        == AnomalyKind::AttributesTruncated {
            declared: u16::MAX,
            kept: 2
        }));
    assert!(has(&doc, |k| *k
        == AnomalyKind::AttributeSizeSmall { attribute_size: 0 }));
    assert_eq!(doc.root().unwrap().attributes.len(), 2);
}

#[test]
fn never_truncates_well_formed_attributes() {
    let attrs: Vec<Attr> = (0..300)
        .map(|_| Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME))
        .collect();
    let doc = parse(&manifest_with(&standard_strings(), &attrs));
    assert_eq!(doc.root().unwrap().attributes.len(), 300);
    assert!(!has(&doc, |k| matches!(
        k,
        AnomalyKind::AttributesTruncated { .. }
    )));
}

#[test]
fn leaves_overlapping_strings_undecoded_past_the_pool_size() {
    // Each string is the length prefix of the next one, plus that string:
    // 64 strings nested in 129 bytes, ending at the same terminator.
    let mut data = vec![0u8];
    for _ in 0..64 {
        let len = u8::try_from(data.len() - 1).unwrap();
        data.splice(0..0, [len, len]);
    }
    data.extend_from_slice(&[0; 3]);
    let offsets: Vec<u32> = (0..64).map(|k| k * 2).collect();
    let pool = pool_raw(&offsets, &data, true);
    let pool_len = u64::try_from(pool.len()).unwrap();
    let mut chunks = vec![pool];
    for index in 0..64 {
        chunks.push(start_element(NONE, index, &[], 1));
        chunks.push(end_element(NONE, index, 1));
    }
    let doc = parse(&document(&chunks));
    let Some(AnomalyKind::StringsOverlap { first, .. }) = doc
        .anomalies()
        .iter()
        .map(|a| &a.kind)
        .find(|k| matches!(k, AnomalyKind::StringsOverlap { .. }))
    else {
        panic!("no overlap in {:?}", kinds(&doc));
    };
    let (at, skipped) = doc.exhausted().unwrap();
    assert_eq!(at, *first);
    assert!(skipped > 0);
    assert!(doc.decoded_units() <= pool_len);
}

#[test]
fn reuses_one_string_without_decoding_it_again() {
    let mut strings = standard_strings();
    strings[S_PACKAGE_NAME as usize] = "p".repeat(1000);
    let attrs: Vec<Attr> = (0..200)
        .map(|_| Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME))
        .collect();
    let data = manifest_with(&strings, &attrs);
    let limits = XmlLimits {
        max_string_units: 2000,
        ..XmlLimits::default()
    };
    let doc = XmlDocument::parse(&data, limits).unwrap();
    assert_eq!(doc.root().unwrap().attributes.len(), 200);
}

#[test]
fn codes_are_unique_and_prefixed() {
    let doc = style_pool_document(true);
    for anomaly in doc.anomalies() {
        assert!(anomaly.code().starts_with("axml."));
        assert!(!anomaly.to_string().is_empty());
    }
}
