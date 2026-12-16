// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Parses arbitrary bytes as a binary XML document, and checks the
//! invariants the reader promises.

#![no_main]

use droid_axml::xml::{
    AnomalyKind, Child, Impact, NodeKind, XmlDocument, XmlError, XmlLimits,
};
use libfuzzer_sys::fuzz_target;

// Far tighter than the defaults, so that inputs that reach a limit stay
// cheap and the fuzzer spends its time on the parser rather than on building
// large documents.
const LIMITS: XmlLimits = XmlLimits {
    max_nodes: 512,
    max_attributes: 2048,
    max_string_units: 1 << 14,
};
/// Names the reader tells apart even when it leaves them undecoded, as the
/// manifest reader passes its own.
const NAMES: &[&str] = &[
    "manifest",
    "application",
    "activity",
    "name",
    "package",
    "http://schemas.android.com/apk/res/android",
];
/// What a document may hold, at most, for each byte of input.
const FOOTPRINT_FACTOR: usize = 16;
const FOOTPRINT_SLACK: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let doc = match XmlDocument::parse_with_names(data, LIMITS, NAMES) {
        Ok(doc) => doc,
        Err(XmlError::TooShort { len }) => {
            assert!(len < 8);
            assert_eq!(len, data.len() as u64);
            return;
        }
        Err(error) => {
            assert!(error.code().starts_with("axml.limit."));
            return;
        }
    };
    let len = data.len() as u64;
    assert!(doc.footprint() <= data.len() * FOOTPRINT_FACTOR + FOOTPRINT_SLACK);
    assert!(doc.decoded_units() <= LIMITS.max_string_units.min(len));
    let layout = doc.layout();
    assert!(layout.end <= len);
    assert!(doc.nodes().len() <= LIMITS.max_nodes);
    let elements = doc.elements();
    let attributes: usize = elements.iter().map(|e| e.attributes.len()).sum();
    assert!(attributes <= LIMITS.max_attributes);

    // A name is either decoded, unknown, or one of the names: never another.
    for element in doc.elements() {
        for index in [element.name, element.namespace].into_iter().flatten() {
            if doc.string_skipped(index) {
                assert_eq!(doc.string(index), None);
            }
        }
        for attribute in &element.attributes {
            if let Some(name) = attribute.name
                && attribute.found_by_name
            {
                assert!(doc.string(name).is_some());
            }
        }
    }
    // The limit of the reader says what it left undone, without an anomaly.
    if let Some((first, skipped)) = doc.exhausted() {
        assert!(skipped > 0);
        assert!(doc.string_skipped(first));
    }
    for retired in droid_axml::xml::RETIRED {
        assert!(doc.anomalies().iter().all(|a| a.code() != retired.code));
    }

    let mut rejected = false;
    for anomaly in doc.anomalies() {
        assert!(anomaly.code().starts_with("axml."));
        let expected: &[&str] = match anomaly.kind {
            AnomalyKind::StyleOffsetsOverrun { .. } => &["CVE-2026-0056"],
            AnomalyKind::StyleOffsetsOverrunUnchecked { .. } => {
                &["CVE-2026-0056", "CVE-2026-55290"]
            }
            AnomalyKind::AttributeOverread { .. } => &["CVE-2026-0076"],
            _ => &[],
        };
        assert_eq!(anomaly.known_vulnerabilities(), expected);
        match anomaly.kind {
            AnomalyKind::StyleOffsetsOverrun { .. }
            | AnomalyKind::StyleOffsetsOverrunUnchecked { .. } => {
                assert!(doc.anomalies().iter().any(|other| matches!(
                    other.kind,
                    AnomalyKind::StringPoolInvalid { .. }
                )));
            }
            AnomalyKind::AttributeOverread { overread } => {
                assert!(overread > 0);
                assert!(doc.anomalies().iter().any(|other| other.element == anomaly.element
                    && matches!(other.kind, AnomalyKind::AttributeSizeSmall { .. })));
            }
            AnomalyKind::AttributesTruncated { declared, kept } => {
                assert!(kept < u64::from(declared));
                let element = &elements[anomaly.element.expect("truncations name an element")];
                assert_eq!(element.attributes.len() as u64, kept);
            }
            AnomalyKind::StringsOverlap { first, .. } => {
                assert!(doc.string_skipped(first));
                assert_eq!(doc.exhausted().map(|(at, _)| at), Some(first));
            }
            AnomalyKind::DuplicateAttribute { first } => {
                assert!(anomaly.attribute.is_some_and(|attribute| first < attribute));
            }
            _ => {}
        }
        assert!(anomaly.kind.scope().allows(anomaly.component));
        if anomaly.component.is_some() {
            let element = &elements[anomaly.element.expect("attribute anomalies name an element")];
            assert!(anomaly.attribute.expect("and an attribute") < element.attributes.len());
        } else {
            assert!(anomaly.attribute.is_none());
        }
        if let Some(element) = anomaly.element {
            assert!(element < elements.len());
        }
        if let Some(offset) = anomaly.offset {
            assert!(offset <= len);
        }
        rejected |= anomaly.impact() == Impact::InputRejected;
        let _ = anomaly.to_string();
    }
    assert_eq!(doc.android_accepts(), !rejected);

    let mut is_root = vec![false; elements.len()];
    for &root in doc.roots() {
        is_root[root] = true;
    }
    let mut child_elements = 0usize;
    for (index, element) in elements.iter().enumerate() {
        match element.parent {
            Some(parent) => assert!(parent < index && !is_root[index]),
            None => assert!(is_root[index]),
        }
        for child in &element.children {
            match *child {
                Child::Element(child) => {
                    assert_eq!(elements[child].parent, Some(index));
                    child_elements += 1;
                }
                Child::Text(node) => {
                    assert!(matches!(doc.nodes()[node].kind, NodeKind::Text { .. }));
                }
            }
        }
        let _ = doc.string_ref(element.name);
        for attribute in &element.attributes {
            let _ = doc.string_ref(attribute.name);
            let _ = doc.string_ref(attribute.raw_value);
            let _ = droid_axml::xml::framework_attribute(attribute.resource_id);
        }
    }
    assert_eq!(child_elements + doc.roots().len(), elements.len());
    let mut previous = None;
    for node in doc.nodes() {
        assert!(node.offset < layout.end);
        assert!(previous.is_none_or(|previous| previous < node.offset));
        previous = Some(node.offset);
    }
    assert!(doc.roots().windows(2).all(|pair| pair[0] < pair[1]));
});
