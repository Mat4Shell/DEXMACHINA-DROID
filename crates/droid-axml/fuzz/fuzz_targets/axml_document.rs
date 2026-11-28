// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Parses arbitrary bytes as a binary XML document, and checks the
//! invariants the reader promises.

#![no_main]

use droid_axml::xml::{
    AnomalyKind, Child, Impact, NodeKind, XmlDocument, XmlError, XmlLimits,
};
use libfuzzer_sys::fuzz_target;

const LIMITS: XmlLimits = XmlLimits {
    max_nodes: 4096,
    max_attributes: 16384,
    max_string_units: 1 << 20,
};

fuzz_target!(|data: &[u8]| {
    let doc = match XmlDocument::parse(data, LIMITS) {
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
    let layout = doc.layout();
    assert!(layout.end <= len);
    assert!(doc.nodes().len() <= LIMITS.max_nodes);
    let elements = doc.elements();
    let attributes: usize = elements.iter().map(|e| e.attributes.len()).sum();
    assert!(attributes <= LIMITS.max_attributes);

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
            AnomalyKind::DuplicateAttribute { first } => {
                assert!(anomaly.attribute.is_some_and(|attribute| first < attribute));
            }
            _ => {}
        }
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
        rejected |= anomaly.impact() == Impact::ArchiveRejected;
        let _ = anomaly.to_string();
    }
    assert_eq!(doc.android_accepts(), !rejected);

    for (index, element) in elements.iter().enumerate() {
        match element.parent {
            Some(parent) => {
                assert!(parent < index);
                assert!(elements[parent].children.contains(&Child::Element(index)));
            }
            None => assert!(doc.roots().contains(&index)),
        }
        for child in &element.children {
            match *child {
                Child::Element(child) => assert_eq!(elements[child].parent, Some(index)),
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
    let mut previous = None;
    for node in doc.nodes() {
        assert!(node.offset < layout.end);
        assert!(previous.is_none_or(|previous| previous < node.offset));
        previous = Some(node.offset);
    }
    assert!(doc.roots().windows(2).all(|pair| pair[0] < pair[1]));
});
