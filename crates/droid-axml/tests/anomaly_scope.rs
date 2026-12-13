// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Every anomaly the reader reports names a component that the scope of its
//! kind allows: the scope is the single source of the components, for the
//! reader and for the anomaly catalog alike.
//!
//! The reader derives components from scopes, and checks it in debug builds.
//! The tests of `axml.rs`, which together report every kind, check it on
//! every document they parse; this test checks the seeds of the fuzzing
//! corpus, and that the scope of every kind names its components.

#![cfg(test)]

mod support;

use droid_axml::xml::{XmlDocument, XmlLimits};
use support::seeds;

#[test]
fn anomalies_name_the_components_of_their_scope() {
    for (name, data) in seeds::all() {
        let Ok(document) = XmlDocument::parse(&data, XmlLimits::default()) else {
            continue;
        };
        for anomaly in document.anomalies() {
            assert!(
                anomaly.kind.scope().allows(anomaly.component),
                "{name}: {anomaly} names a component outside the scope of its kind"
            );
        }
    }
}

#[test]
fn scopes_name_their_components() {
    use droid_axml::xml::{Component, Scope};
    assert_eq!(Scope::Document.components(), [None]);
    assert!(Scope::Attribute(Component::AttributesById).allows(Some(Component::AttributesById)));
    assert!(!Scope::Attribute(Component::AttributesById).allows(Some(Component::AttributesByName)));
    assert!(!Scope::Attribute(Component::AttributesById).allows(None));
    assert!(Scope::BothLookups.allows(Some(Component::AttributesByName)));
    assert!(!Scope::BothLookups.allows(None));
}
