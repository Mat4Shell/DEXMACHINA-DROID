// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Every anomaly the reader reports names a component that the scope of its
//! kind allows: the scope is the single source of the components, for the
//! reader and for the anomaly catalog alike.
//!
//! Every reader of a resource table shares its loader, so no anomaly names a
//! component yet. The tests of `arsc.rs`, which together report every kind,
//! check the scope on every table they read; this test checks the seeds of
//! the fuzzing corpus.

#![cfg(test)]

mod support;

use droid_arsc::table::{ResourceTable, Scope, TableLimits};
use support::seeds;

#[test]
fn anomalies_name_the_components_of_their_scope() {
    for (name, data) in seeds::all() {
        let table = ResourceTable::parse(data, TableLimits::default());
        for anomaly in table.anomalies() {
            assert!(
                anomaly.kind.scope().allows(anomaly.component),
                "{name}: {anomaly} names a component outside the scope of its kind"
            );
        }
    }
}

#[test]
fn the_table_scope_names_no_component() {
    assert_eq!(Scope::Table.components(), [None]);
    assert!(Scope::Table.allows(None));
}
