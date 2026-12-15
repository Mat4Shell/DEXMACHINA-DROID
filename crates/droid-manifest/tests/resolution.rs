// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! References of the manifest resolved through the resource table, on
//! manifests and tables built by the code.

#![cfg(test)]

#[path = "support/builder.rs"]
mod builder;
#[path = "../../droid-arsc/tests/support/mod.rs"]
mod table;

use builder::{El, V, build, manifest, s};
use droid_arsc::table::{ResourceTable, TableLimits};
use droid_axml::xml::{XmlDocument, XmlLimits};
use droid_manifest::ManifestModel;
use droid_manifest::model::{ConfigFiles, TargetSdk};
use droid_manifest::resources::{self, Evaluation, Outcome, Reason, Resolver, Table};
use droid_manifest::rules::Context;
use droid_manifest::value::Val;
use droid_report::Finding;
use droid_report::convert::ElementPaths;
use table::{
    Config, R_APP_NAME, R_LABEL, R_NSC, TYPE_INT_BOOLEAN, TYPE_STRING, app_package, flag_list,
    flagged_chunk, pool_utf8, spec_chunk, standard_table, table_chunk, table_with, type_chunk,
    value_entry,
};

const PKG: &str = "com.example.app";
const DEBUGGABLE: &str = "manifest.application.debuggable";
const EXPORTED: &str = "manifest.component.exported_unprotected";
const NETWORK: &str = "manifest.network.security_config";

/// Resource 0x7f010000 of a table of one boolean type: `true` by default,
/// `false` from version 31 on when `varies` is set.
const R_BOOL: u32 = 0x7f01_0000;
/// Resource 0x7f010000 of a table of one string type, which varies with
/// nothing: "Example".
const R_PLAIN_NAME: u32 = 0x7f01_0000;

fn document(root: &El) -> XmlDocument {
    let doc = XmlDocument::parse(&build(root), XmlLimits::default()).unwrap();
    assert!(doc.anomalies().is_empty(), "{:?}", doc.anomalies());
    doc
}

fn parse(bytes: Vec<u8>) -> ResourceTable {
    let table = ResourceTable::parse(bytes, TableLimits::default());
    assert!(table.anomalies().is_empty(), "{:?}", table.anomalies());
    table
}

fn boolean_table(varies: bool) -> ResourceTable {
    let mut children = vec![
        spec_chunk(1, &[0]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_BOOLEAN, 1))],
        ),
    ];
    if varies {
        children.push(type_chunk(
            1,
            0,
            Config::sdk(31),
            &[Some(value_entry(0, TYPE_INT_BOOLEAN, 0))],
        ));
    }
    parse(table_with(&children))
}

fn plain_string_table() -> ResourceTable {
    parse(table_with(&[
        spec_chunk(1, &[0]),
        type_chunk(1, 0, Config::new(), &[Some(value_entry(0, TYPE_STRING, 0))]),
    ]))
}

fn evaluate(root: &El, table: Table<'_>) -> (ManifestModel, Evaluation) {
    let doc = document(root);
    let paths = ElementPaths::new(&doc);
    let context = Context {
        file: "AndroidManifest.xml",
        entry: 0,
        paths: &paths,
    };
    resources::evaluate(&doc, table, &context)
}

fn one<'a>(findings: &'a [Finding], rule: &str) -> &'a Finding {
    let found: Vec<&Finding> = findings.iter().filter(|f| f.rule == rule).collect();
    assert_eq!(found.len(), 1, "{rule}: {findings:#?}");
    found[0]
}

fn none(findings: &[Finding], rule: &str) {
    assert!(
        findings.iter().all(|f| f.rule != rule),
        "{rule}: {findings:#?}"
    );
}

fn debuggable_app(min_sdk: Option<i32>) -> El {
    let mut root = manifest(PKG, 34);
    if let Some(min) = min_sdk {
        root = El::new("manifest").plain("package", s(PKG)).child(
            El::new("uses-sdk")
                .a("minSdkVersion", V::Int(min))
                .a("targetSdkVersion", V::Int(34)),
        );
    }
    root.child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .a("debuggable", V::Ref(R_BOOL)),
    )
}

#[test]
fn a_resolved_reference_completes_the_finding_with_its_value() {
    let table = boolean_table(false);
    let (_, evaluation) = evaluate(&debuggable_app(None), Table::Read(&table));
    let finding = one(&evaluation.findings, DEBUGGABLE);
    assert!(finding.complete(), "{finding:#?}");
    assert_eq!(finding.resolved.len(), 1);
    assert_eq!(finding.resolved[0].attribute, "android:debuggable");
    assert_eq!(finding.resolved[0].reference, R_BOOL);
    assert_eq!(finding.resolved[0].value, "true");
    assert_eq!(evaluation.completed, 1);
    assert_eq!(evaluation.dismissed, 0);
    assert_eq!(evaluation.incomplete(), 0);
}

#[test]
fn without_a_table_the_finding_stays_incomplete_and_says_why() {
    let (_, evaluation) = evaluate(&debuggable_app(None), Table::Absent);
    let finding = one(&evaluation.findings, DEBUGGABLE);
    assert!(!finding.complete());
    assert_eq!(finding.unresolved[0].reason, Some("no_table"));
    assert_eq!(evaluation.completed, 0);

    let (_, evaluation) = evaluate(&debuggable_app(None), Table::Unreadable);
    let finding = one(&evaluation.findings, DEBUGGABLE);
    assert_eq!(finding.unresolved[0].reason, Some("table_rejected"));
}

#[test]
fn a_reference_resolved_to_false_dismisses_the_finding() {
    let table = parse(table_with(&[
        spec_chunk(1, &[0]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_BOOLEAN, 0))],
        ),
    ]));
    let (model, evaluation) = evaluate(&debuggable_app(None), Table::Read(&table));
    none(&evaluation.findings, DEBUGGABLE);
    assert_eq!(evaluation.dismissed, 1);
    let application = model.application.unwrap();
    assert_eq!(application.debuggable.value, Val::Known(false));
}

#[test]
fn a_value_that_depends_on_the_version_is_reported_with_its_values() {
    let table = boolean_table(true);
    let (_, evaluation) = evaluate(&debuggable_app(None), Table::Read(&table));
    let finding = one(&evaluation.findings, DEBUGGABLE);
    assert!(!finding.complete());
    let unresolved = &finding.unresolved[0];
    assert_eq!(unresolved.reason, Some("varies_by_version"));
    assert_eq!(unresolved.values.len(), 2, "{:?}", unresolved.values);
    assert!(unresolved.values[0].starts_with("true on API 21"));
    assert!(unresolved.values[1].starts_with("false on API 31"));

    // From version 31 on, the value no longer varies.
    let (model, evaluation) = evaluate(&debuggable_app(Some(31)), Table::Read(&table));
    none(&evaluation.findings, DEBUGGABLE);
    assert_eq!(model.min_sdk, Some(TargetSdk::Version(31)));
}

#[test]
fn unresolvable_references_say_why() {
    let table = boolean_table(false);
    let resolver = Resolver::new(&table, 1);
    let reason = |reference| match resolver.resolve(reference) {
        Outcome::Unresolved { reason, .. } => reason,
        Outcome::Resolved { .. } => panic!("0x{reference:08x} resolved"),
    };
    assert_eq!(reason(0x7f01_0005), Reason::Missing);
    assert_eq!(reason(0x7f09_0000), Reason::Missing);
    assert_eq!(reason(0x0101_0000), Reason::OtherPackage);
    assert_eq!(reason(0x0201_0000), Reason::OtherPackage);
    assert_eq!(
        resolver.resolve(R_BOOL),
        Outcome::Resolved {
            value: droid_arsc::table::Value {
                data_type: TYPE_INT_BOOLEAN,
                data: 1
            },
            flags: 0
        }
    );
}

#[test]
fn a_chain_of_references_resolves_to_its_end() {
    let table = parse(standard_table());
    let resolver = Resolver::new(&table, 1);
    // @string/label references @string/app_name, which has a French
    // translation: the value is the default one for the package installer,
    // with the locale among the configurations it varies with.
    match resolver.resolve(R_LABEL) {
        Outcome::Resolved { value, flags } => {
            assert_eq!(resolver.describe(value), "\"Example\"");
            assert_eq!(flags & 0x0004, 0x0004);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_localized_string_reads_as_null_for_non_configuration_strings() {
    // `getNonConfigurationString` refuses a value that varies with the
    // locale: the version name is null.
    let table = parse(standard_table());
    let root = manifest(PKG, 34).a("versionName", V::Ref(R_APP_NAME));
    let (model, _) = evaluate(&root, Table::Read(&table));
    assert_eq!(model.version_name, Some(Val::Known(None)));

    let table = plain_string_table();
    let (model, _) = evaluate(
        &manifest(PKG, 34).a("versionName", V::Ref(R_PLAIN_NAME)),
        Table::Read(&table),
    );
    assert_eq!(
        model.version_name,
        Some(Val::Known(Some("Example".to_string())))
    );
}

#[test]
fn a_localized_permission_leaves_the_component_unprotected() {
    let table = parse(standard_table());
    let root = manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .child(
                El::new("activity")
                    .a("name", s(".Open"))
                    .a("exported", V::Bool(true))
                    .a("permission", V::Ref(R_APP_NAME)),
            ),
    );
    let (_, before) = evaluate(&root, Table::Absent);
    let before = one(&before.findings, EXPORTED);
    assert!(!before.complete(), "{before:#?}");

    let (_, evaluation) = evaluate(&root, Table::Read(&table));
    let finding = one(&evaluation.findings, EXPORTED);
    assert!(finding.complete(), "{finding:#?}");
    assert_eq!(finding.resolved.len(), 1, "{finding:#?}");
    assert!(
        finding.resolved[0]
            .value
            .starts_with("null: getNonConfigurationString refuses \"Example\""),
        "{}",
        finding.resolved[0].value
    );
    assert_eq!(evaluation.completed, 1);
}

#[test]
fn the_network_security_configuration_resolves_to_its_files() {
    let table = parse(standard_table());
    let root = manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .a("networkSecurityConfig", V::Ref(R_NSC)),
    );
    let (model, evaluation) = evaluate(&root, Table::Read(&table));
    assert_eq!(
        model.application.unwrap().network_security_files,
        Some(ConfigFiles::Values(vec![
            (
                "default".to_string(),
                "\"res/xml/network_security_config.xml\"".to_string()
            ),
            (
                "v31".to_string(),
                "\"res/xml-v31/network_security_config.xml\"".to_string()
            ),
        ]))
    );
    let finding = one(&evaluation.findings, NETWORK);
    assert_eq!(finding.resolved.len(), 1);
    assert_eq!(
        finding.resolved[0].value,
        "\"res/xml/network_security_config.xml\" (default), \
         \"res/xml-v31/network_security_config.xml\" (v31)"
    );
    let files: Vec<&str> = finding
        .evidence
        .details
        .iter()
        .filter(|(name, _)| name.starts_with("file ("))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(files.len(), 2);

    // Without the table, the raw identifier only.
    let (model, _) = evaluate(&root, Table::Absent);
    assert_eq!(model.application.unwrap().network_security_files, None);
}

#[test]
fn a_rejected_table_resolves_nothing() {
    // A table that Android refuses: no table chunk at all.
    let table = ResourceTable::parse(vec![0; 16], TableLimits::default());
    assert!(!table.android_accepts());
    let (_, evaluation) = evaluate(&debuggable_app(None), Table::Read(&table));
    let finding = one(&evaluation.findings, DEBUGGABLE);
    assert_eq!(finding.unresolved[0].reason, Some("table_rejected"));
}

#[test]
fn the_minimum_sdk_version_bounds_the_lookups() {
    let table = boolean_table(true);
    assert_eq!(Resolver::new(&table, 1).lookups().unwrap().len(), 3);
    assert_eq!(Resolver::new(&table, 31).lookups().unwrap().len(), 2);
    assert_eq!(Resolver::new(&table, 37).lookups().unwrap().len(), 1);
}

#[test]
fn a_value_that_depends_on_flagged_resources_is_reported() {
    let children = vec![
        spec_chunk(1, &[0]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[Some(value_entry(0, TYPE_INT_BOOLEAN, 0))],
        ),
        flagged_chunk(
            0,
            false,
            &[type_chunk(
                1,
                0,
                Config::new(),
                &[Some(value_entry(0, TYPE_INT_BOOLEAN, 1))],
            )],
        ),
    ];
    let table = ResourceTable::parse(
        table_chunk(
            1,
            &[
                pool_utf8(&["com.example.flag"]),
                flag_list(&[0]),
                app_package(&children),
            ],
        ),
        TableLimits::default(),
    );
    assert!(table.android_accepts(), "{:?}", table.anomalies());
    let (_, evaluation) = evaluate(&debuggable_app(Some(37)), Table::Read(&table));
    let finding = one(&evaluation.findings, DEBUGGABLE);
    let unresolved = &finding.unresolved[0];
    assert_eq!(unresolved.reason, Some("varies_by_flags"));
    assert_eq!(
        unresolved.values,
        [
            "true on API 37 with flagged resources",
            "false on API 37 without flagged resources"
        ]
    );
}

#[test]
fn values_are_described_like_typed_value() {
    let table = parse(standard_table());
    let resolver = Resolver::new(&table, 1);
    let describe =
        |data_type, data| resolver.describe(droid_arsc::table::Value { data_type, data });
    assert_eq!(describe(0x05, 0x0002_8001), "640dp");
    assert_eq!(describe(0x05, 0x0000_c010), "1.5px");
    assert_eq!(describe(0x05, 0xffff_ff02), "-1sp");
    assert_eq!(describe(0x06, 0x0000_4010), "50%");
    assert_eq!(describe(0x06, 0x0000_0101), "100%p");
    assert_eq!(describe(0x10, 0xffff_ffff), "-1");
    assert_eq!(describe(0x11, 0xff), "0xff");
    assert_eq!(describe(0x1c, 0xff00_ff00), "#ff00ff00");
    assert_eq!(describe(0x00, 0), "@null");
    assert_eq!(describe(0x00, 1), "@empty");
    assert_eq!(describe(0x03, 1), "\"res/xml/network_security_config.xml\"");
}

/// The worst case of the resolution: a manifest of many distinct references
/// to a type of many configurations, where every lookup visits every type.
/// Budget: the lookups stop after `MAX_VISITS` visits plus at most one
/// resolution of 21 lookups, the references beyond are reported as
/// unresolved with the reason `budget`, and the whole evaluation takes less
/// than 5 seconds in a debug build.
#[test]
fn resolution_stays_within_its_budget() {
    const TYPES: u16 = 2000;
    const REFERENCES: u32 = 3000;
    let mut children = vec![spec_chunk(
        1,
        &vec![0; usize::try_from(REFERENCES).unwrap()],
    )];
    for density in 1..=TYPES {
        children.push(type_chunk(
            1,
            0x01,
            Config::density(density),
            &[Some(value_entry(0, TYPE_INT_BOOLEAN, 1))],
        ));
    }
    let table = ResourceTable::parse(table_with(&children), TableLimits::default());
    assert!(table.android_accepts(), "{:?}", table.anomalies().first());
    let activities = (0..REFERENCES).map(|index| {
        El::new("activity")
            .a("name", s(&format!(".A{index}")))
            .a("exported", V::Ref(R_BOOL.checked_add(index).unwrap()))
    });
    let root = manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .children(activities),
    );
    let started = std::time::Instant::now();
    let (_, evaluation) = evaluate(&root, Table::Read(&table));
    let elapsed = started.elapsed();
    assert!(elapsed.as_secs() < 5, "{elapsed:?}");
    assert!(evaluation.budget_exhausted);
    let reasons: Vec<Option<&str>> = evaluation
        .findings
        .iter()
        .filter(|finding| finding.rule == EXPORTED)
        .flat_map(|finding| finding.unresolved.iter().map(|u| u.reason))
        .collect();
    assert!(reasons.contains(&Some("budget")));
    assert!(reasons.contains(&Some("missing")));

    let resolver = Resolver::new(&table, 21);
    for index in 0..REFERENCES {
        resolver.resolve(R_BOOL.checked_add(index).unwrap());
    }
    let per_resolution = (u64::from(TYPES).checked_add(1).unwrap())
        .checked_mul(21)
        .unwrap();
    assert!(resolver.visits() <= resources::MAX_VISITS.checked_add(per_resolution).unwrap());
}

/// A table of one type specification of 3000 entries and 2000 types, one for
/// each density, that hold only the first entry, `true`: a lookup visits the
/// 2000 types, and only the first entry exists.
fn many_types_table() -> ResourceTable {
    const TYPES: u16 = 2000;
    let mut children = vec![spec_chunk(1, &vec![0; 3000])];
    for density in 1..=TYPES {
        children.push(type_chunk(
            1,
            0x01,
            Config::density(density),
            &[Some(value_entry(0, TYPE_INT_BOOLEAN, 1))],
        ));
    }
    let table = ResourceTable::parse(table_with(&children), TableLimits::default());
    assert!(table.android_accepts(), "{:?}", table.anomalies().first());
    table
}

/// An application whose activities reference `fillers` missing resources
/// first, then one activity, `.Target`, exported by a reference to `true`.
fn target_after_fillers(fillers: u32) -> El {
    let activities = (1..=fillers).map(|index| {
        El::new("activity")
            .a("name", s(&format!(".Filler{index}")))
            .a("exported", V::Ref(R_BOOL.checked_add(index).unwrap()))
    });
    let target = El::new("activity")
        .a("name", s(".Target"))
        .a("exported", V::Ref(R_BOOL));
    manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .children(activities.chain([target])),
    )
}

#[test]
fn spending_the_budget_does_not_hide_a_finding() {
    let table = many_types_table();
    let target = |evaluation: &Evaluation| -> Finding {
        let found: Vec<&Finding> = evaluation
            .findings
            .iter()
            .filter(|f| f.rule == EXPORTED && f.message.contains(".Target"))
            .collect();
        assert_eq!(found.len(), 1, "{:#?}", evaluation.findings.last());
        found[0].clone()
    };

    // Alone, the reference resolves to true: the finding is complete.
    let (_, evaluation) = evaluate(&target_after_fillers(0), Table::Read(&table));
    assert!(!evaluation.budget_exhausted);
    let finding = target(&evaluation);
    assert!(finding.complete(), "{finding:#?}");
    assert_eq!(finding.resolved[0].value, "true");

    // After references that spend the budget, it is not resolved: the finding
    // is still reported, evaluated at the worst case, incomplete, and says
    // that the budget was spent.
    let (_, evaluation) = evaluate(&target_after_fillers(3000), Table::Read(&table));
    assert!(evaluation.budget_exhausted);
    let finding = target(&evaluation);
    assert!(!finding.complete(), "{finding:#?}");
    assert_eq!(finding.unresolved.len(), 1);
    assert_eq!(finding.unresolved[0].reference, R_BOOL);
    assert_eq!(finding.unresolved[0].reason, Some("budget"));
    assert!(finding.resolved.is_empty());
}

#[test]
fn a_budget_spent_between_lookups_leaves_the_reference_unresolved() {
    // The value differs from version 31 on; the budget stops the resolution
    // after its first lookup. The reference does not vary for a reason DROID
    // knows: it is unresolved for lack of budget, not by version.
    let table = boolean_table(true);
    let resolver = Resolver::with_budget(&table, 21, 1);
    assert_eq!(
        resolver.resolve(R_BOOL),
        Outcome::Unresolved {
            reason: Reason::Budget,
            values: Vec::new(),
        }
    );
    assert!(resolver.exhausted());
    let resolver = Resolver::new(&table, 21);
    assert!(matches!(
        resolver.resolve(R_BOOL),
        Outcome::Unresolved {
            reason: Reason::VariesByVersion,
            ..
        }
    ));
}
