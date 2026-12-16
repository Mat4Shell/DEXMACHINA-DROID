// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Strings that the reader of the manifest leaves undecoded, its limit being
//! reached: the elements and attributes they name stay in the model, the
//! values they hold are unknown, and the findings that depend on them are
//! still reported, incomplete, at the worst case.

#![cfg(test)]

#[path = "support/builder.rs"]
mod builder;

use builder::{El, V, build, manifest, s};
use droid_axml::xml::{XmlDocument, XmlLimits};
use droid_manifest::ManifestModel;
use droid_manifest::model::{COMPARED_NAMES, ComponentKind};
use droid_manifest::rules::{self, Context};
use droid_manifest::value::{Pending, Val};
use droid_report::convert::ElementPaths;
use droid_report::{Finding, UNDECODED_STRING};

const PKG: &str = "com.example.app";
const EXPORTED: &str = "manifest.component.exported_unprotected";
const EXPORTED_WEAK: &str = "manifest.component.exported_weak_permission";

/// A limit that the strings before the filler fit in, and the filler does
/// not.
const LIMITS: XmlLimits = XmlLimits {
    max_string_units: 600,
    ..XmlLimits::DEFAULT
};

fn parse(root: &El, limits: XmlLimits) -> XmlDocument {
    XmlDocument::parse_with_names(&build(root), limits, COMPARED_NAMES).unwrap()
}

fn findings(doc: &XmlDocument) -> Vec<Finding> {
    let model = ManifestModel::new(doc);
    let paths = ElementPaths::new(doc);
    let context = Context {
        file: "AndroidManifest.xml",
        entry: 0,
        paths: &paths,
    };
    let mut out = Vec::new();
    rules::evaluate(&model, &context, &mut |finding| out.push(finding));
    out
}

/// An application whose first element holds a value of 2000 characters,
/// then an exported service protected by a permission that no package
/// declares, which another application can declare first: a finding.
fn hidden_behind_a_filler() -> El {
    manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .child(
                El::new("meta-data")
                    .a("name", s("filler"))
                    .a("value", s(&"x".repeat(2000))),
            )
            .child(
                El::new("service")
                    .a("name", s(".Target"))
                    .a("exported", V::Bool(true))
                    .a("permission", s("com.other.UNDECLARED")),
            ),
    )
}

#[test]
fn spending_the_decoding_limit_does_not_hide_a_finding() {
    let root = hidden_behind_a_filler();

    // Within the limit, the permission is known: another application can
    // declare it, and the finding is complete.
    let doc = parse(&root, XmlLimits::default());
    assert_eq!(doc.exhausted(), None);
    let all = findings(&doc);
    let weak: Vec<&Finding> = all.iter().filter(|f| f.rule == EXPORTED_WEAK).collect();
    assert_eq!(weak.len(), 1, "{all:#?}");
    assert!(weak[0].complete());

    // The filler spends the limit: every string after it is left
    // undecoded, the name of the service element and its permission among
    // them.
    let doc = parse(&root, LIMITS);
    assert!(doc.exhausted().is_some());
    let model = ManifestModel::new(&doc);
    let application = model.application.as_ref().unwrap();
    // The element stays a service: its name is told from its first
    // characters.
    assert_eq!(application.components.len(), 1);
    let service = &application.components[0];
    assert_eq!(service.kind, ComponentKind::Service);
    assert!(matches!(
        service.permission.value,
        Val::Unresolved(Pending::Undecoded(_))
    ));

    // The finding is still reported: the permission may be none, the worst
    // case, so the service is reported as unprotected, incomplete, and says
    // that its permission was left undecoded.
    let all = findings(&doc);
    let exposed: Vec<&Finding> = all.iter().filter(|f| f.rule == EXPORTED).collect();
    assert_eq!(exposed.len(), 1, "{all:#?}");
    let finding = exposed[0];
    assert!(!finding.complete());
    let permission = finding
        .unresolved
        .iter()
        .find(|u| u.attribute == "android:permission")
        .unwrap();
    assert_eq!(permission.reason, Some(UNDECODED_STRING));
    assert!(permission.string.is_some());
    assert_eq!(permission.reference, 0);
}

#[test]
fn undecoded_names_keep_their_elements_and_values_stay_unknown() {
    // Every element the model reads, then the same manifest whose strings
    // are all left undecoded but the first few.
    let root = manifest(PKG, 34)
        .child(El::new("uses-permission").a("name", s("android.permission.CAMERA")))
        .child(El::new("uses-permission-sdk-23").a("name", s("android.permission.NFC")))
        .child(
            El::new("permission")
                .a("name", s("com.example.app.PRIVATE"))
                .a("protectionLevel", V::Int(0)),
        )
        .child(
            El::new("application")
                .a("allowBackup", V::Bool(false))
                .child(El::new("meta-data").a("name", s("android.max_aspect")))
                .child(
                    El::new("activity")
                        .a("name", s(".Main"))
                        .a("exported", V::Bool(true))
                        .child(
                            El::new("intent-filter")
                                .child(El::new("action").a("name", s("android.intent.action.VIEW")))
                                .child(
                                    El::new("category")
                                        .a("name", s("android.intent.category.BROWSABLE")),
                                )
                                .child(El::new("data").a("scheme", s("myapp"))),
                        ),
                )
                .child(El::new("activity-alias").a("name", s(".Alias")))
                .child(El::new("receiver").a("name", s(".Receiver")))
                .child(
                    El::new("provider")
                        .a("name", s(".Provider"))
                        .a("authorities", s("com.example.app.provider"))
                        .child(El::new("grant-uri-permission").a("path", s("/a")))
                        .child(El::new("path-permission").a("path", s("/b"))),
                ),
        );
    let full = ManifestModel::new(&parse(&root, XmlLimits::default()));
    let doc = parse(
        &root,
        XmlLimits {
            max_string_units: 1,
            ..XmlLimits::DEFAULT
        },
    );
    assert!(doc.exhausted().is_some());
    let limited = ManifestModel::new(&doc);
    // No element vanished.
    assert_eq!(limited.uses_permissions.len(), full.uses_permissions.len());
    assert_eq!(limited.permissions.len(), full.permissions.len());
    let (full_app, limited_app) = (
        full.application.as_ref().unwrap(),
        limited.application.as_ref().unwrap(),
    );
    let kinds = |app: &droid_manifest::model::Application| -> Vec<ComponentKind> {
        app.components.iter().map(|c| c.kind).collect()
    };
    assert_eq!(kinds(limited_app), kinds(full_app));
    let filters = |app: &droid_manifest::model::Application| -> Vec<(usize, usize)> {
        app.components
            .iter()
            .flat_map(|c| &c.intent_filters)
            .map(|f| {
                (
                    f.actions.len() + f.unknown_actions.len(),
                    f.categories.len() + f.unknown_categories.len(),
                )
            })
            .collect()
    };
    assert_eq!(filters(limited_app), filters(full_app));
    // The values are unknown, never absent.
    assert!(
        limited
            .uses_permissions
            .iter()
            .all(|p| matches!(p.name, Val::Unresolved(Pending::Undecoded(_))))
    );
    assert!(matches!(
        limited_app.components[0].name.value,
        Val::Unresolved(Pending::Undecoded(_))
    ));
    assert!(!limited_app.max_aspect_unknowns.is_empty());

    // Every finding that the full manifest gives is still reported, by rule.
    let rules_of = |doc: &XmlDocument| -> std::collections::BTreeSet<&'static str> {
        findings(doc).iter().map(|f| f.rule).collect()
    };
    let full_rules = rules_of(&parse(&root, XmlLimits::default()));
    let limited_rules = rules_of(&doc);
    for rule in &full_rules {
        assert!(limited_rules.contains(rule), "{rule} vanished");
    }
    assert!(findings(&doc).iter().any(|f| !f.complete()));
}

#[test]
fn every_name_the_model_compares_is_told_from_its_first_characters() {
    // The element names that the model matches, as written in its source:
    // the arms of the matches on element names, and the comparisons with
    // them.
    let source = include_str!("../src/model.rs");
    let mut missing = Vec::new();
    for line in source.lines() {
        let line = line.trim_start();
        if !(line.starts_with("Some(\"") || line.contains("name(")) {
            continue;
        }
        for (index, _) in line.match_indices("Some(\"") {
            let rest = &line[index + 6..];
            let name = &rest[..rest.find('"').unwrap()];
            if !COMPARED_NAMES.contains(&name) {
                missing.push(name.to_string());
            }
        }
    }
    // The alternatives of the arms that bind the tag.
    for line in source.lines().filter(|line| line.contains("tag @ (")) {
        for name in line.split('"').skip(1).step_by(2) {
            if !COMPARED_NAMES.contains(&name) {
                missing.push(name.to_string());
            }
        }
    }
    assert!(source.contains("tag @ (\"uses-permission\""));
    for tag in [
        ComponentKind::Activity,
        ComponentKind::ActivityAlias,
        ComponentKind::Service,
        ComponentKind::Receiver,
        ComponentKind::Provider,
    ]
    .map(ComponentKind::tag)
    {
        if !COMPARED_NAMES.contains(&tag) {
            missing.push(tag.to_string());
        }
    }
    // The attribute names read by name: the first string literal of each
    // call.
    for (index, _) in source.match_indices(".by_name_value(") {
        let rest = &source[index..];
        let start = rest.find('"').unwrap() + 1;
        let name = &rest[start..start + rest[start..].find('"').unwrap()];
        if !COMPARED_NAMES.contains(&name) {
            missing.push(name.to_string());
        }
    }
    assert!(missing.is_empty(), "not in COMPARED_NAMES: {missing:?}");
}
