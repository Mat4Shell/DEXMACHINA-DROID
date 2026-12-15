// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Checks the starting corpus of the fuzzing target of the whole analysis,
//! and writes it to disk for the nightly fuzzing workflow.

#![cfg(test)]

#[path = "../../droid-manifest/tests/support/builder.rs"]
mod builder;
#[path = "../../droid-arsc/tests/support/mod.rs"]
mod table;
#[path = "../../droid-archive/tests/support/mod.rs"]
mod zip;

use std::collections::HashSet;
use std::path::PathBuf;

use builder::{El, V, build, filter, manifest, s};
use droid_cli::{Options, analyze};
use droid_report::{Source, Status};
use zip::{EntrySpec, ZipBuilder};

/// Directory the ignored test writes the seeds to.
const SEEDS_DIR_VAR: &str = "DROID_FUZZ_SEEDS_DIR";
/// The largest seed, below the `max_len` of the fuzzing workflow.
const MAX_SEED_LEN: usize = 64 * 1024;
const PKG: &str = "com.example.app";

fn apk(root: &El) -> Vec<u8> {
    ZipBuilder::new()
        .entry(EntrySpec::deflated("AndroidManifest.xml", &build(root)))
        .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"))
        .build()
}

/// A package whose resource table is `table`.
fn apk_with_table(root: &El, table: &[u8]) -> Vec<u8> {
    ZipBuilder::new()
        .entry(EntrySpec::deflated("AndroidManifest.xml", &build(root)))
        .entry(EntrySpec::stored("resources.arsc", table))
        .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"))
        .build()
}

fn app(target: i32, attrs: &[(&str, V)], components: Vec<El>) -> El {
    let mut application = El::new("application");
    for (name, value) in attrs {
        application = application.a(name, value.clone());
    }
    manifest(PKG, target).child(application.children(components))
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let activity = |name: &str| El::new("activity").a("name", s(name));
    let link = |scheme: &str, verify: bool| {
        activity(".Link").a("exported", V::Bool(true)).child(
            filter(
                &["android.intent.action.VIEW"],
                &["android.intent.category.BROWSABLE"],
            )
            .a("autoVerify", V::Bool(verify))
            .child(
                El::new("data")
                    .a("scheme", s(scheme))
                    .a("host", s("example.com")),
            ),
        )
    };
    let provider = El::new("provider")
        .a("name", s(".Data"))
        .a("authorities", s("com.example.data"))
        .a("grantUriPermissions", V::Bool(true))
        .child(El::new("grant-uri-permission").a("pathPrefix", s("/shared")));
    vec![
        (
            "launcher.apk",
            apk(&app(
                34,
                &[],
                vec![activity(".Main").a("exported", V::Bool(true)).child(filter(
                    &["android.intent.action.MAIN"],
                    &["android.intent.category.LAUNCHER"],
                ))],
            )),
        ),
        (
            "implicit-export.apk",
            apk(&app(
                30,
                &[],
                vec![
                    activity(".Share").child(filter(&["android.intent.action.SEND"], &[])),
                    El::new("service")
                        .a("name", s(".Sync"))
                        .child(filter(&[], &[])),
                    El::new("receiver")
                        .a("name", s(".Boot"))
                        .child(filter(&["android.intent.action.BOOT_COMPLETED"], &[])),
                ],
            )),
        ),
        (
            "legacy-provider.apk",
            apk(&app(16, &[], vec![provider.clone()])),
        ),
        (
            "debuggable.apk",
            apk(&app(
                27,
                &[
                    ("debuggable", V::Bool(true)),
                    ("testOnly", V::Bool(true)),
                    ("usesCleartextTraffic", V::Bool(true)),
                ],
                Vec::new(),
            )),
        ),
        (
            "network-config.apk",
            apk(&app(
                34,
                &[
                    ("networkSecurityConfig", V::Ref(0x7f17_0000)),
                    ("dataExtractionRules", V::Ref(0x7f16_0000)),
                ],
                Vec::new(),
            )),
        ),
        (
            "links.apk",
            apk(&app(
                34,
                &[],
                vec![link("https", false), link("myapp", true)],
            )),
        ),
        (
            "permissions.apk",
            apk(&manifest(PKG, 34)
                .child(El::new("uses-permission").a("name", s("android.permission.CAMERA")))
                .child(
                    El::new("uses-permission")
                        .a("name", s("android.permission.SYSTEM_ALERT_WINDOW")),
                )
                .child(
                    El::new("uses-permission")
                        .a("name", s("com.vendor.permission.X"))
                        .a("maxSdkVersion", V::Int(28)),
                )
                .child(
                    El::new("permission")
                        .a("name", s(".READ"))
                        .a("protectionLevel", V::Int(1)),
                )
                .child(
                    El::new("application")
                        .a("permission", s("com.example.app.READ"))
                        .child(
                            El::new("service")
                                .a("name", s(".Api"))
                                .a("exported", V::Bool(true)),
                        )
                        .child(
                            El::new("activity-alias")
                                .a("name", s(".Alias"))
                                .a("targetActivity", s(".Missing"))
                                .a("exported", V::Bool(true)),
                        ),
                )),
        ),
        (
            "tasks.apk",
            apk(&app(
                34,
                &[("taskAffinity", s("com.victim.bank"))],
                vec![
                    activity(".Fake").a("allowTaskReparenting", V::Bool(true)),
                    activity(".Main").a("launchMode", V::Int(2)),
                ],
            )),
        ),
        (
            "references.apk",
            apk(&app(
                34,
                &[("debuggable", V::Ref(0x7f05_0001))],
                vec![
                    activity(".A")
                        .a("exported", V::Ref(0x7f05_0002))
                        .a("permission", V::Ref(0x7f12_0003)),
                    provider.a("exported", V::Ref(0x7f05_0004)),
                ],
            )),
        ),
        (
            "resources.apk",
            apk_with_table(
                &app(
                    34,
                    &[
                        ("debuggable", V::Ref(table::R_DEBUG)),
                        ("networkSecurityConfig", V::Ref(table::R_NSC)),
                    ],
                    vec![
                        activity(".A")
                            .a("exported", V::Bool(true))
                            .a("permission", V::Ref(table::R_APP_NAME)),
                        activity(".B").a("exported", V::Ref(0x7f09_0000)),
                    ],
                ),
                &table::standard_table(),
            ),
        ),
        (
            "hostile-table.apk",
            apk_with_table(
                &app(
                    34,
                    &[("debuggable", V::Ref(table::R_LABEL))],
                    vec![activity(".A").a("exported", V::Ref(table::R_THEME))],
                ),
                &table::seeds::all()
                    .into_iter()
                    .find(|(name, _)| *name == "reference_cycle.arsc")
                    .unwrap()
                    .1,
            ),
        ),
        (
            "uses-sdk-after-application.apk",
            apk(&El::new("manifest")
                .plain("package", s(PKG))
                .child(
                    El::new("application").child(
                        El::new("provider")
                            .a("name", s(".P"))
                            .a("authorities", s("p")),
                    ),
                )
                .child(El::new("uses-sdk").a("targetSdkVersion", V::Int(34)))),
        ),
        (
            "uses-sdk-after-application-old.apk",
            apk(&El::new("manifest")
                .plain("package", s(PKG))
                .child(
                    El::new("application")
                        .a("process", V::Ref(0x7f13_0000))
                        .child(El::new("activity").a("name", s(".Main")))
                        .child(
                            El::new("provider")
                                .a("name", s(".P"))
                                .a("authorities", s("p")),
                        ),
                )
                .child(El::new("uses-sdk").a("targetSdkVersion", V::Int(12)))),
        ),
        (
            "feature-flags.apk",
            apk(&app(
                34,
                &[],
                vec![
                    activity(".Beta")
                        .a("exported", V::Bool(true))
                        .a("featureFlag", s("!com.example.flags.beta")),
                ],
            )),
        ),
        (
            "string-booleans.apk",
            apk(&app(
                34,
                &[("debuggable", s("True")), ("allowBackup", s(""))],
                vec![activity(".A").a("exported", s("yes"))],
            )),
        ),
        (
            "no-manifest.apk",
            ZipBuilder::new()
                .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"))
                .build(),
        ),
        (
            "case-collisions.apk",
            ZipBuilder::new()
                .entry(EntrySpec::stored(
                    "AndroidManifest.xml",
                    &build(&app(34, &[], Vec::new())),
                ))
                .entry(EntrySpec::stored("res/a.xml", b"a"))
                .entry(EntrySpec::stored("res/A.xml", b"b"))
                .build(),
        ),
    ]
}

#[test]
fn seeds_are_distinct_and_analyzed() {
    let mut names = HashSet::new();
    let mut contents = HashSet::new();
    for (name, data) in seeds() {
        assert!(names.insert(name), "duplicate seed name {name}");
        assert!(contents.insert(data.clone()), "duplicate seed {name}");
        assert!(data.len() <= MAX_SEED_LEN, "{name} is {} bytes", data.len());
        let report = analyze(name, &data, &Options::default());
        assert_eq!(report.analyses[0].status, Status::Complete, "{name}");
        if name != "no-manifest.apk" {
            assert_ne!(report.analyses[3].status, Status::NotPerformed, "{name}");
            assert!(
                report.findings().iter().any(|f| f.source == Source::Rule),
                "{name} has no finding of a rule"
            );
        }
    }
}

#[test]
#[ignore = "writes files; run by the fuzzing workflow with DROID_FUZZ_SEEDS_DIR set"]
fn write_fuzz_seeds() {
    let dir = PathBuf::from(
        std::env::var_os(SEEDS_DIR_VAR).expect("DROID_FUZZ_SEEDS_DIR names the output directory"),
    );
    std::fs::create_dir_all(&dir).unwrap();
    for (name, data) in seeds() {
        std::fs::write(dir.join(name), data).unwrap();
    }
}
