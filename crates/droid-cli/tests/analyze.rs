// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The whole analysis, from the bytes of a package to its report, on
//! packages built by the code.

#![cfg(test)]

#[path = "../../droid-manifest/tests/support/builder.rs"]
mod builder;
#[path = "../../droid-arsc/tests/support/mod.rs"]
mod table;
#[path = "../../droid-archive/tests/support/mod.rs"]
mod zip;

use std::process::Command;
use std::time::{Duration, Instant};

use builder::{El, V, build, filter, manifest, s};
use droid_cli::{Options, analyze};
use droid_report::{FORMAT, MAX_FINDINGS_PER_RULE, Report, Severity, Source, Status};
use zip::{EntrySpec, ZipBuilder};

const PKG: &str = "com.example.app";

fn apk(root: &El, extra: Vec<EntrySpec>) -> Vec<u8> {
    let mut builder = ZipBuilder::new()
        .entry(EntrySpec::deflated("AndroidManifest.xml", &build(root)))
        .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"));
    for entry in extra {
        builder = builder.entry(entry);
    }
    builder.build()
}

fn simple_app() -> El {
    manifest(PKG, 34)
        .plain("versionCode", V::Int(7))
        .child(El::new("uses-permission").a("name", s("android.permission.CAMERA")))
        .child(
            El::new("application").a("debuggable", V::Bool(true)).child(
                El::new("activity")
                    .a("name", s(".Main"))
                    .a("exported", V::Bool(true))
                    .child(filter(
                        &["android.intent.action.MAIN"],
                        &["android.intent.category.LAUNCHER"],
                    )),
            ),
        )
}

fn statuses(report: &Report) -> Vec<(&str, Status)> {
    report
        .analyses
        .iter()
        .map(|analysis| (analysis.name, analysis.status))
        .collect()
}

#[test]
fn analyzes_a_package() {
    let report = analyze(
        "app.apk",
        &apk(&simple_app(), Vec::new()),
        &Options::default(),
    );
    assert_eq!(
        statuses(&report),
        [
            ("archive", Status::Complete),
            ("resources", Status::NotPerformed),
            ("manifest", Status::Complete),
            ("manifest_rules", Status::Complete)
        ]
    );
    let application = report.application.as_ref().unwrap();
    assert_eq!(application.package.as_deref(), Some(PKG));
    assert_eq!(application.target_sdk.as_deref(), Some("34"));
    let findings = report.findings();
    let rules: Vec<&str> = findings.iter().map(|f| f.rule).collect();
    assert!(
        rules.contains(&"manifest.application.debuggable"),
        "{rules:?}"
    );
    assert!(rules.contains(&"manifest.permission.requested_dangerous"));
    assert!(rules.contains(&"manifest.component.exported_unprotected"));
    // Sorted by severity: the debuggable application comes first.
    assert_eq!(findings[0].rule, "manifest.application.debuggable");
    assert!(
        findings
            .windows(2)
            .all(|pair| pair[0].severity <= pair[1].severity)
    );
}

#[test]
fn json_report_is_versioned_and_deterministic() {
    let data = apk(&simple_app(), Vec::new());
    let first = analyze("app.apk", &data, &Options::default()).to_json();
    let second = analyze("app.apk", &data, &Options::default()).to_json();
    assert_eq!(first, second);
    assert!(first.starts_with(&format!(
        "{{\n  \"format\": \"{FORMAT}\",\n  \"version\": 1,\n"
    )));
    assert!(first.contains("\"rule\": \"manifest.application.debuggable\""));
    assert!(first.contains("\"masvs\": [\n"));
    assert!(first.contains("\"MASTG-TEST-0226\""));
    assert!(first.ends_with("}\n"));
}

#[test]
fn text_from_the_package_is_escaped() {
    let hostile = "com.example\u{1b}[2J\u{202e}app";
    let root = manifest(hostile, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .child(
                El::new("activity")
                    .a("name", s(".A\u{1b}]0;title\u{7}"))
                    .a("exported", V::Bool(true)),
            ),
    );
    let report = analyze(
        "evil\u{1b}.apk",
        &apk(&root, Vec::new()),
        &Options::default(),
    );
    let text = report.to_text();
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains('\u{202e}'));
    assert!(!text.contains('\u{7}'));
    assert!(text.contains("com.example\\u{1b}[2J\\u{202e}app"));
    let json = report.to_json();
    assert!(!json.contains('\u{1b}'));
    assert!(!json.contains('\u{202e}'));
    assert!(json.contains("com.example\\u001b[2J\\u202eapp"));
}

#[test]
fn missing_manifest_is_an_error_finding() {
    let data = ZipBuilder::new()
        .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"))
        .build();
    let report = analyze("app.apk", &data, &Options::default());
    assert_eq!(
        statuses(&report),
        [
            ("archive", Status::Complete),
            ("resources", Status::NotPerformed),
            ("manifest", Status::Failed),
            ("manifest_rules", Status::NotPerformed)
        ]
    );
    let findings = report.findings();
    let finding = findings
        .iter()
        .find(|f| f.rule == "manifest.error.missing")
        .unwrap();
    assert_eq!(finding.source, Source::Error);
    assert_eq!(finding.severity, Severity::Medium);
}

#[test]
fn unreadable_archive_is_an_error_finding() {
    let report = analyze("notes.txt", b"not an archive at all", &Options::default());
    assert_eq!(
        statuses(&report),
        [
            ("archive", Status::Failed),
            ("resources", Status::NotPerformed),
            ("manifest", Status::NotPerformed),
            ("manifest_rules", Status::NotPerformed)
        ]
    );
    assert_eq!(report.findings()[0].rule, "zip.error.eocd_not_found");
}

#[test]
fn limits_are_error_findings() {
    let mut options = Options::default();
    options.xml.max_nodes = 4;
    let report = analyze("app.apk", &apk(&simple_app(), Vec::new()), &options);
    assert_eq!(report.analyses[2].status, Status::Failed);
    let findings = report.findings();
    let finding = findings
        .iter()
        .find(|f| f.rule == "axml.limit.nodes")
        .unwrap();
    assert_eq!(
        finding.evidence.file.as_deref(),
        Some("AndroidManifest.xml")
    );
    assert_eq!(finding.evidence.entry, Some(0));
}

#[test]
fn anomaly_with_a_known_vulnerability_is_critical() {
    let mut name = "lib/arm64-v8a/lib".to_string();
    while name.len() < 65_535 - 3 {
        name.push('a');
    }
    name.push_str(".so");
    let report = analyze(
        "app.apk",
        &apk(&simple_app(), vec![EntrySpec::stored(&name, b"\x7fELF")]),
        &Options::default(),
    );
    let findings = report.findings();
    let finding = findings
        .iter()
        .find(|f| f.rule == "zip.entry.name_length_overflow")
        .unwrap();
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.references.cve, ["CVE-2026-58995"]);
    assert_eq!(finding.evidence.component, Some("native_libraries"));
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[test]
fn informational_anomalies_are_grouped() {
    let report = analyze(
        "app.apk",
        &apk(
            &simple_app(),
            vec![
                EntrySpec::stored("res/a.xml", b"a"),
                EntrySpec::stored("res/A.xml", b"b"),
                EntrySpec::stored("res/b.xml", b"c"),
                EntrySpec::stored("res/B.xml", b"d"),
            ],
        ),
        &Options::default(),
    );
    let findings = report.findings();
    let collisions: Vec<_> = findings
        .iter()
        .filter(|f| f.rule == "zip.entry.case_collision")
        .collect();
    assert_eq!(collisions.len(), 1, "{collisions:#?}");
    assert!(collisions[0].message.starts_with("2 occurrences"));
    assert_eq!(
        collisions[0]
            .evidence
            .details
            .iter()
            .filter(|(name, _)| name == "occurrence")
            .count(),
        2
    );
}

/// A package whose manifest repeats one construction as many times as the
/// default limits allow must not make the report disproportionate: each rule
/// keeps a bounded number of findings, and counts the others.
#[test]
fn repeated_constructions_keep_the_report_bounded() {
    const COMPONENTS: usize = 20_000;
    let activities = (0..COMPONENTS).map(|i| {
        El::new("activity")
            .a("name", s(&format!(".A{i}")))
            .a("exported", V::Bool(true))
            .a("launchMode", V::Int(2))
    });
    let root = manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .children(activities),
    );
    let data = apk(&root, Vec::new());
    let start = Instant::now();
    let report = analyze("app.apk", &data, &Options::default());
    let json = report.to_json();
    let text = report.to_text();
    let elapsed = start.elapsed();
    let exported = report
        .findings()
        .iter()
        .filter(|f| f.rule == "manifest.component.exported_unprotected")
        .count();
    assert_eq!(exported, MAX_FINDINGS_PER_RULE);
    let omitted = report.omitted();
    assert!(omitted.contains(&(
        "manifest.component.exported_unprotected",
        COMPONENTS - MAX_FINDINGS_PER_RULE
    )));
    // Two rules, 256 findings each, about 2.5 KiB of JSON per finding.
    assert!(json.len() < 4 << 20, "{} bytes of JSON", json.len());
    assert!(text.len() < 4 << 20, "{} bytes of text", text.len());
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
}

#[test]
fn command_prints_the_report() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join("droid-cli-analyze-test.apk");
    std::fs::write(&path, apk(&simple_app(), Vec::new())).unwrap();
    let json = Command::new(env!("CARGO_BIN_EXE_droid"))
        .args(["analyze", "--format", "json"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(json.status.success());
    let stdout = String::from_utf8(json.stdout).unwrap();
    assert!(stdout.contains("\"name\": \"droid-cli-analyze-test.apk\""));
    let text = Command::new(env!("CARGO_BIN_EXE_droid"))
        .arg("analyze")
        .arg(&path)
        .output()
        .unwrap();
    assert!(text.status.success());
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("[HIGH] Debuggable application")
    );
    let missing = Command::new(env!("CARGO_BIN_EXE_droid"))
        .args(["analyze", "--format", "json"])
        .arg(dir.join("no-such-file.apk"))
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let bad_format = Command::new(env!("CARGO_BIN_EXE_droid"))
        .args(["analyze", "--format", "xml"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!bad_format.status.success());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn references_resolve_through_the_resource_table() {
    let root = manifest(PKG, 34).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .a("networkSecurityConfig", V::Ref(table::R_NSC))
            .a("debuggable", V::Ref(table::R_DEBUG)),
    );
    let without = analyze("app.apk", &apk(&root, Vec::new()), &Options::default());
    assert!(
        without
            .findings()
            .iter()
            .any(|f| f.rule == "manifest.application.debuggable" && !f.complete())
    );
    let report = analyze(
        "app.apk",
        &apk(
            &root,
            vec![EntrySpec::stored(
                "resources.arsc",
                &table::standard_table(),
            )],
        ),
        &Options::default(),
    );
    assert_eq!(
        statuses(&report),
        [
            ("archive", Status::Complete),
            ("resources", Status::Complete),
            ("manifest", Status::Complete),
            ("manifest_rules", Status::Complete)
        ]
    );
    let findings = report.findings();
    assert!(findings.iter().all(|f| !f.rule.starts_with("arsc.")));
    // @bool/debug is false: the finding no longer holds.
    assert!(
        findings
            .iter()
            .all(|f| f.rule != "manifest.application.debuggable")
    );
    let network = findings
        .iter()
        .find(|f| f.rule == "manifest.network.security_config")
        .unwrap();
    assert!(
        network.resolved[0]
            .value
            .contains("res/xml/network_security_config.xml")
    );
    let rules = &report.analyses[3];
    assert_eq!(
        rules.reason.as_deref(),
        Some("1 finding(s) no longer hold once references are resolved")
    );
    let json = report.to_json();
    assert!(json.contains("\"resolved\""));
    let text = report.to_text();
    assert!(
        text.contains("Resolved: android:networkSecurityConfig references resource 0x7f020000")
    );
}

#[test]
fn an_anomalous_table_is_reported() {
    let mut bytes = table::standard_table();
    // The table claims more packages than it has.
    table::put32(&mut bytes, 8, 2);
    let report = analyze(
        "app.apk",
        &apk(
            &manifest(PKG, 34),
            vec![EntrySpec::stored("resources.arsc", &bytes)],
        ),
        &Options::default(),
    );
    assert_eq!(report.analyses[1].status, Status::Complete);
    let finding = report
        .findings()
        .iter()
        .find(|f| f.rule.starts_with("arsc."))
        .cloned()
        .unwrap();
    assert_eq!(finding.evidence.file.as_deref(), Some("resources.arsc"));
    assert_eq!(finding.title, "Resource table anomaly");
}

#[test]
fn a_table_read_to_the_limits_of_the_reader_is_incomplete_without_an_anomaly() {
    let package = apk(
        &manifest(PKG, 34),
        vec![EntrySpec::stored(
            "resources.arsc",
            &table::standard_table(),
        )],
    );
    let options = Options {
        table: droid_arsc::table::TableLimits {
            max_string_units: 1,
            max_chain_visits: 1,
        },
        ..Options::default()
    };
    let report = analyze("app.apk", &package, &options);
    let resources = &report.analyses[1];
    assert_eq!(resources.name, "resources");
    assert_eq!(resources.status, Status::Incomplete);
    let reason = resources.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("the reader reached its limits: "),
        "{reason}"
    );
    assert!(reason.contains("strings left undecoded"), "{reason}");
    assert!(reason.contains("no longer followed"), "{reason}");
    // The limits measure the work of the reader, not the file.
    assert!(
        report
            .findings()
            .iter()
            .all(|f| !f.rule.starts_with("arsc."))
    );

    let report = analyze("app.apk", &package, &Options::default());
    assert_eq!(report.analyses[1].status, Status::Complete);
}

#[test]
fn a_manifest_read_to_the_limit_of_the_reader_is_incomplete_without_an_anomaly() {
    let package = apk(&manifest(PKG, 34), Vec::new());
    let options = Options {
        xml: droid_axml::xml::XmlLimits {
            max_string_units: 4,
            ..droid_axml::xml::XmlLimits::default()
        },
        ..Options::default()
    };
    let report = analyze("app.apk", &package, &options);
    let manifest = &report.analyses[2];
    assert_eq!(manifest.name, "manifest");
    assert_eq!(manifest.status, Status::Incomplete);
    let reason = manifest.reason.as_deref().unwrap();
    assert!(
        reason.starts_with("the reader reached its limits: "),
        "{reason}"
    );
    // The limit measures the work of the reader, not the document.
    assert!(
        report
            .findings()
            .iter()
            .all(|f| !f.rule.starts_with("axml."))
    );

    let report = analyze("app.apk", &package, &Options::default());
    assert_eq!(report.analyses[2].status, Status::Complete);
}
