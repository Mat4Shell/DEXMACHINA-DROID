// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The rules on the manifest, on manifests built by the code: for each rule,
//! a case that triggers it and a close case that does not.

#![cfg(test)]

#[path = "support/builder.rs"]
mod builder;

use builder::{El, V, build, filter, manifest, s};
use droid_axml::xml::{XmlDocument, XmlLimits};
use droid_manifest::ManifestModel;
use droid_manifest::model::{ComponentKind, ExportReason, TargetSdk};
use droid_manifest::rules::{self, Context, RULES};
use droid_manifest::value::Val;
use droid_report::convert::ElementPaths;
use droid_report::{Finding, Severity};

const PKG: &str = "com.example.app";
const MAIN: &str = "android.intent.action.MAIN";
const LAUNCHER: &str = "android.intent.category.LAUNCHER";
const VIEW: &str = "android.intent.action.VIEW";
const BROWSABLE: &str = "android.intent.category.BROWSABLE";
const DEFAULT: &str = "android.intent.category.DEFAULT";

fn document(root: &El) -> XmlDocument {
    let doc = XmlDocument::parse(&build(root), XmlLimits::default()).unwrap();
    assert!(doc.anomalies().is_empty(), "{:?}", doc.anomalies());
    doc
}

fn findings(root: &El) -> Vec<Finding> {
    let doc = document(root);
    let model = ManifestModel::new(&doc);
    let paths = ElementPaths::new(&doc);
    let context = Context {
        file: "AndroidManifest.xml",
        entry: 0,
        paths: &paths,
    };
    let mut out = Vec::new();
    rules::evaluate(&model, &context, &mut |finding| out.push(finding));
    out
}

fn of<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule == rule).collect()
}

fn one<'a>(findings: &'a [Finding], rule: &str) -> &'a Finding {
    let found = of(findings, rule);
    assert_eq!(found.len(), 1, "{rule}: {findings:#?}");
    found[0]
}

fn none(findings: &[Finding], rule: &str) {
    assert!(of(findings, rule).is_empty(), "{rule}: {findings:#?}");
}

fn detail<'a>(finding: &'a Finding, name: &str) -> Vec<&'a str> {
    finding
        .evidence
        .details
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn app(target: i32, components: impl IntoIterator<Item = El>) -> El {
    manifest(PKG, target).child(
        El::new("application")
            .a("allowBackup", V::Bool(false))
            .children(components),
    )
}

fn activity(name: &str) -> El {
    El::new("activity").a("name", s(name))
}

const EXPORTED: &str = "manifest.component.exported_unprotected";
const WEAK: &str = "manifest.component.exported_weak_permission";

#[test]
fn rules_have_unique_identifiers() {
    let mut ids: Vec<&str> = RULES.iter().map(|rule| rule.id).collect();
    ids.sort_unstable();
    let len = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), len);
    assert!(RULES.iter().all(|rule| rule.id.starts_with("manifest.")
        && !rule.id.starts_with("manifest.error.")));
}

#[test]
fn explicitly_exported_activity_without_permission() {
    let found = findings(&app(34, [activity(".Open").a("exported", V::Bool(true))]));
    let finding = one(&found, EXPORTED);
    assert_eq!(finding.severity, Severity::Low);
    assert!(finding.complete());
    assert_eq!(
        finding.evidence.attribute.as_deref(),
        Some("android:exported")
    );
    assert_eq!(
        finding.evidence.element.as_deref(),
        Some("manifest/application/activity")
    );
    assert_eq!(detail(finding, "name"), ["com.example.app.Open"]);

    let found = findings(&app(34, [activity(".Open").a("exported", V::Bool(false))]));
    none(&found, EXPORTED);
}

#[test]
fn exported_activity_protected_by_a_signature_permission() {
    let root = app(
        34,
        [activity(".Open")
            .a("exported", V::Bool(true))
            .a("permission", s("com.example.app.PRIVATE"))],
    )
    .child(
        El::new("permission")
            .a("name", s("com.example.app.PRIVATE"))
            .a("protectionLevel", V::Int(2)),
    );
    let found = findings(&root);
    none(&found, EXPORTED);
    none(&found, WEAK);
}

#[test]
fn intent_filters_export_by_default() {
    let found = findings(&app(
        30,
        [activity(".Share").child(filter(&["android.intent.action.SEND"], &[DEFAULT]))],
    ));
    let finding = one(&found, EXPORTED);
    assert_eq!(
        detail(finding, "exported"),
        ["no android:exported, and the component has intent filters"]
    );

    // A filter without any action is dropped for an activity...
    let found = findings(&app(
        30,
        [activity(".Share").child(filter(&[], &[DEFAULT]))],
    ));
    none(&found, EXPORTED);
    // ...but kept for a service.
    let found = findings(&app(
        30,
        [El::new("service")
            .a("name", s(".Sync"))
            .child(filter(&[], &[]))],
    ));
    assert_eq!(one(&found, EXPORTED).severity, Severity::Medium);
}

#[test]
fn launcher_activity_is_info() {
    let found = findings(&app(
        34,
        [activity(".Main")
            .a("exported", V::Bool(true))
            .child(filter(&[MAIN], &[LAUNCHER]))],
    ));
    assert_eq!(one(&found, EXPORTED).severity, Severity::Info);
}

#[test]
fn provider_default_depends_on_the_target_sdk() {
    let provider = || {
        El::new("provider")
            .a("name", s(".Data"))
            .a("authorities", s("com.example.data"))
    };
    let found = findings(&app(16, [provider()]));
    let finding = one(&found, EXPORTED);
    assert_eq!(finding.severity, Severity::High);
    assert!(finding.message.contains("read and write"));

    let found = findings(&app(17, [provider()]));
    none(&found, EXPORTED);
}

#[test]
fn uses_sdk_after_application_leaves_the_defaults_at_zero() {
    let root = El::new("manifest")
        .plain("package", s(PKG))
        .child(
            El::new("application").child(
                El::new("provider")
                    .a("name", s(".Data"))
                    .a("authorities", s("com.example.data")),
            ),
        )
        .child(El::new("uses-sdk").a("targetSdkVersion", V::Int(34)));
    let doc = document(&root);
    let model = ManifestModel::new(&doc);
    assert_eq!(model.target_sdk, TargetSdk::Version(34));
    let application = model.application.as_ref().unwrap();
    assert_eq!(application.target_sdk, TargetSdk::Initial);
    assert_eq!(
        application.components[0].export_reason,
        ExportReason::ProviderDefault
    );
    assert_eq!(application.components[0].exported.value, Val::Known(true));
    let found = findings(&root);
    one(&found, EXPORTED);
    let cleartext = one(&found, "manifest.network.cleartext_permitted");
    assert!(detail(cleartext, "target SDK of the package")[0].contains("after the application"));
    let order = one(&found, "manifest.sdk.uses_sdk_after_application");
    assert_eq!(order.severity, Severity::High);
    assert_eq!(detail(order, "impact"), ["divergence"]);
    assert_eq!(
        detail(order, "target SDK at the application element"),
        ["0 (no uses-sdk)"]
    );
    assert_eq!(detail(order, "target SDK of the package"), ["34"]);
    assert_eq!(detail(order, "providers without android:exported"), ["1"]);
    assert_eq!(order.evidence.element.as_deref(), Some("manifest/uses-sdk"));
}

/// The manifest of an old application whose `uses-sdk` comes after the
/// application element, as in seven applications of the F-Droid archive: a
/// launcher activity, a receiver and a provider without `android:exported`,
/// and no attribute of the application that depends on the target SDK
/// version.
fn late_uses_sdk(target: i32, application: El) -> El {
    El::new("manifest")
        .plain("package", s(PKG))
        .child(
            application
                .child(activity(".Main").child(filter(&[MAIN], &[LAUNCHER])))
                .child(
                    El::new("receiver")
                        .a("name", s(".Boot"))
                        .child(filter(&["android.intent.action.BOOT_COMPLETED"], &[])),
                )
                .child(
                    El::new("provider")
                        .a("name", s(".Data"))
                        .a("authorities", s("com.example.data")),
                ),
        )
        .child(
            El::new("uses-sdk")
                .a("minSdkVersion", V::Int(3))
                .a("targetSdkVersion", V::Int(target)),
        )
}

#[test]
fn late_uses_sdk_of_old_applications_changes_no_default() {
    // Targets 4 to 13, as in five of the archived applications: every
    // default that applies holds for 0 as for the declared version.
    for target in [4, 7, 12, 13] {
        let found = findings(&late_uses_sdk(target, El::new("application")));
        let order = one(&found, "manifest.sdk.uses_sdk_after_application");
        assert_eq!(order.severity, Severity::Info, "{target}");
        assert_eq!(detail(order, "impact"), ["informational"]);
        assert!(detail(order, "changed default").is_empty(), "{target}");
        assert!(
            order
                .message
                .contains("No default that applies here differs")
        );
        assert_eq!(detail(order, "providers without android:exported"), ["1"]);
    }
}

#[test]
fn late_uses_sdk_is_high_when_a_default_changes() {
    // At 16, as in the two other archived applications, hardware
    // acceleration is on by default, and at 0 it is off; the other defaults
    // that apply, the provider exported below 17 included, hold for both.
    let found = findings(&late_uses_sdk(16, El::new("application")));
    let order = one(&found, "manifest.sdk.uses_sdk_after_application");
    assert_eq!(order.severity, Severity::High);
    assert_eq!(detail(order, "impact"), ["divergence"]);
    assert_eq!(
        detail(order, "changed default"),
        [
            "android:hardwareAccelerated (1 element(s)): not accelerated for 0 (no uses-sdk), accelerated for 16"
        ]
    );
    // With the attribute set, nothing changes any more.
    let application = El::new("application").a("hardwareAccelerated", V::Bool(true));
    let found = findings(&late_uses_sdk(16, application));
    let order = one(&found, "manifest.sdk.uses_sdk_after_application");
    assert_eq!(order.severity, Severity::Info);
}

#[test]
fn late_uses_sdk_lists_every_changed_default() {
    let found = findings(&late_uses_sdk(34, El::new("application")));
    let order = one(&found, "manifest.sdk.uses_sdk_after_application");
    assert_eq!(order.severity, Severity::High);
    let changed: Vec<&str> = detail(order, "changed default")
        .iter()
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        changed,
        [
            "android:exported",
            "android:usesCleartextTraffic",
            "android:hardwareAccelerated",
            "android:requestLegacyExternalStorage",
            "android:allowAudioPlaybackCapture",
            "android:resizeableActivity",
            "android:maxAspectRatio",
        ]
    );
}

#[test]
fn late_uses_sdk_ignores_the_defaults_that_do_not_apply() {
    // Every attribute set, the provider exported explicitly, a network
    // security configuration that overrides cleartext traffic, and the
    // aspect ratio given by meta-data: a late uses-sdk changes nothing.
    let application = El::new("application")
        .a("networkSecurityConfig", V::Ref(0x7f13_0001))
        .a("hardwareAccelerated", V::Bool(true))
        .a("requestLegacyExternalStorage", V::Bool(false))
        .a("allowAudioPlaybackCapture", V::Bool(false))
        .a("enableOnBackInvokedCallback", V::Bool(false))
        .a("resizeableActivity", V::Bool(true))
        .child(
            El::new("meta-data")
                .a("name", s("android.max_aspect"))
                .a("value", s("2.1")),
        );
    let root = El::new("manifest")
        .plain("package", s(PKG))
        .child(
            application.child(activity(".Main")).child(
                El::new("provider")
                    .a("name", s(".Data"))
                    .a("authorities", s("com.example.data"))
                    .a("exported", V::Bool(false)),
            ),
        )
        .child(El::new("uses-sdk").a("targetSdkVersion", V::Int(36)));
    let found = findings(&root);
    let order = one(&found, "manifest.sdk.uses_sdk_after_application");
    assert_eq!(order.severity, Severity::Info);
    assert!(detail(order, "changed default").is_empty());
    // A reference as process name is ignored at 0 and read at 36.
    let root = El::new("manifest")
        .plain("package", s(PKG))
        .child(El::new("application").a("process", V::Ref(0x7f13_0002)))
        .child(El::new("uses-sdk").a("targetSdkVersion", V::Int(36)));
    let order = one(&findings(&root), "manifest.sdk.uses_sdk_after_application").clone();
    assert!(
        detail(&order, "changed default")
            .iter()
            .any(|line| line.starts_with("android:process (1 element(s)): reference ignored"))
    );
}

#[test]
fn late_uses_sdk_with_an_unresolved_target_keeps_the_worst_case() {
    let root = El::new("manifest")
        .plain("package", s(PKG))
        .child(El::new("application"))
        .child(El::new("uses-sdk").a("targetSdkVersion", V::Ref(0x7f0b_0001)));
    let found = findings(&root);
    let order = one(&found, "manifest.sdk.uses_sdk_after_application");
    assert_eq!(order.severity, Severity::High);
    assert!(!order.unresolved.is_empty());
    assert!(
        detail(order, "changed default")
            .iter()
            .all(|line| line.contains("unknown"))
    );
}

#[test]
fn uses_sdk_before_application_is_not_reported() {
    let found = findings(&app(
        34,
        [El::new("provider")
            .a("name", s(".Data"))
            .a("authorities", s("com.example.data"))],
    ));
    none(&found, "manifest.sdk.uses_sdk_after_application");
    // A second uses-sdk after the application, with the same version,
    // changes nothing.
    let root = app(34, []).child(El::new("uses-sdk").a("targetSdkVersion", V::Int(34)));
    none(&findings(&root), "manifest.sdk.uses_sdk_after_application");
}

#[test]
fn receiver_of_protected_broadcasts_is_low() {
    let receiver = |action: &str| {
        El::new("receiver")
            .a("name", s(".Boot"))
            .a("exported", V::Bool(true))
            .child(filter(&[action], &[]))
    };
    let found = findings(&app(34, [receiver("android.intent.action.BOOT_COMPLETED")]));
    assert_eq!(one(&found, EXPORTED).severity, Severity::Low);
    let found = findings(&app(
        34,
        [receiver("android.appwidget.action.APPWIDGET_UPDATE")],
    ));
    assert_eq!(one(&found, EXPORTED).severity, Severity::Medium);
}

#[test]
fn application_permission_is_inherited_except_by_aliases() {
    let root = manifest(PKG, 34)
        .child(
            El::new("application")
                .a("allowBackup", V::Bool(false))
                .a("permission", s("com.example.app.PRIVATE"))
                .child(activity(".Open").a("exported", V::Bool(true)))
                .child(
                    El::new("activity-alias")
                        .a("name", s(".Alias"))
                        .a("targetActivity", s(".Open"))
                        .a("exported", V::Bool(true)),
                ),
        )
        .child(
            El::new("permission")
                .a("name", s("com.example.app.PRIVATE"))
                .a("protectionLevel", V::Int(2)),
        );
    let found = findings(&root);
    let finding = one(&found, EXPORTED);
    assert_eq!(detail(finding, "component"), ["activity-alias"]);
}

#[test]
fn exported_component_with_an_obtainable_permission() {
    let service = |permission: &str| {
        El::new("service")
            .a("name", s(".Api"))
            .a("exported", V::Bool(true))
            .a("permission", s(permission))
    };
    let declare = |level: i32| {
        El::new("permission")
            .a("name", s("com.example.app.API"))
            .a("protectionLevel", V::Int(level))
    };
    let found = findings(&app(34, [service("com.example.app.API")]).child(declare(0)));
    assert_eq!(one(&found, WEAK).severity, Severity::Medium);
    let found = findings(&app(34, [service("com.example.app.API")]).child(declare(1)));
    assert_eq!(one(&found, WEAK).severity, Severity::Low);
    let found = findings(&app(34, [service("com.other.UNDECLARED")]));
    assert!(detail(one(&found, WEAK), "permission")[0].contains("declared by no package"));
    let found = findings(&app(34, [service("android.permission.BIND_JOB_SERVICE")]));
    none(&found, WEAK);
    none(&found, EXPORTED);
}

#[test]
fn unresolved_exported_attribute_is_incomplete() {
    let found = findings(&app(
        34,
        [activity(".Open").a("exported", V::Ref(0x7f05_0001))],
    ));
    let finding = one(&found, EXPORTED);
    assert!(!finding.complete());
    assert_eq!(finding.unresolved[0].attribute, "android:exported");
    assert_eq!(finding.unresolved[0].reference, 0x7f05_0001);
}

#[test]
fn string_booleans_read_like_typed_array() {
    let found = findings(&app(34, [activity(".A").a("exported", s("TRUE"))]));
    one(&found, EXPORTED);
    // Any other string reads as false, and still counts as a value: no
    // export by intent filters.
    let found = findings(&app(
        30,
        [activity(".A")
            .a("exported", s("yes"))
            .child(filter(&["android.intent.action.SEND"], &[]))],
    ));
    none(&found, EXPORTED);
}

const STRING_BOOLEAN: &str = "manifest.value.non_canonical_boolean";

#[test]
fn boolean_written_as_a_divergent_string() {
    let found = findings(&app(34, [activity(".A").a("exported", s("True"))]));
    let finding = one(&found, STRING_BOOLEAN);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(detail(finding, "impact"), ["divergence"]);
    assert_eq!(detail(finding, "Android reads"), ["false"]);
    assert_eq!(detail(finding, "a lenient reader reads"), ["true"]);
    assert_eq!(
        finding.evidence.attribute.as_deref(),
        Some("android:exported")
    );
    // Android reads it as false: the activity is not exported.
    none(&found, EXPORTED);
    let found = findings(&application(&[("debuggable", s("yes"))]));
    assert_eq!(one(&found, STRING_BOOLEAN).severity, Severity::High);
    none(&found, "manifest.application.debuggable");
}

#[test]
fn boolean_written_as_a_string_that_android_reads_alike() {
    let found = findings(&app(34, [activity(".A").a("exported", s("TRUE"))]));
    let finding = one(&found, STRING_BOOLEAN);
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(detail(finding, "impact"), ["suspicious"]);
    // A typed boolean is canonical.
    none(
        &findings(&app(34, [activity(".A").a("exported", V::Bool(true))])),
        STRING_BOOLEAN,
    );
    // A string on an attribute that the parser does not read as a boolean
    // for this element is not reported.
    none(
        &findings(&app(
            34,
            [activity(".A").a("grantUriPermissions", s("True"))],
        )),
        STRING_BOOLEAN,
    );
}

#[test]
fn provider_granting_uri_permissions() {
    let provider = |exported: bool, grant: bool| {
        El::new("provider")
            .a("name", s("androidx.core.content.FileProvider"))
            .a("authorities", s("com.example.files"))
            .a("exported", V::Bool(exported))
            .a("grantUriPermissions", V::Bool(grant))
    };
    let rule = "manifest.provider.grant_uri_permissions";
    let found = findings(&app(34, [provider(false, true)]));
    assert_eq!(one(&found, rule).severity, Severity::Info);
    let found = findings(&app(34, [provider(true, true)]));
    assert_eq!(one(&found, rule).severity, Severity::Medium);
    let found = findings(&app(34, [provider(false, false)]));
    none(&found, rule);
    let with_path =
        provider(false, false).child(El::new("grant-uri-permission").a("pathPrefix", s("/shared")));
    let found = findings(&app(34, [with_path]));
    assert_eq!(
        detail(one(&found, rule), "grant-uri-permission"),
        ["1 element(s) with a path"]
    );
}

fn application(attrs: &[(&str, V)]) -> El {
    let mut element = El::new("application");
    for (name, value) in attrs {
        element = element.a(name, value.clone());
    }
    manifest(PKG, 34).child(element)
}

#[test]
fn debuggable_application() {
    let rule = "manifest.application.debuggable";
    let found = findings(&application(&[("debuggable", V::Bool(true))]));
    assert_eq!(one(&found, rule).severity, Severity::High);
    none(
        &findings(&application(&[("debuggable", V::Bool(false))])),
        rule,
    );
    none(&findings(&application(&[])), rule);
    let found = findings(&application(&[("debuggable", V::Ref(0x7f05_0002))]));
    assert!(!one(&found, rule).complete());
}

#[test]
fn test_only_application() {
    let rule = "manifest.application.test_only";
    one(
        &findings(&application(&[("testOnly", V::Bool(true))])),
        rule,
    );
    none(
        &findings(&application(&[("testOnly", V::Bool(false))])),
        rule,
    );
}

#[test]
fn backup_allowed_by_default() {
    let rule = "manifest.application.backup_allowed";
    let found = findings(&application(&[]));
    let finding = one(&found, rule);
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(
        detail(finding, "allowBackup"),
        ["android:allowBackup is absent, and defaults to true"]
    );
    none(
        &findings(&application(&[("allowBackup", V::Bool(false))])),
        rule,
    );
    let found = findings(&application(&[(
        "dataExtractionRules",
        V::Ref(0x7f16_0000),
    )]));
    assert_eq!(one(&found, rule).severity, Severity::Info);
}

#[test]
fn cleartext_traffic() {
    let rule = "manifest.network.cleartext_permitted";
    let old = manifest(PKG, 27).child(El::new("application"));
    one(&findings(&old), rule);
    let new = manifest(PKG, 28).child(El::new("application"));
    none(&findings(&new), rule);
    one(
        &findings(&application(&[("usesCleartextTraffic", V::Bool(true))])),
        rule,
    );
    let with_config = findings(&application(&[
        ("usesCleartextTraffic", V::Bool(true)),
        ("networkSecurityConfig", V::Ref(0x7f17_0000)),
    ]));
    none(&with_config, rule);
    let config = one(&with_config, "manifest.network.security_config");
    assert_eq!(config.severity, Severity::Info);
    assert_eq!(detail(config, "networkSecurityConfig"), ["@0x7f170000"]);
    none(
        &findings(&application(&[])),
        "manifest.network.security_config",
    );
}

fn link_activity(
    exported: bool,
    data: &[(&str, &str)],
    categories: &[&str],
    verify: Option<bool>,
) -> El {
    let mut intent = filter(&[VIEW], categories);
    if let Some(verify) = verify {
        intent = intent.a("autoVerify", V::Bool(verify));
    }
    for (scheme, host) in data {
        intent = intent.child(El::new("data").a("scheme", s(scheme)).a("host", s(host)));
    }
    activity(".Link")
        .a("exported", V::Bool(exported))
        .child(intent)
}

const DEEP: &str = "manifest.intent.deep_link";
const UNVERIFIED: &str = "manifest.intent.unverified_app_link";
const VERIFIED: &str = "manifest.intent.verified_app_link";

#[test]
fn deep_links_with_custom_schemes() {
    let found = findings(&app(
        34,
        [link_activity(
            true,
            &[("myapp", "open")],
            &[BROWSABLE, DEFAULT],
            None,
        )],
    ));
    let finding = one(&found, DEEP);
    assert_eq!(detail(finding, "scheme"), ["myapp"]);
    none(&found, UNVERIFIED);
    // Not browsable, or not exported: no deep link.
    none(
        &findings(&app(
            34,
            [link_activity(true, &[("myapp", "open")], &[DEFAULT], None)],
        )),
        DEEP,
    );
    none(
        &findings(&app(
            34,
            [link_activity(
                false,
                &[("myapp", "open")],
                &[BROWSABLE],
                None,
            )],
        )),
        DEEP,
    );
}

#[test]
fn web_links_and_their_verification() {
    let web = [("https", "example.com")];
    let found = findings(&app(
        34,
        [link_activity(true, &web, &[BROWSABLE, DEFAULT], None)],
    ));
    assert_eq!(one(&found, UNVERIFIED).severity, Severity::Medium);
    none(&found, VERIFIED);
    none(&found, DEEP);

    let found = findings(&app(
        34,
        [link_activity(true, &web, &[BROWSABLE, DEFAULT], Some(true))],
    ));
    none(&found, UNVERIFIED);
    one(&found, VERIFIED);

    // A custom scheme in the same filter prevents the verification.
    let mixed = [("https", "example.com"), ("myapp", "x")];
    let found = findings(&app(
        34,
        [link_activity(
            true,
            &mixed,
            &[BROWSABLE, DEFAULT],
            Some(true),
        )],
    ));
    assert!(
        one(&found, UNVERIFIED)
            .message
            .contains("does not verify it")
    );
    none(&found, VERIFIED);
    one(&found, DEEP);
}

fn requesting(names: &[&str]) -> El {
    let mut root = manifest(PKG, 34);
    for name in names {
        root = root.child(El::new("uses-permission").a("name", s(name)));
    }
    root
}

#[test]
fn requested_permissions_by_category() {
    let found = findings(&requesting(&[
        "android.permission.CAMERA",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.INSTALL_PACKAGES",
        "android.permission.INTERNET",
        "com.vendor.permission.SERVICE",
        "android.permission.CAMERA",
    ]));
    let check = |rule: &str, name: &str| {
        let finding = one(&found, rule);
        let listed = detail(finding, "permission");
        assert_eq!(listed.len(), 1, "{rule}: {listed:?}");
        assert!(listed[0].starts_with(name), "{rule}: {listed:?}");
    };
    check(
        "manifest.permission.requested_dangerous",
        "android.permission.CAMERA",
    );
    check(
        "manifest.permission.requested_special_access",
        "android.permission.SYSTEM_ALERT_WINDOW",
    );
    check(
        "manifest.permission.requested_signature",
        "android.permission.INSTALL_PACKAGES",
    );
    check(
        "manifest.permission.requested_normal",
        "android.permission.INTERNET",
    );
    check(
        "manifest.permission.requested_undeclared",
        "com.vendor.permission.SERVICE",
    );
    assert_eq!(
        one(&found, "manifest.permission.requested_special_access").severity,
        Severity::Medium
    );
}

#[test]
fn permission_names_given_as_references_are_ignored() {
    let root = manifest(PKG, 34).child(El::new("uses-permission").a("name", V::Ref(0x7f12_0001)));
    let found = findings(&root);
    assert!(
        found
            .iter()
            .all(|f| !f.rule.starts_with("manifest.permission.requested")),
        "{found:#?}"
    );
}

#[test]
fn custom_permission_with_a_weak_level() {
    let rule = "manifest.permission.weak_protection_level";
    let declare = |level: Option<i32>| {
        let element = El::new("permission").a("name", s(".READ"));
        match level {
            Some(level) => element.a("protectionLevel", V::Int(level)),
            None => element,
        }
    };
    let found = findings(&manifest(PKG, 34).child(declare(None)));
    let finding = one(&found, rule);
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(detail(finding, "permission"), ["com.example.app.READ"]);
    assert_eq!(detail(finding, "protectionLevel"), ["normal (default)"]);
    none(&findings(&manifest(PKG, 34).child(declare(Some(2)))), rule);
    none(
        &findings(&manifest(PKG, 34).child(declare(Some(0x12)))),
        rule,
    );
    let used = app(
        34,
        [El::new("service")
            .a("name", s(".S"))
            .a("permission", s("com.example.app.READ"))],
    )
    .child(declare(Some(1)));
    assert_eq!(one(&findings(&used), rule).severity, Severity::Medium);
}

#[test]
fn task_affinity_of_another_package() {
    let rule = "manifest.task.foreign_affinity";
    let with = |affinity: &str, reparent: bool| {
        app(
            34,
            [activity(".Fake")
                .a("taskAffinity", s(affinity))
                .a("allowTaskReparenting", V::Bool(reparent))],
        )
    };
    assert_eq!(
        one(&findings(&with("com.victim.bank", true)), rule).severity,
        Severity::High
    );
    assert_eq!(
        one(&findings(&with("com.victim.bank", false)), rule).severity,
        Severity::Low
    );
    none(&findings(&with(":secondary", true)), rule);
    none(&findings(&with("com.example.app.secondary", true)), rule);
    none(&findings(&with(".relative.looking", true)), rule);
    none(&findings(&with("", true)), rule);
}

#[test]
fn single_task_activity_with_an_affinity() {
    let rule = "manifest.task.hijackable_launch_mode";
    let found = findings(&app(34, [activity(".Main").a("launchMode", V::Int(2))]));
    let finding = one(&found, rule);
    assert_eq!(finding.severity, Severity::Info);
    assert_eq!(
        detail(finding, "taskAffinity"),
        ["com.example.app (default)"]
    );
    // With an affinity that another package could own, the severity follows
    // the task affinity rule.
    let foreign = |reparent: bool| {
        findings(&app(
            34,
            [activity(".Main")
                .a("launchMode", V::Int(2))
                .a("taskAffinity", s("com.victim.bank"))
                .a("allowTaskReparenting", V::Bool(reparent))],
        ))
    };
    assert_eq!(one(&foreign(false), rule).severity, Severity::Low);
    assert_eq!(one(&foreign(true), rule).severity, Severity::High);
    none(
        &findings(&app(
            34,
            [activity(".Main")
                .a("launchMode", V::Int(2))
                .a("taskAffinity", s(""))],
        )),
        rule,
    );
    none(
        &findings(&app(34, [activity(".Main").a("launchMode", V::Int(1))])),
        rule,
    );
}

#[test]
fn feature_flags_are_reported_as_conditions() {
    let found = findings(&app(
        34,
        [activity(".Beta")
            .a("exported", V::Bool(true))
            .a("featureFlag", s("com.example.flags.beta"))],
    ));
    let finding = one(&found, EXPORTED);
    assert_eq!(
        detail(finding, "feature flag"),
        ["com.example.flags.beta (read only when enabled on the device)"]
    );
}

#[test]
fn components_outside_the_first_application_are_not_read() {
    let root = manifest(PKG, 34)
        .child(activity(".Stray").a("exported", V::Bool(true)))
        .child(El::new("application").a("allowBackup", V::Bool(false)))
        .child(El::new("application").child(activity(".Second").a("exported", V::Bool(true))));
    let doc = document(&root);
    let model = ManifestModel::new(&doc);
    assert!(model.application.as_ref().unwrap().components.is_empty());
    none(&findings(&root), EXPORTED);
}

#[test]
fn alias_takes_the_launch_mode_of_its_target() {
    let root = app(
        34,
        [
            activity(".Main").a("launchMode", V::Int(2)),
            El::new("activity-alias")
                .a("name", s(".Alias"))
                .a("targetActivity", s(".Main")),
        ],
    );
    let doc = document(&root);
    let model = ManifestModel::new(&doc);
    let alias = &model.application.as_ref().unwrap().components[1];
    assert_eq!(alias.kind, ComponentKind::ActivityAlias);
    assert_eq!(alias.launch_mode.value, Val::Known(2));
    assert_eq!(alias.target.as_ref().map(|(_, found)| *found), Some(true));
}
