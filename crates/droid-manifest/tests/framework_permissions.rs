// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Generates `src/framework.rs`, the table of the permissions that the
//! Android framework declares, from `core/res/AndroidManifest.xml` of the
//! Android Open Source Project, with the protection level values of
//! `core/res/res/values/attrs_manifest.xml`.
//!
//! The ignored test reads the files named by `DROID_FRAMEWORK_MANIFEST_XML`
//! and `DROID_ATTRS_MANIFEST_XML` and rewrites the table;
//! `DROID_FRAMEWORK_SOURCE` describes where they come from (branch and
//! commit), and is written in the header of the table.

#![cfg(test)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

const MANIFEST_VAR: &str = "DROID_FRAMEWORK_MANIFEST_XML";
const ATTRS_VAR: &str = "DROID_ATTRS_MANIFEST_XML";
const SOURCE_VAR: &str = "DROID_FRAMEWORK_SOURCE";
const OUTPUT: &str = "src/framework.rs";

fn add(a: usize, b: usize) -> usize {
    a.checked_add(b).unwrap()
}

/// The XML without its comments.
fn strip_comments(xml: &str) -> String {
    let mut out = String::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find("-->").expect("unterminated comment");
        rest = &rest[add(add(start, end), 3)..];
    }
    out.push_str(rest);
    out
}

/// The attributes of a start tag, given the text between its name and `>`.
fn attributes(tag: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut rest = tag;
    while let Some(eq) = rest.find("=\"") {
        let name = rest[..eq].split_whitespace().last().unwrap().to_string();
        let value_start = add(eq, 2);
        let value_end = add(value_start, rest[value_start..].find('"').unwrap());
        map.insert(name, rest[value_start..value_end].to_string());
        rest = &rest[add(value_end, 1)..];
    }
    map
}

/// Every start tag named `name`, with its attributes.
fn tags(xml: &str, name: &str) -> Vec<BTreeMap<String, String>> {
    let open = format!("<{name}");
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[add(start, open.len())..];
        if !after.starts_with(char::is_whitespace) {
            rest = after;
            continue;
        }
        let end = after.find('>').unwrap();
        found.push(attributes(&after[..end]));
        rest = &after[end..];
    }
    found
}

/// The values of the `protectionLevel` flags.
fn protection_flags(attrs: &str) -> BTreeMap<String, i32> {
    let attrs = strip_comments(attrs);
    let start = attrs.find("<attr name=\"protectionLevel\">").unwrap();
    let end = add(start, attrs[start..].find("</attr>").unwrap());
    tags(&attrs[start..end], "flag")
        .into_iter()
        .map(|flag| {
            let value = &flag["value"];
            let value = match value.strip_prefix("0x") {
                Some(hex) => i32::from_str_radix(hex, 16).unwrap(),
                None => value.parse().unwrap(),
            };
            (flag["name"].clone(), value)
        })
        .collect()
}

fn level(text: &str, flags: &BTreeMap<String, i32>) -> i32 {
    text.split('|')
        .map(|name| {
            *flags
                .get(name.trim())
                .unwrap_or_else(|| panic!("unknown protection flag {name}"))
        })
        .fold(0, |level, flag| level | flag)
}

/// Every protected broadcast: actions that only the system can send.
fn protected_broadcasts(manifest: &str) -> Vec<String> {
    let manifest = strip_comments(manifest);
    let mut actions: Vec<String> = tags(&manifest, "protected-broadcast")
        .into_iter()
        .map(|broadcast| broadcast["android:name"].clone())
        .collect();
    actions.sort();
    actions.dedup();
    actions
}

/// Every declared permission: name, protection level, feature flag.
fn parse(manifest: &str, attrs: &str) -> Vec<(String, i32, Option<String>)> {
    let flags = protection_flags(attrs);
    let manifest = strip_comments(manifest);
    let mut permissions: Vec<(String, i32, Option<String>)> = tags(&manifest, "permission")
        .into_iter()
        .map(|permission| {
            let level = permission
                .get("android:protectionLevel")
                .map_or(0, |text| level(text, &flags));
            (
                permission["android:name"].clone(),
                level,
                permission.get("android:featureFlag").cloned(),
            )
        })
        .collect();
    permissions.sort();
    permissions.dedup();
    permissions
}

fn render(
    permissions: &[(String, i32, Option<String>)],
    broadcasts: &[String],
    source: &str,
) -> String {
    let mut out = String::new();
    out.push_str(
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n\
         // Copyright (C) 2026 Mathias EMON (Mat4Shell)\n\
         //\n\
         // The permission names and protection levels below are taken from\n\
         // core/res/AndroidManifest.xml and core/res/res/values/attrs_manifest.xml\n\
         // of the Android Open Source Project\n",
    );
    writeln!(out, "// ({source}),").unwrap();
    out.push_str(
        "// Copyright (C) The Android Open Source Project, licensed under the Apache\n\
         // License, Version 2.0. See THIRD_PARTY_NOTICES.md.\n\
         //\n\
         // Generated by `cargo test -p droid-manifest --test framework_permissions -- --ignored`.\n\
         // Do not edit by hand.\n\n\
         //! Permissions and protected broadcasts declared by the Android framework.\n\n",
    );
    out.push_str(
        "/// Permissions declared by the framework, sorted by name: name, protection\n\
         /// level, and the feature flag that the declaration depends on, if any. A\n\
         /// permission declared differently depending on a feature flag appears once\n\
         /// per declaration.\n",
    );
    out.push_str("pub(crate) const PERMISSIONS: &[(&str, i32, Option<&str>)] = &[\n");
    for (name, level, flag) in permissions {
        match flag {
            Some(flag) => writeln!(out, "    (\"{name}\", {level:#x}, Some(\"{flag}\")),").unwrap(),
            None => writeln!(out, "    (\"{name}\", {level:#x}, None),").unwrap(),
        }
    }
    out.push_str("];\n\n");
    out.push_str(
        "/// Protected broadcasts declared by the framework, sorted: actions that only\n\
         /// the system can send.\n",
    );
    out.push_str("pub(crate) const PROTECTED_BROADCASTS: &[&str] = &[\n");
    for action in broadcasts {
        writeln!(out, "    \"{action}\",").unwrap();
    }
    out.push_str("];\n");
    out
}

#[test]
fn parses_the_framework_permissions() {
    let attrs = r#"
    <attr name="protectionLevel">
        <!-- A comment -->
        <flag name="normal" value="0" />
        <flag name="dangerous" value="1" />
        <flag name="signature" value="2" />
        <flag name="privileged" value="0x10" />
        <flag name="appop" value="0x40" />
    </attr>"#;
    let manifest = r#"
    <!-- <permission android:name="commented.OUT" /> -->
    <permission android:name="android.permission.A"
        android:protectionLevel="dangerous" />
    <permission-group android:name="android.permission-group.G" />
    <permission android:name="android.permission.B"
        android:protectionLevel="signature|privileged"
        android:featureFlag="!a.flag" />
    <permission android:name="android.permission.C" />
    <permission android:name="android.permission.B"
        android:protectionLevel="signature|appop" android:featureFlag="a.flag"/>
    <protected-broadcast android:name="android.intent.action.B" />
    <protected-broadcast android:name="android.intent.action.A" />
    <protected-broadcast android:name="android.intent.action.A" />
"#;
    assert_eq!(
        protected_broadcasts(manifest),
        ["android.intent.action.A", "android.intent.action.B"]
    );
    assert_eq!(
        parse(manifest, attrs),
        [
            ("android.permission.A".to_string(), 1, None),
            (
                "android.permission.B".to_string(),
                0x12,
                Some("!a.flag".to_string())
            ),
            (
                "android.permission.B".to_string(),
                0x42,
                Some("a.flag".to_string())
            ),
            ("android.permission.C".to_string(), 0, None),
        ]
    );
}

#[test]
#[ignore = "rewrites src/framework.rs from DROID_FRAMEWORK_MANIFEST_XML and DROID_ATTRS_MANIFEST_XML"]
fn write_framework_permissions() {
    let manifest = std::env::var_os(MANIFEST_VAR)
        .expect("DROID_FRAMEWORK_MANIFEST_XML names core/res/AndroidManifest.xml");
    let attrs =
        std::env::var_os(ATTRS_VAR).expect("DROID_ATTRS_MANIFEST_XML names attrs_manifest.xml");
    let source = std::env::var(SOURCE_VAR).expect("DROID_FRAMEWORK_SOURCE describes their origin");
    let manifest = std::fs::read_to_string(manifest).unwrap();
    let permissions = parse(&manifest, &std::fs::read_to_string(attrs).unwrap());
    let broadcasts = protected_broadcasts(&manifest);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(OUTPUT);
    std::fs::write(path, render(&permissions, &broadcasts, &source)).unwrap();
}
