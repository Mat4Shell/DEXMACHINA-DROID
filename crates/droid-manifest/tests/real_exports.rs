// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Checks the export status of every component of real applications against
//! a second, independent derivation from what `aapt2 dump xmltree` prints.
//!
//! The ignored test reads every `.apk` of the directory named by
//! `DROID_REAL_APKS_DIR`, builds the semantic model of its manifest, and
//! compares the components and their export status with those derived from
//! the tree that the aapt2 binary named by `DROID_AAPT2` prints, by the rules
//! of the package parser: `android:exported` when present; otherwise, for a
//! provider, a target SDK version below 17, and for the other components, at
//! least one intent filter, without counting the filters of activities,
//! aliases and receivers that declare no action. No application is part of
//! the repository.

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::process::Command;

use droid_archive::Limits;
use droid_archive::zip::ZipArchive;
use droid_axml::xml::XmlLimits;
use droid_manifest::ManifestModel;
use droid_manifest::model::ComponentKind;
use droid_manifest::read_manifest;
use droid_manifest::value::Val;

const APKS_VAR: &str = "DROID_REAL_APKS_DIR";
const AAPT2_VAR: &str = "DROID_AAPT2";

/// An element of the aapt2 tree: its name and its attributes by name, with
/// their printed value.
struct Node {
    name: String,
    attributes: Vec<(String, String)>,
    children: Vec<Node>,
}

impl Node {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| value.as_str())
    }

    fn elements<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |child| child.name == name)
    }
}

/// Parses the output of `aapt2 dump xmltree`: elements (`E:`) and their
/// attributes (`A:`) nest by indentation; namespace lines (`N:`) add a level.
fn parse_tree(text: &str) -> Node {
    // A stack of (indentation, node); the bottom is a synthetic document.
    let mut stack: Vec<(usize, Node, bool)> = vec![(
        0,
        Node {
            name: String::new(),
            attributes: Vec::new(),
            children: Vec::new(),
        },
        true,
    )];
    fn close(stack: &mut Vec<(usize, Node, bool)>) {
        let (_, node, is_element) = stack.pop().unwrap();
        let parent = stack.last_mut().unwrap();
        if is_element {
            parent.1.children.push(node);
        } else {
            parent.1.children.extend(node.children);
        }
    }
    for line in text.lines() {
        let indent = line
            .len()
            .checked_sub(line.trim_start().len())
            .unwrap()
            .checked_add(1)
            .unwrap();
        let content = line.trim_start();
        if let Some(rest) = content.strip_prefix("A: ") {
            let (key, value) = rest.split_once('=').unwrap();
            let key = key.split('(').next().unwrap();
            let name = key.rsplit(':').next().unwrap().to_string();
            let value = value
                .split(" (Raw")
                .next()
                .unwrap()
                .trim_matches('"')
                .to_string();
            stack.last_mut().unwrap().1.attributes.push((name, value));
            continue;
        }
        let (name, is_element) = if let Some(rest) = content.strip_prefix("E: ") {
            (rest.split(' ').next().unwrap().to_string(), true)
        } else if content.starts_with("N: ") {
            (String::new(), false)
        } else {
            continue;
        };
        while stack.len() > 1 && stack.last().unwrap().0 >= indent {
            close(&mut stack);
        }
        stack.push((
            indent,
            Node {
                name,
                attributes: Vec::new(),
                children: Vec::new(),
            },
            is_element,
        ));
    }
    while stack.len() > 1 {
        close(&mut stack);
    }
    let mut document = stack.pop().unwrap().1;
    document.children.pop().unwrap()
}

/// What an export status is: `true`, `false`, or a reference.
fn oracle_exports(root: &Node) -> Vec<(String, String)> {
    let mut target = 0i64;
    let mut out = Vec::new();
    let mut seen_application = false;
    for child in &root.children {
        match child.name.as_str() {
            "uses-sdk" => {
                let value = child
                    .attribute("targetSdkVersion")
                    .or_else(|| child.attribute("minSdkVersion"))
                    .unwrap_or("1");
                target = value.parse().unwrap_or(10_000);
            }
            "application" if !seen_application => {
                seen_application = true;
                for component in &child.children {
                    let kind = component.name.as_str();
                    if ![
                        "activity",
                        "activity-alias",
                        "service",
                        "receiver",
                        "provider",
                    ]
                    .contains(&kind)
                    {
                        continue;
                    }
                    let exported = match component.attribute("exported") {
                        Some(value) if value.starts_with('@') => value.to_string(),
                        Some(value) => (value == "true").to_string(),
                        None if kind == "provider" => (target < 17).to_string(),
                        None => {
                            let counted = component.elements("intent-filter").filter(|filter| {
                                kind == "service"
                                    || filter
                                        .elements("action")
                                        .any(|action| action.attribute("name").is_some())
                            });
                            (counted.count() > 0).to_string()
                        }
                    };
                    out.push((kind.to_string(), exported));
                }
            }
            _ => {}
        }
    }
    out
}

fn model_exports(model: &ManifestModel) -> Vec<(String, String)> {
    model
        .application
        .iter()
        .flat_map(|application| &application.components)
        .map(|component| {
            let exported = match &component.exported.value {
                Val::Known(value) => value.to_string(),
                Val::Unresolved(reference) => format!("@0x{reference:08x}"),
                Val::Invalid(reason) => format!("invalid: {reason}"),
            };
            let kind = match component.kind {
                ComponentKind::Activity => "activity",
                ComponentKind::ActivityAlias => "activity-alias",
                ComponentKind::Service => "service",
                ComponentKind::Receiver => "receiver",
                ComponentKind::Provider => "provider",
            };
            (kind.to_string(), exported)
        })
        .collect()
}

fn aapt2_tree(aapt2: &Path, apk: &Path) -> String {
    let output = Command::new(aapt2)
        .args(["dump", "xmltree", "--file", "AndroidManifest.xml"])
        .arg(apk)
        .output()
        .unwrap();
    assert!(output.status.success(), "aapt2 failed on {}", apk.display());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn parses_the_aapt2_tree() {
    let text = "N: android=http://schemas.android.com/apk/res/android (line=0)\n  E: manifest (line=2)\n    A: package=\"a.b\" (Raw: \"a.b\")\n    E: uses-sdk (line=3)\n      A: http://schemas.android.com/apk/res/android:targetSdkVersion(0x01010270)=36\n    E: application (line=4)\n      E: activity (line=5)\n        A: http://schemas.android.com/apk/res/android:name(0x01010003)=\"a.b.C\" (Raw: \"a.b.C\")\n        E: intent-filter (line=6)\n          E: action (line=7)\n            A: http://schemas.android.com/apk/res/android:name(0x01010003)=\"android.intent.action.MAIN\" (Raw: \"android.intent.action.MAIN\")\n      E: service (line=9)\n        E: intent-filter (line=10)\n      E: provider (line=11)\n        A: http://schemas.android.com/apk/res/android:exported(0x01010010)=@0x7f050001\n";
    let root = parse_tree(text);
    assert_eq!(root.name, "manifest");
    assert_eq!(
        oracle_exports(&root),
        [
            ("activity".to_string(), "true".to_string()),
            ("service".to_string(), "true".to_string()),
            ("provider".to_string(), "@0x7f050001".to_string()),
        ]
    );
}

#[test]
#[ignore = "needs DROID_REAL_APKS_DIR, a directory of APK files, and DROID_AAPT2, the aapt2 binary"]
fn export_status_matches_an_independent_derivation() {
    let dir = PathBuf::from(std::env::var_os(APKS_VAR).expect("DROID_REAL_APKS_DIR"));
    let aapt2 = PathBuf::from(std::env::var_os(AAPT2_VAR).expect("DROID_AAPT2"));
    let mut apks: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "apk"))
        .collect();
    apks.sort();
    assert!(!apks.is_empty(), "no APK in {}", dir.display());
    let mut total = 0usize;
    let mut exported = 0usize;
    for apk in &apks {
        let data = std::fs::read(apk).unwrap();
        let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
        let manifest = read_manifest(&archive, XmlLimits::default()).unwrap();
        let model = ManifestModel::new(&manifest.document);
        let ours = model_exports(&model);
        let theirs = oracle_exports(&parse_tree(&aapt2_tree(&aapt2, apk)));
        assert_eq!(ours, theirs, "export status differs for {}", apk.display());
        total = total.checked_add(ours.len()).unwrap();
        exported = exported
            .checked_add(ours.iter().filter(|(_, e)| e == "true").count())
            .unwrap();
        println!(
            "{}: {} components, {} exported",
            apk.file_name().unwrap().to_string_lossy(),
            ours.len(),
            ours.iter().filter(|(_, e)| e == "true").count()
        );
    }
    println!(
        "{} applications, {total} components, {exported} exported",
        apks.len()
    );
}
