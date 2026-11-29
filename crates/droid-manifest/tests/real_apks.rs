// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Checks the manifest reader against real applications and against aapt2.
//!
//! The ignored test reads every `.apk` of the directory named by
//! `DROID_REAL_APKS_DIR`, and requires that the manifest is read without any
//! anomaly and that the tree, printed the way `aapt2 dump xmltree` prints it,
//! is identical to what the aapt2 binary named by `DROID_AAPT2` prints. No
//! application is part of the repository: download them, for instance from
//! F-Droid, before running it.

#![cfg(test)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use droid_archive::Limits;
use droid_archive::zip::ZipArchive;
use droid_axml::xml::{Child, Element, NodeKind, Value, XmlDocument, XmlLimits};
use droid_manifest::{MANIFEST_NAME, read_manifest};

const APKS_VAR: &str = "DROID_REAL_APKS_DIR";
const AAPT2_VAR: &str = "DROID_AAPT2";

/// The tree that aapt2 builds from Android's parser: namespace declarations
/// attach to the next element, and the last top-level element is the root.
struct Tree<'a> {
    doc: &'a XmlDocument,
    namespaces: Vec<Vec<(String, String, u32)>>,
}

impl<'a> Tree<'a> {
    fn new(doc: &'a XmlDocument) -> Self {
        let mut namespaces = vec![Vec::new(); doc.elements().len()];
        let mut pending = Vec::new();
        for node in doc.nodes() {
            match node.kind {
                NodeKind::StartNamespace { prefix, uri } => pending.push((
                    doc.string_ref(prefix).unwrap_or_default().to_string(),
                    doc.string_ref(uri).unwrap_or_default().to_string(),
                    node.line,
                )),
                NodeKind::StartElement { element } => {
                    namespaces[element] = std::mem::take(&mut pending);
                }
                _ => {}
            }
        }
        Self { doc, namespaces }
    }

    fn print(&self) -> String {
        let mut out = String::new();
        if let Some(&root) = self.doc.roots().last() {
            self.element(&mut out, root, 0);
        }
        out
    }

    fn element(&self, out: &mut String, index: usize, mut depth: usize) {
        let doc = self.doc;
        let element = &doc.elements()[index];
        for (prefix, uri, line) in &self.namespaces[index] {
            writeln!(out, "{}N: {prefix}={uri} (line={line})", indent(depth)).unwrap();
            depth = deeper(depth, 1);
        }
        let namespace = doc.string_ref(element.namespace).unwrap_or_default();
        let namespace = if namespace.is_empty() {
            String::new()
        } else {
            format!("{namespace}:")
        };
        let name = doc.string_ref(element.name).unwrap_or_default();
        writeln!(
            out,
            "{}E: {namespace}{name} (line={})",
            indent(depth),
            element.line
        )
        .unwrap();
        self.attributes(out, element, deeper(depth, 1));
        for child in &element.children {
            match *child {
                Child::Element(child) => self.element(out, child, deeper(depth, 2)),
                Child::Text(node) => {
                    if let NodeKind::Text { text, .. } = doc.nodes()[node].kind {
                        let text = doc.string_ref(text).unwrap_or_default();
                        let text = text
                            .replace('\\', "\\\\")
                            .replace('\n', "\\n")
                            .replace('"', "\\\"");
                        writeln!(out, "{}T: '{text}'", indent(deeper(depth, 2))).unwrap();
                    }
                }
            }
        }
    }

    fn attributes(&self, out: &mut String, element: &Element, depth: usize) {
        let doc = self.doc;
        for attribute in &element.attributes {
            let namespace = doc.string_ref(attribute.namespace).unwrap_or_default();
            write!(out, "{}A: ", indent(depth)).unwrap();
            if !namespace.is_empty() {
                write!(out, "{namespace}:").unwrap();
            }
            out.push_str(doc.string_ref(attribute.name).unwrap_or_default());
            let map_id = attribute
                .name
                .and_then(|name| doc.resource_map().get(name as usize).copied())
                .unwrap_or(0);
            if map_id > 0 {
                write!(out, "({map_id:#010x})").unwrap();
            }
            out.push('=');
            let raw = doc.string_ref(attribute.raw_value).unwrap_or_default();
            let value = attribute.value;
            let compiled = value.data_type != droid_axml::xml::TYPE_STRING
                || attribute.raw_value != Some(value.data);
            if compiled {
                out.push_str(&pretty(doc, value));
            } else {
                write!(out, "\"{raw}\"").unwrap();
            }
            if !raw.is_empty() {
                write!(out, " (Raw: \"{raw}\")").unwrap();
            }
            out.push('\n');
        }
    }
}

fn deeper(depth: usize, levels: usize) -> usize {
    depth.checked_add(levels).unwrap()
}

fn indent(depth: usize) -> String {
    "  ".repeat(depth)
}

/// The way aapt2 prints a compiled value.
fn pretty(doc: &XmlDocument, value: Value) -> String {
    let data = value.data;
    match value.data_type {
        0x03 => format!("\"{}\"", doc.string(data).unwrap_or_default()),
        0x01 | 0x07 => {
            if data == 0 {
                "@null".to_string()
            } else {
                format!("@{data:#010x}")
            }
        }
        0x02 | 0x08 => {
            if data == 0 {
                "?null".to_string()
            } else {
                format!("?{data:#010x}")
            }
        }
        0x00 => if data == 1 { "@empty" } else { "@null" }.to_string(),
        0x10 => format!("{}", data.cast_signed()),
        0x11 => format!("{data:#010x}"),
        0x12 => (if data != 0 { "true" } else { "false" }).to_string(),
        0x1c..=0x1f => format!("#{data:08x}"),
        0x04 => format_float(f32::from_bits(data)),
        other => panic!("value type {other:#04x} not handled by the test printer"),
    }
}

/// `%g`, `%.0f` or `%e`, as aapt2 chooses for floats.
fn format_float(f: f32) -> String {
    let f = f64::from(f);
    if f == f.trunc() && f.abs() < 9.2e18 && f.abs() >= 1e-10 {
        return format!("{f:.0}");
    }
    let exponent = f.abs().log10().floor();
    if (-4.0..6.0).contains(&exponent) {
        let decimals = (0u8..=9)
            .find(|d| f64::from(*d) == 5.0 - exponent)
            .map(usize::from)
            .unwrap();
        let text = format!("{f:.decimals$}");
        let text = text.trim_end_matches('0').trim_end_matches('.');
        return text.to_string();
    }
    panic!("float {f} not handled by the test printer")
}

fn aapt2_tree(aapt2: &Path, apk: &Path) -> String {
    let output = Command::new(aapt2)
        .args(["dump", "xmltree", "--file", MANIFEST_NAME])
        .arg(apk)
        .output()
        .unwrap();
    assert!(output.status.success(), "aapt2 failed on {}", apk.display());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn float_format_follows_aapt2() {
    assert_eq!(format_float(9.9), "9.9");
    assert_eq!(format_float(2.0), "2");
    assert_eq!(format_float(0.5), "0.5");
}

#[test]
#[ignore = "needs real applications in DROID_REAL_APKS_DIR and aapt2 in DROID_AAPT2"]
fn real_manifests_match_aapt2() {
    let dir = PathBuf::from(std::env::var_os(APKS_VAR).expect("DROID_REAL_APKS_DIR"));
    let aapt2 = PathBuf::from(std::env::var_os(AAPT2_VAR).expect("DROID_AAPT2"));
    let mut apks: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "apk"))
        .collect();
    apks.sort();
    assert!(!apks.is_empty(), "no .apk in {}", dir.display());
    let mut failures = Vec::new();
    for apk in &apks {
        let data = std::fs::read(apk).unwrap();
        let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
        let manifest = read_manifest(&archive, XmlLimits::default()).unwrap();
        let name = apk.file_name().unwrap().to_string_lossy().into_owned();
        let doc = &manifest.document;
        for anomaly in doc.anomalies() {
            failures.push(format!("{name}: {anomaly}"));
        }
        for anomaly in &manifest.read_anomalies {
            failures.push(format!("{name}: {anomaly}"));
        }
        let ours = Tree::new(doc).print();
        let theirs = aapt2_tree(&aapt2, apk);
        if ours != theirs {
            let line = ours
                .lines()
                .zip(theirs.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| ours.lines().count().min(theirs.lines().count()));
            failures.push(format!(
                "{name}: tree differs from aapt2 at line {}:\n  ours:  {:?}\n  aapt2: {:?}",
                line + 1,
                ours.lines().nth(line),
                theirs.lines().nth(line)
            ));
        }
        let entry = &archive.entries()[manifest.entry];
        let attributes = doc.elements().iter().map(|e| e.attributes.len());
        println!(
            "{name}: {} bytes, {} nodes, {} elements, {} attributes, {} at most per element, \
             {} UTF-16 units, {} bytes of footprint, identical to aapt2: {}",
            entry.uncompressed_size,
            doc.nodes().len(),
            doc.elements().len(),
            attributes.clone().sum::<usize>(),
            attributes.max().unwrap_or(0),
            doc.decoded_units(),
            doc.footprint(),
            ours == theirs
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
