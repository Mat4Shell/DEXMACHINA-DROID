// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Checks the resource table reader and the resolution of the references of
//! the manifest against real applications and against aapt2.
//!
//! The ignored test reads every `.apk` of the directory named by
//! `DROID_REAL_APKS_DIR`. It requires that the resource table is read without
//! any anomaly but cycles of map parents that the output of aapt2 confirms,
//! and that every reference of the manifest to the package
//! resolves to what an independent selection computes from the output of
//! `aapt2 dump resources`, with the aapt2 binary named by `DROID_AAPT2`: for
//! each version of Android the resolver looks up, the configuration with the
//! highest version qualifier that does not exceed it, references followed by
//! name. Resources with density variants are left out of the comparison, as
//! their selection is not reimplemented here. It prints how many findings the
//! resolution completes. No application is part of the repository: download
//! them, for instance from F-Droid, before running it.

#![cfg(test)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use droid_archive::Limits;
use droid_archive::zip::ZipArchive;
use droid_arsc::table::{AnomalyKind, ResourceTable, TableLimits, Version};
use droid_axml::xml::XmlLimits;
use droid_manifest::model::TargetSdk;
use droid_manifest::resources::{self, Outcome, Reason, Resolver, Table};
use droid_manifest::rules::Context;
use droid_manifest::{ManifestModel, read_manifest};
use droid_report::convert::ElementPaths;

const APKS_VAR: &str = "DROID_REAL_APKS_DIR";
const AAPT2_VAR: &str = "DROID_AAPT2";
const MAX_LOOKUPS: usize = 21;

/// The resources that aapt2 prints: each identifier with its values, by
/// configuration, and each name with its identifier.
struct Dump {
    values: HashMap<u32, Vec<(String, String)>>,
    names: HashMap<String, u32>,
    parents: HashMap<u32, Vec<(String, u32)>>,
}

fn dump(aapt2: &Path, apk: &Path) -> Dump {
    let output = Command::new(aapt2)
        .args(["dump", "resources"])
        .arg(apk)
        .output()
        .unwrap();
    assert!(output.status.success(), "aapt2 failed on {}", apk.display());
    let text = String::from_utf8_lossy(&output.stdout);
    let mut values: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    let mut names = HashMap::new();
    let mut parents: HashMap<u32, Vec<(String, u32)>> = HashMap::new();
    let mut current = None;
    // A string with line breaks spans several lines: the value continues
    // until its closing quote.
    let mut open: Option<(u32, usize)> = None;
    for line in text.lines() {
        if let Some((id, index)) = open {
            if let Some(value) = values.get_mut(&id).and_then(|list| list.get_mut(index)) {
                value.1.push('\n');
                // aapt2 indents the following lines like the first.
                value
                    .1
                    .push_str(line.strip_prefix("      ").unwrap_or(line));
                if line.ends_with('"') {
                    open = None;
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("    resource 0x") {
            let mut parts = rest.split_whitespace();
            let id = u32::from_str_radix(parts.next().unwrap(), 16).unwrap();
            names.insert(parts.next().unwrap().to_string(), id);
            current = Some(id);
        } else if let Some(rest) = line.strip_prefix("      (") {
            let Some(id) = current else { continue };
            let Some((config, value)) = rest.split_once(") ") else {
                continue;
            };
            if let Some((_, parent)) = value.split_once(" parent=")
                && let Some(id) = parent
                    .rsplit_once("(0x")
                    .and_then(|(_, id)| id.strip_suffix(')'))
                && let Ok(parent) = u32::from_str_radix(id, 16)
            {
                parents
                    .entry(current.unwrap_or(0))
                    .or_default()
                    .push((config.to_string(), parent));
            }
            let list = values.entry(id).or_default();
            list.push((config.to_string(), value.to_string()));
            if value.starts_with('"') && (value.len() < 2 || !value.ends_with('"')) {
                open = Some((id, list.len().checked_sub(1).unwrap()));
            }
        } else if !line.starts_with("       ") {
            current = None;
        }
    }
    Dump {
        values,
        names,
        parents,
    }
}

/// Whether the parents that aapt2 prints, in the configurations with no
/// qualifier but the version, lead from `resource` back to it.
fn confirms_parent_cycle(dump: &Dump, resource: u32) -> bool {
    let mut current = resource;
    for _ in 0..64 {
        let Some(next) = dump.parents.get(&current).and_then(|parents| {
            parents
                .iter()
                .filter(|(config, _)| matches!(version_only(config), Some(Ok(_))))
                .max_by_key(|(config, _)| version_only(config))
                .map(|(_, parent)| *parent)
        }) else {
            return false;
        };
        if next == resource {
            return true;
        }
        current = next;
    }
    false
}

/// The version qualifier of a configuration that has nothing else: `Some(0)`
/// for the default one, `None` for a configuration that the package
/// installer never selects or that this test does not select.
fn version_only(config: &str) -> Option<Result<u16, ()>> {
    if config.is_empty() {
        return Some(Ok(0));
    }
    let mut version = 0;
    let mut density = false;
    for token in config.split('-') {
        if let Some(number) = token.strip_prefix('v')
            && let Ok(number) = number.parse()
        {
            version = number;
        } else if token.ends_with("dpi") {
            density = true;
        } else {
            return None;
        }
    }
    Some(if density { Err(()) } else { Ok(version) })
}

/// What aapt2's values give for `id` on `version`: the value text, or why
/// there is none.
fn expected(dump: &Dump, id: u32, version: Version, depth: usize) -> Result<String, String> {
    if depth >= MAX_LOOKUPS {
        return Err("limit".to_string());
    }
    let Some(values) = dump.values.get(&id) else {
        return Err(if id >> 24 == 0x7f {
            "missing"
        } else {
            "other_package"
        }
        .to_string());
    };
    let mut best: Option<(u16, &str)> = None;
    for (config, value) in values {
        match version_only(config) {
            None => {}
            Some(Err(())) => return Err("density".to_string()),
            Some(Ok(qualifier))
                if qualifier <= version.sdk && best.is_none_or(|(known, _)| qualifier > known) =>
            {
                best = Some((qualifier, value));
            }
            Some(Ok(_)) => {}
        }
    }
    let Some((_, value)) = best else {
        return Err("missing".to_string());
    };
    if let Some(name) = value.strip_prefix('@') {
        if name == "null" {
            return Ok("@null".to_string());
        }
        if name.starts_with("android:") {
            return Err("other_package".to_string());
        }
        let Some(&target) = dump.names.get(name) else {
            return Err(format!("unknown name {name}"));
        };
        let next = depth.checked_add(1).unwrap();
        return expected(dump, target, version, next);
    }
    if let Some(file) = value.strip_prefix("(file) ") {
        let path = file.split(" type=").next().unwrap_or(file);
        return Ok(format!("{path:?}"));
    }
    if value.starts_with('(') {
        return Err("not_a_value".to_string());
    }
    Ok(value.to_string())
}

/// Whether a value that aapt2 prints is the one DROID describes: the same
/// text, or the same number with the same unit (aapt2 prints six decimals).
fn alike(aapt2: &str, droid: &str) -> bool {
    if aapt2 == droid {
        return true;
    }
    let split = |text: &str| {
        let at = text
            .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(at);
        number
            .parse::<f64>()
            .ok()
            .map(|number| (number, unit.to_string()))
    };
    match (split(aapt2), split(droid)) {
        (Some((a, unit_a)), Some((b, unit_b))) => unit_a == unit_b && (a - b).abs() < 1e-4,
        _ => false,
    }
}

#[derive(Default)]
struct Totals {
    apks: usize,
    tables: usize,
    confirmed: usize,
    references: usize,
    compared: usize,
    agree_resolved: usize,
    agree_varying: usize,
    density: usize,
    unresolved: BTreeMap<&'static str, usize>,
    completed: usize,
    dismissed: usize,
    added: usize,
    incomplete_before: usize,
    incomplete_after: usize,
}

fn check(aapt2: &Path, apk: &Path, totals: &mut Totals) {
    let name = apk.display();
    let data = std::fs::read(apk).unwrap();
    let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
    let manifest = read_manifest(&archive, XmlLimits::default()).unwrap();
    let document = &manifest.document;
    let Some(found) = archive.find(b"resources.arsc") else {
        println!("{name}: no resource table");
        return;
    };
    let content = archive.read(found.index).unwrap();
    let table = ResourceTable::parse(content.data, TableLimits::default());
    assert!(table.android_accepts(), "{name}");
    let dump = dump(aapt2, apk);
    for anomaly in table.anomalies() {
        let confirmed = match anomaly.kind {
            AnomalyKind::ParentCycle { resource } => confirms_parent_cycle(&dump, resource),
            _ => false,
        };
        assert!(confirmed, "{name}: {anomaly:?}");
        println!("{name}: confirmed by aapt2: {}", anomaly.kind);
        totals.confirmed = totals.confirmed.checked_add(1).unwrap();
    }
    if table.anomalies().is_empty() {
        totals.tables = totals.tables.checked_add(1).unwrap();
    }

    let plain = ManifestModel::new(document);
    let min_sdk = match plain.min_sdk {
        Some(TargetSdk::Version(version)) => u16::try_from(version).unwrap_or(1).max(1),
        _ => 1,
    };
    let resolver = Resolver::new(&table, min_sdk);
    let versions: Vec<Version> = resolver
        .lookups()
        .unwrap()
        .iter()
        .map(|lookup| lookup.version)
        .collect();
    for element in document.elements() {
        for attribute in &element.attributes {
            let value = attribute.value;
            if !matches!(value.data_type, 0x01 | 0x07) || value.data >> 24 != 0x7f {
                continue;
            }
            totals.references = totals.references.checked_add(1).unwrap();
            let outcome = resolver.resolve(value.data);
            let oracle: Vec<Result<String, String>> = versions
                .iter()
                .map(|&version| expected(&dump, value.data, version, 0))
                .collect();
            if oracle
                .iter()
                .any(|o| o.as_ref().err().is_some_and(|e| e == "density"))
            {
                totals.density = totals.density.checked_add(1).unwrap();
                continue;
            }
            totals.compared = totals.compared.checked_add(1).unwrap();
            let first = &oracle[0];
            let same = oracle.iter().all(|o| o == first);
            match &outcome {
                Outcome::Resolved {
                    value: resolved, ..
                } => {
                    // aapt2 prints strings unescaped.
                    let text = match table.string(resolved.data) {
                        Some(raw) if resolved.data_type == 0x03 => format!("\"{raw}\""),
                        _ => resolver.describe(*resolved),
                    };
                    assert!(
                        same && first.as_ref().is_ok_and(|expected| alike(expected, &text)),
                        "{name}: 0x{:08x} resolves to {text}, aapt2 gives {oracle:?}",
                        value.data
                    );
                    totals.agree_resolved = totals.agree_resolved.checked_add(1).unwrap();
                }
                Outcome::Unresolved { reason, values } => {
                    match reason {
                        Reason::VariesByVersion => {
                            assert!(!same, "{name}: 0x{:08x} varies: {values:?}", value.data);
                            totals.agree_varying = totals.agree_varying.checked_add(1).unwrap();
                        }
                        other => assert!(
                            same && first.as_ref().err().map(String::as_str) == Some(other.code()),
                            "{name}: 0x{:08x} is {}, aapt2 gives {oracle:?}",
                            value.data,
                            other.code()
                        ),
                    }
                    let count = totals.unresolved.entry(reason.code()).or_default();
                    *count = count.checked_add(1).unwrap();
                }
            }
        }
    }

    let paths = ElementPaths::new(document);
    let context = Context {
        file: "AndroidManifest.xml",
        entry: manifest.entry,
        paths: &paths,
    };
    let (_, before) = resources::evaluate(document, Table::Absent, &context);
    let (_, after) = resources::evaluate(document, Table::Read(&table), &context);
    totals.incomplete_before = totals
        .incomplete_before
        .checked_add(before.incomplete())
        .unwrap();
    totals.incomplete_after = totals
        .incomplete_after
        .checked_add(after.incomplete())
        .unwrap();
    totals.completed = totals.completed.checked_add(after.completed).unwrap();
    totals.dismissed = totals.dismissed.checked_add(after.dismissed).unwrap();
    totals.added = totals.added.checked_add(after.added).unwrap();
    for finding in &after.findings {
        for resolved in &finding.resolved {
            println!(
                "{name}: {} {} 0x{:08x} = {}",
                finding.rule, resolved.attribute, resolved.reference, resolved.value
            );
        }
        for unresolved in &finding.unresolved {
            println!(
                "{name}: {} {} 0x{:08x} unresolved ({:?}) {:?}",
                finding.rule,
                unresolved.attribute,
                unresolved.reference,
                unresolved.reason,
                unresolved.values
            );
        }
    }
}

#[test]
#[ignore = "needs real applications and aapt2: set DROID_REAL_APKS_DIR and DROID_AAPT2"]
fn resolves_like_aapt2() {
    let dir = PathBuf::from(std::env::var(APKS_VAR).expect(APKS_VAR));
    let aapt2 = PathBuf::from(std::env::var(AAPT2_VAR).expect(AAPT2_VAR));
    let mut apks: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "apk"))
        .collect();
    apks.sort();
    assert!(!apks.is_empty(), "no .apk in {}", dir.display());
    let mut totals = Totals::default();
    for apk in &apks {
        totals.apks = totals.apks.checked_add(1).unwrap();
        check(&aapt2, apk, &mut totals);
    }
    println!(
        "{} applications, {} tables without anomaly, {} anomalies confirmed by aapt2; {} references of manifests to the package, \
         {} compared with aapt2 ({} resolved alike, {} varying alike), {} with density variants \
         left out; unresolved by reason: {:?}",
        totals.apks,
        totals.tables,
        totals.confirmed,
        totals.references,
        totals.compared,
        totals.agree_resolved,
        totals.agree_varying,
        totals.density,
        totals.unresolved
    );
    println!(
        "findings: {} incomplete without the table, {} with it; {} completed, {} dismissed, {} \
         added",
        totals.incomplete_before,
        totals.incomplete_after,
        totals.completed,
        totals.dismissed,
        totals.added
    );
}
