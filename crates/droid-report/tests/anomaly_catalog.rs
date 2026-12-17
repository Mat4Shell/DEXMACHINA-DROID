// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Generates the anomaly catalog, `docs/anomalies.md`, from the code.
//!
//! Descriptions and reported values come from the documentation comments of
//! the `AnomalyKind` of each format, read from its source file; codes,
//! impacts and known vulnerabilities come from the libraries themselves. The
//! only data kept here is what the libraries do not expose: one value of each
//! kind (several when the impact depends on the values) and the components
//! each kind is reported for. Both are checked against the list of variants
//! found in the source.
//!
//! The ignored test rewrites the catalog; the continuous integration runs it
//! and fails if the committed file differs.

#![cfg(test)]

mod catalog;

use std::collections::HashSet;
use std::path::PathBuf;

use catalog::arsc::Arsc;
use catalog::axml::Axml;
use catalog::zip::Zip;
use catalog::{Format, markdown, render_format, source_variants};
use droid_anomaly::{Change, Impact, REFERENCE};

const CATALOG_PATH: &str = "../../docs/anomalies.md";
const REGENERATE: &str = "cargo test -p droid-report --test anomaly_catalog -- --ignored";

const INTRODUCTION: &str = "\
DROID reads the files of an Android package the way Android itself reads them, and reports every \
construction that Android rejects, that Android reads differently from a general-purpose reader \
or from common analysis tools, or that deserves the attention of an analyst, as an anomaly. This \
catalog lists every kind of anomaly that DROID's readers can report, one part per format: the ZIP \
container of the package, the binary XML of its manifest, then its resource table. It is generated from the source \
code: the descriptions and the reported values are the documentation of each `AnomalyKind`, and \
the codes, impacts and known vulnerabilities are those that the libraries return. It is not meant \
to be edited by hand. After a change to the anomalies, regenerate it by running `{REGENERATE}` \
from the root of the repository; the continuous integration regenerates it for every pull request \
and fails if the result differs from the committed file.

Each kind of anomaly has a stable code, such as `zip.entry.duplicate_name` or \
`axml.attribute.unsorted`, which is never renamed and never reused: a kind whose meaning changes \
gets a new code, and the old one is retired: each part lists the codes its reader no longer \
reports, which will never be given to another kind. Errors that prevent a reader from opening a file \
or from reading a part of it, including the resource limits it enforces, have stable codes of \
their own, listed with each format. They are not anomalies and are not listed here, but they are \
findings all the same: a file or an entry that could not be read is never to be presented as \
absent or empty.

The readers follow a common rule: a small input must never make them build a disproportionate \
structure, nor do disproportionate work. Two kinds of bounds stop them, and they are reported \
differently. A bound that reflects a property of the file, the same whatever the order of the \
work and the limits of the reader, is an anomaly: a file can declare far more than its bytes \
hold, for instance an element whose attributes all overlap the same bytes, strings that overlap \
one another, or entries of an archive that share the same compressed data, and DROID keeps only \
what the bytes can hold and reports the construction, so that what it left out is never \
presented as absent. A limit that measures the work of a reader as a whole, such as the number of \
units it decodes from all the strings of a document, is not a property of the file: when it is \
reached, the analysis of the file is reported as incomplete, with what was left undone, and no \
anomaly is reported.

Android does not read a package with a single reader, and an anomaly names the component whose \
reaction its impact describes. What a component is depends on the format, and each part of the \
catalog explains it. The impact says what the anomaly means for an Android device, as seen by that \
component, and takes one of five values, shared by every format. The impacts speak of the input \
being analyzed, an archive or a document stored in it such as the manifest, and of its items, the \
entries of an archive or the nodes and values of a document. `input_rejected` means that Android \
refuses the whole input: it does not open the archive, or it refuses the document, so that the \
application cannot be installed as it is. `item_rejected` means that Android accepts the input, \
but fails on one of its items: when a component accesses an entry, or when the package parser \
reads a node or a value. `divergence` means that Android accepts \
the construction, but that a general-purpose reader sees different content, or fails: this is the \
mark of most anti-analysis tricks, which show one package to Android and another one to the tools \
that inspect it. `suspicious` means that Android and general-purpose readers agree, but that the \
construction is hostile, or so unusual that no build tool produces it. `informational` marks a \
construction worth recording that has no effect on how the file is read. The reference for every \
impact is an up-to-date Android: the last security tag of the highest version of Android that has \
a public security branch in the Android Open Source Project, today `android-security-17.0.0_r4` \
(branch `android17-security-release`). The impact has a single value, which does not depend on \
the device, and the readers go on past the point where Android would give up whenever the layout \
of the file allows it, so that a file whose anomalies say `input_rejected` can still be analyzed \
as far as possible.

Other published versions of Android, newer than the reference or former references still in use, \
can treat a construction otherwise: a newer platform release can refuse it, or read it in a format \
that the reference does not know. Each kind lists these versions, with the impact the \
construction would have if that version were the reference, and says whether they differ by a \
fix or by a format; the evidence of every finding repeats them after the reference. When a \
published version refuses or reads more strictly a construction that the reference accepts, \
Android itself shows two contents, and the impact is at least `divergence`, for as long as such a \
version is in use. A format that only newer versions understand does not raise the impact: files \
that the official build tools write in it are sound, and the construction stays \
`informational`, unless the way the reference reads it is shown to be dangerous. A kind whose \
occurrences newer versions treat in different ways is split, as for known vulnerabilities.

Known vulnerabilities are a separate dimension, independent of the impact. A kind of anomaly can \
carry references to known vulnerabilities of Android, as CVE identifiers, that its construction \
triggers on devices without their fix. They never change the impact, which keeps describing how a \
patched Android reads the file: a construction that crashes the installer of an unpatched device \
has the impact `suspicious` when a patched installer simply skips the entry. The references belong \
to the kind, not to one of its occurrences, so a CVE is linked only to a kind whose every \
occurrence is the construction of the vulnerability. A broader kind, such as `zip.prefix_data`, \
whose occurrences are mostly harmless, stays unlinked, and a narrower kind is defined next to it \
for the vulnerable construction. A link requires a published CVE and public sources, such as a \
security bulletin or the commit of the fix, that establish what triggers it, and the description \
of the kind says so when the link is inferred from the fix rather than from a published exploit. \
A reference is not a detection of the device's version: it says that the construction triggers \
the vulnerability on a device without the fix, not that the device the application targets is \
such a device. The affected versions and the security patch level of the fix, as published, are \
given with each reference. Vulnerabilities whose construction prevents a file from being read, \
and which DROID can therefore only report as an error, are not linked to any code.

Each part gives an overview of its kinds, in the order of the source, then describes each kind \
with its code, the Rust variant that represents it, the components it is reported for, its \
impact, the known vulnerabilities it carries, the other versions of Android that treat it \
otherwise, its description and the values reported with it.";

/// Renders the whole catalog.
fn render() -> String {
    assert!(
        INTRODUCTION.contains(&format!("`{}`", droid_anomaly::REFERENCE.tag)),
        "the introduction names another reference than droid_anomaly::REFERENCE"
    );
    let (zip, zip_codes) = render_format::<Zip>();
    let (axml, axml_codes) = render_format::<Axml>();
    let (arsc, arsc_codes) = render_format::<Arsc>();
    let mut seen = HashSet::new();
    for code in zip_codes.iter().chain(&axml_codes).chain(&arsc_codes) {
        assert!(seen.insert(*code), "duplicate code {code}");
    }
    assert!(zip_codes.iter().all(|code| code.starts_with("zip.")));
    assert!(axml_codes.iter().all(|code| code.starts_with("axml.")));
    assert!(arsc_codes.iter().all(|code| code.starts_with("arsc.")));
    let mut catalog = format!(
        "<!-- Generated from {}, {} and {} by `{REGENERATE}`. Do not edit by hand. -->\n\n",
        Zip::SOURCE_PATH,
        Axml::SOURCE_PATH,
        Arsc::SOURCE_PATH
    );
    catalog.push_str("# Anomaly catalog\n\n");
    catalog.push_str(&INTRODUCTION.replace("{REGENERATE}", REGENERATE));
    catalog.push_str("\n\n");
    catalog.push_str(&zip);
    catalog.push('\n');
    catalog.push_str(&axml);
    catalog.push('\n');
    catalog.push_str(&arsc);
    catalog
}

fn catalog_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CATALOG_PATH)
}

fn assert_every_kind_listed<F: Format>(catalog: &str) {
    for variant in source_variants(F::SOURCE) {
        assert!(
            catalog.contains(&format!("`{}::AnomalyKind::{}`", F::MODULE, variant.name)),
            "{} missing from the catalog",
            variant.name
        );
    }
}

#[test]
fn every_kind_is_in_the_catalog() {
    let catalog = render();
    assert_every_kind_listed::<Zip>(&catalog);
    assert_every_kind_listed::<Axml>(&catalog);
    assert_every_kind_listed::<Arsc>(&catalog);
}

/// The impacts of the kinds of a format follow the rules for other versions
/// of Android: a fix that another published version carries makes a
/// construction that the reference accepts at least a divergence, and a
/// version never repeats the reference.
fn assert_versions_follow_the_rules<F: Format>() {
    for kind in F::kinds() {
        for (value, _) in &kind.values {
            let others = F::other_versions(value);
            for component in &kind.components {
                let impact = F::impact(value, *component);
                let accepted = !matches!(impact, Impact::InputRejected | Impact::ItemRejected);
                if accepted && others.iter().any(|other| other.change == Change::Fix) {
                    assert!(
                        impact <= Impact::Divergence,
                        "{}: a published version fixes it, yet its impact is {}",
                        F::code(value),
                        impact.code()
                    );
                }
            }
            for other in others {
                assert_ne!(other.version, REFERENCE, "{}", F::code(value));
            }
        }
    }
}

#[test]
fn other_versions_follow_the_rules() {
    assert_versions_follow_the_rules::<Zip>();
    assert_versions_follow_the_rules::<Axml>();
    assert_versions_follow_the_rules::<Arsc>();
}

#[test]
fn rustdoc_links_become_markdown() {
    let codes = vec![("PrefixData".to_string(), "zip.prefix_data")];
    assert_eq!(
        markdown::<Zip>("see [`PrefixData`](Self::PrefixData).", &codes),
        "see [`zip.prefix_data`](#zipprefix_data)."
    );
    assert_eq!(
        markdown::<Zip>("is [`Impact::Suspicious`], from", &codes),
        "is `suspicious`, from"
    );
    assert_eq!(
        markdown::<Zip>("[`LONG_NAME_LEN`](super::LONG_NAME_LEN) bytes", &codes),
        "`LONG_NAME_LEN` (4096) bytes"
    );
    assert_eq!(
        markdown::<Zip>(
            "by [`known_vulnerabilities`](Self::known_vulnerabilities).",
            &codes
        ),
        "by `zip::AnomalyKind::known_vulnerabilities`."
    );
    assert_eq!(
        markdown::<Axml>("[`LONG_STRING_LEN`](super::LONG_STRING_LEN) units", &[]),
        "`LONG_STRING_LEN` (32768) units"
    );
}

#[test]
#[ignore = "writes docs/anomalies.md; run by the continuous integration, which then compares it"]
fn write_anomaly_catalog() {
    let path = catalog_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, render()).unwrap();
}
