// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Generates the anomaly catalog, `docs/anomalies.md`, from the code.
//!
//! Descriptions and reported values come from the documentation comments of
//! `AnomalyKind`, read from its source file; codes, impacts and known
//! vulnerabilities come from the library itself. The only data kept here is
//! what the library does not expose: one value of each kind (several when the
//! impact depends on the values) and the components each kind is reported
//! for. Both are checked against the list of variants found in the source.
//!
//! The ignored test rewrites the catalog; the continuous integration runs it
//! and fails if the committed file differs.

#![cfg(test)]

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use droid_archive::zip::{
    AnomalyKind, Component, Impact, LONG_NAME_COMPONENT_LEN, LONG_NAME_LEN, LocalField,
};

const ANOMALY_SOURCE: &str = include_str!("../src/zip/anomaly.rs");
const CATALOG_PATH: &str = "../../docs/anomalies.md";
const REGENERATE: &str = "cargo test -p droid-archive --test anomaly_catalog -- --ignored";
const VULNERABILITIES_HEADING: &str = "# Known vulnerabilities";

/// Components that read entries: the ones `Component::for_entry` returns.
const ENTRY_COMPONENTS: [Component; 4] = [
    Component::Resources,
    Component::Dex,
    Component::NativeLibraries,
    Component::JarSignature,
];

const IMPACTS: [(&str, Impact); 5] = [
    ("ArchiveRejected", Impact::ArchiveRejected),
    ("EntryRejected", Impact::EntryRejected),
    ("Divergence", Impact::Divergence),
    ("Suspicious", Impact::Suspicious),
    ("Informational", Impact::Informational),
];

/// Constants that the documentation links to, with their values.
const CONSTANTS: [(&str, usize); 2] = [
    ("LONG_NAME_LEN", LONG_NAME_LEN),
    ("LONG_NAME_COMPONENT_LEN", LONG_NAME_COMPONENT_LEN),
];

/// The components an anomaly kind is reported for, as the reader emits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The whole archive, read by the shared ZIP library: no component.
    Archive,
    /// The whole archive, for one component.
    ArchiveIn(Component),
    /// An entry, for the component that reads it.
    Entry,
    /// An entry, for the component that reads it, and once more for the JAR
    /// signature verifier.
    EntryAndJarSignature,
    /// An entry, always for the same component, whatever reads the entry.
    EntryIn(Component),
}

impl Scope {
    fn components(self) -> Vec<Option<Component>> {
        match self {
            Self::Archive => vec![None],
            Self::ArchiveIn(component) | Self::EntryIn(component) => vec![Some(component)],
            Self::Entry | Self::EntryAndJarSignature => {
                ENTRY_COMPONENTS.iter().copied().map(Some).collect()
            }
        }
    }

    fn describe(self) -> String {
        match self {
            Self::Archive => {
                "none: the archive structure, read by the ZIP library that all components share"
                    .to_string()
            }
            Self::ArchiveIn(component) => {
                format!("`{}`, for the whole archive", component.code())
            }
            Self::Entry => format!(
                "the component that reads the entry ({})",
                entry_component_list()
            ),
            Self::EntryAndJarSignature => format!(
                "the component that reads the entry ({}), and once more `jar_signature` \
                 when that component is another one",
                entry_component_list()
            ),
            Self::EntryIn(component) => format!("`{}`", component.code()),
        }
    }

    fn summary(self) -> String {
        match self {
            Self::Archive => "none".to_string(),
            Self::ArchiveIn(component) | Self::EntryIn(component) => {
                format!("`{}`", component.code())
            }
            Self::Entry => "entry's reader".to_string(),
            Self::EntryAndJarSignature => "entry's reader, `jar_signature`".to_string(),
        }
    }
}

fn entry_component_list() -> String {
    let codes: Vec<String> = ENTRY_COMPONENTS
        .iter()
        .map(|component| format!("`{}`", component.code()))
        .collect();
    join_words(&codes, "or")
}

/// One kind of anomaly, with the values that determine its impact.
struct Kind {
    scope: Scope,
    /// Values of the kind, each with the condition it stands for when the
    /// impact depends on the values.
    values: Vec<(AnomalyKind, Option<&'static str>)>,
}

fn kind(scope: Scope, value: AnomalyKind) -> Kind {
    Kind {
        scope,
        values: vec![(value, None)],
    }
}

/// Every kind of anomaly, in no particular order: the catalog follows the
/// order of the source.
fn kinds() -> Vec<Kind> {
    use AnomalyKind as K;
    use Scope::{Archive, ArchiveIn, Entry, EntryAndJarSignature, EntryIn};
    vec![
        kind(
            Archive,
            K::EocdLengthMismatch {
                declared_end: 0,
                actual_len: 0,
            },
        ),
        kind(
            Archive,
            K::EocdMultipleCandidates {
                offsets: Vec::new(),
            },
        ),
        kind(Archive, K::EocdComment { len: 0 }),
        kind(
            Archive,
            K::EocdMultiDisk {
                disk: 0,
                cd_disk: 0,
                entries_on_disk: 0,
                entries_total: 0,
            },
        ),
        kind(ArchiveIn(Component::SigningBlock), K::Zip64),
        kind(Archive, K::Zip64LocatorMissing),
        kind(Archive, K::Zip64EocdMismatch),
        kind(Archive, K::EmptyArchive),
        kind(Archive, K::PrefixData { len: 0 }),
        kind(Archive, K::DexPrefix),
        kind(Archive, K::DexPrefixRelocated),
        kind(Archive, K::OffsetsShifted { delta: 0 }),
        kind(Archive, K::HiddenCentralRecords { count: 0 }),
        kind(Archive, K::CentralDirectoryTrailingBytes { len: 0 }),
        kind(
            ArchiveIn(Component::SigningBlock),
            K::CentralDirectoryGap { offset: 0, len: 0 },
        ),
        Kind {
            scope: Archive,
            values: vec![
                (
                    K::UnaccountedData {
                        offset: 0,
                        len: 0,
                        zero_filled: true,
                    },
                    Some("all the bytes are zero"),
                ),
                (
                    K::UnaccountedData {
                        offset: 0,
                        len: 0,
                        zero_filled: false,
                    },
                    Some("some bytes are not zero"),
                ),
            ],
        },
        kind(
            Archive,
            K::HiddenLocalHeaders {
                offset: 0,
                count: 0,
            },
        ),
        kind(Archive, K::SigningBlockMalformed),
        kind(Entry, K::DuplicateName { first: 0 }),
        kind(Entry, K::CaseCollision { first: 0 }),
        kind(Entry, K::InvalidName),
        kind(Entry, K::NameNotStrictUtf8),
        kind(Entry, K::EmptyName),
        kind(
            Entry,
            K::LongName {
                len: 0,
                longest_component: 0,
            },
        ),
        kind(
            EntryIn(Component::NativeLibraries),
            K::NameLengthOverflow {
                lib_prefix: true,
                bc_suffix: false,
            },
        ),
        kind(Entry, K::PathTraversal),
        kind(Entry, K::AbsolutePath),
        kind(Entry, K::Backslash),
        kind(Entry, K::Symlink),
        kind(EntryIn(Component::Dex), K::DexUnreachable { missing: 2 }),
        kind(Entry, K::LocalHeaderOutOfRange),
        kind(Entry, K::LocalHeaderTruncated),
        kind(Entry, K::LocalHeaderMissing),
        kind(Entry, K::LocalNameMismatch),
        kind(
            Entry,
            K::LocalMethodMismatch {
                central: 0,
                local: 0,
            },
        ),
        kind(
            Entry,
            K::LocalFlagsMismatch {
                central: 0,
                local: 0,
            },
        ),
        Kind {
            scope: Entry,
            values: vec![
                (
                    K::LocalValueMismatch {
                        field: LocalField::Crc32,
                        data_descriptor: true,
                    },
                    Some("the local header announces a data descriptor"),
                ),
                (
                    K::LocalValueMismatch {
                        field: LocalField::Crc32,
                        data_descriptor: false,
                    },
                    Some("the local header announces no data descriptor"),
                ),
            ],
        },
        kind(Entry, K::LocalZip64Invalid),
        kind(Entry, K::Zip64ExtraInvalid),
        kind(Entry, K::DataOutOfRange),
        kind(Entry, K::EncryptedFlag { strong: false }),
        kind(EntryAndJarSignature, K::UnsupportedMethod { method: 99 }),
        kind(Entry, K::StoredSizeMismatch),
        kind(Entry, K::Overlap { other: 0 }),
        kind(
            Entry,
            K::CrcMismatch {
                declared: 0,
                actual: 0,
            },
        ),
        kind(Entry, K::DataDescriptorMismatch),
        kind(Entry, K::DataDescriptorUnreadable),
        kind(Entry, K::DeflateTrailingData { len: 0 }),
    ]
}

/// Name of the variant of a value, from its `Debug` form.
fn variant_name(value: &AnomalyKind) -> String {
    format!("{value:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// A variant of `AnomalyKind`, as documented in its source.
struct Variant {
    name: String,
    doc: Vec<String>,
    fields: Vec<(String, Vec<String>)>,
}

/// Reads the variants of `AnomalyKind` and their documentation from the
/// source, in declaration order.
fn source_variants() -> Vec<Variant> {
    let mut lines = ANOMALY_SOURCE
        .lines()
        .skip_while(|line| *line != "pub enum AnomalyKind {")
        .skip(1);
    let mut variants = Vec::new();
    let mut doc = Vec::new();
    while let Some(line) = lines.next() {
        if line == "}" {
            return variants;
        }
        if let Some(text) = doc_text(line, "    ///") {
            doc.push(text);
            continue;
        }
        let declaration = line
            .strip_prefix("    ")
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
            .unwrap_or_else(|| panic!("unexpected line in AnomalyKind: {line:?}"));
        let name: String = declaration
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        let mut fields = Vec::new();
        if declaration.ends_with('{') {
            let mut field_doc = Vec::new();
            for line in lines.by_ref() {
                if line == "    }," {
                    break;
                }
                if let Some(text) = doc_text(line, "        ///") {
                    field_doc.push(text);
                    continue;
                }
                let field = line
                    .strip_prefix("        ")
                    .and_then(|rest| rest.split_once(':'))
                    .unwrap_or_else(|| panic!("unexpected field line in {name}: {line:?}"))
                    .0;
                fields.push((field.to_string(), std::mem::take(&mut field_doc)));
            }
        }
        assert!(!doc.is_empty(), "{name} is not documented");
        variants.push(Variant {
            name,
            doc: std::mem::take(&mut doc),
            fields,
        });
    }
    panic!("end of AnomalyKind not found");
}

fn doc_text(line: &str, prefix: &str) -> Option<String> {
    let text = line.strip_prefix(prefix)?;
    Some(text.strip_prefix(' ').unwrap_or(text).to_string())
}

/// A block of documentation: a paragraph, a heading or a list.
#[derive(Debug, PartialEq, Eq)]
enum Block {
    Paragraph(String),
    Heading(String),
    List(Vec<String>),
}

/// Splits documentation lines into blocks, joining wrapped lines.
fn blocks(doc: &[String]) -> Vec<Block> {
    let mut blocks = Vec::new();
    for group in doc.split(|line| line.is_empty()) {
        let Some(first) = group.first() else {
            continue;
        };
        if first.starts_with('#') {
            assert_eq!(group.len(), 1, "heading followed by text: {group:?}");
            blocks.push(Block::Heading(first.clone()));
        } else if first.starts_with("- ") {
            let mut items: Vec<String> = Vec::new();
            for line in group {
                if let Some(item) = line.strip_prefix("- ") {
                    items.push(item.to_string());
                } else {
                    let continuation = line
                        .strip_prefix("  ")
                        .unwrap_or_else(|| panic!("list line not indented: {line:?}"));
                    let item = items.last_mut().unwrap();
                    item.push(' ');
                    item.push_str(continuation.trim_start());
                }
            }
            blocks.push(Block::List(items));
        } else {
            blocks.push(Block::Paragraph(group.join(" ")));
        }
    }
    blocks
}

/// Rewrites the intra-documentation links of rustdoc as Markdown.
fn markdown(text: &str, codes: &[(String, &'static str)]) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("[`") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let end = after
            .find("`]")
            .unwrap_or_else(|| panic!("unclosed link in {text:?}"));
        let label = &after[2..end];
        let tail = &after[end..][2..];
        let (target, tail) = match tail.strip_prefix('(') {
            Some(inner) => {
                let close = inner
                    .find(')')
                    .unwrap_or_else(|| panic!("unclosed link target in {text:?}"));
                (&inner[..close], &inner[close..][1..])
            }
            None => (label, tail),
        };
        out.push_str(&link(target, codes));
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn link(target: &str, codes: &[(String, &'static str)]) -> String {
    if let Some(name) = target.strip_prefix("Self::") {
        if let Some((_, code)) = codes.iter().find(|(variant, _)| variant == name) {
            return format!("[`{code}`](#{})", anchor(code));
        }
        if name.starts_with(|c: char| c.is_ascii_lowercase()) {
            return format!("`AnomalyKind::{name}`");
        }
    }
    if let Some(name) = target.strip_prefix("Impact::")
        && let Some((_, impact)) = IMPACTS.iter().find(|(variant, _)| *variant == name)
    {
        return format!("`{}`", impact.code());
    }
    if let Some(path) = target.strip_prefix("super::") {
        if let Some((_, value)) = CONSTANTS.iter().find(|(constant, _)| *constant == path) {
            return format!("`{path}` ({value})");
        }
        if path.contains("::") {
            return format!("`{path}`");
        }
    }
    panic!("no Markdown rendering for the link to {target:?}: update the catalog generator");
}

/// GitHub's anchor for a heading that is a code span.
fn anchor(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

fn join_words(words: &[String], conjunction: &str) -> String {
    match words {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} {conjunction} {last}", init.join(", ")),
    }
}

/// A known vulnerability, as documented by a kind.
struct Vulnerability {
    id: String,
    alias: String,
    versions: String,
}

fn vulnerability(item: &str) -> Vulnerability {
    let (head, versions) = item
        .split_once(": ")
        .unwrap_or_else(|| panic!("vulnerability without versions: {item:?}"));
    let (id, alias) = head.split_once(' ').unwrap_or((head, ""));
    assert!(id.starts_with("CVE-"), "not a CVE identifier: {id:?}");
    Vulnerability {
        id: id.to_string(),
        alias: alias.to_string(),
        versions: versions.to_string(),
    }
}

/// Impacts of a kind, from the library, for each component and value.
fn impact_text(kind: &Kind) -> (String, BTreeSet<Impact>) {
    let components = kind.scope.components();
    let mut cases = Vec::new();
    for (value, condition) in &kind.values {
        for component in &components {
            cases.push((value.impact_in(*component), *component, *condition));
        }
    }
    let impacts: BTreeSet<Impact> = cases.iter().map(|(impact, ..)| *impact).collect();
    if let [impact] = impacts.iter().collect::<Vec<_>>()[..] {
        return (format!("`{}`", impact.code()), impacts);
    }
    let by_component = kind.values.iter().any(|(value, _)| {
        components
            .iter()
            .map(|component| value.impact_in(*component))
            .collect::<HashSet<_>>()
            .len()
            > 1
    });
    let by_condition = components.iter().any(|component| {
        kind.values
            .iter()
            .map(|(value, _)| value.impact_in(*component))
            .collect::<HashSet<_>>()
            .len()
            > 1
    });
    let parts: Vec<String> = impacts
        .iter()
        .map(|impact| {
            let mut qualifiers = Vec::new();
            let mut components = Vec::new();
            for (case_impact, component, condition) in &cases {
                if case_impact != impact {
                    continue;
                }
                if by_component {
                    let code = format!("`{}`", component.map_or("none", Component::code));
                    if !components.contains(&code) {
                        components.push(code);
                    }
                }
                if by_condition && let Some(condition) = condition {
                    let text = format!("when {condition}");
                    if !qualifiers.contains(&text) {
                        qualifiers.push(text);
                    }
                }
            }
            if !components.is_empty() {
                qualifiers.insert(0, format!("for {}", join_words(&components, "and")));
            }
            format!("`{}` {}", impact.code(), qualifiers.join(" "))
        })
        .collect();
    (parts.join("; "), impacts)
}

const INTRODUCTION: &str = "\
DROID reads the ZIP container of an Android package the way Android itself reads it, and reports \
every construction that Android rejects, that Android reads differently from a general-purpose \
ZIP reader, or that deserves the attention of an analyst, as an anomaly. This catalog lists every \
kind of anomaly that the ZIP reader of `droid-archive` can report. It is generated from the source \
code: the descriptions and the reported values are the documentation of `AnomalyKind`, and the \
codes, impacts and known vulnerabilities are those that the library returns. It is not meant to \
be edited by hand. After a change to the anomalies, regenerate it by running `{REGENERATE}` from \
the root of the repository; the continuous integration regenerates it for every pull request and \
fails if the result differs from the committed file.

Each kind of anomaly has a stable code, such as `zip.entry.duplicate_name`, which is never renamed \
and never reused: a kind whose meaning changes gets a new code, and the old one is deprecated. \
Errors that prevent the reader from opening the archive or from reading an entry, including the \
resource limits it enforces, have stable codes of their own, under `zip.error`, `zip.limit` and \
`zip.read`. They are not anomalies and are not listed here, but they are findings all the same: \
an archive or an entry that could not be read is never to be presented as absent or empty.

Android does not read an archive with a single reader. All its components locate entries through \
the same ZIP library, but each reads their content in its own way: the resource loader \
(`resources`) reads the manifest, the resource table, resources, assets and any entry that no \
other component claims; ART (`dex`) loads `classes.dex`, `classes2.dex` and the following ones; \
the native library installer and the dynamic linker (`native_libraries`) handle \
`lib/<abi>/<name>`; the JAR signature verifier of APK Signature Scheme v1 (`jar_signature`) reads \
the signature files under `META-INF/` and digests every other entry; and the APK Signature Scheme \
v2 and v3 verifiers (`signing_block`) treat the central directory and its end record as signed \
sections. An anomaly about an entry names the component that reads that kind of entry, chosen \
from its name, and is reported once more for every other component that reacts differently to \
the same entry. An anomaly about the structure of the archive, which the shared ZIP library reads \
for every component, names no component. The component that an anomaly names is always the one \
whose reaction its impact describes.

The impact says what the anomaly means for an Android device, as seen by that component, and \
takes one of five values. `archive_rejected` means that Android refuses to open the archive, so \
that the application cannot be installed as it is. `entry_rejected` means that the archive opens, \
but that Android fails when the component accesses the entry. `divergence` means that Android \
accepts the construction, but that a general-purpose ZIP reader sees different content, or fails: \
this is the mark of most anti-analysis tricks, which show one archive to Android and another one \
to the tools that inspect it. `suspicious` means that Android and general-purpose readers agree, \
but that the construction is hostile, or so unusual that no build tool produces it. \
`informational` marks a construction worth recording that has no effect on how the archive is \
read. The reference for every impact is an up-to-date Android, as found in the current Android \
Open Source Project. The impact does not depend on the Android version, which DROID does not \
model, and the reader goes on past the point where Android would give up whenever the layout of \
the archive allows it, so that an archive whose anomalies say `archive_rejected` can still be \
analyzed as far as possible.

Known vulnerabilities are a separate dimension, independent of the impact. A kind of anomaly can \
carry references to known vulnerabilities of Android, as CVE identifiers, that its construction \
triggers on devices without their fix. They never change the impact, which keeps describing how a \
patched Android reads the archive: a construction that crashes the installer of an unpatched \
device has the impact `suspicious` when a patched installer simply skips the entry. The references \
belong to the kind, not to one of its occurrences, so a CVE is linked only to a kind whose every \
occurrence is the construction of the vulnerability. A broader kind, such as `zip.prefix_data`, \
whose occurrences are mostly harmless, stays unlinked, and a narrower kind is defined next to it \
for the vulnerable construction. A link requires a published CVE and public sources, such as a \
security bulletin or the commit of the fix, that establish what triggers it, and the description \
of the kind says so when the link is inferred from the fix rather than from a published exploit. \
A reference is not a detection of the device's version: it says that the construction triggers \
the vulnerability on a device without the fix, not that the device the application targets is \
such a device. The affected versions and the security patch level of the fix, as published, are \
given with each reference. Vulnerabilities whose construction prevents the central directory from \
being read, and which DROID can therefore only report as an error, are not linked to any code.

The table below gives an overview of every kind, in the order of the source. Each kind is then \
described with its code, the Rust variant that represents it, the components it is reported for, \
its impact, the known vulnerabilities it carries, its description and the values reported with \
it.";

/// Renders the whole catalog.
fn render() -> String {
    let variants = source_variants();
    let mut kinds = kinds();
    let mut ordered = Vec::new();
    for variant in &variants {
        let position = kinds
            .iter()
            .position(|kind| {
                kind.values
                    .iter()
                    .all(|(value, _)| variant_name(value) == variant.name)
            })
            .unwrap_or_else(|| panic!("no value of {} in the catalog generator", variant.name));
        ordered.push((variant, kinds.swap_remove(position)));
    }
    let leftover: Vec<String> = kinds
        .iter()
        .flat_map(|kind| kind.values.iter().map(|(value, _)| variant_name(value)))
        .collect();
    assert!(
        leftover.is_empty(),
        "unknown or repeated kinds: {leftover:?}"
    );

    let codes: Vec<(String, &'static str)> = ordered
        .iter()
        .map(|(variant, kind)| (variant.name.clone(), kind.values[0].0.code()))
        .collect();
    let mut seen = HashSet::new();
    for (_, code) in &codes {
        assert!(seen.insert(*code), "duplicate code {code}");
    }

    let mut overview = String::from(
        "| Code | Component | Impact | Known vulnerabilities |\n| :- | :- | :- | :- |\n",
    );
    let mut details = String::new();
    for (variant, kind) in &ordered {
        let first = &kind.values[0].0;
        let code = first.code();
        for (value, _) in &kind.values {
            assert_eq!(value.code(), code);
            assert_eq!(value.known_vulnerabilities(), first.known_vulnerabilities());
        }
        let (impact, impacts) = impact_text(kind);

        let mut description = Vec::new();
        let mut vulnerabilities = Vec::new();
        let mut doc_blocks = blocks(&variant.doc).into_iter();
        for block in doc_blocks.by_ref() {
            match block {
                Block::Heading(heading) if heading == VULNERABILITIES_HEADING => break,
                Block::Heading(heading) => {
                    panic!("unexpected heading in {}: {heading}", variant.name)
                }
                Block::Paragraph(text) => description.push(markdown(&text, &codes)),
                Block::List(items) => description.push(
                    items
                        .iter()
                        .map(|item| format!("- {}", markdown(item, &codes)))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
            }
        }
        match doc_blocks.next() {
            Some(Block::List(items)) => {
                vulnerabilities.extend(items.iter().map(|item| vulnerability(item)));
            }
            None => {}
            Some(other) => panic!(
                "{} documents its vulnerabilities as {other:?}",
                variant.name
            ),
        }
        assert!(
            doc_blocks.next().is_none(),
            "{}: the known vulnerabilities must end the documentation",
            variant.name
        );
        let documented: Vec<&str> = vulnerabilities.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(
            documented,
            first.known_vulnerabilities(),
            "{}: documented vulnerabilities differ from known_vulnerabilities()",
            variant.name
        );

        let cve_summary = if documented.is_empty() {
            "none".to_string()
        } else {
            documented.join(", ")
        };
        let impact_summary: Vec<String> = impacts
            .iter()
            .map(|impact| format!("`{}`", impact.code()))
            .collect();
        writeln!(
            overview,
            "| [`{code}`](#{}) | {} | {} | {cve_summary} |",
            anchor(code),
            kind.scope.summary(),
            impact_summary.join(", ")
        )
        .unwrap();

        write!(details, "\n### `{code}`\n\n").unwrap();
        writeln!(details, "- Variant: `AnomalyKind::{}`", variant.name).unwrap();
        writeln!(details, "- Component: {}", kind.scope.describe()).unwrap();
        writeln!(details, "- Impact: {impact}").unwrap();
        if vulnerabilities.is_empty() {
            writeln!(details, "- Known vulnerabilities: none").unwrap();
        } else {
            writeln!(details, "- Known vulnerabilities:").unwrap();
            for v in &vulnerabilities {
                let alias = if v.alias.is_empty() {
                    String::new()
                } else {
                    format!(" {}", v.alias)
                };
                writeln!(
                    details,
                    "  - [{id}](https://nvd.nist.gov/vuln/detail/{id}){alias}: {}",
                    v.versions,
                    id = v.id
                )
                .unwrap();
            }
        }
        for paragraph in &description {
            write!(details, "\n{paragraph}\n").unwrap();
        }
        if !variant.fields.is_empty() {
            details.push_str("\nReported values:\n\n");
            for (field, doc) in &variant.fields {
                assert!(
                    !doc.is_empty(),
                    "{}::{field} is not documented",
                    variant.name
                );
                writeln!(details, "- `{field}`: {}", markdown(&doc.join(" "), &codes)).unwrap();
            }
        }
    }

    let mut catalog = String::new();
    writeln!(
        catalog,
        "<!-- Generated from crates/droid-archive/src/zip/anomaly.rs by `{REGENERATE}`. \
         Do not edit by hand. -->\n"
    )
    .unwrap();
    catalog.push_str("# Anomaly catalog\n\n");
    catalog.push_str(&INTRODUCTION.replace("{REGENERATE}", REGENERATE));
    catalog.push_str("\n\n## Overview\n\n");
    catalog.push_str(&overview);
    catalog.push_str("\n## Kinds of anomaly\n");
    catalog.push_str(&details);
    catalog
}

fn catalog_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CATALOG_PATH)
}

#[test]
fn every_kind_is_in_the_catalog() {
    let catalog = render();
    for variant in source_variants() {
        assert!(
            catalog.contains(&format!("`AnomalyKind::{}`", variant.name)),
            "{} missing from the catalog",
            variant.name
        );
    }
}

#[test]
fn scopes_name_the_components_of_entries() {
    for component in ENTRY_COMPONENTS {
        let name = match component {
            Component::Resources => "AndroidManifest.xml",
            Component::Dex => "classes.dex",
            Component::NativeLibraries => "lib/arm64-v8a/libmain.so",
            Component::JarSignature => "META-INF/MANIFEST.MF",
            _ => unreachable!(),
        };
        assert_eq!(Component::for_entry(name.as_bytes()), component);
    }
}

#[test]
fn rustdoc_links_become_markdown() {
    let codes = vec![("PrefixData".to_string(), "zip.prefix_data")];
    assert_eq!(
        markdown("see [`PrefixData`](Self::PrefixData).", &codes),
        "see [`zip.prefix_data`](#zipprefix_data)."
    );
    assert_eq!(
        markdown("is [`Impact::Suspicious`], from", &codes),
        "is `suspicious`, from"
    );
    assert_eq!(
        markdown("[`LONG_NAME_LEN`](super::LONG_NAME_LEN) bytes", &codes),
        "`LONG_NAME_LEN` (4096) bytes"
    );
    assert_eq!(
        markdown(
            "by [`known_vulnerabilities`](Self::known_vulnerabilities).",
            &codes
        ),
        "by `AnomalyKind::known_vulnerabilities`."
    );
}

#[test]
#[ignore = "writes docs/anomalies.md; run by the continuous integration, which then compares it"]
fn write_anomaly_catalog() {
    let path = catalog_path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, render()).unwrap();
}
