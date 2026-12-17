// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The parts of the catalog generator that do not depend on the format: the
//! reading of `AnomalyKind` from its source, the rendering of its
//! documentation as Markdown, and the rendering of one part of the catalog.

#![cfg(test)]

pub mod arsc;
pub mod axml;
pub mod zip;

use std::collections::{BTreeSet, HashSet};
use std::fmt::{Debug, Write as _};

use droid_anomaly::{OtherVersion, Retired};
use droid_archive::zip::Impact;

pub const VULNERABILITIES_HEADING: &str = "# Known vulnerabilities";
pub const VERSIONS_HEADING: &str = "# Other platform versions";

const IMPACTS: [(&str, Impact); 5] = [
    ("InputRejected", Impact::InputRejected),
    ("ItemRejected", Impact::ItemRejected),
    ("Divergence", Impact::Divergence),
    ("Suspicious", Impact::Suspicious),
    ("Informational", Impact::Informational),
];

/// A format whose anomalies the catalog lists.
pub trait Format {
    type Kind: Clone + Debug;
    type Component: Copy + PartialEq + Debug;
    /// Title of the part of the catalog.
    const TITLE: &'static str;
    /// Path of the module, as the catalog names variants (`zip`, `xml`).
    const MODULE: &'static str;
    /// Source of `AnomalyKind`.
    const SOURCE: &'static str;
    /// Path of that source, from the root of the repository.
    const SOURCE_PATH: &'static str;
    /// Introduction of the part, in prose.
    const INTRODUCTION: &'static str;
    /// The codes that the format no longer reports.
    const RETIRED: &'static [Retired] = &[];

    fn kinds() -> Vec<Kind<Self>>;
    fn code(kind: &Self::Kind) -> &'static str;
    fn known_vulnerabilities(kind: &Self::Kind) -> &'static [&'static str];
    fn other_versions(kind: &Self::Kind) -> &'static [OtherVersion];
    fn impact(kind: &Self::Kind, component: Option<Self::Component>) -> Impact;
    fn component_code(component: Self::Component) -> &'static str;
    /// Markdown for a rustdoc link that only this format uses.
    fn link(target: &str) -> Option<String>;
}

/// One kind of anomaly, with the components it is reported for and the
/// values that determine its impact.
pub struct Kind<F: Format + ?Sized> {
    /// Every component the kind is reported for, `None` for none.
    pub components: Vec<Option<F::Component>>,
    /// How the catalog describes the components, in a sentence.
    pub scope: String,
    /// How the overview names the components.
    pub summary: String,
    /// Values of the kind, each with the condition it stands for when the
    /// impact depends on the values.
    pub values: Vec<(F::Kind, Option<&'static str>)>,
}

/// Name of the variant of a value, from its `Debug` form.
pub fn variant_name(value: &impl Debug) -> String {
    format!("{value:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// A variant of `AnomalyKind`, as documented in its source.
pub struct Variant {
    pub name: String,
    pub doc: Vec<String>,
    pub fields: Vec<(String, Vec<String>)>,
}

/// Reads the variants of `AnomalyKind` and their documentation from the
/// source, in declaration order.
pub fn source_variants(source: &str) -> Vec<Variant> {
    let mut lines = source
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
pub enum Block {
    Paragraph(String),
    Heading(String),
    List(Vec<String>),
}

/// Splits documentation lines into blocks, joining wrapped lines.
pub fn blocks(doc: &[String]) -> Vec<Block> {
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
pub fn markdown<F: Format + ?Sized>(text: &str, codes: &[(String, &'static str)]) -> String {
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
        out.push_str(&link::<F>(target, codes));
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn link<F: Format + ?Sized>(target: &str, codes: &[(String, &'static str)]) -> String {
    if let Some(name) = target.strip_prefix("Self::") {
        if let Some((_, code)) = codes.iter().find(|(variant, _)| variant == name) {
            return format!("[`{code}`](#{})", anchor(code));
        }
        if name.starts_with(|c: char| c.is_ascii_lowercase()) {
            return format!("`{}::AnomalyKind::{name}`", F::MODULE);
        }
    }
    if let Some(name) = target.strip_prefix("Impact::")
        && let Some((_, impact)) = IMPACTS.iter().find(|(variant, _)| *variant == name)
    {
        return format!("`{}`", impact.code());
    }
    if let Some(text) = F::link(target) {
        return text;
    }
    if let Some(path) = target.strip_prefix("super::")
        && path.contains("::")
    {
        return format!("`{path}`");
    }
    panic!("no Markdown rendering for the link to {target:?}: update the catalog generator");
}

/// GitHub's anchor for a heading that is a code span.
pub fn anchor(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

pub fn join_words(words: &[String], conjunction: &str) -> String {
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

/// How a kind documents another version of Android: the bullet of its
/// `# Other platform versions` section, checked against the library.
fn other_version(name: &str, item: &str, other: &OtherVersion) -> String {
    let prefix = format!(
        "{} ({}, {}, {}): ",
        other.version.tag,
        other.version.branch,
        other.relation.code(),
        other.change.code()
    );
    let suffix = format!(", impact {}.", other.impact.code());
    let reaction = item
        .strip_prefix(&prefix)
        .and_then(|rest| rest.strip_suffix(&suffix))
        .unwrap_or_else(|| panic!("{name}: {item:?} does not document {prefix}… {suffix}"));
    format!(
        "{} (`{}`, commit `{}`, {}, {}): {reaction}, impact `{}`",
        other.version.tag,
        other.version.branch,
        other.version.commit,
        other.relation.code(),
        other.change.code(),
        other.impact.code()
    )
}

/// Impacts of a kind, from the library, for each component and value.
fn impact_text<F: Format + ?Sized>(kind: &Kind<F>) -> (String, BTreeSet<Impact>) {
    let components = &kind.components;
    let mut cases = Vec::new();
    for (value, condition) in &kind.values {
        for component in components {
            cases.push((F::impact(value, *component), *component, *condition));
        }
    }
    let impacts: BTreeSet<Impact> = cases.iter().map(|(impact, ..)| *impact).collect();
    if let [impact] = impacts.iter().collect::<Vec<_>>()[..] {
        return (format!("`{}`", impact.code()), impacts);
    }
    let by_component = kind.values.iter().any(|(value, _)| {
        components
            .iter()
            .map(|component| F::impact(value, *component))
            .collect::<HashSet<_>>()
            .len()
            > 1
    });
    let by_condition = components.iter().any(|component| {
        kind.values
            .iter()
            .map(|(value, _)| F::impact(value, *component))
            .collect::<HashSet<_>>()
            .len()
            > 1
    });
    let parts: Vec<String> = impacts
        .iter()
        .map(|impact| {
            let mut qualifiers = Vec::new();
            let mut names = Vec::new();
            for (case_impact, component, condition) in &cases {
                if case_impact != impact {
                    continue;
                }
                if by_component {
                    let code = format!("`{}`", component.map_or("none", F::component_code));
                    if !names.contains(&code) {
                        names.push(code);
                    }
                }
                if by_condition && let Some(condition) = condition {
                    let text = format!("when {condition}");
                    if !qualifiers.contains(&text) {
                        qualifiers.push(text);
                    }
                }
            }
            if !names.is_empty() {
                qualifiers.insert(0, format!("for {}", join_words(&names, "and")));
            }
            format!("`{}` {}", impact.code(), qualifiers.join(" "))
        })
        .collect();
    (parts.join("; "), impacts)
}

/// The kinds of a format, in the order of its source, with their codes.
pub fn ordered<F: Format + ?Sized>() -> Vec<(Variant, Kind<F>)> {
    let variants = source_variants(F::SOURCE);
    let mut kinds = F::kinds();
    let mut ordered = Vec::new();
    for variant in variants {
        let position = kinds
            .iter()
            .position(|kind| {
                kind.values
                    .iter()
                    .all(|(value, _)| variant_name(value) == variant.name)
            })
            .unwrap_or_else(|| panic!("no value of {} in the catalog generator", variant.name));
        let kind = kinds.swap_remove(position);
        ordered.push((variant, kind));
    }
    let leftover: Vec<String> = kinds
        .iter()
        .flat_map(|kind| kind.values.iter().map(|(value, _)| variant_name(value)))
        .collect();
    assert!(
        leftover.is_empty(),
        "unknown or repeated kinds: {leftover:?}"
    );
    ordered
}

/// Renders the part of the catalog for one format, and returns its codes.
pub fn render_format<F: Format + ?Sized>() -> (String, Vec<&'static str>) {
    let ordered = ordered::<F>();
    let codes: Vec<(String, &'static str)> = ordered
        .iter()
        .map(|(variant, kind)| (variant.name.clone(), F::code(&kind.values[0].0)))
        .collect();
    let mut seen = HashSet::new();
    for (_, code) in &codes {
        assert!(seen.insert(*code), "duplicate code {code}");
    }

    let mut overview = String::from(
        "| Code | Component | Impact | Known vulnerabilities | Other versions |\n| :- | :- | :- | :- | :- |\n",
    );
    let mut details = String::new();
    for (variant, kind) in &ordered {
        let first = &kind.values[0].0;
        let code = F::code(first);
        for (value, _) in &kind.values {
            assert_eq!(F::code(value), code);
            assert_eq!(
                F::known_vulnerabilities(value),
                F::known_vulnerabilities(first)
            );
            assert_eq!(F::other_versions(value), F::other_versions(first));
        }
        let (impact, impacts) = impact_text(kind);

        let mut description = Vec::new();
        let mut vulnerabilities = Vec::new();
        let mut version_items = Vec::new();
        let mut doc_blocks = blocks(&variant.doc).into_iter();
        let mut next_heading = None;
        for block in doc_blocks.by_ref() {
            match block {
                Block::Heading(heading)
                    if heading == VULNERABILITIES_HEADING || heading == VERSIONS_HEADING =>
                {
                    next_heading = Some(heading);
                    break;
                }
                Block::Heading(heading) => {
                    panic!("unexpected heading in {}: {heading}", variant.name)
                }
                Block::Paragraph(text) => description.push(markdown::<F>(&text, &codes)),
                Block::List(items) => description.push(
                    items
                        .iter()
                        .map(|item| format!("- {}", markdown::<F>(item, &codes)))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
            }
        }
        if next_heading.as_deref() == Some(VULNERABILITIES_HEADING) {
            match doc_blocks.next() {
                Some(Block::List(items)) => {
                    vulnerabilities.extend(items.iter().map(|item| vulnerability(item)));
                }
                other => panic!(
                    "{} documents its vulnerabilities as {other:?}",
                    variant.name
                ),
            }
            next_heading = match doc_blocks.next() {
                Some(Block::Heading(heading)) if heading == VERSIONS_HEADING => Some(heading),
                None => None,
                Some(other) => panic!(
                    "{}: only the other platform versions may follow the known vulnerabilities, \
                     not {other:?}",
                    variant.name
                ),
            };
        }
        if next_heading.as_deref() == Some(VERSIONS_HEADING) {
            match doc_blocks.next() {
                Some(Block::List(items)) => version_items.extend(items),
                other => panic!(
                    "{} documents its other platform versions as {other:?}",
                    variant.name
                ),
            }
        }
        assert!(
            doc_blocks.next().is_none(),
            "{}: the known vulnerabilities, then the other platform versions, must end the \
             documentation",
            variant.name
        );
        let others = F::other_versions(first);
        assert_eq!(
            version_items.len(),
            others.len(),
            "{}: documented platform versions differ from other_versions()",
            variant.name
        );
        let versions: Vec<String> = version_items
            .iter()
            .zip(others)
            .map(|(item, other)| other_version(&variant.name, item, other))
            .collect();
        let documented: Vec<&str> = vulnerabilities.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(
            documented,
            F::known_vulnerabilities(first),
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
        let versions_summary = if others.is_empty() {
            "none".to_string()
        } else {
            others
                .iter()
                .map(|other| format!("{}: `{}`", other.version.tag, other.impact.code()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        writeln!(
            overview,
            "| [`{code}`](#{}) | {} | {} | {cve_summary} | {versions_summary} |",
            anchor(code),
            kind.summary,
            impact_summary.join(", ")
        )
        .unwrap();

        write!(details, "\n#### `{code}`\n\n").unwrap();
        writeln!(
            details,
            "- Variant: `{}::AnomalyKind::{}`",
            F::MODULE,
            variant.name
        )
        .unwrap();
        writeln!(details, "- Component: {}", kind.scope).unwrap();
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
        if versions.is_empty() {
            writeln!(details, "- Other platform versions: none").unwrap();
        } else {
            writeln!(details, "- Other platform versions:").unwrap();
            for version in &versions {
                writeln!(details, "  - {version}").unwrap();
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
                writeln!(
                    details,
                    "- `{field}`: {}",
                    markdown::<F>(&doc.join(" "), &codes)
                )
                .unwrap();
            }
        }
    }

    let mut part = String::new();
    writeln!(part, "## {}\n", F::TITLE).unwrap();
    part.push_str(F::INTRODUCTION);
    part.push_str("\n\n### Overview\n\n");
    part.push_str(&overview);
    if !F::RETIRED.is_empty() {
        part.push_str(
            "\n### Retired codes\n\nCodes that this reader no longer reports. None of them \
             will ever be given to another kind.\n\n| Code | Retired | Replaced by | Why |\n| :- \
             | :- | :- | :- |\n",
        );
        for retired in F::RETIRED {
            assert!(
                !codes.iter().any(|(_, code)| *code == retired.code),
                "the retired code {} is reported again",
                retired.code
            );
            writeln!(
                part,
                "| `{}` | {} | {} | {} |",
                retired.code, retired.retired, retired.replaced_by, retired.reason
            )
            .unwrap();
        }
    }
    part.push_str("\n### Kinds of anomaly\n");
    part.push_str(&details);
    (part, codes.iter().map(|(_, code)| *code).collect())
}
