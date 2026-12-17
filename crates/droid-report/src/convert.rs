// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Anomalies and errors of the readers, as findings.

use std::collections::HashMap;

use droid_anomaly::{Impact, OtherVersion, REFERENCE};
use droid_archive::zip::{Anomaly as ZipAnomaly, Entry};
use droid_arsc::table::Anomaly as TableAnomaly;
use droid_axml::xml::{Anomaly as XmlAnomaly, XmlDocument};

use crate::finding::{Evidence, Finding, References, Severity, Source};
use crate::text::lossy;

const ZIP_TITLE: &str = "ZIP container anomaly";
const XML_TITLE: &str = "Binary XML anomaly";
const TABLE_TITLE: &str = "Resource table anomaly";
const ERROR_TITLE: &str = "File not fully read";

const ERROR_DESCRIPTION: &str = "A reader could not open a file or read a part of it, because \
the file is malformed or because it exceeds one of the resource limits that protect the analysis. \
Inflating sizes, counts or compression ratios is an anti-analysis technique: what was not read is \
never presented as absent, and the analyses that depend on it are reported as incomplete.";
const ERROR_RECOMMENDATION: &str = "Treat the content that could not be read as unknown. If a \
limit was exceeded on a legitimate file, raise it and analyze the file again; otherwise, examine \
the file with tools that do not trust its declared sizes.";
const ANOMALY_RECOMMENDATION: &str = "Check what Android actually reads at this place, as \
described in the anomaly catalog, and do not rely on tools that read it differently.";

/// The severity of a finding made of an anomaly.
///
/// An anomaly that carries a known vulnerability has the highest severity,
/// whatever its impact. Otherwise, a divergence, which shows Android and
/// analysis tools different contents, is high; a construction that Android
/// rejects or that is hostile is medium; an informational anomaly is info.
pub const fn anomaly_severity(impact: Impact, known_vulnerabilities: &[&str]) -> Severity {
    if !known_vulnerabilities.is_empty() {
        return Severity::Critical;
    }
    match impact {
        Impact::Divergence => Severity::High,
        Impact::InputRejected | Impact::ItemRejected | Impact::Suspicious => Severity::Medium,
        Impact::Informational => Severity::Info,
    }
}

/// The severity of a finding made of an error.
pub const ERROR_SEVERITY: Severity = Severity::Medium;

const fn impact_description(impact: Impact) -> &'static str {
    match impact {
        Impact::InputRejected => {
            "A reader found a construction that makes Android refuse the whole file: the archive \
             is not opened, or the document is refused, so that the application cannot be \
             installed as it is on an up-to-date device. The analysis goes on past that point."
        }
        Impact::ItemRejected => {
            "A reader found a construction on which Android fails when it accesses that part of \
             the file, an entry of the archive or a value of the document."
        }
        Impact::Divergence => {
            "A reader found a construction that Android reads differently from general-purpose \
             tools: Android sees one content and analysis tools another, or fail. This is the \
             mark of most anti-analysis techniques."
        }
        Impact::Suspicious => {
            "A reader found a construction on which Android and general-purpose tools agree, but \
             which is hostile, or so unusual that no build tool produces it."
        }
        Impact::Informational => {
            "A reader recorded a construction that has no effect on how the file is read."
        }
    }
}

/// The lines of evidence that say how other versions of Android treat the
/// construction: the reference, then one line for each other version.
pub fn version_details(other_versions: &[OtherVersion]) -> Vec<(String, String)> {
    if other_versions.is_empty() {
        return Vec::new();
    }
    let mut details = vec![("reference".to_string(), REFERENCE.tag.to_string())];
    for other in other_versions {
        details.push((
            "other_version".to_string(),
            format!(
                "{} ({}, {}, {}): {}",
                other.version.tag,
                other.version.branch,
                other.relation.code(),
                other.change.code(),
                other.impact.code()
            ),
        ));
    }
    details
}

/// The name of an entry, as the report shows it.
pub fn entry_name(entry: &Entry) -> String {
    lossy(&entry.name)
}

/// A finding made of an anomaly of the ZIP container.
pub fn zip_anomaly(anomaly: &ZipAnomaly, entries: &[Entry]) -> Finding {
    let impact = anomaly.impact();
    let cves = anomaly.known_vulnerabilities();
    let evidence = Evidence {
        file: anomaly
            .entry
            .and_then(|index| entries.get(index))
            .map(entry_name),
        entry: anomaly.entry,
        component: anomaly.component.map(|component| component.code()),
        details: [("impact".to_string(), impact.code().to_string())]
            .into_iter()
            .chain(version_details(anomaly.other_versions()))
            .collect(),
        ..Evidence::default()
    };
    Finding {
        rule: anomaly.code(),
        source: Source::Anomaly,
        severity: anomaly_severity(impact, cves),
        title: ZIP_TITLE,
        message: anomaly.kind.to_string(),
        description: impact_description(impact),
        recommendation: ANOMALY_RECOMMENDATION,
        evidence,
        references: References {
            cve: cves,
            ..References::NONE
        },
        unresolved: Vec::new(),
        resolved: Vec::new(),
    }
}

/// A finding made of an anomaly of a binary XML document stored in the
/// archive as `file`, entry `entry`.
pub fn xml_anomaly(
    anomaly: &XmlAnomaly,
    document: &XmlDocument,
    paths: &ElementPaths<'_>,
    file: &str,
    entry: usize,
) -> Finding {
    let impact = anomaly.impact();
    let cves = anomaly.known_vulnerabilities();
    let element = anomaly.element.and_then(|index| document.element(index));
    let attribute = element
        .zip(anomaly.attribute)
        .and_then(|(element, index)| element.attributes.get(index))
        .and_then(|attribute| document.string_ref(attribute.name))
        .map(str::to_string);
    let evidence = Evidence {
        file: Some(file.to_string()),
        entry: Some(entry),
        element: anomaly.element.map(|index| paths.path(index)),
        element_index: anomaly.element,
        offset: anomaly.offset,
        line: element.map(|element| element.line),
        attribute,
        attribute_index: anomaly.attribute,
        component: anomaly.component.map(|component| component.code()),
        details: [("impact".to_string(), impact.code().to_string())]
            .into_iter()
            .chain(version_details(anomaly.other_versions()))
            .collect(),
    };
    Finding {
        rule: anomaly.code(),
        source: Source::Anomaly,
        severity: anomaly_severity(impact, cves),
        title: XML_TITLE,
        message: anomaly.kind.to_string(),
        description: impact_description(impact),
        recommendation: ANOMALY_RECOMMENDATION,
        evidence,
        references: References {
            cve: cves,
            ..References::NONE
        },
        unresolved: Vec::new(),
        resolved: Vec::new(),
    }
}

/// A finding made of an anomaly of the resource table stored in the archive
/// as `file`, entry `entry`.
pub fn table_anomaly(anomaly: &TableAnomaly, file: &str, entry: usize) -> Finding {
    let impact = anomaly.impact();
    let cves = anomaly.known_vulnerabilities();
    let mut details = vec![("impact".to_string(), impact.code().to_string())];
    if let Some(resource) = anomaly.resource {
        details.push(("resource".to_string(), format!("0x{resource:08x}")));
    }
    details.extend(version_details(anomaly.other_versions()));
    let evidence = Evidence {
        file: Some(file.to_string()),
        entry: Some(entry),
        offset: anomaly.offset,
        component: anomaly.component.map(|component| component.code()),
        details,
        ..Evidence::default()
    };
    Finding {
        rule: anomaly.code(),
        source: Source::Anomaly,
        severity: anomaly_severity(impact, cves),
        title: TABLE_TITLE,
        message: anomaly.kind.to_string(),
        description: impact_description(impact),
        recommendation: ANOMALY_RECOMMENDATION,
        evidence,
        references: References {
            cve: cves,
            ..References::NONE
        },
        unresolved: Vec::new(),
        resolved: Vec::new(),
    }
}

/// A finding made of an error, with the evidence of what it concerns.
pub fn error(code: &'static str, message: String, evidence: Evidence) -> Finding {
    Finding {
        rule: code,
        source: Source::Error,
        severity: ERROR_SEVERITY,
        title: ERROR_TITLE,
        message,
        description: ERROR_DESCRIPTION,
        recommendation: ERROR_RECOMMENDATION,
        evidence,
        references: References::NONE,
        unresolved: Vec::new(),
        resolved: Vec::new(),
    }
}

/// Paths of the elements of a document, computed once.
///
/// The path of an element names it and its ancestors from the top level, each
/// with its position among the siblings of the same name when there are
/// several, such as `manifest/application/activity[2]`. Only the
/// [`MAX_PATH_DEPTH`] innermost levels are named, so that a deeply nested
/// document cannot make every path as long as the document.
pub struct ElementPaths<'d> {
    document: &'d XmlDocument,
    positions: Vec<Option<usize>>,
}

/// The number of levels an element path names, at most.
pub const MAX_PATH_DEPTH: usize = 32;

impl<'d> ElementPaths<'d> {
    /// Computes the position of every element among its siblings.
    pub fn new(document: &'d XmlDocument) -> Self {
        let elements = document.elements();
        let mut positions = vec![None; elements.len()];
        let mut groups: HashMap<(Option<usize>, String), Vec<usize>> = HashMap::new();
        for (index, element) in elements.iter().enumerate() {
            groups
                .entry((element.parent, element_name(document, index)))
                .or_default()
                .push(index);
        }
        for group in groups.values() {
            if group.len() < 2 {
                continue;
            }
            for (position, &index) in group.iter().enumerate() {
                if let Some(slot) = positions.get_mut(index) {
                    *slot = position.checked_add(1);
                }
            }
        }
        Self {
            document,
            positions,
        }
    }

    /// The path of the element at `index`.
    pub fn path(&self, index: usize) -> String {
        let mut parts = Vec::new();
        let mut current = Some(index);
        while let Some(index) = current {
            let Some(element) = self.document.element(index) else {
                break;
            };
            if parts.len() == MAX_PATH_DEPTH {
                parts.push("\u{2026}".to_string());
                break;
            }
            let name = element_name(self.document, index);
            parts.push(match self.positions.get(index).copied().flatten() {
                Some(position) => format!("{name}[{position}]"),
                None => name,
            });
            current = element.parent;
        }
        parts.reverse();
        parts.join("/")
    }
}

/// The name of an element as the report shows it.
pub fn element_name(document: &XmlDocument, index: usize) -> String {
    document
        .element(index)
        .and_then(|element| document.string_ref(element.name))
        .map_or_else(|| "?".to_string(), str::to_string)
}

/// The occurrences listed in a grouped finding, at most.
pub const MAX_GROUPED_OCCURRENCES: usize = 64;

/// `findings` with the informational anomalies of the same kind and component
/// grouped into one finding, which counts and lists their occurrences. The
/// other findings are kept as they are, in their order.
///
/// Informational anomalies describe constructions that have no effect on how
/// Android reads the file; some, such as entry names that differ only in
/// case, are common in packages built by ordinary tools, and one finding for
/// each would bury the others.
pub fn group_informational(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut groups: HashMap<(&'static str, Option<&'static str>), (usize, usize)> = HashMap::new();
    for finding in findings {
        if finding.source != Source::Anomaly || finding.severity != Severity::Info {
            out.push(finding);
            continue;
        }
        let key = (finding.rule, finding.evidence.component);
        let occurrence = describe_occurrence(&finding);
        if let Some((index, count)) = groups.get_mut(&key) {
            *count = count.saturating_add(1);
            if let Some(group) = out.get_mut(*index)
                && *count <= MAX_GROUPED_OCCURRENCES
            {
                group
                    .evidence
                    .details
                    .push(("occurrence".to_string(), occurrence));
            }
            continue;
        }
        groups.insert(key, (out.len(), 1));
        let mut first = finding;
        first
            .evidence
            .details
            .push(("occurrence".to_string(), occurrence));
        out.push(first);
    }
    for (index, count) in groups.into_values() {
        if count < 2 {
            continue;
        }
        if let Some(group) = out.get_mut(index) {
            if count > MAX_GROUPED_OCCURRENCES {
                group.evidence.details.push((
                    "occurrence".to_string(),
                    format!("and {} more", count.saturating_sub(MAX_GROUPED_OCCURRENCES)),
                ));
            }
            group.message = format!("{count} occurrences; the first: {}", group.message);
        }
    }
    out
}

fn describe_occurrence(finding: &Finding) -> String {
    let place = finding
        .evidence
        .element
        .as_deref()
        .or(finding.evidence.file.as_deref());
    match place {
        Some(place) => format!("{place}: {}", finding.message),
        None => finding.message.clone(),
    }
}

#[cfg(test)]
mod tests {
    use droid_arsc::table::AnomalyKind;

    use super::version_details;

    #[test]
    fn the_evidence_names_the_reference_and_the_other_versions() {
        let pair = |key: &str, value: &str| (key.to_string(), value.to_string());
        assert_eq!(
            version_details(AnomalyKind::SparseOffset16.other_versions()),
            [
                pair("reference", "android-security-17.0.0_r4"),
                pair(
                    "other_version",
                    "android-17.0.0_r2 (android17-qpr2-release, newer, fix): input_rejected"
                ),
            ]
        );
        assert!(version_details(AnomalyKind::DynamicPackage.other_versions()).is_empty());
    }
}
