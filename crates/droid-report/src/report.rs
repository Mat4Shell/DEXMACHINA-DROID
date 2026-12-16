// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The report of an analysis, and its JSON and text renderings.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::finding::{Finding, Severity};
use crate::json::Json;
use crate::text::escape;

/// Identifier of the JSON format.
pub const FORMAT: &str = "dexmachina-droid-report";
/// Version of the JSON format, incremented by every incompatible change:
/// a field removed, renamed or whose meaning changes. Adding a field or a
/// value does not change it.
pub const VERSION: u64 = 1;
/// The number of findings of a single rule that the report keeps, at most.
/// The others are counted, so that a small file that repeats a construction
/// cannot make the report disproportionate.
pub const MAX_FINDINGS_PER_RULE: usize = 256;

/// What became of one of the analyses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Performed on everything it needed.
    Complete,
    /// Performed, but some values could not be resolved.
    Incomplete,
    /// Could not be performed, because of an error reported as a finding.
    Failed,
    /// Not performed, because an analysis it depends on failed, or because
    /// the package has nothing for it to analyze.
    NotPerformed,
}

impl Status {
    /// Stable identifier of the status.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Failed => "failed",
            Self::NotPerformed => "not_performed",
        }
    }
}

/// One of the analyses that make up the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    /// Stable name: `archive`, `manifest`, `manifest_rules`.
    pub name: &'static str,
    /// What became of it.
    pub status: Status,
    /// Why it is not complete, if it is not.
    pub reason: Option<String>,
}

/// What the manifest says about the application, as the installer reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Application {
    /// Package name.
    pub package: Option<String>,
    /// Version code.
    pub version_code: Option<String>,
    /// Version name.
    pub version_name: Option<String>,
    /// Minimum SDK version.
    pub min_sdk: Option<String>,
    /// Target SDK version.
    pub target_sdk: Option<String>,
}

/// The file analyzed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Input {
    /// Its name, without directories.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
}

/// The report of an analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Version of the tool that produced it.
    pub tool_version: &'static str,
    /// The file analyzed.
    pub input: Input,
    /// What the manifest says about the application, if it was read.
    pub application: Option<Application>,
    /// The analyses, in the order they ran.
    pub analyses: Vec<Analysis>,
    findings: Vec<Finding>,
    occurrences: BTreeMap<&'static str, usize>,
}

impl Report {
    /// An empty report.
    pub fn new(tool_version: &'static str, input: Input) -> Self {
        Self {
            tool_version,
            input,
            application: None,
            analyses: Vec::new(),
            findings: Vec::new(),
            occurrences: BTreeMap::new(),
        }
    }

    /// Adds a finding, unless its rule already has
    /// [`MAX_FINDINGS_PER_RULE`] findings, in which case it is only counted.
    pub fn add(&mut self, finding: Finding) {
        let count = self.occurrences.entry(finding.rule).or_insert(0);
        *count = count.saturating_add(1);
        if *count <= MAX_FINDINGS_PER_RULE {
            self.findings.push(finding);
        }
    }

    /// Adds every finding of `findings`.
    pub fn extend(&mut self, findings: impl IntoIterator<Item = Finding>) {
        for finding in findings {
            self.add(finding);
        }
    }

    /// Records the outcome of an analysis.
    pub fn analysis(&mut self, name: &'static str, status: Status, reason: Option<String>) {
        self.analyses.push(Analysis {
            name,
            status,
            reason,
        });
    }

    /// The findings kept, sorted: the most severe first, then by rule and by
    /// location.
    pub fn findings(&self) -> Vec<&Finding> {
        let mut findings: Vec<&Finding> = self.findings.iter().collect();
        findings.sort_by(|a, b| {
            let key = |f: &Finding| {
                (
                    f.severity,
                    f.rule,
                    f.evidence.entry,
                    f.evidence.element_index,
                    f.evidence.offset,
                    f.evidence.attribute_index,
                )
            };
            key(a)
                .cmp(&key(b))
                .then_with(|| a.message.cmp(&b.message))
                .then_with(|| a.evidence.details.cmp(&b.evidence.details))
        });
        findings
    }

    /// Rules with findings that were counted but not kept, with the number
    /// left out.
    pub fn omitted(&self) -> Vec<(&'static str, usize)> {
        self.occurrences
            .iter()
            .filter_map(|(&rule, &count)| {
                count
                    .checked_sub(MAX_FINDINGS_PER_RULE)
                    .filter(|&left| left > 0)
                    .map(|left| (rule, left))
            })
            .collect()
    }

    fn counts(&self) -> [(Severity, usize); 5] {
        Severity::ALL.map(|severity| {
            (
                severity,
                self.findings
                    .iter()
                    .filter(|finding| finding.severity == severity)
                    .count(),
            )
        })
    }

    fn incomplete(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| !finding.complete())
            .count()
    }

    /// The report as JSON, in the versioned format.
    pub fn to_json(&self) -> String {
        let summary = {
            let mut members: Vec<(&'static str, Json)> = self
                .counts()
                .iter()
                .map(|&(severity, count)| (severity.code(), Json::Unsigned(as_u64(count))))
                .collect();
            members.push(("incomplete", Json::Unsigned(as_u64(self.incomplete()))));
            members.push((
                "omitted",
                Json::Array(
                    self.omitted()
                        .into_iter()
                        .map(|(rule, count)| {
                            Json::Object(vec![
                                ("rule", Json::str(rule)),
                                ("count", Json::Unsigned(as_u64(count))),
                            ])
                        })
                        .collect(),
                ),
            ));
            Json::Object(members)
        };
        let application = self.application.as_ref().map_or(Json::Null, |app| {
            Json::Object(vec![
                ("package", Json::opt_str(app.package.as_deref())),
                ("version_code", Json::opt_str(app.version_code.as_deref())),
                ("version_name", Json::opt_str(app.version_name.as_deref())),
                ("min_sdk", Json::opt_str(app.min_sdk.as_deref())),
                ("target_sdk", Json::opt_str(app.target_sdk.as_deref())),
            ])
        });
        let analyses = self
            .analyses
            .iter()
            .map(|analysis| {
                Json::Object(vec![
                    ("name", Json::str(analysis.name)),
                    ("status", Json::str(analysis.status.code())),
                    ("reason", Json::opt_str(analysis.reason.as_deref())),
                ])
            })
            .collect();
        Json::Object(vec![
            ("format", Json::str(FORMAT)),
            ("version", Json::Unsigned(VERSION)),
            (
                "tool",
                Json::Object(vec![
                    ("name", Json::str("droid")),
                    ("version", Json::str(self.tool_version)),
                ]),
            ),
            (
                "input",
                Json::Object(vec![
                    ("name", Json::str(&self.input.name)),
                    ("size", Json::Unsigned(self.input.size)),
                ]),
            ),
            ("application", application),
            ("analyses", Json::Array(analyses)),
            ("summary", summary),
            (
                "findings",
                Json::Array(self.findings().into_iter().map(finding_json).collect()),
            ),
        ])
        .render()
    }

    /// The report as text for a person to read. The layout is not stable.
    /// Every text taken from the analyzed file is escaped.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "DEX MACHINA // DROID {}", self.tool_version);
        let _ = writeln!(
            out,
            "Input: {} ({} bytes)",
            escape(&self.input.name),
            self.input.size
        );
        if let Some(app) = &self.application {
            let show = |value: &Option<String>| value.as_deref().map_or("-".to_string(), escape);
            let _ = writeln!(out, "Package: {}", show(&app.package));
            let _ = writeln!(
                out,
                "Version: {} (code {})",
                show(&app.version_name),
                show(&app.version_code)
            );
            let _ = writeln!(
                out,
                "SDK: min {}, target {}",
                show(&app.min_sdk),
                show(&app.target_sdk)
            );
        }
        for analysis in &self.analyses {
            let _ = write!(
                out,
                "Analysis {}: {}",
                analysis.name,
                analysis.status.code()
            );
            if let Some(reason) = &analysis.reason {
                let _ = write!(out, " ({})", escape(reason));
            }
            out.push('\n');
        }
        let counts: Vec<String> = self
            .counts()
            .iter()
            .map(|(severity, count)| format!("{count} {}", severity.code()))
            .collect();
        let _ = writeln!(
            out,
            "Findings: {}; {} incomplete",
            counts.join(", "),
            self.incomplete()
        );
        for (rule, count) in self.omitted() {
            let _ = writeln!(out, "Omitted: {count} more findings of {rule}");
        }
        for finding in self.findings() {
            out.push('\n');
            write_finding_text(&mut out, finding);
        }
        out
    }
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn finding_json(finding: &Finding) -> Json {
    let evidence = &finding.evidence;
    let mut members: Vec<(&'static str, Json)> = Vec::new();
    let mut opt = |name: &'static str, value: Option<Json>| {
        if let Some(value) = value {
            members.push((name, value));
        }
    };
    opt("file", evidence.file.as_deref().map(Json::str));
    opt("entry", evidence.entry.map(|e| Json::Unsigned(as_u64(e))));
    opt("element", evidence.element.as_deref().map(Json::str));
    opt(
        "element_index",
        evidence.element_index.map(|e| Json::Unsigned(as_u64(e))),
    );
    opt("offset", evidence.offset.map(Json::Unsigned));
    opt("line", evidence.line.map(|l| Json::Unsigned(u64::from(l))));
    opt("attribute", evidence.attribute.as_deref().map(Json::str));
    opt(
        "attribute_index",
        evidence.attribute_index.map(|a| Json::Unsigned(as_u64(a))),
    );
    opt("component", evidence.component.map(Json::str));
    members.push((
        "details",
        Json::Array(
            evidence
                .details
                .iter()
                .map(|(name, value)| {
                    Json::Object(vec![("name", Json::str(name)), ("value", Json::str(value))])
                })
                .collect(),
        ),
    ));
    let references = &finding.references;
    Json::Object(vec![
        ("rule", Json::str(finding.rule)),
        ("source", Json::str(finding.source.code())),
        ("severity", Json::str(finding.severity.code())),
        ("title", Json::str(finding.title)),
        ("message", Json::str(&finding.message)),
        ("description", Json::str(finding.description)),
        ("recommendation", Json::str(finding.recommendation)),
        ("evidence", Json::Object(members)),
        (
            "references",
            Json::Object(vec![
                ("masvs", Json::strings(references.masvs)),
                ("mastg", Json::strings(references.mastg)),
                ("maswe", Json::strings(references.maswe)),
                ("cve", Json::strings(references.cve)),
            ]),
        ),
        ("complete", Json::Bool(finding.complete())),
        (
            "unresolved",
            Json::Array(
                finding
                    .unresolved
                    .iter()
                    .map(|unresolved| {
                        let mut members = vec![
                            ("attribute", Json::str(&unresolved.attribute)),
                            (
                                "reference",
                                Json::String(format!("0x{:08x}", unresolved.reference)),
                            ),
                        ];
                        if let Some(index) = unresolved.string {
                            members.push(("string", Json::Unsigned(u64::from(index))));
                        }
                        if let Some(reason) = unresolved.reason {
                            members.push(("reason", Json::str(reason)));
                        }
                        if !unresolved.values.is_empty() {
                            members.push((
                                "values",
                                Json::Array(
                                    unresolved.values.iter().map(|v| Json::str(v)).collect(),
                                ),
                            ));
                        }
                        Json::Object(members)
                    })
                    .collect(),
            ),
        ),
        (
            "resolved",
            Json::Array(
                finding
                    .resolved
                    .iter()
                    .map(|resolved| {
                        Json::Object(vec![
                            ("attribute", Json::str(&resolved.attribute)),
                            (
                                "reference",
                                Json::String(format!("0x{:08x}", resolved.reference)),
                            ),
                            ("value", Json::str(&resolved.value)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn write_finding_text(out: &mut String, finding: &Finding) {
    let complete = if finding.complete() {
        ""
    } else {
        " [incomplete]"
    };
    let _ = writeln!(
        out,
        "[{}] {} ({}){complete}",
        finding.severity.code().to_uppercase(),
        finding.title,
        finding.rule
    );
    let _ = writeln!(out, "  {}", escape(&finding.message));
    let evidence = &finding.evidence;
    let mut location = Vec::new();
    if let Some(file) = &evidence.file {
        location.push(escape(file));
    }
    if let Some(element) = &evidence.element {
        location.push(escape(element));
    }
    if let Some(attribute) = &evidence.attribute {
        location.push(format!("@{}", escape(attribute)));
    }
    if let Some(line) = evidence.line {
        location.push(format!("line {line}"));
    }
    if let Some(offset) = evidence.offset {
        location.push(format!("offset {offset}"));
    }
    if let Some(component) = evidence.component {
        location.push(format!("component {component}"));
    }
    if !location.is_empty() {
        let _ = writeln!(out, "  At: {}", location.join(", "));
    }
    for (name, value) in &evidence.details {
        let _ = writeln!(out, "  {}: {}", escape(name), escape(value));
    }
    for resolved in &finding.resolved {
        let _ = writeln!(
            out,
            "  Resolved: {} references resource 0x{:08x}, which is {}",
            escape(&resolved.attribute),
            resolved.reference,
            escape(&resolved.value)
        );
    }
    for unresolved in &finding.unresolved {
        let reason = unresolved
            .reason
            .map_or_else(String::new, |reason| format!(" ({reason})"));
        let _ = match unresolved.string {
            Some(index) => writeln!(
                out,
                "  Unresolved: {} is string {index} of the manifest, which the reader left \
                 undecoded{reason}",
                escape(&unresolved.attribute),
            ),
            None => writeln!(
                out,
                "  Unresolved: {} references resource 0x{:08x}{reason}",
                escape(&unresolved.attribute),
                unresolved.reference
            ),
        };
        for value in &unresolved.values {
            let _ = writeln!(out, "    can be {}", escape(value));
        }
    }
    let references = &finding.references;
    let all: Vec<&str> = references
        .masvs
        .iter()
        .chain(references.mastg)
        .chain(references.maswe)
        .chain(references.cve)
        .copied()
        .collect();
    if !all.is_empty() {
        let _ = writeln!(out, "  References: {}", all.join(", "));
    }
    let _ = writeln!(out, "  Recommendation: {}", finding.recommendation);
}
