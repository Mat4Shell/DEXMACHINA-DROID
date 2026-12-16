// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! What a finding is made of.

/// How serious a finding is, for the security of the application or for the
/// reliability of its analysis.
///
/// The order of the variants is the order of the report: the most severe
/// first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// A known vulnerability, or a weakness that is directly exploitable.
    Critical,
    /// A weakness that is likely exploitable, or a construction that shows the
    /// analyzed application something different from what tools see.
    High,
    /// A weakness that needs specific conditions, or a construction that
    /// deserves a review.
    Medium,
    /// A hardening issue with a limited effect.
    Low,
    /// Context for the analyst, with no direct risk.
    Info,
}

impl Severity {
    /// Every severity, the most severe first.
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Info,
    ];

    /// Stable identifier of the severity.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    /// The next severity down, `Info` staying `Info`.
    pub const fn lower(self) -> Self {
        match self {
            Self::Critical => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }
}

/// What produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// A rule that interprets the content of the application.
    Rule,
    /// An anomaly reported by one of the readers.
    Anomaly,
    /// An error that prevented a reader from reading a file or a part of it,
    /// including a resource limit.
    Error,
}

impl Source {
    /// Stable identifier of the source.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Anomaly => "anomaly",
            Self::Error => "error",
        }
    }
}

/// References to public catalogs of weaknesses and vulnerabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct References {
    /// OWASP MASVS controls, such as `MASVS-PLATFORM-1`.
    pub masvs: &'static [&'static str],
    /// OWASP MASTG tests, such as `MASTG-TEST-0364`.
    pub mastg: &'static [&'static str],
    /// OWASP MASWE weaknesses, such as `MASWE-0018`.
    pub maswe: &'static [&'static str],
    /// CVE identifiers of known vulnerabilities.
    pub cve: &'static [&'static str],
}

impl References {
    /// No reference.
    pub const NONE: Self = Self {
        masvs: &[],
        mastg: &[],
        maswe: &[],
        cve: &[],
    };

    /// Whether there is no reference at all.
    pub const fn is_empty(&self) -> bool {
        self.masvs.is_empty()
            && self.mastg.is_empty()
            && self.maswe.is_empty()
            && self.cve.is_empty()
    }
}

/// A rule, with what the report says about each of its findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rule {
    /// Stable identifier, never renamed nor reused.
    pub id: &'static str,
    /// Short title.
    pub title: &'static str,
    /// Default severity; a finding can adjust it, and its message then says
    /// why.
    pub severity: Severity,
    /// What the rule checks and why it matters.
    pub description: &'static str,
    /// What to do about a finding.
    pub recommendation: &'static str,
    /// References that apply to the rule.
    pub references: References,
}

/// A value that the evaluation of a finding needed and could not resolve:
/// a reference to a resource that is not resolved, or a string of the
/// manifest that the reader left undecoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Unresolved {
    /// The attribute that holds the value, as Android identifies it, such as
    /// `android:exported`.
    pub attribute: String,
    /// The resource identifier it references; 0 for a string left
    /// undecoded.
    pub reference: u32,
    /// For a string left undecoded, its index in the string pool of the
    /// document.
    pub string: Option<u32>,
    /// Why the reference is not resolved, as a stable code such as
    /// `missing` or `varies_by_version`; `None` when no resolution was
    /// attempted.
    pub reason: Option<&'static str>,
    /// The values the reference takes, when it resolves differently
    /// depending on the configuration.
    pub values: Vec<String>,
}

impl Unresolved {
    /// A reference that no resolution was attempted for.
    pub fn new(attribute: impl Into<String>, reference: u32) -> Self {
        Self {
            attribute: attribute.into(),
            reference,
            string: None,
            reason: None,
            values: Vec::new(),
        }
    }

    /// A string at `index` of the string pool of the document, that the
    /// reader left undecoded, its limit being reached: Android reads it, and
    /// the finding is evaluated at the worst case for any value it can have.
    pub fn undecoded(attribute: impl Into<String>, index: u32) -> Self {
        Self {
            attribute: attribute.into(),
            reference: 0,
            string: Some(index),
            reason: Some(UNDECODED_STRING),
            values: Vec::new(),
        }
    }
}

/// The reason of an [`Unresolved`] value that is a string left undecoded.
pub const UNDECODED_STRING: &str = "undecoded_string";

/// A value that the evaluation of a finding needed and resolved through the
/// resource table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Resolved {
    /// The attribute that holds the value, as Android identifies it.
    pub attribute: String,
    /// The resource identifier it references.
    pub reference: u32,
    /// The value it resolves to, as the package installer reads it.
    pub value: String,
}

/// Where a finding comes from in the analyzed file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Evidence {
    /// The file, as named in the archive, such as `AndroidManifest.xml`.
    pub file: Option<String>,
    /// Index of that file in the central directory of the archive.
    pub entry: Option<usize>,
    /// Path of the element, such as `manifest/application/activity[2]`, with
    /// the position of the element among its siblings of the same name.
    pub element: Option<String>,
    /// Index of the element in the document, in document order.
    pub element_index: Option<usize>,
    /// Offset of the node or chunk concerned in the document.
    pub offset: Option<u64>,
    /// Line number recorded in the node.
    pub line: Option<u32>,
    /// The attribute concerned, as Android identifies it.
    pub attribute: Option<String>,
    /// Index of the attribute in its element.
    pub attribute_index: Option<usize>,
    /// The component of Android whose reaction an anomaly describes.
    pub component: Option<&'static str>,
    /// Values that support the finding, in order: names and values.
    pub details: Vec<(String, String)>,
}

/// A finding, as the report presents it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// Identifier of the rule, the anomaly or the error.
    pub rule: &'static str,
    /// What produced the finding.
    pub source: Source,
    /// How serious it is.
    pub severity: Severity,
    /// Title of the rule.
    pub title: &'static str,
    /// What was found, for this occurrence.
    pub message: String,
    /// What the rule checks and why it matters.
    pub description: &'static str,
    /// What to do about it.
    pub recommendation: &'static str,
    /// Where it was found.
    pub evidence: Evidence,
    /// References that apply to this occurrence.
    pub references: References,
    /// Values the evaluation could not resolve. A finding with unresolved
    /// values is incomplete: it holds for at least one of their possible
    /// values, and its severity is that of the worst case.
    pub unresolved: Vec<Unresolved>,
    /// Values the evaluation resolved through the resource table, which the
    /// finding depends on.
    pub resolved: Vec<Resolved>,
}

impl Finding {
    /// A finding of `rule`, with its default severity and references.
    pub fn of(rule: &Rule, message: String, evidence: Evidence) -> Self {
        Self {
            rule: rule.id,
            source: Source::Rule,
            severity: rule.severity,
            title: rule.title,
            message,
            description: rule.description,
            recommendation: rule.recommendation,
            evidence,
            references: rule.references,
            unresolved: Vec::new(),
            resolved: Vec::new(),
        }
    }

    /// Whether the evaluation of the finding is complete.
    pub fn complete(&self) -> bool {
        self.unresolved.is_empty()
    }

    /// The finding with another severity.
    #[must_use]
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// The finding with other references.
    #[must_use]
    pub fn with_references(mut self, references: References) -> Self {
        self.references = references;
        self
    }

    /// The finding with unresolved values.
    #[must_use]
    pub fn with_unresolved(mut self, unresolved: Vec<Unresolved>) -> Self {
        self.unresolved = unresolved;
        self
    }
}
