// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Generates the finding catalog, `docs/findings.md`, from the code.
//!
//! The rules come from `droid_manifest::rules::RULES`, with their identifier,
//! title, default severity, description, recommendation and references; the
//! severities of anomalies and errors come from `droid_report::convert`. The
//! ignored test rewrites the catalog; the continuous integration runs it and
//! fails if the committed file differs.

#![cfg(test)]

use std::fmt::Write as _;
use std::path::PathBuf;

use droid_anomaly::Impact;
use droid_manifest::rules::RULES;
use droid_report::convert::{ERROR_SEVERITY, MAX_GROUPED_OCCURRENCES, anomaly_severity};
use droid_report::{FORMAT, MAX_FINDINGS_PER_RULE, References, Rule, VERSION};

const CATALOG_PATH: &str = "../../docs/findings.md";
const REGENERATE: &str = "cargo test -p droid-cli --test findings_catalog -- --ignored";

const INTRODUCTION: &str = "\
A finding is what DROID's report presents to the analyst: an identifier, a severity, a title, an \
explanation of what was found, the evidence of where it was found, a recommendation and \
references to public catalogs. This catalog lists the rules that produce findings, and explains \
how the anomalies and errors of the readers become findings. It is generated from the source \
code and is not meant to be edited by hand: after a change to the rules, regenerate it by \
running `{REGENERATE}` from the root of the repository; the continuous integration regenerates \
it for every pull request and fails if the result differs from the committed file.

Findings come from three sources. Rules interpret the content of the application the way \
Android interprets it, starting with the manifest as the package installer reads it: which \
element and which attribute it reads, with which lookup, which default it applies and how that \
default depends on the target SDK version. Anomalies are the constructions that DROID's readers \
report, listed with their meaning in the [anomaly catalog](anomalies.md). Errors are what \
prevented a reader from reading a file or a part of it, including the resource limits that \
protect the analysis.

Each finding has a stable identifier, never renamed nor reused. A rule's identifier starts with \
the area it analyzes, such as `manifest.`; the identifiers under `manifest.error.` are reserved \
for errors. A finding made of an anomaly or of an error takes its code as identifier, such as \
`zip.entry.duplicate_name` or `zip.limit.entries`.

The severity takes one of five values: `critical` for a known vulnerability or a weakness that \
is directly exploitable, `high` for a weakness that is likely exploitable or a construction that \
shows Android something different from what analysis tools see, `medium` for a weakness that \
needs specific conditions or a construction that deserves a review, `low` for a hardening issue \
with a limited effect, and `info` for context with no direct risk. Each rule has a default \
severity, which a finding can adjust to its context, for instance for the kind of component \
concerned, and its message then says why.

Some values that a rule needs are references to resources, which Android resolves through the \
resource table of the application. DROID resolves them the way the package installer does, for \
every version of Android from the minimum SDK version of the application to the reference, with \
and without the flagged resources of the table. A reference that gives the same value in all of \
them is resolved: the finding lists it under `resolved` with its value. Otherwise, because the \
package has no resource table, because the reference points to the framework, to a shared \
library or to a missing resource, because its value depends on the version of Android or on \
flags, or because the resolutions of the manifest spent their budget of lookups, the rule is evaluated for every value the reference could have; if one of them triggers \
it, the finding is reported with the severity of that worst case, marked as incomplete, with the \
attribute, the resource identifier it depends on, a stable code that says why it is not resolved \
and, when they differ, the values it takes. A string that varies with the configuration, such as \
a translated string, is read as no value by the accessor that the installer uses for names, \
which the resolved value then says. An element that Android reads only when a feature flag is enabled on \
the device is evaluated as present, and its feature flags are listed in the evidence.

The same holds for a string of the manifest that the reader leaves undecoded, its limit on the \
strings it decodes being reached: Android reads it, DROID does not know it, and a rule that needs \
it is evaluated for every value it could have, with the code `undecoded_string` and the index of \
the string in place of a resource identifier. A name of an element or of an attribute, however, \
is never left unknown: the reader reads it far enough to tell whether it is one of the names that \
the package parser compares, so that no element nor attribute that Android reads is missing from \
the evaluation. A file cannot hide a finding by making the reader reach its limits: at worst, the \
finding is reported as incomplete.

The JSON report has the format `{FORMAT}`, version {VERSION}. Adding a field or a value does not \
change the version; removing, renaming or changing the meaning of a field increments it. The \
findings are sorted by severity, then by identifier and location, and the report holds neither \
dates nor absolute paths, so that two analyses of the same file produce the same bytes. The text \
report is meant for people, and its layout may change. Both escape every control character and \
every character that changes the direction of text, which an analyzed file could otherwise use \
to send escape sequences to a terminal or to disguise a value.

A small file must not make the report disproportionate. The report keeps at most \
{MAX_PER_RULE} findings of each rule and counts the others, and informational anomalies of the \
same kind and component are grouped into one finding, which lists up to {MAX_GROUPED} of their \
occurrences and counts them all.";

fn impact_label(impact: Impact) -> &'static str {
    impact.code()
}

fn severity_table() -> String {
    let mut out = String::from("| Source | Severity |\n| :- | :- |\n");
    writeln!(
        out,
        "| Anomaly that carries a known vulnerability (CVE) | `{}`, whatever its impact |",
        anomaly_severity(Impact::Informational, &["CVE"]).code()
    )
    .unwrap();
    for impact in [
        Impact::InputRejected,
        Impact::ItemRejected,
        Impact::Divergence,
        Impact::Suspicious,
        Impact::Informational,
    ] {
        writeln!(
            out,
            "| Anomaly of impact `{}` | `{}` |",
            impact_label(impact),
            anomaly_severity(impact, &[]).code()
        )
        .unwrap();
    }
    writeln!(
        out,
        "| Error, resource limits included | `{}` |",
        ERROR_SEVERITY.code()
    )
    .unwrap();
    out
}

fn references(references: &References) -> String {
    let mut parts = Vec::new();
    for (label, list) in [
        ("OWASP MASVS", references.masvs),
        ("OWASP MASTG", references.mastg),
        ("OWASP MASWE", references.maswe),
        ("CVE", references.cve),
    ] {
        if !list.is_empty() {
            let items: Vec<String> = list.iter().map(|item| format!("`{item}`")).collect();
            parts.push(format!("{label} {}", items.join(", ")));
        }
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join("; ")
    }
}

fn anchor(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

fn rule_section(rule: &Rule) -> String {
    let mut out = String::new();
    writeln!(out, "### `{}`\n", rule.id).unwrap();
    writeln!(
        out,
        "**{}**. Default severity: `{}`.\n",
        rule.title,
        rule.severity.code()
    )
    .unwrap();
    writeln!(out, "{}\n", rule.description).unwrap();
    writeln!(out, "Recommendation: {}\n", rule.recommendation).unwrap();
    writeln!(out, "References: {}.", references(&rule.references)).unwrap();
    out
}

fn render() -> String {
    let mut out = format!(
        "<!-- Generated from crates/droid-manifest/src/rules.rs and crates/droid-report/src/convert.rs by `{REGENERATE}`. Do not edit by hand. -->\n\n"
    );
    out.push_str("# Finding catalog\n\n");
    out.push_str(
        &INTRODUCTION
            .replace("{REGENERATE}", REGENERATE)
            .replace("{FORMAT}", FORMAT)
            .replace("{VERSION}", &VERSION.to_string())
            .replace("{MAX_PER_RULE}", &MAX_FINDINGS_PER_RULE.to_string())
            .replace("{MAX_GROUPED}", &MAX_GROUPED_OCCURRENCES.to_string()),
    );
    out.push_str("\n\n## Anomalies and errors\n\n");
    out.push_str(
        "Every anomaly and every error becomes a finding, whose severity depends on its source and \
         on the impact of the anomaly:\n\n",
    );
    out.push_str(&severity_table());
    out.push_str("\n## Rules on the manifest\n\n");
    out.push_str("| Identifier | Title | Default severity |\n| :- | :- | :- |\n");
    for rule in RULES {
        writeln!(
            out,
            "| [`{}`](#{}) | {} | `{}` |",
            rule.id,
            anchor(rule.id),
            rule.title,
            rule.severity.code()
        )
        .unwrap();
    }
    for rule in RULES {
        out.push('\n');
        out.push_str(&rule_section(rule));
    }
    out
}

#[test]
fn every_rule_is_in_the_catalog() {
    let catalog = render();
    for rule in RULES {
        assert!(
            catalog.contains(&format!("### `{}`", rule.id)),
            "{}",
            rule.id
        );
    }
}

#[test]
fn anchors_follow_github() {
    assert_eq!(
        anchor("manifest.component.exported_unprotected"),
        "manifestcomponentexported_unprotected"
    );
}

#[test]
#[ignore = "writes docs/findings.md; run by the continuous integration, which then compares it"]
fn write_findings_catalog() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CATALOG_PATH);
    std::fs::write(path, render()).unwrap();
}
