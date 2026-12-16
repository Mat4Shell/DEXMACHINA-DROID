// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The analysis that the `droid` command runs, from the bytes of a package to
//! its report.
//!
//! [`analyze`] opens the archive the way Android's ZIP library does, reads the
//! resource table and the manifest the way the package installer does, turns
//! every anomaly and every error into a finding, builds the semantic model of
//! the manifest with its references to resources resolved, and evaluates the
//! rules on it. Nothing is written to disk.

#![forbid(unsafe_code)]

use droid_archive::Limits;
use droid_archive::zip::ZipArchive;
use droid_arsc::table::{ResourceTable, TableLimits};
use droid_axml::xml::XmlLimits;
use droid_manifest::resources::{self, Table};
use droid_manifest::rules::Context;
use droid_manifest::{MANIFEST_NAME, ManifestError, read_manifest};
use droid_report::convert::{self, ElementPaths, entry_name};
use droid_report::{Application, Evidence, Input, Report, Status};

/// Version of the tool, written in the reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The largest file that the command reads, in bytes.
pub const MAX_INPUT_SIZE: u64 = 2 << 30;

/// The limits that the readers enforce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// Limits of the ZIP reader.
    pub zip: Limits,
    /// Limits of the binary XML reader.
    pub xml: XmlLimits,
    /// Limits of the resource table reader.
    pub table: TableLimits,
}

/// Name of the resource table entry.
pub const TABLE_NAME: &str = "resources.arsc";

/// Code of the error reported when the input is larger than
/// [`MAX_INPUT_SIZE`].
pub const INPUT_SIZE_LIMIT: &str = "input.limit.size";

/// The report of a file that was not read because it is larger than
/// [`MAX_INPUT_SIZE`].
pub fn too_large(name: &str, size: u64) -> Report {
    let mut report = Report::new(
        VERSION,
        Input {
            name: name.to_string(),
            size,
        },
    );
    report.add(convert::error(
        INPUT_SIZE_LIMIT,
        format!("the file is {size} bytes, limit is {MAX_INPUT_SIZE}"),
        Evidence::default(),
    ));
    report.analysis(
        "archive",
        Status::Failed,
        Some(INPUT_SIZE_LIMIT.to_string()),
    );
    report.analysis("resources", Status::NotPerformed, None);
    report.analysis("manifest", Status::NotPerformed, None);
    report.analysis("manifest_rules", Status::NotPerformed, None);
    report
}

/// The resource table of the package, as read.
enum TableState {
    Absent,
    Unreadable,
    Read(Box<ResourceTable>),
}

/// Finds and reads the resource table of `archive`, like the resource loader
/// does: the first entry with its name.
fn read_table(archive: &ZipArchive<'_>, limits: TableLimits, report: &mut Report) -> TableState {
    let entries = archive.entries();
    let Some(found) = archive.find(TABLE_NAME.as_bytes()) else {
        report.analysis(
            "resources",
            Status::NotPerformed,
            Some(format!("no {TABLE_NAME} entry")),
        );
        return TableState::Absent;
    };
    let entry = found.index;
    let file = entries
        .get(entry)
        .map_or_else(|| TABLE_NAME.to_string(), entry_name);
    let content = match archive.read(entry) {
        Ok(content) => content,
        Err(error) => {
            let evidence = Evidence {
                file: Some(file),
                entry: Some(entry),
                ..Evidence::default()
            };
            report.add(convert::error(error.code(), error.to_string(), evidence));
            report.analysis("resources", Status::Failed, Some(error.code().to_string()));
            return TableState::Unreadable;
        }
    };
    report.extend(convert::group_informational(
        content
            .anomalies
            .iter()
            .map(|anomaly| convert::zip_anomaly(anomaly, entries))
            .collect(),
    ));
    let table = ResourceTable::parse(content.data, limits);
    report.extend(convert::group_informational(
        table
            .anomalies()
            .iter()
            .map(|anomaly| convert::table_anomaly(anomaly, &file, entry))
            .collect(),
    ));
    // The limits of the reader measure its work, not the file: reaching one
    // makes the analysis incomplete, without an anomaly.
    let exhausted = table.exhausted();
    let mut undone = Vec::new();
    if let Some((first, skipped)) = exhausted.strings {
        undone.push(format!(
            "{skipped} strings left undecoded from string {first}"
        ));
    }
    if let Some(visits) = exhausted.chains {
        undone.push(format!(
            "chains of references and parents no longer followed after {visits} visits"
        ));
    }
    if exhausted.any() {
        report.analysis(
            "resources",
            Status::Incomplete,
            Some(format!(
                "the reader reached its limits: {}",
                undone.join("; ")
            )),
        );
    } else {
        report.analysis("resources", Status::Complete, None);
    }
    TableState::Read(Box::new(table))
}

/// Analyzes the package `data`, named `name`.
pub fn analyze(name: &str, data: &[u8], options: &Options) -> Report {
    let mut report = Report::new(
        VERSION,
        Input {
            name: name.to_string(),
            size: u64::try_from(data.len()).unwrap_or(u64::MAX),
        },
    );
    let archive = match ZipArchive::parse(data, options.zip) {
        Ok(archive) => archive,
        Err(error) => {
            report.add(convert::error(
                error.code(),
                error.to_string(),
                Evidence::default(),
            ));
            report.analysis("archive", Status::Failed, Some(error.code().to_string()));
            report.analysis("resources", Status::NotPerformed, None);
            report.analysis("manifest", Status::NotPerformed, None);
            report.analysis("manifest_rules", Status::NotPerformed, None);
            return report;
        }
    };
    let entries = archive.entries();
    report.extend(convert::group_informational(
        archive
            .anomalies()
            .iter()
            .map(|anomaly| convert::zip_anomaly(anomaly, entries))
            .collect(),
    ));
    report.analysis("archive", Status::Complete, None);

    let table = read_table(&archive, options.table, &mut report);

    let manifest = match read_manifest(&archive, options.xml) {
        Ok(manifest) => manifest,
        Err(error) => {
            let (entry, message) = match &error {
                ManifestError::Missing => (None, format!("no {MANIFEST_NAME} entry")),
                ManifestError::Read { entry, error } => (Some(*entry), error.to_string()),
                ManifestError::Xml { entry, error } => (Some(*entry), error.to_string()),
                _ => (None, error.to_string()),
            };
            let evidence = Evidence {
                file: Some(
                    entry
                        .and_then(|entry| entries.get(entry))
                        .map_or_else(|| MANIFEST_NAME.to_string(), entry_name),
                ),
                entry,
                ..Evidence::default()
            };
            report.add(convert::error(error.code(), message, evidence));
            report.analysis("manifest", Status::Failed, Some(error.code().to_string()));
            report.analysis("manifest_rules", Status::NotPerformed, None);
            return report;
        }
    };
    let file = entries
        .get(manifest.entry)
        .map_or_else(|| MANIFEST_NAME.to_string(), entry_name);
    report.extend(convert::group_informational(
        manifest
            .read_anomalies
            .iter()
            .map(|anomaly| convert::zip_anomaly(anomaly, entries))
            .collect(),
    ));
    let document = &manifest.document;
    let paths = ElementPaths::new(document);
    report.extend(convert::group_informational(
        document
            .anomalies()
            .iter()
            .map(|anomaly| convert::xml_anomaly(anomaly, document, &paths, &file, manifest.entry))
            .collect(),
    ));
    // The limit of the reader measures its work, not the document: reaching
    // it makes the analysis incomplete, without an anomaly.
    if let Some((first, skipped)) = document.exhausted() {
        report.analysis(
            "manifest",
            Status::Incomplete,
            Some(format!(
                "the reader reached its limits: {skipped} strings left undecoded from string {first}"
            )),
        );
    } else {
        report.analysis("manifest", Status::Complete, None);
    }

    let context = Context {
        file: &file,
        entry: manifest.entry,
        paths: &paths,
    };
    let table = match &table {
        TableState::Absent => Table::Absent,
        TableState::Unreadable => Table::Unreadable,
        TableState::Read(table) => Table::Read(table),
    };
    let (model, evaluation) = resources::evaluate(document, table, &context);
    report.application = Some(Application {
        package: model.package.clone(),
        version_code: model.version_code.as_ref().map(describe_int),
        version_name: model.version_name.as_ref().map(|name| match name {
            droid_manifest::value::Val::Known(Some(name)) => name.clone(),
            droid_manifest::value::Val::Known(None) => String::new(),
            droid_manifest::value::Val::Unresolved(pending) => pending.to_string(),
            droid_manifest::value::Val::Invalid(reason) => format!("invalid ({reason})"),
        }),
        min_sdk: model
            .min_sdk
            .as_ref()
            .map(droid_manifest::model::TargetSdk::describe),
        target_sdk: Some(model.target_sdk.describe()),
    });
    let incomplete = evaluation.incomplete();
    let mut notes = Vec::new();
    if incomplete > 0 {
        notes.push(format!(
            "{incomplete} finding(s) depend on references to resources that are not resolved"
        ));
    }
    if evaluation.completed > 0 {
        notes.push(format!(
            "{} finding(s) completed by resolving references",
            evaluation.completed
        ));
    }
    if evaluation.dismissed > 0 {
        notes.push(format!(
            "{} finding(s) no longer hold once references are resolved",
            evaluation.dismissed
        ));
    }
    if evaluation.budget_exhausted {
        notes.push("the resolution of references stopped at its budget".to_string());
    }
    if evaluation.added > 0 {
        notes.push(format!(
            "{} finding(s) hold only once references are resolved",
            evaluation.added
        ));
    }
    for finding in evaluation.findings {
        report.add(finding);
    }
    let status = if incomplete > 0 {
        Status::Incomplete
    } else {
        Status::Complete
    };
    let reason = (!notes.is_empty()).then(|| notes.join("; "));
    report.analysis("manifest_rules", status, reason);
    report
}

fn describe_int(value: &droid_manifest::value::Val<i32>) -> String {
    match value {
        droid_manifest::value::Val::Known(value) => value.to_string(),
        droid_manifest::value::Val::Unresolved(pending) => pending.to_string(),
        droid_manifest::value::Val::Invalid(reason) => format!("invalid ({reason})"),
    }
}
