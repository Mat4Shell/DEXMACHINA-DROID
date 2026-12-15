// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Runs the whole analysis on arbitrary bytes, from the archive to the
//! rendered reports, and checks the invariants the report promises.

#![no_main]

use std::collections::HashMap;

use droid_archive::Limits;
use droid_arsc::table::TableLimits;
use droid_axml::xml::XmlLimits;
use droid_cli::{Options, analyze};
use droid_report::{MAX_FINDINGS_PER_RULE, Severity, Source, Status};
use libfuzzer_sys::fuzz_target;

// Far tighter than the defaults, so that the fuzzer spends its time on the
// analysis rather than on large structures.
const OPTIONS: Options = Options {
    zip: Limits {
        max_entries: 1024,
        max_central_directory_size: 1 << 18,
        max_entry_size: 1 << 18,
        max_total_size: 1 << 20,
        max_compression_ratio: 100,
        compression_ratio_min_size: 4096,
    },
    xml: XmlLimits {
        max_nodes: 512,
        max_attributes: 2048,
        max_string_units: 1 << 14,
    },
    table: TableLimits {
        max_string_units: 1 << 14,
        max_chain_visits: 1 << 14,
    },
};

/// What the JSON report may hold, at most, for each byte of input.
const REPORT_FACTOR: usize = 512;
const REPORT_SLACK: usize = 1 << 20;

fn printable(text: &str) -> bool {
    text.chars()
        .all(|c| c == '\n' || !droid_report::text::is_unsafe(c))
}

fuzz_target!(|data: &[u8]| {
    let report = analyze("input.apk", data, &OPTIONS);
    let names: Vec<&str> = report.analyses.iter().map(|a| a.name).collect();
    assert_eq!(names, ["archive", "resources", "manifest", "manifest_rules"]);
    // An analysis that failed stops the ones that depend on it.
    let statuses: Vec<Status> = report.analyses.iter().map(|a| a.status).collect();
    match statuses[0] {
        Status::Failed => assert_eq!(
            statuses[1..],
            [Status::NotPerformed, Status::NotPerformed, Status::NotPerformed]
        ),
        Status::Complete => {}
        other => panic!("archive analysis {other:?}"),
    }
    if statuses[2] == Status::Failed {
        assert_eq!(statuses[3], Status::NotPerformed);
    }
    assert_eq!(statuses[3] == Status::NotPerformed, report.application.is_none());

    let findings = report.findings();
    // Every reference left unresolved says why, whether or not the package
    // has a resource table.
    for finding in &findings {
        assert!(
            finding.unresolved.iter().all(|u| u.reason.is_some()),
            "{finding:?}"
        );
    }
    let mut per_rule: HashMap<&str, usize> = HashMap::new();
    let mut errors = 0usize;
    for (index, finding) in findings.iter().enumerate() {
        *per_rule.entry(finding.rule).or_default() += 1;
        if index > 0 {
            assert!(findings[index - 1].severity <= finding.severity);
        }
        match finding.source {
            Source::Error => {
                errors += 1;
                assert_eq!(finding.severity, Severity::Medium);
            }
            Source::Anomaly => {
                assert!(
                    finding.rule.starts_with("zip.")
                        || finding.rule.starts_with("axml.")
                        || finding.rule.starts_with("arsc.")
                );
                assert_eq!(
                    finding.severity == Severity::Critical,
                    !finding.references.cve.is_empty()
                );
            }
            Source::Rule => {
                assert!(finding.rule.starts_with("manifest."));
                assert!(!finding.rule.starts_with("manifest.error."));
                assert!(finding.references.cve.is_empty());
            }
        }
        assert_eq!(finding.complete(), finding.unresolved.is_empty());
        assert!(finding.evidence.details.len() <= 256);
    }
    // Every failed analysis comes with the error that explains it.
    let failed = statuses.iter().filter(|s| **s == Status::Failed).count();
    assert!(errors >= failed);
    assert!(per_rule.values().all(|&count| count <= MAX_FINDINGS_PER_RULE));

    let json = report.to_json();
    assert!(json.starts_with('{') && json.ends_with("}\n"));
    assert!(printable(&json));
    assert!(json.len() <= data.len() * REPORT_FACTOR + REPORT_SLACK, "{} bytes", json.len());
    let text = report.to_text();
    assert!(printable(&text));
    assert!(text.len() <= data.len() * REPORT_FACTOR + REPORT_SLACK);
    assert_eq!(analyze("input.apk", data, &OPTIONS).to_json(), json);
});
