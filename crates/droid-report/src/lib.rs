// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Findings model and report rendering.
//!
//! A finding is what the report presents to the analyst: a rule, a severity,
//! an explanation, the evidence of where it was found, a recommendation and
//! references to public catalogs. Findings come from three sources: the rules
//! that interpret the content of the application, the anomalies that the
//! readers report, and the errors that prevented a reader from reading a
//! file or a part of it, resource limits included. This crate holds the model,
//! turns anomalies and errors into findings, and renders the report as
//! versioned JSON and as text.

#![forbid(unsafe_code)]

pub mod convert;
mod finding;
pub mod json;
mod report;
pub mod text;

pub use finding::{
    Evidence, Finding, References, Resolved, Rule, Severity, Source, UNDECODED_STRING, Unresolved,
};
pub use report::{
    Analysis, Application, FORMAT, Input, MAX_FINDINGS_PER_RULE, Report, Status, VERSION,
};
