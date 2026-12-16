// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Model of the Android manifest and network security configuration.
//!
//! [`read_manifest`] finds the manifest in an archive and reads it the way the
//! package installer does: the entry is located and read by the resource
//! loader, then parsed as binary XML. [`ManifestModel`] interprets its content
//! the way the package parser does, and [`rules`] turn that interpretation
//! into findings.

#![forbid(unsafe_code)]

mod framework;
pub mod model;
pub mod permissions;
pub mod resources;
pub mod rules;
pub mod value;

pub use model::ManifestModel;

use std::error::Error;
use std::fmt;

use droid_archive::zip::{Anomaly as ZipAnomaly, ReadError, ZipArchive};
use droid_axml::xml::{XmlDocument, XmlError, XmlLimits};

/// Name of the manifest entry.
pub const MANIFEST_NAME: &str = "AndroidManifest.xml";

/// The manifest of an archive, as the package installer reads it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Manifest {
    /// Index of the manifest entry in the archive.
    pub entry: usize,
    /// Anomalies found while reading the content of the entry. Those found
    /// when opening the archive stay with the archive.
    pub read_anomalies: Vec<ZipAnomaly>,
    /// The binary XML document.
    pub document: XmlDocument,
}

/// Why the manifest could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestError {
    /// The archive has no entry named `AndroidManifest.xml`. Android refuses
    /// to install it.
    Missing,
    /// The entry could not be read.
    Read {
        /// Index of the manifest entry.
        entry: usize,
        /// Why it could not be read.
        error: ReadError,
    },
    /// The entry was read, but is not a binary XML document that the reader
    /// can parse.
    Xml {
        /// Index of the manifest entry.
        entry: usize,
        /// Why it could not be parsed.
        error: XmlError,
    },
}

impl ManifestError {
    /// Stable identifier of the error: `manifest.error.missing`, or the code
    /// of the ZIP or binary XML error.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Missing => "manifest.error.missing",
            Self::Read { error, .. } => error.code(),
            Self::Xml { error, .. } => error.code(),
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(f, "no {MANIFEST_NAME} entry"),
            Self::Read { entry, error } => write!(f, "entry {entry}: {error}"),
            Self::Xml { entry, error } => write!(f, "entry {entry}: {error}"),
        }
    }
}

impl Error for ManifestError {}

/// Finds and reads the manifest of `archive`.
///
/// The entry is located like the resource loader's lookup, which takes the
/// first entry with that name, and its content is read like the resource
/// loader reads it (inflated for method 8, read as stored otherwise), under
/// the limits of the archive. A manifest that cannot be read is an error to
/// report as a finding, never a missing manifest.
pub fn read_manifest(
    archive: &ZipArchive<'_>,
    limits: XmlLimits,
) -> Result<Manifest, ManifestError> {
    let entry = archive
        .find(MANIFEST_NAME.as_bytes())
        .ok_or(ManifestError::Missing)?
        .index;
    let content = archive
        .read(entry)
        .map_err(|error| ManifestError::Read { entry, error })?;
    let document = XmlDocument::parse_with_names(&content.data, limits, model::COMPARED_NAMES)
        .map_err(|error| ManifestError::Xml { entry, error })?;
    Ok(Manifest {
        entry,
        read_anomalies: content.anomalies,
        document,
    })
}
