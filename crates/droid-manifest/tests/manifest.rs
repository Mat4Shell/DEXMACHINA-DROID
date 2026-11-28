// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Reading the manifest from an archive, on archives and documents built byte
//! by byte.

#![cfg(test)]

#[path = "../../droid-axml/tests/support/mod.rs"]
mod axml;
#[path = "../../droid-archive/tests/support/mod.rs"]
mod zip;

use droid_archive::Limits;
use droid_archive::zip::{AnomalyKind as ZipKind, ReadError, ZipArchive};
use droid_axml::xml::{AnomalyKind, XmlError, XmlLimits};
use droid_manifest::{MANIFEST_NAME, ManifestError, read_manifest};
use zip::{EntrySpec, ZipBuilder};

fn archive_with(entry: EntrySpec) -> Vec<u8> {
    ZipBuilder::new()
        .entry(entry)
        .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"))
        .build()
}

fn root_name(manifest: &droid_manifest::Manifest) -> Option<&str> {
    let doc = &manifest.document;
    doc.string_ref(doc.root()?.name)
}

#[test]
fn reads_stored_and_deflated_manifests() {
    for entry in [
        EntrySpec::stored(MANIFEST_NAME, &axml::standard_manifest()),
        EntrySpec::deflated(MANIFEST_NAME, &axml::standard_manifest()),
    ] {
        let data = archive_with(entry);
        let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
        let manifest = read_manifest(&archive, XmlLimits::default()).unwrap();
        assert_eq!(manifest.entry, 0);
        assert!(manifest.read_anomalies.is_empty());
        assert!(manifest.document.anomalies().is_empty());
        assert_eq!(root_name(&manifest), Some("manifest"));
    }
}

#[test]
fn reports_a_missing_manifest() {
    let data = ZipBuilder::new()
        .entry(EntrySpec::stored("classes.dex", b"dex\n035\0"))
        .build();
    let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
    let error = read_manifest(&archive, XmlLimits::default()).unwrap_err();
    assert_eq!(error, ManifestError::Missing);
    assert_eq!(error.code(), "manifest.error.missing");
}

#[test]
fn reads_a_manifest_with_an_unknown_method_as_stored() {
    let mut entry = EntrySpec::stored(MANIFEST_NAME, &axml::standard_manifest());
    entry.method = 0x1234;
    let data = archive_with(entry);
    let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
    assert!(
        archive
            .entry_anomalies(0)
            .any(|a| matches!(a.kind, ZipKind::UnsupportedMethod { method: 0x1234 }))
    );
    let manifest = read_manifest(&archive, XmlLimits::default()).unwrap();
    assert_eq!(root_name(&manifest), Some("manifest"));
}

#[test]
fn reports_an_entry_larger_than_its_manifest() {
    let mut content = axml::standard_manifest();
    let end = u64::try_from(content.len()).unwrap();
    content.extend_from_slice(&[0x5a; 4096]);
    let data = archive_with(EntrySpec::stored(MANIFEST_NAME, &content));
    let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
    let manifest = read_manifest(&archive, XmlLimits::default()).unwrap();
    let kinds: Vec<_> = manifest
        .document
        .anomalies()
        .iter()
        .map(|a| a.kind.clone())
        .collect();
    assert_eq!(
        kinds,
        [AnomalyKind::TrailingData {
            offset: end,
            len: 4096
        }]
    );
    assert!(manifest.document.android_accepts());
    assert_eq!(root_name(&manifest), Some("manifest"));
}

#[test]
fn reports_unreadable_and_unparsable_manifests() {
    let mut entry = EntrySpec::stored(MANIFEST_NAME, &axml::standard_manifest());
    entry.uncompressed_size = 1 << 20;
    entry.compressed_size = 1 << 20;
    let data = archive_with(entry);
    let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
    let error = read_manifest(&archive, XmlLimits::default()).unwrap_err();
    assert!(matches!(
        error,
        ManifestError::Read {
            entry: 0,
            error: ReadError::OutOfBounds
        }
    ));
    assert_eq!(error.code(), "zip.read.out_of_bounds");

    let data = archive_with(EntrySpec::stored(MANIFEST_NAME, b"<?xml"));
    let archive = ZipArchive::parse(&data, Limits::default()).unwrap();
    let error = read_manifest(&archive, XmlLimits::default()).unwrap_err();
    assert_eq!(
        error,
        ManifestError::Xml {
            entry: 0,
            error: XmlError::TooShort { len: 5 }
        }
    );
}
