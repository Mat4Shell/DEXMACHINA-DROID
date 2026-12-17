// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The ZIP container part of the catalog.

#![cfg(test)]

use droid_archive::zip::{
    AnomalyKind, Component, Impact, LONG_NAME_COMPONENT_LEN, LONG_NAME_LEN, LocalField, Scope,
};

use super::{Format, Kind, join_words};

/// Constants that the documentation links to, with their values.
const CONSTANTS: [(&str, usize); 2] = [
    ("LONG_NAME_LEN", LONG_NAME_LEN),
    ("LONG_NAME_COMPONENT_LEN", LONG_NAME_COMPONENT_LEN),
];

/// How the catalog describes the scope of a kind, which the reader decides.
fn describe(scope: Scope) -> String {
    match scope {
        Scope::Archive => {
            "none: the archive structure, read by the ZIP library that all components share"
                .to_string()
        }
        Scope::ArchiveIn(component) => {
            format!("`{}`, for the whole archive", component.code())
        }
        Scope::Entry => format!(
            "the component that reads the entry ({})",
            entry_component_list()
        ),
        Scope::EntryAndJarSignature => format!(
            "the component that reads the entry ({}), and once more `jar_signature` \
             when that component is another one",
            entry_component_list()
        ),
        Scope::EntryIn(component) => format!("`{}`", component.code()),
    }
}

/// The scope of a kind, in a few words for the summary table.
fn summary(scope: Scope) -> String {
    match scope {
        Scope::Archive => "none".to_string(),
        Scope::ArchiveIn(component) | Scope::EntryIn(component) => {
            format!("`{}`", component.code())
        }
        Scope::Entry => "entry's reader".to_string(),
        Scope::EntryAndJarSignature => "entry's reader, `jar_signature`".to_string(),
    }
}

fn entry_component_list() -> String {
    let codes: Vec<String> = Component::ENTRY_READERS
        .iter()
        .map(|component| format!("`{}`", component.code()))
        .collect();
    join_words(&codes, "or")
}

/// A kind with the values that the catalog documents. Its components come
/// from the reader, through the scope of the kind: every value must have the
/// same scope.
fn with_values(values: Vec<(AnomalyKind, Option<&'static str>)>) -> Kind<Zip> {
    let scope = values.first().map(|(kind, _)| kind.scope()).unwrap();
    assert!(
        values.iter().all(|(kind, _)| kind.scope() == scope),
        "values of one kind with different scopes"
    );
    Kind {
        components: scope.possible_components(),
        scope: describe(scope),
        summary: summary(scope),
        values,
    }
}

fn kind(value: AnomalyKind) -> Kind<Zip> {
    with_values(vec![(value, None)])
}

pub struct Zip;

impl Format for Zip {
    type Kind = AnomalyKind;
    type Component = Component;
    const TITLE: &'static str = "ZIP container";
    const MODULE: &'static str = "zip";
    const SOURCE: &'static str = include_str!("../../../droid-archive/src/zip/anomaly.rs");
    const SOURCE_PATH: &'static str = "crates/droid-archive/src/zip/anomaly.rs";
    const INTRODUCTION: &'static str = INTRODUCTION;

    fn kinds() -> Vec<Kind<Self>> {
        zip_kinds()
    }

    fn code(kind: &AnomalyKind) -> &'static str {
        kind.code()
    }

    fn known_vulnerabilities(kind: &AnomalyKind) -> &'static [&'static str] {
        kind.known_vulnerabilities()
    }

    fn other_versions(kind: &AnomalyKind) -> &'static [droid_anomaly::OtherVersion] {
        kind.other_versions()
    }

    fn impact(kind: &AnomalyKind, component: Option<Component>) -> Impact {
        kind.impact_in(component)
    }

    fn component_code(component: Component) -> &'static str {
        component.code()
    }

    fn link(target: &str) -> Option<String> {
        let path = target.strip_prefix("super::")?;
        let (_, value) = CONSTANTS.iter().find(|(constant, _)| *constant == path)?;
        Some(format!("`{path}` ({value})"))
    }
}

const INTRODUCTION: &str = "\
The ZIP reader of `droid-archive` reads the container of an Android package the way Android \
itself reads it. Android does not read an archive with a single reader. All its components \
locate entries through the same ZIP library, but each reads their content in its own way: the \
resource loader (`resources`) reads the manifest, the resource table, resources, assets and any \
entry that no other component claims; ART (`dex`) loads `classes.dex`, `classes2.dex` and the \
following ones; the native library installer and the dynamic linker (`native_libraries`) handle \
`lib/<abi>/<name>`; the JAR signature verifier of APK Signature Scheme v1 (`jar_signature`) reads \
the signature files under `META-INF/` and digests every other entry; and the APK Signature Scheme \
v2 and v3 verifiers (`signing_block`) treat the central directory and its end record as signed \
sections. An anomaly about an entry names the component that reads that kind of entry, chosen \
from its name, and is reported once more for every other component that reacts differently to \
the same entry. An anomaly about the structure of the archive, which the shared ZIP library reads \
for every component, names no component. Errors that prevent the reader from opening the archive \
or from reading an entry have codes under `zip.error`, `zip.limit` and `zip.read`.";

fn zip_kinds() -> Vec<Kind<Zip>> {
    use AnomalyKind as K;
    vec![
        kind(K::EocdLengthMismatch {
            declared_end: 0,
            actual_len: 0,
        }),
        kind(K::EocdMultipleCandidates {
            offsets: Vec::new(),
        }),
        kind(K::EocdComment { len: 0 }),
        kind(K::EocdMultiDisk {
            disk: 0,
            cd_disk: 0,
            entries_on_disk: 0,
            entries_total: 0,
        }),
        kind(K::Zip64),
        kind(K::Zip64LocatorMissing),
        kind(K::Zip64EocdMismatch),
        kind(K::EmptyArchive),
        kind(K::PrefixData { len: 0 }),
        kind(K::DexPrefix),
        kind(K::DexPrefixRelocated),
        kind(K::OffsetsShifted { delta: 0 }),
        kind(K::HiddenCentralRecords { count: 0 }),
        kind(K::CentralDirectoryTrailingBytes { len: 0 }),
        kind(K::CentralDirectoryGap { offset: 0, len: 0 }),
        with_values(vec![
            (
                K::UnaccountedData {
                    offset: 0,
                    len: 0,
                    zero_filled: true,
                },
                Some("all the bytes are zero"),
            ),
            (
                K::UnaccountedData {
                    offset: 0,
                    len: 0,
                    zero_filled: false,
                },
                Some("some bytes are not zero"),
            ),
        ]),
        kind(K::HiddenLocalHeaders {
            offset: 0,
            count: 0,
        }),
        kind(K::SigningBlockMalformed),
        kind(K::DuplicateName { first: 0 }),
        kind(K::CaseCollision { first: 0 }),
        kind(K::InvalidName),
        kind(K::NameNotStrictUtf8),
        kind(K::EmptyName),
        kind(K::LongName {
            len: 0,
            longest_component: 0,
        }),
        kind(K::NameLengthOverflow {
            lib_prefix: true,
            bc_suffix: false,
        }),
        kind(K::PathTraversal),
        kind(K::AbsolutePath),
        kind(K::Backslash),
        kind(K::Symlink),
        kind(K::DexUnreachable { missing: 2 }),
        kind(K::LocalHeaderOutOfRange),
        kind(K::LocalHeaderTruncated),
        kind(K::LocalHeaderMissing),
        kind(K::LocalNameMismatch),
        kind(K::LocalMethodMismatch {
            central: 0,
            local: 0,
        }),
        kind(K::LocalFlagsMismatch {
            central: 0,
            local: 0,
        }),
        with_values(vec![
            (
                K::LocalValueMismatch {
                    field: LocalField::Crc32,
                    data_descriptor: true,
                },
                Some("the local header announces a data descriptor"),
            ),
            (
                K::LocalValueMismatch {
                    field: LocalField::Crc32,
                    data_descriptor: false,
                },
                Some("the local header announces no data descriptor"),
            ),
        ]),
        kind(K::LocalZip64Invalid),
        kind(K::Zip64ExtraInvalid),
        kind(K::DataOutOfRange),
        kind(K::EncryptedFlag { strong: false }),
        kind(K::UnsupportedMethod { method: 99 }),
        kind(K::StoredSizeMismatch),
        kind(K::Overlap { other: 0 }),
        kind(K::SharedDataUnread {
            other: 0,
            budget: 0,
        }),
        kind(K::LocalExtraUnread { len: 0 }),
        kind(K::CrcMismatch {
            declared: 0,
            actual: 0,
        }),
        kind(K::DataDescriptorMismatch),
        kind(K::DataDescriptorUnreadable),
        kind(K::DeflateTrailingData { len: 0 }),
    ]
}

#[test]
fn scopes_name_the_components_of_entries() {
    for component in Component::ENTRY_READERS {
        let name = match component {
            Component::Resources => "AndroidManifest.xml",
            Component::Dex => "classes.dex",
            Component::NativeLibraries => "lib/arm64-v8a/libmain.so",
            Component::JarSignature => "META-INF/MANIFEST.MF",
            _ => unreachable!(),
        };
        assert_eq!(Component::for_entry(name.as_bytes()), component);
    }
}
