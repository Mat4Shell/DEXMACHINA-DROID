// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The ZIP container part of the catalog.

#![cfg(test)]

use droid_archive::zip::{
    AnomalyKind, Component, Impact, LONG_NAME_COMPONENT_LEN, LONG_NAME_LEN, LocalField,
};

use super::{Format, Kind, join_words};

/// Components that read entries: the ones `Component::for_entry` returns.
pub const ENTRY_COMPONENTS: [Component; 4] = [
    Component::Resources,
    Component::Dex,
    Component::NativeLibraries,
    Component::JarSignature,
];

/// Constants that the documentation links to, with their values.
const CONSTANTS: [(&str, usize); 2] = [
    ("LONG_NAME_LEN", LONG_NAME_LEN),
    ("LONG_NAME_COMPONENT_LEN", LONG_NAME_COMPONENT_LEN),
];

/// The components an anomaly kind is reported for, as the reader emits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The whole archive, read by the shared ZIP library: no component.
    Archive,
    /// The whole archive, for one component.
    ArchiveIn(Component),
    /// An entry, for the component that reads it.
    Entry,
    /// An entry, for the component that reads it, and once more for the JAR
    /// signature verifier.
    EntryAndJarSignature,
    /// An entry, always for the same component, whatever reads the entry.
    EntryIn(Component),
}

impl Scope {
    fn components(self) -> Vec<Option<Component>> {
        match self {
            Self::Archive => vec![None],
            Self::ArchiveIn(component) | Self::EntryIn(component) => vec![Some(component)],
            Self::Entry | Self::EntryAndJarSignature => {
                ENTRY_COMPONENTS.iter().copied().map(Some).collect()
            }
        }
    }

    fn describe(self) -> String {
        match self {
            Self::Archive => {
                "none: the archive structure, read by the ZIP library that all components share"
                    .to_string()
            }
            Self::ArchiveIn(component) => {
                format!("`{}`, for the whole archive", component.code())
            }
            Self::Entry => format!(
                "the component that reads the entry ({})",
                entry_component_list()
            ),
            Self::EntryAndJarSignature => format!(
                "the component that reads the entry ({}), and once more `jar_signature` \
                 when that component is another one",
                entry_component_list()
            ),
            Self::EntryIn(component) => format!("`{}`", component.code()),
        }
    }

    fn summary(self) -> String {
        match self {
            Self::Archive => "none".to_string(),
            Self::ArchiveIn(component) | Self::EntryIn(component) => {
                format!("`{}`", component.code())
            }
            Self::Entry => "entry's reader".to_string(),
            Self::EntryAndJarSignature => "entry's reader, `jar_signature`".to_string(),
        }
    }
}

fn entry_component_list() -> String {
    let codes: Vec<String> = ENTRY_COMPONENTS
        .iter()
        .map(|component| format!("`{}`", component.code()))
        .collect();
    join_words(&codes, "or")
}

fn with_values(scope: Scope, values: Vec<(AnomalyKind, Option<&'static str>)>) -> Kind<Zip> {
    Kind {
        components: scope.components(),
        scope: scope.describe(),
        summary: scope.summary(),
        values,
    }
}

fn kind(scope: Scope, value: AnomalyKind) -> Kind<Zip> {
    with_values(scope, vec![(value, None)])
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
    use Scope::{Archive, ArchiveIn, Entry, EntryAndJarSignature, EntryIn};
    vec![
        kind(
            Archive,
            K::EocdLengthMismatch {
                declared_end: 0,
                actual_len: 0,
            },
        ),
        kind(
            Archive,
            K::EocdMultipleCandidates {
                offsets: Vec::new(),
            },
        ),
        kind(Archive, K::EocdComment { len: 0 }),
        kind(
            Archive,
            K::EocdMultiDisk {
                disk: 0,
                cd_disk: 0,
                entries_on_disk: 0,
                entries_total: 0,
            },
        ),
        kind(ArchiveIn(Component::SigningBlock), K::Zip64),
        kind(Archive, K::Zip64LocatorMissing),
        kind(Archive, K::Zip64EocdMismatch),
        kind(Archive, K::EmptyArchive),
        kind(Archive, K::PrefixData { len: 0 }),
        kind(Archive, K::DexPrefix),
        kind(Archive, K::DexPrefixRelocated),
        kind(Archive, K::OffsetsShifted { delta: 0 }),
        kind(Archive, K::HiddenCentralRecords { count: 0 }),
        kind(Archive, K::CentralDirectoryTrailingBytes { len: 0 }),
        kind(
            ArchiveIn(Component::SigningBlock),
            K::CentralDirectoryGap { offset: 0, len: 0 },
        ),
        with_values(
            Archive,
            vec![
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
            ],
        ),
        kind(
            Archive,
            K::HiddenLocalHeaders {
                offset: 0,
                count: 0,
            },
        ),
        kind(Archive, K::SigningBlockMalformed),
        kind(Entry, K::DuplicateName { first: 0 }),
        kind(Entry, K::CaseCollision { first: 0 }),
        kind(Entry, K::InvalidName),
        kind(Entry, K::NameNotStrictUtf8),
        kind(Entry, K::EmptyName),
        kind(
            Entry,
            K::LongName {
                len: 0,
                longest_component: 0,
            },
        ),
        kind(
            EntryIn(Component::NativeLibraries),
            K::NameLengthOverflow {
                lib_prefix: true,
                bc_suffix: false,
            },
        ),
        kind(Entry, K::PathTraversal),
        kind(Entry, K::AbsolutePath),
        kind(Entry, K::Backslash),
        kind(Entry, K::Symlink),
        kind(EntryIn(Component::Dex), K::DexUnreachable { missing: 2 }),
        kind(Entry, K::LocalHeaderOutOfRange),
        kind(Entry, K::LocalHeaderTruncated),
        kind(Entry, K::LocalHeaderMissing),
        kind(Entry, K::LocalNameMismatch),
        kind(
            Entry,
            K::LocalMethodMismatch {
                central: 0,
                local: 0,
            },
        ),
        kind(
            Entry,
            K::LocalFlagsMismatch {
                central: 0,
                local: 0,
            },
        ),
        with_values(
            Entry,
            vec![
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
            ],
        ),
        kind(Entry, K::LocalZip64Invalid),
        kind(Entry, K::Zip64ExtraInvalid),
        kind(Entry, K::DataOutOfRange),
        kind(Entry, K::EncryptedFlag { strong: false }),
        kind(EntryAndJarSignature, K::UnsupportedMethod { method: 99 }),
        kind(Entry, K::StoredSizeMismatch),
        kind(Entry, K::Overlap { other: 0 }),
        kind(
            Entry,
            K::SharedDataUnread {
                other: 0,
                budget: 0,
            },
        ),
        kind(Entry, K::LocalExtraUnread { len: 0 }),
        kind(
            Entry,
            K::CrcMismatch {
                declared: 0,
                actual: 0,
            },
        ),
        kind(Entry, K::DataDescriptorMismatch),
        kind(Entry, K::DataDescriptorUnreadable),
        kind(Entry, K::DeflateTrailingData { len: 0 }),
    ]
}

#[test]
fn scopes_name_the_components_of_entries() {
    for component in ENTRY_COMPONENTS {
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
