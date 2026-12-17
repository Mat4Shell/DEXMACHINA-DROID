// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The resource table part of the catalog.

#![cfg(test)]

use droid_arsc::table::{
    AnomalyKind, ByNameProblem, ChunkProblem, Component, Container, EntryProblem, Impact,
    LONG_STRING_LEN, ListProblem, MANY_TYPES, MAX_PARENT_DEPTH, MAX_VERSIONS, Missing,
    PackageProblem, Pool, PoolIgnored, PoolProblem, Scope, SpecProblem, StringProblem, TypeProblem,
};

use super::{Format, Kind};

/// A kind with the value that the catalog documents. Its components come
/// from the reader, through the scope of the kind.
fn kind(value: AnomalyKind) -> Kind<Arsc> {
    let scope = value.scope();
    let (describe, summary) = match scope {
        Scope::Table => (
            "none: the table, read by the loader that every reader shares".to_string(),
            "none".to_string(),
        ),
    };
    Kind {
        components: scope.components(),
        scope: describe,
        summary,
        values: vec![(value, None)],
    }
}

#[allow(clippy::too_many_lines)]
fn arsc_kinds() -> Vec<Kind<Arsc>> {
    use AnomalyKind as K;
    vec![
        kind(K::ChunkInvalid {
            container: Container::File,
            problem: ChunkProblem::PastEnd,
        }),
        kind(K::ChunksTruncated {
            container: Container::Package,
            len: 0,
        }),
        kind(K::TrailingData {
            container: Container::File,
            len: 0,
        }),
        kind(K::UnknownChunk {
            container: Container::Package,
            chunk_type: 0,
        }),
        kind(K::HeaderTooSmall {
            chunk_type: 0,
            header_size: 0,
            required: 0,
        }),
        kind(K::TableMissing),
        kind(K::TableRepeated),
        kind(K::PackageCount {
            declared: 0,
            found: 0,
        }),
        kind(K::ManyVersions { versions: 0 }),
        kind(K::StringPoolMissing),
        kind(K::StringPoolIgnored {
            reason: PoolIgnored::Repeated,
        }),
        kind(K::PackagePoolMissing { pool: Pool::Types }),
        kind(K::StringPoolInvalid {
            pool: Pool::Global,
            problem: PoolProblem::EmptyStrings,
        }),
        kind(K::StyleOffsetsOverrun { index: 0 }),
        kind(K::StyleOffsetsOverrunUnchecked { index: 0 }),
        kind(K::StringsOverlap { first: 0, chars: 0 }),
        kind(K::FlagsInvalid {
            problem: ListProblem::UnknownFlag,
        }),
        kind(K::PackageInvalid {
            problem: PackageProblem::MoreThanDeclared { declared: 0 },
        }),
        kind(K::PackageIdTooLarge { id: 0 }),
        kind(K::DynamicPackage),
        kind(K::DynamicIdTaken { id: 0 }),
        kind(K::DynamicIdsExhausted {
            packages: 0,
            free: 0,
        }),
        kind(K::DynamicIdOverflow { packages: 0 }),
        kind(K::ByNameMap),
        kind(K::ByNameMapInvalid {
            problem: ByNameProblem::HeaderTooSmall,
        }),
        kind(K::FrameworkPackageId),
        kind(K::DuplicatePackageId { id: 0 }),
        kind(K::TypeSpecInvalid {
            id: 0,
            problem: SpecProblem::IdZero,
        }),
        kind(K::TypeSpecRepeated { id: 0 }),
        kind(K::TypeSpecFlagsOffset { header_size: 0 }),
        kind(K::TypeSpecManyTypes { id: 0, types: 0 }),
        kind(K::TypeInvalid {
            id: 0,
            problem: TypeProblem::IdZero,
        }),
        kind(K::ConfigSize {
            declared: 0,
            room: 0,
            past_end: false,
        }),
        kind(K::SparseOffset16),
        kind(K::SparseUnsorted { position: 0 }),
        kind(K::EntriesPastSpec {
            entry_count: 0,
            spec_count: 0,
        }),
        kind(K::DuplicateConfig { first: 0 }),
        kind(K::FlaggedType {
            flag: 0,
            negated: false,
        }),
        kind(K::EntryInvalid {
            first: 0,
            count: 0,
            problem: EntryProblem::PastEnd,
        }),
        kind(K::EntryMasksFallback { resource: 0 }),
        kind(K::EntryValueUnchecked { resource: 0 }),
        kind(K::EntryValueOverread { resource: 0 }),
        kind(K::CompactComplex { resource: 0 }),
        kind(K::EntryValueSizeUnchecked { resource: 0 }),
        kind(K::EntryValueCheckedAsMap { resource: 0 }),
        kind(K::EntryComplexTooSmall { resource: 0 }),
        kind(K::FlaggedMapItems { resource: 0 }),
        kind(K::FlaggedMapItemsOverrun { resource: 0 }),
        kind(K::ParentCycle { resource: 0 }),
        kind(K::ParentMissing {
            resource: 0,
            parent: 0,
        }),
        kind(K::ParentChainLong { resource: 0 }),
        kind(K::ReferenceCycle { resource: 0 }),
        kind(K::ReferenceChainLong { resource: 0 }),
        kind(K::ReferenceMissing {
            resource: 0,
            target: 0,
            missing: Missing::Entry,
        }),
        kind(K::ListInvalid {
            chunk_type: 0,
            problem: ListProblem::TooManyEntries,
        }),
        kind(K::StagedAliasIgnored),
        kind(K::StagedAliasOverrun {
            declared: 0,
            room: 0,
        }),
        kind(K::StringUnreadable {
            index: 0,
            problem: StringProblem::TooLong,
        }),
        kind(K::StringUtf16LengthMismatch {
            index: 0,
            declared: 0,
            actual: 0,
        }),
        kind(K::StringEmbeddedNul {
            index: 0,
            read: 0,
            declared: 0,
        }),
        kind(K::StringInvalidUtf8 { index: 0 }),
        kind(K::StringLengthExtended {
            index: 0,
            declared: 0,
            actual: 0,
        }),
        kind(K::StringOddOffset {
            index: 0,
            offset: 0,
        }),
        kind(K::LongString { index: 0, len: 0 }),
    ]
}

pub struct Arsc;

impl Format for Arsc {
    type Kind = AnomalyKind;
    type Component = Component;
    const TITLE: &'static str = "Resource table";
    const MODULE: &'static str = "table";
    const SOURCE: &'static str = include_str!("../../../droid-arsc/src/table/anomaly.rs");
    const SOURCE_PATH: &'static str = "crates/droid-arsc/src/table/anomaly.rs";
    const INTRODUCTION: &'static str = INTRODUCTION;

    fn kinds() -> Vec<Kind<Self>> {
        arsc_kinds()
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
        match target {
            "super::LONG_STRING_LEN" => Some(format!("`LONG_STRING_LEN` ({LONG_STRING_LEN})")),
            "super::MAX_PARENT_DEPTH" => Some(format!("`MAX_PARENT_DEPTH` ({MAX_PARENT_DEPTH})")),
            "super::MAX_VERSIONS" => Some(format!("`MAX_VERSIONS` ({MAX_VERSIONS})")),
            "super::MANY_TYPES" => Some(format!("`MANY_TYPES` ({MANY_TYPES})")),
            _ => None,
        }
    }
}

const INTRODUCTION: &str = "\
The resource table reader of `droid-arsc` reads the resource table of an Android package \
(`resources.arsc`) the way the resource loader of Android reads it, and resolves the references \
of the manifest the way the package installer does. The loader walks the chunks of the file, of \
its tables and of their packages with the checks of Android's chunk iterator, and checks every \
type specification, type, library, overlayable, staged alias and flagged chunk as Android checks \
them. Entries are checked when a lookup selects them, as Android does: the reader checks every \
entry that a lookup can select, follows the chains of references and of parents of every \
resource, and decodes the strings that values use, for the configuration that the package \
installer sets, in which every field but the version of Android is unset. Every reader of a \
resource table, the package installer and the application alike, goes through the same loader, \
so no anomaly of a resource table names a component. The impacts are those of the package \
installer on the latest public security branch: a table that Android refuses makes the \
resources of the application impossible to load, which is reported as `input_rejected`, and an \
entry, a string or a chain that Android fails on makes the lookup of that resource fail, which \
is reported as `item_rejected`. The reader follows chains of references for twice the 21 \
lookups that Android makes and chains of parents for `MAX_PARENT_DEPTH` maps, and decodes \
strings up to the characters of the string data. A bound that reflects a property of the file, \
the same whatever the order of the work and the limits of the reader, is reported by an \
anomaly: a chain longer than its maximum, a cycle, a type specification with more types or a \
table with more versions than readers expect, strings that overlap. The limits of the reader, \
a budget of visits of packages and types for all the chains and a budget of UTF-16 units for \
all the strings, measure its work, not the file: when one is reached, the analysis of the table \
is reported as incomplete, with what was left undone, and no anomaly is reported.";
