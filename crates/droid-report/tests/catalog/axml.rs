// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The binary XML part of the catalog.

#![cfg(test)]

use droid_axml::xml::{
    AnomalyKind, ChunkProblem, Component, Ignored, Impact, LONG_STRING_LEN, PoolProblem, RETIRED,
    Retired, Scope, StringProblem, Unbalanced,
};

use super::{Format, Kind};

/// A kind with the value that the catalog documents. Its components come
/// from the reader, through the scope of the kind.
fn kind(value: AnomalyKind) -> Kind<Axml> {
    let scope = value.scope();
    let (describe, summary) = match scope {
        Scope::Document => (
            "none: the structure of the document, read by the parser that every reader shares"
                .to_string(),
            "none".to_string(),
        ),
        Scope::Attribute(component) => (
            format!("`{}`", component.code()),
            format!("`{}`", component.code()),
        ),
        Scope::BothLookups => (
            "`attributes_by_id` or `attributes_by_name`, once for each lookup that finds the \
             duplicate"
                .to_string(),
            "`attributes_by_id`, `attributes_by_name`".to_string(),
        ),
    };
    Kind {
        components: scope.components(),
        scope: describe,
        summary,
        values: vec![(value, None)],
    }
}

fn axml_kinds() -> Vec<Kind<Axml>> {
    use AnomalyKind as K;
    vec![
        kind(K::HeaderType { chunk_type: 0 }),
        kind(K::HeaderSizeInvalid {
            header_size: 0,
            size: 0,
            len: 0,
        }),
        kind(K::HeaderSize { header_size: 0 }),
        kind(K::TrailingData { offset: 0, len: 0 }),
        kind(K::ChunkInvalid {
            chunk_type: 0,
            problem: ChunkProblem::PastEnd,
        }),
        kind(K::UnknownChunk {
            chunk_type: 0,
            size: 0,
        }),
        kind(K::RootMissing { stopped_at: None }),
        kind(K::StringPoolMissing),
        kind(K::StringPoolIgnored {
            reason: Ignored::Replaced,
        }),
        kind(K::StringPoolInvalid {
            problem: PoolProblem::EmptyStrings,
        }),
        kind(K::StyleOffsetsOverrun { index: 0 }),
        kind(K::StyleOffsetsOverrunUnchecked { index: 0 }),
        kind(K::StringsOverlap { first: 0, chars: 0 }),
        kind(K::ResourceMapIgnored {
            reason: Ignored::Replaced,
        }),
        kind(K::NodeHeaderSize { header_size: 0 }),
        kind(K::AttributeLayout {
            attribute_start: 0,
            attribute_size: 0,
        }),
        kind(K::AttributeSizeSmall { attribute_size: 0 }),
        kind(K::AttributeOverread { overread: 0 }),
        kind(K::AttributesTruncated {
            declared: 0,
            kept: 0,
        }),
        kind(K::FeatureFlag {
            name: None,
            negated: false,
        }),
        kind(K::ElementUnbalanced {
            problem: Unbalanced::Unmatched,
        }),
        kind(K::ElementAfterRoot),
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
        kind(K::AttributeNameMismatch {
            resource_id: 0,
            expected: "name",
        }),
        kind(K::AttributeNamespaceMismatch { resource_id: 0 }),
        kind(K::FrameworkIdMissing { resource_id: 0 }),
        kind(K::UnknownFrameworkId { resource_id: 0 }),
        kind(K::AttributeUnsorted { resource_id: 0 }),
        kind(K::DuplicateAttribute { first: 0 }),
        kind(K::RawValueMismatch { missing: false }),
    ]
}

pub struct Axml;

impl Format for Axml {
    type Kind = AnomalyKind;
    type Component = Component;
    const TITLE: &'static str = "Binary XML";
    const MODULE: &'static str = "xml";
    const SOURCE: &'static str = include_str!("../../../droid-axml/src/xml/anomaly.rs");
    const SOURCE_PATH: &'static str = "crates/droid-axml/src/xml/anomaly.rs";
    const INTRODUCTION: &'static str = INTRODUCTION;
    const RETIRED: &'static [Retired] = RETIRED;

    fn kinds() -> Vec<Kind<Self>> {
        axml_kinds()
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
        (target == "super::LONG_STRING_LEN")
            .then(|| format!("`LONG_STRING_LEN` ({LONG_STRING_LEN})"))
    }
}

const INTRODUCTION: &str = "\
The binary XML reader of `droid-axml` reads the compiled XML documents of an Android package, \
starting with its manifest, the way Android reads them, and `droid-manifest` reads the manifest \
entry of the archive the way the resource loader does. Every reader of a binary XML document goes \
through the same parser, so an anomaly about the structure of the document, its chunks, its \
string pool, its nodes or its strings names no component. The package parser, however, looks the \
attributes of the manifest up in two ways that react differently to the same bytes. The lookup by \
resource identifier (`attributes_by_id`) walks the attributes of an element against a sorted list \
of the identifiers it requests, and never looks at their names nor namespaces: the package parser \
reads almost every attribute of the manifest this way. The lookup by namespace and name \
(`attributes_by_name`) compares strings and ignores identifiers: it reads `package`, `split`, \
`coreApp`, `android:featureFlag`, and the attributes that the lightweight pass of the installer \
reads, such as `android:versionCode`. An anomaly about an attribute names the lookup whose \
reaction its impact describes, and is reported once more for the other lookup when it reacts too. \
The impacts are those of the manifest, the only document read so far: a manifest that Android \
refuses makes the application impossible to install, which is reported as `input_rejected`, and \
a value that Android fails to read makes the installation fail when the package parser needs it, \
which is reported as `item_rejected`. Values that reference resources are kept as raw resource \
identifiers. Errors that prevent the reader from parsing the document have codes under \
`axml.error` and `axml.limit`, and a manifest that cannot be found or read has the code \
`manifest.error.missing` or the code of the ZIP read error. The reader decodes strings up to the \
characters of the string data, a string costing the larger of its UTF-16 units and the characters \
Android reads for it: strings that need more overlap one another, which is an anomaly. The limit \
of the reader on the strings it decodes measures its work, not the document: when it is reached, \
the analysis of the manifest is reported as incomplete, and no anomaly is reported.";
