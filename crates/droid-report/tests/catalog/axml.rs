// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The binary XML part of the catalog.

#![cfg(test)]

use droid_axml::xml::{
    AnomalyKind, ChunkProblem, Component, Ignored, Impact, LONG_STRING_LEN, PoolProblem,
    StringProblem, Unbalanced,
};

use super::{Format, Kind};

/// The components an anomaly kind is reported for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The structure of the document, read by the parser that every reader
    /// shares: no component.
    Document,
    /// An attribute, for one lookup.
    Attribute(Component),
    /// An attribute, for each lookup that reacts.
    BothLookups,
}

fn kind(scope: Scope, value: AnomalyKind) -> Kind<Axml> {
    let (components, describe, summary) = match scope {
        Scope::Document => (
            vec![None],
            "none: the structure of the document, read by the parser that every reader shares"
                .to_string(),
            "none".to_string(),
        ),
        Scope::Attribute(component) => (
            vec![Some(component)],
            format!("`{}`", component.code()),
            format!("`{}`", component.code()),
        ),
        Scope::BothLookups => (
            vec![
                Some(Component::AttributesById),
                Some(Component::AttributesByName),
            ],
            "`attributes_by_id` or `attributes_by_name`, once for each lookup that finds the \
             duplicate"
                .to_string(),
            "`attributes_by_id`, `attributes_by_name`".to_string(),
        ),
    };
    Kind {
        components,
        scope: describe,
        summary,
        values: vec![(value, None)],
    }
}

fn axml_kinds() -> Vec<Kind<Axml>> {
    use AnomalyKind as K;
    use Scope::{Attribute, BothLookups, Document};
    let by_id = Attribute(Component::AttributesById);
    let by_name = Attribute(Component::AttributesByName);
    vec![
        kind(Document, K::HeaderType { chunk_type: 0 }),
        kind(
            Document,
            K::HeaderSizeInvalid {
                header_size: 0,
                size: 0,
                len: 0,
            },
        ),
        kind(Document, K::HeaderSize { header_size: 0 }),
        kind(Document, K::TrailingData { offset: 0, len: 0 }),
        kind(
            Document,
            K::ChunkInvalid {
                chunk_type: 0,
                problem: ChunkProblem::PastEnd,
            },
        ),
        kind(
            Document,
            K::UnknownChunk {
                chunk_type: 0,
                size: 0,
            },
        ),
        kind(Document, K::RootMissing { stopped_at: None }),
        kind(Document, K::StringPoolMissing),
        kind(
            Document,
            K::StringPoolIgnored {
                reason: Ignored::Replaced,
            },
        ),
        kind(
            Document,
            K::StringPoolInvalid {
                problem: PoolProblem::EmptyStrings,
            },
        ),
        kind(Document, K::StyleOffsetsOverrun { index: 0 }),
        kind(Document, K::StyleOffsetsOverrunUnchecked { index: 0 }),
        kind(
            Document,
            K::ResourceMapIgnored {
                reason: Ignored::Replaced,
            },
        ),
        kind(Document, K::NodeHeaderSize { header_size: 0 }),
        kind(
            Document,
            K::AttributeLayout {
                attribute_start: 0,
                attribute_size: 0,
            },
        ),
        kind(Document, K::AttributeSizeSmall { attribute_size: 0 }),
        kind(Document, K::AttributeOverread { overread: 0 }),
        kind(
            Document,
            K::AttributesTruncated {
                declared: 0,
                kept: 0,
            },
        ),
        kind(
            Document,
            K::FeatureFlag {
                name: None,
                negated: false,
            },
        ),
        kind(
            Document,
            K::ElementUnbalanced {
                problem: Unbalanced::Unmatched,
            },
        ),
        kind(Document, K::ElementAfterRoot),
        kind(
            Document,
            K::StringUnreadable {
                index: 0,
                problem: StringProblem::TooLong,
            },
        ),
        kind(
            Document,
            K::StringsTruncated {
                first: 0,
                decoded: 0,
                skipped: 0,
            },
        ),
        kind(
            Document,
            K::StringUtf16LengthMismatch {
                index: 0,
                declared: 0,
                actual: 0,
            },
        ),
        kind(
            Document,
            K::StringEmbeddedNul {
                index: 0,
                read: 0,
                declared: 0,
            },
        ),
        kind(Document, K::StringInvalidUtf8 { index: 0 }),
        kind(
            Document,
            K::StringLengthExtended {
                index: 0,
                declared: 0,
                actual: 0,
            },
        ),
        kind(
            Document,
            K::StringOddOffset {
                index: 0,
                offset: 0,
            },
        ),
        kind(Document, K::LongString { index: 0, len: 0 }),
        kind(
            by_id,
            K::AttributeNameMismatch {
                resource_id: 0,
                expected: "name",
            },
        ),
        kind(by_id, K::AttributeNamespaceMismatch { resource_id: 0 }),
        kind(by_id, K::FrameworkIdMissing { resource_id: 0 }),
        kind(by_id, K::UnknownFrameworkId { resource_id: 0 }),
        kind(by_id, K::AttributeUnsorted { resource_id: 0 }),
        kind(BothLookups, K::DuplicateAttribute { first: 0 }),
        kind(by_name, K::RawValueMismatch { missing: false }),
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

    fn kinds() -> Vec<Kind<Self>> {
        axml_kinds()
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
`manifest.error.missing` or the code of the ZIP read error.";
