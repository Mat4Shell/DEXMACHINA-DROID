// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Binary XML reader that follows Android's interpretation.
//!
//! The document is read the way Android's `ResXMLTree` reads it: the end of
//! the document taken from its first chunk, the last string pool and the last
//! resource map found before the first node, nodes walked one after the other
//! with the header size they declare, attributes read with the layout their
//! element declares, and nodes of unknown types skipped. Strings are read the
//! way the package parser reads them, and attributes carry the resource
//! identifier that Android computes for them, with their visibility to the
//! two ways the package parser looks attributes up.
//!
//! The tree is the one that `XmlPullParser` exposes to the package parser:
//! the depth comes from counting start and end tags, the first element is the
//! root, and elements after its end are kept apart.
//!
//! Every place where Android rejects the document, reads it differently from
//! a naive reader or from common tools, or meets a hostile construction is
//! reported as an [`Anomaly`] with a stable code. Reading goes on past those
//! points whenever the layout allows it.

mod anomaly;
mod error;
mod framework;

use std::collections::{BTreeMap, HashMap};

use crate::bytes::{slice, string_ref, u8_at, u16_at, u32_at};
use droid_strings::{Checks, Decoded, Encoding, StringPool};

pub use anomaly::{
    Anomaly, AnomalyKind, Change, ChunkProblem, Component, Ignored, Impact, OtherVersion,
    PoolProblem, RETIRED, Relation, Retired, Scope, StringProblem, Unbalanced,
};
pub use error::{XmlError, XmlLimitKind, XmlLimits};

/// The namespace of the framework's attributes.
pub const ANDROID_NAMESPACE: &str = "http://schemas.android.com/apk/res/android";

/// Strings of at least this many UTF-16 units are reported as
/// [`AnomalyKind::LongString`]. It is the longest string value that Android's
/// manifest validator accepts for most attributes.
pub const LONG_STRING_LEN: u64 = 32_768;

/// Data type of a [`Value`] that holds a string pool index.
pub const TYPE_STRING: u8 = 0x03;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_FIRST_NODE_TYPE: u16 = 0x0100;
const RES_XML_LAST_NODE_TYPE: u16 = 0x017f;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const CHUNK_HEADER_LEN: u64 = 8;
const NODE_HEADER_LEN: u64 = 16;
const ATTRIBUTES_EXT_LEN: u64 = 20;
const ATTRIBUTE_LEN: u64 = 20;
const FLAG_EXT_LEN: u64 = 8;
const FLAG_INFO: u8 = 1;
const STANDARD_HEADER_LEN: u16 = 8;
const STANDARD_NODE_HEADER_LEN: u16 = 16;

/// A typed value (`Res_value`), as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Value {
    /// Declared size of the structure; Android ignores it.
    pub size: u16,
    /// Reserved byte; Android ignores it.
    pub res0: u8,
    /// Type of the data.
    pub data_type: u8,
    /// The data: an integer, a resource identifier, a string index...
    pub data: u32,
}

/// An attribute of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attribute {
    /// String index of the namespace.
    pub namespace: Option<u32>,
    /// String index of the name.
    pub name: Option<u32>,
    /// String index of the raw value.
    pub raw_value: Option<u32>,
    /// The typed value.
    pub value: Value,
    /// The resource identifier that Android gives the attribute: the entry of
    /// the resource map for its name, zero when there is none, with staged
    /// framework identifiers rewritten to their final value and package 0x00
    /// to the application package 0x7f. References in values are left as
    /// stored.
    pub resource_id: u32,
    /// Whether the lookup by resource identifier reads this attribute.
    pub found_by_id: bool,
    /// Whether the lookup by namespace and name reads this attribute.
    pub found_by_name: bool,
}

/// A child of an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Child {
    /// An element, by index.
    Element(usize),
    /// A text node, by node index.
    Text(usize),
}

/// A feature flag carried by an element structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureFlag {
    /// String index of the flag name.
    pub name: Option<u32>,
    /// Whether the element is kept when the flag is disabled instead.
    pub negated: bool,
}

/// An element.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Element {
    /// Offset of its start node.
    pub offset: u64,
    /// Line number recorded in the start node.
    pub line: u32,
    /// String index of the namespace.
    pub namespace: Option<u32>,
    /// String index of the name.
    pub name: Option<u32>,
    /// Attributes, in stored order.
    pub attributes: Vec<Attribute>,
    /// Child elements and text, in document order.
    pub children: Vec<Child>,
    /// Index of the parent element, `None` at the top level.
    pub parent: Option<usize>,
    /// Feature flag carried by the element structure, if any.
    pub feature_flag: Option<FeatureFlag>,
}

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeKind {
    /// Start of a namespace declaration.
    StartNamespace {
        /// String index of the prefix.
        prefix: Option<u32>,
        /// String index of the URI.
        uri: Option<u32>,
    },
    /// End of a namespace declaration.
    EndNamespace {
        /// String index of the prefix.
        prefix: Option<u32>,
        /// String index of the URI.
        uri: Option<u32>,
    },
    /// Start tag of an element.
    StartElement {
        /// Index of the element.
        element: usize,
    },
    /// End tag of an element.
    EndElement {
        /// String index of the namespace.
        namespace: Option<u32>,
        /// String index of the name.
        name: Option<u32>,
    },
    /// Text.
    Text {
        /// String index of the text.
        text: Option<u32>,
        /// Typed value of the text.
        value: Value,
    },
}

/// A node that Android's parser reports, in document order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    /// Offset of the node.
    pub offset: u64,
    /// Line number recorded in the node.
    pub line: u32,
    /// What the node is.
    pub kind: NodeKind,
}

/// Where Android finds the parts of the document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct XmlLayout {
    /// Type of the first chunk.
    pub header_type: u16,
    /// Header size of the first chunk.
    pub header_size: u16,
    /// End of the document, as Android computes it.
    pub end: u64,
    /// Offset of the string pool that Android uses.
    pub string_pool: Option<u64>,
    /// Whether that string pool is encoded in UTF-8.
    pub utf8: bool,
    /// Number of strings it declares.
    pub string_count: u32,
    /// Number of styles it declares.
    pub style_count: u32,
    /// Offset of the resource map that Android uses.
    pub resource_map: Option<u64>,
    /// Offset of the first node.
    pub first_node: Option<u64>,
}

/// A binary XML document, as Android reads it.
#[derive(Debug, Clone)]
pub struct XmlDocument {
    layout: XmlLayout,
    nodes: Vec<Node>,
    elements: Vec<Element>,
    roots: Vec<usize>,
    resource_map: Vec<u32>,
    texts: Vec<String>,
    decoded_units: u64,
    strings: BTreeMap<u32, StringState>,
    exhausted: Option<(u32, u64)>,
    names: &'static [&'static str],
    anomalies: Vec<Anomaly>,
}

/// What became of a string that the document uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringState {
    /// Read, into this slot: indices whose offset is the same share it.
    Read(usize),
    /// Android cannot read it.
    Unreadable(StringProblem),
    /// Not decoded: the strings decoded so far reached the characters of
    /// the string data, or the limit of the reader.
    Skipped,
    /// Not decoded, but used as the name of an element or an attribute, a
    /// namespace or the name of a flag, and read far enough to tell that the
    /// package parser reads it as this one of the names the caller compares
    /// (an index in them); and whether the bytes that native code compares
    /// are that name too.
    Name { name: u16, key: bool },
    /// Not decoded, but used as a name, and read far enough to tell that the
    /// package parser reads it as none of the names the caller compares.
    Other,
}

/// Strings read from the pool, shared by the indices that point to the same
/// offset.
struct Strings {
    slots: Vec<Decoded>,
    states: BTreeMap<u32, StringState>,
    units: u64,
    /// The first string left undecoded, and how many were.
    skipped: Option<(u32, u64)>,
}

impl XmlDocument {
    /// Reads a binary XML document.
    pub fn parse(data: &[u8], limits: XmlLimits) -> Result<Self, XmlError> {
        Self::parse_with_names(data, limits, &[])
    }

    /// Reads a binary XML document, telling which of `names` each name of the
    /// document is, even when the limit of the reader leaves it undecoded.
    ///
    /// A string that names an element or an attribute, a namespace or a flag
    /// and that the reader leaves undecoded is still read far enough, at
    /// most one character more than the longest of `names`, to tell whether
    /// the package parser reads it as one of them: a caller that compares
    /// names only with `names` never sees an element or an attribute vanish
    /// because the limit of the reader was reached. Such a string costs at
    /// most that many characters, whatever its length, and nothing is kept
    /// of it but which name it is.
    pub fn parse_with_names(
        data: &[u8],
        limits: XmlLimits,
        names: &'static [&'static str],
    ) -> Result<Self, XmlError> {
        let mut parser = Parser::new(data, limits)?;
        parser.names = names;
        parser.run()
    }

    /// Where Android finds the parts of the document.
    pub fn layout(&self) -> &XmlLayout {
        &self.layout
    }

    /// The nodes that Android's parser reports, in document order.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Every element, in document order.
    pub fn elements(&self) -> &[Element] {
        &self.elements
    }

    /// The element at this index.
    pub fn element(&self, index: usize) -> Option<&Element> {
        self.elements.get(index)
    }

    /// The root element: the first element, the only one that the package
    /// parser reads.
    pub fn root(&self) -> Option<&Element> {
        self.roots
            .first()
            .and_then(|&index| self.elements.get(index))
    }

    /// Indices of the top-level elements: the root, then the elements that
    /// follow its end.
    pub fn roots(&self) -> &[usize] {
        &self.roots
    }

    /// The resource map that Android uses, indexed by the string index of
    /// attribute names.
    pub fn resource_map(&self) -> &[u32] {
        &self.resource_map
    }

    /// Every anomaly found.
    pub fn anomalies(&self) -> &[Anomaly] {
        &self.anomalies
    }

    /// The string at `index` as the package parser reads it, if the document
    /// uses it and Android can read it.
    pub fn string(&self, index: u32) -> Option<&str> {
        match self.strings.get(&index)? {
            StringState::Read(slot) => self.texts.get(*slot).map(String::as_str),
            StringState::Name { name, .. } => self.names.get(usize::from(*name)).copied(),
            StringState::Unreadable(_) | StringState::Skipped | StringState::Other => None,
        }
    }

    /// The string a reference points to: see [`string`](Self::string).
    pub fn string_ref(&self, index: Option<u32>) -> Option<&str> {
        self.string(index?)
    }

    /// Why Android cannot read the string at `index`, if the document uses it
    /// and Android cannot.
    pub fn string_problem(&self, index: u32) -> Option<StringProblem> {
        match self.strings.get(&index)? {
            StringState::Unreadable(problem) => Some(*problem),
            StringState::Read(_)
            | StringState::Skipped
            | StringState::Name { .. }
            | StringState::Other => None,
        }
    }

    /// Whether the string at `index` was left undecoded, because the strings
    /// decoded before it reached the characters of the string data (see
    /// [`AnomalyKind::StringsOverlap`]) or the limit of the reader
    /// ([`XmlLimits::max_string_units`]).
    ///
    /// A name read only far enough to tell that it is none of the names the
    /// caller compares is left undecoded too; a name found to be one of them
    /// is known.
    pub fn string_skipped(&self, index: u32) -> bool {
        matches!(
            self.strings.get(&index),
            Some(StringState::Skipped | StringState::Other)
        )
    }

    /// The strings the reader left undecoded, as the index of the first and
    /// how many, if any. The limit of the reader measures its work, not the
    /// document: when it is reached, no anomaly is reported, and the analysis
    /// of the document is incomplete.
    pub const fn exhausted(&self) -> Option<(u32, u64)> {
        self.exhausted
    }

    /// Cost of the strings decoded from the string pool, over the strings
    /// that the document uses, each counted once: for each string, the
    /// larger of its UTF-16 units and the characters read for it.
    pub fn decoded_units(&self) -> u64 {
        self.decoded_units
    }

    /// An estimate, in bytes, of the memory that the document holds: the
    /// capacity of every collection it owns times the size of its items, and
    /// the bytes of its strings. It does not count allocator overhead.
    pub fn footprint(&self) -> usize {
        fn bytes<T>(items: &Vec<T>) -> usize {
            items.capacity().saturating_mul(size_of::<T>())
        }
        // A map entry costs at least its key and value, plus a pointer of
        // tree structure.
        let map_entry = size_of::<u32>()
            .saturating_add(size_of::<StringState>())
            .saturating_add(size_of::<usize>());
        let elements = self
            .elements
            .iter()
            .fold(bytes(&self.elements), |sum, element| {
                sum.saturating_add(bytes(&element.attributes))
                    .saturating_add(bytes(&element.children))
            });
        let texts = self.texts.iter().fold(bytes(&self.texts), |sum, text| {
            sum.saturating_add(text.capacity())
        });
        size_of::<Self>()
            .saturating_add(bytes(&self.nodes))
            .saturating_add(elements)
            .saturating_add(bytes(&self.roots))
            .saturating_add(bytes(&self.resource_map))
            .saturating_add(texts)
            .saturating_add(self.strings.len().saturating_mul(map_entry))
            .saturating_add(bytes(&self.anomalies))
    }

    /// Whether Android would accept the document: no anomaly found has the
    /// [`Impact::InputRejected`] impact.
    pub fn android_accepts(&self) -> bool {
        !self
            .anomalies
            .iter()
            .any(|anomaly| anomaly.impact() == Impact::InputRejected)
    }
}

/// The name of the public framework attribute with this resource identifier,
/// staged identifiers included.
pub fn framework_attribute(resource_id: u32) -> Option<&'static str> {
    let id = resolve_staged(resource_id);
    let position = framework::BY_ID
        .binary_search_by_key(&id, |&(id, _)| id)
        .ok()?;
    framework::BY_ID.get(position).map(|&(_, name)| name)
}

/// The resource identifier of the public framework attribute with this name.
pub fn framework_attribute_id(name: &str) -> Option<u32> {
    let position = framework::BY_NAME
        .binary_search_by_key(&name, |&(name, _)| name)
        .ok()?;
    framework::BY_NAME.get(position).map(|&(_, id)| id)
}

fn resolve_staged(resource_id: u32) -> u32 {
    framework::STAGED_ALIASES
        .binary_search_by_key(&resource_id, |&(staged, _)| staged)
        .ok()
        .and_then(|position| framework::STAGED_ALIASES.get(position))
        .map_or(resource_id, |&(_, id)| id)
}

/// The identifier that Android looks an attribute up by.
fn effective_id(resource_id: u32) -> u32 {
    if resource_id != 0 && resource_id >> 24 == 0 {
        return (resource_id & 0x00ff_ffff) | 0x7f00_0000;
    }
    resolve_staged(resource_id)
}

const fn is_framework_id(resource_id: u32) -> bool {
    resource_id >> 24 == 0x01
}

/// Checks a chunk header like Android's `validate_chunk`, except for the
/// bound, which the callers check.
fn chunk_problem(header_size: u16, size: u32, min_header: u64) -> Option<ChunkProblem> {
    let header = u64::from(header_size);
    if header < min_header {
        Some(ChunkProblem::HeaderTooSmall)
    } else if header > u64::from(size) {
        Some(ChunkProblem::HeaderLargerThanChunk)
    } else if (u32::from(header_size) | size) & 0x3 != 0 {
        Some(ChunkProblem::Unaligned)
    } else {
        None
    }
}

fn value_at(data: &[u8], offset: u64) -> Value {
    Value {
        size: u16_at(data, offset).unwrap_or(0),
        res0: u8_at(data, offset.saturating_add(2)).unwrap_or(0),
        data_type: u8_at(data, offset.saturating_add(3)).unwrap_or(0),
        data: u32_at(data, offset.saturating_add(4)).unwrap_or(0),
    }
}

struct Parser<'a> {
    data: &'a [u8],
    limits: XmlLimits,
    layout: XmlLayout,
    anomalies: Vec<Anomaly>,
    nodes: Vec<Node>,
    elements: Vec<Element>,
    roots: Vec<usize>,
    open: Vec<usize>,
    resource_map: Vec<u32>,
    pool: Option<StringPool<'a>>,
    attribute_count: usize,
    names: &'static [&'static str],
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8], limits: XmlLimits) -> Result<Self, XmlError> {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if len < CHUNK_HEADER_LEN {
            return Err(XmlError::TooShort { len });
        }
        Ok(Self {
            data,
            limits,
            layout: XmlLayout::default(),
            anomalies: Vec::new(),
            nodes: Vec::new(),
            elements: Vec::new(),
            roots: Vec::new(),
            open: Vec::new(),
            resource_map: Vec::new(),
            pool: None,
            attribute_count: 0,
            names: &[],
        })
    }

    fn len(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    fn u16(&self, offset: u64) -> u16 {
        u16_at(self.data, offset).unwrap_or(0)
    }

    fn u32(&self, offset: u64) -> u32 {
        u32_at(self.data, offset).unwrap_or(0)
    }

    fn run(mut self) -> Result<XmlDocument, XmlError> {
        self.read_header();
        let first_node = self.scan_chunks();
        if let Some(first) = first_node {
            self.walk_nodes(first)?;
        }
        let strings = self.resolve_strings();
        self.check_attributes(&strings);
        let mut texts: Vec<String> = strings.slots.into_iter().map(|d| d.text).collect();
        texts.shrink_to_fit();
        let mut nodes = self.nodes;
        nodes.shrink_to_fit();
        let mut elements = self.elements;
        elements.shrink_to_fit();
        let mut anomalies = self.anomalies;
        anomalies.shrink_to_fit();
        Ok(XmlDocument {
            layout: self.layout,
            nodes,
            elements,
            roots: self.roots,
            resource_map: self.resource_map,
            texts,
            decoded_units: strings.units,
            strings: strings.states,
            exhausted: strings.skipped,
            names: self.names,
            anomalies,
        })
    }

    fn read_header(&mut self) {
        let len = self.len();
        let header_type = self.u16(0);
        let header_size = self.u16(2);
        let size = self.u32(4);
        self.layout.header_type = header_type;
        self.layout.header_size = header_size;
        if u32::from(header_size) > size || u64::from(size) > len {
            self.anomalies.push(Anomaly::at(
                0,
                AnomalyKind::HeaderSizeInvalid {
                    header_size,
                    size,
                    len,
                },
            ));
        }
        if header_type != RES_XML_TYPE {
            self.anomalies.push(Anomaly::at(
                0,
                AnomalyKind::HeaderType {
                    chunk_type: header_type,
                },
            ));
        }
        if header_size != STANDARD_HEADER_LEN {
            self.anomalies
                .push(Anomaly::at(0, AnomalyKind::HeaderSize { header_size }));
        }
        let end = u64::from(size).min(len);
        if end < len {
            self.anomalies
                .push(Anomaly::document(AnomalyKind::TrailingData {
                    offset: end,
                    len: len.saturating_sub(end),
                }));
        }
        self.layout.end = end;
    }

    /// Scans the chunks before the first node, like `ResXMLTree::init`, and
    /// returns where the walk of the nodes starts.
    fn scan_chunks(&mut self) -> Option<u64> {
        let end = self.layout.end;
        let start = u64::from(self.layout.header_size);
        let mut pos = start;
        let mut pools = Vec::new();
        let mut maps = Vec::new();
        let mut first_node = None;
        let mut stopped_at = None;
        while pos.saturating_add(CHUNK_HEADER_LEN) < end {
            let size = self.u32(pos.saturating_add(4));
            if pos.saturating_add(u64::from(size)) >= end {
                stopped_at = Some(pos);
                break;
            }
            let chunk_type = self.u16(pos);
            let header_size = self.u16(pos.saturating_add(2));
            if let Some(problem) = chunk_problem(header_size, size, CHUNK_HEADER_LEN) {
                self.anomalies.push(Anomaly::at(
                    pos,
                    AnomalyKind::ChunkInvalid {
                        chunk_type,
                        problem,
                    },
                ));
                if u64::from(size) < CHUNK_HEADER_LEN {
                    break;
                }
            } else {
                match chunk_type {
                    RES_STRING_POOL_TYPE => pools.push((pos, size, header_size)),
                    RES_XML_RESOURCE_MAP_TYPE => maps.push((pos, size, header_size)),
                    RES_XML_FIRST_NODE_TYPE..=RES_XML_LAST_NODE_TYPE => {
                        first_node = Some(pos);
                        break;
                    }
                    _ => self.anomalies.push(Anomaly::at(
                        pos,
                        AnomalyKind::UnknownChunk { chunk_type, size },
                    )),
                }
            }
            pos = pos.saturating_add(u64::from(size));
        }
        self.select_pool(&pools);
        self.select_resource_map(&maps);
        if first_node.is_none() {
            self.anomalies
                .push(Anomaly::document(AnomalyKind::RootMissing { stopped_at }));
        }
        self.layout.first_node = first_node;
        // Android walks the nodes from the chunk before the first node: when
        // the first node is also the first chunk, it starts after it.
        first_node.map(|first| {
            if first == start {
                first.saturating_add(u64::from(self.u32(first.saturating_add(4))))
            } else {
                first
            }
        })
    }

    fn select_pool(&mut self, pools: &[(u64, u32, u16)]) {
        let Some((&(offset, size, _), earlier)) = pools.split_last() else {
            self.anomalies
                .push(Anomaly::document(AnomalyKind::StringPoolMissing));
            return;
        };
        for &(earlier, ..) in earlier {
            self.anomalies.push(Anomaly::at(
                earlier,
                AnomalyKind::StringPoolIgnored {
                    reason: Ignored::Replaced,
                },
            ));
        }
        let chunk = slice(self.data, offset, u64::from(size)).unwrap_or_default();
        let pool = StringPool::new(chunk);
        if let Err(problem) = pool.validate(Checks::Current) {
            self.anomalies.push(Anomaly::at(
                offset,
                AnomalyKind::StringPoolInvalid { problem },
            ));
            if let Some(overrun) = pool.style_overrun() {
                let index = overrun.index;
                let kind = if overrun.unchecked {
                    AnomalyKind::StyleOffsetsOverrunUnchecked { index }
                } else {
                    AnomalyKind::StyleOffsetsOverrun { index }
                };
                self.anomalies.push(Anomaly::at(offset, kind));
            }
        }
        self.layout.string_pool = Some(offset);
        self.layout.utf8 = pool.utf8;
        self.layout.string_count = pool.string_count;
        self.layout.style_count = pool.style_count;
        self.pool = Some(pool);
    }

    fn select_resource_map(&mut self, maps: &[(u64, u32, u16)]) {
        let Some((&(offset, size, header_size), earlier)) = maps.split_last() else {
            return;
        };
        for &(earlier, ..) in earlier {
            self.anomalies.push(Anomaly::at(
                earlier,
                AnomalyKind::ResourceMapIgnored {
                    reason: Ignored::Replaced,
                },
            ));
        }
        let header = u64::from(header_size);
        let entries = slice(
            self.data,
            offset.saturating_add(header),
            u64::from(size).saturating_sub(header),
        )
        .unwrap_or_default();
        self.resource_map = entries
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word))
            .collect();
        self.layout.resource_map = Some(offset);
    }

    /// Walks the nodes like `ResXMLParser::nextNode`, from `start` to the end
    /// of the document.
    fn walk_nodes(&mut self, start: u64) -> Result<(), XmlError> {
        let end = self.layout.end;
        let mut pos = start;
        let mut known = 0usize;
        while pos < end {
            if pos.saturating_add(CHUNK_HEADER_LEN) > end {
                self.anomalies.push(Anomaly::at(
                    pos,
                    AnomalyKind::ChunkInvalid {
                        chunk_type: self.u16(pos),
                        problem: ChunkProblem::PastEnd,
                    },
                ));
                break;
            }
            let chunk_type = self.u16(pos);
            let header_size = self.u16(pos.saturating_add(2));
            let size = self.u32(pos.saturating_add(4));
            let node_end = pos.saturating_add(u64::from(size));
            let problem = chunk_problem(header_size, size, NODE_HEADER_LEN)
                .or_else(|| (node_end > end).then_some(ChunkProblem::PastEnd));
            if let Some(problem) = problem {
                self.anomalies.push(Anomaly::at(
                    pos,
                    AnomalyKind::ChunkInvalid {
                        chunk_type,
                        problem,
                    },
                ));
                if u64::from(size) < CHUNK_HEADER_LEN || node_end > end {
                    break;
                }
                pos = node_end;
                continue;
            }
            let min_ext = match chunk_type {
                RES_XML_START_NAMESPACE_TYPE
                | RES_XML_END_NAMESPACE_TYPE
                | RES_XML_END_ELEMENT_TYPE => 8,
                RES_XML_START_ELEMENT_TYPE => ATTRIBUTES_EXT_LEN,
                RES_XML_CDATA_TYPE => 12,
                _ => {
                    let kind = match chunk_type {
                        RES_STRING_POOL_TYPE => AnomalyKind::StringPoolIgnored {
                            reason: Ignored::AfterFirstNode,
                        },
                        RES_XML_RESOURCE_MAP_TYPE => AnomalyKind::ResourceMapIgnored {
                            reason: Ignored::AfterFirstNode,
                        },
                        _ => AnomalyKind::UnknownChunk { chunk_type, size },
                    };
                    self.anomalies.push(Anomaly::at(pos, kind));
                    pos = node_end;
                    continue;
                }
            };
            if u64::from(size).saturating_sub(u64::from(header_size)) < min_ext {
                self.anomalies.push(Anomaly::at(
                    pos,
                    AnomalyKind::ChunkInvalid {
                        chunk_type,
                        problem: ChunkProblem::ExtensionTooSmall,
                    },
                ));
                pos = node_end;
                continue;
            }
            if header_size != STANDARD_NODE_HEADER_LEN {
                self.anomalies.push(Anomaly::at(
                    pos,
                    AnomalyKind::NodeHeaderSize { header_size },
                ));
            }
            if self.nodes.len() >= self.limits.max_nodes {
                return Err(self.limit(XmlLimitKind::Nodes));
            }
            known = known.saturating_add(1);
            let ext = pos.saturating_add(u64::from(header_size));
            let line = self.u32(pos.saturating_add(8));
            let kind = match chunk_type {
                RES_XML_START_NAMESPACE_TYPE => NodeKind::StartNamespace {
                    prefix: string_ref(self.u32(ext)),
                    uri: string_ref(self.u32(ext.saturating_add(4))),
                },
                RES_XML_END_NAMESPACE_TYPE => NodeKind::EndNamespace {
                    prefix: string_ref(self.u32(ext)),
                    uri: string_ref(self.u32(ext.saturating_add(4))),
                },
                RES_XML_START_ELEMENT_TYPE => {
                    let element = self.start_element(pos, size, header_size, line)?;
                    NodeKind::StartElement { element }
                }
                RES_XML_END_ELEMENT_TYPE => {
                    let namespace = string_ref(self.u32(ext));
                    let name = string_ref(self.u32(ext.saturating_add(4)));
                    self.end_element(pos, namespace, name);
                    NodeKind::EndElement { namespace, name }
                }
                _ => {
                    let text = string_ref(self.u32(ext));
                    let index = self.nodes.len();
                    if let Some(&parent) = self.open.last()
                        && let Some(element) = self.elements.get_mut(parent)
                    {
                        element.children.push(Child::Text(index));
                    }
                    NodeKind::Text {
                        text,
                        value: value_at(self.data, ext.saturating_add(4)),
                    }
                }
            };
            self.nodes.push(Node {
                offset: pos,
                line,
                kind,
            });
            pos = node_end;
        }
        if known == 0 {
            self.anomalies
                .push(Anomaly::document(AnomalyKind::RootMissing {
                    stopped_at: None,
                }));
        }
        if !self.open.is_empty() {
            self.anomalies
                .push(Anomaly::document(AnomalyKind::ElementUnbalanced {
                    problem: Unbalanced::Unclosed {
                        open: self.open.len(),
                    },
                }));
        }
        Ok(())
    }

    fn limit(&self, limit: XmlLimitKind) -> XmlError {
        let max = match limit {
            XmlLimitKind::Nodes => u64::try_from(self.limits.max_nodes).unwrap_or(u64::MAX),
            XmlLimitKind::Attributes => {
                u64::try_from(self.limits.max_attributes).unwrap_or(u64::MAX)
            }
        };
        XmlError::LimitExceeded { limit, max }
    }

    fn start_element(
        &mut self,
        pos: u64,
        size: u32,
        header_size: u16,
        line: u32,
    ) -> Result<usize, XmlError> {
        let index = self.elements.len();
        let ext = pos.saturating_add(u64::from(header_size));
        let available = u64::from(size).saturating_sub(u64::from(header_size));
        let attribute_start = self.u16(ext.saturating_add(8));
        let attribute_size = self.u16(ext.saturating_add(10));
        let attribute_count = self.u16(ext.saturating_add(12));
        let start = u64::from(attribute_start);
        let stride = u64::from(attribute_size);
        let count = u64::from(attribute_count);
        let declared_end = start.saturating_add(stride.saturating_mul(count));
        if stride < ATTRIBUTE_LEN {
            self.anomalies.push(Anomaly::element(
                pos,
                index,
                AnomalyKind::AttributeSizeSmall { attribute_size },
            ));
            let read_end = count.checked_sub(1).map(|last| {
                start
                    .saturating_add(stride.saturating_mul(last))
                    .saturating_add(ATTRIBUTE_LEN)
            });
            if declared_end <= available
                && let Some(read_end) = read_end
                && read_end > available
            {
                self.anomalies.push(Anomaly::element(
                    pos,
                    index,
                    AnomalyKind::AttributeOverread {
                        overread: read_end.saturating_sub(available),
                    },
                ));
            }
        } else if declared_end > available {
            self.anomalies.push(Anomaly::element(
                pos,
                index,
                AnomalyKind::ChunkInvalid {
                    chunk_type: RES_XML_START_ELEMENT_TYPE,
                    problem: ChunkProblem::AttributesPastEnd,
                },
            ));
        }
        let flag_ext = attribute_start == 28
            && u8_at(self.data, ext.saturating_add(ATTRIBUTES_EXT_LEN)) == Some(FLAG_INFO);
        let feature_flag = flag_ext.then(|| FeatureFlag {
            name: string_ref(self.u32(ext.saturating_add(ATTRIBUTES_EXT_LEN + 4))),
            negated: u8_at(self.data, ext.saturating_add(ATTRIBUTES_EXT_LEN + 1))
                .is_some_and(|b| b != 0),
        });
        if let Some(flag) = feature_flag {
            self.anomalies.push(Anomaly::element(
                pos,
                index,
                AnomalyKind::FeatureFlag {
                    name: flag.name,
                    negated: flag.negated,
                },
            ));
        }
        let standard_start = if flag_ext {
            ATTRIBUTES_EXT_LEN + FLAG_EXT_LEN
        } else {
            ATTRIBUTES_EXT_LEN
        };
        if count > 0
            && stride >= ATTRIBUTE_LEN
            && (start != standard_start || stride > ATTRIBUTE_LEN)
        {
            self.anomalies.push(Anomaly::element(
                pos,
                index,
                AnomalyKind::AttributeLayout {
                    attribute_start,
                    attribute_size,
                },
            ));
        }
        // Attributes are kept only where 20 bytes of the element can hold them,
        // so that an element whose attributes overlap, or run past it, never
        // makes the reader build more attributes than its bytes could hold.
        let area = available.saturating_sub(start);
        let inside = if area < ATTRIBUTE_LEN {
            0
        } else {
            (area.saturating_sub(ATTRIBUTE_LEN))
                .checked_div(stride)
                .map_or(u64::MAX, |n| n.saturating_add(1))
        };
        let kept = count.min(inside).min(area / ATTRIBUTE_LEN);
        if kept < count {
            self.anomalies.push(Anomaly::element(
                pos,
                index,
                AnomalyKind::AttributesTruncated {
                    declared: attribute_count,
                    kept,
                },
            ));
        }
        let mut attributes = Vec::new();
        for i in 0..kept {
            let offset = ext
                .saturating_add(start)
                .saturating_add(stride.saturating_mul(i));
            if slice(self.data, offset, ATTRIBUTE_LEN).is_none() {
                break;
            }
            if self.attribute_count >= self.limits.max_attributes {
                return Err(self.limit(XmlLimitKind::Attributes));
            }
            self.attribute_count = self.attribute_count.saturating_add(1);
            let name = string_ref(self.u32(offset.saturating_add(4)));
            let resource_id = name
                .and_then(|name| usize::try_from(name).ok())
                .and_then(|name| self.resource_map.get(name).copied())
                .map_or(0, effective_id);
            attributes.push(Attribute {
                namespace: string_ref(self.u32(offset)),
                name,
                raw_value: string_ref(self.u32(offset.saturating_add(8))),
                value: value_at(self.data, offset.saturating_add(12)),
                resource_id,
                found_by_id: false,
                found_by_name: false,
            });
        }
        let parent = self.open.last().copied();
        if let Some(parent) = parent {
            if let Some(element) = self.elements.get_mut(parent) {
                element.children.push(Child::Element(index));
            }
        } else {
            if !self.roots.is_empty() {
                self.anomalies
                    .push(Anomaly::element(pos, index, AnomalyKind::ElementAfterRoot));
            }
            self.roots.push(index);
        }
        self.elements.push(Element {
            offset: pos,
            line,
            namespace: string_ref(self.u32(ext)),
            name: string_ref(self.u32(ext.saturating_add(4))),
            attributes,
            children: Vec::new(),
            parent,
            feature_flag,
        });
        self.open.push(index);
        Ok(index)
    }

    fn end_element(&mut self, pos: u64, namespace: Option<u32>, name: Option<u32>) {
        let Some(index) = self.open.pop() else {
            self.anomalies.push(Anomaly::at(
                pos,
                AnomalyKind::ElementUnbalanced {
                    problem: Unbalanced::Unmatched,
                },
            ));
            return;
        };
        let matches = self
            .elements
            .get(index)
            .is_some_and(|element| element.namespace == namespace && element.name == name);
        if !matches {
            self.anomalies.push(Anomaly::element(
                pos,
                index,
                AnomalyKind::ElementUnbalanced {
                    problem: Unbalanced::Mismatch { element: index },
                },
            ));
        }
    }

    /// Reads every string that the document uses, and reports how each is
    /// encoded.
    fn resolve_strings(&mut self) -> Strings {
        let mut used: BTreeMap<u32, u64> = BTreeMap::new();
        // Strings used as names, namespaces or flag names, with where.
        let mut named: BTreeMap<u32, u64> = BTreeMap::new();
        for element in &self.elements {
            let mut name = |index: Option<u32>| {
                if let Some(index) = index {
                    named.entry(index).or_insert(element.offset);
                }
            };
            name(element.namespace);
            name(element.name);
            name(element.feature_flag.and_then(|flag| flag.name));
            for attribute in &element.attributes {
                name(attribute.namespace);
                name(attribute.name);
            }
        }
        let mut note = |index: Option<u32>, offset: u64| {
            if let Some(index) = index {
                used.entry(index).or_insert(offset);
            }
        };
        for node in &self.nodes {
            match node.kind {
                NodeKind::StartNamespace { prefix, uri } => {
                    note(prefix, node.offset);
                    note(uri, node.offset);
                }
                NodeKind::Text { text, value } => {
                    note(text, node.offset);
                    if value.data_type == TYPE_STRING {
                        note(Some(value.data), node.offset);
                    }
                }
                NodeKind::EndNamespace { .. }
                | NodeKind::StartElement { .. }
                | NodeKind::EndElement { .. } => {}
            }
        }
        for element in &self.elements {
            note(element.namespace, element.offset);
            note(element.name, element.offset);
            if let Some(flag) = element.feature_flag {
                note(flag.name, element.offset);
            }
            for attribute in &element.attributes {
                note(attribute.namespace, element.offset);
                note(attribute.name, element.offset);
                note(attribute.raw_value, element.offset);
                if attribute.value.data_type == TYPE_STRING {
                    note(Some(attribute.value.data), element.offset);
                }
            }
        }
        let mut strings = Strings {
            slots: Vec::new(),
            states: BTreeMap::new(),
            units: 0,
            skipped: None,
        };
        let Some(pool) = self.pool.clone() else {
            for index in used.into_keys() {
                strings
                    .states
                    .insert(index, StringState::Unreadable(StringProblem::NoPool));
            }
            return strings;
        };
        // Decoded strings stay proportional to the pool: a string pool lays
        // each string out in its own characters, so that strings that do not
        // share bytes cost, together, at most the characters of the string
        // data. A string costs the larger of its units and the characters
        // read for it: one that starts with a zero byte decodes to nothing,
        // but its bytes are read and kept. Past the characters of the string
        // data, strings overlap, whatever the order in which they are read,
        // which is an anomaly; past the limit of the reader, which measures
        // its work and not the document, they are left undecoded without one.
        let chars = pool.data_chars();
        let budget = self.limits.max_string_units;
        let per_char: u64 = if pool.utf8 { 1 } else { 2 };
        let mut overlap = false;
        let mut units: u64 = 0;
        let mut by_offset: HashMap<u32, usize> = HashMap::new();
        let mut skipped: u64 = 0;
        let mut truncated_at = None;
        for (index, offset) in used {
            let entry = match pool.entry(index) {
                Ok(entry) => entry,
                Err(problem) => {
                    self.push_unreadable(&mut strings, index, offset, problem);
                    continue;
                }
            };
            if let Some(&slot) = by_offset.get(&entry) {
                strings.states.insert(index, StringState::Read(slot));
                continue;
            }
            if truncated_at.is_some() {
                skipped = skipped.saturating_add(1);
                strings.states.insert(index, StringState::Skipped);
                continue;
            }
            match pool.read_entry(entry) {
                Ok(decoded) => {
                    let read = u64::try_from(decoded.key.len())
                        .unwrap_or(u64::MAX)
                        .checked_div(per_char)
                        .unwrap_or(0);
                    let total = units.saturating_add(decoded.units.max(read));
                    if total > chars || total > budget {
                        overlap = total > chars;
                        truncated_at = Some(index);
                        skipped = skipped.saturating_add(1);
                        strings.states.insert(index, StringState::Skipped);
                        continue;
                    }
                    units = total;
                    for &encoding in &decoded.encoding {
                        self.anomalies
                            .push(Anomaly::at(offset, encoding_anomaly(index, encoding)));
                    }
                    if decoded.units >= LONG_STRING_LEN {
                        self.anomalies.push(Anomaly::at(
                            offset,
                            AnomalyKind::LongString {
                                index,
                                len: decoded.units,
                            },
                        ));
                    }
                    let slot = strings.slots.len();
                    strings.slots.push(decoded);
                    by_offset.insert(entry, slot);
                    strings.states.insert(index, StringState::Read(slot));
                }
                Err(problem) => self.push_unreadable(&mut strings, index, offset, problem),
            }
        }
        strings.units = units;
        if let Some(first) = truncated_at {
            if overlap {
                self.anomalies.push(Anomaly::at(
                    self.layout.string_pool.unwrap_or(0),
                    AnomalyKind::StringsOverlap { first, chars },
                ));
            }
            strings.skipped = Some((first, skipped));
            self.classify_names(&pool, &named, &mut strings);
        }
        strings
    }

    /// Tells, for each name left undecoded, which of the names the caller
    /// compares the package parser reads it as, from its first characters
    /// only: one more than the longest of those names.
    fn classify_names(
        &mut self,
        pool: &StringPool<'_>,
        named: &BTreeMap<u32, u64>,
        strings: &mut Strings,
    ) {
        let longest = self
            .names
            .iter()
            .map(|name| name.encode_utf16().count().max(name.len()))
            .max()
            .unwrap_or(0);
        let max = u64::try_from(longest).unwrap_or(u64::MAX).saturating_add(1);
        for (&index, &offset) in named {
            if strings.states.get(&index) != Some(&StringState::Skipped) {
                continue;
            }
            let probe = pool
                .entry(index)
                .and_then(|entry| pool.probe_entry(entry, max));
            let state = match probe {
                Ok(probe) => {
                    let found = self
                        .names
                        .iter()
                        .position(|name| probe.text.as_deref() == Some(*name));
                    match found {
                        Some(position) => {
                            let name = self.names.get(position).copied().unwrap_or_default();
                            let expected: Vec<u8> = if pool.utf8 {
                                name.as_bytes().to_vec()
                            } else {
                                name.encode_utf16().flat_map(u16::to_le_bytes).collect()
                            };
                            StringState::Name {
                                name: u16::try_from(position).unwrap_or(u16::MAX),
                                key: probe.key.as_deref() == Some(expected.as_slice()),
                            }
                        }
                        None => StringState::Other,
                    }
                }
                Err(problem) => {
                    self.push_unreadable(strings, index, offset, problem);
                    continue;
                }
            };
            strings.states.insert(index, state);
        }
    }

    fn push_unreadable(
        &mut self,
        strings: &mut Strings,
        index: u32,
        offset: u64,
        problem: StringProblem,
    ) {
        self.anomalies.push(Anomaly::at(
            offset,
            AnomalyKind::StringUnreadable { index, problem },
        ));
        strings
            .states
            .insert(index, StringState::Unreadable(problem));
    }

    /// Computes how each lookup sees the attributes, and reports the
    /// attributes that the lookups read differently.
    fn check_attributes(&mut self, strings: &Strings) {
        // The bytes that native code compares for each of the names, in the
        // encoding of the pool.
        let utf8 = self.pool.as_ref().is_none_or(|pool| pool.utf8);
        let name_keys: Vec<Vec<u8>> = self
            .names
            .iter()
            .map(|name| {
                if utf8 {
                    name.as_bytes().to_vec()
                } else {
                    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
                }
            })
            .collect();
        let names = self.names;
        let text = |index: Option<u32>| match strings.states.get(&index?)? {
            StringState::Read(slot) => strings.slots.get(*slot).map(|d| d.text.as_str()),
            StringState::Name { name, .. } => names.get(usize::from(*name)).copied(),
            _ => None,
        };
        let key = |index: Option<u32>| match strings.states.get(&index?)? {
            StringState::Read(slot) => strings.slots.get(*slot).map(|d| d.key.as_slice()),
            StringState::Name { name, key: true } => {
                name_keys.get(usize::from(*name)).map(Vec::as_slice)
            }
            _ => None,
        };
        // A string left undecoded is unknown, not different: what depends
        // on it is not compared, so that the limit of the reader never makes
        // an anomaly of the document.
        let skipped = |index: Option<u32>| {
            index.is_some_and(|index| {
                matches!(
                    strings.states.get(&index),
                    Some(StringState::Skipped | StringState::Other)
                )
            })
        };
        let mut anomalies = Vec::new();
        for (element_index, element) in self.elements.iter_mut().enumerate() {
            let offset = element.offset;
            // The lookup is named only for the kinds reported for each lookup
            // that reacts; the others take it from their scope.
            let push = |anomalies: &mut Vec<Anomaly>, attribute, lookup, kind| {
                anomalies.push(Anomaly::attribute(
                    offset,
                    element_index,
                    attribute,
                    lookup,
                    kind,
                ));
            };
            let ids: Vec<u32> = element.attributes.iter().map(|a| a.resource_id).collect();
            let found = found_by_id(&ids);
            let mut first_by_id: HashMap<u32, usize> = HashMap::new();
            let mut first_by_name: HashMap<(Option<&[u8]>, &[u8]), usize> = HashMap::new();
            for (i, attribute) in element.attributes.iter_mut().enumerate() {
                let id = attribute.resource_id;
                attribute.found_by_id = found.get(i).copied().unwrap_or(false);
                if id != 0 {
                    if let Some(&first) = first_by_id.get(&id) {
                        push(
                            &mut anomalies,
                            i,
                            Some(Component::AttributesById),
                            AnomalyKind::DuplicateAttribute { first },
                        );
                    } else {
                        first_by_id.insert(id, i);
                        if !attribute.found_by_id {
                            push(
                                &mut anomalies,
                                i,
                                None,
                                AnomalyKind::AttributeUnsorted { resource_id: id },
                            );
                        }
                    }
                }
                if let Some(name) = key(attribute.name) {
                    let identity = (key(attribute.namespace), name);
                    if let Some(&first) = first_by_name.get(&identity) {
                        push(
                            &mut anomalies,
                            i,
                            Some(Component::AttributesByName),
                            AnomalyKind::DuplicateAttribute { first },
                        );
                    } else {
                        first_by_name.insert(identity, i);
                        attribute.found_by_name = true;
                    }
                }
                let name = text(attribute.name);
                let in_android_namespace = text(attribute.namespace) == Some(ANDROID_NAMESPACE);
                if is_framework_id(id) {
                    match framework_attribute(id) {
                        Some(expected) => {
                            if name.is_some_and(|name| name != expected) {
                                push(
                                    &mut anomalies,
                                    i,
                                    None,
                                    AnomalyKind::AttributeNameMismatch {
                                        resource_id: id,
                                        expected,
                                    },
                                );
                            }
                            if !in_android_namespace && !skipped(attribute.namespace) {
                                push(
                                    &mut anomalies,
                                    i,
                                    None,
                                    AnomalyKind::AttributeNamespaceMismatch { resource_id: id },
                                );
                            }
                        }
                        None => push(
                            &mut anomalies,
                            i,
                            None,
                            AnomalyKind::UnknownFrameworkId { resource_id: id },
                        ),
                    }
                } else if in_android_namespace && name.and_then(framework_attribute_id).is_some() {
                    push(
                        &mut anomalies,
                        i,
                        None,
                        AnomalyKind::FrameworkIdMissing { resource_id: id },
                    );
                }
                if attribute.value.data_type == TYPE_STRING {
                    match attribute.raw_value {
                        None => push(
                            &mut anomalies,
                            i,
                            None,
                            AnomalyKind::RawValueMismatch { missing: true },
                        ),
                        Some(raw) if raw != attribute.value.data => {
                            if let (Some(raw), Some(typed)) =
                                (text(Some(raw)), text(Some(attribute.value.data)))
                                && raw != typed
                            {
                                push(
                                    &mut anomalies,
                                    i,
                                    None,
                                    AnomalyKind::RawValueMismatch { missing: false },
                                );
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        self.anomalies.extend(anomalies);
    }
}

/// Which attributes the lookup by resource identifier reads, as
/// `RetrieveAttributes` does: it walks the requested identifiers in
/// increasing order and the attributes in stored order, assuming the
/// attributes are sorted. Simulating it with every identifier of the element
/// gives, for each attribute, what any request that includes its identifier
/// gets.
fn found_by_id(ids: &[u32]) -> Vec<bool> {
    let mut requested: Vec<u32> = ids.iter().copied().filter(|&id| id != 0).collect();
    requested.sort_unstable();
    requested.dedup();
    let mut found = vec![false; ids.len()];
    let at = |index: usize| ids.get(index).copied().unwrap_or(0);
    let mut index = 0usize;
    let mut current = at(0);
    for wanted in requested {
        while index < ids.len() && wanted > current {
            index = index.saturating_add(1);
            current = at(index);
        }
        if index < ids.len() && wanted == current {
            if let Some(slot) = found.get_mut(index) {
                *slot = true;
            }
            index = index.saturating_add(1);
            current = at(index);
        }
    }
    found
}

/// The anomaly that reports how the string at `index` is encoded.
const fn encoding_anomaly(index: u32, encoding: Encoding) -> AnomalyKind {
    match encoding {
        Encoding::LengthExtended { declared, actual } => AnomalyKind::StringLengthExtended {
            index,
            declared,
            actual,
        },
        Encoding::EmbeddedNul { read, declared } => AnomalyKind::StringEmbeddedNul {
            index,
            read,
            declared,
        },
        Encoding::Utf16LengthMismatch { declared, actual } => {
            AnomalyKind::StringUtf16LengthMismatch {
                index,
                declared,
                actual,
            }
        }
        Encoding::InvalidUtf8 => AnomalyKind::StringInvalidUtf8 { index },
        Encoding::OddOffset { offset } => AnomalyKind::StringOddOffset { index, offset },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_attributes_are_all_found() {
        assert_eq!(found_by_id(&[1, 2, 3]), [true, true, true]);
        assert_eq!(found_by_id(&[0, 2, 0, 3]), [false, true, false, true]);
    }

    #[test]
    fn unsorted_attributes_are_missed() {
        assert_eq!(found_by_id(&[5, 3]), [true, false]);
        assert_eq!(found_by_id(&[3, 5, 4]), [true, true, false]);
        assert_eq!(found_by_id(&[2, 2]), [true, false]);
    }

    #[test]
    fn framework_table_names_identifiers() {
        assert_eq!(framework_attribute(0x0101_0003), Some("name"));
        assert_eq!(framework_attribute_id("versionCode"), Some(0x0101_021b));
        assert_eq!(framework_attribute(0x7f01_0000), None);
        assert!(
            framework::BY_ID
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.0 < b.0))
        );
        assert!(
            framework::BY_NAME
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.0 < b.0))
        );
    }

    #[test]
    fn local_identifiers_belong_to_the_application() {
        assert_eq!(effective_id(0x0001_0002), 0x7f01_0002);
        assert_eq!(effective_id(0x0101_0003), 0x0101_0003);
        assert_eq!(effective_id(0), 0);
    }
}
