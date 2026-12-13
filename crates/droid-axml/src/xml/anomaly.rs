// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Typed anomalies found while reading a binary XML document.
//!
//! An anomaly is a construction that Android rejects, that Android reads
//! differently from a naive reader or from common analysis tools, or that is
//! unusual enough to deserve the attention of an analyst. Anomalies never stop
//! the parser on their own: the document is still exposed as Android reads
//! it, and as far as possible beyond the point where Android would give up.

use std::fmt;

pub use droid_anomaly::Impact;

/// How Android's package parser looks an attribute up.
///
/// Every reader of a binary XML document goes through the same parser, so
/// anomalies about the structure of the document name no component. The
/// package parser, however, identifies an attribute in two ways, which react
/// differently to the same bytes: anomalies about attributes name the lookup
/// whose reaction their impact describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Component {
    /// The lookup by resource identifier (`Resources.obtainAttributes`, which
    /// walks the attributes in parallel with a sorted list of requested
    /// identifiers). The package parser reads almost every attribute of the
    /// manifest this way, and never looks at their names nor namespaces.
    AttributesById,
    /// The lookup by namespace and name (`XmlPullParser.getAttributeValue`),
    /// which compares strings and ignores resource identifiers. The package
    /// parser reads `package`, `split`, `coreApp` and `android:featureFlag`
    /// this way, and its lightweight pass reads `android:versionCode` and a
    /// few others this way too.
    AttributesByName,
}

impl Component {
    /// Stable identifier of the component.
    pub const fn code(self) -> &'static str {
        match self {
            Self::AttributesById => "attributes_by_id",
            Self::AttributesByName => "attributes_by_name",
        }
    }
}

/// The components an anomaly kind is reported for. This is the only place
/// where they are decided: the reader derives the component of every anomaly
/// it reports from the [scope](AnomalyKind::scope) of its kind, and the
/// anomaly catalog describes the same scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The structure of the document, read by the parser that every reader
    /// shares: no component.
    Document,
    /// An attribute, for one lookup.
    Attribute(Component),
    /// An attribute, for each lookup that reacts to it.
    BothLookups,
}

impl Scope {
    /// The components an anomaly of this scope can be reported for. `None`
    /// stands for the parser that every reader shares.
    pub fn components(self) -> Vec<Option<Component>> {
        match self {
            Self::Document => vec![None],
            Self::Attribute(component) => vec![Some(component)],
            Self::BothLookups => vec![
                Some(Component::AttributesById),
                Some(Component::AttributesByName),
            ],
        }
    }

    /// Whether an anomaly of this scope may name `component`.
    pub fn allows(self, component: Option<Component>) -> bool {
        self.components().contains(&component)
    }
}

/// Why Android refuses a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChunkProblem {
    /// The header is smaller than the chunk type requires: 8 bytes for any
    /// chunk, 16 for a node.
    HeaderTooSmall,
    /// The header size is larger than the chunk size.
    HeaderLargerThanChunk,
    /// The header size or the chunk size is not a multiple of 4.
    Unaligned,
    /// The chunk extends past the end of the document.
    PastEnd,
    /// The node is too small for the structure that follows its header.
    ExtensionTooSmall,
    /// The attributes of an element do not fit in its node.
    AttributesPastEnd,
}

/// Why Android refuses the string pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PoolProblem {
    /// The chunk is smaller than the 28-byte string pool header, or its header
    /// is.
    HeaderTooSmall,
    /// The table of string offsets extends past the chunk.
    EntriesPastEnd,
    /// The string data starts past the end of the chunk.
    StringsStartPastEnd,
    /// The style data starts past the end of the chunk.
    StylesStartPastEnd,
    /// The style data starts before the string data.
    StylesBeforeStrings,
    /// Strings are declared, but the string data is empty.
    EmptyStrings,
    /// The last character of the string data is not zero.
    StringsUnterminated,
    /// The table of style offsets extends past the chunk.
    StyleOffsetsPastEnd,
    /// The table of style offsets does not end before the string data.
    StyleOffsetsOverlapStrings,
    /// The style data does not end with the end-of-spans marker.
    StylesUnterminated,
}

/// Why Android cannot read a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StringProblem {
    /// No string pool was selected, or Android refuses it.
    NoPool,
    /// The index is not below the number of strings.
    IndexOutOfRange,
    /// The offset of the string cannot be read.
    EntryOutOfBounds,
    /// The offset points past the string data.
    OffsetOutOfRange,
    /// The string, with its length prefix, extends past the string data.
    TooLong,
    /// The string is not followed by a zero character.
    Unterminated,
}

/// Why a string pool or a resource map is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Ignored {
    /// Another chunk of the same type follows it before the first node, and
    /// Android keeps the last one.
    Replaced,
    /// It comes after the first node, where Android no longer looks for one.
    AfterFirstNode,
}

/// How the start and end tags of the document fail to match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unbalanced {
    /// The end tag does not name the element it closes.
    Mismatch {
        /// Index of the element that the end tag closes, in document order.
        element: usize,
    },
    /// An end tag closes no element.
    Unmatched,
    /// The document ends with elements still open.
    Unclosed {
        /// Number of elements still open.
        open: usize,
    },
}

/// The kind of an anomaly, with the values that characterize it.
///
/// Offsets are positions in the document; string indices are indices in its
/// string pool.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnomalyKind {
    /// The first chunk is not a binary XML chunk (type 0x0003). Android
    /// refuses the document.
    HeaderType {
        /// Type of the first chunk.
        chunk_type: u16,
    },
    /// The size of the first chunk is smaller than its header, or larger than
    /// the document. Android refuses the document; the reader goes on up to
    /// the end of the input.
    HeaderSizeInvalid {
        /// Header size of the first chunk.
        header_size: u16,
        /// Size of the first chunk.
        size: u32,
        /// Length of the input.
        len: u64,
    },
    /// The header of the first chunk is not 8 bytes long. Android starts
    /// reading the chunks after the declared header; a reader that assumes an
    /// 8-byte header, such as Apktool, reads other bytes.
    HeaderSize {
        /// Header size of the first chunk.
        header_size: u16,
    },
    /// Bytes follow the end of the document declared by its first chunk.
    /// Android ignores them; a reader that goes on to the end of the input
    /// sees them, and some tools fail. A manifest entry whose declared size
    /// is larger than the document has this anomaly.
    TrailingData {
        /// Where the declared document ends.
        offset: u64,
        /// Number of bytes after it.
        len: u64,
    },
    /// A chunk or a node fails Android's checks of its header, size or
    /// layout. Android refuses the document. The reader skips the chunk when
    /// its size allows it, and stops otherwise.
    ChunkInvalid {
        /// Type of the chunk.
        chunk_type: u16,
        /// The check that fails.
        problem: ChunkProblem,
    },
    /// A chunk of a type that Android does not read. Android skips it,
    /// before the first node as among the nodes; some tools fail or stop.
    UnknownChunk {
        /// Type of the chunk.
        chunk_type: u16,
        /// Size of the chunk.
        size: u32,
    },
    /// Android finds no node before the end of its scan of the chunks, and
    /// refuses the document. The scan stops at the first chunk that does not
    /// end strictly before the end of the document.
    RootMissing {
        /// Offset of the chunk that stopped the scan, if any.
        stopped_at: Option<u64>,
    },
    /// No string pool precedes the first node. Android refuses the document.
    StringPoolMissing,
    /// A string pool that Android does not use: an earlier one, replaced by a
    /// later one, or one that comes after the first node. A reader that keeps
    /// the first pool, or that reads a pool wherever it finds one, as Apktool
    /// does, resolves strings differently from Android.
    StringPoolIgnored {
        /// Why Android does not use it.
        reason: Ignored,
    },
    /// The string pool that Android selects fails its checks, and Android
    /// refuses the document. The reader still resolves the strings that can
    /// be located.
    StringPoolInvalid {
        /// The check that fails.
        problem: PoolProblem,
    },
    /// The table of style offsets of the selected string pool extends past the
    /// end of its chunk, in a pool that Android accepted before the
    /// 2026-06-01 security patch level and that the check of that patch
    /// level rejects. On such a device, reading the string at `index`, as the
    /// package parser does for the strings it uses, reads its style offset
    /// past the end of the chunk. Reported with
    /// [`StringPoolInvalid`](Self::StringPoolInvalid); the impact is
    /// [`Impact::InputRejected`].
    ///
    /// The kind is linked to its vulnerabilities even when another part of the
    /// document would make Android refuse it, and whether the package parser
    /// actually reads the string at `index` is not checked: the construction
    /// is the string pool itself, as the fix describes it. The link cannot
    /// point at a harmless construction: a table of style offsets that runs
    /// past the end of its chunk exists in no legitimate file, since no build
    /// tool writes one.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-0056: Android 14 to 16 QPR2 in the bulletin, fixed by the
    ///   2026-06-01 security patch level.
    StyleOffsetsOverrun {
        /// The first string whose style offset lies past the end of the chunk.
        index: u32,
    },
    /// The table of style offsets of the selected string pool extends past the
    /// end of its chunk, in a pool that the check of the 2026-06-01 security
    /// patch level still accepts, because the string data starts before the
    /// table: only the check of the 2026-09-01 security patch level rejects
    /// it. Reading the string at `index` reads its style offset past the end
    /// of the chunk on devices without that patch level. Reported with
    /// [`StringPoolInvalid`](Self::StringPoolInvalid); the impact is
    /// [`Impact::InputRejected`].
    ///
    /// The case that the fix of CVE-2026-55290 describes, a pool without
    /// strings, cannot be reached through the package parser, which never
    /// reads a string from such a pool, and is not reported.
    ///
    /// The kind is linked to its vulnerabilities even when another part of the
    /// document would make Android refuse it, and whether the package parser
    /// actually reads the string at `index` is not checked: the construction
    /// is the string pool itself, as the fix describes it. The link cannot
    /// point at a harmless construction: a table of style offsets that runs
    /// past the end of its chunk exists in no legitimate file, since no build
    /// tool writes one.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-0056: Android 14 to 16 QPR2 in the bulletin, fixed by the
    ///   2026-06-01 security patch level.
    /// - CVE-2026-55290: Android 14 to 17 in the bulletin, fixed by the
    ///   2026-09-01 security patch level.
    StyleOffsetsOverrunUnchecked {
        /// The first string whose style offset lies past the end of the chunk.
        index: u32,
    },
    /// A resource map that Android does not use: an earlier one, replaced by a
    /// later one, or one that comes after the first node. Attributes are then
    /// identified differently by a reader that keeps it.
    ResourceMapIgnored {
        /// Why Android does not use it.
        reason: Ignored,
    },
    /// The header of a node is larger than 16 bytes. Android reads what
    /// follows the header after the declared size; a reader that assumes a
    /// 16-byte header, such as Apktool or jadx, reads other bytes.
    NodeHeaderSize {
        /// Header size of the node.
        header_size: u16,
    },
    /// The attributes of an element do not start right after the element
    /// structure, or are padded beyond 20 bytes each. Android follows the
    /// declared layout; a reader that assumes the standard one reads other
    /// bytes. The layout that announces a feature flag is not reported.
    AttributeLayout {
        /// Offset of the first attribute, from the element structure.
        attribute_start: u16,
        /// Size of each attribute.
        attribute_size: u16,
    },
    /// The attributes of an element are declared smaller than the 20 bytes
    /// that Android reads for each of them. Android refuses the document
    /// since the 2026-06-01 security patch level and Android 17; before, it
    /// read overlapping attributes.
    AttributeSizeSmall {
        /// Size of each attribute.
        attribute_size: u16,
    },
    /// The attributes of an element are declared smaller than 20 bytes, and
    /// the last one, read as 20 bytes, extends past the end of its node, in an
    /// element that Android accepted before the 2026-06-01 security patch
    /// level. On such a device, reading the attributes, as the package parser
    /// does for every element it visits, reads past the bounds that the
    /// element was checked against. Reported with
    /// [`AttributeSizeSmall`](Self::AttributeSizeSmall); the impact is
    /// [`Impact::InputRejected`].
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-0076: Android 14 to 16 QPR2 in the bulletin, fixed by the
    ///   2026-06-01 security patch level.
    AttributeOverread {
        /// Number of bytes read past the end of the node.
        overread: u64,
    },
    /// The element declares more attributes than its bytes can hold as
    /// separate 20-byte attributes, because they overlap or run past the
    /// node. DROID keeps only the first `kept`, so that a small element never
    /// makes it build a disproportionate number of attributes, and reports
    /// the truncation. Android refuses such an element, which
    /// [`AttributeSizeSmall`](Self::AttributeSizeSmall) or
    /// [`ChunkInvalid`](Self::ChunkInvalid) reports with it; the impact,
    /// [`Impact::Informational`], is that of the truncation, which describes
    /// what DROID left out rather than how Android reads the document.
    AttributesTruncated {
        /// Number of attributes the element declares.
        declared: u16,
        /// Number of attributes kept.
        kept: u64,
    },
    /// The element carries a feature flag in its structure. Since Android 16
    /// QPR1, the parser hides the element and its content when the flag is
    /// disabled on the device, so what Android reads depends on the device.
    FeatureFlag {
        /// String index of the flag name.
        name: Option<u32>,
        /// Whether the element is kept when the flag is disabled instead.
        negated: bool,
    },
    /// Start and end tags do not match. Android only counts them to compute
    /// the depth, and never compares their names; a reader that builds an XML
    /// tree nests the elements differently, or fails.
    ElementUnbalanced {
        /// How the tags fail to match.
        problem: Unbalanced,
    },
    /// An element follows the end of the first element. The package parser
    /// stops at the end of the first element and never reads it; a reader
    /// that walks the whole document shows it.
    ElementAfterRoot,
    /// A string that the document uses cannot be read by Android. The
    /// document is accepted, but Android throws an exception if it reads this
    /// string, which makes the installation fail when the package parser
    /// needs it, as it does for the names of the elements it visits.
    StringUnreadable {
        /// Index of the string.
        index: u32,
        /// Why Android cannot read it.
        problem: StringProblem,
    },
    /// The strings that the document uses decode to more UTF-16 units than
    /// the string data of the pool has characters, which only strings that
    /// overlap one another can do, or than the configured limit. DROID decodes them in index
    /// order until that budget is spent, and leaves the others undecoded, so
    /// that a small string pool never makes it build disproportionate
    /// strings. An undecoded string is unknown, not empty. The impact,
    /// [`Impact::Informational`], is that of the truncation, which describes
    /// what DROID left out rather than how Android reads the document.
    StringsTruncated {
        /// Index of the first string left undecoded.
        first: u32,
        /// UTF-16 units decoded.
        decoded: u64,
        /// Number of strings left undecoded.
        skipped: u64,
    },
    /// A UTF-8 string whose declared length in UTF-16 units does not match
    /// its content. The package parser ignores that length and reads the
    /// string; the native reader, which aapt2 uses, refuses it.
    StringUtf16LengthMismatch {
        /// Index of the string.
        index: u32,
        /// Declared length, in UTF-16 units, modulo 0x8000.
        declared: u32,
        /// Length of the content, in UTF-16 units.
        actual: u64,
    },
    /// A UTF-8 string contains a zero byte before its declared end. The
    /// package parser reads it up to that byte only; a reader that trusts
    /// the declared length reads more.
    StringEmbeddedNul {
        /// Index of the string.
        index: u32,
        /// Bytes that the package parser reads.
        read: u64,
        /// Declared length, in bytes.
        declared: u64,
    },
    /// A UTF-8 string is not valid UTF-8. Android decodes it leniently, from
    /// the leading bits of each sequence only; strict decoders fail or
    /// replace other characters.
    StringInvalidUtf8 {
        /// Index of the string.
        index: u32,
    },
    /// A UTF-8 string is not terminated at its declared length, but at that
    /// length plus a multiple of 0x8000: Android assumes that the length was
    /// truncated by an old build tool, and reads the longer string. A reader
    /// that trusts the declared length reads a shorter one.
    StringLengthExtended {
        /// Index of the string.
        index: u32,
        /// Declared length, in bytes.
        declared: u64,
        /// Length that Android reads, in bytes.
        actual: u64,
    },
    /// A UTF-16 string at an odd byte offset. Android rounds the offset down
    /// to a whole character; a reader that uses the byte offset reads other
    /// characters.
    StringOddOffset {
        /// Index of the string.
        index: u32,
        /// Declared offset, in bytes.
        offset: u32,
    },
    /// A string that the document uses is at least
    /// [`LONG_STRING_LEN`](super::LONG_STRING_LEN) UTF-16 units long. Android
    /// reads it, and ignores it when it names a namespace; very long strings
    /// are used to exhaust the memory of analysis tools.
    LongString {
        /// Index of the string.
        index: u32,
        /// Length that Android reads, in UTF-16 units.
        len: u64,
    },
    /// An attribute whose resource identifier is a framework attribute, but
    /// whose name in the string pool is another one. The lookup by identifier
    /// reads it as the framework attribute; a reader that trusts the string
    /// pool, and the lookup by name, see another attribute.
    AttributeNameMismatch {
        /// Resource identifier of the attribute.
        resource_id: u32,
        /// Name of the framework attribute with this identifier.
        expected: &'static str,
    },
    /// An attribute whose resource identifier is a framework attribute, but
    /// whose namespace is not the Android namespace. The lookup by identifier
    /// ignores namespaces and reads it; a reader that trusts the namespace,
    /// and the lookup by name, do not see an Android attribute. Some build
    /// tools strip the namespaces of attributes.
    AttributeNamespaceMismatch {
        /// Resource identifier of the attribute.
        resource_id: u32,
    },
    /// An attribute in the Android namespace whose name is a framework
    /// attribute, but whose resource identifier is not that attribute's: the
    /// lookup by identifier never reads it as that attribute, while a reader
    /// that trusts names does.
    FrameworkIdMissing {
        /// Resource identifier of the attribute, zero when it has none.
        resource_id: u32,
    },
    /// An attribute whose resource identifier is in the framework package
    /// but names no public framework attribute known to DROID: either an
    /// attribute newer than DROID's table, or one that the package parser
    /// never requests.
    UnknownFrameworkId {
        /// Resource identifier of the attribute.
        resource_id: u32,
    },
    /// An attribute that the lookup by identifier misses, because the
    /// attributes of the element are not sorted by resource identifier: the
    /// lookup walks them in order and passes over identifiers smaller than
    /// one it has already reached. The package parser ignores the attribute
    /// that a naive reader sees.
    AttributeUnsorted {
        /// Resource identifier of the attribute.
        resource_id: u32,
    },
    /// The element has an earlier attribute with the same identity for this
    /// lookup: the same resource identifier for the lookup by identifier, the
    /// same namespace and name for the lookup by name. Android reads the
    /// first one only; readers that keep the last one, or that refuse
    /// duplicates, differ.
    DuplicateAttribute {
        /// Index of the earlier attribute, in the element.
        first: usize,
    },
    /// An attribute of type string whose raw value differs from its typed
    /// value, or which has no raw value. The lookup by name returns the raw
    /// value, or no value when there is none, while the lookup by identifier
    /// returns the typed value.
    RawValueMismatch {
        /// Whether the raw value is missing, rather than different.
        missing: bool,
    },
}

impl AnomalyKind {
    /// Stable identifier of the anomaly kind. Codes are never reused nor
    /// renamed.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::HeaderType { .. } => "axml.header.type",
            Self::HeaderSizeInvalid { .. } => "axml.header.size_invalid",
            Self::HeaderSize { .. } => "axml.header.header_size",
            Self::TrailingData { .. } => "axml.trailing_data",
            Self::ChunkInvalid { .. } => "axml.chunk.invalid",
            Self::UnknownChunk { .. } => "axml.chunk.unknown",
            Self::RootMissing { .. } => "axml.root.missing",
            Self::StringPoolMissing => "axml.string_pool.missing",
            Self::StringPoolIgnored { .. } => "axml.string_pool.ignored",
            Self::StringPoolInvalid { .. } => "axml.string_pool.invalid",
            Self::StyleOffsetsOverrun { .. } => "axml.string_pool.style_offsets_overrun",
            Self::StyleOffsetsOverrunUnchecked { .. } => {
                "axml.string_pool.style_offsets_overrun_unchecked"
            }
            Self::ResourceMapIgnored { .. } => "axml.resource_map.ignored",
            Self::NodeHeaderSize { .. } => "axml.node.header_size",
            Self::AttributeLayout { .. } => "axml.element.attribute_layout",
            Self::AttributeSizeSmall { .. } => "axml.element.attribute_size_small",
            Self::AttributeOverread { .. } => "axml.element.attribute_overread",
            Self::AttributesTruncated { .. } => "axml.element.attributes_truncated",
            Self::FeatureFlag { .. } => "axml.element.feature_flag",
            Self::ElementUnbalanced { .. } => "axml.element.unbalanced",
            Self::ElementAfterRoot => "axml.element.after_root",
            Self::StringUnreadable { .. } => "axml.string.unreadable",
            Self::StringsTruncated { .. } => "axml.string.decoding_truncated",
            Self::StringUtf16LengthMismatch { .. } => "axml.string.utf16_length_mismatch",
            Self::StringEmbeddedNul { .. } => "axml.string.embedded_nul",
            Self::StringInvalidUtf8 { .. } => "axml.string.invalid_utf8",
            Self::StringLengthExtended { .. } => "axml.string.length_extended",
            Self::StringOddOffset { .. } => "axml.string.odd_offset",
            Self::LongString { .. } => "axml.string.long",
            Self::AttributeNameMismatch { .. } => "axml.attribute.name_mismatch",
            Self::AttributeNamespaceMismatch { .. } => "axml.attribute.namespace_mismatch",
            Self::FrameworkIdMissing { .. } => "axml.attribute.framework_id_missing",
            Self::UnknownFrameworkId { .. } => "axml.attribute.unknown_framework_id",
            Self::AttributeUnsorted { .. } => "axml.attribute.unsorted",
            Self::DuplicateAttribute { .. } => "axml.attribute.duplicate",
            Self::RawValueMismatch { .. } => "axml.attribute.raw_value_mismatch",
        }
    }

    /// The components this kind of anomaly is reported for.
    pub const fn scope(&self) -> Scope {
        match self {
            Self::AttributeNameMismatch { .. }
            | Self::AttributeNamespaceMismatch { .. }
            | Self::FrameworkIdMissing { .. }
            | Self::UnknownFrameworkId { .. }
            | Self::AttributeUnsorted { .. } => Scope::Attribute(Component::AttributesById),
            Self::RawValueMismatch { .. } => Scope::Attribute(Component::AttributesByName),
            Self::DuplicateAttribute { .. } => Scope::BothLookups,
            Self::HeaderType { .. }
            | Self::HeaderSizeInvalid { .. }
            | Self::HeaderSize { .. }
            | Self::TrailingData { .. }
            | Self::ChunkInvalid { .. }
            | Self::UnknownChunk { .. }
            | Self::RootMissing { .. }
            | Self::StringPoolMissing
            | Self::StringPoolIgnored { .. }
            | Self::StringPoolInvalid { .. }
            | Self::StyleOffsetsOverrun { .. }
            | Self::StyleOffsetsOverrunUnchecked { .. }
            | Self::ResourceMapIgnored { .. }
            | Self::NodeHeaderSize { .. }
            | Self::AttributeLayout { .. }
            | Self::AttributeSizeSmall { .. }
            | Self::AttributeOverread { .. }
            | Self::AttributesTruncated { .. }
            | Self::FeatureFlag { .. }
            | Self::ElementUnbalanced { .. }
            | Self::ElementAfterRoot
            | Self::StringUnreadable { .. }
            | Self::StringsTruncated { .. }
            | Self::StringUtf16LengthMismatch { .. }
            | Self::StringEmbeddedNul { .. }
            | Self::StringInvalidUtf8 { .. }
            | Self::StringLengthExtended { .. }
            | Self::StringOddOffset { .. }
            | Self::LongString { .. } => Scope::Document,
        }
    }

    /// Known vulnerabilities that this kind's construction triggers on
    /// devices without their fix, as CVE identifiers. The list depends on the
    /// kind only, and is empty for most kinds.
    pub const fn known_vulnerabilities(&self) -> &'static [&'static str] {
        match self {
            Self::StyleOffsetsOverrun { .. } => &["CVE-2026-0056"],
            Self::StyleOffsetsOverrunUnchecked { .. } => &["CVE-2026-0056", "CVE-2026-55290"],
            Self::AttributeOverread { .. } => &["CVE-2026-0076"],
            _ => &[],
        }
    }

    /// What the anomaly means for an Android device, as seen by `component`
    /// (`None` for the parser that every reader shares). The impacts are
    /// those of the manifest, the only document read so far.
    pub const fn impact_in(&self, component: Option<Component>) -> Impact {
        let _ = component;
        match self {
            Self::HeaderType { .. }
            | Self::HeaderSizeInvalid { .. }
            | Self::ChunkInvalid { .. }
            | Self::RootMissing { .. }
            | Self::StringPoolMissing
            | Self::StringPoolInvalid { .. }
            | Self::StyleOffsetsOverrun { .. }
            | Self::StyleOffsetsOverrunUnchecked { .. }
            | Self::AttributeSizeSmall { .. }
            | Self::AttributeOverread { .. } => Impact::InputRejected,
            Self::StringUnreadable { .. } => Impact::ItemRejected,
            Self::HeaderSize { .. }
            | Self::TrailingData { .. }
            | Self::UnknownChunk { .. }
            | Self::StringPoolIgnored { .. }
            | Self::ResourceMapIgnored { .. }
            | Self::NodeHeaderSize { .. }
            | Self::AttributeLayout { .. }
            | Self::ElementUnbalanced { .. }
            | Self::ElementAfterRoot
            | Self::StringUtf16LengthMismatch { .. }
            | Self::StringEmbeddedNul { .. }
            | Self::StringInvalidUtf8 { .. }
            | Self::StringLengthExtended { .. }
            | Self::StringOddOffset { .. }
            | Self::AttributeNameMismatch { .. }
            | Self::AttributeNamespaceMismatch { .. }
            | Self::FrameworkIdMissing { .. }
            | Self::AttributeUnsorted { .. }
            | Self::DuplicateAttribute { .. }
            | Self::RawValueMismatch { .. } => Impact::Divergence,
            Self::LongString { .. } => Impact::Suspicious,
            Self::AttributesTruncated { .. }
            | Self::StringsTruncated { .. }
            | Self::FeatureFlag { .. }
            | Self::UnknownFrameworkId { .. } => Impact::Informational,
        }
    }
}

fn chunk_problem(problem: ChunkProblem) -> &'static str {
    match problem {
        ChunkProblem::HeaderTooSmall => "header too small",
        ChunkProblem::HeaderLargerThanChunk => "header larger than the chunk",
        ChunkProblem::Unaligned => "size not a multiple of 4",
        ChunkProblem::PastEnd => "extends past the end of the document",
        ChunkProblem::ExtensionTooSmall => "node too small for its structure",
        ChunkProblem::AttributesPastEnd => "attributes extend past the node",
    }
}

fn pool_problem(problem: PoolProblem) -> &'static str {
    match problem {
        PoolProblem::HeaderTooSmall => "header too small",
        PoolProblem::EntriesPastEnd => "string offsets extend past the chunk",
        PoolProblem::StringsStartPastEnd => "string data starts past the chunk",
        PoolProblem::StylesStartPastEnd => "style data starts past the chunk",
        PoolProblem::StylesBeforeStrings => "style data starts before the string data",
        PoolProblem::EmptyStrings => "strings declared without string data",
        PoolProblem::StringsUnterminated => "string data not terminated by zero",
        PoolProblem::StyleOffsetsPastEnd => "style offsets extend past the chunk",
        PoolProblem::StyleOffsetsOverlapStrings => "style offsets overlap the string data",
        PoolProblem::StylesUnterminated => "style data not terminated",
    }
}

fn string_problem(problem: StringProblem) -> &'static str {
    match problem {
        StringProblem::NoPool => "no usable string pool",
        StringProblem::IndexOutOfRange => "index out of range",
        StringProblem::EntryOutOfBounds => "offset cannot be read",
        StringProblem::OffsetOutOfRange => "offset past the string data",
        StringProblem::TooLong => "extends past the string data",
        StringProblem::Unterminated => "not terminated by zero",
    }
}

fn ignored(reason: Ignored) -> &'static str {
    match reason {
        Ignored::Replaced => "replaced by a later one",
        Ignored::AfterFirstNode => "after the first node",
    }
}

impl fmt::Display for AnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderType { chunk_type } => {
                write!(f, "first chunk of type {chunk_type:#06x}, not binary XML")
            }
            Self::HeaderSizeInvalid {
                header_size,
                size,
                len,
            } => write!(
                f,
                "document of {size} bytes with a {header_size}-byte header, in {len} bytes"
            ),
            Self::HeaderSize { header_size } => {
                write!(f, "document header of {header_size} bytes instead of 8")
            }
            Self::TrailingData { offset, len } => {
                write!(f, "{len} bytes after the end of the document at {offset}")
            }
            Self::ChunkInvalid {
                chunk_type,
                problem,
            } => write!(
                f,
                "chunk of type {chunk_type:#06x}: {}",
                chunk_problem(*problem)
            ),
            Self::UnknownChunk { chunk_type, size } => {
                write!(f, "unknown chunk of type {chunk_type:#06x}, {size} bytes")
            }
            Self::RootMissing { stopped_at } => match stopped_at {
                Some(offset) => write!(f, "no node found, scan stopped at {offset}"),
                None => f.write_str("no node found"),
            },
            Self::StringPoolMissing => f.write_str("no string pool before the first node"),
            Self::StringPoolIgnored { reason } => {
                write!(f, "string pool ignored by Android: {}", ignored(*reason))
            }
            Self::StringPoolInvalid { problem } => {
                write!(f, "invalid string pool: {}", pool_problem(*problem))
            }
            Self::StyleOffsetsOverrun { index } => write!(
                f,
                "style offset of string {index} past the string pool, read on Android \
                 before the 2026-06-01 security patch level (CVE-2026-0056)"
            ),
            Self::StyleOffsetsOverrunUnchecked { index } => write!(
                f,
                "style offset of string {index} past the string pool, read on Android \
                 before the 2026-09-01 security patch level (CVE-2026-0056, CVE-2026-55290)"
            ),
            Self::ResourceMapIgnored { reason } => {
                write!(f, "resource map ignored by Android: {}", ignored(*reason))
            }
            Self::NodeHeaderSize { header_size } => {
                write!(f, "node header of {header_size} bytes instead of 16")
            }
            Self::AttributeLayout {
                attribute_start,
                attribute_size,
            } => write!(
                f,
                "attributes of {attribute_size} bytes starting at {attribute_start}"
            ),
            Self::AttributeSizeSmall { attribute_size } => {
                write!(f, "attributes declared as {attribute_size} bytes")
            }
            Self::AttributeOverread { overread } => write!(
                f,
                "attributes read {overread} bytes past the node on Android before the \
                 2026-06-01 security patch level (CVE-2026-0076)"
            ),
            Self::AttributesTruncated { declared, kept } => write!(
                f,
                "{kept} of the {declared} declared attributes kept, the others overlap or \
                 run past the element"
            ),
            Self::StringsTruncated {
                first,
                decoded,
                skipped,
            } => write!(
                f,
                "{skipped} string(s) from {first} left undecoded after {decoded} UTF-16 units"
            ),
            Self::FeatureFlag { negated, .. } => {
                let state = if *negated { "disabled" } else { "enabled" };
                write!(f, "element read only when its feature flag is {state}")
            }
            Self::ElementUnbalanced { problem } => match problem {
                Unbalanced::Mismatch { element } => {
                    write!(f, "end tag does not match element {element}")
                }
                Unbalanced::Unmatched => f.write_str("end tag without a start tag"),
                Unbalanced::Unclosed { open } => {
                    write!(f, "{open} element(s) not closed at the end of the document")
                }
            },
            Self::ElementAfterRoot => f.write_str("element after the end of the root element"),
            Self::StringUnreadable { index, problem } => {
                write!(f, "string {index} unreadable: {}", string_problem(*problem))
            }
            Self::StringUtf16LengthMismatch {
                index,
                declared,
                actual,
            } => write!(
                f,
                "string {index} declares {declared} UTF-16 units and has {actual}"
            ),
            Self::StringEmbeddedNul {
                index,
                read,
                declared,
            } => write!(
                f,
                "string {index} read as {read} of its {declared} bytes, up to a zero byte"
            ),
            Self::StringInvalidUtf8 { index } => write!(f, "string {index} is not valid UTF-8"),
            Self::StringLengthExtended {
                index,
                declared,
                actual,
            } => write!(
                f,
                "string {index} read as {actual} bytes, {declared} declared"
            ),
            Self::StringOddOffset { index, offset } => {
                write!(f, "UTF-16 string {index} at odd offset {offset}")
            }
            Self::LongString { index, len } => {
                write!(f, "string {index} of {len} UTF-16 units")
            }
            Self::AttributeNameMismatch {
                resource_id,
                expected,
            } => write!(
                f,
                "attribute {resource_id:#010x} is android:{expected} under another name"
            ),
            Self::AttributeNamespaceMismatch { resource_id } => write!(
                f,
                "framework attribute {resource_id:#010x} outside the Android namespace"
            ),
            Self::FrameworkIdMissing { resource_id } => write!(
                f,
                "Android attribute name with resource identifier {resource_id:#010x}"
            ),
            Self::UnknownFrameworkId { resource_id } => {
                write!(f, "unknown framework attribute {resource_id:#010x}")
            }
            Self::AttributeUnsorted { resource_id } => write!(
                f,
                "attribute {resource_id:#010x} out of order, missed by the lookup by identifier"
            ),
            Self::DuplicateAttribute { first } => {
                write!(f, "same attribute as attribute {first}")
            }
            Self::RawValueMismatch { missing } => {
                if *missing {
                    f.write_str("string attribute without raw value")
                } else {
                    f.write_str("raw value differs from the typed value")
                }
            }
        }
    }
}

/// An anomaly, attached to the document, to a node, or to an attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Anomaly {
    /// What was found.
    pub kind: AnomalyKind,
    /// Offset of the chunk or node concerned, if any.
    pub offset: Option<u64>,
    /// Index of the element concerned, in document order, if any.
    pub element: Option<usize>,
    /// Index of the attribute concerned, in its element, if any.
    pub attribute: Option<usize>,
    /// The attribute lookup whose reaction [`impact`](Self::impact)
    /// describes, for anomalies about attributes; `None` for the parser that
    /// every reader shares.
    pub component: Option<Component>,
}

impl Anomaly {
    pub(crate) fn document(kind: AnomalyKind) -> Self {
        debug_assert_document(&kind);
        Self {
            kind,
            offset: None,
            element: None,
            attribute: None,
            component: None,
        }
    }

    pub(crate) fn at(offset: u64, kind: AnomalyKind) -> Self {
        debug_assert_document(&kind);
        Self {
            kind,
            offset: Some(offset),
            element: None,
            attribute: None,
            component: None,
        }
    }

    pub(crate) fn element(offset: u64, element: usize, kind: AnomalyKind) -> Self {
        debug_assert_document(&kind);
        Self {
            kind,
            offset: Some(offset),
            element: Some(element),
            attribute: None,
            component: None,
        }
    }

    /// An anomaly about an attribute, for the lookup that the
    /// [scope](AnomalyKind::scope) of its kind names. For a kind reported for
    /// each lookup that reacts, `lookup` names that lookup, and must be one
    /// that the scope allows.
    pub(crate) fn attribute(
        offset: u64,
        element: usize,
        attribute: usize,
        lookup: Option<Component>,
        kind: AnomalyKind,
    ) -> Self {
        let component = match kind.scope() {
            Scope::Attribute(component) => Some(component),
            Scope::BothLookups | Scope::Document => lookup,
        };
        debug_assert!(
            kind.scope().allows(component) && component.is_some(),
            "{} reported for a lookup outside its scope",
            kind.code()
        );
        Self {
            kind,
            offset: Some(offset),
            element: Some(element),
            attribute: Some(attribute),
            component,
        }
    }

    /// Stable identifier of the anomaly kind.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// Known vulnerabilities that the anomaly's construction triggers, as CVE
    /// identifiers: see [`AnomalyKind::known_vulnerabilities`].
    pub const fn known_vulnerabilities(&self) -> &'static [&'static str] {
        self.kind.known_vulnerabilities()
    }

    /// What the anomaly means for an Android device, as seen by
    /// [`component`](Self::component).
    pub const fn impact(&self) -> Impact {
        self.kind.impact_in(self.component)
    }
}

fn debug_assert_document(kind: &AnomalyKind) {
    debug_assert!(
        kind.scope() == Scope::Document,
        "{} reported without the lookup its scope names",
        kind.code()
    );
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] ", self.code())?;
        if let Some(offset) = self.offset {
            write!(f, "at {offset}: ")?;
        }
        if let Some(element) = self.element {
            write!(f, "element {element}")?;
            if let Some(attribute) = self.attribute {
                write!(f, ", attribute {attribute}")?;
            }
            f.write_str(": ")?;
        }
        if let Some(component) = self.component {
            write!(f, "({}) ", component.code())?;
        }
        write!(f, "{}", self.kind)
    }
}
