// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Typed anomalies found while reading a resource table.
//!
//! An anomaly is a construction that Android rejects, that Android reads
//! differently from a naive reader or from common analysis tools, or that is
//! unusual enough to deserve the attention of an analyst. Anomalies never stop
//! the reader on their own: the table is still exposed as Android reads it,
//! and as far as possible beyond the point where Android would give up.

use std::fmt;

pub use droid_anomaly::{Change, Impact, OtherVersion, Relation};

use droid_anomaly::ANDROID_17_QPR2;
pub use droid_strings::{PoolProblem, StringProblem};

/// The component whose reaction an anomaly of a resource table describes.
///
/// Every reader of a resource table goes through the same loader
/// (`LoadedArsc`) and the same lookup (`AssetManager2`): the package
/// installer when it reads the values of the manifest, and the application
/// when it reads its resources. No anomaly of a resource table names a
/// component, and this type has no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Component {}

impl Component {
    /// Stable identifier of the component.
    pub const fn code(self) -> &'static str {
        match self {}
    }
}

/// The components an anomaly kind is reported for. This is the only place
/// where they are decided: the reader derives the component of every anomaly
/// it reports from the [scope](AnomalyKind::scope) of its kind, and the
/// anomaly catalog describes the same scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The table, read by the loader and the lookup that every reader
    /// shares: no component.
    Table,
}

impl Scope {
    /// The components an anomaly of this scope can be reported for. `None`
    /// stands for the loader that every reader shares.
    pub fn components(self) -> Vec<Option<Component>> {
        match self {
            Self::Table => vec![None],
        }
    }

    /// Whether an anomaly of this scope may name `component`.
    pub fn allows(self, component: Option<Component>) -> bool {
        self.components().contains(&component)
    }
}

/// Why Android stops on a chunk, and refuses the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChunkProblem {
    /// The chunk does not start on a 4-byte boundary.
    Unaligned,
    /// Fewer than 8 bytes are left for the header of the first chunk of a
    /// list.
    NoRoomForHeader,
    /// The header size is smaller than 8 bytes.
    HeaderTooSmall,
    /// The header size is larger than the chunk size.
    HeaderLargerThanChunk,
    /// The first chunk of a list extends past the end of its container.
    PastEnd,
    /// The header size or the chunk size is not a multiple of 4.
    SizesUnaligned,
}

/// Where a list of chunks is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Container {
    /// The file itself.
    File,
    /// A table chunk.
    Table,
    /// A package chunk.
    Package,
    /// An overlayable chunk.
    Overlayable,
    /// A flagged chunk.
    Flagged,
}

impl Container {
    /// The name of the container, for messages.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Table => "table",
            Self::Package => "package",
            Self::Overlayable => "overlayable",
            Self::Flagged => "flagged chunk",
        }
    }
}

/// A string pool of a resource table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pool {
    /// The pool of the table, which holds the values of type string.
    Global,
    /// The pool of a package that holds the names of its types.
    Types,
    /// The pool of a package that holds the names of its entries.
    Keys,
}

impl Pool {
    /// The name of the pool, for messages.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Types => "type names",
            Self::Keys => "entry names",
        }
    }
}

/// Why Android does not use a string pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PoolIgnored {
    /// Another string pool came first in the tables of the file: Android
    /// keeps the first one.
    Repeated,
    /// A string pool of a package that is at neither of the offsets the
    /// package declares for its pools.
    Unidentified,
}

/// Why Android refuses a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PackageProblem {
    /// The type identifier offset is larger than 255.
    TypeIdOffsetTooLarge {
        /// The offset, as stored.
        offset: u32,
    },
    /// The table has more package chunks than its header declares.
    MoreThanDeclared {
        /// Number of packages that the header declares.
        declared: u32,
    },
}

/// Why Android refuses a type specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SpecProblem {
    /// The identifier is 0.
    IdZero,
    /// The identifier plus the type identifier offset of the package is
    /// larger than 255.
    IdOutOfRange,
    /// More than 65535 entries.
    TooManyEntries,
    /// The flags of the entries do not fit in the chunk.
    FlagsPastEnd,
}

/// Why Android refuses a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TypeProblem {
    /// The identifier is 0.
    IdZero,
    /// More than 65535 entries.
    TooManyEntries,
    /// The table of entry offsets does not fit between the header and the
    /// start of the entries.
    OffsetsOverlapEntries,
    /// The entries start past the end of the chunk.
    EntriesPastEnd,
    /// The entries do not start on a 4-byte boundary.
    EntriesUnaligned,
    /// No type specification with the same identifier precedes the type in
    /// its package.
    NoSpec,
}

/// Why Android fails on an entry when a lookup selects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryProblem {
    /// The offset of the entry is not a multiple of 4.
    Unaligned,
    /// The entry header does not fit in the chunk.
    PastEnd,
    /// The entry declares a size smaller than its 8-byte header.
    TooSmall,
    /// The entry extends past the end of the chunk.
    TooLarge,
    /// The value of the entry declares a size smaller than 8 bytes.
    ValueTooSmall,
    /// The value of the entry extends past the end of the chunk.
    ValuePastEnd,
    /// The items of a map do not start on a 4-byte boundary.
    MapUnaligned,
    /// The items of a map do not fit in the chunk.
    MapPastEnd,
}

/// Why Android refuses a chunk that lists resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ListProblem {
    /// The entries that the chunk declares do not fit in it.
    TooManyEntries,
    /// A library entry declares a package identifier of 255 or more.
    PackageIdTooLarge,
    /// Two overlayable chunks of a package have the same name.
    DuplicateName,
    /// A finalized resource identifier is repeated among the staged aliases.
    RepeatedFinalized,
    /// A staged resource identifier is repeated among the staged aliases.
    RepeatedStaged,
    /// The flagged chunk names a flag that is not in the flag list of the
    /// table.
    UnknownFlag,
    /// The flag list names flags, but the global string pool is empty.
    EmptyPool,
    /// A name of the flag list cannot be read from the global string pool:
    /// the pool is not UTF-8, or the string is not one Android can read.
    UnreadableName,
}

/// Why newer versions of Android refuse a by-name map of a package, and with
/// it the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ByNameProblem {
    /// The header is smaller than 16 bytes.
    HeaderTooSmall,
    /// The map declares more than 4096 entries.
    TooManyEntries,
    /// The entries that the map declares do not fit in its chunk.
    EntriesPastEnd,
    /// The name of the target package is empty in the pool of entry names.
    EmptyTarget,
    /// The maps of the package name more than 10 target packages.
    TooManyTargets,
    /// The maps of the package hold more than 4096 entries for one target.
    TooManyForTarget,
    /// The name of a resource is empty in the pool of entry names.
    EmptyName,
    /// A compile-time identifier is repeated for one target.
    DuplicateId,
}

/// What a lookup of a resource found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Missing {
    /// No package of the table has the identifier of the resource.
    Package,
    /// The package has no such type.
    Type,
    /// No configuration that the installer can select has an entry for the
    /// resource.
    Entry,
}

/// The kinds of anomaly.
///
/// The impacts are given for an up-to-date Android, and the lookups for the
/// configuration that the package installer uses on that version
/// ([`Version::REFERENCE`](super::Version::REFERENCE)).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnomalyKind {
    /// A chunk fails the checks of Android's chunk iterator: a misaligned
    /// chunk, a header smaller than 8 bytes or larger than its chunk, sizes
    /// that are not multiples of 4, or a first chunk that does not fit in its
    /// container. Android refuses the table. In a flagged chunk the error only
    /// ends the list, and is reported as
    /// [`ChunksTruncated`](Self::ChunksTruncated) instead. The reader stops
    /// the list at that chunk.
    ChunkInvalid {
        /// Where the list is.
        container: Container,
        /// The check that fails.
        problem: ChunkProblem,
    },
    /// A chunk of a list after the first one extends past the end of its
    /// container, or a chunk of a flagged chunk fails the checks of the
    /// chunk iterator. Android stops the list there, keeps the chunks it
    /// already read and ignores the rest without failing; aapt2 and Apktool
    /// fail.
    ChunksTruncated {
        /// Where the list is.
        container: Container,
        /// Number of bytes of the container that Android ignores.
        len: u64,
    },
    /// Fewer than 8 bytes follow the last chunk of a list, too few for a
    /// chunk header. Android ignores them; some tools fail.
    TrailingData {
        /// Where the list is.
        container: Container,
        /// Number of bytes after the last chunk.
        len: u64,
    },
    /// A chunk of a type that Android does not read where it is. Android
    /// skips it; aapt2 fails on one in a flagged chunk, and other tools stop.
    /// A by-name map in a package, which newer versions of Android read, is
    /// reported as [`ByNameMap`](Self::ByNameMap) or
    /// [`ByNameMapInvalid`](Self::ByNameMapInvalid) instead.
    UnknownChunk {
        /// Where the chunk is.
        container: Container,
        /// Type of the chunk.
        chunk_type: u16,
    },
    /// The header of a chunk is smaller than the structure that its type
    /// requires. Android refuses the table.
    HeaderTooSmall {
        /// Type of the chunk.
        chunk_type: u16,
        /// Header size, as declared.
        header_size: u16,
        /// Header size that the type requires.
        required: u16,
    },
    /// The file has no table chunk. Android loads an empty table, and every
    /// lookup of a resource of the application fails.
    TableMissing,
    /// A second table chunk. Android loads its packages too, and keeps the
    /// global string pool of the first table that has one; aapt2 ignores it.
    TableRepeated,
    /// The table declares more packages than it holds. Android accepts it,
    /// but reserves memory for every declared package, up to 2^32; no build
    /// tool writes a wrong count.
    PackageCount {
        /// Number of packages that the header declares.
        declared: u32,
        /// Number of package chunks in the table.
        found: u32,
    },
    /// Types qualify more than [`MAX_VERSIONS`](super::MAX_VERSIONS)
    /// distinct versions of Android up to the reference. The package
    /// installer selects among them by the version of the device, so that a
    /// value read from the manifest can change at each of these versions;
    /// DROID resolves the references of the manifest for every version where
    /// the selection can change, and leaves them unresolved past this number.
    /// No build tool writes so many: the most in the tables of 102
    /// applications of F-Droid is 13.
    ManyVersions {
        /// Number of distinct versions, up to the reference.
        versions: u64,
    },
    /// No table has a global string pool. Android accepts it, but every
    /// value of type string fails to read; no build tool writes such a
    /// table.
    StringPoolMissing,
    /// A string pool that Android does not use. aapt2 and Apktool take the
    /// pools of a package in order, rather than at the offsets the package
    /// declares, and see other names.
    StringPoolIgnored {
        /// Why Android does not use it.
        reason: PoolIgnored,
    },
    /// A package has no pool of type names or no pool of entry names at the
    /// offset it declares. Android accepts it, since it only needs the names
    /// to look resources up by name; aapt2 fails.
    PackagePoolMissing {
        /// The pool that is missing.
        pool: Pool,
    },
    /// A string pool that Android uses fails its checks, and Android refuses
    /// the table. The reader still reads the strings that can be located.
    StringPoolInvalid {
        /// The pool.
        pool: Pool,
        /// The check that fails.
        problem: PoolProblem,
    },
    /// The table of style offsets of the global string pool extends past the
    /// end of its chunk, in a pool that Android accepted before the
    /// 2026-06-01 security patch level and that the check of that patch
    /// level rejects. On such a device, reading the string at `index` as the
    /// framework reads the strings of resources (`StringBlock.getSequence`,
    /// used by `TypedArray.getString`, `getNonConfigurationString` and
    /// `Resources.getText`), which also reads its style, reads its style
    /// offset past the end of the chunk. Reported with
    /// [`StringPoolInvalid`](Self::StringPoolInvalid); the impact is
    /// [`Impact::InputRejected`].
    ///
    /// The kind is linked to its vulnerabilities even when another part of the
    /// table would make Android refuse it, and whether a value of the table
    /// references the string at `index` is not checked: the construction is
    /// the string pool itself, as the fix describes it. The link cannot point
    /// at a harmless construction: a table of style offsets that runs past the
    /// end of its chunk exists in no legitimate file, since no build tool
    /// writes one. The pools of type and entry names are never read with
    /// their styles, and are not linked.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-0056: Android 14 to 16 QPR2 in the bulletin, fixed by the
    ///   2026-06-01 security patch level.
    StyleOffsetsOverrun {
        /// The first string whose style offset lies past the end of the chunk.
        index: u32,
    },
    /// The table of style offsets of the global string pool extends past the
    /// end of its chunk, in a pool that the check of the 2026-06-01 security
    /// patch level still accepts, because the string data starts before the
    /// table: only the check of the 2026-09-01 security patch level rejects
    /// it. Reading the string at `index` with its style, as the framework
    /// reads the strings of resources, reads its style offset past the end of
    /// the chunk on devices without that patch level. Reported with
    /// [`StringPoolInvalid`](Self::StringPoolInvalid); the impact is
    /// [`Impact::InputRejected`].
    ///
    /// The case that the fix of CVE-2026-55290 describes, a pool without
    /// strings, cannot be reached, since no string can be read from such a
    /// pool, and is not reported.
    ///
    /// The kind is linked to its vulnerabilities even when another part of the
    /// table would make Android refuse it, and whether a value of the table
    /// references the string at `index` is not checked: the construction is
    /// the string pool itself, as the fix describes it. The link cannot point
    /// at a harmless construction: a table of style offsets that runs past the
    /// end of its chunk exists in no legitimate file, since no build tool
    /// writes one.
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
    /// The strings that values use need, together, more UTF-16 units than
    /// the string data of the global pool holds characters: they share bytes,
    /// each read from its own offset. Android reads each of them; no build
    /// tool writes strings that overlap, and such strings make a reader
    /// decode more text than the file holds. The reader decodes strings up to
    /// the characters of the string data, and no further.
    StringsOverlap {
        /// Index of the first string left undecoded.
        first: u32,
        /// Characters of the string data of the pool.
        chars: u64,
    },
    /// The flag list of the table, or a flagged chunk, fails Android's
    /// checks. On the builds of Android that read flagged resources, Android
    /// refuses the table; the others ignore both chunks.
    FlagsInvalid {
        /// The check that fails.
        problem: ListProblem,
    },
    /// A package that Android refuses, and with it the table.
    PackageInvalid {
        /// The check that fails.
        problem: PackageProblem,
    },
    /// A package whose identifier, stored on 32 bits, is larger than 255,
    /// when resource identifiers hold it on 8 bits. Android refuses the
    /// package, and with it the table; Android without the fix used the
    /// identifier as an index of a table of 256 packages and wrote out of
    /// its bounds. The reader goes on with the low byte of the identifier.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-0100: Android 14 to 16 QPR2 in the bulletin, fixed by the
    ///   2026-06-01 security patch level.
    PackageIdTooLarge {
        /// The identifier, as stored.
        id: u32,
    },
    /// A package with identifier 0, the mark of a shared library: Android
    /// gives it an identifier when it loads it.
    DynamicPackage,
    /// A shared library of the table to which Android gives, when the package
    /// installer loads the table after the framework, the identifier of a
    /// package of the table, or that of applications (0x7f). Android gives
    /// shared libraries the identifiers from 0x02 in the order of the table,
    /// without checking those that are taken: the library then joins the
    /// group of that package, and a lookup of one of its resources can find
    /// a value of the library, or of the package where the library would be
    /// looked up. A reader that keeps packages apart, and newer versions of
    /// Android, which skip the identifiers that are taken, see other values.
    /// No build tool writes such a table.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): gives the
    ///   library an identifier that no package takes, impact informational.
    DynamicIdTaken {
        /// The identifier given to the library.
        id: u8,
    },
    /// The table has more shared libraries than newer versions of Android
    /// have identifiers left for them, once the framework (0x01), applications
    /// (0x7f) and the packages of the table have theirs. Newer versions fail
    /// to set the assets of the package installer, which then cannot read the
    /// application; the reference gives them identifiers anyway, taken ones
    /// ([`DynamicIdTaken`](Self::DynamicIdTaken)) or, past 255,
    /// out of bounds ([`DynamicIdOverflow`](Self::DynamicIdOverflow)).
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): refuses the
    ///   assets, impact input_rejected.
    DynamicIdsExhausted {
        /// Number of shared libraries in the table.
        packages: u32,
        /// Identifiers that newer versions have left for them.
        free: u32,
    },
    /// The table has 255 shared libraries or more. Android gives the 255th
    /// the identifier 256, and uses it as an index of its table of 256
    /// packages: it reads, and may write, past its end, in the process that
    /// loads the table, the package installer among them. Newer versions
    /// refuse the assets. The reader gives these libraries no identifier.
    ///
    /// The kind is linked to its vulnerability even when another part of the
    /// table would make Android refuse it: the construction is the number of
    /// shared libraries, as the fix describes it ("heap OOB read/write on an
    /// out-of-bounds package ID"). The release bulletin links no fix; the
    /// link rests on the fix of the development branch of Android 17 QPR2
    /// that carries its bug number.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-58940: Android 17 in the release bulletin of Android 17
    ///   QPR2, fixed by that release.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): refuses the
    ///   assets, impact input_rejected.
    DynamicIdOverflow {
        /// Number of shared libraries in the table.
        packages: u32,
    },
    /// A by-name map in a package (chunk 0x0209). The reference skips it, like
    /// any chunk it does not know. Newer versions of Android read it, when
    /// their flag `generate_external_resource_idmaps` is on, to map the
    /// resources that the package references in other packages to names.
    /// The map passes their checks.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, format): read
    ///   when its flag is on, impact informational.
    ByNameMap,
    /// A by-name map in a package (chunk 0x0209) that newer versions of
    /// Android refuse, with the package and the table, when their flag
    /// `generate_external_resource_idmaps` is on. The reference skips it.
    /// Newer versions stop loading the package at the first map they refuse:
    /// the maps that follow it in the package are not reported. Names that
    /// Android finds empty only after converting them to UTF-8 are not
    /// recognized, only empty strings; names of target packages longer than
    /// 1024 characters are told apart by their offset in the pool.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): refuses the
    ///   table when its flag is on, impact input_rejected.
    ByNameMapInvalid {
        /// The check that fails.
        problem: ByNameProblem,
    },
    /// A package with identifier 1, that of the framework. Android loads it
    /// in the same group as the framework, after it: one of its values
    /// replaces a value of the framework wherever its configuration is a
    /// better match. No build tool writes it for an application.
    FrameworkPackageId,
    /// Two packages of the file have the same identifier. Android looks a
    /// resource up in both, in order, and takes a value of the second only
    /// for a better configuration; aapt2 merges packages by name.
    DuplicatePackageId {
        /// The identifier.
        id: u8,
    },
    /// A type specification that Android refuses, and with it the table.
    TypeSpecInvalid {
        /// Identifier of the type, as stored.
        id: u8,
        /// The check that fails.
        problem: SpecProblem,
    },
    /// A second type specification with the same identifier in a package.
    /// Android ignores it, flags included, and adds the types that follow to
    /// the first one.
    TypeSpecRepeated {
        /// Identifier of the type.
        id: u8,
    },
    /// A type specification whose header is not 16 bytes long. Android reads
    /// the flags of its entries 16 bytes after its start, whatever its header
    /// size; aapt2 reads them after the header, and sees other flags.
    TypeSpecFlagsOffset {
        /// Header size, as declared.
        header_size: u16,
    },
    /// A type specification with more than [`MANY_TYPES`](super::MANY_TYPES)
    /// types. Every lookup of one of its resources considers each of them:
    /// Android when it filters the types for a configuration, and every
    /// reader that looks a resource up. No build tool writes so many: the
    /// most in the tables of 102 applications of F-Droid is 199.
    TypeSpecManyTypes {
        /// Identifier of the type, as stored.
        id: u8,
        /// Number of types.
        types: u64,
    },
    /// A type that Android refuses, and with it the table.
    TypeInvalid {
        /// Identifier of the type, as stored.
        id: u8,
        /// The check that fails.
        problem: TypeProblem,
    },
    /// The configuration of a type declares a size larger than the header of
    /// the type has room for. Android copies the configuration anyway, up to
    /// 64 bytes, from the bytes that follow the header: the table of entry
    /// offsets, or the chunk that follows, or past the end of the file. No
    /// build tool writes such a type.
    ConfigSize {
        /// Size of the configuration, as declared.
        declared: u32,
        /// Bytes of the header that the configuration has room for.
        room: u64,
        /// Whether the copy reads past the end of the file.
        past_end: bool,
    },
    /// A type whose flags say both sparse and 16-bit offsets. Android checks
    /// the table of offsets as 2 bytes per entry, but reads it as sparse
    /// entries of 4 bytes, past the space it checked; aapt2 does the same.
    /// No build tool writes such a type. Newer versions of Android refuse it.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): rejects the
    ///   type, and the table, impact input_rejected.
    SparseOffset16,
    /// The entries of a sparse type are not sorted by index. Android looks
    /// them up by binary search, and misses some of the entries that the type
    /// holds; a reader that walks the entries sees them.
    SparseUnsorted {
        /// Position, in the table of the type, of the first entry out of
        /// order.
        position: u32,
    },
    /// A type with more entries than its type specification. Android serves
    /// the extra entries, with no flags; no build tool writes it.
    EntriesPastSpec {
        /// Number of entries of the type.
        entry_count: u32,
        /// Number of entries of the type specification.
        spec_count: u32,
    },
    /// Two types of a type specification have the same configuration.
    /// Android takes, for each entry, the first that has it; a reader that
    /// merges them, as aapt2 does, may keep the second.
    DuplicateConfig {
        /// Offset of the first type with that configuration.
        first: u64,
    },
    /// A type in a flagged chunk. On the builds of Android that read flagged
    /// resources, it is used when its flag says so, and is then preferred to
    /// a type with the same configuration; other builds ignore it. The value
    /// of its resources depends on the device. The name of the flag is the
    /// string at `flag` in the global string pool, which
    /// [`ResourceTable::string`](super::ResourceTable::string) gives.
    FlaggedType {
        /// Index of the name of the flag in the global string pool.
        flag: u32,
        /// Whether the flag is negated.
        negated: bool,
    },
    /// Entries of a type that Android fails on when a lookup selects them:
    /// the lookup of the resource then fails for the configurations that
    /// select this type, without falling back on another configuration.
    /// Reported once for each type, with the first such entry.
    EntryInvalid {
        /// Index of the first such entry.
        first: u32,
        /// Number of such entries in the type.
        count: u32,
        /// The check that the first fails.
        problem: EntryProblem,
    },
    /// The configuration that the package installer selects for a resource
    /// has an invalid entry, while another configuration it can select has a
    /// valid one. Android checks only the entry of the best configuration and
    /// fails, without falling back: the resource does not exist for the
    /// installer, while a reader that skips invalid entries finds a value.
    EntryMasksFallback {
        /// The resource.
        resource: u32,
    },
    /// An entry of 16 bytes or more without the complex flag. Android checks
    /// it as a map, but reads it as a value, at the end of the entry, which it
    /// never checks; aapt2 reads it the same way. No build tool writes it.
    /// The value is a valid one, which newer versions of Android, that check
    /// such an entry as a value, read the same way. When the value lies past
    /// the end of the chunk, [`EntryValueOverread`](Self::EntryValueOverread)
    /// is reported instead, and when its size is not valid,
    /// [`EntryValueSizeUnchecked`](Self::EntryValueSizeUnchecked).
    EntryValueUnchecked {
        /// The resource.
        resource: u32,
    },
    /// An entry of 16 bytes or more without the complex flag, whose value,
    /// which Android reads at the end of the entry without checking it, lies
    /// past the end of its chunk: Android reads it out of bounds, from the
    /// chunks that follow or past the end of the file. The release bulletin
    /// that publishes the vulnerability links no fix; the link rests on the
    /// fix of the development branch of Android 17 QPR2 that carries its bug
    /// number, which makes Android check such an entry as a value.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-58980: Android 17 in the release bulletin of Android 17
    ///   QPR2, fixed by that release.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): rejects the
    ///   entry, impact item_rejected.
    EntryValueOverread {
        /// The resource.
        resource: u32,
    },
    /// A compact entry with the complex flag. Android reads it as a value,
    /// since a compact entry is never a map; newer versions of Android refuse
    /// it, and readers that check the complex flag first read a map.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): rejects the
    ///   entry, impact item_rejected.
    CompactComplex {
        /// The resource.
        resource: u32,
    },
    /// An entry of 16 bytes or more without the complex flag, whose value
    /// lies in the chunk but declares a size smaller than 8 bytes, or one that
    /// runs past the end of the chunk. Android checks the entry as a map and
    /// reads the value without checking it; newer versions of Android check
    /// the entry as a value, and refuse it. No build tool writes it.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): rejects the
    ///   entry, impact item_rejected.
    EntryValueSizeUnchecked {
        /// The resource.
        resource: u32,
    },
    /// An entry of 16 bytes or more without the complex flag, that Android
    /// refuses because it checks it as a map, whose items do not start on 4
    /// bytes or do not fit in the chunk, while it holds a valid value at its
    /// end. Newer versions of Android check such an entry as a value, and read
    /// that value. Reported with [`EntryInvalid`](Self::EntryInvalid). No
    /// build tool writes it.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): reads the
    ///   value, impact suspicious.
    EntryValueCheckedAsMap {
        /// The resource.
        resource: u32,
    },
    /// An entry with the complex flag, not compact, smaller than 16 bytes:
    /// too small for the header of a map. Android reads it as a value, at the
    /// end of the entry; readers that check the complex flag first read a map,
    /// and newer versions of Android refuse it. No build tool writes it.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, fix): rejects the
    ///   entry, impact item_rejected.
    EntryComplexTooSmall {
        /// The resource.
        resource: u32,
    },
    /// A map whose items carry feature flags (flag 0x20 of the entry), as the
    /// aapt2 of Android 17 QPR2 writes them: items of 14 bytes, a flag after
    /// each item. The reference does not know the flag and reads items of 12
    /// bytes, which see other keys and values than those written, within the
    /// chunk; newer versions read the items, and leave out those whose flag
    /// is off. Only the application reads maps, at run time, for its styles
    /// and arrays: the package installer does not.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, format): reads
    ///   items of 14 bytes, filtered by their flags, impact informational.
    FlaggedMapItems {
        /// The resource.
        resource: u32,
    },
    /// A map whose items carry feature flags (flag 0x20 of the entry), and
    /// whose count of items, at 14 bytes each, runs past the end of its
    /// chunk: a structural malformation. The reference, which does not know
    /// the flag, reads items of 12 bytes. No build tool writes such a map.
    ///
    /// The kind stays suspicious, although the flag is a format that only
    /// newer versions of Android understand: that exemption covers sound
    /// files written by the official build tools, and a map whose items run
    /// past its chunk is never sound.
    ///
    /// # Other platform versions
    ///
    /// - android-17.0.0_r2 (android17-qpr2-release, newer, format): knows the
    ///   flag, impact suspicious.
    FlaggedMapItemsOverrun {
        /// The resource.
        resource: u32,
    },
    /// A map whose chain of parents comes back to one of its maps. Android
    /// detects the cycle and reads the map that closes it without its
    /// parent; no build tool writes such a chain.
    ParentCycle {
        /// The resource whose chain was followed.
        resource: u32,
    },
    /// A map whose parent is a resource of the table that does not exist for
    /// the package installer's configuration. Android fails to read the map.
    ParentMissing {
        /// The resource whose chain was followed.
        resource: u32,
        /// The missing parent.
        parent: u32,
    },
    /// A chain of parents longer than [`MAX_PARENT_DEPTH`](super::MAX_PARENT_DEPTH)
    /// maps. Android reads it by recursion, without a limit, and merges every
    /// level in memory; the reader stops at that depth, so that the rest of
    /// the chain is not checked.
    ParentChainLong {
        /// The resource whose chain was followed.
        resource: u32,
    },
    /// A chain of references that comes back to one of its resources.
    /// Android follows it for 21 lookups and stops on a reference, which the
    /// package installer then reads as an unresolved reference; no build
    /// tool writes such a chain.
    ReferenceCycle {
        /// The resource whose chain was followed.
        resource: u32,
    },
    /// A chain of references longer than the 21 lookups that Android
    /// follows: Android stops on a reference, while a reader that follows the
    /// chain to its end sees a value.
    ReferenceChainLong {
        /// The resource whose chain was followed.
        resource: u32,
    },
    /// A reference to a resource of a package of the table that does not
    /// exist for the package installer's configuration. Android fails to
    /// resolve it.
    ReferenceMissing {
        /// The resource that holds the reference.
        resource: u32,
        /// The resource that does not exist.
        target: u32,
        /// What is missing.
        missing: Missing,
    },
    /// A chunk that lists libraries, overlayable resources or staged aliases
    /// fails Android's checks, and Android refuses the table.
    ListInvalid {
        /// Type of the chunk.
        chunk_type: u16,
        /// The check that fails.
        problem: ListProblem,
    },
    /// Staged aliases in a package other than the framework. Android ignores
    /// them.
    StagedAliasIgnored,
    /// Staged aliases of the framework whose number, as declared, does not
    /// fit in their chunk. Android refuses the package, and with it the
    /// table; Android without the fix read the aliases past the chunk.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2021-39664: Android 12 in the bulletin, fixed by the 2022-02-01
    ///   security patch level.
    StagedAliasOverrun {
        /// Number of aliases, as declared.
        declared: u32,
        /// Number of aliases that the chunk holds.
        room: u64,
    },
    /// A string of the global pool that a value uses and that Android cannot
    /// read. Reading the value fails.
    StringUnreadable {
        /// Index of the string in the pool.
        index: u32,
        /// Why it cannot be read.
        problem: StringProblem,
    },
    /// A UTF-8 string whose declared length in UTF-16 units differs from the
    /// length of its text. Android ignores the declared length; readers that
    /// trust it read another string.
    StringUtf16LengthMismatch {
        /// Index of the string.
        index: u32,
        /// Length in UTF-16 units, as declared (15 bits).
        declared: u32,
        /// Length of the text in UTF-16 units.
        actual: u64,
    },
    /// A UTF-8 string with a zero byte before its end. The framework stops at
    /// it; readers that use the declared length read further.
    StringEmbeddedNul {
        /// Index of the string.
        index: u32,
        /// Bytes that the framework reads.
        read: u64,
        /// Bytes of the string.
        declared: u64,
    },
    /// A UTF-8 string that is neither valid UTF-8 nor valid modified UTF-8,
    /// where a supplementary character may be a high surrogate then a low
    /// surrogate of three bytes each. Android decodes every sequence from the
    /// leading bits of its first byte, without checking the rest (ART's
    /// `NewStringUTF` for the package installer and the framework, libutils'
    /// `utf8_to_utf16` for native readers): a surrogate of three bytes
    /// becomes one UTF-16 unit, so that a pair is the supplementary
    /// character, and a surrogate outside a pair is kept alone in the string,
    /// which libutils' `utf16_to_utf8` then drops. Strict decoders fail or
    /// replace characters, and Android's own readers disagree on a lone
    /// surrogate.
    StringInvalidUtf8 {
        /// Index of the string.
        index: u32,
    },
    /// A UTF-8 string whose terminator Android finds only past its declared
    /// length, at the declared length plus a multiple of 0x8000: Android
    /// reads it with that length, readers that trust the declared length do
    /// not.
    StringLengthExtended {
        /// Index of the string.
        index: u32,
        /// Length in bytes, as declared.
        declared: u64,
        /// Length in bytes, as Android reads it.
        actual: u64,
    },
    /// A UTF-16 string at an odd offset, which Android rounds down.
    StringOddOffset {
        /// Index of the string.
        index: u32,
        /// The offset, as stored.
        offset: u32,
    },
    /// A string of the global pool that a value uses and that is at least
    /// [`LONG_STRING_LEN`](super::LONG_STRING_LEN) UTF-16 units long.
    /// Android reads it; such lengths serve to exhaust the memory of tools.
    LongString {
        /// Index of the string.
        index: u32,
        /// Length in UTF-16 units.
        len: u64,
    },
}

impl AnomalyKind {
    /// Stable identifier of the kind, such as `arsc.type.sparse_unsorted`.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ChunkInvalid { .. } => "arsc.chunk.invalid",
            Self::ChunksTruncated { .. } => "arsc.chunk.truncated",
            Self::TrailingData { .. } => "arsc.chunk.trailing_data",
            Self::UnknownChunk { .. } => "arsc.chunk.unknown",
            Self::HeaderTooSmall { .. } => "arsc.chunk.header_too_small",
            Self::TableMissing => "arsc.table.missing",
            Self::TableRepeated => "arsc.table.repeated",
            Self::PackageCount { .. } => "arsc.table.package_count",
            Self::ManyVersions { .. } => "arsc.table.many_versions",
            Self::StringPoolMissing => "arsc.string_pool.missing",
            Self::StringPoolIgnored { .. } => "arsc.string_pool.ignored",
            Self::PackagePoolMissing { .. } => "arsc.string_pool.package_missing",
            Self::StringPoolInvalid { .. } => "arsc.string_pool.invalid",
            Self::StyleOffsetsOverrun { .. } => "arsc.string_pool.style_offsets_overrun",
            Self::StyleOffsetsOverrunUnchecked { .. } => {
                "arsc.string_pool.style_offsets_overrun_unchecked"
            }
            Self::StringsOverlap { .. } => "arsc.string_pool.strings_overlap",
            Self::FlagsInvalid { .. } => "arsc.flags.invalid",
            Self::PackageInvalid { .. } => "arsc.package.invalid",
            Self::PackageIdTooLarge { .. } => "arsc.package.id_too_large",
            Self::DynamicPackage => "arsc.package.dynamic",
            Self::DynamicIdTaken { .. } => "arsc.package.dynamic_id_taken",
            Self::DynamicIdsExhausted { .. } => "arsc.package.dynamic_ids_exhausted",
            Self::DynamicIdOverflow { .. } => "arsc.package.dynamic_id_overflow",
            Self::ByNameMap => "arsc.package.by_name_map",
            Self::ByNameMapInvalid { .. } => "arsc.package.by_name_map_invalid",
            Self::FrameworkPackageId => "arsc.package.framework_id",
            Self::DuplicatePackageId { .. } => "arsc.package.duplicate_id",
            Self::TypeSpecInvalid { .. } => "arsc.type_spec.invalid",
            Self::TypeSpecRepeated { .. } => "arsc.type_spec.repeated",
            Self::TypeSpecFlagsOffset { .. } => "arsc.type_spec.flags_offset",
            Self::TypeSpecManyTypes { .. } => "arsc.type_spec.many_types",
            Self::TypeInvalid { .. } => "arsc.type.invalid",
            Self::ConfigSize { .. } => "arsc.type.config_size",
            Self::SparseOffset16 => "arsc.type.sparse_offset16",
            Self::SparseUnsorted { .. } => "arsc.type.sparse_unsorted",
            Self::EntriesPastSpec { .. } => "arsc.type.entries_past_spec",
            Self::DuplicateConfig { .. } => "arsc.type.duplicate_config",
            Self::FlaggedType { .. } => "arsc.type.flagged",
            Self::EntryInvalid { .. } => "arsc.entry.invalid",
            Self::EntryMasksFallback { .. } => "arsc.entry.masks_fallback",
            Self::EntryValueUnchecked { .. } => "arsc.entry.value_unchecked",
            Self::EntryValueOverread { .. } => "arsc.entry.value_overread",
            Self::CompactComplex { .. } => "arsc.entry.compact_complex",
            Self::EntryValueSizeUnchecked { .. } => "arsc.entry.value_size_unchecked",
            Self::EntryValueCheckedAsMap { .. } => "arsc.entry.value_checked_as_map",
            Self::EntryComplexTooSmall { .. } => "arsc.entry.complex_too_small",
            Self::FlaggedMapItems { .. } => "arsc.map.flagged_items",
            Self::FlaggedMapItemsOverrun { .. } => "arsc.map.flagged_items_overrun",
            Self::ParentCycle { .. } => "arsc.map.parent_cycle",
            Self::ParentMissing { .. } => "arsc.map.parent_missing",
            Self::ParentChainLong { .. } => "arsc.map.parent_chain_long",
            Self::ReferenceCycle { .. } => "arsc.reference.cycle",
            Self::ReferenceChainLong { .. } => "arsc.reference.chain_long",
            Self::ReferenceMissing { .. } => "arsc.reference.missing",
            Self::ListInvalid { .. } => "arsc.list.invalid",
            Self::StagedAliasIgnored => "arsc.list.staged_alias_ignored",
            Self::StagedAliasOverrun { .. } => "arsc.list.staged_alias_overrun",
            Self::StringUnreadable { .. } => "arsc.string.unreadable",
            Self::StringUtf16LengthMismatch { .. } => "arsc.string.utf16_length_mismatch",
            Self::StringEmbeddedNul { .. } => "arsc.string.embedded_nul",
            Self::StringInvalidUtf8 { .. } => "arsc.string.invalid_utf8",
            Self::StringLengthExtended { .. } => "arsc.string.length_extended",
            Self::StringOddOffset { .. } => "arsc.string.odd_offset",
            Self::LongString { .. } => "arsc.string.long",
        }
    }

    /// The components this kind is reported for.
    pub const fn scope(&self) -> Scope {
        match self {
            Self::ChunkInvalid { .. }
            | Self::ChunksTruncated { .. }
            | Self::TrailingData { .. }
            | Self::UnknownChunk { .. }
            | Self::HeaderTooSmall { .. }
            | Self::TableMissing
            | Self::TableRepeated
            | Self::PackageCount { .. }
            | Self::PackageIdTooLarge { .. }
            | Self::StagedAliasOverrun { .. }
            | Self::StringPoolMissing
            | Self::StringPoolIgnored { .. }
            | Self::PackagePoolMissing { .. }
            | Self::StringPoolInvalid { .. }
            | Self::StyleOffsetsOverrun { .. }
            | Self::StyleOffsetsOverrunUnchecked { .. }
            | Self::FlagsInvalid { .. }
            | Self::PackageInvalid { .. }
            | Self::DynamicPackage
            | Self::DynamicIdTaken { .. }
            | Self::DynamicIdsExhausted { .. }
            | Self::DynamicIdOverflow { .. }
            | Self::ByNameMap
            | Self::ByNameMapInvalid { .. }
            | Self::EntryValueSizeUnchecked { .. }
            | Self::EntryValueCheckedAsMap { .. }
            | Self::EntryComplexTooSmall { .. }
            | Self::FlaggedMapItems { .. }
            | Self::FlaggedMapItemsOverrun { .. }
            | Self::FrameworkPackageId
            | Self::DuplicatePackageId { .. }
            | Self::TypeSpecInvalid { .. }
            | Self::TypeSpecRepeated { .. }
            | Self::TypeSpecFlagsOffset { .. }
            | Self::TypeInvalid { .. }
            | Self::ConfigSize { .. }
            | Self::SparseOffset16
            | Self::SparseUnsorted { .. }
            | Self::EntriesPastSpec { .. }
            | Self::DuplicateConfig { .. }
            | Self::FlaggedType { .. }
            | Self::EntryInvalid { .. }
            | Self::EntryMasksFallback { .. }
            | Self::EntryValueUnchecked { .. }
            | Self::EntryValueOverread { .. }
            | Self::CompactComplex { .. }
            | Self::ParentCycle { .. }
            | Self::ParentMissing { .. }
            | Self::ParentChainLong { .. }
            | Self::ReferenceCycle { .. }
            | Self::ReferenceChainLong { .. }
            | Self::ReferenceMissing { .. }
            | Self::ListInvalid { .. }
            | Self::StagedAliasIgnored
            | Self::StringUnreadable { .. }
            | Self::StringUtf16LengthMismatch { .. }
            | Self::StringEmbeddedNul { .. }
            | Self::StringInvalidUtf8 { .. }
            | Self::StringLengthExtended { .. }
            | Self::StringOddOffset { .. }
            | Self::ManyVersions { .. }
            | Self::TypeSpecManyTypes { .. }
            | Self::StringsOverlap { .. }
            | Self::LongString { .. } => Scope::Table,
        }
    }

    /// Known vulnerabilities that this kind's construction triggers on
    /// devices without their fix, as CVE identifiers. The list depends on the
    /// kind only, and is empty for most kinds.
    pub const fn known_vulnerabilities(&self) -> &'static [&'static str] {
        match self {
            Self::StyleOffsetsOverrun { .. } => &["CVE-2026-0056"],
            Self::StyleOffsetsOverrunUnchecked { .. } => &["CVE-2026-0056", "CVE-2026-55290"],
            Self::PackageIdTooLarge { .. } => &["CVE-2026-0100"],
            Self::EntryValueOverread { .. } => &["CVE-2026-58980"],
            Self::DynamicIdOverflow { .. } => &["CVE-2026-58940"],
            Self::StagedAliasOverrun { .. } => &["CVE-2021-39664"],
            _ => &[],
        }
    }

    /// How published versions of Android other than the reference treat this
    /// kind's construction, when they treat it otherwise. The list depends on
    /// the kind only, and is empty for most kinds.
    pub const fn other_versions(&self) -> &'static [OtherVersion] {
        const fn qpr2(change: Change, impact: Impact) -> OtherVersion {
            OtherVersion {
                version: ANDROID_17_QPR2,
                relation: Relation::Newer,
                change,
                impact,
            }
        }
        const REJECTS_TABLE: &[OtherVersion] = &[qpr2(Change::Fix, Impact::InputRejected)];
        const REJECTS_ENTRY: &[OtherVersion] = &[qpr2(Change::Fix, Impact::ItemRejected)];
        const READS_VALUE: &[OtherVersion] = &[qpr2(Change::Fix, Impact::Suspicious)];
        const GIVES_FREE_ID: &[OtherVersion] = &[qpr2(Change::Fix, Impact::Informational)];
        const UNDERSTANDS: &[OtherVersion] = &[qpr2(Change::Format, Impact::Informational)];
        const MALFORMED: &[OtherVersion] = &[qpr2(Change::Format, Impact::Suspicious)];
        match self {
            Self::SparseOffset16
            | Self::DynamicIdsExhausted { .. }
            | Self::DynamicIdOverflow { .. }
            | Self::ByNameMapInvalid { .. } => REJECTS_TABLE,
            Self::EntryValueOverread { .. }
            | Self::CompactComplex { .. }
            | Self::EntryValueSizeUnchecked { .. }
            | Self::EntryComplexTooSmall { .. } => REJECTS_ENTRY,
            Self::EntryValueCheckedAsMap { .. } => READS_VALUE,
            Self::DynamicIdTaken { .. } => GIVES_FREE_ID,
            Self::ByNameMap | Self::FlaggedMapItems { .. } => UNDERSTANDS,
            Self::FlaggedMapItemsOverrun { .. } => MALFORMED,
            _ => &[],
        }
    }

    /// What the anomaly means for an Android device, as seen by `component`
    /// (`None` for the loader that every reader shares).
    pub const fn impact_in(&self, component: Option<Component>) -> Impact {
        let _ = component;
        match self {
            Self::ChunkInvalid { .. }
            | Self::HeaderTooSmall { .. }
            | Self::StringPoolInvalid { .. }
            | Self::StyleOffsetsOverrun { .. }
            | Self::StyleOffsetsOverrunUnchecked { .. }
            | Self::FlagsInvalid { .. }
            | Self::PackageInvalid { .. }
            | Self::PackageIdTooLarge { .. }
            | Self::StagedAliasOverrun { .. }
            | Self::TypeSpecInvalid { .. }
            | Self::TypeInvalid { .. }
            | Self::ListInvalid { .. } => Impact::InputRejected,
            Self::TableMissing
            | Self::EntryInvalid { .. }
            | Self::EntryValueCheckedAsMap { .. }
            | Self::ParentMissing { .. }
            | Self::ReferenceMissing { .. }
            | Self::StringUnreadable { .. } => Impact::ItemRejected,
            Self::ChunksTruncated { .. }
            | Self::TrailingData { .. }
            | Self::UnknownChunk { .. }
            | Self::TableRepeated
            | Self::StringPoolIgnored { .. }
            | Self::PackagePoolMissing { .. }
            | Self::DuplicatePackageId { .. }
            | Self::TypeSpecRepeated { .. }
            | Self::TypeSpecFlagsOffset { .. }
            | Self::SparseUnsorted { .. }
            | Self::EntriesPastSpec { .. }
            | Self::DuplicateConfig { .. }
            | Self::EntryMasksFallback { .. }
            | Self::CompactComplex { .. }
            | Self::SparseOffset16
            | Self::EntryValueOverread { .. }
            | Self::EntryValueSizeUnchecked { .. }
            | Self::EntryComplexTooSmall { .. }
            | Self::DynamicIdTaken { .. }
            | Self::DynamicIdsExhausted { .. }
            | Self::DynamicIdOverflow { .. }
            | Self::ByNameMapInvalid { .. }
            | Self::ReferenceChainLong { .. }
            | Self::StringUtf16LengthMismatch { .. }
            | Self::StringEmbeddedNul { .. }
            | Self::StringInvalidUtf8 { .. }
            | Self::StringLengthExtended { .. }
            | Self::StringOddOffset { .. } => Impact::Divergence,
            Self::PackageCount { .. }
            | Self::StringPoolMissing
            | Self::FrameworkPackageId
            | Self::ConfigSize { .. }
            | Self::EntryValueUnchecked { .. }
            | Self::FlaggedMapItemsOverrun { .. }
            | Self::ParentCycle { .. }
            | Self::ParentChainLong { .. }
            | Self::ReferenceCycle { .. }
            | Self::ManyVersions { .. }
            | Self::TypeSpecManyTypes { .. }
            | Self::StringsOverlap { .. }
            | Self::LongString { .. } => Impact::Suspicious,
            Self::DynamicPackage
            | Self::FlaggedType { .. }
            | Self::StagedAliasIgnored
            | Self::ByNameMap
            | Self::FlaggedMapItems { .. } => Impact::Informational,
        }
    }
}

const fn chunk_problem(problem: ChunkProblem) -> &'static str {
    match problem {
        ChunkProblem::Unaligned => "not aligned on 4 bytes",
        ChunkProblem::NoRoomForHeader => "no room for a chunk header",
        ChunkProblem::HeaderTooSmall => "header too small",
        ChunkProblem::HeaderLargerThanChunk => "header larger than the chunk",
        ChunkProblem::PastEnd => "extends past its container",
        ChunkProblem::SizesUnaligned => "sizes not multiples of 4",
    }
}

const fn spec_problem(problem: SpecProblem) -> &'static str {
    match problem {
        SpecProblem::IdZero => "identifier 0",
        SpecProblem::IdOutOfRange => "identifier out of range",
        SpecProblem::TooManyEntries => "more than 65535 entries",
        SpecProblem::FlagsPastEnd => "entry flags extend past the chunk",
    }
}

const fn type_problem(problem: TypeProblem) -> &'static str {
    match problem {
        TypeProblem::IdZero => "identifier 0",
        TypeProblem::TooManyEntries => "more than 65535 entries",
        TypeProblem::OffsetsOverlapEntries => "entry offsets overlap the entries",
        TypeProblem::EntriesPastEnd => "entries start past the chunk",
        TypeProblem::EntriesUnaligned => "entries not aligned on 4 bytes",
        TypeProblem::NoSpec => "no preceding type specification",
    }
}

const fn entry_problem(problem: EntryProblem) -> &'static str {
    match problem {
        EntryProblem::Unaligned => "offset not aligned on 4 bytes",
        EntryProblem::PastEnd => "header past the chunk",
        EntryProblem::TooSmall => "size smaller than its header",
        EntryProblem::TooLarge => "extends past the chunk",
        EntryProblem::ValueTooSmall => "value smaller than 8 bytes",
        EntryProblem::ValuePastEnd => "value extends past the chunk",
        EntryProblem::MapUnaligned => "map items not aligned on 4 bytes",
        EntryProblem::MapPastEnd => "map items extend past the chunk",
    }
}

const fn list_problem(problem: ListProblem) -> &'static str {
    match problem {
        ListProblem::TooManyEntries => "entries extend past the chunk",
        ListProblem::PackageIdTooLarge => "library package identifier too large",
        ListProblem::DuplicateName => "duplicate overlayable name",
        ListProblem::RepeatedFinalized => "repeated finalized identifier",
        ListProblem::RepeatedStaged => "repeated staged identifier",
        ListProblem::UnknownFlag => "flag not in the flag list",
        ListProblem::EmptyPool => "flag names without a global string pool",
        ListProblem::UnreadableName => "unreadable flag name",
    }
}

const fn package_problem(problem: PackageProblem) -> &'static str {
    match problem {
        PackageProblem::TypeIdOffsetTooLarge { .. } => "type identifier offset larger than 255",
        PackageProblem::MoreThanDeclared { .. } => "more packages than the table declares",
    }
}

const fn by_name_problem(problem: ByNameProblem) -> &'static str {
    match problem {
        ByNameProblem::HeaderTooSmall => "header smaller than 16 bytes",
        ByNameProblem::TooManyEntries => "more than 4096 entries",
        ByNameProblem::EntriesPastEnd => "entries extend past the chunk",
        ByNameProblem::EmptyTarget => "empty target package name",
        ByNameProblem::TooManyTargets => "more than 10 target packages",
        ByNameProblem::TooManyForTarget => "more than 4096 entries for a target package",
        ByNameProblem::EmptyName => "empty resource name",
        ByNameProblem::DuplicateId => "repeated compile-time identifier",
    }
}

const fn missing(missing: Missing) -> &'static str {
    match missing {
        Missing::Package => "no such package",
        Missing::Type => "no such type",
        Missing::Entry => "no entry for the installer's configuration",
    }
}

impl fmt::Display for AnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChunkInvalid { container, problem } => write!(
                f,
                "invalid chunk in the {}: {}",
                container.describe(),
                chunk_problem(*problem)
            ),
            Self::ChunksTruncated { container, len } => write!(
                f,
                "the chunks of the {} stop early: {len} bytes ignored",
                container.describe()
            ),
            Self::TrailingData { container, len } => write!(
                f,
                "{len} bytes follow the last chunk of the {}",
                container.describe()
            ),
            Self::UnknownChunk {
                container,
                chunk_type,
            } => write!(
                f,
                "unknown chunk of type 0x{chunk_type:04x} in the {}",
                container.describe()
            ),
            Self::HeaderTooSmall {
                chunk_type,
                header_size,
                required,
            } => write!(
                f,
                "header of {header_size} bytes for a chunk of type 0x{chunk_type:04x}, which requires {required}"
            ),
            Self::TableMissing => f.write_str("no table chunk"),
            Self::TableRepeated => f.write_str("second table chunk"),
            Self::PackageCount { declared, found } => write!(
                f,
                "the table declares {declared} packages and holds {found}"
            ),
            Self::ManyVersions { versions } => {
                write!(f, "{versions} versions of Android qualified")
            }
            Self::TypeSpecManyTypes { id, types } => {
                write!(f, "type specification 0x{id:02x} with {types} types")
            }
            Self::StringPoolMissing => f.write_str("no global string pool"),
            Self::StringPoolIgnored { reason } => match reason {
                PoolIgnored::Repeated => f.write_str("string pool ignored: not the first"),
                PoolIgnored::Unidentified => {
                    f.write_str("string pool ignored: not at an offset its package declares")
                }
            },
            Self::PackagePoolMissing { pool } => {
                write!(f, "package without a pool of {}", pool.describe())
            }
            Self::StringPoolInvalid { pool, problem } => write!(
                f,
                "invalid {} string pool: {}",
                pool.describe(),
                problem.describe()
            ),
            Self::StyleOffsetsOverrun { index } => write!(
                f,
                "style offsets of the global string pool overrun the chunk from string {index}"
            ),
            Self::StyleOffsetsOverrunUnchecked { index } => write!(
                f,
                "style offsets of the global string pool overrun the chunk from string {index}, past the check of 2026-06"
            ),
            Self::FlagsInvalid { problem } => {
                write!(f, "invalid feature flags: {}", list_problem(*problem))
            }
            Self::PackageInvalid { problem } => {
                write!(f, "invalid package: {}", package_problem(*problem))
            }
            Self::PackageIdTooLarge { id } => {
                write!(f, "package identifier 0x{id:x} larger than 255")
            }
            Self::DynamicPackage => f.write_str("package with identifier 0 (shared library)"),
            Self::DynamicIdTaken { id } => write!(
                f,
                "shared library given the identifier 0x{id:02x}, which a package takes"
            ),
            Self::DynamicIdsExhausted { packages, free } => write!(
                f,
                "{packages} shared libraries for {free} identifiers left in newer versions"
            ),
            Self::DynamicIdOverflow { packages } => {
                write!(f, "{packages} shared libraries: identifiers past 255")
            }
            Self::ByNameMap => f.write_str("by-name map in a package"),
            Self::ByNameMapInvalid { problem } => write!(
                f,
                "by-name map that newer versions refuse: {}",
                by_name_problem(*problem)
            ),
            Self::FrameworkPackageId => f.write_str("package with the identifier of the framework"),
            Self::DuplicatePackageId { id } => {
                write!(f, "second package with identifier 0x{id:02x}")
            }
            Self::TypeSpecInvalid { id, problem } => write!(
                f,
                "invalid type specification 0x{id:02x}: {}",
                spec_problem(*problem)
            ),
            Self::TypeSpecRepeated { id } => {
                write!(f, "second type specification with identifier 0x{id:02x}")
            }
            Self::TypeSpecFlagsOffset { header_size } => {
                write!(f, "type specification with a header of {header_size} bytes")
            }
            Self::TypeInvalid { id, problem } => {
                write!(f, "invalid type 0x{id:02x}: {}", type_problem(*problem))
            }
            Self::ConfigSize {
                declared,
                room,
                past_end,
            } => write!(
                f,
                "configuration of {declared} bytes in a header with room for {room}{}",
                if *past_end {
                    ", read past the end of the file"
                } else {
                    ""
                }
            ),
            Self::SparseOffset16 => f.write_str("sparse type with 16-bit offsets"),
            Self::SparseUnsorted { position } => {
                write!(f, "sparse entries out of order from position {position}")
            }
            Self::EntriesPastSpec {
                entry_count,
                spec_count,
            } => write!(
                f,
                "type with {entry_count} entries for a specification of {spec_count}"
            ),
            Self::DuplicateConfig { first } => {
                write!(f, "same configuration as the type at offset 0x{first:x}")
            }
            Self::FlaggedType { flag, negated } => write!(
                f,
                "type flagged by {}string {flag} of the global pool",
                if *negated { "!" } else { "" },
            ),
            Self::EntryInvalid {
                first,
                count,
                problem,
            } => write!(
                f,
                "{count} invalid entries, from entry {first}: {}",
                entry_problem(*problem)
            ),
            Self::EntryMasksFallback { resource } => write!(
                f,
                "resource 0x{resource:08x}: the selected entry is invalid and hides a valid one"
            ),
            Self::EntryValueUnchecked { resource } => write!(
                f,
                "resource 0x{resource:08x}: value of a large entry read unchecked"
            ),
            Self::EntryValueOverread { resource } => write!(
                f,
                "resource 0x{resource:08x}: value of a large entry read past the chunk"
            ),
            Self::CompactComplex { resource } => {
                write!(
                    f,
                    "resource 0x{resource:08x}: compact entry flagged complex"
                )
            }
            Self::EntryValueSizeUnchecked { resource } => write!(
                f,
                "resource 0x{resource:08x}: value of a large entry with an invalid size, read unchecked"
            ),
            Self::EntryValueCheckedAsMap { resource } => write!(
                f,
                "resource 0x{resource:08x}: large entry refused as a map, with a valid value"
            ),
            Self::EntryComplexTooSmall { resource } => write!(
                f,
                "resource 0x{resource:08x}: complex entry too small for a map, read as a value"
            ),
            Self::FlaggedMapItems { resource } => {
                write!(f, "resource 0x{resource:08x}: map with flagged items")
            }
            Self::FlaggedMapItemsOverrun { resource } => write!(
                f,
                "resource 0x{resource:08x}: flagged items of a map past the chunk"
            ),
            Self::ParentCycle { resource } => {
                write!(f, "resource 0x{resource:08x}: cycle of parents")
            }
            Self::ParentMissing { resource, parent } => write!(
                f,
                "resource 0x{resource:08x}: parent 0x{parent:08x} does not exist"
            ),
            Self::ParentChainLong { resource } => {
                write!(f, "resource 0x{resource:08x}: chain of parents too long")
            }
            Self::ReferenceCycle { resource } => {
                write!(f, "resource 0x{resource:08x}: cycle of references")
            }
            Self::ReferenceChainLong { resource } => write!(
                f,
                "resource 0x{resource:08x}: chain of references longer than Android follows"
            ),
            Self::ReferenceMissing {
                resource,
                target,
                missing: what,
            } => write!(
                f,
                "resource 0x{resource:08x} references 0x{target:08x}: {}",
                missing(*what)
            ),
            Self::ListInvalid {
                chunk_type,
                problem,
            } => write!(
                f,
                "invalid chunk of type 0x{chunk_type:04x}: {}",
                list_problem(*problem)
            ),
            Self::StagedAliasIgnored => f.write_str("staged aliases outside the framework"),
            Self::StagedAliasOverrun { declared, room } => write!(
                f,
                "{declared} staged aliases declared, room for {room} in the chunk"
            ),
            Self::StringUnreadable { index, problem } => {
                write!(f, "string {index} unreadable: {}", problem.describe())
            }
            Self::StringsOverlap { first, chars } => write!(
                f,
                "strings overlap: more than the {chars} characters of the string data, from string {first}"
            ),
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
                "string {index} has a zero byte: {read} of {declared} bytes read"
            ),
            Self::StringInvalidUtf8 { index } => write!(f, "string {index} is not valid UTF-8"),
            Self::StringLengthExtended {
                index,
                declared,
                actual,
            } => write!(
                f,
                "string {index} declares {declared} bytes and is read as {actual}"
            ),
            Self::StringOddOffset { index, offset } => {
                write!(f, "string {index} at odd offset {offset}")
            }
            Self::LongString { index, len } => {
                write!(f, "string {index} of {len} UTF-16 units")
            }
        }
    }
}

/// An anomaly, where it was found.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Anomaly {
    /// What was found.
    pub kind: AnomalyKind,
    /// Offset of the chunk concerned in the file, if any.
    pub offset: Option<u64>,
    /// The resource concerned, if any, as `0xPPTTEEEE`.
    pub resource: Option<u32>,
    /// The component whose reaction [`impact`](Self::impact) describes; never
    /// set, since every reader of a table shares its loader.
    pub component: Option<Component>,
}

impl Anomaly {
    pub(crate) fn table(kind: AnomalyKind) -> Self {
        Self {
            kind,
            offset: None,
            resource: None,
            component: None,
        }
    }

    pub(crate) fn at(offset: u64, kind: AnomalyKind) -> Self {
        Self {
            kind,
            offset: Some(offset),
            resource: None,
            component: None,
        }
    }

    pub(crate) fn resource(offset: Option<u64>, resource: u32, kind: AnomalyKind) -> Self {
        Self {
            kind,
            offset,
            resource: Some(resource),
            component: None,
        }
    }

    /// Stable identifier of the anomaly kind.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// What the anomaly means for an Android device.
    pub const fn impact(&self) -> Impact {
        self.kind.impact_in(self.component)
    }

    /// Known vulnerabilities that the construction triggers on devices
    /// without their fix.
    pub const fn known_vulnerabilities(&self) -> &'static [&'static str] {
        self.kind.known_vulnerabilities()
    }

    /// How published versions of Android other than the reference treat the
    /// construction.
    pub const fn other_versions(&self) -> &'static [OtherVersion] {
        self.kind.other_versions()
    }
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.kind)
    }
}
