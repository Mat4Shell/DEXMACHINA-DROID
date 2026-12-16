// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The resource table of an Android package (`resources.arsc`), read the way
//! Android reads it.
//!
//! The table is loaded like `LoadedArsc::Load`: the chunks of the file, of its
//! tables and of their packages are walked with the checks of Android's chunk
//! iterator, the first string pool of the tables is the global pool, the pools
//! of type and entry names of a package are those at the offsets it declares,
//! and every type specification, type, library, overlayable, staged alias and
//! flagged chunk is checked like Android checks it. Entries are checked like
//! `VerifyResTableEntry`, when a lookup selects them, and resources are
//! looked up like `AssetManager2::FindEntry` and resolved like
//! `AssetManager2::ResolveReference`, for the configuration that the package
//! installer uses: every field zero but the version of Android.
//!
//! Nothing is materialized beyond what the bytes hold: the reader keeps one
//! record per chunk, decodes the strings that values use once each, never
//! beyond the characters of the string data, and follows chains of
//! references and parents without ever merging maps.
//!
//! Two kinds of bounds stop the reader. A bound that reflects a property of
//! the file, the same whatever the order of the work and the limits of the
//! reader, is reported by an anomaly: a chain of parents or references longer
//! than its maximum, a cycle, a type specification with too many types,
//! strings that overlap. A budget that measures the work of the reader as a
//! whole ([`TableLimits`]) is not a property of the file: when it is spent,
//! [`ResourceTable::exhausted`] says what was left undone, and no anomaly is
//! reported.

mod analysis;
mod anomaly;
mod config;
mod load;
mod lookup;

use std::collections::BTreeMap;

pub use anomaly::{
    Anomaly, AnomalyKind, ByNameProblem, Change, ChunkProblem, Component, Container, EntryProblem,
    Impact, ListProblem, Missing, OtherVersion, PackageProblem, Pool, PoolIgnored, PoolProblem,
    Relation, Scope, SpecProblem, StringProblem, TypeProblem,
};
pub use config::{CONFIG_LEN, Config, Version};
pub use lookup::{End, Entry, Failure, Found, Lookup, NotFound, Resolved, Step};

use droid_strings::{Decoded, StringPool};

/// Strings of at least this many UTF-16 units are reported as long.
pub const LONG_STRING_LEN: u64 = 32_768;

/// Chains of parents are followed up to this many maps.
pub const MAX_PARENT_DEPTH: u32 = 64;

/// Number of lookups that `AssetManager2::ResolveReference` makes at most.
pub const MAX_REFERENCE_LOOKUPS: u32 = 21;

/// Type specifications with more types than this are reported.
pub const MANY_TYPES: u64 = 1024;

/// Tables that qualify more distinct versions of Android than this, up to
/// the reference, are reported, and references to their resources are not
/// resolved for each version.
pub const MAX_VERSIONS: usize = 64;

/// Data type of a null value.
pub const TYPE_NULL: u8 = 0x00;
/// Data type of a reference to a resource.
pub const TYPE_REFERENCE: u8 = 0x01;
/// Data type of a reference to a theme attribute.
pub const TYPE_ATTRIBUTE: u8 = 0x02;
/// Data type of a string of the global string pool.
pub const TYPE_STRING: u8 = 0x03;
/// Data type of a reference to a resource of a shared library.
pub const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;

/// Limits on the work of the reader. They measure the work of the reader, not
/// a property of the file: when one is reached, the reader stops that work
/// and [`ResourceTable::exhausted`] says so, without an anomaly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableLimits {
    /// UTF-16 units decoded, in total, from the strings that values use.
    /// Strings that need more units than the string data holds characters
    /// overlap, which is reported by an anomaly whatever this limit.
    pub max_string_units: u64,
    /// Packages and types visited, in total, by the lookups made to follow
    /// the chains of references and parents of the table. A lookup visits
    /// every package of its identifier and every type of its type
    /// specification, so that a table of many types cannot make each lookup
    /// expensive and the lookups many.
    pub max_chain_visits: u64,
}

impl Default for TableLimits {
    fn default() -> Self {
        Self {
            max_string_units: 1 << 24,
            max_chain_visits: 1 << 22,
        }
    }
}

/// A typed value, as stored in an entry (`Res_value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Value {
    /// The data type, such as [`TYPE_REFERENCE`].
    pub data_type: u8,
    /// The data.
    pub data: u32,
}

/// The flag of a flagged chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flag {
    /// Index of the name of the flag in the global string pool, which
    /// [`ResourceTable::string`] gives.
    pub index: u32,
    /// Whether the flag is negated.
    pub negated: bool,
}

/// A type: the entries of a type specification for one configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Type {
    /// Offset of the chunk in the file.
    pub offset: u64,
    /// Size of the chunk.
    pub size: u32,
    /// Header size of the chunk.
    pub header_size: u16,
    /// Flags (`FLAG_SPARSE`, `FLAG_OFFSET16`).
    pub flags: u8,
    /// Number of entries.
    pub entry_count: u32,
    /// Start of the entries, from the start of the chunk.
    pub entries_start: u32,
    /// The configuration, as Android copies it.
    pub config: Config,
    /// The flag of the flagged chunk that holds the type, if any.
    pub flagged: Option<Flag>,
}

/// Flag of a type: its entries are sparse.
pub const FLAG_SPARSE: u8 = 0x01;
/// Flag of a type: its entry offsets are 16 bits.
pub const FLAG_OFFSET16: u8 = 0x02;

/// A type specification and its types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// Offset of the chunk in the file.
    pub offset: u64,
    /// Identifier of the type in the package, as stored.
    pub id: u8,
    /// Number of entries, whose flags follow the first 16 bytes of the chunk.
    pub entry_count: u32,
    /// The types, in the order Android looks them up: flagged types first,
    /// each group in the order of the file.
    pub types: Vec<Type>,
}

/// A package of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Offset of the chunk in the file.
    pub offset: u64,
    /// Identifier, as Android uses it: 0x7f for an application, 0 for a
    /// shared library.
    pub id: u8,
    /// The identifier that the reference gives the package when the package
    /// installer loads the table after the framework, and by which lookups
    /// find it: its own for a package that has one, the next one from 0x02,
    /// in the order of the table, for a shared library, taken or not. `None`
    /// for a shared library past identifier 255.
    pub runtime_id: Option<u8>,
    /// Name, such as the package name of the application.
    pub name: String,
    /// Offset added to the identifiers of its types.
    pub type_id_offset: u8,
    /// The type specifications, by identifier as stored.
    pub specs: BTreeMap<u8, Spec>,
    /// Shared libraries that the package references: build-time package
    /// identifier and name.
    pub libraries: Vec<(u32, String)>,
}

/// The work that the reader left undone, its limits being reached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Exhausted {
    /// Strings that values use, left undecoded once the decoded strings
    /// reached [`TableLimits::max_string_units`], or the characters of the
    /// string data when strings overlap: the index of the first, and how
    /// many.
    pub strings: Option<(u32, u64)>,
    /// Packages and types visited when the chains of references and parents
    /// were no longer followed, [`TableLimits::max_chain_visits`] being
    /// reached: the chains that were not followed are not checked.
    pub chains: Option<u64>,
}

impl Exhausted {
    /// Whether the reader left work undone.
    pub const fn any(&self) -> bool {
        self.strings.is_some() || self.chains.is_some()
    }
}

/// What the reader knows about a string of the global pool.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StringState {
    /// Decoded, in this slot.
    Read(usize),
    Unreadable(StringProblem),
    Skipped,
}

/// A resource table, as Android reads it.
#[derive(Debug, Clone)]
pub struct ResourceTable {
    data: Vec<u8>,
    tables: usize,
    global_pool: Option<(u64, u64)>,
    packages: Vec<Package>,
    strings: BTreeMap<u32, StringState>,
    slots: Vec<Decoded>,
    /// Names of the flag lists: offset of the list and index in the pool.
    flag_names: Vec<(u64, u32)>,
    anomalies: Vec<Anomaly>,
    accepted: bool,
    limits: TableLimits,
    exhausted: Exhausted,
}

impl ResourceTable {
    /// Reads a resource table. The reader never fails: what Android refuses is
    /// reported by anomalies whose impact is [`Impact::InputRejected`].
    pub fn parse(data: Vec<u8>, limits: TableLimits) -> Self {
        let mut table = Self {
            data,
            tables: 0,
            global_pool: None,
            packages: Vec::new(),
            strings: BTreeMap::new(),
            slots: Vec::new(),
            flag_names: Vec::new(),
            anomalies: Vec::new(),
            accepted: true,
            limits,
            exhausted: Exhausted::default(),
        };
        table.load();
        table.analyze();
        table
    }

    /// The bytes of the table.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The packages, in the order of the file.
    pub fn packages(&self) -> &[Package] {
        &self.packages
    }

    /// Number of table chunks in the file.
    pub const fn tables(&self) -> usize {
        self.tables
    }

    /// The anomalies, in the order they were found.
    pub fn anomalies(&self) -> &[Anomaly] {
        &self.anomalies
    }

    /// The work that the reader left undone, its limits being reached.
    pub const fn exhausted(&self) -> Exhausted {
        self.exhausted
    }

    /// Whether Android loads the table: no anomaly says
    /// [`Impact::InputRejected`].
    pub const fn android_accepts(&self) -> bool {
        self.accepted
    }

    /// The global string pool, if the table has one.
    fn pool(&self) -> Option<StringPool<'_>> {
        let (offset, len) = self.global_pool?;
        Some(StringPool::new(droid_strings::bytes::slice(
            &self.data, offset, len,
        )?))
    }

    /// The string at `index` of the global pool, as the framework reads it,
    /// if a value of the table uses it and the reader decoded it.
    pub fn string(&self, index: u32) -> Option<&str> {
        match self.strings.get(&index)? {
            StringState::Read(slot) => self.slots.get(*slot).map(|decoded| decoded.text.as_str()),
            StringState::Unreadable(_) | StringState::Skipped => None,
        }
    }

    /// Why the string at `index` of the global pool cannot be read, if a
    /// value uses it and Android cannot read it.
    pub fn string_problem(&self, index: u32) -> Option<StringProblem> {
        match self.strings.get(&index)? {
            StringState::Unreadable(problem) => Some(*problem),
            StringState::Read(_) | StringState::Skipped => None,
        }
    }

    /// Whether the reader left the string at `index` undecoded, its limits
    /// being reached.
    pub fn string_skipped(&self, index: u32) -> bool {
        matches!(self.strings.get(&index), Some(StringState::Skipped))
    }

    /// An estimate of the memory the table holds, in bytes: what the reader
    /// keeps, not counting the bytes of the file.
    pub fn footprint(&self) -> u64 {
        let size =
            |n: usize, item: usize| u64::try_from(n.saturating_mul(item)).unwrap_or(u64::MAX);
        let mut total = size(self.anomalies.capacity(), size_of::<Anomaly>());
        total = total.saturating_add(size(self.flag_names.capacity(), size_of::<(u64, u32)>()));
        total = total.saturating_add(size(self.packages.capacity(), size_of::<Package>()));
        for package in &self.packages {
            total = total.saturating_add(size(package.name.capacity(), 1));
            total = total.saturating_add(size(
                package.libraries.capacity(),
                size_of::<(u32, String)>(),
            ));
            for (_, name) in &package.libraries {
                total = total.saturating_add(size(name.capacity(), 1));
            }
            // A node of the map holds the key, the value and some pointers.
            total = total.saturating_add(size(
                package.specs.len(),
                size_of::<(u8, Spec)>().saturating_add(32),
            ));
            for spec in package.specs.values() {
                total = total.saturating_add(size(spec.types.capacity(), size_of::<Type>()));
            }
        }
        total = total.saturating_add(size(
            self.strings.len(),
            size_of::<(u32, StringState)>().saturating_add(32),
        ));
        total = total.saturating_add(size(self.slots.capacity(), size_of::<Decoded>()));
        for decoded in &self.slots {
            total = total
                .saturating_add(size(decoded.text.capacity(), 1))
                .saturating_add(size(decoded.key.capacity(), 1))
                .saturating_add(size(
                    decoded.encoding.capacity(),
                    size_of::<droid_strings::Encoding>(),
                ));
        }
        total
    }

    fn push(&mut self, anomaly: Anomaly) {
        if anomaly.impact() == Impact::InputRejected {
            self.accepted = false;
        }
        self.anomalies.push(anomaly);
    }
}
