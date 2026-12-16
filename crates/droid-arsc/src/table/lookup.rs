// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Lookups, like `AssetManager2::FindEntry`, and resolution of references,
//! like `AssetManager2::ResolveReference`, for the configuration of the
//! package installer.

use std::cell::Cell;

use droid_strings::bytes::{u16_at, u32_at};

use super::anomaly::{EntryProblem, Missing};
use super::config::{Config, Version};
use super::{
    FLAG_OFFSET16, FLAG_SPARSE, MAX_REFERENCE_LOOKUPS, ResourceTable, Spec, TYPE_DYNAMIC_REFERENCE,
    TYPE_REFERENCE, Type, Value,
};

const FLAG_COMPLEX: u16 = 0x0001;
const FLAG_COMPACT: u16 = 0x0008;
const ENTRY_HEADER: u64 = 8;
const MAP_HEADER: u64 = 16;
const VALUE_SIZE: u64 = 8;
const MAP_ITEM: u64 = 12;
const NO_ENTRY16: u16 = 0xffff;
const NO_ENTRY32: u32 = 0xffff_ffff;
const FRAMEWORK_PACKAGE_ID: u8 = 0x01;
const APP_PACKAGE_ID: u8 = 0x7f;

/// How a lookup is made: the configuration that the package installer sets
/// on a version of Android, with or without the types of flagged chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lookup {
    /// The version of Android.
    pub version: Version,
    /// Whether the types of flagged chunks are used: on builds of Android
    /// that read flagged resources, with flags that show them.
    pub flagged: bool,
}

impl Lookup {
    /// The lookup of the reference: Android 17, flagged types used.
    pub const REFERENCE: Self = Self {
        version: Version::REFERENCE,
        flagged: true,
    };
}

/// An entry of a type, as Android reads it once checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Entry {
    /// A value.
    Value {
        /// The value.
        value: Value,
        /// Flags of the entry.
        flags: u16,
        /// Index of the name of the entry in the pool of entry names.
        key: u32,
        /// Offset of the value in the file.
        value_offset: u64,
        /// Whether Android reads the value without having checked it.
        unchecked: bool,
    },
    /// A map (a style, an array, a plural...).
    Map {
        /// The parent of the map, 0 for none.
        parent: u32,
        /// Number of items.
        count: u32,
        /// Flags of the entry.
        flags: u16,
        /// Index of the name of the entry in the pool of entry names.
        key: u32,
    },
}

/// What a lookup selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The resource.
    pub resource: u32,
    /// Index of the package, in the order of the file.
    pub package: usize,
    /// Identifier of the type specification, as stored.
    pub spec: u8,
    /// Index of the type in the type specification.
    pub type_index: usize,
    /// The configuration of the type.
    pub config: Config,
    /// Whether the type is in a flagged chunk.
    pub flagged: bool,
    /// The flags of the entry in the type specifications of the packages
    /// that have the type: the configurations it varies with.
    pub type_flags: u32,
    /// The entry, or why Android fails on it.
    pub entry: Result<Entry, EntryProblem>,
    /// Offset of the entry in the file.
    pub entry_offset: u64,
}

/// Why a lookup found nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotFound {
    /// The resource identifier has a package or type of 0.
    Invalid,
    /// No package of the table has its identifier; for the framework (0x01),
    /// Android looks it up in the framework, which DROID does not read.
    Package,
    /// What is missing, in a package of the table.
    Missing(Missing),
}

/// One lookup of a resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The resource looked up.
    pub resource: u32,
    /// The configuration selected.
    pub config: Config,
    /// Whether the selected type is in a flagged chunk.
    pub flagged: bool,
    /// Whether the selected entry is a map.
    pub map: bool,
}

/// Why a resolution failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Failure {
    /// The resource is in a package that the table does not have: the
    /// framework, or a shared library.
    Package(u32),
    /// The resource does not exist in a package of the table, for this
    /// lookup.
    Missing(u32, Missing),
    /// The lookup selects an entry that Android fails on.
    Invalid(u32, EntryProblem),
}

/// How a resolution ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum End {
    /// On a value that is not a reference.
    Value,
    /// On a reference to resource 0, or one to itself (a map is read as a
    /// reference to itself).
    Reference,
    /// After the 21 lookups that Android makes, on a reference.
    Limit,
    /// On a failed lookup: the value is the last one found.
    Failed(Failure),
}

/// The result of `AssetManager2::ResolveReference` for a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The value at the end.
    pub value: Value,
    /// The last resource looked up (`STYLE_RESOURCE_ID`), 0 if none.
    pub resource: u32,
    /// The configurations the value varies with, as Android reports them
    /// (`STYLE_CHANGING_CONFIGURATIONS`): the flags of the last two lookups.
    pub flags: u32,
    /// The lookups made.
    pub steps: Vec<Step>,
    /// How it ended.
    pub end: End,
}

/// The offset of the entry at `index` in `kind`, from its entries, like
/// `LoadedPackage::GetEntryOffset`.
fn entry_offset(data: &[u8], kind: &Type, index: u16) -> Option<u32> {
    let offsets = kind.offset.saturating_add(u64::from(kind.header_size));
    if kind.flags & FLAG_SPARSE != 0 {
        // `std::lower_bound` on the 4-byte sparse entries, whatever the flag
        // of 16-bit offsets says.
        let at = |position: u64| -> Option<(u16, u16)> {
            let entry = offsets.saturating_add(position.saturating_mul(4));
            Some((u16_at(data, entry)?, u16_at(data, entry.saturating_add(2))?))
        };
        let mut first: u64 = 0;
        let mut count = u64::from(kind.entry_count);
        while count > 0 {
            let step = count / 2;
            let middle = first.saturating_add(step);
            if at(middle)?.0 < index {
                first = middle.saturating_add(1);
                count = count.saturating_sub(step.saturating_add(1));
            } else {
                count = step;
            }
        }
        if first >= u64::from(kind.entry_count) {
            return None;
        }
        let (found, offset) = at(first)?;
        return (found == index).then(|| u32::from(offset).saturating_mul(4));
    }
    if u32::from(index) >= kind.entry_count {
        return None;
    }
    if kind.flags & FLAG_OFFSET16 != 0 {
        let offset = u16_at(
            data,
            offsets.saturating_add(u64::from(index).saturating_mul(2)),
        )?;
        (offset != NO_ENTRY16).then(|| u32::from(offset).saturating_mul(4))
    } else {
        let offset = u32_at(
            data,
            offsets.saturating_add(u64::from(index).saturating_mul(4)),
        )?;
        (offset != NO_ENTRY32).then_some(offset)
    }
}

/// Checks the entry at `offset` from the entries of `kind`, like
/// `VerifyResTableEntry`, then reads it like `GetEntryValue`. Returns the
/// offset of the entry in the file too.
pub(super) fn read_entry(
    data: &[u8],
    kind: &Type,
    offset: u32,
) -> (Result<Entry, EntryProblem>, u64) {
    let chunk = u64::from(kind.size);
    let relative = u64::from(kind.entries_start).saturating_add(u64::from(offset));
    let absolute = kind.offset.saturating_add(relative);
    (
        check_entry(data, kind, offset, relative, absolute, chunk),
        absolute,
    )
}

fn check_entry(
    data: &[u8],
    kind: &Type,
    offset: u32,
    relative: u64,
    absolute: u64,
    chunk: u64,
) -> Result<Entry, EntryProblem> {
    if offset & 3 != 0 {
        return Err(EntryProblem::Unaligned);
    }
    if offset > u32::MAX.saturating_sub(kind.entries_start) {
        return Err(EntryProblem::PastEnd);
    }
    if relative > chunk.saturating_sub(ENTRY_HEADER) {
        return Err(EntryProblem::PastEnd);
    }
    let size_field = u64::from(u16_at(data, absolute).ok_or(EntryProblem::PastEnd)?);
    let flags = u16_at(data, absolute.saturating_add(2)).ok_or(EntryProblem::PastEnd)?;
    let compact = flags & FLAG_COMPACT != 0;
    let size = if compact { ENTRY_HEADER } else { size_field };
    if size < ENTRY_HEADER {
        return Err(EntryProblem::TooSmall);
    }
    if size > chunk || relative > chunk.saturating_sub(size) {
        return Err(EntryProblem::TooLarge);
    }
    let read = |at: u64| u32_at(data, absolute.saturating_add(at));
    if compact {
        let data_type = u8::try_from(flags >> 8).unwrap_or(0);
        return Ok(Entry::Value {
            value: Value {
                data_type,
                data: read(4).ok_or(EntryProblem::PastEnd)?,
            },
            flags,
            key: u32::try_from(size_field).unwrap_or(0),
            value_offset: absolute.saturating_add(4),
            unchecked: false,
        });
    }
    let key = read(4).ok_or(EntryProblem::PastEnd)?;
    if size < MAP_HEADER {
        let value_at = check_value(data, relative, absolute, size, chunk)?;
        return Ok(Entry::Value {
            value: value_at_offset(data, value_at),
            flags,
            key,
            value_offset: value_at,
            unchecked: false,
        });
    }
    // Checked as a map.
    let items_start = relative.saturating_add(size);
    if items_start & 3 != 0 {
        return Err(EntryProblem::MapUnaligned);
    }
    let count = read(12).ok_or(EntryProblem::PastEnd)?;
    if u64::from(count) > chunk.saturating_sub(items_start) / MAP_ITEM {
        return Err(EntryProblem::MapPastEnd);
    }
    if flags & FLAG_COMPLEX != 0 {
        return Ok(Entry::Map {
            parent: read(8).ok_or(EntryProblem::PastEnd)?,
            count,
            flags,
            key,
        });
    }
    // `GetEntryValue` reads an entry without the complex flag as a value at
    // its end, which the check above never looked at.
    let value_at = absolute.saturating_add(size);
    Ok(Entry::Value {
        value: value_at_offset(data, value_at),
        flags,
        key,
        value_offset: value_at,
        unchecked: true,
    })
}

/// Checks the value that follows an entry of `size` bytes, like the branch of
/// `VerifyResTableEntry` for values, and returns its offset in the file.
fn check_value(
    data: &[u8],
    relative: u64,
    absolute: u64,
    size: u64,
    chunk: u64,
) -> Result<u64, EntryProblem> {
    if relative.saturating_add(size) > chunk.saturating_sub(VALUE_SIZE) {
        return Err(EntryProblem::ValuePastEnd);
    }
    let value_at = absolute.saturating_add(size);
    let value_size = u64::from(u16_at(data, value_at).ok_or(EntryProblem::ValuePastEnd)?);
    if value_size < VALUE_SIZE {
        return Err(EntryProblem::ValueTooSmall);
    }
    if value_size > chunk || relative.saturating_add(size) > chunk.saturating_sub(value_size) {
        return Err(EntryProblem::ValuePastEnd);
    }
    Ok(value_at)
}

/// How newer versions of Android check an entry of 16 bytes or more without
/// the complex flag, which the reference checks as a map: as a value. `None`
/// when the entry is not one, or fails the checks that both share.
pub(super) fn check_as_newer(
    data: &[u8],
    kind: &Type,
    offset: u32,
) -> Option<Result<(), EntryProblem>> {
    let chunk = u64::from(kind.size);
    let relative = u64::from(kind.entries_start).saturating_add(u64::from(offset));
    let absolute = kind.offset.saturating_add(relative);
    if offset & 3 != 0
        || offset > u32::MAX.saturating_sub(kind.entries_start)
        || relative > chunk.saturating_sub(ENTRY_HEADER)
    {
        return None;
    }
    let size = u64::from(u16_at(data, absolute)?);
    let flags = u16_at(data, absolute.saturating_add(2))?;
    if flags & (FLAG_COMPACT | FLAG_COMPLEX) != 0
        || size < MAP_HEADER
        || size > chunk
        || relative > chunk.saturating_sub(size)
    {
        return None;
    }
    Some(check_value(data, relative, absolute, size, chunk).map(|_| ()))
}

/// The size of the items of a map whose items carry feature flags
/// (`ResTable_flagged_map`), which newer versions of Android read.
pub(super) const FLAGGED_MAP_ITEM: u64 = 14;

/// Flag of an entry, in newer versions of Android: the items of the map carry
/// feature flags.
pub(super) const FLAG_CHILDREN_USE_FEATURE_FLAGS: u16 = 0x0020;

/// The `Res_value` at `offset`; bytes past the end of the file read as zero.
fn value_at_offset(data: &[u8], offset: u64) -> Value {
    Value {
        data_type: droid_strings::bytes::u8_at(data, offset.saturating_add(3)).unwrap_or(0),
        data: u32_at(data, offset.saturating_add(4)).unwrap_or(0),
    }
}

impl Entry {
    /// Whether the entry is a map.
    pub const fn is_map(&self) -> bool {
        matches!(self, Self::Map { .. })
    }
}

/// The parts of a resource identifier.
pub(super) const fn split(resource: u32) -> (u8, u8, u16) {
    let [package, kind, high, low] = resource.to_be_bytes();
    (package, kind, u16::from_be_bytes([high, low]))
}

/// The spec of a package for the type byte of a resource identifier, like
/// `GetTypeSpecByTypeIndex`.
fn spec_for(
    specs: &std::collections::BTreeMap<u8, Spec>,
    type_id_offset: u8,
    kind: u8,
) -> Option<&Spec> {
    let id = kind.checked_sub(type_id_offset)?;
    specs.get(&id)
}

impl ResourceTable {
    /// Whether a package of the table has identifier `id`.
    pub fn has_package(&self, id: u8) -> bool {
        self.packages
            .iter()
            .any(|package| package.runtime_id == Some(id))
    }

    /// Looks `resource` up like `AssetManager2::FindEntry`, in the packages of
    /// the table that have its package identifier, for the configuration
    /// of the package installer.
    pub fn find(&self, resource: u32, lookup: Lookup) -> Result<Found, NotFound> {
        self.find_with(resource, lookup, false)
    }

    /// The lookup, optionally skipping the entries that Android fails on, as
    /// a reader that checks every entry would.
    pub(super) fn find_with(
        &self,
        resource: u32,
        lookup: Lookup,
        skip_invalid: bool,
    ) -> Result<Found, NotFound> {
        self.find_counted(resource, lookup, skip_invalid, &Cell::new(0))
    }

    /// The lookup, adding to `visits` the packages and types it visits: the
    /// work it does, which a table can make as large as its number of types.
    pub(super) fn find_counted(
        &self,
        resource: u32,
        lookup: Lookup,
        skip_invalid: bool,
        visits: &Cell<u64>,
    ) -> Result<Found, NotFound> {
        let (package_id, kind, index) = split(resource);
        if kind == 0 {
            return Err(NotFound::Invalid);
        }
        if package_id == FRAMEWORK_PACKAGE_ID || !self.has_package(package_id) {
            return Err(NotFound::Package);
        }
        let mut type_flags: u32 = 0;
        let mut any_spec = false;
        let mut best: Option<(usize, u8, usize, &Type, u32)> = None;
        for (position, package) in self.packages.iter().enumerate() {
            if package.runtime_id != Some(package_id) {
                continue;
            }
            visits.set(visits.get().saturating_add(1));
            let Some(spec) = spec_for(&package.specs, package.type_id_offset, kind) else {
                continue;
            };
            any_spec = true;
            let types = u64::try_from(spec.types.len()).unwrap_or(u64::MAX);
            visits.set(visits.get().saturating_add(types));
            if u32::from(index) < spec.entry_count {
                let flags_at = spec
                    .offset
                    .saturating_add(16)
                    .saturating_add(u64::from(index).saturating_mul(4));
                type_flags |= u32_at(&self.data, flags_at).unwrap_or(0);
            }
            for (type_index, candidate) in spec.types.iter().enumerate() {
                if candidate.flagged.is_some() && !lookup.flagged {
                    continue;
                }
                if !candidate.config.matches_installer(lookup.version) {
                    continue;
                }
                if let Some((.., current, _)) = best
                    && !candidate.config.better_for_installer(&current.config)
                {
                    continue;
                }
                let Some(offset) = entry_offset(&self.data, candidate, index) else {
                    continue;
                };
                if skip_invalid && read_entry(&self.data, candidate, offset).0.is_err() {
                    continue;
                }
                best = Some((position, spec.id, type_index, candidate, offset));
            }
        }
        if !any_spec {
            return Err(NotFound::Missing(Missing::Type));
        }
        let Some((package, spec, type_index, chosen, offset)) = best else {
            return Err(NotFound::Missing(Missing::Entry));
        };
        let (entry, entry_offset) = read_entry(&self.data, chosen, offset);
        Ok(Found {
            resource,
            package,
            spec,
            type_index,
            config: chosen.config,
            flagged: chosen.flagged.is_some(),
            type_flags,
            entry,
            entry_offset,
        })
    }

    /// Rewrites the package of a reference found in `package`, like
    /// `DynamicRefTable::lookupResourceValue`: a reference to package 0, or a
    /// dynamic reference to it, is a reference to the package itself.
    pub fn rewrite(&self, value: Value, package_id: u8) -> Value {
        if value.data_type != TYPE_REFERENCE && value.data_type != TYPE_DYNAMIC_REFERENCE {
            return value;
        }
        if value.data == 0 {
            return value;
        }
        let (target, ..) = split(value.data);
        if target == 0 {
            return Value {
                data_type: TYPE_REFERENCE,
                data: (value.data & 0x00ff_ffff) | (u32::from(package_id) << 24),
            };
        }
        if target == FRAMEWORK_PACKAGE_ID || target == APP_PACKAGE_ID {
            return Value {
                data_type: TYPE_REFERENCE,
                data: value.data,
            };
        }
        // Another package: Android needs the libraries loaded with the
        // package to translate it, and leaves it as it is without them.
        value
    }

    /// Resolves `value` like `AssetManager2::ResolveReference` does for the
    /// value of an attribute that the package installer reads.
    pub fn resolve(&self, value: Value, lookup: Lookup) -> Resolved {
        self.resolve_counted(value, lookup, &Cell::new(0))
    }

    /// The resolution, adding to `visits` the packages and types its lookups
    /// visit, so that a caller can bound the work of many resolutions.
    pub fn resolve_counted(&self, value: Value, lookup: Lookup, visits: &Cell<u64>) -> Resolved {
        let mut resolved = Resolved {
            value,
            resource: 0,
            flags: 0,
            steps: Vec::new(),
            end: End::Value,
        };
        if value.data_type != TYPE_REFERENCE || value.data == 0 {
            return resolved;
        }
        let mut combined: u32 = 0;
        let mut resource = value.data;
        for i in 0..MAX_REFERENCE_LOOKUPS {
            let found = match self.find_counted(resource, lookup, false, visits) {
                Ok(found) => found,
                Err(not_found) => {
                    resolved.resource = resource;
                    resolved.end = End::Failed(match not_found {
                        NotFound::Invalid => Failure::Missing(resource, Missing::Type),
                        NotFound::Package => Failure::Package(resource),
                        NotFound::Missing(missing) => Failure::Missing(resource, missing),
                    });
                    return resolved;
                }
            };
            let entry = match found.entry {
                Ok(entry) => entry,
                Err(problem) => {
                    resolved.resource = resource;
                    resolved.end = End::Failed(Failure::Invalid(resource, problem));
                    return resolved;
                }
            };
            resolved.steps.push(Step {
                resource,
                config: found.config,
                flagged: found.flagged,
                map: entry.is_map(),
            });
            let result = match entry {
                // `GetResource` reads a map as a reference to itself.
                Entry::Map { .. } => Value {
                    data_type: TYPE_REFERENCE,
                    data: resource,
                },
                Entry::Value { value, .. } => {
                    let package_id = self
                        .packages
                        .get(found.package)
                        .and_then(|p| p.runtime_id)
                        .unwrap_or(0);
                    self.rewrite(value, package_id)
                }
            };
            resolved.value = result;
            resolved.resource = resource;
            resolved.flags = found.type_flags | combined;
            let last = i.saturating_add(1) == MAX_REFERENCE_LOOKUPS;
            if result.data_type != TYPE_REFERENCE || result.data == 0 || result.data == resource {
                resolved.end = if result.data_type == TYPE_REFERENCE {
                    End::Reference
                } else {
                    End::Value
                };
                return resolved;
            }
            if last {
                resolved.end = End::Limit;
                return resolved;
            }
            combined = found.type_flags;
            resource = result.data;
        }
        resolved.end = End::Limit;
        resolved
    }

    /// The versions of Android at which the selection of the package
    /// installer can change, from `min_sdk` to the reference: `min_sdk`,
    /// every version up to the reference that a configuration of the table
    /// qualifies, and the reference. At most `max` qualified versions, the
    /// lowest first; `None` if there are more.
    pub fn versions(&self, min_sdk: u16, max: usize) -> Option<Vec<Version>> {
        let mut versions = self.qualified_versions(min_sdk, max)?;
        versions.insert(Version {
            sdk: min_sdk.max(1),
            minor: 0,
        });
        versions.insert(Version::REFERENCE);
        Some(versions.into_iter().collect())
    }

    /// The distinct versions from `min_sdk` to the reference that the
    /// configurations of the package installer qualify; `None` if there are
    /// more than `max`. Versions past the reference select nothing on the
    /// devices of the reference, and are left out.
    pub(super) fn qualified_versions(
        &self,
        min_sdk: u16,
        max: usize,
    ) -> Option<std::collections::BTreeSet<Version>> {
        let mut versions = std::collections::BTreeSet::new();
        for package in &self.packages {
            for spec in package.specs.values() {
                for kind in &spec.types {
                    if kind.config.qualifies_more_than_version() {
                        continue;
                    }
                    if let Some(version) = kind.config.version()
                        && version.sdk >= min_sdk
                        && version <= Version::REFERENCE
                    {
                        versions.insert(version);
                        if versions.len() > max {
                            return None;
                        }
                    }
                }
            }
        }
        Some(versions)
    }

    /// Whether a type of the table is in a flagged chunk.
    pub fn has_flagged_types(&self) -> bool {
        self.packages.iter().any(|package| {
            package
                .specs
                .values()
                .any(|spec| spec.types.iter().any(|kind| kind.flagged.is_some()))
        })
    }

    /// Every value that the entry of `resource` holds, in the configurations
    /// of the table, whatever the device: what an application reads at run
    /// time, with its own configuration. At most `max` values; `None` if there
    /// are more. Entries that Android fails on are left out.
    pub fn values_in_all_configs(&self, resource: u32, max: usize) -> Option<Vec<(Config, Value)>> {
        let (package_id, kind, index) = split(resource);
        let mut values = Vec::new();
        for package in &self.packages {
            if package.runtime_id != Some(package_id) {
                continue;
            }
            let Some(spec) = spec_for(&package.specs, package.type_id_offset, kind) else {
                continue;
            };
            for candidate in &spec.types {
                let Some(offset) = entry_offset(&self.data, candidate, index) else {
                    continue;
                };
                if let (Ok(Entry::Value { value, .. }), _) =
                    read_entry(&self.data, candidate, offset)
                {
                    if values.len() >= max {
                        return None;
                    }
                    values.push((
                        candidate.config,
                        self.rewrite(value, package.runtime_id.unwrap_or(0)),
                    ));
                }
            }
        }
        Some(values)
    }

    /// Calls `visit` for each entry offset of `kind` that Android can look
    /// up, with its index: every index of a dense type, and the entries of a
    /// sparse type in the order of the table.
    pub(super) fn each_entry(&self, kind: &Type, mut visit: impl FnMut(u16, u32)) {
        if kind.flags & FLAG_SPARSE != 0 {
            let offsets = kind.offset.saturating_add(u64::from(kind.header_size));
            for position in 0..u64::from(kind.entry_count) {
                let at = offsets.saturating_add(position.saturating_mul(4));
                let (Some(index), Some(offset)) = (
                    u16_at(&self.data, at),
                    u16_at(&self.data, at.saturating_add(2)),
                ) else {
                    return;
                };
                visit(index, u32::from(offset).saturating_mul(4));
            }
            return;
        }
        // Types of more than 65535 entries are refused when loaded.
        let count = u16::try_from(kind.entry_count).unwrap_or(u16::MAX);
        for index in 0..count {
            if let Some(offset) = entry_offset(&self.data, kind, index) {
                visit(index, offset);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn splits_identifiers() {
        assert_eq!(split(0x7f02_0001), (0x7f, 0x02, 0x0001));
        assert_eq!(split(0x0101_fffe), (0x01, 0x01, 0xfffe));
    }
}
