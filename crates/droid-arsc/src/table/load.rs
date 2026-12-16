// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Loading of the chunks, like `LoadedArsc::Load`, `LoadedArsc::LoadTable`
//! and `LoadedPackage::Load`.

use std::collections::{BTreeMap, HashMap, HashSet};

use droid_strings::StringPool;
use droid_strings::bytes::{u8_at, u16_at, u32_at};

use super::anomaly::{
    Anomaly, AnomalyKind, ByNameProblem, ChunkProblem, Container, ListProblem, PackageProblem,
    Pool, PoolIgnored, SpecProblem, TypeProblem,
};
use super::config::{CONFIG_LEN, Config};
use super::{FLAG_OFFSET16, FLAG_SPARSE, Flag, Package, ResourceTable, Spec, Type};

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;
const RES_TABLE_LIBRARY_TYPE: u16 = 0x0203;
const RES_TABLE_OVERLAYABLE_TYPE: u16 = 0x0204;
const RES_TABLE_OVERLAYABLE_POLICY_TYPE: u16 = 0x0205;
const RES_TABLE_STAGED_ALIAS_TYPE: u16 = 0x0206;
const RES_TABLE_FLAGGED: u16 = 0x0207;
const RES_TABLE_FLAG_LIST: u16 = 0x0208;
const RES_TABLE_BY_NAME_MAP_TYPE: u16 = 0x0209;
/// Size of the header of a by-name map, and of each of its entries.
const BY_NAME_HEADER: u16 = 16;
const BY_NAME_ENTRY: u64 = 8;
/// Bounds of the by-name maps of a package in newer versions of Android.
const BY_NAME_MAX_ENTRIES: u64 = 4096;
const BY_NAME_MAX_TARGETS: usize = 10;
/// Characters of the name of a target package that the reader compares.
const BY_NAME_COMPARED: u64 = 1024;

const CHUNK_HEADER: u64 = 8;
const TABLE_HEADER: u16 = 12;
const PACKAGE_HEADER_MIN: u16 = 284;
const PACKAGE_HEADER: u16 = 288;
const SPEC_HEADER: u16 = 16;
const TYPE_HEADER_MIN: u16 = 24;
const LIBRARY_HEADER: u16 = 12;
const LIBRARY_ENTRY: u64 = 260;
const OVERLAYABLE_HEADER: u16 = 1032;
const POLICY_HEADER: u16 = 16;
const ALIAS_HEADER: u16 = 12;
const ALIAS_ENTRY: u64 = 8;
const FLAGGED_HEADER: u16 = 16;
const FRAMEWORK_PACKAGE_ID: u8 = 0x01;
const APP_PACKAGE_ID: u8 = 0x7f;

/// A chunk, as the chunk iterator returns it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Chunk {
    pub(super) offset: u64,
    pub(super) chunk_type: u16,
    pub(super) header_size: u16,
    pub(super) size: u32,
}

impl Chunk {
    const fn data_start(self) -> u64 {
        self.offset.saturating_add(self.header_size as u64)
    }

    const fn end(self) -> u64 {
        self.offset.saturating_add(self.size as u64)
    }

    const fn data_size(self) -> u64 {
        (self.size as u64).saturating_sub(self.header_size as u64)
    }
}

/// How a list of chunks ends.
enum Stop {
    /// The list ends where its container ends.
    Done,
    /// A check fails that makes Android refuse the table.
    Fatal(u64, ChunkProblem),
    /// Android stops the list without failing: a chunk that extends past the
    /// container, or fewer bytes than a header after the last chunk.
    Truncated(u64, u64),
    Trailing(u64, u64),
}

/// Walks the chunks of `[start, end)` like `ChunkIterator`.
fn chunks(data: &[u8], start: u64, end: u64) -> (Vec<Chunk>, Stop) {
    let mut list = Vec::new();
    let mut position = start;
    let mut first = true;
    loop {
        let left = end.saturating_sub(position);
        if left == 0 {
            return (list, Stop::Done);
        }
        if !first {
            // `VerifyNextChunkNonFatal`.
            if left < CHUNK_HEADER {
                return (list, Stop::Trailing(position, left));
            }
            let size = u64::from(u32_at(data, position.saturating_add(4)).unwrap_or(0));
            if size > left {
                return (list, Stop::Truncated(position, left));
            }
        }
        // `VerifyNextChunk`.
        if !position.is_multiple_of(4) {
            return (list, Stop::Fatal(position, ChunkProblem::Unaligned));
        }
        if left < CHUNK_HEADER {
            return (list, Stop::Fatal(position, ChunkProblem::NoRoomForHeader));
        }
        let chunk_type = u16_at(data, position).unwrap_or(0);
        let header_size = u16_at(data, position.saturating_add(2)).unwrap_or(0);
        let size = u32_at(data, position.saturating_add(4)).unwrap_or(0);
        if u64::from(header_size) < CHUNK_HEADER {
            return (list, Stop::Fatal(position, ChunkProblem::HeaderTooSmall));
        }
        if u32::from(header_size) > size {
            return (
                list,
                Stop::Fatal(position, ChunkProblem::HeaderLargerThanChunk),
            );
        }
        if u64::from(size) > left {
            return (list, Stop::Fatal(position, ChunkProblem::PastEnd));
        }
        if (size | u32::from(header_size)) & 3 != 0 {
            return (list, Stop::Fatal(position, ChunkProblem::SizesUnaligned));
        }
        list.push(Chunk {
            offset: position,
            chunk_type,
            header_size,
            size,
        });
        position = position.saturating_add(u64::from(size));
        first = false;
    }
}

/// Reads a UTF-16 name of at most `units` units, up to its first zero, like
/// `ReadUtf16StringFromDevice`.
fn utf16_name(data: &[u8], offset: u64, units: u64) -> String {
    let mut text = Vec::new();
    for i in 0..units {
        let unit = u16_at(data, offset.saturating_add(i.saturating_mul(2))).unwrap_or(0);
        if unit == 0 {
            break;
        }
        text.push(unit);
    }
    String::from_utf16_lossy(&text)
}

/// A type specification under construction, with its flagged types apart.
/// The by-name maps of a package read so far, as newer versions of Android
/// check them.
#[derive(Default)]
struct ByName {
    /// Each target package: its name, and the compile-time identifiers it
    /// maps.
    targets: Vec<(TargetName, HashSet<u32>)>,
    /// Whether a map was refused: newer versions stop loading the package
    /// there.
    refused: bool,
}

/// The name of a target package of a by-name map, as the reader compares it.
#[derive(Debug, PartialEq, Eq)]
enum TargetName {
    /// The bytes of a name of at most [`BY_NAME_COMPARED`] characters.
    Text(Vec<u8>),
    /// A longer name, by its offset in the pool of entry names.
    Long(u32),
}

struct Builder {
    spec: Spec,
    flagged: Vec<Type>,
}

impl ResourceTable {
    /// Reports how a list of chunks ended.
    fn stop(&mut self, container: Container, stop: Stop) {
        match stop {
            Stop::Done => {}
            Stop::Fatal(offset, problem) => {
                if container == Container::Flagged {
                    // The loader of flagged chunks never checks the error of
                    // its iterator: the list just ends.
                    let len = self.data_len().saturating_sub(offset);
                    self.push(Anomaly::at(
                        offset,
                        AnomalyKind::ChunksTruncated { container, len },
                    ));
                } else {
                    self.push(Anomaly::at(
                        offset,
                        AnomalyKind::ChunkInvalid { container, problem },
                    ));
                }
            }
            Stop::Truncated(offset, len) => self.push(Anomaly::at(
                offset,
                AnomalyKind::ChunksTruncated { container, len },
            )),
            Stop::Trailing(offset, len) => self.push(Anomaly::at(
                offset,
                AnomalyKind::TrailingData { container, len },
            )),
        }
    }

    fn data_len(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    /// Whether the header of `chunk` has room for `required` bytes, and
    /// reports it otherwise.
    fn header_fits(&mut self, chunk: Chunk, required: u16) -> bool {
        if chunk.header_size >= required {
            return true;
        }
        self.push(Anomaly::at(
            chunk.offset,
            AnomalyKind::HeaderTooSmall {
                chunk_type: chunk.chunk_type,
                header_size: chunk.header_size,
                required,
            },
        ));
        false
    }

    fn u32(&self, offset: u64) -> u32 {
        u32_at(&self.data, offset).unwrap_or(0)
    }

    pub(super) fn load(&mut self) {
        let len = self.data_len();
        let (list, stop) = chunks(&self.data, 0, len);
        for chunk in list {
            if chunk.chunk_type == RES_TABLE_TYPE {
                self.load_table(chunk);
            } else {
                self.push(Anomaly::at(
                    chunk.offset,
                    AnomalyKind::UnknownChunk {
                        container: Container::File,
                        chunk_type: chunk.chunk_type,
                    },
                ));
            }
        }
        self.stop(Container::File, stop);
        if self.tables == 0 {
            self.push(Anomaly::table(AnomalyKind::TableMissing));
        } else if self.global_pool.is_none() {
            self.push(Anomaly::table(AnomalyKind::StringPoolMissing));
        }
        let mut seen: HashMap<u8, u64> = HashMap::new();
        let ids: Vec<(u8, u64)> = self
            .packages
            .iter()
            .filter(|p| p.id != 0)
            .map(|p| (p.id, p.offset))
            .collect();
        for (id, offset) in ids {
            if seen.insert(id, offset).is_some() {
                self.push(Anomaly::at(offset, AnomalyKind::DuplicatePackageId { id }));
            }
        }
        self.assign_runtime_ids();
    }

    /// Gives each package the identifier that the reference gives it in the
    /// package installer, like `AssetManager2::BuildDynamicRefTable` after the
    /// framework: shared libraries take the identifiers from 0x02 in order,
    /// without checking those that packages take. Reports the libraries that
    /// newer versions of Android, which skip the identifiers that are taken,
    /// treat otherwise.
    fn assign_runtime_ids(&mut self) {
        // Identifiers that newer versions never give a shared library: none,
        // the framework, applications, and those of the packages.
        let mut taken = [false; 256];
        for reserved in [
            0,
            usize::from(FRAMEWORK_PACKAGE_ID),
            usize::from(APP_PACKAGE_ID),
        ] {
            if let Some(slot) = taken.get_mut(reserved) {
                *slot = true;
            }
        }
        for package in &self.packages {
            if let Some(slot) = taken.get_mut(usize::from(package.id)) {
                *slot = true;
            }
        }
        let free = u32::try_from(taken.iter().filter(|taken| !**taken).count()).unwrap_or(0);
        let mut next: u32 = 2;
        let mut libraries: u32 = 0;
        let mut found = Vec::new();
        for package in &mut self.packages {
            if package.id != 0 {
                package.runtime_id = Some(package.id);
                continue;
            }
            libraries = libraries.saturating_add(1);
            package.runtime_id = u8::try_from(next).ok();
            if let Some(id) = package.runtime_id
                && taken.get(usize::from(id)).copied().unwrap_or(false)
            {
                found.push(Anomaly::at(
                    package.offset,
                    AnomalyKind::DynamicIdTaken { id },
                ));
            }
            next = next.saturating_add(1);
        }
        if libraries > free {
            found.push(Anomaly::table(AnomalyKind::DynamicIdsExhausted {
                packages: libraries,
                free,
            }));
        }
        if libraries >= 255 {
            found.push(Anomaly::table(AnomalyKind::DynamicIdOverflow {
                packages: libraries,
            }));
        }
        for anomaly in found {
            self.push(anomaly);
        }
    }

    fn load_table(&mut self, chunk: Chunk) {
        self.tables = self.tables.saturating_add(1);
        if self.tables > 1 {
            self.push(Anomaly::at(chunk.offset, AnomalyKind::TableRepeated));
        }
        if !self.header_fits(chunk, TABLE_HEADER) {
            return;
        }
        let declared = self.u32(chunk.offset.saturating_add(8));
        let mut found: u32 = 0;
        let mut flags: Option<HashSet<u32>> = None;
        let (list, stop) = chunks(&self.data, chunk.data_start(), chunk.end());
        for child in list {
            match child.chunk_type {
                RES_STRING_POOL_TYPE => {
                    if self.global_pool.is_none() {
                        self.global_pool = Some((child.offset, u64::from(child.size)));
                        self.check_pool(child, Pool::Global);
                    } else {
                        self.push(Anomaly::at(
                            child.offset,
                            AnomalyKind::StringPoolIgnored {
                                reason: PoolIgnored::Repeated,
                            },
                        ));
                    }
                }
                RES_TABLE_FLAG_LIST => {
                    if flags.is_some() {
                        self.push(Anomaly::at(
                            child.offset,
                            AnomalyKind::UnknownChunk {
                                container: Container::Table,
                                chunk_type: child.chunk_type,
                            },
                        ));
                    } else {
                        flags = Some(self.load_flag_list(child));
                    }
                }
                RES_TABLE_PACKAGE_TYPE => {
                    found = found.saturating_add(1);
                    if found > declared {
                        self.push(Anomaly::at(
                            child.offset,
                            AnomalyKind::PackageInvalid {
                                problem: PackageProblem::MoreThanDeclared { declared },
                            },
                        ));
                    }
                    self.load_package(child, flags.as_ref());
                }
                chunk_type => self.push(Anomaly::at(
                    child.offset,
                    AnomalyKind::UnknownChunk {
                        container: Container::Table,
                        chunk_type,
                    },
                )),
            }
        }
        self.stop(Container::Table, stop);
        if declared > found {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::PackageCount { declared, found },
            ));
        }
    }

    /// Checks a string pool that Android uses, like `ResStringPool::setTo`.
    fn check_pool(&mut self, chunk: Chunk, pool: Pool) {
        let Some(bytes) =
            droid_strings::bytes::slice(&self.data, chunk.offset, u64::from(chunk.size))
        else {
            return;
        };
        let strings = StringPool::new(bytes);
        let overrun = strings.style_overrun();
        if let Err(problem) = strings.validate(droid_strings::Checks::Current) {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::StringPoolInvalid { pool, problem },
            ));
            if pool == Pool::Global
                && let Some(overrun) = overrun
            {
                let index = overrun.index;
                let kind = if overrun.unchecked {
                    AnomalyKind::StyleOffsetsOverrunUnchecked { index }
                } else {
                    AnomalyKind::StyleOffsetsOverrun { index }
                };
                self.push(Anomaly::at(chunk.offset, kind));
            }
        }
    }

    /// Reads the flag list of a table: the names of its flags, by index in
    /// the global string pool.
    fn load_flag_list(&mut self, chunk: Chunk) -> HashSet<u32> {
        let mut flags = HashSet::new();
        let count = chunk.data_size() / 4;
        if count == 0 {
            return flags;
        }
        let (pool_strings, utf8) = self
            .pool()
            .filter(|pool| pool.validate(droid_strings::Checks::Current).is_ok())
            .map_or((0, false), |pool| (pool.string_count, pool.utf8));
        if pool_strings == 0 {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::FlagsInvalid {
                    problem: ListProblem::EmptyPool,
                },
            ));
            return flags;
        }
        for i in 0..count {
            let index = self.u32(chunk.data_start().saturating_add(i.saturating_mul(4)));
            if flags.insert(index) && utf8 {
                // Decoded with the strings that values use, under their
                // budget: names can overlap like any string.
                self.flag_names.push((chunk.offset, index));
            }
        }
        // `string8At` reads only UTF-8 pools.
        if !utf8 {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::FlagsInvalid {
                    problem: ListProblem::UnreadableName,
                },
            ));
        }
        flags
    }

    #[allow(clippy::too_many_lines)]
    fn load_package(&mut self, chunk: Chunk, flags: Option<&HashSet<u32>>) {
        if !self.header_fits(chunk, PACKAGE_HEADER_MIN) {
            return;
        }
        let raw_id = self.u32(chunk.offset.saturating_add(8));
        let id = match u8::try_from(raw_id) {
            Ok(id) => id,
            Err(_) => {
                self.push(Anomaly::at(
                    chunk.offset,
                    AnomalyKind::PackageIdTooLarge { id: raw_id },
                ));
                // The reader goes on with the low byte.
                u8::try_from(raw_id & 0xff).unwrap_or(0)
            }
        };
        let mut type_id_offset = 0;
        if chunk.header_size >= PACKAGE_HEADER {
            let offset = self.u32(chunk.offset.saturating_add(284));
            match u8::try_from(offset) {
                Ok(offset) => type_id_offset = offset,
                Err(_) => self.push(Anomaly::at(
                    chunk.offset,
                    AnomalyKind::PackageInvalid {
                        problem: PackageProblem::TypeIdOffsetTooLarge { offset },
                    },
                )),
            }
        }
        match id {
            0 => self.push(Anomaly::at(chunk.offset, AnomalyKind::DynamicPackage)),
            FRAMEWORK_PACKAGE_ID => {
                self.push(Anomaly::at(chunk.offset, AnomalyKind::FrameworkPackageId));
            }
            _ => {}
        }
        let name = utf16_name(&self.data, chunk.offset.saturating_add(12), 128);
        let type_strings = chunk
            .offset
            .saturating_add(u64::from(self.u32(chunk.offset.saturating_add(268))));
        let key_strings = chunk
            .offset
            .saturating_add(u64::from(self.u32(chunk.offset.saturating_add(276))));
        let mut package = Package {
            offset: chunk.offset,
            id,
            runtime_id: None,
            name,
            type_id_offset,
            specs: BTreeMap::new(),
            libraries: Vec::new(),
        };
        let mut builders: BTreeMap<u8, Builder> = BTreeMap::new();
        let mut types_pool = false;
        let mut keys_pool = false;
        let mut keys: Option<(u64, u64)> = None;
        let mut by_name = ByName::default();
        let mut overlayables: HashSet<String> = HashSet::new();
        let (list, stop) = chunks(&self.data, chunk.data_start(), chunk.end());
        for child in list {
            match child.chunk_type {
                RES_STRING_POOL_TYPE => {
                    if child.offset == type_strings {
                        types_pool = true;
                        self.check_pool(child, Pool::Types);
                    } else if child.offset == key_strings {
                        keys_pool = true;
                        keys = Some((child.offset, u64::from(child.size)));
                        self.check_pool(child, Pool::Keys);
                    } else {
                        self.push(Anomaly::at(
                            child.offset,
                            AnomalyKind::StringPoolIgnored {
                                reason: PoolIgnored::Unidentified,
                            },
                        ));
                    }
                }
                RES_TABLE_TYPE_SPEC_TYPE => self.load_spec(child, type_id_offset, &mut builders),
                RES_TABLE_TYPE_TYPE => self.load_type(child, None, &mut builders),
                RES_TABLE_FLAGGED => self.load_flagged(child, flags, &mut builders),
                RES_TABLE_LIBRARY_TYPE => self.load_library(child, &mut package),
                RES_TABLE_OVERLAYABLE_TYPE => self.load_overlayable(child, &mut overlayables),
                RES_TABLE_BY_NAME_MAP_TYPE => {
                    if !by_name.refused {
                        let kind = match self.by_name_problem(child, keys, &mut by_name) {
                            Some(problem) => {
                                by_name.refused = true;
                                AnomalyKind::ByNameMapInvalid { problem }
                            }
                            None => AnomalyKind::ByNameMap,
                        };
                        self.push(Anomaly::at(child.offset, kind));
                    }
                }
                RES_TABLE_STAGED_ALIAS_TYPE => {
                    if id == FRAMEWORK_PACKAGE_ID {
                        self.load_aliases(child);
                    } else {
                        self.push(Anomaly::at(child.offset, AnomalyKind::StagedAliasIgnored));
                    }
                }
                chunk_type => self.push(Anomaly::at(
                    child.offset,
                    AnomalyKind::UnknownChunk {
                        container: Container::Package,
                        chunk_type,
                    },
                )),
            }
        }
        self.stop(Container::Package, stop);
        if !types_pool {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::PackagePoolMissing { pool: Pool::Types },
            ));
        }
        if !keys_pool {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::PackagePoolMissing { pool: Pool::Keys },
            ));
        }
        for (id, builder) in builders {
            let mut spec = builder.spec;
            let mut types = builder.flagged;
            types.append(&mut spec.types);
            spec.types = types;
            package.specs.insert(id, spec);
        }
        self.packages.push(package);
    }

    /// Checks a by-name map like newer versions of Android do when they read
    /// it (`LoadedPackage::Load`), against the maps of the package read
    /// before it, and records its entries.
    fn by_name_problem(
        &self,
        chunk: Chunk,
        keys: Option<(u64, u64)>,
        by_name: &mut ByName,
    ) -> Option<ByNameProblem> {
        if chunk.header_size < BY_NAME_HEADER {
            return Some(ByNameProblem::HeaderTooSmall);
        }
        let target = self.u32(chunk.offset.saturating_add(8));
        let count = u64::from(self.u32(chunk.offset.saturating_add(12)));
        if count > BY_NAME_MAX_ENTRIES {
            return Some(ByNameProblem::TooManyEntries);
        }
        if chunk.data_size() / BY_NAME_ENTRY < count {
            return Some(ByNameProblem::EntriesPastEnd);
        }
        // Android reads the names from the pool of entry names as it stands
        // when it meets the map: empty if that pool comes later.
        let pool = keys.and_then(|(offset, len)| {
            droid_strings::bytes::slice(&self.data, offset, len).map(StringPool::new)
        });
        // Names are compared on their first characters only, so that many
        // small maps cannot make the reader decode a long name each time: a
        // longer name is told apart by its offset in the pool.
        let target = pool.as_ref().and_then(|pool| {
            let entry = pool.entry(target).ok()?;
            let probe = pool.probe_entry(entry, BY_NAME_COMPARED).ok()?;
            match probe.key {
                Some(key) if key.is_empty() => None,
                Some(key) => Some(TargetName::Text(key)),
                None => Some(TargetName::Long(entry)),
            }
        });
        let Some(target) = target else {
            return Some(ByNameProblem::EmptyTarget);
        };
        let position = match by_name.targets.iter().position(|(name, _)| *name == target) {
            Some(position) => position,
            None => {
                if by_name.targets.len() >= BY_NAME_MAX_TARGETS {
                    return Some(ByNameProblem::TooManyTargets);
                }
                by_name.targets.push((target, HashSet::new()));
                by_name.targets.len().saturating_sub(1)
            }
        };
        let (_, ids) = by_name.targets.get_mut(position)?;
        let held = u64::try_from(ids.len()).unwrap_or(u64::MAX);
        if held.saturating_add(count) > BY_NAME_MAX_ENTRIES {
            return Some(ByNameProblem::TooManyForTarget);
        }
        for index in 0..count {
            let at = chunk
                .data_start()
                .saturating_add(index.saturating_mul(BY_NAME_ENTRY));
            let id = self.u32(at);
            if pool
                .as_ref()
                .and_then(|pool| pool.entry(self.u32(at.saturating_add(4))).ok())
                .and_then(|entry| pool.as_ref()?.probe_entry(entry, 1).ok())
                .is_none_or(|probe| probe.key.as_ref().is_some_and(Vec::is_empty))
            {
                return Some(ByNameProblem::EmptyName);
            }
            if !ids.insert(id) {
                return Some(ByNameProblem::DuplicateId);
            }
        }
        None
    }

    fn load_spec(
        &mut self,
        chunk: Chunk,
        type_id_offset: u8,
        builders: &mut BTreeMap<u8, Builder>,
    ) {
        if !self.header_fits(chunk, SPEC_HEADER) {
            return;
        }
        let id = u8_at(&self.data, chunk.offset.saturating_add(8)).unwrap_or(0);
        let entry_count = self.u32(chunk.offset.saturating_add(12));
        let problem = if id == 0 {
            Some(SpecProblem::IdZero)
        } else if u16::from(type_id_offset).saturating_add(u16::from(id)) > 255 {
            Some(SpecProblem::IdOutOfRange)
        } else if entry_count > 0xffff {
            Some(SpecProblem::TooManyEntries)
        } else if u64::from(entry_count).saturating_mul(4) > chunk.data_size() {
            Some(SpecProblem::FlagsPastEnd)
        } else {
            None
        };
        if let Some(problem) = problem {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::TypeSpecInvalid { id, problem },
            ));
            return;
        }
        if chunk.header_size != SPEC_HEADER {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::TypeSpecFlagsOffset {
                    header_size: chunk.header_size,
                },
            ));
        }
        if builders.contains_key(&id) {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::TypeSpecRepeated { id },
            ));
            return;
        }
        builders.insert(
            id,
            Builder {
                spec: Spec {
                    offset: chunk.offset,
                    id,
                    entry_count,
                    types: Vec::new(),
                },
                flagged: Vec::new(),
            },
        );
    }

    fn load_type(
        &mut self,
        chunk: Chunk,
        flagged: Option<Flag>,
        builders: &mut BTreeMap<u8, Builder>,
    ) {
        if !self.header_fits(chunk, TYPE_HEADER_MIN) {
            return;
        }
        let id = u8_at(&self.data, chunk.offset.saturating_add(8)).unwrap_or(0);
        let flags = u8_at(&self.data, chunk.offset.saturating_add(9)).unwrap_or(0);
        let entry_count = self.u32(chunk.offset.saturating_add(12));
        let entries_start = self.u32(chunk.offset.saturating_add(16));
        let offsets_start = u64::from(chunk.header_size);
        let entries = u64::from(entries_start);
        let offset_size: u64 = if flags & FLAG_OFFSET16 != 0 { 2 } else { 4 };
        let problem = if id == 0 {
            Some(TypeProblem::IdZero)
        } else if entry_count > 0xffff {
            Some(TypeProblem::TooManyEntries)
        } else if offsets_start > entries
            || entries.saturating_sub(offsets_start)
                < offset_size.saturating_mul(u64::from(entry_count))
        {
            Some(TypeProblem::OffsetsOverlapEntries)
        } else if entries_start > chunk.size {
            Some(TypeProblem::EntriesPastEnd)
        } else if entries_start & 3 != 0 {
            Some(TypeProblem::EntriesUnaligned)
        } else if !builders.contains_key(&id) {
            Some(TypeProblem::NoSpec)
        } else {
            None
        };
        if let Some(problem) = problem {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::TypeInvalid { id, problem },
            ));
            return;
        }
        let config_offset = chunk.offset.saturating_add(20);
        let (config, past_end) = Config::read(&self.data, config_offset);
        let room = offsets_start.saturating_sub(20);
        if u64::from(config.declared_size).min(CONFIG_LEN) > room {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::ConfigSize {
                    declared: config.declared_size,
                    room,
                    past_end,
                },
            ));
        }
        if flags & FLAG_SPARSE != 0 && flags & FLAG_OFFSET16 != 0 {
            self.push(Anomaly::at(chunk.offset, AnomalyKind::SparseOffset16));
        }
        let Some(builder) = builders.get_mut(&id) else {
            return;
        };
        if entry_count > builder.spec.entry_count {
            let spec_count = builder.spec.entry_count;
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::EntriesPastSpec {
                    entry_count,
                    spec_count,
                },
            ));
        }
        if let Some(flag) = &flagged {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::FlaggedType {
                    flag: flag.index,
                    negated: flag.negated,
                },
            ));
        }
        let kind = Type {
            offset: chunk.offset,
            size: chunk.size,
            header_size: chunk.header_size,
            flags,
            entry_count,
            entries_start,
            config,
            flagged,
        };
        if flagged.is_some() {
            builder.flagged.push(kind);
        } else {
            builder.spec.types.push(kind);
        }
    }

    fn load_flagged(
        &mut self,
        chunk: Chunk,
        flags: Option<&HashSet<u32>>,
        builders: &mut BTreeMap<u8, Builder>,
    ) {
        if !self.header_fits(chunk, FLAGGED_HEADER) {
            return;
        }
        let index = self.u32(chunk.offset.saturating_add(8));
        let negated = u8_at(&self.data, chunk.offset.saturating_add(12)).unwrap_or(0) != 0;
        if !flags.is_some_and(|flags| flags.contains(&index)) {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::FlagsInvalid {
                    problem: ListProblem::UnknownFlag,
                },
            ));
            return;
        }
        let flag = Flag { index, negated };
        let (list, stop) = chunks(&self.data, chunk.data_start(), chunk.end());
        for child in list {
            if child.chunk_type == RES_TABLE_TYPE_TYPE {
                self.load_type(child, Some(flag), builders);
            } else {
                self.push(Anomaly::at(
                    child.offset,
                    AnomalyKind::UnknownChunk {
                        container: Container::Flagged,
                        chunk_type: child.chunk_type,
                    },
                ));
            }
        }
        self.stop(Container::Flagged, stop);
    }

    fn list_invalid(&mut self, chunk: Chunk, problem: ListProblem) {
        self.push(Anomaly::at(
            chunk.offset,
            AnomalyKind::ListInvalid {
                chunk_type: chunk.chunk_type,
                problem,
            },
        ));
    }

    fn load_library(&mut self, chunk: Chunk, package: &mut Package) {
        if !self.header_fits(chunk, LIBRARY_HEADER) {
            return;
        }
        let count = u64::from(self.u32(chunk.offset.saturating_add(8)));
        if chunk.data_size() / LIBRARY_ENTRY < count {
            self.list_invalid(chunk, ListProblem::TooManyEntries);
            return;
        }
        for i in 0..count {
            let entry = chunk
                .data_start()
                .saturating_add(i.saturating_mul(LIBRARY_ENTRY));
            let id = self.u32(entry);
            if id >= 255 {
                self.list_invalid(chunk, ListProblem::PackageIdTooLarge);
                return;
            }
            let name = utf16_name(&self.data, entry.saturating_add(4), 128);
            package.libraries.push((id, name));
        }
    }

    fn load_overlayable(&mut self, chunk: Chunk, names: &mut HashSet<String>) {
        if !self.header_fits(chunk, OVERLAYABLE_HEADER) {
            return;
        }
        let name = utf16_name(&self.data, chunk.offset.saturating_add(8), 256);
        if !names.insert(name) {
            self.list_invalid(chunk, ListProblem::DuplicateName);
            return;
        }
        let (list, stop) = chunks(&self.data, chunk.data_start(), chunk.end());
        for child in list {
            if child.chunk_type == RES_TABLE_OVERLAYABLE_POLICY_TYPE {
                if !self.header_fits(child, POLICY_HEADER) {
                    continue;
                }
                let count = u64::from(self.u32(child.offset.saturating_add(12)));
                if child.data_size() / 4 < count {
                    self.list_invalid(child, ListProblem::TooManyEntries);
                }
            } else {
                self.push(Anomaly::at(
                    child.offset,
                    AnomalyKind::UnknownChunk {
                        container: Container::Overlayable,
                        chunk_type: child.chunk_type,
                    },
                ));
            }
        }
        self.stop(Container::Overlayable, stop);
    }

    fn load_aliases(&mut self, chunk: Chunk) {
        if !self.header_fits(chunk, ALIAS_HEADER) {
            return;
        }
        let declared = self.u32(chunk.offset.saturating_add(8));
        let count = u64::from(declared);
        let room = chunk.data_size() / ALIAS_ENTRY;
        if room < count {
            self.push(Anomaly::at(
                chunk.offset,
                AnomalyKind::StagedAliasOverrun { declared, room },
            ));
            return;
        }
        let mut finalized = HashSet::new();
        let mut staged = HashSet::new();
        for i in 0..count {
            let entry = chunk
                .data_start()
                .saturating_add(i.saturating_mul(ALIAS_ENTRY));
            if !finalized.insert(self.u32(entry.saturating_add(4))) {
                self.list_invalid(chunk, ListProblem::RepeatedFinalized);
                return;
            }
            if !staged.insert(self.u32(entry)) {
                self.list_invalid(chunk, ListProblem::RepeatedStaged);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(chunk_type: u16, header_size: u16, size: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&chunk_type.to_le_bytes());
        bytes.extend_from_slice(&header_size.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.resize(usize::try_from(size).unwrap(), 0);
        bytes
    }

    #[test]
    fn walks_chunks_like_the_chunk_iterator() {
        let mut data = chunk(1, 8, 16);
        data.extend(chunk(2, 8, 8));
        let (list, stop) = chunks(&data, 0, 24);
        assert_eq!(list.len(), 2);
        assert!(matches!(stop, Stop::Done));
        // Fewer than 8 bytes after the last chunk.
        data.extend([0; 4]);
        let (list, stop) = chunks(&data, 0, 28);
        assert_eq!(list.len(), 2);
        assert!(matches!(stop, Stop::Trailing(24, 4)));
        // A later chunk past the end stops the list without failing.
        let mut data = chunk(1, 8, 8);
        data.extend(chunk(2, 8, 8));
        data[12..16].copy_from_slice(&64u32.to_le_bytes());
        let (list, stop) = chunks(&data, 0, 16);
        assert_eq!(list.len(), 1);
        assert!(matches!(stop, Stop::Truncated(8, 8)));
        // The first chunk past the end is fatal.
        let (list, stop) = chunks(&data, 8, 16);
        assert!(list.is_empty());
        assert!(matches!(stop, Stop::Fatal(8, ChunkProblem::PastEnd)));
        // A header smaller than 8 bytes is fatal.
        let mut data = chunk(1, 8, 8);
        data[2] = 4;
        let (_, stop) = chunks(&data, 0, 8);
        assert!(matches!(stop, Stop::Fatal(0, ChunkProblem::HeaderTooSmall)));
    }
}
