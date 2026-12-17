// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! What the reader checks once the table is loaded: every entry that a
//! lookup can select, the strings that values use, and the chains of
//! references and parents, for the configuration of the package installer on
//! the reference version.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use droid_strings::Encoding;

use super::anomaly::{Anomaly, AnomalyKind, EntryProblem, ListProblem, Missing};
use super::lookup::{
    Entry, FLAG_CHILDREN_USE_FEATURE_FLAGS, FLAGGED_MAP_ITEM, Lookup, NotFound, check_as_newer,
    read_entry,
};
use super::{
    Config, LONG_STRING_LEN, MANY_TYPES, MAX_PARENT_DEPTH, MAX_REFERENCE_LOOKUPS, MAX_VERSIONS,
    ResourceTable, StringState, TYPE_REFERENCE, TYPE_STRING, Type,
};

const FLAG_COMPLEX: u16 = 0x0001;
const FLAG_COMPACT: u16 = 0x0008;
const VALUE_SIZE: u64 = 8;

/// What a walk along a chain found for a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chain {
    /// Being walked, at this position of the path.
    Walking(usize),
    /// The chain ends after this many lookups, counting this resource.
    Length(u32),
    /// The chain loops, or leads to a loop.
    Loops,
    /// The chain was cut by the reader.
    Cut,
}

/// The next resource of a chain, as the walk sees it.
enum Next {
    /// The chain goes on with this resource.
    Resource(u32),
    /// The chain ends here.
    End,
    /// The chain ends on a resource that does not exist.
    Missing(u32, Missing),
}

/// Makes the anomaly of a resource.
type ResourceKind = fn(u32) -> AnomalyKind;

/// What a type holds, for the anomalies reported once for each type.
#[derive(Default)]
struct PerType {
    invalid: Option<(u32, EntryProblem)>,
    invalid_count: u32,
    compact_complex: Option<u32>,
    unchecked: Option<u32>,
    overread: Option<u32>,
    size_unchecked: Option<u32>,
    checked_as_map: Option<u32>,
    complex_too_small: Option<u32>,
    flagged_items: Option<u32>,
    flagged_overrun: Option<u32>,
}

impl ResourceTable {
    pub(super) fn analyze(&mut self) {
        let mut used_strings: BTreeMap<u32, u64> = BTreeMap::new();
        let mut resources: BTreeSet<u32> = BTreeSet::new();
        self.check_types();
        self.walk_entries(&mut used_strings, &mut resources);
        self.read_strings(used_strings);
        self.check_chains(&resources);
    }

    /// Checks the number of types and versions, the order of sparse entries
    /// and the configurations of each type specification.
    fn check_types(&mut self) {
        let mut found = Vec::new();
        if self.qualified_versions(1, MAX_VERSIONS).is_none() {
            let versions = self
                .qualified_versions(1, usize::MAX)
                .map_or(0, |v| v.len());
            found.push(Anomaly::table(AnomalyKind::ManyVersions {
                versions: u64::try_from(versions).unwrap_or(u64::MAX),
            }));
        }
        for package in &self.packages {
            for spec in package.specs.values() {
                let types = u64::try_from(spec.types.len()).unwrap_or(u64::MAX);
                if types > MANY_TYPES {
                    found.push(Anomaly::at(
                        spec.offset,
                        AnomalyKind::TypeSpecManyTypes { id: spec.id, types },
                    ));
                }
                let mut configs: HashMap<(Config, bool), u64> = HashMap::new();
                for kind in &spec.types {
                    let key = (
                        Config {
                            declared_size: 0,
                            ..kind.config
                        },
                        kind.flagged.is_some(),
                    );
                    if let Some(&first) = configs.get(&key) {
                        found.push(Anomaly::at(
                            kind.offset,
                            AnomalyKind::DuplicateConfig { first },
                        ));
                    } else {
                        configs.insert(key, kind.offset);
                    }
                    if kind.flags & super::FLAG_SPARSE != 0 {
                        let mut previous: Option<u16> = None;
                        let mut position: u32 = 0;
                        let mut unsorted = None;
                        self.each_entry(kind, |index, _| {
                            if unsorted.is_none() && previous.is_some_and(|p| index < p) {
                                unsorted = Some(position);
                            }
                            previous = Some(index);
                            position = position.saturating_add(1);
                        });
                        if let Some(position) = unsorted {
                            found.push(Anomaly::at(
                                kind.offset,
                                AnomalyKind::SparseUnsorted { position },
                            ));
                        }
                    }
                }
            }
        }
        for anomaly in found {
            self.push(anomaly);
        }
    }

    /// Checks every entry that a lookup can select, once for each offset of
    /// each type, and collects the strings that values use and the resources
    /// that have an entry.
    fn walk_entries(&mut self, strings: &mut BTreeMap<u32, u64>, resources: &mut BTreeSet<u32>) {
        let mut found = Vec::new();
        for package in &self.packages {
            for spec in package.specs.values() {
                let kind_byte = spec.id.saturating_add(package.type_id_offset);
                for kind in &spec.types {
                    let mut per_type = PerType::default();
                    let mut seen: HashSet<u32> = HashSet::new();
                    self.each_entry(kind, |index, offset| {
                        let resource = u32::from_be_bytes([
                            package.runtime_id.unwrap_or(package.id),
                            kind_byte,
                            index.to_be_bytes()[0],
                            index.to_be_bytes()[1],
                        ]);
                        resources.insert(resource);
                        if !seen.insert(offset) {
                            return;
                        }
                        let (entry, entry_offset) = read_entry(&self.data, kind, offset);
                        match entry {
                            Err(problem) => {
                                if matches!(
                                    problem,
                                    EntryProblem::MapUnaligned | EntryProblem::MapPastEnd
                                ) && check_as_newer(&self.data, kind, offset) == Some(Ok(()))
                                {
                                    per_type.checked_as_map.get_or_insert(resource);
                                }
                                if per_type.invalid.is_none() {
                                    per_type.invalid = Some((u32::from(index), problem));
                                }
                                per_type.invalid_count = per_type.invalid_count.saturating_add(1);
                            }
                            Ok(Entry::Value {
                                value,
                                flags,
                                value_offset,
                                unchecked,
                                ..
                            }) => {
                                if flags & FLAG_COMPLEX != 0 {
                                    if flags & FLAG_COMPACT != 0 {
                                        per_type.compact_complex.get_or_insert(resource);
                                    } else {
                                        per_type.complex_too_small.get_or_insert(resource);
                                    }
                                }
                                if unchecked {
                                    if value_offset.saturating_add(VALUE_SIZE) > type_end(kind) {
                                        per_type.overread.get_or_insert(resource);
                                    } else if check_as_newer(&self.data, kind, offset)
                                        == Some(Ok(()))
                                    {
                                        per_type.unchecked.get_or_insert(resource);
                                    } else {
                                        per_type.size_unchecked.get_or_insert(resource);
                                    }
                                }
                                if value.data_type == TYPE_STRING {
                                    strings.entry(value.data).or_insert(entry_offset);
                                }
                            }
                            Ok(Entry::Map { flags, count, .. }) => {
                                if flags & FLAG_CHILDREN_USE_FEATURE_FLAGS != 0 {
                                    per_type.flagged_items.get_or_insert(resource);
                                    let size = u64::from(
                                        droid_strings::bytes::u16_at(&self.data, entry_offset)
                                            .unwrap_or(0),
                                    );
                                    let items = entry_offset.saturating_add(size);
                                    if u64::from(count).saturating_mul(FLAGGED_MAP_ITEM)
                                        > type_end(kind).saturating_sub(items)
                                    {
                                        per_type.flagged_overrun.get_or_insert(resource);
                                    }
                                }
                            }
                        }
                    });
                    if let Some((first, problem)) = per_type.invalid {
                        found.push(Anomaly::at(
                            kind.offset,
                            AnomalyKind::EntryInvalid {
                                first,
                                count: per_type.invalid_count,
                                problem,
                            },
                        ));
                    }
                    let kinds: [(Option<u32>, ResourceKind); 8] = [
                        (per_type.compact_complex, |resource| {
                            AnomalyKind::CompactComplex { resource }
                        }),
                        (per_type.unchecked, |resource| {
                            AnomalyKind::EntryValueUnchecked { resource }
                        }),
                        (per_type.overread, |resource| {
                            AnomalyKind::EntryValueOverread { resource }
                        }),
                        (per_type.size_unchecked, |resource| {
                            AnomalyKind::EntryValueSizeUnchecked { resource }
                        }),
                        (per_type.checked_as_map, |resource| {
                            AnomalyKind::EntryValueCheckedAsMap { resource }
                        }),
                        (per_type.complex_too_small, |resource| {
                            AnomalyKind::EntryComplexTooSmall { resource }
                        }),
                        (per_type.flagged_items, |resource| {
                            AnomalyKind::FlaggedMapItems { resource }
                        }),
                        (per_type.flagged_overrun, |resource| {
                            AnomalyKind::FlaggedMapItemsOverrun { resource }
                        }),
                    ];
                    for (resource, make) in kinds {
                        let Some(resource) = resource else { continue };
                        found.push(Anomaly::resource(
                            Some(kind.offset),
                            resource,
                            make(resource),
                        ));
                    }
                }
            }
        }
        for anomaly in found {
            self.push(anomaly);
        }
    }

    /// Decodes the strings that values use, once for each offset, up to the
    /// characters of the string data, which only strings that overlap can
    /// exceed, and within the limit of the reader.
    fn read_strings(&mut self, mut used: BTreeMap<u32, u64>) {
        // Names of flags, which Android reads when it loads the table.
        let mut flag_only: HashSet<u32> = HashSet::new();
        for &(offset, index) in &self.flag_names {
            if let std::collections::btree_map::Entry::Vacant(slot) = used.entry(index) {
                slot.insert(offset);
                flag_only.insert(index);
            }
        }
        let Some(pool) = self.pool() else {
            for index in used.into_keys() {
                self.strings
                    .insert(index, StringState::Unreadable(super::StringProblem::NoPool));
            }
            return;
        };
        let chars = pool.data_chars();
        let budget = self.limits.max_string_units;
        let mut units: u64 = 0;
        let mut by_offset: HashMap<u32, usize> = HashMap::new();
        let mut skipped: u64 = 0;
        let mut truncated_at = None;
        let mut overlap = false;
        let mut states = BTreeMap::new();
        let mut slots = Vec::new();
        let mut found = Vec::new();
        for (index, offset) in used {
            let entry = match pool.entry(index) {
                Ok(entry) => entry,
                Err(problem) => {
                    states.insert(index, StringState::Unreadable(problem));
                    if !flag_only.contains(&index) {
                        found.push(Anomaly::at(
                            offset,
                            AnomalyKind::StringUnreadable { index, problem },
                        ));
                    }
                    continue;
                }
            };
            if let Some(&slot) = by_offset.get(&entry) {
                states.insert(index, StringState::Read(slot));
                continue;
            }
            if truncated_at.is_some() {
                skipped = skipped.saturating_add(1);
                states.insert(index, StringState::Skipped);
                continue;
            }
            match pool.read_entry(entry) {
                Ok(decoded) => {
                    // A string can decode to fewer units than the characters
                    // read and kept for it, after a zero byte: both count.
                    let read = u64::try_from(decoded.key.len())
                        .unwrap_or(u64::MAX)
                        .checked_div(if pool.utf8 { 1 } else { 2 })
                        .unwrap_or(0);
                    let total = units.saturating_add(decoded.units.max(read));
                    // Strings that do not share bytes need, together, at most
                    // the characters of the string data: past them, strings
                    // overlap, whatever the order in which they are read.
                    if total > chars || total > budget {
                        overlap = total > chars;
                        truncated_at = Some(index);
                        skipped = skipped.saturating_add(1);
                        states.insert(index, StringState::Skipped);
                        continue;
                    }
                    units = total;
                    for &encoding in &decoded.encoding {
                        found.push(Anomaly::at(offset, encoding_anomaly(index, encoding)));
                    }
                    if decoded.units >= LONG_STRING_LEN {
                        found.push(Anomaly::at(
                            offset,
                            AnomalyKind::LongString {
                                index,
                                len: decoded.units,
                            },
                        ));
                    }
                    let slot = slots.len();
                    slots.push(decoded);
                    by_offset.insert(entry, slot);
                    states.insert(index, StringState::Read(slot));
                }
                Err(problem) => {
                    states.insert(index, StringState::Unreadable(problem));
                    if !flag_only.contains(&index) {
                        found.push(Anomaly::at(
                            offset,
                            AnomalyKind::StringUnreadable { index, problem },
                        ));
                    }
                }
            }
        }
        // A flag list with a name that Android cannot read, once each.
        let mut lists: Vec<u64> = Vec::new();
        for &(offset, index) in &self.flag_names {
            if matches!(states.get(&index), Some(StringState::Unreadable(_)))
                && !lists.contains(&offset)
            {
                lists.push(offset);
                found.push(Anomaly::at(
                    offset,
                    AnomalyKind::FlagsInvalid {
                        problem: ListProblem::UnreadableName,
                    },
                ));
            }
        }
        if let Some(first) = truncated_at {
            if overlap {
                found.push(Anomaly::table(AnomalyKind::StringsOverlap { first, chars }));
            }
            self.exhausted.strings = Some((first, skipped));
        }
        self.strings = states;
        self.slots = slots;
        for anomaly in found {
            self.push(anomaly);
        }
    }

    /// The next resource of the chain of references from `resource`, for the
    /// reference lookup; and whether the selected entry hides a valid one.
    fn next_reference(&self, resource: u32, visits: &Cell<u64>) -> (Next, bool) {
        let Ok(found) = self.find_counted(resource, Lookup::REFERENCE, false, visits) else {
            return (Next::End, false);
        };
        let entry = match found.entry {
            Ok(entry) => entry,
            Err(_) => {
                let masks = self
                    .find_counted(resource, Lookup::REFERENCE, true, visits)
                    .is_ok_and(|other| other.entry.is_ok());
                return (Next::End, masks);
            }
        };
        let Entry::Value { value, .. } = entry else {
            return (Next::End, false);
        };
        let package_id = self
            .packages
            .get(found.package)
            .and_then(|p| p.runtime_id)
            .unwrap_or(0);
        let value = self.rewrite(value, package_id);
        if value.data_type != TYPE_REFERENCE || value.data == 0 || value.data == resource {
            return (Next::End, false);
        }
        let next = match self.find_counted(value.data, Lookup::REFERENCE, false, visits) {
            Ok(_) => Next::Resource(value.data),
            Err(NotFound::Missing(missing)) => Next::Missing(value.data, missing),
            Err(NotFound::Invalid) => Next::Missing(value.data, Missing::Type),
            Err(NotFound::Package) => Next::End,
        };
        (next, false)
    }

    /// The parent of the map of `resource`, for the reference lookup.
    fn next_parent(&self, resource: u32, visits: &Cell<u64>) -> Next {
        let Ok(found) = self.find_counted(resource, Lookup::REFERENCE, false, visits) else {
            return Next::End;
        };
        let Ok(Entry::Map { parent, .. }) = found.entry else {
            return Next::End;
        };
        if parent == 0 {
            return Next::End;
        }
        match self.find_counted(parent, Lookup::REFERENCE, false, visits) {
            Ok(target) if matches!(target.entry, Ok(Entry::Map { .. })) => Next::Resource(parent),
            // A parent that is not a map, or whose entry Android fails on,
            // makes the map unreadable like a missing one.
            Ok(_) => Next::Missing(parent, Missing::Entry),
            Err(NotFound::Missing(missing)) => Next::Missing(parent, missing),
            Err(NotFound::Invalid) => Next::Missing(parent, Missing::Type),
            Err(NotFound::Package) => Next::End,
        }
    }

    /// Follows the chains of references and of parents of every resource,
    /// each resource once, within the limit of visits of the reader.
    fn check_chains(&mut self, resources: &BTreeSet<u32>) {
        let mut found = Vec::new();
        let visits = Cell::new(0u64);
        let budget = self.limits.max_chain_visits;
        let spent = || visits.get() >= budget;
        let mut references: HashMap<u32, Chain> = HashMap::new();
        let mut parents: HashMap<u32, Chain> = HashMap::new();
        let mut exhausted = false;
        for &resource in resources {
            if spent() {
                exhausted = true;
                break;
            }
            let mut masks = false;
            let complete = walk(
                resource,
                &mut references,
                MAX_REFERENCE_LOOKUPS.saturating_mul(2),
                &spent,
                &mut |current| {
                    let (next, hides) = self.next_reference(current, &visits);
                    if current == resource {
                        masks = hides;
                    }
                    next
                },
                &mut |event| match event {
                    Event::Cycle(at) => found.push(Anomaly::resource(
                        None,
                        at,
                        AnomalyKind::ReferenceCycle { resource: at },
                    )),
                    Event::Missing(at, target, missing) => found.push(Anomaly::resource(
                        None,
                        at,
                        AnomalyKind::ReferenceMissing {
                            resource: at,
                            target,
                            missing,
                        },
                    )),
                    Event::Length(at, length) => {
                        if length == MAX_REFERENCE_LOOKUPS.saturating_add(1) {
                            found.push(Anomaly::resource(
                                None,
                                at,
                                AnomalyKind::ReferenceChainLong { resource: at },
                            ));
                        }
                    }
                    // Twice as many references as Android follows: the chain
                    // is long from here, whatever comes next.
                    Event::Cut(at) => found.push(Anomaly::resource(
                        None,
                        at,
                        AnomalyKind::ReferenceChainLong { resource: at },
                    )),
                },
            );
            exhausted |= !complete;
            if masks {
                found.push(Anomaly::resource(
                    None,
                    resource,
                    AnomalyKind::EntryMasksFallback { resource },
                ));
            }
            let complete = walk(
                resource,
                &mut parents,
                MAX_PARENT_DEPTH,
                &spent,
                &mut |current| self.next_parent(current, &visits),
                &mut |event| match event {
                    Event::Cycle(at) => found.push(Anomaly::resource(
                        None,
                        at,
                        AnomalyKind::ParentCycle { resource: at },
                    )),
                    Event::Missing(at, parent, _) => found.push(Anomaly::resource(
                        None,
                        at,
                        AnomalyKind::ParentMissing {
                            resource: at,
                            parent,
                        },
                    )),
                    // Android follows the chain whatever its length; the
                    // reader stops, which the anomaly says.
                    Event::Cut(at) => found.push(Anomaly::resource(
                        None,
                        at,
                        AnomalyKind::ParentChainLong { resource: at },
                    )),
                    Event::Length(..) => {}
                },
            );
            exhausted |= !complete;
        }
        if exhausted {
            self.exhausted.chains = Some(visits.get());
        }
        for anomaly in found {
            self.push(anomaly);
        }
    }
}

/// What a walk reports.
enum Event {
    /// A cycle, closed at this resource.
    Cycle(u32),
    /// A resource whose next one does not exist.
    Missing(u32, u32, Missing),
    /// The length of the chain from a resource, once known.
    Length(u32, u32),
    /// A walk cut at its maximum length, from this resource.
    Cut(u32),
}

/// Walks the chain from `start` with `next`, at most `max` resources deep,
/// recording what it learns about each resource in `memo`, so that every
/// resource is walked once. Returns `false` if the walk stopped because the
/// budget is spent.
fn walk(
    start: u32,
    memo: &mut HashMap<u32, Chain>,
    max: u32,
    spent: &dyn Fn() -> bool,
    next: &mut dyn FnMut(u32) -> Next,
    report: &mut dyn FnMut(Event),
) -> bool {
    if memo.contains_key(&start) {
        return true;
    }
    let mut path: Vec<u32> = Vec::new();
    let mut current = start;
    let mut complete = true;
    // What the chain is after the last resource of the path.
    let tail = loop {
        if let Some(&state) = memo.get(&current) {
            match state {
                Chain::Walking(position) => {
                    report(Event::Cycle(current));
                    for resource in path.get(position..).unwrap_or_default() {
                        memo.insert(*resource, Chain::Loops);
                    }
                    path.truncate(position);
                    break Chain::Loops;
                }
                done => break done,
            }
        }
        if spent() {
            complete = false;
            break Chain::Cut;
        }
        if u32::try_from(path.len()).unwrap_or(u32::MAX) >= max {
            report(Event::Cut(start));
            break Chain::Cut;
        }
        memo.insert(current, Chain::Walking(path.len()));
        path.push(current);
        match next(current) {
            Next::Resource(resource) => current = resource,
            Next::End => break Chain::Length(0),
            Next::Missing(target, missing) => {
                report(Event::Missing(current, target, missing));
                break Chain::Length(0);
            }
        }
    };
    let mut state = tail;
    for resource in path.into_iter().rev() {
        state = match state {
            Chain::Length(length) => {
                let length = length.saturating_add(1);
                report(Event::Length(resource, length));
                Chain::Length(length)
            }
            other => other,
        };
        memo.insert(resource, state);
    }
    complete
}

/// End of the chunk of a type, in the file.
fn type_end(kind: &Type) -> u64 {
    kind.offset.saturating_add(u64::from(kind.size))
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
