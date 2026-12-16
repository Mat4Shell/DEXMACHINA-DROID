// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! References to resources, resolved through the resource table the way the
//! package installer resolves the values it reads.
//!
//! The package installer reads the manifest with a configuration where only
//! the version of Android is set, and resolves references with
//! `AssetManager2::ResolveReference`. A value can therefore depend on the
//! version of the device, from the minimum SDK version of the application to
//! the reference, and on whether the device shows the types of flagged
//! chunks. [`Resolver`] resolves a reference for each of these lookups: the
//! reference is resolved when all of them give the same value, and reported
//! with the values it takes otherwise.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use droid_arsc::table::{
    End, Failure, Lookup, ResourceTable, TYPE_ATTRIBUTE, TYPE_DYNAMIC_REFERENCE, TYPE_NULL,
    TYPE_REFERENCE, TYPE_STRING, Value, Version,
};
use droid_axml::xml::XmlDocument;
use droid_report::{Finding, Resolved, Unresolved};

use crate::model::{ManifestModel, TargetSdk};
use crate::rules::{self, Context};

/// The most versions of Android, qualified by the table, that a reference is
/// resolved for. A table that qualifies more is reported by an anomaly of the
/// table (`arsc.table.many_versions`), and leaves its references unresolved.
pub use droid_arsc::table::MAX_VERSIONS;

/// The most values reported for a reference that resolves differently
/// depending on the configuration, and the most files reported for the
/// network security configuration.
pub const MAX_VALUES: usize = 16;

/// The packages and types that the lookups of all the resolutions of a
/// manifest may visit, in total. A lookup visits every type of its type
/// specification, so that without this budget a manifest of many references
/// to a table of many types would multiply the work of both.
///
/// The budget measures the work of DROID, not a property of the package: it
/// produces no anomaly. A reference that it leaves unresolved has the reason
/// [`Reason::Budget`], the analysis says that the budget was spent, and the
/// rules read the reference as unresolved, at the worst case, so that a
/// package cannot hide a finding by spending the budget.
pub const MAX_VISITS: u64 = 1 << 22;

/// The configuration flags that `TypedArray.getNonConfigurationString`
/// refuses: the native bits that `ActivityInfo.CONFIG_NATIVE_BITS` maps,
/// every one but the version.
pub const NATIVE_CONFIG_BITS: u32 = 0x0003_7bff;

/// Data type of a boolean.
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_FIRST_COLOR_INT: u8 = 0x1c;
const TYPE_LAST_COLOR_INT: u8 = 0x1f;

/// Why a reference is not resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reason {
    /// The package has no resource table.
    NoTable,
    /// Android refuses or cannot read the resource table, so that the
    /// package is not installed.
    TableRejected,
    /// The resource is in a package that the table does not have: the
    /// framework, or a shared library.
    OtherPackage,
    /// The resource does not exist in the table.
    Missing,
    /// The lookup selects an entry that Android fails on.
    InvalidEntry,
    /// The resolution ends on a map, on a reference to itself, or after the
    /// 21 lookups that Android makes: the package installer reads a
    /// reference.
    NotAValue,
    /// The value is a string of the global pool that Android cannot read.
    UnreadableString,
    /// The value depends on the version of Android.
    VariesByVersion,
    /// The value depends on whether the device shows flagged resources.
    VariesByFlags,
    /// The table qualifies more versions of Android than DROID resolves for.
    TooManyVersions,
    /// DROID stopped before it could resolve the reference: the resolutions
    /// of the manifest spent their budget of lookups ([`MAX_VISITS`]), for
    /// one of the lookups of this reference at least, or the value is a
    /// string of the global pool that the reader of the table left
    /// undecoded, its limits being reached.
    Budget,
}

impl Reason {
    /// Stable code of the reason.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoTable => "no_table",
            Self::TableRejected => "table_rejected",
            Self::OtherPackage => "other_package",
            Self::Missing => "missing",
            Self::InvalidEntry => "invalid_entry",
            Self::NotAValue => "not_a_value",
            Self::UnreadableString => "unreadable_string",
            Self::VariesByVersion => "varies_by_version",
            Self::VariesByFlags => "varies_by_flags",
            Self::TooManyVersions => "too_many_versions",
            Self::Budget => "budget",
        }
    }
}

/// What a reference resolves to, for the package installer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The same value for every lookup.
    Resolved {
        /// The value, `TYPE_NULL` for `@null`.
        value: Value,
        /// The configurations it varies with, as `TypedArray` sees them: the
        /// union over the lookups.
        flags: u32,
    },
    /// No value, or different values depending on the lookup.
    Unresolved {
        /// Why.
        reason: Reason,
        /// The values, with the lookups they hold for, when they differ.
        values: Vec<String>,
    },
}

/// The result of one lookup, compared between lookups.
type Single = Result<(String, Value, u32), Reason>;

/// Resolves references to resources through a resource table.
#[derive(Debug)]
pub struct Resolver<'t> {
    table: &'t ResourceTable,
    package: u8,
    lookups: Option<Vec<Lookup>>,
    outcomes: RefCell<BTreeMap<u32, Outcome>>,
    config_null: RefCell<BTreeSet<u32>>,
    visits: Cell<u64>,
    budget: u64,
}

impl<'t> Resolver<'t> {
    /// A resolver for the devices from `min_sdk` to the reference, with a
    /// budget of [`MAX_VISITS`].
    pub fn new(table: &'t ResourceTable, min_sdk: u16) -> Self {
        Self::with_budget(table, min_sdk, MAX_VISITS)
    }

    /// A resolver whose lookups visit at most about `budget` packages and
    /// types in total: a resolution started within the budget completes.
    pub fn with_budget(table: &'t ResourceTable, min_sdk: u16, budget: u64) -> Self {
        let package = table
            .packages()
            .first()
            .map_or(0x7f, |package| package.runtime_id.unwrap_or(package.id));
        let lookups = table.versions(min_sdk, MAX_VERSIONS).map(|versions| {
            let flags: &[bool] = if table.has_flagged_types() {
                &[true, false]
            } else {
                &[true]
            };
            versions
                .into_iter()
                .filter(|version| *version <= Version::REFERENCE)
                .flat_map(|version| {
                    flags
                        .iter()
                        .map(move |&flagged| Lookup { version, flagged })
                })
                .collect()
        });
        Self {
            table,
            package,
            lookups,
            outcomes: RefCell::new(BTreeMap::new()),
            config_null: RefCell::new(BTreeSet::new()),
            visits: Cell::new(0),
            budget,
        }
    }

    /// The packages and types visited so far.
    pub fn visits(&self) -> u64 {
        self.visits.get()
    }

    /// Whether the budget is spent: references not resolved yet stay
    /// unresolved.
    pub fn exhausted(&self) -> bool {
        self.visits.get() >= self.budget
    }

    /// The table.
    pub const fn table(&self) -> &'t ResourceTable {
        self.table
    }

    /// The lookups made for each reference; `None` when the table qualifies
    /// more than [`MAX_VERSIONS`] versions.
    pub fn lookups(&self) -> Option<&[Lookup]> {
        self.lookups.as_deref()
    }

    /// Resolves the reference `reference`, read in the manifest.
    pub fn resolve(&self, reference: u32) -> Outcome {
        if let Some(outcome) = self.outcomes.borrow().get(&reference) {
            return outcome.clone();
        }
        let outcome = self.compute(reference);
        self.outcomes
            .borrow_mut()
            .insert(reference, outcome.clone());
        outcome
    }

    /// The outcomes of the references resolved so far.
    pub fn outcomes(&self) -> BTreeMap<u32, Outcome> {
        self.outcomes.borrow().clone()
    }

    /// Records that `TypedArray.getNonConfigurationString` read the value of
    /// `reference` as null, because it varies with the configuration.
    pub(crate) fn note_config_null(&self, reference: u32) {
        self.config_null.borrow_mut().insert(reference);
    }

    /// The value of a resolved reference, as the report shows it.
    pub fn describe_outcome(&self, reference: u32) -> Option<String> {
        let Outcome::Resolved { value, flags } = self.resolve(reference) else {
            return None;
        };
        let text = self.describe(value);
        Some(if self.config_null.borrow().contains(&reference) {
            format!(
                "null: getNonConfigurationString refuses {text}, which varies with the \
                 configuration (flags 0x{flags:x})"
            )
        } else {
            text
        })
    }

    fn compute(&self, reference: u32) -> Outcome {
        let Some(lookups) = &self.lookups else {
            return Outcome::Unresolved {
                reason: Reason::TooManyVersions,
                values: Vec::new(),
            };
        };
        let start = self.table.rewrite(
            Value {
                data_type: TYPE_REFERENCE,
                data: reference,
            },
            self.package,
        );
        let singles: Vec<(Lookup, Single)> = lookups
            .iter()
            .map(|&lookup| (lookup, self.single(start, lookup)))
            .collect();
        // A lookup that the budget stopped leaves the value unknown for its
        // version: the reference is not resolved, whatever the other lookups
        // gave, and does not vary for a reason DROID knows.
        if singles
            .iter()
            .any(|(_, single)| matches!(single, Err(Reason::Budget)))
        {
            return Outcome::Unresolved {
                reason: Reason::Budget,
                values: Vec::new(),
            };
        }
        let Some((_, first)) = singles.first() else {
            return Outcome::Unresolved {
                reason: Reason::TooManyVersions,
                values: Vec::new(),
            };
        };
        let same = |a: &Single, b: &Single| match (a, b) {
            (Ok((x, _, fx)), Ok((y, _, fy))) => {
                x == y && (fx & NATIVE_CONFIG_BITS == 0) == (fy & NATIVE_CONFIG_BITS == 0)
            }
            (Err(x), Err(y)) => x == y,
            _ => false,
        };
        if singles.iter().all(|(_, single)| same(single, first)) {
            return match first {
                Ok((_, value, _)) => Outcome::Resolved {
                    value: *value,
                    flags: singles
                        .iter()
                        .filter_map(|(_, single)| single.as_ref().ok())
                        .fold(0, |flags, (_, _, more)| flags | more),
                },
                Err(reason) => Outcome::Unresolved {
                    reason: *reason,
                    values: Vec::new(),
                },
            };
        }
        let by_version = singles.iter().any(|(a, x)| {
            singles
                .iter()
                .any(|(b, y)| a.flagged == b.flagged && !same(x, y))
        });
        let mut groups: Vec<(&Single, Vec<Lookup>)> = Vec::new();
        for (lookup, single) in &singles {
            match groups.iter_mut().find(|(known, _)| same(known, single)) {
                Some((_, lookups)) => lookups.push(*lookup),
                None => groups.push((single, vec![*lookup])),
            }
        }
        let flagged = self.lookups.as_ref().is_some_and(|lookups| {
            lookups.iter().any(|lookup| lookup.flagged)
                && lookups.iter().any(|lookup| !lookup.flagged)
        });
        let mut values: Vec<String> = groups
            .iter()
            .take(MAX_VALUES)
            .map(|(single, lookups)| {
                let value = match single {
                    Ok((text, ..)) => text.clone(),
                    Err(reason) => format!("unresolved ({})", reason.code()),
                };
                let on: Vec<String> = lookups
                    .iter()
                    .map(|lookup| {
                        if !flagged {
                            lookup.version.to_string()
                        } else if lookup.flagged {
                            format!("{} with flagged resources", lookup.version)
                        } else {
                            format!("{} without flagged resources", lookup.version)
                        }
                    })
                    .collect();
                format!("{value} on {}", on.join(", "))
            })
            .collect();
        if groups.len() > MAX_VALUES {
            values.push(format!(
                "and {} other values",
                groups.len().saturating_sub(MAX_VALUES)
            ));
        }
        Outcome::Unresolved {
            reason: if by_version {
                Reason::VariesByVersion
            } else {
                Reason::VariesByFlags
            },
            values,
        }
    }

    fn single(&self, start: Value, lookup: Lookup) -> Single {
        if self.exhausted() {
            return Err(Reason::Budget);
        }
        let resolved = self.table.resolve_counted(start, lookup, &self.visits);
        let value = match resolved.end {
            End::Value => resolved.value,
            // `RetrieveAttributes` turns `@null` back into a null value.
            End::Reference if resolved.value.data == 0 => Value {
                data_type: TYPE_NULL,
                data: 0,
            },
            End::Reference | End::Limit => return Err(Reason::NotAValue),
            End::Failed(Failure::Package(_)) => return Err(Reason::OtherPackage),
            End::Failed(Failure::Missing(..)) => return Err(Reason::Missing),
            End::Failed(Failure::Invalid(..)) => return Err(Reason::InvalidEntry),
        };
        match value.data_type {
            // A reference to a shared library, which Android translates with
            // the libraries it loads with the package.
            TYPE_DYNAMIC_REFERENCE | TYPE_REFERENCE => Err(Reason::OtherPackage),
            TYPE_STRING if self.table.string(value.data).is_none() => {
                if self.table.string_skipped(value.data) {
                    Err(Reason::Budget)
                } else {
                    Err(Reason::UnreadableString)
                }
            }
            _ => Ok((self.describe(value), value, resolved.flags)),
        }
    }

    /// A value of the table, as the report shows it.
    pub fn describe(&self, value: Value) -> String {
        let data = value.data;
        match value.data_type {
            TYPE_NULL if data == 1 => "@empty".to_string(),
            TYPE_NULL => "@null".to_string(),
            TYPE_STRING => self.table.string(data).map_or_else(
                || format!("string {data} of the global pool"),
                |text| format!("{text:?}"),
            ),
            TYPE_REFERENCE => format!("@0x{data:08x}"),
            TYPE_DYNAMIC_REFERENCE => format!("@0x{data:08x} (shared library)"),
            TYPE_ATTRIBUTE => format!("?0x{data:08x}"),
            TYPE_INT_BOOLEAN => if data != 0 { "true" } else { "false" }.to_string(),
            TYPE_INT_DEC => i32::from_ne_bytes(data.to_ne_bytes()).to_string(),
            TYPE_INT_HEX => format!("0x{data:x}"),
            TYPE_FLOAT => f32::from_bits(data).to_string(),
            TYPE_DIMENSION => {
                let unit = match data & 0xf {
                    0 => "px",
                    1 => "dp",
                    2 => "sp",
                    3 => "pt",
                    4 => "in",
                    5 => "mm",
                    _ => return format!("dimension 0x{data:08x}"),
                };
                format!("{}{unit}", complex_to_float(data))
            }
            TYPE_FRACTION => {
                let unit = match data & 0xf {
                    0 => "%",
                    1 => "%p",
                    _ => return format!("fraction 0x{data:08x}"),
                };
                format!("{}{unit}", complex_to_float(data) * 100.0)
            }
            TYPE_FIRST_COLOR_INT..=TYPE_LAST_COLOR_INT => format!("#{data:08x}"),
            other => format!("type 0x{other:02x}, data 0x{data:08x}"),
        }
    }

    /// The values of `reference` in every configuration of the table, which
    /// an application reads at run time with its own configuration: each as
    /// its configuration and its value. `None` with more than
    /// [`MAX_VALUES`] values.
    pub fn values_in_all_configs(&self, reference: u32) -> Option<Vec<(String, String)>> {
        let start = self.table.rewrite(
            Value {
                data_type: TYPE_REFERENCE,
                data: reference,
            },
            self.package,
        );
        Some(
            self.table
                .values_in_all_configs(start.data, MAX_VALUES)?
                .into_iter()
                .map(|(config, value)| (config.to_string(), self.describe(value)))
                .collect(),
        )
    }
}

/// `TypedValue.complexToFloat`: the signed 24-bit mantissa of a dimension or
/// a fraction, scaled by its radix.
fn complex_to_float(data: u32) -> f64 {
    let mantissa = f64::from(i32::from_ne_bytes((data & 0xffff_ff00).to_ne_bytes()));
    let radix = match (data >> 4) & 0x3 {
        0 => 8,
        1 => 15,
        2 => 23,
        _ => 31,
    };
    mantissa / f64::from(1_u32 << radix)
}

/// The resource table of a package, as far as the evaluation of the rules
/// is concerned.
#[derive(Debug, Clone, Copy)]
pub enum Table<'t> {
    /// The package has no resource table.
    Absent,
    /// The entry of the resource table cannot be read.
    Unreadable,
    /// The resource table, read.
    Read(&'t ResourceTable),
}

/// The findings of the rules, with what the resolution of references changed.
#[derive(Debug, Clone, Default)]
pub struct Evaluation {
    /// The findings, evaluated with the references resolved where they can
    /// be.
    pub findings: Vec<Finding>,
    /// Findings that were incomplete without the resource table, and are
    /// complete with it.
    pub completed: usize,
    /// Findings that were incomplete without the resource table, and no
    /// longer hold once their references are resolved.
    pub dismissed: usize,
    /// Findings that hold only once references are resolved.
    pub added: usize,
    /// Whether the resolutions spent their budget, leaving references
    /// unresolved.
    pub budget_exhausted: bool,
}

impl Evaluation {
    /// The number of findings that remain incomplete.
    pub fn incomplete(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| !finding.complete())
            .count()
    }
}

/// The minimum SDK version the references are resolved from.
fn min_sdk(model: &ManifestModel) -> u16 {
    match &model.min_sdk {
        Some(TargetSdk::Version(version)) => u16::try_from(*version).unwrap_or(1).max(1),
        // A codename is a preview of the next version.
        Some(TargetSdk::Codename(_)) => Version::REFERENCE.sdk,
        _ => 1,
    }
}

/// Builds the model of `document` and evaluates the rules on it, with the
/// references resolved through `table`.
pub fn evaluate(
    document: &XmlDocument,
    table: Table<'_>,
    context: &Context<'_>,
) -> (ManifestModel, Evaluation) {
    let plain = ManifestModel::new(document);
    let mut first = Vec::new();
    rules::evaluate(&plain, context, &mut |finding| first.push(finding));
    let table = match table {
        Table::Read(table) if table.android_accepts() => table,
        Table::Read(_) | Table::Absent | Table::Unreadable => {
            let reason = if matches!(table, Table::Absent) {
                Reason::NoTable
            } else {
                Reason::TableRejected
            };
            for finding in &mut first {
                // A string left undecoded keeps its own reason.
                for unresolved in finding.unresolved.iter_mut().filter(|u| u.string.is_none()) {
                    unresolved.reason = Some(reason.code());
                }
            }
            let evaluation = Evaluation {
                findings: first,
                ..Evaluation::default()
            };
            return (plain, evaluation);
        }
    };
    let resolver = Resolver::new(table, min_sdk(&plain));
    let model = ManifestModel::with_resolver(document, &resolver);
    let mut second = Vec::new();
    rules::evaluate(&model, context, &mut |finding| second.push(finding));

    let mut evaluation = Evaluation::default();
    let mut used = vec![false; first.len()];
    let mut places: HashMap<Place<'_>, Vec<usize>> = HashMap::new();
    for (index, finding) in first.iter().enumerate() {
        places.entry(place(finding)).or_default().push(index);
    }
    for mut finding in second {
        let matched = matching(&first, &places, &used, &finding);
        if let Some(index) = matched {
            if let Some(slot) = used.get_mut(index) {
                *slot = true;
            }
            if let Some(before) = first.get(index) {
                if !before.complete() && finding.complete() {
                    evaluation.completed = evaluation.completed.saturating_add(1);
                }
                finding.resolved = resolved(&resolver, before, &finding);
            }
        } else {
            evaluation.added = evaluation.added.saturating_add(1);
        }
        for unresolved in &mut finding.unresolved {
            annotate(&resolver, unresolved);
        }
        evaluation.findings.push(finding);
    }
    evaluation.dismissed = first
        .iter()
        .zip(&used)
        .filter(|(finding, used)| !**used && !finding.complete())
        .count();
    evaluation.budget_exhausted = resolver.exhausted();
    (model, evaluation)
}

/// The key that pairs a finding of the two evaluations: its rule, element
/// and attribute.
type Place<'f> = (&'static str, Option<usize>, Option<&'f str>, Option<usize>);

fn place(finding: &Finding) -> Place<'_> {
    (
        finding.rule,
        finding.evidence.element_index,
        finding.evidence.attribute.as_deref(),
        finding.evidence.attribute_index,
    )
}

/// The finding of the first evaluation that `finding` comes from: one at the
/// same place not paired yet, the one with the same message first.
fn matching(
    first: &[Finding],
    places: &HashMap<Place<'_>, Vec<usize>>,
    used: &[bool],
    finding: &Finding,
) -> Option<usize> {
    let candidates = places.get(&place(finding))?;
    let free = |index: &&usize| !used.get(**index).copied().unwrap_or(true);
    candidates
        .iter()
        .filter(free)
        .find(|&&index| {
            first
                .get(index)
                .is_some_and(|b| b.message == finding.message)
        })
        .or_else(|| candidates.iter().find(free))
        .copied()
}

/// The references that `before` depended on and that `after` no longer
/// does, with their resolved values.
fn resolved(resolver: &Resolver<'_>, before: &Finding, after: &Finding) -> Vec<Resolved> {
    let mut list: Vec<Resolved> = after.resolved.clone();
    // Strings left undecoded are not references: the table settles none.
    for unresolved in before.unresolved.iter().filter(|u| u.string.is_none()) {
        let still = after.unresolved.iter().any(|remaining| {
            remaining.reference == unresolved.reference
                && remaining.attribute == unresolved.attribute
        });
        if still
            || list.iter().any(|known| {
                known.reference == unresolved.reference && known.attribute == unresolved.attribute
            })
        {
            continue;
        }
        if let Some(value) = resolver.describe_outcome(unresolved.reference) {
            list.push(Resolved {
                attribute: unresolved.attribute.clone(),
                reference: unresolved.reference,
                value,
            });
        }
    }
    list
}

/// Says why a reference is not resolved, and the values it takes.
fn annotate(resolver: &Resolver<'_>, unresolved: &mut Unresolved) {
    // A string left undecoded is not a reference: it keeps its own reason.
    if unresolved.string.is_some() {
        return;
    }
    match resolver.resolve(unresolved.reference) {
        Outcome::Unresolved { reason, values } => {
            unresolved.reason = Some(reason.code());
            unresolved.values = values;
        }
        // Resolved, but the rule could not use the value: the reference
        // stays unresolved for it.
        Outcome::Resolved { .. } => {
            unresolved.reason = Some(Reason::NotAValue.code());
        }
    }
}
