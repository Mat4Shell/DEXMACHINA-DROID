// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Protection levels of permissions, and what they mean for a third-party
//! application.

use std::collections::HashMap;

use crate::framework::{PERMISSIONS, PROTECTED_BROADCASTS};
use crate::model::DeclaredPermission;
use crate::value::{Pending, Val};

const MASK_BASE: i32 = 0xf;
const NORMAL: i32 = 0;
const DANGEROUS: i32 = 1;
const SIGNATURE: i32 = 2;
const SIGNATURE_OR_SYSTEM: i32 = 3;
const INTERNAL: i32 = 4;
const FLAG_APPOP: i32 = 0x40;

/// What a protection level means for an application signed by someone else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    /// `dangerous`: granted at runtime by the user.
    Dangerous,
    /// A special access (`appop`), granted by the user in the settings.
    SpecialAccess,
    /// `signature` or `internal`: not granted to an application signed by
    /// someone else, except through specific flags (privileged, role...).
    Signature,
    /// `normal`: granted at install time to any application that asks.
    Normal,
    /// A base level that Android does not define.
    Undefined,
}

impl Category {
    /// The category of a protection level.
    pub const fn of(level: i32) -> Self {
        match level & MASK_BASE {
            DANGEROUS => Self::Dangerous,
            _ if level & FLAG_APPOP != 0 => Self::SpecialAccess,
            SIGNATURE | SIGNATURE_OR_SYSTEM | INTERNAL => Self::Signature,
            NORMAL => Self::Normal,
            _ => Self::Undefined,
        }
    }

    /// Whether any application can obtain the permission, possibly with the
    /// consent of the user.
    pub const fn obtainable(self) -> bool {
        !matches!(self, Self::Signature)
    }

    /// Stable identifier of the category.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Dangerous => "dangerous",
            Self::SpecialAccess => "special_access",
            Self::Signature => "signature",
            Self::Normal => "normal",
            Self::Undefined => "undefined",
        }
    }
}

/// The names of the protection level, such as `signature|privileged`.
pub fn describe_level(level: i32) -> String {
    const FLAGS: [(i32, &str); 27] = [
        (0x10, "privileged"),
        (0x20, "development"),
        (0x40, "appop"),
        (0x80, "pre23"),
        (0x100, "installer"),
        (0x200, "verifier"),
        (0x400, "preinstalled"),
        (0x800, "setup"),
        (0x1000, "instant"),
        (0x2000, "runtime"),
        (0x4000, "oem"),
        (0x8000, "vendorPrivileged"),
        (0x1_0000, "textClassifier"),
        (0x2_0000, "wellbeing"),
        (0x4_0000, "documenter"),
        (0x8_0000, "configurator"),
        (0x10_0000, "incidentReportApprover"),
        (0x20_0000, "appPredictor"),
        (0x40_0000, "module"),
        (0x80_0000, "companion"),
        (0x100_0000, "retailDemo"),
        (0x200_0000, "recents"),
        (0x400_0000, "role"),
        (0x800_0000, "knownSigner"),
        (0x1000_0000, "0x10000000"),
        (0x2000_0000, "0x20000000"),
        (0x4000_0000, "0x40000000"),
    ];
    let base = match level & MASK_BASE {
        NORMAL => "normal".to_string(),
        DANGEROUS => "dangerous".to_string(),
        SIGNATURE => "signature".to_string(),
        SIGNATURE_OR_SYSTEM => "signatureOrSystem".to_string(),
        INTERNAL => "internal".to_string(),
        other => format!("{other:#x}"),
    };
    let mut parts = vec![base];
    parts.extend(
        FLAGS
            .iter()
            .filter(|(flag, _)| level & flag != 0)
            .map(|(_, name)| (*name).to_string()),
    );
    if level < 0 {
        parts.push("0x80000000".to_string());
    }
    parts.join("|")
}

/// The declarations of a permission by the framework: protection level and
/// the feature flag each depends on.
pub fn framework_declarations(name: &str) -> &'static [(&'static str, i32, Option<&'static str>)] {
    let start = PERMISSIONS.partition_point(|&(n, _, _)| n < name);
    let end = PERMISSIONS.partition_point(|&(n, _, _)| n <= name);
    PERMISSIONS.get(start..end).unwrap_or(&[])
}

/// Whether the framework declares `action` as a protected broadcast, which
/// only the system can send.
pub fn is_protected_broadcast(action: &str) -> bool {
    PROTECTED_BROADCASTS.binary_search(&action).is_ok()
}

/// Who declares a permission, as far as the analysis of one package can
/// tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Declaration {
    /// The framework, with these protection levels (more than one when the
    /// declaration depends on a feature flag).
    Framework(Vec<i32>),
    /// The application itself.
    Application(Val<i32>),
    /// Neither: another application must declare it, and the first one
    /// installed that declares it decides its protection level.
    Undeclared,
}

/// The permissions that the application declares, by name: the first
/// declaration of each name.
pub struct Declared<'a> {
    by_name: HashMap<&'a str, &'a Val<i32>>,
    /// Permissions the application declares under a name that is a string
    /// left undecoded: each may be any permission.
    pub unknown: Vec<Pending>,
}

impl<'a> Declared<'a> {
    /// Indexes `declared`.
    pub fn new(declared: &'a [DeclaredPermission]) -> Self {
        let mut by_name = HashMap::new();
        let mut unknown = Vec::new();
        for permission in declared {
            if let Some(name) = permission.name.value.known().and_then(Option::as_deref) {
                by_name
                    .entry(name)
                    .or_insert(&permission.protection_level.value);
            } else if let Some(pending) = permission.name.value.pending() {
                unknown.push(pending);
            }
        }
        Self { by_name, unknown }
    }
}

impl Declaration {
    /// Who declares `name`: the application if it does, otherwise the
    /// framework.
    pub fn of(name: &str, declared: &Declared<'_>) -> Self {
        if let Some(level) = declared.by_name.get(name) {
            return Self::Application((*level).clone());
        }
        let framework = framework_declarations(name);
        if framework.is_empty() {
            Self::Undeclared
        } else {
            Self::Framework(framework.iter().map(|&(_, level, _)| level).collect())
        }
    }

    /// The category that matters for protection: the weakest of the
    /// declarations, `None` when the level is unknown.
    pub fn weakest(&self) -> Option<Category> {
        match self {
            Self::Framework(levels) => levels
                .iter()
                .map(|&level| Category::of(level))
                .min_by_key(|c| c.obtainable_rank()),
            Self::Application(Val::Known(level)) => Some(Category::of(*level)),
            Self::Application(_) | Self::Undeclared => None,
        }
    }

    /// The protection levels as the report shows them.
    pub fn describe(&self) -> String {
        match self {
            Self::Framework(levels) => levels
                .iter()
                .map(|&level| describe_level(level))
                .collect::<Vec<_>>()
                .join(" or "),
            Self::Application(Val::Known(level)) => describe_level(*level),
            Self::Application(Val::Unresolved(pending)) => pending.to_string(),
            Self::Application(Val::Invalid(reason)) => reason.to_string(),
            Self::Undeclared => "undeclared".to_string(),
        }
    }
}

impl Category {
    /// Rank for choosing the weakest category: lower is weaker.
    const fn obtainable_rank(self) -> u8 {
        match self {
            Self::Normal | Self::Undefined => 0,
            Self::SpecialAccess => 1,
            Self::Dangerous => 2,
            Self::Signature => 3,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Category, describe_level, framework_declarations};

    #[test]
    fn categorizes_protection_levels() {
        assert_eq!(Category::of(0), Category::Normal);
        assert_eq!(Category::of(1), Category::Dangerous);
        assert_eq!(Category::of(0x1001), Category::Dangerous);
        assert_eq!(Category::of(0x12), Category::Signature);
        assert_eq!(Category::of(0x42), Category::SpecialAccess);
        assert_eq!(Category::of(0x4), Category::Signature);
        assert_eq!(Category::of(0x7), Category::Undefined);
        assert_eq!(describe_level(0x12), "signature|privileged");
        assert_eq!(describe_level(0x8c2), "signature|appop|pre23|setup");
    }

    #[test]
    fn knows_the_framework_permissions() {
        let camera = framework_declarations("android.permission.CAMERA");
        assert_eq!(camera.len(), 1);
        assert_eq!(Category::of(camera[0].1), Category::Dangerous);
        let internet = framework_declarations("android.permission.INTERNET");
        assert_eq!(Category::of(internet[0].1), Category::Normal);
        let overlay = framework_declarations("android.permission.SYSTEM_ALERT_WINDOW");
        assert_eq!(Category::of(overlay[0].1), Category::SpecialAccess);
        let install = framework_declarations("android.permission.INSTALL_PACKAGES");
        assert_eq!(Category::of(install[0].1), Category::Signature);
        assert!(framework_declarations("com.example.permission.X").is_empty());
    }
}
