// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! What an anomaly means for an Android device, shared by every format that
//! DROID reads.
//!
//! Each parser reports its own kinds of anomaly, with codes of its own, but
//! qualifies all of them with the same five impacts, computed for an
//! up-to-date Android.

#![forbid(unsafe_code)]

/// What an anomaly means for an Android device.
///
/// The impacts name what Android does with the input being analyzed (an
/// archive, or a document stored in it such as the binary XML manifest) and
/// with its items (the entries of an archive, the nodes and values of a
/// document). A manifest that Android refuses makes the application
/// impossible to install, which is reported as [`Impact::InputRejected`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Impact {
    /// Android refuses the whole input: it does not open the archive, or it
    /// refuses the document, so that the application cannot be installed as
    /// it is.
    InputRejected,
    /// Android accepts the input, but fails on one of its items: when it
    /// accesses an entry of the archive, or when it reads a node or a value
    /// of the document.
    ItemRejected,
    /// Android accepts the construction, but a general-purpose reader sees
    /// different content, or fails. This is the signature of most
    /// anti-analysis tricks.
    Divergence,
    /// Android and general-purpose readers agree, but the construction is
    /// hostile or very unusual.
    Suspicious,
    /// Worth recording, with no effect on how the input is read.
    Informational,
}

impl Impact {
    /// Stable identifier of the impact.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InputRejected => "input_rejected",
            Self::ItemRejected => "item_rejected",
            Self::Divergence => "divergence",
            Self::Suspicious => "suspicious",
            Self::Informational => "informational",
        }
    }
}

/// A code that DROID no longer reports.
///
/// Codes are stable: a code is never renamed, and a code that DROID stops
/// reporting is never given to another kind. Each format lists the codes it
/// retired, so that its catalog says what became of them and a test refuses
/// any kind that would take one back. From the first release on, the release
/// notes list the codes retired since the previous one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retired {
    /// The code, as reports carried it.
    pub code: &'static str,
    /// When it was retired, as a date (`YYYY-MM-DD`).
    pub retired: &'static str,
    /// What the reports carry instead: other codes, an analysis status (a
    /// limit of a reader, for instance, makes an analysis incomplete rather
    /// than reporting an anomaly), or both, in plain words.
    pub replaced_by: &'static str,
    /// Why it was retired.
    pub reason: &'static str,
}

/// A published version of Android, as the source of AOSP tags it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version {
    /// The tag, such as `android-security-17.0.0_r4`.
    pub tag: &'static str,
    /// The branch that carries it, such as `android17-security-release`.
    pub branch: &'static str,
    /// The commit of `platform/frameworks/base` at the tag, abbreviated.
    pub commit: &'static str,
}

/// The version of Android whose behavior the impacts describe: the last
/// security tag of the highest version of Android that has a public security
/// branch.
pub const REFERENCE: Version = Version {
    tag: "android-security-17.0.0_r4",
    branch: "android17-security-release",
    commit: "e76635fd8ff4",
};

/// Android 17 QPR2, published as a platform release before any security tag
/// contains it.
pub const ANDROID_17_QPR2: Version = Version {
    tag: "android-17.0.0_r2",
    branch: "android17-qpr2-release",
    commit: "008444ab4b0b",
};

/// Whether another version of Android is newer or older than the
/// [reference](REFERENCE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Relation {
    /// Published after the reference, which does not contain it yet.
    Newer,
    /// A former reference, still updated by the monthly bulletins.
    Older,
}

impl Relation {
    /// Stable identifier.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Newer => "newer",
            Self::Older => "older",
        }
    }
}

/// What sets another version of Android apart from the reference for a
/// construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// One of the two versions refuses what the other accepts, or reads it
    /// more strictly: a fix, whichever version carries it. As long as such a
    /// version is in use, a construction that the reference accepts is at
    /// least a [divergence](Impact::Divergence).
    Fix,
    /// The other version understands a format, a flag or a chunk that the
    /// reference does not know. Files that the official build tools write in
    /// that format are sound, and the construction is informational, unless
    /// the way the reference reads it is shown to be dangerous.
    Format,
}

impl Change {
    /// Stable identifier.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Fix => "fix",
            Self::Format => "format",
        }
    }
}

/// How a published version of Android other than the reference treats the
/// construction of an anomaly kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OtherVersion {
    /// The version.
    pub version: Version,
    /// Whether it is newer or older than the reference.
    pub relation: Relation,
    /// Whether it differs by a fix or by a format.
    pub change: Change,
    /// The impact that the construction would have if this version were the
    /// reference.
    pub impact: Impact,
}

#[cfg(test)]
mod tests {
    use super::Impact;

    #[test]
    fn codes_are_stable() {
        let codes = [
            (Impact::InputRejected, "input_rejected"),
            (Impact::ItemRejected, "item_rejected"),
            (Impact::Divergence, "divergence"),
            (Impact::Suspicious, "suspicious"),
            (Impact::Informational, "informational"),
        ];
        for (impact, code) in codes {
            assert_eq!(impact.code(), code);
        }
    }
}
