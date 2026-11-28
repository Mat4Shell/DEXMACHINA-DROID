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
/// For an archive, the impact describes how Android opens it and reads its
/// entries. For a document stored in it, such as the binary XML manifest, it
/// describes how Android reads that document: a manifest that Android refuses
/// makes the application impossible to install, which is reported as
/// [`Impact::ArchiveRejected`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Impact {
    /// Android refuses to open the archive, or refuses the document, so that
    /// the application cannot be installed as it is.
    ArchiveRejected,
    /// The archive opens, but Android fails when it accesses this entry; or
    /// the document is accepted, but Android fails when it reads this node or
    /// value.
    EntryRejected,
    /// Android accepts the construction, but a general-purpose reader sees
    /// different content, or fails. This is the signature of most
    /// anti-analysis tricks.
    Divergence,
    /// Android and general-purpose readers agree, but the construction is
    /// hostile or very unusual.
    Suspicious,
    /// Worth recording, with no effect on how the archive or the document is
    /// read.
    Informational,
}

impl Impact {
    /// Stable identifier of the impact.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ArchiveRejected => "archive_rejected",
            Self::EntryRejected => "entry_rejected",
            Self::Divergence => "divergence",
            Self::Suspicious => "suspicious",
            Self::Informational => "informational",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Impact;

    #[test]
    fn codes_are_stable() {
        let codes = [
            (Impact::ArchiveRejected, "archive_rejected"),
            (Impact::EntryRejected, "entry_rejected"),
            (Impact::Divergence, "divergence"),
            (Impact::Suspicious, "suspicious"),
            (Impact::Informational, "informational"),
        ];
        for (impact, code) in codes {
            assert_eq!(impact.code(), code);
        }
    }
}
