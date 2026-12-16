// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Typed anomalies found while reading an archive.
//!
//! An anomaly is a construction that Android rejects, that Android reads
//! differently from a general-purpose ZIP reader, or that is unusual enough to
//! deserve the attention of an analyst. Anomalies never stop the parser on
//! their own: the archive is still exposed as Android would see it, and as far
//! as possible beyond the point where Android would give up.

use std::fmt;

pub use droid_anomaly::{Change, Impact, OtherVersion, Relation};

use super::component::Component;

/// The local header field that disagrees with the central directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalField {
    /// CRC-32 of the uncompressed data.
    Crc32,
    /// Compressed size.
    CompressedSize,
    /// Uncompressed size.
    UncompressedSize,
}

/// The components an anomaly kind is reported for. This is the only place
/// where they are decided: the reader derives the component of every anomaly
/// it reports from the [scope](AnomalyKind::scope) of its kind, and the
/// anomaly catalog describes the same scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The whole archive, read by the ZIP library that all components share:
    /// no component.
    Archive,
    /// The whole archive, for one component.
    ArchiveIn(Component),
    /// An entry, for the component that reads it
    /// ([`Component::for_entry`]).
    Entry,
    /// An entry, for the component that reads it, and once more for the JAR
    /// signature verifier when that component is another one: the verifier
    /// digests every entry and reads its content in its own way.
    EntryAndJarSignature,
    /// An entry, always for the same component, whatever reads the entry: a
    /// component that scans entry names can react to an entry it does not
    /// read.
    EntryIn(Component),
}

impl Scope {
    /// Whether the kinds of this scope concern an entry rather than the whole
    /// archive.
    pub const fn is_entry(self) -> bool {
        matches!(
            self,
            Self::Entry | Self::EntryAndJarSignature | Self::EntryIn(_)
        )
    }

    /// The components an anomaly of this scope is reported for, about an
    /// entry read by `reader`, or about the whole archive when `reader` is
    /// `None`. `None` in the result stands for the shared ZIP library.
    pub fn components(self, reader: Option<Component>) -> Vec<Option<Component>> {
        match (self, reader) {
            (Self::Archive, _) => vec![None],
            (Self::ArchiveIn(component) | Self::EntryIn(component), _) => vec![Some(component)],
            (Self::Entry, reader) => vec![reader],
            (Self::EntryAndJarSignature, Some(Component::JarSignature)) => {
                vec![Some(Component::JarSignature)]
            }
            (Self::EntryAndJarSignature, reader) => {
                vec![reader, Some(Component::JarSignature)]
            }
        }
    }

    /// Every component an anomaly of this scope can be reported for,
    /// whatever reads the entry.
    pub fn possible_components(self) -> Vec<Option<Component>> {
        match self {
            Self::Archive | Self::ArchiveIn(_) | Self::EntryIn(_) => self.components(None),
            Self::Entry | Self::EntryAndJarSignature => Component::ENTRY_READERS
                .iter()
                .map(|&component| Some(component))
                .collect(),
        }
    }

    /// Whether an anomaly of this scope may name `component`, about an entry
    /// read by `reader` (`None` for the whole archive).
    pub fn allows(self, component: Option<Component>, reader: Option<Component>) -> bool {
        self.is_entry() == reader.is_some() && self.components(reader).contains(&component)
    }
}

/// The kind of an anomaly, with the values that characterize it.
///
/// Offsets are absolute positions in the input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AnomalyKind {
    /// The end of central directory record plus its comment does not end
    /// exactly at the end of the input: data was appended after the archive,
    /// or the comment length points past the end.
    EocdLengthMismatch {
        /// Where the record and its declared comment end.
        declared_end: u64,
        /// Length of the input.
        actual_len: u64,
    },
    /// Other end of central directory signatures were found before the one
    /// Android selects. A reader that searches differently may select one of
    /// them and see another archive.
    EocdMultipleCandidates {
        /// Offsets of the other signatures, closest to the end first.
        offsets: Vec<u64>,
    },
    /// The archive has a non-empty comment.
    EocdComment {
        /// Length of the comment, in bytes.
        len: u64,
    },
    /// The multi-disk fields of the end of central directory record are not
    /// those of a single-disk archive. Android ignores them; some readers
    /// reject the archive.
    EocdMultiDisk {
        /// Number of this disk.
        disk: u32,
        /// Disk where the central directory starts.
        cd_disk: u32,
        /// Entries declared on this disk.
        entries_on_disk: u64,
        /// Entries declared in total.
        entries_total: u64,
    },
    /// The archive uses the ZIP64 end of central directory. Android's
    /// APK Signature Scheme v2 and v3 verifiers reject ZIP64 archives.
    Zip64,
    /// A ZIP64 marker in the end of central directory record made Android
    /// look for a ZIP64 locator that is not there. A 65535-byte comment is
    /// enough to trigger this. Other readers use the classic record.
    Zip64LocatorMissing,
    /// The classic end of central directory record and the ZIP64 record
    /// disagree on a value that is not a ZIP64 marker.
    Zip64EocdMismatch,
    /// The central directory declares no entry. Android refuses empty
    /// archives.
    EmptyArchive,
    /// The input does not start with a local file header. Android requires
    /// one at offset zero, so prepended data makes it reject the archive.
    PrefixData {
        /// Length of the data before the first local header.
        len: u64,
    },
    /// The input starts with the DEX magic (`dex\n`) and the archive behind
    /// it keeps the layout that a reader trusting the declared offsets
    /// opens: the central directory is at its declared offset, under a
    /// classic end of central directory record. Reported with
    /// [`PrefixData`](Self::PrefixData).
    ///
    /// ART decides how to open a file from its first four bytes
    /// (`DexFile::Open`): a file that starts with `PK` is read as a ZIP
    /// archive, one that starts with the DEX magic is loaded as a DEX file,
    /// so ART runs the prefix instead of the archive's `classes.dex`, while
    /// the readers that verify the archive see the ZIP entries. This is the
    /// construction of two vulnerabilities:
    ///
    /// - CVE-2017-13156 ("Janus"), on Android 5.0 to 8.0 (5.1.1 to 8.0 in
    ///   the bulletin), fixed by the Android 2017-12-01 security patch level
    ///   and in Android 8.1: the package installer opened the archive with a
    ///   ZIP library that accepted data before the first local header, and the
    ///   JAR signature (v1) does not cover that data, so a DEX file prepended
    ///   to a signed APK kept its signature. APK Signature Scheme v2, checked
    ///   from Android 7.0, covers every byte of the file. The fix makes the ZIP
    ///   library reject any archive that does not start with a local header.
    ///   The ZIP library of these versions did not read ZIP64 and did not
    ///   compensate for shifted offsets, which is why both are excluded here.
    /// - CVE-2024-40673, on Android 12 to 14, fixed by the Android 2024-10-01
    ///   security patch level and by the ART module update of the same month:
    ///   `java.util.zip.ZipFile`, used when an application verifies and loads
    ///   code dynamically, accepted archives that start with neither a local
    ///   header nor an end of central directory record. No exploit chain has
    ///   been published for this vulnerability: the link is inferred from the
    ///   public fix, which makes `java.util.zip.ZipFile` reject such archives,
    ///   and from ART loading a file that starts with the DEX magic as a DEX
    ///   file. It cannot point at a harmless construction: an archive that
    ///   starts with the DEX magic is, by construction, a file that is both a
    ///   DEX file and a ZIP archive, which no legitimate APK is.
    ///
    /// The impact is [`Impact::InputRejected`]: an up-to-date ZIP library
    /// refuses the archive, like any [`PrefixData`](Self::PrefixData). Whether
    /// the prefix is a DEX file that ART accepts (version, size, checksum) is
    /// not checked.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2017-13156 ("Janus"): Android 5.0 to 8.0 (5.1.1 to 8.0 in the
    ///   bulletin), fixed by the 2017-12-01 security patch level and in
    ///   Android 8.1.
    /// - CVE-2024-40673: Android 12 to 14, fixed by the 2024-10-01 security
    ///   patch level and by the ART module update of the same month.
    DexPrefix,
    /// The input starts with the DEX magic (`dex\n`), but the archive behind
    /// it is located only by a reader that compensates for prepended data
    /// ([`OffsetsShifted`](Self::OffsetsShifted)) or that reads ZIP64.
    /// Reported with [`PrefixData`](Self::PrefixData).
    ///
    /// `java.util.zip.ZipFile` computes where the archive starts from the end
    /// of central directory record and reads ZIP64, so on Android 12 to 14
    /// before the 2024-10-01 security patch level, or the ART module update
    /// of the same month, it opens such a file while ART loads the prefix as
    /// a DEX file: CVE-2024-40673 (see [`DexPrefix`](Self::DexPrefix)). The
    /// package installer of Android 5.0 to 8.0 did not open it, so it is not
    /// a construction of CVE-2017-13156. The impact is
    /// [`Impact::InputRejected`].
    ///
    /// No exploit chain has been published for CVE-2024-40673: the link is
    /// inferred from the public fix, which makes `java.util.zip.ZipFile`
    /// reject any archive that starts with neither a local header nor an end
    /// of central directory record, and from ART loading a file that starts
    /// with the DEX magic as a DEX file. It cannot point at a harmless
    /// construction: an archive that starts with the DEX magic is, by
    /// construction, a file that is both a DEX file and a ZIP archive, which
    /// no legitimate APK is.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2024-40673: Android 12 to 14, fixed by the 2024-10-01 security
    ///   patch level and by the ART module update of the same month.
    DexPrefixRelocated,
    /// The central directory is not where the end of central directory says,
    /// but is found further, as if the archive had been prepended with
    /// `delta` bytes without adjusting its offsets. Android rejects it; some
    /// readers compensate and open it. Every offset of the archive has been
    /// shifted by `delta` to keep reading.
    OffsetsShifted {
        /// Number of prepended bytes.
        delta: u64,
    },
    /// More central directory records follow the number of entries declared
    /// by the end of central directory. Android ignores them; a reader that
    /// walks the whole central directory sees extra entries.
    HiddenCentralRecords {
        /// Number of extra records.
        count: u64,
    },
    /// Bytes remain in the central directory after the declared entries, and
    /// they are not central directory records.
    CentralDirectoryTrailingBytes {
        /// Number of bytes.
        len: u64,
    },
    /// The central directory is not immediately followed by the end of
    /// central directory record. Android's APK Signature Scheme v2 and v3
    /// verifiers reject such archives.
    CentralDirectoryGap {
        /// Offset of the gap.
        offset: u64,
        /// Length of the gap.
        len: u64,
    },
    /// Bytes before the central directory that belong to no entry and are not
    /// the APK Signing Block. Zero-filled gaps are usually alignment padding,
    /// for instance before the APK Signing Block.
    UnaccountedData {
        /// Offset of the bytes.
        offset: u64,
        /// Number of bytes.
        len: u64,
        /// Whether all the bytes are zero.
        zero_filled: bool,
    },
    /// Local file header signatures found in bytes that belong to no entry of
    /// the central directory. A streaming reader, which follows local headers,
    /// sees entries that Android does not.
    HiddenLocalHeaders {
        /// Offset of the bytes that contain them.
        offset: u64,
        /// Number of signatures found.
        count: u64,
    },
    /// The bytes before the central directory end with the APK Signing Block
    /// magic, but its size fields are inconsistent.
    SigningBlockMalformed,
    /// Two entries have the same name. Android refuses the archive; other
    /// readers keep one or the other.
    ///
    /// This is the construction of CVE-2013-4787 ("Master Key", Android bug
    /// 8219321), on Android 1.6 to 4.2, fixed in Android 4.3: the JAR
    /// signature verifier read the archive with `java.util.zip.ZipFile`,
    /// which kept the last entry of each name, while the code that installs
    /// and loads the application (the ZIP readers of Dalvik and of the
    /// framework) found the first one. An entry placed before a signed entry
    /// of the same name was installed without being verified. Every name was
    /// affected, and the fix rejects any duplicate. Names are compared byte
    /// by byte, like the native readers; names whose bytes differ but that
    /// decode to the same Java string are not reported.
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2013-4787 ("Master Key"): Android 1.6 to 4.2, fixed in
    ///   Android 4.3.
    DuplicateName {
        /// Index of the first entry with this name.
        first: usize,
    },
    /// Two entry names differ only by ASCII case. They collide on
    /// case-insensitive file systems. Common in applications whose resource
    /// names were shortened by an obfuscator.
    CaseCollision {
        /// Index of the first entry with this name.
        first: usize,
    },
    /// The name contains a NUL byte or is not UTF-8 by Android's definition.
    /// Android refuses the archive.
    InvalidName,
    /// The name passes Android's permissive UTF-8 check (overlong forms,
    /// surrogates, five-byte sequences) but is not valid UTF-8.
    NameNotStrictUtf8,
    /// The entry has an empty name.
    EmptyName,
    /// The name is at least [`LONG_NAME_LEN`](super::LONG_NAME_LEN) bytes
    /// long, or one of its path components is longer than
    /// [`LONG_NAME_COMPONENT_LEN`](super::LONG_NAME_COMPONENT_LEN) bytes.
    /// Android's native library installer skips such names, except 65535-byte
    /// names on devices without the fix for CVE-2026-58995 (see
    /// [`NameLengthOverflow`](Self::NameLengthOverflow)), and no file system
    /// can hold them.
    LongName {
        /// Length of the name, in bytes.
        len: u64,
        /// Length of its longest path component, in bytes.
        longest_component: u64,
    },
    /// A 65535-byte name that crashes the native library installer of devices
    /// without the Android 2026-11-01 security patch level: CVE-2026-58995.
    ///
    /// `ZipFileRO::getEntryFileName` stored the name length plus one in a
    /// `uint16_t`, which wraps to 0 for the longest name a ZIP archive can
    /// hold. The check against the caller's 4096-byte buffer then passes, and
    /// `memcpy` receives a length of `SIZE_MAX`: it writes past the buffer
    /// until it faults. The installer (`NativeLibraryHelper`, in
    /// `system_server` during an installation) calls it on every entry that
    /// the ZIP library returns for two scans, before looking at the rest of
    /// the name: names that start with `lib/` (native libraries, scanned on
    /// every device) and names that end with `.bc` (RenderScript bitcode,
    /// scanned on 64-bit devices unless the manifest sets
    /// `android:multiArch` or an ABI is forced). The fix computes the size as
    /// a `size_t`, so patched devices skip the entry.
    ///
    /// Reported only when the ZIP library returns the entry to these scans:
    /// a name that Android accepts, and a local header that agrees with the
    /// central directory. The installation reaches the scans only if Android
    /// opens the archive ([`android_accepts`](super::ZipArchive::android_accepts)).
    /// Android 5.x scanned every entry, so that any 65535-byte name crashes
    /// it; that behaviour is not modelled.
    ///
    /// The impact is [`Impact::Suspicious`], from the behaviour of a patched
    /// Android: the installer skips the entry without failing, as it skips
    /// every name of 4096 bytes or more, and the archive installs. The
    /// vulnerability is carried by
    /// [`known_vulnerabilities`](Self::known_vulnerabilities).
    ///
    /// # Known vulnerabilities
    ///
    /// - CVE-2026-58995: Android 14 to 17 in the bulletin, fixed by the
    ///   2026-11-01 security patch level.
    NameLengthOverflow {
        /// The name starts with `lib/`.
        lib_prefix: bool,
        /// The name ends with `.bc`.
        bc_suffix: bool,
    },
    /// The name contains a `..` path component.
    PathTraversal,
    /// The name is an absolute path (leading `/` or `\`, or a drive letter).
    AbsolutePath,
    /// The name contains a backslash, a path separator on Windows.
    Backslash,
    /// The entry is a Unix symbolic link.
    Symlink,
    /// A DEX entry that ART never loads: ART opens `classes.dex`, then
    /// `classes2.dex`, `classes3.dex` and so on, and stops at the first name
    /// that is missing from the archive. Build tools number DEX files without
    /// gaps; code placed after a gap is invisible to the application's class
    /// loader but not to tools that read every DEX file.
    DexUnreachable {
        /// Position of the first missing name in ART's loading order: 1 for
        /// `classes.dex`, `N` for `classesN.dex`.
        missing: u64,
    },
    /// The local header offset is at or past the central directory. Android
    /// refuses the archive.
    LocalHeaderOutOfRange,
    /// The local header does not fit before the central directory.
    LocalHeaderTruncated,
    /// No local header signature at the offset given by the central
    /// directory.
    LocalHeaderMissing,
    /// The local header names another file than the central directory.
    /// Android cannot read the entry; a streaming reader sees the local name.
    LocalNameMismatch,
    /// The local header declares another compression method. Android uses the
    /// central directory and ignores it; a streaming reader does not.
    LocalMethodMismatch {
        /// Method in the central directory.
        central: u16,
        /// Method in the local header.
        local: u16,
    },
    /// The local header declares other general purpose flags.
    LocalFlagsMismatch {
        /// Flags in the central directory.
        central: u16,
        /// Flags in the local header.
        local: u16,
    },
    /// The local header declares another CRC or size. Without a data
    /// descriptor Android cannot read the entry; with one, Android ignores the
    /// local values but a streaming reader may use them.
    LocalValueMismatch {
        /// The field that differs.
        field: LocalField,
        /// Whether the local header announces a data descriptor.
        data_descriptor: bool,
    },
    /// The local header uses ZIP64 sizes inconsistently.
    LocalZip64Invalid,
    /// The ZIP64 extended information of the central directory record is
    /// missing or malformed.
    Zip64ExtraInvalid,
    /// The entry header or data extends past the start of the central
    /// directory.
    DataOutOfRange,
    /// The encryption flag is set. Android ignores it and reads the entry in
    /// clear; general-purpose readers ask for a password or reject the entry.
    EncryptedFlag {
        /// Whether the strong encryption flag is set too.
        strong: bool,
    },
    /// The compression method is neither stored nor deflate. The resource
    /// loader reads such an entry as stored, ART and the native library
    /// installer fail to extract it, the JAR signature verifier inflates it,
    /// and general-purpose readers reject it.
    UnsupportedMethod {
        /// The declared method.
        method: u16,
    },
    /// A stored entry declares different compressed and uncompressed sizes.
    /// Android reads the uncompressed size.
    StoredSizeMismatch,
    /// The entry's bytes overlap those of another entry.
    Overlap {
        /// Index of the other entry.
        other: usize,
    },
    /// The entry is not read, because its data is shared with other entries
    /// that already declare all the output the shared bytes can carry.
    ///
    /// Android reads every entry on its own, so that entries pointing into the
    /// same compressed data inflate it again and again: a few kilobytes then
    /// expand to gigabytes, the construction of a non-recursive ZIP bomb. The
    /// reader lets the entries that share data, in central directory order,
    /// produce together at most the compression ratio limit times the bytes
    /// they share, or one entry exempt from that limit when this is more, and
    /// does not read the entries beyond. This is a choice of the reader, not
    /// a reaction of Android: it comes with the overlap that describes the
    /// construction, and reading the entry fails with the read error
    /// `zip.read.shared_data`.
    SharedDataUnread {
        /// Index of an entry whose data the entry shares.
        other: usize,
        /// The most output, in bytes, that the entries sharing data may
        /// produce.
        budget: u64,
    },
    /// The extra field of the local header, which carries its ZIP64 sizes, is
    /// not parsed, so that the local sizes are not compared with the central
    /// directory.
    ///
    /// Local headers can be nested in the extra fields of one another, so that
    /// parsing each of them walks the same bytes again. The reader parses each
    /// local header once, and parses local extra fields only as long as they
    /// add up to no more than the input. This is a choice of the reader, not a
    /// reaction of Android, which parses the local header on every access.
    LocalExtraUnread {
        /// Length of the extra field that was not parsed.
        len: u64,
    },
    /// The CRC-32 of the content does not match the declared value. Android
    /// does not check it; general-purpose readers do.
    CrcMismatch {
        /// Declared CRC-32.
        declared: u32,
        /// CRC-32 of the content.
        actual: u32,
    },
    /// The data descriptor disagrees with the central directory. The ZIP
    /// library's extraction fails (ART, native libraries); the resource loader
    /// and the JAR signature verifier do not check it.
    DataDescriptorMismatch,
    /// The data descriptor announced by the local header cannot be read.
    DataDescriptorUnreadable,
    /// Compressed bytes remain after the end of the deflate stream.
    DeflateTrailingData {
        /// Number of unused bytes.
        len: u64,
    },
}

impl AnomalyKind {
    /// Stable identifier of the anomaly kind. Codes are never reused nor
    /// renamed.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EocdLengthMismatch { .. } => "zip.eocd.length_mismatch",
            Self::EocdMultipleCandidates { .. } => "zip.eocd.multiple_candidates",
            Self::EocdComment { .. } => "zip.eocd.comment",
            Self::EocdMultiDisk { .. } => "zip.eocd.multi_disk",
            Self::Zip64 => "zip.zip64.used",
            Self::Zip64LocatorMissing => "zip.zip64.locator_missing",
            Self::Zip64EocdMismatch => "zip.zip64.eocd_mismatch",
            Self::EmptyArchive => "zip.empty",
            Self::PrefixData { .. } => "zip.prefix_data",
            Self::DexPrefix => "zip.prefix_dex",
            Self::DexPrefixRelocated => "zip.prefix_dex_relocated",
            Self::OffsetsShifted { .. } => "zip.offsets_shifted",
            Self::HiddenCentralRecords { .. } => "zip.cd.hidden_records",
            Self::CentralDirectoryTrailingBytes { .. } => "zip.cd.trailing_bytes",
            Self::CentralDirectoryGap { .. } => "zip.cd.gap_before_eocd",
            Self::UnaccountedData { .. } => "zip.gap.unaccounted",
            Self::HiddenLocalHeaders { .. } => "zip.gap.hidden_local_headers",
            Self::SigningBlockMalformed => "zip.signing_block.malformed",
            Self::DuplicateName { .. } => "zip.entry.duplicate_name",
            Self::CaseCollision { .. } => "zip.entry.case_collision",
            Self::InvalidName => "zip.entry.invalid_name",
            Self::NameNotStrictUtf8 => "zip.entry.name_not_utf8",
            Self::EmptyName => "zip.entry.empty_name",
            Self::LongName { .. } => "zip.entry.long_name",
            Self::NameLengthOverflow { .. } => "zip.entry.name_length_overflow",
            Self::PathTraversal => "zip.entry.path_traversal",
            Self::AbsolutePath => "zip.entry.absolute_path",
            Self::Backslash => "zip.entry.backslash",
            Self::Symlink => "zip.entry.symlink",
            Self::LocalHeaderOutOfRange => "zip.entry.lfh_out_of_range",
            Self::LocalHeaderTruncated => "zip.entry.lfh_truncated",
            Self::LocalHeaderMissing => "zip.entry.lfh_missing",
            Self::LocalNameMismatch => "zip.entry.lfh_name_mismatch",
            Self::LocalMethodMismatch { .. } => "zip.entry.lfh_method_mismatch",
            Self::LocalFlagsMismatch { .. } => "zip.entry.lfh_flags_mismatch",
            Self::LocalValueMismatch { .. } => "zip.entry.lfh_value_mismatch",
            Self::LocalZip64Invalid => "zip.entry.lfh_zip64_invalid",
            Self::Zip64ExtraInvalid => "zip.entry.zip64_extra_invalid",
            Self::DataOutOfRange => "zip.entry.data_out_of_range",
            Self::EncryptedFlag { .. } => "zip.entry.encrypted_flag",
            Self::UnsupportedMethod { .. } => "zip.entry.unsupported_method",
            Self::StoredSizeMismatch => "zip.entry.stored_size_mismatch",
            Self::Overlap { .. } => "zip.entry.overlap",
            Self::SharedDataUnread { .. } => "zip.entry.shared_data_unread",
            Self::LocalExtraUnread { .. } => "zip.entry.lfh_extra_unread",
            Self::DexUnreachable { .. } => "zip.entry.dex_unreachable",
            Self::CrcMismatch { .. } => "zip.entry.crc_mismatch",
            Self::DataDescriptorMismatch => "zip.entry.data_descriptor_mismatch",
            Self::DataDescriptorUnreadable => "zip.entry.data_descriptor_unreadable",
            Self::DeflateTrailingData { .. } => "zip.entry.deflate_trailing_data",
        }
    }

    /// The components this kind of anomaly is reported for.
    pub const fn scope(&self) -> Scope {
        match self {
            Self::Zip64 | Self::CentralDirectoryGap { .. } => {
                Scope::ArchiveIn(Component::SigningBlock)
            }
            Self::EocdLengthMismatch { .. }
            | Self::EocdMultipleCandidates { .. }
            | Self::EocdComment { .. }
            | Self::EocdMultiDisk { .. }
            | Self::Zip64LocatorMissing
            | Self::Zip64EocdMismatch
            | Self::EmptyArchive
            | Self::PrefixData { .. }
            | Self::DexPrefix
            | Self::DexPrefixRelocated
            | Self::OffsetsShifted { .. }
            | Self::HiddenCentralRecords { .. }
            | Self::CentralDirectoryTrailingBytes { .. }
            | Self::UnaccountedData { .. }
            | Self::HiddenLocalHeaders { .. }
            | Self::SigningBlockMalformed => Scope::Archive,
            Self::NameLengthOverflow { .. } => Scope::EntryIn(Component::NativeLibraries),
            Self::DexUnreachable { .. } => Scope::EntryIn(Component::Dex),
            Self::UnsupportedMethod { .. } => Scope::EntryAndJarSignature,
            Self::DuplicateName { .. }
            | Self::CaseCollision { .. }
            | Self::InvalidName
            | Self::NameNotStrictUtf8
            | Self::EmptyName
            | Self::LongName { .. }
            | Self::PathTraversal
            | Self::AbsolutePath
            | Self::Backslash
            | Self::Symlink
            | Self::LocalHeaderOutOfRange
            | Self::LocalHeaderTruncated
            | Self::LocalHeaderMissing
            | Self::LocalNameMismatch
            | Self::LocalMethodMismatch { .. }
            | Self::LocalFlagsMismatch { .. }
            | Self::LocalValueMismatch { .. }
            | Self::LocalZip64Invalid
            | Self::Zip64ExtraInvalid
            | Self::DataOutOfRange
            | Self::EncryptedFlag { .. }
            | Self::StoredSizeMismatch
            | Self::Overlap { .. }
            | Self::SharedDataUnread { .. }
            | Self::LocalExtraUnread { .. }
            | Self::CrcMismatch { .. }
            | Self::DataDescriptorMismatch
            | Self::DataDescriptorUnreadable
            | Self::DeflateTrailingData { .. } => Scope::Entry,
        }
    }

    /// Known vulnerabilities of Android that the construction triggers on
    /// devices without their fix, as CVE identifiers. Empty for most kinds.
    ///
    /// This is independent of the [impact](Self::impact_in), which describes
    /// how an up-to-date Android reads the archive.
    pub const fn known_vulnerabilities(&self) -> &'static [&'static str] {
        match self {
            Self::DuplicateName { .. } => &["CVE-2013-4787"],
            Self::DexPrefix => &["CVE-2017-13156", "CVE-2024-40673"],
            Self::DexPrefixRelocated => &["CVE-2024-40673"],
            Self::NameLengthOverflow { .. } => &["CVE-2026-58995"],
            _ => &[],
        }
    }

    /// How published versions of Android other than the reference treat this
    /// kind's construction, when they treat it otherwise. The list depends on
    /// the kind only; no kind of this format has one yet.
    pub const fn other_versions(&self) -> &'static [OtherVersion] {
        &[]
    }

    /// What the anomaly means for an Android device, when the given
    /// component reads the entry. `None` stands for the ZIP library that all
    /// components share, which is the only reader of the archive structure.
    pub const fn impact_in(&self, component: Option<Component>) -> Impact {
        match (self, component) {
            (Self::UnsupportedMethod { .. }, Some(Component::Dex | Component::NativeLibraries)) => {
                return Impact::ItemRejected;
            }
            (
                Self::DataDescriptorMismatch | Self::DataDescriptorUnreadable,
                Some(Component::Resources | Component::JarSignature),
            ) => return Impact::Divergence,
            _ => {}
        }
        match self {
            Self::EocdLengthMismatch { .. }
            | Self::Zip64LocatorMissing
            | Self::EmptyArchive
            | Self::PrefixData { .. }
            | Self::DexPrefix
            | Self::DexPrefixRelocated
            | Self::OffsetsShifted { .. }
            | Self::DuplicateName { .. }
            | Self::InvalidName
            | Self::LocalHeaderOutOfRange => Impact::InputRejected,
            Self::LocalHeaderTruncated
            | Self::LocalHeaderMissing
            | Self::LocalNameMismatch
            | Self::LocalZip64Invalid
            | Self::Zip64ExtraInvalid
            | Self::DataOutOfRange
            | Self::DataDescriptorMismatch
            | Self::DataDescriptorUnreadable => Impact::ItemRejected,
            Self::LocalValueMismatch {
                data_descriptor, ..
            } => {
                if *data_descriptor {
                    Impact::Divergence
                } else {
                    Impact::ItemRejected
                }
            }
            Self::UnaccountedData { zero_filled, .. } => {
                if *zero_filled {
                    Impact::Informational
                } else {
                    Impact::Suspicious
                }
            }
            Self::EocdMultipleCandidates { .. }
            | Self::EocdMultiDisk { .. }
            | Self::Zip64EocdMismatch
            | Self::HiddenCentralRecords { .. }
            | Self::HiddenLocalHeaders { .. }
            | Self::NameNotStrictUtf8
            | Self::LocalMethodMismatch { .. }
            | Self::LocalFlagsMismatch { .. }
            | Self::EncryptedFlag { .. }
            | Self::UnsupportedMethod { .. }
            | Self::StoredSizeMismatch
            | Self::CrcMismatch { .. }
            | Self::DeflateTrailingData { .. } => Impact::Divergence,
            Self::Zip64
            | Self::CentralDirectoryTrailingBytes { .. }
            | Self::CentralDirectoryGap { .. }
            | Self::SigningBlockMalformed
            | Self::EmptyName
            | Self::LongName { .. }
            | Self::NameLengthOverflow { .. }
            | Self::PathTraversal
            | Self::AbsolutePath
            | Self::Backslash
            | Self::Symlink
            | Self::Overlap { .. }
            | Self::DexUnreachable { .. } => Impact::Suspicious,
            Self::EocdComment { .. }
            | Self::CaseCollision { .. }
            | Self::SharedDataUnread { .. }
            | Self::LocalExtraUnread { .. } => Impact::Informational,
        }
    }
}

impl fmt::Display for AnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EocdLengthMismatch {
                declared_end,
                actual_len,
            } => write!(
                f,
                "end of central directory ends at {declared_end}, input is {actual_len} bytes long"
            ),
            Self::EocdMultipleCandidates { offsets } => write!(
                f,
                "{} other end of central directory signature(s) found",
                offsets.len()
            ),
            Self::EocdComment { len } => write!(f, "archive comment of {len} bytes"),
            Self::EocdMultiDisk {
                disk,
                cd_disk,
                entries_on_disk,
                entries_total,
            } => write!(
                f,
                "multi-disk fields: disk {disk}, central directory disk {cd_disk}, \
                 {entries_on_disk} entries on disk, {entries_total} in total"
            ),
            Self::Zip64 => f.write_str("ZIP64 end of central directory in use"),
            Self::Zip64LocatorMissing => {
                f.write_str("ZIP64 marker without a ZIP64 end of central directory locator")
            }
            Self::Zip64EocdMismatch => {
                f.write_str("classic and ZIP64 end of central directory records disagree")
            }
            Self::EmptyArchive => f.write_str("central directory declares no entry"),
            Self::PrefixData { len } => write!(f, "{len} bytes before the first local header"),
            Self::DexPrefix => f.write_str(
                "input starts with a DEX header, which ART loads instead of the archive \
                 on Android 5.0 to 8.0 before the 2017-12-01 security patch level \
                 (CVE-2017-13156, Janus) and which java.util.zip.ZipFile opens as an \
                 archive on Android 12 to 14 before the 2024-10-01 security patch level \
                 (CVE-2024-40673)",
            ),
            Self::DexPrefixRelocated => f.write_str(
                "input starts with a DEX header, which ART loads instead of an archive \
                 that java.util.zip.ZipFile opens on Android 12 to 14 before the \
                 2024-10-01 security patch level (CVE-2024-40673)",
            ),
            Self::OffsetsShifted { delta } => {
                write!(f, "archive offsets are shifted by {delta} prepended bytes")
            }
            Self::HiddenCentralRecords { count } => write!(
                f,
                "{count} central directory record(s) past the declared entry count"
            ),
            Self::CentralDirectoryTrailingBytes { len } => {
                write!(f, "{len} unused bytes at the end of the central directory")
            }
            Self::CentralDirectoryGap { offset, len } => write!(
                f,
                "{len} bytes at {offset} between the central directory and its end record"
            ),
            Self::UnaccountedData {
                offset,
                len,
                zero_filled,
            } => {
                let zeros = if *zero_filled { " (all zero)" } else { "" };
                write!(f, "{len} bytes at {offset} belong to no entry{zeros}")
            }
            Self::HiddenLocalHeaders { offset, count } => write!(
                f,
                "{count} local header signature(s) in unreferenced bytes at {offset}"
            ),
            Self::SigningBlockMalformed => f.write_str("malformed APK Signing Block"),
            Self::DuplicateName { first } => write!(
                f,
                "same name as entry {first}; before Android 4.3, the signature verifier \
                 checked the last entry of a name and the installer used the first \
                 (CVE-2013-4787, Master Key)"
            ),
            Self::CaseCollision { first } => {
                write!(f, "name differs from entry {first} only by case")
            }
            Self::InvalidName => f.write_str("name contains NUL or is not UTF-8"),
            Self::NameNotStrictUtf8 => f.write_str("name is not strictly valid UTF-8"),
            Self::EmptyName => f.write_str("empty name"),
            Self::LongName {
                len,
                longest_component,
            } => write!(
                f,
                "name of {len} bytes, longest path component of {longest_component} bytes"
            ),
            Self::NameLengthOverflow {
                lib_prefix,
                bc_suffix,
            } => {
                let scans = match (lib_prefix, bc_suffix) {
                    (true, true) => "lib/ and .bc scans",
                    (true, false) => "lib/ scan",
                    _ => ".bc scan",
                };
                write!(
                    f,
                    "65535-byte name overflows the name copy of the native library \
                     installer ({scans}) on Android before the 2026-11-01 security \
                     patch level (CVE-2026-58995)"
                )
            }
            Self::PathTraversal => f.write_str("name contains a `..` component"),
            Self::AbsolutePath => f.write_str("name is an absolute path"),
            Self::Backslash => f.write_str("name contains a backslash"),
            Self::Symlink => f.write_str("entry is a symbolic link"),
            Self::LocalHeaderOutOfRange => {
                f.write_str("local header offset is not before the central directory")
            }
            Self::LocalHeaderTruncated => {
                f.write_str("local header does not fit before the central directory")
            }
            Self::LocalHeaderMissing => f.write_str("no local header signature"),
            Self::LocalNameMismatch => {
                f.write_str("local header name differs from the central directory")
            }
            Self::LocalMethodMismatch { central, local } => write!(
                f,
                "compression method {central} in the central directory, {local} in the local header"
            ),
            Self::LocalFlagsMismatch { central, local } => write!(
                f,
                "flags {central:#06x} in the central directory, {local:#06x} in the local header"
            ),
            Self::LocalValueMismatch { field, .. } => {
                let name = match field {
                    LocalField::Crc32 => "CRC-32",
                    LocalField::CompressedSize => "compressed size",
                    LocalField::UncompressedSize => "uncompressed size",
                };
                write!(f, "local header {name} differs from the central directory")
            }
            Self::LocalZip64Invalid => f.write_str("invalid ZIP64 sizes in the local header"),
            Self::Zip64ExtraInvalid => f.write_str("invalid ZIP64 extended information"),
            Self::DataOutOfRange => f.write_str("entry extends into the central directory"),
            Self::EncryptedFlag { strong } => {
                if *strong {
                    f.write_str("encryption and strong encryption flags set")
                } else {
                    f.write_str("encryption flag set")
                }
            }
            Self::UnsupportedMethod { method } => {
                write!(f, "unsupported compression method {method}")
            }
            Self::StoredSizeMismatch => {
                f.write_str("stored entry with different compressed and uncompressed sizes")
            }
            Self::Overlap { other } => write!(f, "bytes overlap entry {other}"),
            Self::SharedDataUnread { other, budget } => write!(
                f,
                "not read: shares its data with entry {other}, and the entries sharing data \
                 already declare more than {budget} bytes of output"
            ),
            Self::LocalExtraUnread { len } => write!(
                f,
                "local extra field of {len} bytes not parsed: local extra fields already \
                 parsed add up to the input length"
            ),
            Self::DexUnreachable { missing } => write!(
                f,
                "never loaded by ART, which stops at the missing {}",
                super::component::dex_name(*missing)
            ),
            Self::CrcMismatch { declared, actual } => {
                write!(f, "CRC-32 {actual:#010x}, declared {declared:#010x}")
            }
            Self::DataDescriptorMismatch => {
                f.write_str("data descriptor differs from the central directory")
            }
            Self::DataDescriptorUnreadable => f.write_str("data descriptor cannot be read"),
            Self::DeflateTrailingData { len } => {
                write!(f, "{len} bytes after the end of the deflate stream")
            }
        }
    }
}

/// An anomaly, attached to an entry or to the whole archive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Anomaly {
    /// What was found.
    pub kind: AnomalyKind,
    /// Index of the entry concerned, in central directory order, or `None`
    /// for the whole archive.
    pub entry: Option<usize>,
    /// The Android component whose reaction [`impact`](Self::impact)
    /// describes. For an entry, it is the component that reads that kind of
    /// entry; when another component reacts differently, the anomaly is
    /// reported once more for it. A component that scans entry names can also
    /// be named for an entry it does not read, as the native library installer
    /// is for [`AnomalyKind::NameLengthOverflow`]. `None` stands for the ZIP
    /// library shared by all components.
    pub component: Option<Component>,
}

impl Anomaly {
    /// Reports an anomaly about the whole archive, for the components that
    /// the [scope](AnomalyKind::scope) of its kind names.
    pub(crate) fn report_archive(into: &mut Vec<Self>, kind: AnomalyKind) {
        Self::report(into, kind, None);
    }

    /// Reports an anomaly about the entry at `index`, read by `reader`, for
    /// the components that the [scope](AnomalyKind::scope) of its kind names:
    /// once, or twice when another component reacts differently.
    pub(crate) fn report_entry(
        into: &mut Vec<Self>,
        kind: AnomalyKind,
        index: usize,
        reader: Component,
    ) {
        Self::report(into, kind, Some((index, reader)));
    }

    fn report(into: &mut Vec<Self>, kind: AnomalyKind, entry: Option<(usize, Component)>) {
        let scope = kind.scope();
        debug_assert_eq!(
            scope.is_entry(),
            entry.is_some(),
            "{} reported for the wrong subject",
            kind.code()
        );
        let mut components = scope.components(entry.map(|(_, reader)| reader));
        let last = components.pop();
        for component in components {
            into.push(Self {
                kind: kind.clone(),
                entry: entry.map(|(index, _)| index),
                component,
            });
        }
        if let Some(component) = last {
            into.push(Self {
                kind,
                entry: entry.map(|(index, _)| index),
                component,
            });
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

    /// How published versions of Android other than the reference treat the
    /// construction: see [`AnomalyKind::other_versions`].
    pub const fn other_versions(&self) -> &'static [OtherVersion] {
        self.kind.other_versions()
    }

    /// What the anomaly means for an Android device, as seen by
    /// [`component`](Self::component).
    pub const fn impact(&self) -> Impact {
        self.kind.impact_in(self.component)
    }
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] ", self.code())?;
        if let Some(index) = self.entry {
            write!(f, "entry {index}: ")?;
        }
        if let Some(component) = self.component {
            write!(f, "({}) ", component.code())?;
        }
        write!(f, "{}", self.kind)
    }
}
