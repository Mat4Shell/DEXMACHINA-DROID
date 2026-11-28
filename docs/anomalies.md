<!-- Generated from crates/droid-archive/src/zip/anomaly.rs by `cargo test -p droid-archive --test anomaly_catalog -- --ignored`. Do not edit by hand. -->

# Anomaly catalog

DROID reads the ZIP container of an Android package the way Android itself reads it, and reports every construction that Android rejects, that Android reads differently from a general-purpose ZIP reader, or that deserves the attention of an analyst, as an anomaly. This catalog lists every kind of anomaly that the ZIP reader of `droid-archive` can report. It is generated from the source code: the descriptions and the reported values are the documentation of `AnomalyKind`, and the codes, impacts and known vulnerabilities are those that the library returns. It is not meant to be edited by hand. After a change to the anomalies, regenerate it by running `cargo test -p droid-archive --test anomaly_catalog -- --ignored` from the root of the repository; the continuous integration regenerates it for every pull request and fails if the result differs from the committed file.

Each kind of anomaly has a stable code, such as `zip.entry.duplicate_name`, which is never renamed and never reused: a kind whose meaning changes gets a new code, and the old one is deprecated. Errors that prevent the reader from opening the archive or from reading an entry, including the resource limits it enforces, have stable codes of their own, under `zip.error`, `zip.limit` and `zip.read`. They are not anomalies and are not listed here, but they are findings all the same: an archive or an entry that could not be read is never to be presented as absent or empty.

Android does not read an archive with a single reader. All its components locate entries through the same ZIP library, but each reads their content in its own way: the resource loader (`resources`) reads the manifest, the resource table, resources, assets and any entry that no other component claims; ART (`dex`) loads `classes.dex`, `classes2.dex` and the following ones; the native library installer and the dynamic linker (`native_libraries`) handle `lib/<abi>/<name>`; the JAR signature verifier of APK Signature Scheme v1 (`jar_signature`) reads the signature files under `META-INF/` and digests every other entry; and the APK Signature Scheme v2 and v3 verifiers (`signing_block`) treat the central directory and its end record as signed sections. An anomaly about an entry names the component that reads that kind of entry, chosen from its name, and is reported once more for every other component that reacts differently to the same entry. An anomaly about the structure of the archive, which the shared ZIP library reads for every component, names no component. The component that an anomaly names is always the one whose reaction its impact describes.

The impact says what the anomaly means for an Android device, as seen by that component, and takes one of five values. `archive_rejected` means that Android refuses to open the archive, so that the application cannot be installed as it is. `entry_rejected` means that the archive opens, but that Android fails when the component accesses the entry. `divergence` means that Android accepts the construction, but that a general-purpose ZIP reader sees different content, or fails: this is the mark of most anti-analysis tricks, which show one archive to Android and another one to the tools that inspect it. `suspicious` means that Android and general-purpose readers agree, but that the construction is hostile, or so unusual that no build tool produces it. `informational` marks a construction worth recording that has no effect on how the archive is read. The reference for every impact is an up-to-date Android, as found in the current Android Open Source Project. The impact does not depend on the Android version, which DROID does not model, and the reader goes on past the point where Android would give up whenever the layout of the archive allows it, so that an archive whose anomalies say `archive_rejected` can still be analyzed as far as possible.

Known vulnerabilities are a separate dimension, independent of the impact. A kind of anomaly can carry references to known vulnerabilities of Android, as CVE identifiers, that its construction triggers on devices without their fix. They never change the impact, which keeps describing how a patched Android reads the archive: a construction that crashes the installer of an unpatched device has the impact `suspicious` when a patched installer simply skips the entry. The references belong to the kind, not to one of its occurrences, so a CVE is linked only to a kind whose every occurrence is the construction of the vulnerability. A broader kind, such as `zip.prefix_data`, whose occurrences are mostly harmless, stays unlinked, and a narrower kind is defined next to it for the vulnerable construction. A link requires a published CVE and public sources, such as a security bulletin or the commit of the fix, that establish what triggers it, and the description of the kind says so when the link is inferred from the fix rather than from a published exploit. A reference is not a detection of the device's version: it says that the construction triggers the vulnerability on a device without the fix, not that the device the application targets is such a device. The affected versions and the security patch level of the fix, as published, are given with each reference. Vulnerabilities whose construction prevents the central directory from being read, and which DROID can therefore only report as an error, are not linked to any code.

The table below gives an overview of every kind, in the order of the source. Each kind is then described with its code, the Rust variant that represents it, the components it is reported for, its impact, the known vulnerabilities it carries, its description and the values reported with it.

## Overview

| Code | Component | Impact | Known vulnerabilities |
| :- | :- | :- | :- |
| [`zip.eocd.length_mismatch`](#zipeocdlength_mismatch) | none | `archive_rejected` | none |
| [`zip.eocd.multiple_candidates`](#zipeocdmultiple_candidates) | none | `divergence` | none |
| [`zip.eocd.comment`](#zipeocdcomment) | none | `informational` | none |
| [`zip.eocd.multi_disk`](#zipeocdmulti_disk) | none | `divergence` | none |
| [`zip.zip64.used`](#zipzip64used) | `signing_block` | `suspicious` | none |
| [`zip.zip64.locator_missing`](#zipzip64locator_missing) | none | `archive_rejected` | none |
| [`zip.zip64.eocd_mismatch`](#zipzip64eocd_mismatch) | none | `divergence` | none |
| [`zip.empty`](#zipempty) | none | `archive_rejected` | none |
| [`zip.prefix_data`](#zipprefix_data) | none | `archive_rejected` | none |
| [`zip.prefix_dex`](#zipprefix_dex) | none | `archive_rejected` | CVE-2017-13156, CVE-2024-40673 |
| [`zip.prefix_dex_relocated`](#zipprefix_dex_relocated) | none | `archive_rejected` | CVE-2024-40673 |
| [`zip.offsets_shifted`](#zipoffsets_shifted) | none | `archive_rejected` | none |
| [`zip.cd.hidden_records`](#zipcdhidden_records) | none | `divergence` | none |
| [`zip.cd.trailing_bytes`](#zipcdtrailing_bytes) | none | `suspicious` | none |
| [`zip.cd.gap_before_eocd`](#zipcdgap_before_eocd) | `signing_block` | `suspicious` | none |
| [`zip.gap.unaccounted`](#zipgapunaccounted) | none | `suspicious`, `informational` | none |
| [`zip.gap.hidden_local_headers`](#zipgaphidden_local_headers) | none | `divergence` | none |
| [`zip.signing_block.malformed`](#zipsigning_blockmalformed) | none | `suspicious` | none |
| [`zip.entry.duplicate_name`](#zipentryduplicate_name) | entry's reader | `archive_rejected` | CVE-2013-4787 |
| [`zip.entry.case_collision`](#zipentrycase_collision) | entry's reader | `informational` | none |
| [`zip.entry.invalid_name`](#zipentryinvalid_name) | entry's reader | `archive_rejected` | none |
| [`zip.entry.name_not_utf8`](#zipentryname_not_utf8) | entry's reader | `divergence` | none |
| [`zip.entry.empty_name`](#zipentryempty_name) | entry's reader | `suspicious` | none |
| [`zip.entry.long_name`](#zipentrylong_name) | entry's reader | `suspicious` | none |
| [`zip.entry.name_length_overflow`](#zipentryname_length_overflow) | `native_libraries` | `suspicious` | CVE-2026-58995 |
| [`zip.entry.path_traversal`](#zipentrypath_traversal) | entry's reader | `suspicious` | none |
| [`zip.entry.absolute_path`](#zipentryabsolute_path) | entry's reader | `suspicious` | none |
| [`zip.entry.backslash`](#zipentrybackslash) | entry's reader | `suspicious` | none |
| [`zip.entry.symlink`](#zipentrysymlink) | entry's reader | `suspicious` | none |
| [`zip.entry.dex_unreachable`](#zipentrydex_unreachable) | `dex` | `suspicious` | none |
| [`zip.entry.lfh_out_of_range`](#zipentrylfh_out_of_range) | entry's reader | `archive_rejected` | none |
| [`zip.entry.lfh_truncated`](#zipentrylfh_truncated) | entry's reader | `entry_rejected` | none |
| [`zip.entry.lfh_missing`](#zipentrylfh_missing) | entry's reader | `entry_rejected` | none |
| [`zip.entry.lfh_name_mismatch`](#zipentrylfh_name_mismatch) | entry's reader | `entry_rejected` | none |
| [`zip.entry.lfh_method_mismatch`](#zipentrylfh_method_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.lfh_flags_mismatch`](#zipentrylfh_flags_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.lfh_value_mismatch`](#zipentrylfh_value_mismatch) | entry's reader | `entry_rejected`, `divergence` | none |
| [`zip.entry.lfh_zip64_invalid`](#zipentrylfh_zip64_invalid) | entry's reader | `entry_rejected` | none |
| [`zip.entry.zip64_extra_invalid`](#zipentryzip64_extra_invalid) | entry's reader | `entry_rejected` | none |
| [`zip.entry.data_out_of_range`](#zipentrydata_out_of_range) | entry's reader | `entry_rejected` | none |
| [`zip.entry.encrypted_flag`](#zipentryencrypted_flag) | entry's reader | `divergence` | none |
| [`zip.entry.unsupported_method`](#zipentryunsupported_method) | entry's reader, `jar_signature` | `entry_rejected`, `divergence` | none |
| [`zip.entry.stored_size_mismatch`](#zipentrystored_size_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.overlap`](#zipentryoverlap) | entry's reader | `suspicious` | none |
| [`zip.entry.crc_mismatch`](#zipentrycrc_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.data_descriptor_mismatch`](#zipentrydata_descriptor_mismatch) | entry's reader | `entry_rejected`, `divergence` | none |
| [`zip.entry.data_descriptor_unreadable`](#zipentrydata_descriptor_unreadable) | entry's reader | `entry_rejected`, `divergence` | none |
| [`zip.entry.deflate_trailing_data`](#zipentrydeflate_trailing_data) | entry's reader | `divergence` | none |

## Kinds of anomaly

### `zip.eocd.length_mismatch`

- Variant: `AnomalyKind::EocdLengthMismatch`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities: none

The end of central directory record plus its comment does not end exactly at the end of the input: data was appended after the archive, or the comment length points past the end.

Reported values:

- `declared_end`: Where the record and its declared comment end.
- `actual_len`: Length of the input.

### `zip.eocd.multiple_candidates`

- Variant: `AnomalyKind::EocdMultipleCandidates`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

Other end of central directory signatures were found before the one Android selects. A reader that searches differently may select one of them and see another archive.

Reported values:

- `offsets`: Offsets of the other signatures, closest to the end first.

### `zip.eocd.comment`

- Variant: `AnomalyKind::EocdComment`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `informational`
- Known vulnerabilities: none

The archive has a non-empty comment.

Reported values:

- `len`: Length of the comment, in bytes.

### `zip.eocd.multi_disk`

- Variant: `AnomalyKind::EocdMultiDisk`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

The multi-disk fields of the end of central directory record are not those of a single-disk archive. Android ignores them; some readers reject the archive.

Reported values:

- `disk`: Number of this disk.
- `cd_disk`: Disk where the central directory starts.
- `entries_on_disk`: Entries declared on this disk.
- `entries_total`: Entries declared in total.

### `zip.zip64.used`

- Variant: `AnomalyKind::Zip64`
- Component: `signing_block`, for the whole archive
- Impact: `suspicious`
- Known vulnerabilities: none

The archive uses the ZIP64 end of central directory. Android's APK Signature Scheme v2 and v3 verifiers reject ZIP64 archives.

### `zip.zip64.locator_missing`

- Variant: `AnomalyKind::Zip64LocatorMissing`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities: none

A ZIP64 marker in the end of central directory record made Android look for a ZIP64 locator that is not there. A 65535-byte comment is enough to trigger this. Other readers use the classic record.

### `zip.zip64.eocd_mismatch`

- Variant: `AnomalyKind::Zip64EocdMismatch`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

The classic end of central directory record and the ZIP64 record disagree on a value that is not a ZIP64 marker.

### `zip.empty`

- Variant: `AnomalyKind::EmptyArchive`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities: none

The central directory declares no entry. Android refuses empty archives.

### `zip.prefix_data`

- Variant: `AnomalyKind::PrefixData`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities: none

The input does not start with a local file header. Android requires one at offset zero, so prepended data makes it reject the archive.

Reported values:

- `len`: Length of the data before the first local header.

### `zip.prefix_dex`

- Variant: `AnomalyKind::DexPrefix`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities:
  - [CVE-2017-13156](https://nvd.nist.gov/vuln/detail/CVE-2017-13156) ("Janus"): Android 5.0 to 8.0 (5.1.1 to 8.0 in the bulletin), fixed by the 2017-12-01 security patch level and in Android 8.1.
  - [CVE-2024-40673](https://nvd.nist.gov/vuln/detail/CVE-2024-40673): Android 12 to 14, fixed by the 2024-10-01 security patch level and by the ART module update of the same month.

The input starts with the DEX magic (`dex\n`) and the archive behind it keeps the layout that a reader trusting the declared offsets opens: the central directory is at its declared offset, under a classic end of central directory record. Reported with [`zip.prefix_data`](#zipprefix_data).

ART decides how to open a file from its first four bytes (`DexFile::Open`): a file that starts with `PK` is read as a ZIP archive, one that starts with the DEX magic is loaded as a DEX file, so ART runs the prefix instead of the archive's `classes.dex`, while the readers that verify the archive see the ZIP entries. This is the construction of two vulnerabilities:

- CVE-2017-13156 ("Janus"), on Android 5.0 to 8.0 (5.1.1 to 8.0 in the bulletin), fixed by the Android 2017-12-01 security patch level and in Android 8.1: the package installer opened the archive with a ZIP library that accepted data before the first local header, and the JAR signature (v1) does not cover that data, so a DEX file prepended to a signed APK kept its signature. APK Signature Scheme v2, checked from Android 7.0, covers every byte of the file. The fix makes the ZIP library reject any archive that does not start with a local header. The ZIP library of these versions did not read ZIP64 and did not compensate for shifted offsets, which is why both are excluded here.
- CVE-2024-40673, on Android 12 to 14, fixed by the Android 2024-10-01 security patch level and by the ART module update of the same month: `java.util.zip.ZipFile`, used when an application verifies and loads code dynamically, accepted archives that start with neither a local header nor an end of central directory record. No exploit chain has been published for this vulnerability: the link is inferred from the public fix, which makes `java.util.zip.ZipFile` reject such archives, and from ART loading a file that starts with the DEX magic as a DEX file. It cannot point at a harmless construction: an archive that starts with the DEX magic is, by construction, a file that is both a DEX file and a ZIP archive, which no legitimate APK is.

The impact is `archive_rejected`: an up-to-date ZIP library refuses the archive, like any [`zip.prefix_data`](#zipprefix_data). Whether the prefix is a DEX file that ART accepts (version, size, checksum) is not checked.

### `zip.prefix_dex_relocated`

- Variant: `AnomalyKind::DexPrefixRelocated`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities:
  - [CVE-2024-40673](https://nvd.nist.gov/vuln/detail/CVE-2024-40673): Android 12 to 14, fixed by the 2024-10-01 security patch level and by the ART module update of the same month.

The input starts with the DEX magic (`dex\n`), but the archive behind it is located only by a reader that compensates for prepended data ([`zip.offsets_shifted`](#zipoffsets_shifted)) or that reads ZIP64. Reported with [`zip.prefix_data`](#zipprefix_data).

`java.util.zip.ZipFile` computes where the archive starts from the end of central directory record and reads ZIP64, so on Android 12 to 14 before the 2024-10-01 security patch level, or the ART module update of the same month, it opens such a file while ART loads the prefix as a DEX file: CVE-2024-40673 (see [`zip.prefix_dex`](#zipprefix_dex)). The package installer of Android 5.0 to 8.0 did not open it, so it is not a construction of CVE-2017-13156. The impact is `archive_rejected`.

No exploit chain has been published for CVE-2024-40673: the link is inferred from the public fix, which makes `java.util.zip.ZipFile` reject any archive that starts with neither a local header nor an end of central directory record, and from ART loading a file that starts with the DEX magic as a DEX file. It cannot point at a harmless construction: an archive that starts with the DEX magic is, by construction, a file that is both a DEX file and a ZIP archive, which no legitimate APK is.

### `zip.offsets_shifted`

- Variant: `AnomalyKind::OffsetsShifted`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `archive_rejected`
- Known vulnerabilities: none

The central directory is not where the end of central directory says, but is found further, as if the archive had been prepended with `delta` bytes without adjusting its offsets. Android rejects it; some readers compensate and open it. Every offset of the archive has been shifted by `delta` to keep reading.

Reported values:

- `delta`: Number of prepended bytes.

### `zip.cd.hidden_records`

- Variant: `AnomalyKind::HiddenCentralRecords`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

More central directory records follow the number of entries declared by the end of central directory. Android ignores them; a reader that walks the whole central directory sees extra entries.

Reported values:

- `count`: Number of extra records.

### `zip.cd.trailing_bytes`

- Variant: `AnomalyKind::CentralDirectoryTrailingBytes`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious`
- Known vulnerabilities: none

Bytes remain in the central directory after the declared entries, and they are not central directory records.

Reported values:

- `len`: Number of bytes.

### `zip.cd.gap_before_eocd`

- Variant: `AnomalyKind::CentralDirectoryGap`
- Component: `signing_block`, for the whole archive
- Impact: `suspicious`
- Known vulnerabilities: none

The central directory is not immediately followed by the end of central directory record. Android's APK Signature Scheme v2 and v3 verifiers reject such archives.

Reported values:

- `offset`: Offset of the gap.
- `len`: Length of the gap.

### `zip.gap.unaccounted`

- Variant: `AnomalyKind::UnaccountedData`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious` when some bytes are not zero; `informational` when all the bytes are zero
- Known vulnerabilities: none

Bytes before the central directory that belong to no entry and are not the APK Signing Block. Zero-filled gaps are usually alignment padding, for instance before the APK Signing Block.

Reported values:

- `offset`: Offset of the bytes.
- `len`: Number of bytes.
- `zero_filled`: Whether all the bytes are zero.

### `zip.gap.hidden_local_headers`

- Variant: `AnomalyKind::HiddenLocalHeaders`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

Local file header signatures found in bytes that belong to no entry of the central directory. A streaming reader, which follows local headers, sees entries that Android does not.

Reported values:

- `offset`: Offset of the bytes that contain them.
- `count`: Number of signatures found.

### `zip.signing_block.malformed`

- Variant: `AnomalyKind::SigningBlockMalformed`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious`
- Known vulnerabilities: none

The bytes before the central directory end with the APK Signing Block magic, but its size fields are inconsistent.

### `zip.entry.duplicate_name`

- Variant: `AnomalyKind::DuplicateName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `archive_rejected`
- Known vulnerabilities:
  - [CVE-2013-4787](https://nvd.nist.gov/vuln/detail/CVE-2013-4787) ("Master Key"): Android 1.6 to 4.2, fixed in Android 4.3.

Two entries have the same name. Android refuses the archive; other readers keep one or the other.

This is the construction of CVE-2013-4787 ("Master Key", Android bug 8219321), on Android 1.6 to 4.2, fixed in Android 4.3: the JAR signature verifier read the archive with `java.util.zip.ZipFile`, which kept the last entry of each name, while the code that installs and loads the application (the ZIP readers of Dalvik and of the framework) found the first one. An entry placed before a signed entry of the same name was installed without being verified. Every name was affected, and the fix rejects any duplicate. Names are compared byte by byte, like the native readers; names whose bytes differ but that decode to the same Java string are not reported.

Reported values:

- `first`: Index of the first entry with this name.

### `zip.entry.case_collision`

- Variant: `AnomalyKind::CaseCollision`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `informational`
- Known vulnerabilities: none

Two entry names differ only by ASCII case. They collide on case-insensitive file systems. Common in applications whose resource names were shortened by an obfuscator.

Reported values:

- `first`: Index of the first entry with this name.

### `zip.entry.invalid_name`

- Variant: `AnomalyKind::InvalidName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `archive_rejected`
- Known vulnerabilities: none

The name contains a NUL byte or is not UTF-8 by Android's definition. Android refuses the archive.

### `zip.entry.name_not_utf8`

- Variant: `AnomalyKind::NameNotStrictUtf8`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The name passes Android's permissive UTF-8 check (overlong forms, surrogates, five-byte sequences) but is not valid UTF-8.

### `zip.entry.empty_name`

- Variant: `AnomalyKind::EmptyName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The entry has an empty name.

### `zip.entry.long_name`

- Variant: `AnomalyKind::LongName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The name is at least `LONG_NAME_LEN` (4096) bytes long, or one of its path components is longer than `LONG_NAME_COMPONENT_LEN` (255) bytes. Android's native library installer skips such names, except 65535-byte names on devices without the fix for CVE-2026-58995 (see [`zip.entry.name_length_overflow`](#zipentryname_length_overflow)), and no file system can hold them.

Reported values:

- `len`: Length of the name, in bytes.
- `longest_component`: Length of its longest path component, in bytes.

### `zip.entry.name_length_overflow`

- Variant: `AnomalyKind::NameLengthOverflow`
- Component: `native_libraries`
- Impact: `suspicious`
- Known vulnerabilities:
  - [CVE-2026-58995](https://nvd.nist.gov/vuln/detail/CVE-2026-58995): Android 14 to 17 in the bulletin, fixed by the 2026-11-01 security patch level.

A 65535-byte name that crashes the native library installer of devices without the Android 2026-11-01 security patch level: CVE-2026-58995.

`ZipFileRO::getEntryFileName` stored the name length plus one in a `uint16_t`, which wraps to 0 for the longest name a ZIP archive can hold. The check against the caller's 4096-byte buffer then passes, and `memcpy` receives a length of `SIZE_MAX`: it writes past the buffer until it faults. The installer (`NativeLibraryHelper`, in `system_server` during an installation) calls it on every entry that the ZIP library returns for two scans, before looking at the rest of the name: names that start with `lib/` (native libraries, scanned on every device) and names that end with `.bc` (RenderScript bitcode, scanned on 64-bit devices unless the manifest sets `android:multiArch` or an ABI is forced). The fix computes the size as a `size_t`, so patched devices skip the entry.

Reported only when the ZIP library returns the entry to these scans: a name that Android accepts, and a local header that agrees with the central directory. The installation reaches the scans only if Android opens the archive (`ZipArchive::android_accepts`). Android 5.x scanned every entry, so that any 65535-byte name crashes it; that behaviour is not modelled.

The impact is `suspicious`, from the behaviour of a patched Android: the installer skips the entry without failing, as it skips every name of 4096 bytes or more, and the archive installs. The vulnerability is carried by `AnomalyKind::known_vulnerabilities`.

Reported values:

- `lib_prefix`: The name starts with `lib/`.
- `bc_suffix`: The name ends with `.bc`.

### `zip.entry.path_traversal`

- Variant: `AnomalyKind::PathTraversal`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The name contains a `..` path component.

### `zip.entry.absolute_path`

- Variant: `AnomalyKind::AbsolutePath`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The name is an absolute path (leading `/` or `\`, or a drive letter).

### `zip.entry.backslash`

- Variant: `AnomalyKind::Backslash`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The name contains a backslash, a path separator on Windows.

### `zip.entry.symlink`

- Variant: `AnomalyKind::Symlink`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The entry is a Unix symbolic link.

### `zip.entry.dex_unreachable`

- Variant: `AnomalyKind::DexUnreachable`
- Component: `dex`
- Impact: `suspicious`
- Known vulnerabilities: none

A DEX entry that ART never loads: ART opens `classes.dex`, then `classes2.dex`, `classes3.dex` and so on, and stops at the first name that is missing from the archive. Build tools number DEX files without gaps; code placed after a gap is invisible to the application's class loader but not to tools that read every DEX file.

Reported values:

- `missing`: Position of the first missing name in ART's loading order: 1 for `classes.dex`, `N` for `classesN.dex`.

### `zip.entry.lfh_out_of_range`

- Variant: `AnomalyKind::LocalHeaderOutOfRange`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `archive_rejected`
- Known vulnerabilities: none

The local header offset is at or past the central directory. Android refuses the archive.

### `zip.entry.lfh_truncated`

- Variant: `AnomalyKind::LocalHeaderTruncated`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected`
- Known vulnerabilities: none

The local header does not fit before the central directory.

### `zip.entry.lfh_missing`

- Variant: `AnomalyKind::LocalHeaderMissing`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected`
- Known vulnerabilities: none

No local header signature at the offset given by the central directory.

### `zip.entry.lfh_name_mismatch`

- Variant: `AnomalyKind::LocalNameMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected`
- Known vulnerabilities: none

The local header names another file than the central directory. Android cannot read the entry; a streaming reader sees the local name.

### `zip.entry.lfh_method_mismatch`

- Variant: `AnomalyKind::LocalMethodMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The local header declares another compression method. Android uses the central directory and ignores it; a streaming reader does not.

Reported values:

- `central`: Method in the central directory.
- `local`: Method in the local header.

### `zip.entry.lfh_flags_mismatch`

- Variant: `AnomalyKind::LocalFlagsMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The local header declares other general purpose flags.

Reported values:

- `central`: Flags in the central directory.
- `local`: Flags in the local header.

### `zip.entry.lfh_value_mismatch`

- Variant: `AnomalyKind::LocalValueMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected` when the local header announces no data descriptor; `divergence` when the local header announces a data descriptor
- Known vulnerabilities: none

The local header declares another CRC or size. Without a data descriptor Android cannot read the entry; with one, Android ignores the local values but a streaming reader may use them.

Reported values:

- `field`: The field that differs.
- `data_descriptor`: Whether the local header announces a data descriptor.

### `zip.entry.lfh_zip64_invalid`

- Variant: `AnomalyKind::LocalZip64Invalid`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected`
- Known vulnerabilities: none

The local header uses ZIP64 sizes inconsistently.

### `zip.entry.zip64_extra_invalid`

- Variant: `AnomalyKind::Zip64ExtraInvalid`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected`
- Known vulnerabilities: none

The ZIP64 extended information of the central directory record is missing or malformed.

### `zip.entry.data_out_of_range`

- Variant: `AnomalyKind::DataOutOfRange`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected`
- Known vulnerabilities: none

The entry header or data extends past the start of the central directory.

### `zip.entry.encrypted_flag`

- Variant: `AnomalyKind::EncryptedFlag`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The encryption flag is set. Android ignores it and reads the entry in clear; general-purpose readers ask for a password or reject the entry.

Reported values:

- `strong`: Whether the strong encryption flag is set too.

### `zip.entry.unsupported_method`

- Variant: `AnomalyKind::UnsupportedMethod`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`), and once more `jar_signature` when that component is another one
- Impact: `entry_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none

The compression method is neither stored nor deflate. The resource loader reads such an entry as stored, ART and the native library installer fail to extract it, the JAR signature verifier inflates it, and general-purpose readers reject it.

Reported values:

- `method`: The declared method.

### `zip.entry.stored_size_mismatch`

- Variant: `AnomalyKind::StoredSizeMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

A stored entry declares different compressed and uncompressed sizes. Android reads the uncompressed size.

### `zip.entry.overlap`

- Variant: `AnomalyKind::Overlap`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The entry's bytes overlap those of another entry.

Reported values:

- `other`: Index of the other entry.

### `zip.entry.crc_mismatch`

- Variant: `AnomalyKind::CrcMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The CRC-32 of the content does not match the declared value. Android does not check it; general-purpose readers do.

Reported values:

- `declared`: Declared CRC-32.
- `actual`: CRC-32 of the content.

### `zip.entry.data_descriptor_mismatch`

- Variant: `AnomalyKind::DataDescriptorMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none

The data descriptor disagrees with the central directory. The ZIP library's extraction fails (ART, native libraries); the resource loader and the JAR signature verifier do not check it.

### `zip.entry.data_descriptor_unreadable`

- Variant: `AnomalyKind::DataDescriptorUnreadable`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `entry_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none

The data descriptor announced by the local header cannot be read.

### `zip.entry.deflate_trailing_data`

- Variant: `AnomalyKind::DeflateTrailingData`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

Compressed bytes remain after the end of the deflate stream.

Reported values:

- `len`: Number of unused bytes.
