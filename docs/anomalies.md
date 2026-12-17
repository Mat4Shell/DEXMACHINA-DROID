<!-- Generated from crates/droid-archive/src/zip/anomaly.rs, crates/droid-axml/src/xml/anomaly.rs and crates/droid-arsc/src/table/anomaly.rs by `cargo test -p droid-report --test anomaly_catalog -- --ignored`. Do not edit by hand. -->

# Anomaly catalog

DROID reads the files of an Android package the way Android itself reads them, and reports every construction that Android rejects, that Android reads differently from a general-purpose reader or from common analysis tools, or that deserves the attention of an analyst, as an anomaly. This catalog lists every kind of anomaly that DROID's readers can report, one part per format: the ZIP container of the package, the binary XML of its manifest, then its resource table. It is generated from the source code: the descriptions and the reported values are the documentation of each `AnomalyKind`, and the codes, impacts and known vulnerabilities are those that the libraries return. It is not meant to be edited by hand. After a change to the anomalies, regenerate it by running `cargo test -p droid-report --test anomaly_catalog -- --ignored` from the root of the repository; the continuous integration regenerates it for every pull request and fails if the result differs from the committed file.

Each kind of anomaly has a stable code, such as `zip.entry.duplicate_name` or `axml.attribute.unsorted`, which is never renamed and never reused: a kind whose meaning changes gets a new code, and the old one is retired: each part lists the codes its reader no longer reports, which will never be given to another kind. Errors that prevent a reader from opening a file or from reading a part of it, including the resource limits it enforces, have stable codes of their own, listed with each format. They are not anomalies and are not listed here, but they are findings all the same: a file or an entry that could not be read is never to be presented as absent or empty.

The readers follow a common rule: a small input must never make them build a disproportionate structure, nor do disproportionate work. Two kinds of bounds stop them, and they are reported differently. A bound that reflects a property of the file, the same whatever the order of the work and the limits of the reader, is an anomaly: a file can declare far more than its bytes hold, for instance an element whose attributes all overlap the same bytes, strings that overlap one another, or entries of an archive that share the same compressed data, and DROID keeps only what the bytes can hold and reports the construction, so that what it left out is never presented as absent. A limit that measures the work of a reader as a whole, such as the number of units it decodes from all the strings of a document, is not a property of the file: when it is reached, the analysis of the file is reported as incomplete, with what was left undone, and no anomaly is reported.

Android does not read a package with a single reader, and an anomaly names the component whose reaction its impact describes. What a component is depends on the format, and each part of the catalog explains it. The impact says what the anomaly means for an Android device, as seen by that component, and takes one of five values, shared by every format. The impacts speak of the input being analyzed, an archive or a document stored in it such as the manifest, and of its items, the entries of an archive or the nodes and values of a document. `input_rejected` means that Android refuses the whole input: it does not open the archive, or it refuses the document, so that the application cannot be installed as it is. `item_rejected` means that Android accepts the input, but fails on one of its items: when a component accesses an entry, or when the package parser reads a node or a value. `divergence` means that Android accepts the construction, but that a general-purpose reader sees different content, or fails: this is the mark of most anti-analysis tricks, which show one package to Android and another one to the tools that inspect it. `suspicious` means that Android and general-purpose readers agree, but that the construction is hostile, or so unusual that no build tool produces it. `informational` marks a construction worth recording that has no effect on how the file is read. The reference for every impact is an up-to-date Android: the last security tag of the highest version of Android that has a public security branch in the Android Open Source Project, today `android-security-17.0.0_r4` (branch `android17-security-release`). The impact has a single value, which does not depend on the device, and the readers go on past the point where Android would give up whenever the layout of the file allows it, so that a file whose anomalies say `input_rejected` can still be analyzed as far as possible.

Other published versions of Android, newer than the reference or former references still in use, can treat a construction otherwise: a newer platform release can refuse it, or read it in a format that the reference does not know. Each kind lists these versions, with the impact the construction would have if that version were the reference, and says whether they differ by a fix or by a format; the evidence of every finding repeats them after the reference. When a published version refuses or reads more strictly a construction that the reference accepts, Android itself shows two contents, and the impact is at least `divergence`, for as long as such a version is in use. A format that only newer versions understand does not raise the impact: files that the official build tools write in it are sound, and the construction stays `informational`, unless the way the reference reads it is shown to be dangerous. A kind whose occurrences newer versions treat in different ways is split, as for known vulnerabilities.

Known vulnerabilities are a separate dimension, independent of the impact. A kind of anomaly can carry references to known vulnerabilities of Android, as CVE identifiers, that its construction triggers on devices without their fix. They never change the impact, which keeps describing how a patched Android reads the file: a construction that crashes the installer of an unpatched device has the impact `suspicious` when a patched installer simply skips the entry. The references belong to the kind, not to one of its occurrences, so a CVE is linked only to a kind whose every occurrence is the construction of the vulnerability. A broader kind, such as `zip.prefix_data`, whose occurrences are mostly harmless, stays unlinked, and a narrower kind is defined next to it for the vulnerable construction. A link requires a published CVE and public sources, such as a security bulletin or the commit of the fix, that establish what triggers it, and the description of the kind says so when the link is inferred from the fix rather than from a published exploit. A reference is not a detection of the device's version: it says that the construction triggers the vulnerability on a device without the fix, not that the device the application targets is such a device. The affected versions and the security patch level of the fix, as published, are given with each reference. Vulnerabilities whose construction prevents a file from being read, and which DROID can therefore only report as an error, are not linked to any code.

Each part gives an overview of its kinds, in the order of the source, then describes each kind with its code, the Rust variant that represents it, the components it is reported for, its impact, the known vulnerabilities it carries, the other versions of Android that treat it otherwise, its description and the values reported with it.

## ZIP container

The ZIP reader of `droid-archive` reads the container of an Android package the way Android itself reads it. Android does not read an archive with a single reader. All its components locate entries through the same ZIP library, but each reads their content in its own way: the resource loader (`resources`) reads the manifest, the resource table, resources, assets and any entry that no other component claims; ART (`dex`) loads `classes.dex`, `classes2.dex` and the following ones; the native library installer and the dynamic linker (`native_libraries`) handle `lib/<abi>/<name>`; the JAR signature verifier of APK Signature Scheme v1 (`jar_signature`) reads the signature files under `META-INF/` and digests every other entry; and the APK Signature Scheme v2 and v3 verifiers (`signing_block`) treat the central directory and its end record as signed sections. An anomaly about an entry names the component that reads that kind of entry, chosen from its name, and is reported once more for every other component that reacts differently to the same entry. An anomaly about the structure of the archive, which the shared ZIP library reads for every component, names no component. Errors that prevent the reader from opening the archive or from reading an entry have codes under `zip.error`, `zip.limit` and `zip.read`.

### Overview

| Code | Component | Impact | Known vulnerabilities | Other versions |
| :- | :- | :- | :- | :- |
| [`zip.eocd.length_mismatch`](#zipeocdlength_mismatch) | none | `input_rejected` | none | none |
| [`zip.eocd.multiple_candidates`](#zipeocdmultiple_candidates) | none | `divergence` | none | none |
| [`zip.eocd.comment`](#zipeocdcomment) | none | `informational` | none | none |
| [`zip.eocd.multi_disk`](#zipeocdmulti_disk) | none | `divergence` | none | none |
| [`zip.zip64.used`](#zipzip64used) | `signing_block` | `suspicious` | none | none |
| [`zip.zip64.locator_missing`](#zipzip64locator_missing) | none | `input_rejected` | none | none |
| [`zip.zip64.eocd_mismatch`](#zipzip64eocd_mismatch) | none | `divergence` | none | none |
| [`zip.empty`](#zipempty) | none | `input_rejected` | none | none |
| [`zip.prefix_data`](#zipprefix_data) | none | `input_rejected` | none | none |
| [`zip.prefix_dex`](#zipprefix_dex) | none | `input_rejected` | CVE-2017-13156, CVE-2024-40673 | none |
| [`zip.prefix_dex_relocated`](#zipprefix_dex_relocated) | none | `input_rejected` | CVE-2024-40673 | none |
| [`zip.offsets_shifted`](#zipoffsets_shifted) | none | `input_rejected` | none | none |
| [`zip.cd.hidden_records`](#zipcdhidden_records) | none | `divergence` | none | none |
| [`zip.cd.trailing_bytes`](#zipcdtrailing_bytes) | none | `suspicious` | none | none |
| [`zip.cd.gap_before_eocd`](#zipcdgap_before_eocd) | `signing_block` | `suspicious` | none | none |
| [`zip.gap.unaccounted`](#zipgapunaccounted) | none | `suspicious`, `informational` | none | none |
| [`zip.gap.hidden_local_headers`](#zipgaphidden_local_headers) | none | `divergence` | none | none |
| [`zip.signing_block.malformed`](#zipsigning_blockmalformed) | none | `suspicious` | none | none |
| [`zip.entry.duplicate_name`](#zipentryduplicate_name) | entry's reader | `input_rejected` | CVE-2013-4787 | none |
| [`zip.entry.case_collision`](#zipentrycase_collision) | entry's reader | `informational` | none | none |
| [`zip.entry.invalid_name`](#zipentryinvalid_name) | entry's reader | `input_rejected` | none | none |
| [`zip.entry.name_not_utf8`](#zipentryname_not_utf8) | entry's reader | `divergence` | none | none |
| [`zip.entry.empty_name`](#zipentryempty_name) | entry's reader | `suspicious` | none | none |
| [`zip.entry.long_name`](#zipentrylong_name) | entry's reader | `suspicious` | none | none |
| [`zip.entry.name_length_overflow`](#zipentryname_length_overflow) | `native_libraries` | `suspicious` | CVE-2026-58995 | none |
| [`zip.entry.path_traversal`](#zipentrypath_traversal) | entry's reader | `suspicious` | none | none |
| [`zip.entry.absolute_path`](#zipentryabsolute_path) | entry's reader | `suspicious` | none | none |
| [`zip.entry.backslash`](#zipentrybackslash) | entry's reader | `suspicious` | none | none |
| [`zip.entry.symlink`](#zipentrysymlink) | entry's reader | `suspicious` | none | none |
| [`zip.entry.dex_unreachable`](#zipentrydex_unreachable) | `dex` | `suspicious` | none | none |
| [`zip.entry.lfh_out_of_range`](#zipentrylfh_out_of_range) | entry's reader | `input_rejected` | none | none |
| [`zip.entry.lfh_truncated`](#zipentrylfh_truncated) | entry's reader | `item_rejected` | none | none |
| [`zip.entry.lfh_missing`](#zipentrylfh_missing) | entry's reader | `item_rejected` | none | none |
| [`zip.entry.lfh_name_mismatch`](#zipentrylfh_name_mismatch) | entry's reader | `item_rejected` | none | none |
| [`zip.entry.lfh_method_mismatch`](#zipentrylfh_method_mismatch) | entry's reader | `divergence` | none | none |
| [`zip.entry.lfh_flags_mismatch`](#zipentrylfh_flags_mismatch) | entry's reader | `divergence` | none | none |
| [`zip.entry.lfh_value_mismatch`](#zipentrylfh_value_mismatch) | entry's reader | `item_rejected`, `divergence` | none | none |
| [`zip.entry.lfh_zip64_invalid`](#zipentrylfh_zip64_invalid) | entry's reader | `item_rejected` | none | none |
| [`zip.entry.zip64_extra_invalid`](#zipentryzip64_extra_invalid) | entry's reader | `item_rejected` | none | none |
| [`zip.entry.data_out_of_range`](#zipentrydata_out_of_range) | entry's reader | `item_rejected` | none | none |
| [`zip.entry.encrypted_flag`](#zipentryencrypted_flag) | entry's reader | `divergence` | none | none |
| [`zip.entry.unsupported_method`](#zipentryunsupported_method) | entry's reader, `jar_signature` | `item_rejected`, `divergence` | none | none |
| [`zip.entry.stored_size_mismatch`](#zipentrystored_size_mismatch) | entry's reader | `divergence` | none | none |
| [`zip.entry.overlap`](#zipentryoverlap) | entry's reader | `suspicious` | none | none |
| [`zip.entry.shared_data_unread`](#zipentryshared_data_unread) | entry's reader | `informational` | none | none |
| [`zip.entry.lfh_extra_unread`](#zipentrylfh_extra_unread) | entry's reader | `informational` | none | none |
| [`zip.entry.crc_mismatch`](#zipentrycrc_mismatch) | entry's reader | `divergence` | none | none |
| [`zip.entry.data_descriptor_mismatch`](#zipentrydata_descriptor_mismatch) | entry's reader | `item_rejected`, `divergence` | none | none |
| [`zip.entry.data_descriptor_unreadable`](#zipentrydata_descriptor_unreadable) | entry's reader | `item_rejected`, `divergence` | none | none |
| [`zip.entry.deflate_trailing_data`](#zipentrydeflate_trailing_data) | entry's reader | `divergence` | none | none |

### Kinds of anomaly

#### `zip.eocd.length_mismatch`

- Variant: `zip::AnomalyKind::EocdLengthMismatch`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The end of central directory record plus its comment does not end exactly at the end of the input: data was appended after the archive, or the comment length points past the end.

Reported values:

- `declared_end`: Where the record and its declared comment end.
- `actual_len`: Length of the input.

#### `zip.eocd.multiple_candidates`

- Variant: `zip::AnomalyKind::EocdMultipleCandidates`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Other end of central directory signatures were found before the one Android selects. A reader that searches differently may select one of them and see another archive.

Reported values:

- `offsets`: Offsets of the other signatures, closest to the end first.

#### `zip.eocd.comment`

- Variant: `zip::AnomalyKind::EocdComment`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

The archive has a non-empty comment.

Reported values:

- `len`: Length of the comment, in bytes.

#### `zip.eocd.multi_disk`

- Variant: `zip::AnomalyKind::EocdMultiDisk`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The multi-disk fields of the end of central directory record are not those of a single-disk archive. Android ignores them; some readers reject the archive.

Reported values:

- `disk`: Number of this disk.
- `cd_disk`: Disk where the central directory starts.
- `entries_on_disk`: Entries declared on this disk.
- `entries_total`: Entries declared in total.

#### `zip.zip64.used`

- Variant: `zip::AnomalyKind::Zip64`
- Component: `signing_block`, for the whole archive
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The archive uses the ZIP64 end of central directory. Android's APK Signature Scheme v2 and v3 verifiers reject ZIP64 archives.

#### `zip.zip64.locator_missing`

- Variant: `zip::AnomalyKind::Zip64LocatorMissing`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A ZIP64 marker in the end of central directory record made Android look for a ZIP64 locator that is not there. A 65535-byte comment is enough to trigger this. Other readers use the classic record.

#### `zip.zip64.eocd_mismatch`

- Variant: `zip::AnomalyKind::Zip64EocdMismatch`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The classic end of central directory record and the ZIP64 record disagree on a value that is not a ZIP64 marker.

#### `zip.empty`

- Variant: `zip::AnomalyKind::EmptyArchive`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The central directory declares no entry. Android refuses empty archives.

#### `zip.prefix_data`

- Variant: `zip::AnomalyKind::PrefixData`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The input does not start with a local file header. Android requires one at offset zero, so prepended data makes it reject the archive.

Reported values:

- `len`: Length of the data before the first local header.

#### `zip.prefix_dex`

- Variant: `zip::AnomalyKind::DexPrefix`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2017-13156](https://nvd.nist.gov/vuln/detail/CVE-2017-13156) ("Janus"): Android 5.0 to 8.0 (5.1.1 to 8.0 in the bulletin), fixed by the 2017-12-01 security patch level and in Android 8.1.
  - [CVE-2024-40673](https://nvd.nist.gov/vuln/detail/CVE-2024-40673): Android 12 to 14, fixed by the 2024-10-01 security patch level and by the ART module update of the same month.
- Other platform versions: none

The input starts with the DEX magic (`dex\n`) and the archive behind it keeps the layout that a reader trusting the declared offsets opens: the central directory is at its declared offset, under a classic end of central directory record. Reported with [`zip.prefix_data`](#zipprefix_data).

ART decides how to open a file from its first four bytes (`DexFile::Open`): a file that starts with `PK` is read as a ZIP archive, one that starts with the DEX magic is loaded as a DEX file, so ART runs the prefix instead of the archive's `classes.dex`, while the readers that verify the archive see the ZIP entries. This is the construction of two vulnerabilities:

- CVE-2017-13156 ("Janus"), on Android 5.0 to 8.0 (5.1.1 to 8.0 in the bulletin), fixed by the Android 2017-12-01 security patch level and in Android 8.1: the package installer opened the archive with a ZIP library that accepted data before the first local header, and the JAR signature (v1) does not cover that data, so a DEX file prepended to a signed APK kept its signature. APK Signature Scheme v2, checked from Android 7.0, covers every byte of the file. The fix makes the ZIP library reject any archive that does not start with a local header. The ZIP library of these versions did not read ZIP64 and did not compensate for shifted offsets, which is why both are excluded here.
- CVE-2024-40673, on Android 12 to 14, fixed by the Android 2024-10-01 security patch level and by the ART module update of the same month: `java.util.zip.ZipFile`, used when an application verifies and loads code dynamically, accepted archives that start with neither a local header nor an end of central directory record. No exploit chain has been published for this vulnerability: the link is inferred from the public fix, which makes `java.util.zip.ZipFile` reject such archives, and from ART loading a file that starts with the DEX magic as a DEX file. It cannot point at a harmless construction: an archive that starts with the DEX magic is, by construction, a file that is both a DEX file and a ZIP archive, which no legitimate APK is.

The impact is `input_rejected`: an up-to-date ZIP library refuses the archive, like any [`zip.prefix_data`](#zipprefix_data). Whether the prefix is a DEX file that ART accepts (version, size, checksum) is not checked.

#### `zip.prefix_dex_relocated`

- Variant: `zip::AnomalyKind::DexPrefixRelocated`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2024-40673](https://nvd.nist.gov/vuln/detail/CVE-2024-40673): Android 12 to 14, fixed by the 2024-10-01 security patch level and by the ART module update of the same month.
- Other platform versions: none

The input starts with the DEX magic (`dex\n`), but the archive behind it is located only by a reader that compensates for prepended data ([`zip.offsets_shifted`](#zipoffsets_shifted)) or that reads ZIP64. Reported with [`zip.prefix_data`](#zipprefix_data).

`java.util.zip.ZipFile` computes where the archive starts from the end of central directory record and reads ZIP64, so on Android 12 to 14 before the 2024-10-01 security patch level, or the ART module update of the same month, it opens such a file while ART loads the prefix as a DEX file: CVE-2024-40673 (see [`zip.prefix_dex`](#zipprefix_dex)). The package installer of Android 5.0 to 8.0 did not open it, so it is not a construction of CVE-2017-13156. The impact is `input_rejected`.

No exploit chain has been published for CVE-2024-40673: the link is inferred from the public fix, which makes `java.util.zip.ZipFile` reject any archive that starts with neither a local header nor an end of central directory record, and from ART loading a file that starts with the DEX magic as a DEX file. It cannot point at a harmless construction: an archive that starts with the DEX magic is, by construction, a file that is both a DEX file and a ZIP archive, which no legitimate APK is.

#### `zip.offsets_shifted`

- Variant: `zip::AnomalyKind::OffsetsShifted`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The central directory is not where the end of central directory says, but is found further, as if the archive had been prepended with `delta` bytes without adjusting its offsets. Android rejects it; some readers compensate and open it. Every offset of the archive has been shifted by `delta` to keep reading.

Reported values:

- `delta`: Number of prepended bytes.

#### `zip.cd.hidden_records`

- Variant: `zip::AnomalyKind::HiddenCentralRecords`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

More central directory records follow the number of entries declared by the end of central directory. Android ignores them; a reader that walks the whole central directory sees extra entries.

Reported values:

- `count`: Number of extra records.

#### `zip.cd.trailing_bytes`

- Variant: `zip::AnomalyKind::CentralDirectoryTrailingBytes`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

Bytes remain in the central directory after the declared entries, and they are not central directory records.

Reported values:

- `len`: Number of bytes.

#### `zip.cd.gap_before_eocd`

- Variant: `zip::AnomalyKind::CentralDirectoryGap`
- Component: `signing_block`, for the whole archive
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The central directory is not immediately followed by the end of central directory record. Android's APK Signature Scheme v2 and v3 verifiers reject such archives.

Reported values:

- `offset`: Offset of the gap.
- `len`: Length of the gap.

#### `zip.gap.unaccounted`

- Variant: `zip::AnomalyKind::UnaccountedData`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious` when some bytes are not zero; `informational` when all the bytes are zero
- Known vulnerabilities: none
- Other platform versions: none

Bytes before the central directory that belong to no entry and are not the APK Signing Block. Zero-filled gaps are usually alignment padding, for instance before the APK Signing Block.

Reported values:

- `offset`: Offset of the bytes.
- `len`: Number of bytes.
- `zero_filled`: Whether all the bytes are zero.

#### `zip.gap.hidden_local_headers`

- Variant: `zip::AnomalyKind::HiddenLocalHeaders`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Local file header signatures found in bytes that belong to no entry of the central directory. A streaming reader, which follows local headers, sees entries that Android does not.

Reported values:

- `offset`: Offset of the bytes that contain them.
- `count`: Number of signatures found.

#### `zip.signing_block.malformed`

- Variant: `zip::AnomalyKind::SigningBlockMalformed`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The bytes before the central directory end with the APK Signing Block magic, but its size fields are inconsistent.

#### `zip.entry.duplicate_name`

- Variant: `zip::AnomalyKind::DuplicateName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2013-4787](https://nvd.nist.gov/vuln/detail/CVE-2013-4787) ("Master Key"): Android 1.6 to 4.2, fixed in Android 4.3.
- Other platform versions: none

Two entries have the same name. Android refuses the archive; other readers keep one or the other.

This is the construction of CVE-2013-4787 ("Master Key", Android bug 8219321), on Android 1.6 to 4.2, fixed in Android 4.3: the JAR signature verifier read the archive with `java.util.zip.ZipFile`, which kept the last entry of each name, while the code that installs and loads the application (the ZIP readers of Dalvik and of the framework) found the first one. An entry placed before a signed entry of the same name was installed without being verified. Every name was affected, and the fix rejects any duplicate. Names are compared byte by byte, like the native readers; names whose bytes differ but that decode to the same Java string are not reported.

Reported values:

- `first`: Index of the first entry with this name.

#### `zip.entry.case_collision`

- Variant: `zip::AnomalyKind::CaseCollision`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

Two entry names differ only by ASCII case. They collide on case-insensitive file systems. Common in applications whose resource names were shortened by an obfuscator.

Reported values:

- `first`: Index of the first entry with this name.

#### `zip.entry.invalid_name`

- Variant: `zip::AnomalyKind::InvalidName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The name contains a NUL byte or is not UTF-8 by Android's definition. Android refuses the archive.

#### `zip.entry.name_not_utf8`

- Variant: `zip::AnomalyKind::NameNotStrictUtf8`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The name passes Android's permissive UTF-8 check (overlong forms, surrogates, five-byte sequences) but is not valid UTF-8.

#### `zip.entry.empty_name`

- Variant: `zip::AnomalyKind::EmptyName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The entry has an empty name.

#### `zip.entry.long_name`

- Variant: `zip::AnomalyKind::LongName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The name is at least `LONG_NAME_LEN` (4096) bytes long, or one of its path components is longer than `LONG_NAME_COMPONENT_LEN` (255) bytes. Android's native library installer skips such names, except 65535-byte names on devices without the fix for CVE-2026-58995 (see [`zip.entry.name_length_overflow`](#zipentryname_length_overflow)), and no file system can hold them.

Reported values:

- `len`: Length of the name, in bytes.
- `longest_component`: Length of its longest path component, in bytes.

#### `zip.entry.name_length_overflow`

- Variant: `zip::AnomalyKind::NameLengthOverflow`
- Component: `native_libraries`
- Impact: `suspicious`
- Known vulnerabilities:
  - [CVE-2026-58995](https://nvd.nist.gov/vuln/detail/CVE-2026-58995): Android 14 to 17 in the bulletin, fixed by the 2026-11-01 security patch level.
- Other platform versions: none

A 65535-byte name that crashes the native library installer of devices without the Android 2026-11-01 security patch level: CVE-2026-58995.

`ZipFileRO::getEntryFileName` stored the name length plus one in a `uint16_t`, which wraps to 0 for the longest name a ZIP archive can hold. The check against the caller's 4096-byte buffer then passes, and `memcpy` receives a length of `SIZE_MAX`: it writes past the buffer until it faults. The installer (`NativeLibraryHelper`, in `system_server` during an installation) calls it on every entry that the ZIP library returns for two scans, before looking at the rest of the name: names that start with `lib/` (native libraries, scanned on every device) and names that end with `.bc` (RenderScript bitcode, scanned on 64-bit devices unless the manifest sets `android:multiArch` or an ABI is forced). The fix computes the size as a `size_t`, so patched devices skip the entry.

Reported only when the ZIP library returns the entry to these scans: a name that Android accepts, and a local header that agrees with the central directory. The installation reaches the scans only if Android opens the archive (`ZipArchive::android_accepts`). Android 5.x scanned every entry, so that any 65535-byte name crashes it; that behaviour is not modelled.

The impact is `suspicious`, from the behaviour of a patched Android: the installer skips the entry without failing, as it skips every name of 4096 bytes or more, and the archive installs. The vulnerability is carried by `zip::AnomalyKind::known_vulnerabilities`.

Reported values:

- `lib_prefix`: The name starts with `lib/`.
- `bc_suffix`: The name ends with `.bc`.

#### `zip.entry.path_traversal`

- Variant: `zip::AnomalyKind::PathTraversal`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The name contains a `..` path component.

#### `zip.entry.absolute_path`

- Variant: `zip::AnomalyKind::AbsolutePath`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The name is an absolute path (leading `/` or `\`, or a drive letter).

#### `zip.entry.backslash`

- Variant: `zip::AnomalyKind::Backslash`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The name contains a backslash, a path separator on Windows.

#### `zip.entry.symlink`

- Variant: `zip::AnomalyKind::Symlink`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The entry is a Unix symbolic link.

#### `zip.entry.dex_unreachable`

- Variant: `zip::AnomalyKind::DexUnreachable`
- Component: `dex`
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A DEX entry that ART never loads: ART opens `classes.dex`, then `classes2.dex`, `classes3.dex` and so on, and stops at the first name that is missing from the archive. Build tools number DEX files without gaps; code placed after a gap is invisible to the application's class loader but not to tools that read every DEX file.

Reported values:

- `missing`: Position of the first missing name in ART's loading order: 1 for `classes.dex`, `N` for `classesN.dex`.

#### `zip.entry.lfh_out_of_range`

- Variant: `zip::AnomalyKind::LocalHeaderOutOfRange`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The local header offset is at or past the central directory. Android refuses the archive.

#### `zip.entry.lfh_truncated`

- Variant: `zip::AnomalyKind::LocalHeaderTruncated`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The local header does not fit before the central directory.

#### `zip.entry.lfh_missing`

- Variant: `zip::AnomalyKind::LocalHeaderMissing`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

No local header signature at the offset given by the central directory.

#### `zip.entry.lfh_name_mismatch`

- Variant: `zip::AnomalyKind::LocalNameMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The local header names another file than the central directory. Android cannot read the entry; a streaming reader sees the local name.

#### `zip.entry.lfh_method_mismatch`

- Variant: `zip::AnomalyKind::LocalMethodMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The local header declares another compression method. Android uses the central directory and ignores it; a streaming reader does not.

Reported values:

- `central`: Method in the central directory.
- `local`: Method in the local header.

#### `zip.entry.lfh_flags_mismatch`

- Variant: `zip::AnomalyKind::LocalFlagsMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The local header declares other general purpose flags.

Reported values:

- `central`: Flags in the central directory.
- `local`: Flags in the local header.

#### `zip.entry.lfh_value_mismatch`

- Variant: `zip::AnomalyKind::LocalValueMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected` when the local header announces no data descriptor; `divergence` when the local header announces a data descriptor
- Known vulnerabilities: none
- Other platform versions: none

The local header declares another CRC or size. Without a data descriptor Android cannot read the entry; with one, Android ignores the local values but a streaming reader may use them.

Reported values:

- `field`: The field that differs.
- `data_descriptor`: Whether the local header announces a data descriptor.

#### `zip.entry.lfh_zip64_invalid`

- Variant: `zip::AnomalyKind::LocalZip64Invalid`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The local header uses ZIP64 sizes inconsistently.

#### `zip.entry.zip64_extra_invalid`

- Variant: `zip::AnomalyKind::Zip64ExtraInvalid`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The ZIP64 extended information of the central directory record is missing or malformed.

#### `zip.entry.data_out_of_range`

- Variant: `zip::AnomalyKind::DataOutOfRange`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The entry header or data extends past the start of the central directory.

#### `zip.entry.encrypted_flag`

- Variant: `zip::AnomalyKind::EncryptedFlag`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The encryption flag is set. Android ignores it and reads the entry in clear; general-purpose readers ask for a password or reject the entry.

Reported values:

- `strong`: Whether the strong encryption flag is set too.

#### `zip.entry.unsupported_method`

- Variant: `zip::AnomalyKind::UnsupportedMethod`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`), and once more `jar_signature` when that component is another one
- Impact: `item_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none
- Other platform versions: none

The compression method is neither stored nor deflate. The resource loader reads such an entry as stored, ART and the native library installer fail to extract it, the JAR signature verifier inflates it, and general-purpose readers reject it.

Reported values:

- `method`: The declared method.

#### `zip.entry.stored_size_mismatch`

- Variant: `zip::AnomalyKind::StoredSizeMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A stored entry declares different compressed and uncompressed sizes. Android reads the uncompressed size.

#### `zip.entry.overlap`

- Variant: `zip::AnomalyKind::Overlap`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The entry's bytes overlap those of another entry.

Reported values:

- `other`: Index of the other entry.

#### `zip.entry.shared_data_unread`

- Variant: `zip::AnomalyKind::SharedDataUnread`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

The entry is not read, because its data is shared with other entries that already declare all the output the shared bytes can carry.

Android reads every entry on its own, so that entries pointing into the same compressed data inflate it again and again: a few kilobytes then expand to gigabytes, the construction of a non-recursive ZIP bomb. The reader lets the entries that share data, in central directory order, produce together at most the compression ratio limit times the bytes they share, or one entry exempt from that limit when this is more, and does not read the entries beyond. This is a choice of the reader, not a reaction of Android: it comes with the overlap that describes the construction, and reading the entry fails with the read error `zip.read.shared_data`.

Reported values:

- `other`: Index of an entry whose data the entry shares.
- `budget`: The most output, in bytes, that the entries sharing data may produce.

#### `zip.entry.lfh_extra_unread`

- Variant: `zip::AnomalyKind::LocalExtraUnread`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

The extra field of the local header, which carries its ZIP64 sizes, is not parsed, so that the local sizes are not compared with the central directory.

Local headers can be nested in the extra fields of one another, so that parsing each of them walks the same bytes again. The reader parses each local header once, and parses local extra fields only as long as they add up to no more than the input. This is a choice of the reader, not a reaction of Android, which parses the local header on every access.

Reported values:

- `len`: Length of the extra field that was not parsed.

#### `zip.entry.crc_mismatch`

- Variant: `zip::AnomalyKind::CrcMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The CRC-32 of the content does not match the declared value. Android does not check it; general-purpose readers do.

Reported values:

- `declared`: Declared CRC-32.
- `actual`: CRC-32 of the content.

#### `zip.entry.data_descriptor_mismatch`

- Variant: `zip::AnomalyKind::DataDescriptorMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none
- Other platform versions: none

The data descriptor disagrees with the central directory. The ZIP library's extraction fails (ART, native libraries); the resource loader and the JAR signature verifier do not check it.

#### `zip.entry.data_descriptor_unreadable`

- Variant: `zip::AnomalyKind::DataDescriptorUnreadable`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none
- Other platform versions: none

The data descriptor announced by the local header cannot be read.

#### `zip.entry.deflate_trailing_data`

- Variant: `zip::AnomalyKind::DeflateTrailingData`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Compressed bytes remain after the end of the deflate stream.

Reported values:

- `len`: Number of unused bytes.

## Binary XML

The binary XML reader of `droid-axml` reads the compiled XML documents of an Android package, starting with its manifest, the way Android reads them, and `droid-manifest` reads the manifest entry of the archive the way the resource loader does. Every reader of a binary XML document goes through the same parser, so an anomaly about the structure of the document, its chunks, its string pool, its nodes or its strings names no component. The package parser, however, looks the attributes of the manifest up in two ways that react differently to the same bytes. The lookup by resource identifier (`attributes_by_id`) walks the attributes of an element against a sorted list of the identifiers it requests, and never looks at their names nor namespaces: the package parser reads almost every attribute of the manifest this way. The lookup by namespace and name (`attributes_by_name`) compares strings and ignores identifiers: it reads `package`, `split`, `coreApp`, `android:featureFlag`, and the attributes that the lightweight pass of the installer reads, such as `android:versionCode`. An anomaly about an attribute names the lookup whose reaction its impact describes, and is reported once more for the other lookup when it reacts too. The impacts are those of the manifest, the only document read so far: a manifest that Android refuses makes the application impossible to install, which is reported as `input_rejected`, and a value that Android fails to read makes the installation fail when the package parser needs it, which is reported as `item_rejected`. Values that reference resources are kept as raw resource identifiers. Errors that prevent the reader from parsing the document have codes under `axml.error` and `axml.limit`, and a manifest that cannot be found or read has the code `manifest.error.missing` or the code of the ZIP read error. The reader decodes strings up to the characters of the string data, a string costing the larger of its UTF-16 units and the characters Android reads for it: strings that need more overlap one another, which is an anomaly. The limit of the reader on the strings it decodes measures its work, not the document: when it is reached, the analysis of the manifest is reported as incomplete, and no anomaly is reported.

### Overview

| Code | Component | Impact | Known vulnerabilities | Other versions |
| :- | :- | :- | :- | :- |
| [`axml.header.type`](#axmlheadertype) | none | `input_rejected` | none | none |
| [`axml.header.size_invalid`](#axmlheadersize_invalid) | none | `input_rejected` | none | none |
| [`axml.header.header_size`](#axmlheaderheader_size) | none | `divergence` | none | none |
| [`axml.trailing_data`](#axmltrailing_data) | none | `divergence` | none | none |
| [`axml.chunk.invalid`](#axmlchunkinvalid) | none | `input_rejected` | none | none |
| [`axml.chunk.unknown`](#axmlchunkunknown) | none | `divergence` | none | none |
| [`axml.root.missing`](#axmlrootmissing) | none | `input_rejected` | none | none |
| [`axml.string_pool.missing`](#axmlstring_poolmissing) | none | `input_rejected` | none | none |
| [`axml.string_pool.ignored`](#axmlstring_poolignored) | none | `divergence` | none | none |
| [`axml.string_pool.invalid`](#axmlstring_poolinvalid) | none | `input_rejected` | none | none |
| [`axml.string_pool.style_offsets_overrun`](#axmlstring_poolstyle_offsets_overrun) | none | `input_rejected` | CVE-2026-0056 | none |
| [`axml.string_pool.style_offsets_overrun_unchecked`](#axmlstring_poolstyle_offsets_overrun_unchecked) | none | `input_rejected` | CVE-2026-0056, CVE-2026-55290 | none |
| [`axml.string_pool.strings_overlap`](#axmlstring_poolstrings_overlap) | none | `suspicious` | none | none |
| [`axml.resource_map.ignored`](#axmlresource_mapignored) | none | `divergence` | none | none |
| [`axml.node.header_size`](#axmlnodeheader_size) | none | `divergence` | none | none |
| [`axml.element.attribute_layout`](#axmlelementattribute_layout) | none | `divergence` | none | none |
| [`axml.element.attribute_size_small`](#axmlelementattribute_size_small) | none | `input_rejected` | none | none |
| [`axml.element.attribute_overread`](#axmlelementattribute_overread) | none | `input_rejected` | CVE-2026-0076 | none |
| [`axml.element.attributes_truncated`](#axmlelementattributes_truncated) | none | `informational` | none | none |
| [`axml.element.feature_flag`](#axmlelementfeature_flag) | none | `informational` | none | none |
| [`axml.element.unbalanced`](#axmlelementunbalanced) | none | `divergence` | none | none |
| [`axml.element.after_root`](#axmlelementafter_root) | none | `divergence` | none | none |
| [`axml.string.unreadable`](#axmlstringunreadable) | none | `item_rejected` | none | none |
| [`axml.string.utf16_length_mismatch`](#axmlstringutf16_length_mismatch) | none | `divergence` | none | none |
| [`axml.string.embedded_nul`](#axmlstringembedded_nul) | none | `divergence` | none | none |
| [`axml.string.invalid_utf8`](#axmlstringinvalid_utf8) | none | `divergence` | none | none |
| [`axml.string.length_extended`](#axmlstringlength_extended) | none | `divergence` | none | none |
| [`axml.string.odd_offset`](#axmlstringodd_offset) | none | `divergence` | none | none |
| [`axml.string.long`](#axmlstringlong) | none | `suspicious` | none | none |
| [`axml.attribute.name_mismatch`](#axmlattributename_mismatch) | `attributes_by_id` | `divergence` | none | none |
| [`axml.attribute.namespace_mismatch`](#axmlattributenamespace_mismatch) | `attributes_by_id` | `divergence` | none | none |
| [`axml.attribute.framework_id_missing`](#axmlattributeframework_id_missing) | `attributes_by_id` | `divergence` | none | none |
| [`axml.attribute.unknown_framework_id`](#axmlattributeunknown_framework_id) | `attributes_by_id` | `informational` | none | none |
| [`axml.attribute.unsorted`](#axmlattributeunsorted) | `attributes_by_id` | `divergence` | none | none |
| [`axml.attribute.duplicate`](#axmlattributeduplicate) | `attributes_by_id`, `attributes_by_name` | `divergence` | none | none |
| [`axml.attribute.raw_value_mismatch`](#axmlattributeraw_value_mismatch) | `attributes_by_name` | `divergence` | none | none |

### Retired codes

Codes that this reader no longer reports. None of them will ever be given to another kind.

| Code | Retired | Replaced by | Why |
| :- | :- | :- | :- |
| `axml.string.decoding_truncated` | 2026-12-15 | `axml.string_pool.strings_overlap` for strings that overlap; the limit of the reader is no longer an anomaly, but makes the analysis of the manifest incomplete | it reported both a property of the document, strings that overlap, and the limit of the reader on the units it decodes, which measures the work of the reader rather than the document |

### Kinds of anomaly

#### `axml.header.type`

- Variant: `xml::AnomalyKind::HeaderType`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The first chunk is not a binary XML chunk (type 0x0003). Android refuses the document.

Reported values:

- `chunk_type`: Type of the first chunk.

#### `axml.header.size_invalid`

- Variant: `xml::AnomalyKind::HeaderSizeInvalid`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The size of the first chunk is smaller than its header, or larger than the document. Android refuses the document; the reader goes on up to the end of the input.

Reported values:

- `header_size`: Header size of the first chunk.
- `size`: Size of the first chunk.
- `len`: Length of the input.

#### `axml.header.header_size`

- Variant: `xml::AnomalyKind::HeaderSize`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The header of the first chunk is not 8 bytes long. Android starts reading the chunks after the declared header; a reader that assumes an 8-byte header, such as Apktool, reads other bytes.

Reported values:

- `header_size`: Header size of the first chunk.

#### `axml.trailing_data`

- Variant: `xml::AnomalyKind::TrailingData`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Bytes follow the end of the document declared by its first chunk. Android ignores them; a reader that goes on to the end of the input sees them, and some tools fail. A manifest entry whose declared size is larger than the document has this anomaly.

Reported values:

- `offset`: Where the declared document ends.
- `len`: Number of bytes after it.

#### `axml.chunk.invalid`

- Variant: `xml::AnomalyKind::ChunkInvalid`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A chunk or a node fails Android's checks of its header, size or layout. Android refuses the document. The reader skips the chunk when its size allows it, and stops otherwise.

Reported values:

- `chunk_type`: Type of the chunk.
- `problem`: The check that fails.

#### `axml.chunk.unknown`

- Variant: `xml::AnomalyKind::UnknownChunk`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A chunk of a type that Android does not read. Android skips it, before the first node as among the nodes; some tools fail or stop.

Reported values:

- `chunk_type`: Type of the chunk.
- `size`: Size of the chunk.

#### `axml.root.missing`

- Variant: `xml::AnomalyKind::RootMissing`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

Android finds no node before the end of its scan of the chunks, and refuses the document. The scan stops at the first chunk that does not end strictly before the end of the document.

Reported values:

- `stopped_at`: Offset of the chunk that stopped the scan, if any.

#### `axml.string_pool.missing`

- Variant: `xml::AnomalyKind::StringPoolMissing`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

No string pool precedes the first node. Android refuses the document.

#### `axml.string_pool.ignored`

- Variant: `xml::AnomalyKind::StringPoolIgnored`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A string pool that Android does not use: an earlier one, replaced by a later one, or one that comes after the first node. A reader that keeps the first pool, or that reads a pool wherever it finds one, as Apktool does, resolves strings differently from Android.

Reported values:

- `reason`: Why Android does not use it.

#### `axml.string_pool.invalid`

- Variant: `xml::AnomalyKind::StringPoolInvalid`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The string pool that Android selects fails its checks, and Android refuses the document. The reader still resolves the strings that can be located.

Reported values:

- `problem`: The check that fails.

#### `axml.string_pool.style_offsets_overrun`

- Variant: `xml::AnomalyKind::StyleOffsetsOverrun`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0056](https://nvd.nist.gov/vuln/detail/CVE-2026-0056): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.
- Other platform versions: none

The table of style offsets of the selected string pool extends past the end of its chunk, in a pool that Android accepted before the 2026-06-01 security patch level and that the check of that patch level rejects. On such a device, reading the string at `index`, as the package parser does for the strings it uses, reads its style offset past the end of the chunk. Reported with [`axml.string_pool.invalid`](#axmlstring_poolinvalid); the impact is `input_rejected`.

The kind is linked to its vulnerabilities even when another part of the document would make Android refuse it, and whether the package parser actually reads the string at `index` is not checked: the construction is the string pool itself, as the fix describes it. The link cannot point at a harmless construction: a table of style offsets that runs past the end of its chunk exists in no legitimate file, since no build tool writes one.

Reported values:

- `index`: The first string whose style offset lies past the end of the chunk.

#### `axml.string_pool.style_offsets_overrun_unchecked`

- Variant: `xml::AnomalyKind::StyleOffsetsOverrunUnchecked`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0056](https://nvd.nist.gov/vuln/detail/CVE-2026-0056): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.
  - [CVE-2026-55290](https://nvd.nist.gov/vuln/detail/CVE-2026-55290): Android 14 to 17 in the bulletin, fixed by the 2026-09-01 security patch level.
- Other platform versions: none

The table of style offsets of the selected string pool extends past the end of its chunk, in a pool that the check of the 2026-06-01 security patch level still accepts, because the string data starts before the table: only the check of the 2026-09-01 security patch level rejects it. Reading the string at `index` reads its style offset past the end of the chunk on devices without that patch level. Reported with [`axml.string_pool.invalid`](#axmlstring_poolinvalid); the impact is `input_rejected`.

The case that the fix of CVE-2026-55290 describes, a pool without strings, cannot be reached through the package parser, which never reads a string from such a pool, and is not reported.

The kind is linked to its vulnerabilities even when another part of the document would make Android refuse it, and whether the package parser actually reads the string at `index` is not checked: the construction is the string pool itself, as the fix describes it. The link cannot point at a harmless construction: a table of style offsets that runs past the end of its chunk exists in no legitimate file, since no build tool writes one.

Reported values:

- `index`: The first string whose style offset lies past the end of the chunk.

#### `axml.string_pool.strings_overlap`

- Variant: `xml::AnomalyKind::StringsOverlap`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The strings that the document uses need, together, more UTF-16 units than the string data of the pool holds characters: they share bytes, each read from its own offset. A string costs the larger of its decoded units and the characters Android reads for it, so that a string that starts with a zero byte, which decodes to nothing, still costs its declared length. Android reads each of them; no build tool writes strings that overlap, and such strings make a reader decode or copy more text than the file holds. The reader decodes strings up to the characters of the string data, and no further: the strings left undecoded are unknown, not empty.

Reported values:

- `first`: Index of the first string left undecoded.
- `chars`: Characters of the string data of the pool.

#### `axml.resource_map.ignored`

- Variant: `xml::AnomalyKind::ResourceMapIgnored`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A resource map that Android does not use: an earlier one, replaced by a later one, or one that comes after the first node. Attributes are then identified differently by a reader that keeps it.

Reported values:

- `reason`: Why Android does not use it.

#### `axml.node.header_size`

- Variant: `xml::AnomalyKind::NodeHeaderSize`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The header of a node is larger than 16 bytes. Android reads what follows the header after the declared size; a reader that assumes a 16-byte header, such as Apktool or jadx, reads other bytes.

Reported values:

- `header_size`: Header size of the node.

#### `axml.element.attribute_layout`

- Variant: `xml::AnomalyKind::AttributeLayout`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The attributes of an element do not start right after the element structure, or are padded beyond 20 bytes each. Android follows the declared layout; a reader that assumes the standard one reads other bytes. The layout that announces a feature flag is not reported.

Reported values:

- `attribute_start`: Offset of the first attribute, from the element structure.
- `attribute_size`: Size of each attribute.

#### `axml.element.attribute_size_small`

- Variant: `xml::AnomalyKind::AttributeSizeSmall`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The attributes of an element are declared smaller than the 20 bytes that Android reads for each of them. Android refuses the document since the 2026-06-01 security patch level and Android 17; before, it read overlapping attributes.

Reported values:

- `attribute_size`: Size of each attribute.

#### `axml.element.attribute_overread`

- Variant: `xml::AnomalyKind::AttributeOverread`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0076](https://nvd.nist.gov/vuln/detail/CVE-2026-0076): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.
- Other platform versions: none

The attributes of an element are declared smaller than 20 bytes, and the last one, read as 20 bytes, extends past the end of its node, in an element that Android accepted before the 2026-06-01 security patch level. On such a device, reading the attributes, as the package parser does for every element it visits, reads past the bounds that the element was checked against. Reported with [`axml.element.attribute_size_small`](#axmlelementattribute_size_small); the impact is `input_rejected`.

Reported values:

- `overread`: Number of bytes read past the end of the node.

#### `axml.element.attributes_truncated`

- Variant: `xml::AnomalyKind::AttributesTruncated`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

The element declares more attributes than its bytes can hold as separate 20-byte attributes, because they overlap or run past the node. DROID keeps only the first `kept`, so that a small element never makes it build a disproportionate number of attributes, and reports the truncation. Android refuses such an element, which [`axml.element.attribute_size_small`](#axmlelementattribute_size_small) or [`axml.chunk.invalid`](#axmlchunkinvalid) reports with it; the impact, `informational`, is that of the truncation, which describes what DROID left out rather than how Android reads the document.

Reported values:

- `declared`: Number of attributes the element declares.
- `kept`: Number of attributes kept.

#### `axml.element.feature_flag`

- Variant: `xml::AnomalyKind::FeatureFlag`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

The element carries a feature flag in its structure. Since Android 16 QPR1, the parser hides the element and its content when the flag is disabled on the device, so what Android reads depends on the device.

Reported values:

- `name`: String index of the flag name.
- `negated`: Whether the element is kept when the flag is disabled instead.

#### `axml.element.unbalanced`

- Variant: `xml::AnomalyKind::ElementUnbalanced`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Start and end tags do not match. Android only counts them to compute the depth, and never compares their names; a reader that builds an XML tree nests the elements differently, or fails.

Reported values:

- `problem`: How the tags fail to match.

#### `axml.element.after_root`

- Variant: `xml::AnomalyKind::ElementAfterRoot`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

An element follows the end of the first element. The package parser stops at the end of the first element and never reads it; a reader that walks the whole document shows it.

#### `axml.string.unreadable`

- Variant: `xml::AnomalyKind::StringUnreadable`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A string that the document uses cannot be read by Android. The document is accepted, but Android throws an exception if it reads this string, which makes the installation fail when the package parser needs it, as it does for the names of the elements it visits.

Reported values:

- `index`: Index of the string.
- `problem`: Why Android cannot read it.

#### `axml.string.utf16_length_mismatch`

- Variant: `xml::AnomalyKind::StringUtf16LengthMismatch`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string whose declared length in UTF-16 units does not match its content. The package parser ignores that length and reads the string; the native reader, which aapt2 uses, refuses it.

Reported values:

- `index`: Index of the string.
- `declared`: Declared length, in UTF-16 units, modulo 0x8000.
- `actual`: Length of the content, in UTF-16 units.

#### `axml.string.embedded_nul`

- Variant: `xml::AnomalyKind::StringEmbeddedNul`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string contains a zero byte before its declared end. The package parser reads it up to that byte only; a reader that trusts the declared length reads more.

Reported values:

- `index`: Index of the string.
- `read`: Bytes that the package parser reads.
- `declared`: Declared length, in bytes.

#### `axml.string.invalid_utf8`

- Variant: `xml::AnomalyKind::StringInvalidUtf8`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string that is neither valid UTF-8 nor valid modified UTF-8, where a supplementary character may be a high surrogate then a low surrogate of three bytes each. Android decodes every sequence from the leading bits of its first byte, without checking the rest (ART's `NewStringUTF` for the package installer and the framework, libutils' `utf8_to_utf16` for native readers): a surrogate of three bytes becomes one UTF-16 unit, so that a pair is the supplementary character, and a surrogate outside a pair is kept alone in the string, which libutils' `utf16_to_utf8` then drops. Strict decoders fail or replace characters, and Android's own readers disagree on a lone surrogate.

Reported values:

- `index`: Index of the string.

#### `axml.string.length_extended`

- Variant: `xml::AnomalyKind::StringLengthExtended`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string is not terminated at its declared length, but at that length plus a multiple of 0x8000: Android assumes that the length was truncated by an old build tool, and reads the longer string. A reader that trusts the declared length reads a shorter one.

Reported values:

- `index`: Index of the string.
- `declared`: Declared length, in bytes.
- `actual`: Length that Android reads, in bytes.

#### `axml.string.odd_offset`

- Variant: `xml::AnomalyKind::StringOddOffset`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-16 string at an odd byte offset. Android rounds the offset down to a whole character; a reader that uses the byte offset reads other characters.

Reported values:

- `index`: Index of the string.
- `offset`: Declared offset, in bytes.

#### `axml.string.long`

- Variant: `xml::AnomalyKind::LongString`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A string that the document uses is at least `LONG_STRING_LEN` (32768) UTF-16 units long. Android reads it, and ignores it when it names a namespace; very long strings are used to exhaust the memory of analysis tools.

Reported values:

- `index`: Index of the string.
- `len`: Length that Android reads, in UTF-16 units.

#### `axml.attribute.name_mismatch`

- Variant: `xml::AnomalyKind::AttributeNameMismatch`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

An attribute whose resource identifier is a framework attribute, but whose name in the string pool is another one. The lookup by identifier reads it as the framework attribute; a reader that trusts the string pool, and the lookup by name, see another attribute.

Reported values:

- `resource_id`: Resource identifier of the attribute.
- `expected`: Name of the framework attribute with this identifier.

#### `axml.attribute.namespace_mismatch`

- Variant: `xml::AnomalyKind::AttributeNamespaceMismatch`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

An attribute whose resource identifier is a framework attribute, but whose namespace is not the Android namespace. The lookup by identifier ignores namespaces and reads it; a reader that trusts the namespace, and the lookup by name, do not see an Android attribute. Some build tools strip the namespaces of attributes.

Reported values:

- `resource_id`: Resource identifier of the attribute.

#### `axml.attribute.framework_id_missing`

- Variant: `xml::AnomalyKind::FrameworkIdMissing`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

An attribute in the Android namespace whose name is a framework attribute, but whose resource identifier is not that attribute's: the lookup by identifier never reads it as that attribute, while a reader that trusts names does.

Reported values:

- `resource_id`: Resource identifier of the attribute, zero when it has none.

#### `axml.attribute.unknown_framework_id`

- Variant: `xml::AnomalyKind::UnknownFrameworkId`
- Component: `attributes_by_id`
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

An attribute whose resource identifier is in the framework package but names no public framework attribute known to DROID: either an attribute newer than DROID's table, or one that the package parser never requests.

Reported values:

- `resource_id`: Resource identifier of the attribute.

#### `axml.attribute.unsorted`

- Variant: `xml::AnomalyKind::AttributeUnsorted`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

An attribute that the lookup by identifier misses, because the attributes of the element are not sorted by resource identifier: the lookup walks them in order and passes over identifiers smaller than one it has already reached. The package parser ignores the attribute that a naive reader sees.

Reported values:

- `resource_id`: Resource identifier of the attribute.

#### `axml.attribute.duplicate`

- Variant: `xml::AnomalyKind::DuplicateAttribute`
- Component: `attributes_by_id` or `attributes_by_name`, once for each lookup that finds the duplicate
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The element has an earlier attribute with the same identity for this lookup: the same resource identifier for the lookup by identifier, the same namespace and name for the lookup by name. Android reads the first one only; readers that keep the last one, or that refuse duplicates, differ.

Reported values:

- `first`: Index of the earlier attribute, in the element.

#### `axml.attribute.raw_value_mismatch`

- Variant: `xml::AnomalyKind::RawValueMismatch`
- Component: `attributes_by_name`
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

An attribute of type string whose raw value differs from its typed value, or which has no raw value. The lookup by name returns the raw value, or no value when there is none, while the lookup by identifier returns the typed value.

Reported values:

- `missing`: Whether the raw value is missing, rather than different.

## Resource table

The resource table reader of `droid-arsc` reads the resource table of an Android package (`resources.arsc`) the way the resource loader of Android reads it, and resolves the references of the manifest the way the package installer does. The loader walks the chunks of the file, of its tables and of their packages with the checks of Android's chunk iterator, and checks every type specification, type, library, overlayable, staged alias and flagged chunk as Android checks them. Entries are checked when a lookup selects them, as Android does: the reader checks every entry that a lookup can select, follows the chains of references and of parents of every resource, and decodes the strings that values use, for the configuration that the package installer sets, in which every field but the version of Android is unset. Every reader of a resource table, the package installer and the application alike, goes through the same loader, so no anomaly of a resource table names a component. The impacts are those of the package installer on the latest public security branch: a table that Android refuses makes the resources of the application impossible to load, which is reported as `input_rejected`, and an entry, a string or a chain that Android fails on makes the lookup of that resource fail, which is reported as `item_rejected`. The reader follows chains of references for twice the 21 lookups that Android makes and chains of parents for `MAX_PARENT_DEPTH` maps, and decodes strings up to the characters of the string data. A bound that reflects a property of the file, the same whatever the order of the work and the limits of the reader, is reported by an anomaly: a chain longer than its maximum, a cycle, a type specification with more types or a table with more versions than readers expect, strings that overlap. The limits of the reader, a budget of visits of packages and types for all the chains and a budget of UTF-16 units for all the strings, measure its work, not the file: when one is reached, the analysis of the table is reported as incomplete, with what was left undone, and no anomaly is reported.

### Overview

| Code | Component | Impact | Known vulnerabilities | Other versions |
| :- | :- | :- | :- | :- |
| [`arsc.chunk.invalid`](#arscchunkinvalid) | none | `input_rejected` | none | none |
| [`arsc.chunk.truncated`](#arscchunktruncated) | none | `divergence` | none | none |
| [`arsc.chunk.trailing_data`](#arscchunktrailing_data) | none | `divergence` | none | none |
| [`arsc.chunk.unknown`](#arscchunkunknown) | none | `divergence` | none | none |
| [`arsc.chunk.header_too_small`](#arscchunkheader_too_small) | none | `input_rejected` | none | none |
| [`arsc.table.missing`](#arsctablemissing) | none | `item_rejected` | none | none |
| [`arsc.table.repeated`](#arsctablerepeated) | none | `divergence` | none | none |
| [`arsc.table.package_count`](#arsctablepackage_count) | none | `suspicious` | none | none |
| [`arsc.table.many_versions`](#arsctablemany_versions) | none | `suspicious` | none | none |
| [`arsc.string_pool.missing`](#arscstring_poolmissing) | none | `suspicious` | none | none |
| [`arsc.string_pool.ignored`](#arscstring_poolignored) | none | `divergence` | none | none |
| [`arsc.string_pool.package_missing`](#arscstring_poolpackage_missing) | none | `divergence` | none | none |
| [`arsc.string_pool.invalid`](#arscstring_poolinvalid) | none | `input_rejected` | none | none |
| [`arsc.string_pool.style_offsets_overrun`](#arscstring_poolstyle_offsets_overrun) | none | `input_rejected` | CVE-2026-0056 | none |
| [`arsc.string_pool.style_offsets_overrun_unchecked`](#arscstring_poolstyle_offsets_overrun_unchecked) | none | `input_rejected` | CVE-2026-0056, CVE-2026-55290 | none |
| [`arsc.string_pool.strings_overlap`](#arscstring_poolstrings_overlap) | none | `suspicious` | none | none |
| [`arsc.flags.invalid`](#arscflagsinvalid) | none | `input_rejected` | none | none |
| [`arsc.package.invalid`](#arscpackageinvalid) | none | `input_rejected` | none | none |
| [`arsc.package.id_too_large`](#arscpackageid_too_large) | none | `input_rejected` | CVE-2026-0100 | none |
| [`arsc.package.dynamic`](#arscpackagedynamic) | none | `informational` | none | none |
| [`arsc.package.dynamic_id_taken`](#arscpackagedynamic_id_taken) | none | `divergence` | none | android-17.0.0_r2: `informational` |
| [`arsc.package.dynamic_ids_exhausted`](#arscpackagedynamic_ids_exhausted) | none | `divergence` | none | android-17.0.0_r2: `input_rejected` |
| [`arsc.package.dynamic_id_overflow`](#arscpackagedynamic_id_overflow) | none | `divergence` | CVE-2026-58940 | android-17.0.0_r2: `input_rejected` |
| [`arsc.package.by_name_map`](#arscpackageby_name_map) | none | `informational` | none | android-17.0.0_r2: `informational` |
| [`arsc.package.by_name_map_invalid`](#arscpackageby_name_map_invalid) | none | `divergence` | none | android-17.0.0_r2: `input_rejected` |
| [`arsc.package.framework_id`](#arscpackageframework_id) | none | `suspicious` | none | none |
| [`arsc.package.duplicate_id`](#arscpackageduplicate_id) | none | `divergence` | none | none |
| [`arsc.type_spec.invalid`](#arsctype_specinvalid) | none | `input_rejected` | none | none |
| [`arsc.type_spec.repeated`](#arsctype_specrepeated) | none | `divergence` | none | none |
| [`arsc.type_spec.flags_offset`](#arsctype_specflags_offset) | none | `divergence` | none | none |
| [`arsc.type_spec.many_types`](#arsctype_specmany_types) | none | `suspicious` | none | none |
| [`arsc.type.invalid`](#arsctypeinvalid) | none | `input_rejected` | none | none |
| [`arsc.type.config_size`](#arsctypeconfig_size) | none | `suspicious` | none | none |
| [`arsc.type.sparse_offset16`](#arsctypesparse_offset16) | none | `divergence` | none | android-17.0.0_r2: `input_rejected` |
| [`arsc.type.sparse_unsorted`](#arsctypesparse_unsorted) | none | `divergence` | none | none |
| [`arsc.type.entries_past_spec`](#arsctypeentries_past_spec) | none | `divergence` | none | none |
| [`arsc.type.duplicate_config`](#arsctypeduplicate_config) | none | `divergence` | none | none |
| [`arsc.type.flagged`](#arsctypeflagged) | none | `informational` | none | none |
| [`arsc.entry.invalid`](#arscentryinvalid) | none | `item_rejected` | none | none |
| [`arsc.entry.masks_fallback`](#arscentrymasks_fallback) | none | `divergence` | none | none |
| [`arsc.entry.value_unchecked`](#arscentryvalue_unchecked) | none | `suspicious` | none | none |
| [`arsc.entry.value_overread`](#arscentryvalue_overread) | none | `divergence` | CVE-2026-58980 | android-17.0.0_r2: `item_rejected` |
| [`arsc.entry.compact_complex`](#arscentrycompact_complex) | none | `divergence` | none | android-17.0.0_r2: `item_rejected` |
| [`arsc.entry.value_size_unchecked`](#arscentryvalue_size_unchecked) | none | `divergence` | none | android-17.0.0_r2: `item_rejected` |
| [`arsc.entry.value_checked_as_map`](#arscentryvalue_checked_as_map) | none | `item_rejected` | none | android-17.0.0_r2: `suspicious` |
| [`arsc.entry.complex_too_small`](#arscentrycomplex_too_small) | none | `divergence` | none | android-17.0.0_r2: `item_rejected` |
| [`arsc.map.flagged_items`](#arscmapflagged_items) | none | `informational` | none | android-17.0.0_r2: `informational` |
| [`arsc.map.flagged_items_overrun`](#arscmapflagged_items_overrun) | none | `suspicious` | none | android-17.0.0_r2: `suspicious` |
| [`arsc.map.parent_cycle`](#arscmapparent_cycle) | none | `suspicious` | none | none |
| [`arsc.map.parent_missing`](#arscmapparent_missing) | none | `item_rejected` | none | none |
| [`arsc.map.parent_chain_long`](#arscmapparent_chain_long) | none | `suspicious` | none | none |
| [`arsc.reference.cycle`](#arscreferencecycle) | none | `suspicious` | none | none |
| [`arsc.reference.chain_long`](#arscreferencechain_long) | none | `divergence` | none | none |
| [`arsc.reference.missing`](#arscreferencemissing) | none | `item_rejected` | none | none |
| [`arsc.list.invalid`](#arsclistinvalid) | none | `input_rejected` | none | none |
| [`arsc.list.staged_alias_ignored`](#arscliststaged_alias_ignored) | none | `informational` | none | none |
| [`arsc.list.staged_alias_overrun`](#arscliststaged_alias_overrun) | none | `input_rejected` | CVE-2021-39664 | none |
| [`arsc.string.unreadable`](#arscstringunreadable) | none | `item_rejected` | none | none |
| [`arsc.string.utf16_length_mismatch`](#arscstringutf16_length_mismatch) | none | `divergence` | none | none |
| [`arsc.string.embedded_nul`](#arscstringembedded_nul) | none | `divergence` | none | none |
| [`arsc.string.invalid_utf8`](#arscstringinvalid_utf8) | none | `divergence` | none | none |
| [`arsc.string.length_extended`](#arscstringlength_extended) | none | `divergence` | none | none |
| [`arsc.string.odd_offset`](#arscstringodd_offset) | none | `divergence` | none | none |
| [`arsc.string.long`](#arscstringlong) | none | `suspicious` | none | none |

### Kinds of anomaly

#### `arsc.chunk.invalid`

- Variant: `table::AnomalyKind::ChunkInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A chunk fails the checks of Android's chunk iterator: a misaligned chunk, a header smaller than 8 bytes or larger than its chunk, sizes that are not multiples of 4, or a first chunk that does not fit in its container. Android refuses the table. In a flagged chunk the error only ends the list, and is reported as [`arsc.chunk.truncated`](#arscchunktruncated) instead. The reader stops the list at that chunk.

Reported values:

- `container`: Where the list is.
- `problem`: The check that fails.

#### `arsc.chunk.truncated`

- Variant: `table::AnomalyKind::ChunksTruncated`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A chunk of a list after the first one extends past the end of its container, or a chunk of a flagged chunk fails the checks of the chunk iterator. Android stops the list there, keeps the chunks it already read and ignores the rest without failing; aapt2 and Apktool fail.

Reported values:

- `container`: Where the list is.
- `len`: Number of bytes of the container that Android ignores.

#### `arsc.chunk.trailing_data`

- Variant: `table::AnomalyKind::TrailingData`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Fewer than 8 bytes follow the last chunk of a list, too few for a chunk header. Android ignores them; some tools fail.

Reported values:

- `container`: Where the list is.
- `len`: Number of bytes after the last chunk.

#### `arsc.chunk.unknown`

- Variant: `table::AnomalyKind::UnknownChunk`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A chunk of a type that Android does not read where it is. Android skips it; aapt2 fails on one in a flagged chunk, and other tools stop. A by-name map in a package, which newer versions of Android read, is reported as [`arsc.package.by_name_map`](#arscpackageby_name_map) or [`arsc.package.by_name_map_invalid`](#arscpackageby_name_map_invalid) instead.

Reported values:

- `container`: Where the chunk is.
- `chunk_type`: Type of the chunk.

#### `arsc.chunk.header_too_small`

- Variant: `table::AnomalyKind::HeaderTooSmall`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The header of a chunk is smaller than the structure that its type requires. Android refuses the table.

Reported values:

- `chunk_type`: Type of the chunk.
- `header_size`: Header size, as declared.
- `required`: Header size that the type requires.

#### `arsc.table.missing`

- Variant: `table::AnomalyKind::TableMissing`
- Component: none: the table, read by the loader that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The file has no table chunk. Android loads an empty table, and every lookup of a resource of the application fails.

#### `arsc.table.repeated`

- Variant: `table::AnomalyKind::TableRepeated`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A second table chunk. Android loads its packages too, and keeps the global string pool of the first table that has one; aapt2 ignores it.

#### `arsc.table.package_count`

- Variant: `table::AnomalyKind::PackageCount`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The table declares more packages than it holds. Android accepts it, but reserves memory for every declared package, up to 2^32; no build tool writes a wrong count.

Reported values:

- `declared`: Number of packages that the header declares.
- `found`: Number of package chunks in the table.

#### `arsc.table.many_versions`

- Variant: `table::AnomalyKind::ManyVersions`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

Types qualify more than `MAX_VERSIONS` (64) distinct versions of Android up to the reference. The package installer selects among them by the version of the device, so that a value read from the manifest can change at each of these versions; DROID resolves the references of the manifest for every version where the selection can change, and leaves them unresolved past this number. No build tool writes so many: the most in the tables of 102 applications of F-Droid is 13.

Reported values:

- `versions`: Number of distinct versions, up to the reference.

#### `arsc.string_pool.missing`

- Variant: `table::AnomalyKind::StringPoolMissing`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

No table has a global string pool. Android accepts it, but every value of type string fails to read; no build tool writes such a table.

#### `arsc.string_pool.ignored`

- Variant: `table::AnomalyKind::StringPoolIgnored`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A string pool that Android does not use. aapt2 and Apktool take the pools of a package in order, rather than at the offsets the package declares, and see other names.

Reported values:

- `reason`: Why Android does not use it.

#### `arsc.string_pool.package_missing`

- Variant: `table::AnomalyKind::PackagePoolMissing`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A package has no pool of type names or no pool of entry names at the offset it declares. Android accepts it, since it only needs the names to look resources up by name; aapt2 fails.

Reported values:

- `pool`: The pool that is missing.

#### `arsc.string_pool.invalid`

- Variant: `table::AnomalyKind::StringPoolInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A string pool that Android uses fails its checks, and Android refuses the table. The reader still reads the strings that can be located.

Reported values:

- `pool`: The pool.
- `problem`: The check that fails.

#### `arsc.string_pool.style_offsets_overrun`

- Variant: `table::AnomalyKind::StyleOffsetsOverrun`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0056](https://nvd.nist.gov/vuln/detail/CVE-2026-0056): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.
- Other platform versions: none

The table of style offsets of the global string pool extends past the end of its chunk, in a pool that Android accepted before the 2026-06-01 security patch level and that the check of that patch level rejects. On such a device, reading the string at `index` as the framework reads the strings of resources (`StringBlock.getSequence`, used by `TypedArray.getString`, `getNonConfigurationString` and `Resources.getText`), which also reads its style, reads its style offset past the end of the chunk. Reported with [`arsc.string_pool.invalid`](#arscstring_poolinvalid); the impact is `input_rejected`.

The kind is linked to its vulnerabilities even when another part of the table would make Android refuse it, and whether a value of the table references the string at `index` is not checked: the construction is the string pool itself, as the fix describes it. The link cannot point at a harmless construction: a table of style offsets that runs past the end of its chunk exists in no legitimate file, since no build tool writes one. The pools of type and entry names are never read with their styles, and are not linked.

Reported values:

- `index`: The first string whose style offset lies past the end of the chunk.

#### `arsc.string_pool.style_offsets_overrun_unchecked`

- Variant: `table::AnomalyKind::StyleOffsetsOverrunUnchecked`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0056](https://nvd.nist.gov/vuln/detail/CVE-2026-0056): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.
  - [CVE-2026-55290](https://nvd.nist.gov/vuln/detail/CVE-2026-55290): Android 14 to 17 in the bulletin, fixed by the 2026-09-01 security patch level.
- Other platform versions: none

The table of style offsets of the global string pool extends past the end of its chunk, in a pool that the check of the 2026-06-01 security patch level still accepts, because the string data starts before the table: only the check of the 2026-09-01 security patch level rejects it. Reading the string at `index` with its style, as the framework reads the strings of resources, reads its style offset past the end of the chunk on devices without that patch level. Reported with [`arsc.string_pool.invalid`](#arscstring_poolinvalid); the impact is `input_rejected`.

The case that the fix of CVE-2026-55290 describes, a pool without strings, cannot be reached, since no string can be read from such a pool, and is not reported.

The kind is linked to its vulnerabilities even when another part of the table would make Android refuse it, and whether a value of the table references the string at `index` is not checked: the construction is the string pool itself, as the fix describes it. The link cannot point at a harmless construction: a table of style offsets that runs past the end of its chunk exists in no legitimate file, since no build tool writes one.

Reported values:

- `index`: The first string whose style offset lies past the end of the chunk.

#### `arsc.string_pool.strings_overlap`

- Variant: `table::AnomalyKind::StringsOverlap`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The strings that values use need, together, more UTF-16 units than the string data of the global pool holds characters: they share bytes, each read from its own offset. Android reads each of them; no build tool writes strings that overlap, and such strings make a reader decode more text than the file holds. The reader decodes strings up to the characters of the string data, and no further.

Reported values:

- `first`: Index of the first string left undecoded.
- `chars`: Characters of the string data of the pool.

#### `arsc.flags.invalid`

- Variant: `table::AnomalyKind::FlagsInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

The flag list of the table, or a flagged chunk, fails Android's checks. On the builds of Android that read flagged resources, Android refuses the table; the others ignore both chunks.

Reported values:

- `problem`: The check that fails.

#### `arsc.package.invalid`

- Variant: `table::AnomalyKind::PackageInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A package that Android refuses, and with it the table.

Reported values:

- `problem`: The check that fails.

#### `arsc.package.id_too_large`

- Variant: `table::AnomalyKind::PackageIdTooLarge`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0100](https://nvd.nist.gov/vuln/detail/CVE-2026-0100): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.
- Other platform versions: none

A package whose identifier, stored on 32 bits, is larger than 255, when resource identifiers hold it on 8 bits. Android refuses the package, and with it the table; Android without the fix used the identifier as an index of a table of 256 packages and wrote out of its bounds. The reader goes on with the low byte of the identifier.

Reported values:

- `id`: The identifier, as stored.

#### `arsc.package.dynamic`

- Variant: `table::AnomalyKind::DynamicPackage`
- Component: none: the table, read by the loader that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

A package with identifier 0, the mark of a shared library: Android gives it an identifier when it loads it.

#### `arsc.package.dynamic_id_taken`

- Variant: `table::AnomalyKind::DynamicIdTaken`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): gives the library an identifier that no package takes, impact `informational`

A shared library of the table to which Android gives, when the package installer loads the table after the framework, the identifier of a package of the table, or that of applications (0x7f). Android gives shared libraries the identifiers from 0x02 in the order of the table, without checking those that are taken: the library then joins the group of that package, and a lookup of one of its resources can find a value of the library, or of the package where the library would be looked up. A reader that keeps packages apart, and newer versions of Android, which skip the identifiers that are taken, see other values. No build tool writes such a table.

Reported values:

- `id`: The identifier given to the library.

#### `arsc.package.dynamic_ids_exhausted`

- Variant: `table::AnomalyKind::DynamicIdsExhausted`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): refuses the assets, impact `input_rejected`

The table has more shared libraries than newer versions of Android have identifiers left for them, once the framework (0x01), applications (0x7f) and the packages of the table have theirs. Newer versions fail to set the assets of the package installer, which then cannot read the application; the reference gives them identifiers anyway, taken ones ([`arsc.package.dynamic_id_taken`](#arscpackagedynamic_id_taken)) or, past 255, out of bounds ([`arsc.package.dynamic_id_overflow`](#arscpackagedynamic_id_overflow)).

Reported values:

- `packages`: Number of shared libraries in the table.
- `free`: Identifiers that newer versions have left for them.

#### `arsc.package.dynamic_id_overflow`

- Variant: `table::AnomalyKind::DynamicIdOverflow`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities:
  - [CVE-2026-58940](https://nvd.nist.gov/vuln/detail/CVE-2026-58940): Android 17 in the release bulletin of Android 17 QPR2, fixed by that release.
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): refuses the assets, impact `input_rejected`

The table has 255 shared libraries or more. Android gives the 255th the identifier 256, and uses it as an index of its table of 256 packages: it reads, and may write, past its end, in the process that loads the table, the package installer among them. Newer versions refuse the assets. The reader gives these libraries no identifier.

The kind is linked to its vulnerability even when another part of the table would make Android refuse it: the construction is the number of shared libraries, as the fix describes it ("heap OOB read/write on an out-of-bounds package ID"). The release bulletin links no fix; the link rests on the fix of the development branch of Android 17 QPR2 that carries its bug number.

Reported values:

- `packages`: Number of shared libraries in the table.

#### `arsc.package.by_name_map`

- Variant: `table::AnomalyKind::ByNameMap`
- Component: none: the table, read by the loader that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, format): read when its flag is on, impact `informational`

A by-name map in a package (chunk 0x0209). The reference skips it, like any chunk it does not know. Newer versions of Android read it, when their flag `generate_external_resource_idmaps` is on, to map the resources that the package references in other packages to names. The map passes their checks.

#### `arsc.package.by_name_map_invalid`

- Variant: `table::AnomalyKind::ByNameMapInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): refuses the table when its flag is on, impact `input_rejected`

A by-name map in a package (chunk 0x0209) that newer versions of Android refuse, with the package and the table, when their flag `generate_external_resource_idmaps` is on. The reference skips it. Newer versions stop loading the package at the first map they refuse: the maps that follow it in the package are not reported. Names that Android finds empty only after converting them to UTF-8 are not recognized, only empty strings; names of target packages longer than 1024 characters are told apart by their offset in the pool.

Reported values:

- `problem`: The check that fails.

#### `arsc.package.framework_id`

- Variant: `table::AnomalyKind::FrameworkPackageId`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A package with identifier 1, that of the framework. Android loads it in the same group as the framework, after it: one of its values replaces a value of the framework wherever its configuration is a better match. No build tool writes it for an application.

#### `arsc.package.duplicate_id`

- Variant: `table::AnomalyKind::DuplicatePackageId`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Two packages of the file have the same identifier. Android looks a resource up in both, in order, and takes a value of the second only for a better configuration; aapt2 merges packages by name.

Reported values:

- `id`: The identifier.

#### `arsc.type_spec.invalid`

- Variant: `table::AnomalyKind::TypeSpecInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A type specification that Android refuses, and with it the table.

Reported values:

- `id`: Identifier of the type, as stored.
- `problem`: The check that fails.

#### `arsc.type_spec.repeated`

- Variant: `table::AnomalyKind::TypeSpecRepeated`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A second type specification with the same identifier in a package. Android ignores it, flags included, and adds the types that follow to the first one.

Reported values:

- `id`: Identifier of the type.

#### `arsc.type_spec.flags_offset`

- Variant: `table::AnomalyKind::TypeSpecFlagsOffset`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A type specification whose header is not 16 bytes long. Android reads the flags of its entries 16 bytes after its start, whatever its header size; aapt2 reads them after the header, and sees other flags.

Reported values:

- `header_size`: Header size, as declared.

#### `arsc.type_spec.many_types`

- Variant: `table::AnomalyKind::TypeSpecManyTypes`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A type specification with more than `MANY_TYPES` (1024) types. Every lookup of one of its resources considers each of them: Android when it filters the types for a configuration, and every reader that looks a resource up. No build tool writes so many: the most in the tables of 102 applications of F-Droid is 199.

Reported values:

- `id`: Identifier of the type, as stored.
- `types`: Number of types.

#### `arsc.type.invalid`

- Variant: `table::AnomalyKind::TypeInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A type that Android refuses, and with it the table.

Reported values:

- `id`: Identifier of the type, as stored.
- `problem`: The check that fails.

#### `arsc.type.config_size`

- Variant: `table::AnomalyKind::ConfigSize`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

The configuration of a type declares a size larger than the header of the type has room for. Android copies the configuration anyway, up to 64 bytes, from the bytes that follow the header: the table of entry offsets, or the chunk that follows, or past the end of the file. No build tool writes such a type.

Reported values:

- `declared`: Size of the configuration, as declared.
- `room`: Bytes of the header that the configuration has room for.
- `past_end`: Whether the copy reads past the end of the file.

#### `arsc.type.sparse_offset16`

- Variant: `table::AnomalyKind::SparseOffset16`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): rejects the type, and the table, impact `input_rejected`

A type whose flags say both sparse and 16-bit offsets. Android checks the table of offsets as 2 bytes per entry, but reads it as sparse entries of 4 bytes, past the space it checked; aapt2 does the same. No build tool writes such a type. Newer versions of Android refuse it.

#### `arsc.type.sparse_unsorted`

- Variant: `table::AnomalyKind::SparseUnsorted`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The entries of a sparse type are not sorted by index. Android looks them up by binary search, and misses some of the entries that the type holds; a reader that walks the entries sees them.

Reported values:

- `position`: Position, in the table of the type, of the first entry out of order.

#### `arsc.type.entries_past_spec`

- Variant: `table::AnomalyKind::EntriesPastSpec`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A type with more entries than its type specification. Android serves the extra entries, with no flags; no build tool writes it.

Reported values:

- `entry_count`: Number of entries of the type.
- `spec_count`: Number of entries of the type specification.

#### `arsc.type.duplicate_config`

- Variant: `table::AnomalyKind::DuplicateConfig`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

Two types of a type specification have the same configuration. Android takes, for each entry, the first that has it; a reader that merges them, as aapt2 does, may keep the second.

Reported values:

- `first`: Offset of the first type with that configuration.

#### `arsc.type.flagged`

- Variant: `table::AnomalyKind::FlaggedType`
- Component: none: the table, read by the loader that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

A type in a flagged chunk. On the builds of Android that read flagged resources, it is used when its flag says so, and is then preferred to a type with the same configuration; other builds ignore it. The value of its resources depends on the device. The name of the flag is the string at `flag` in the global string pool, which `ResourceTable::string` gives.

Reported values:

- `flag`: Index of the name of the flag in the global string pool.
- `negated`: Whether the flag is negated.

#### `arsc.entry.invalid`

- Variant: `table::AnomalyKind::EntryInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

Entries of a type that Android fails on when a lookup selects them: the lookup of the resource then fails for the configurations that select this type, without falling back on another configuration. Reported once for each type, with the first such entry.

Reported values:

- `first`: Index of the first such entry.
- `count`: Number of such entries in the type.
- `problem`: The check that the first fails.

#### `arsc.entry.masks_fallback`

- Variant: `table::AnomalyKind::EntryMasksFallback`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

The configuration that the package installer selects for a resource has an invalid entry, while another configuration it can select has a valid one. Android checks only the entry of the best configuration and fails, without falling back: the resource does not exist for the installer, while a reader that skips invalid entries finds a value.

Reported values:

- `resource`: The resource.

#### `arsc.entry.value_unchecked`

- Variant: `table::AnomalyKind::EntryValueUnchecked`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

An entry of 16 bytes or more without the complex flag. Android checks it as a map, but reads it as a value, at the end of the entry, which it never checks; aapt2 reads it the same way. No build tool writes it. The value is a valid one, which newer versions of Android, that check such an entry as a value, read the same way. When the value lies past the end of the chunk, [`arsc.entry.value_overread`](#arscentryvalue_overread) is reported instead, and when its size is not valid, [`arsc.entry.value_size_unchecked`](#arscentryvalue_size_unchecked).

Reported values:

- `resource`: The resource.

#### `arsc.entry.value_overread`

- Variant: `table::AnomalyKind::EntryValueOverread`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities:
  - [CVE-2026-58980](https://nvd.nist.gov/vuln/detail/CVE-2026-58980): Android 17 in the release bulletin of Android 17 QPR2, fixed by that release.
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): rejects the entry, impact `item_rejected`

An entry of 16 bytes or more without the complex flag, whose value, which Android reads at the end of the entry without checking it, lies past the end of its chunk: Android reads it out of bounds, from the chunks that follow or past the end of the file. The release bulletin that publishes the vulnerability links no fix; the link rests on the fix of the development branch of Android 17 QPR2 that carries its bug number, which makes Android check such an entry as a value.

Reported values:

- `resource`: The resource.

#### `arsc.entry.compact_complex`

- Variant: `table::AnomalyKind::CompactComplex`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): rejects the entry, impact `item_rejected`

A compact entry with the complex flag. Android reads it as a value, since a compact entry is never a map; newer versions of Android refuse it, and readers that check the complex flag first read a map.

Reported values:

- `resource`: The resource.

#### `arsc.entry.value_size_unchecked`

- Variant: `table::AnomalyKind::EntryValueSizeUnchecked`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): rejects the entry, impact `item_rejected`

An entry of 16 bytes or more without the complex flag, whose value lies in the chunk but declares a size smaller than 8 bytes, or one that runs past the end of the chunk. Android checks the entry as a map and reads the value without checking it; newer versions of Android check the entry as a value, and refuse it. No build tool writes it.

Reported values:

- `resource`: The resource.

#### `arsc.entry.value_checked_as_map`

- Variant: `table::AnomalyKind::EntryValueCheckedAsMap`
- Component: none: the table, read by the loader that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): reads the value, impact `suspicious`

An entry of 16 bytes or more without the complex flag, that Android refuses because it checks it as a map, whose items do not start on 4 bytes or do not fit in the chunk, while it holds a valid value at its end. Newer versions of Android check such an entry as a value, and read that value. Reported with [`arsc.entry.invalid`](#arscentryinvalid). No build tool writes it.

Reported values:

- `resource`: The resource.

#### `arsc.entry.complex_too_small`

- Variant: `table::AnomalyKind::EntryComplexTooSmall`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, fix): rejects the entry, impact `item_rejected`

An entry with the complex flag, not compact, smaller than 16 bytes: too small for the header of a map. Android reads it as a value, at the end of the entry; readers that check the complex flag first read a map, and newer versions of Android refuse it. No build tool writes it.

Reported values:

- `resource`: The resource.

#### `arsc.map.flagged_items`

- Variant: `table::AnomalyKind::FlaggedMapItems`
- Component: none: the table, read by the loader that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, format): reads items of 14 bytes, filtered by their flags, impact `informational`

A map whose items carry feature flags (flag 0x20 of the entry), as the aapt2 of Android 17 QPR2 writes them: items of 14 bytes, a flag after each item. The reference does not know the flag and reads items of 12 bytes, which see other keys and values than those written, within the chunk; newer versions read the items, and leave out those whose flag is off. Only the application reads maps, at run time, for its styles and arrays: the package installer does not.

Reported values:

- `resource`: The resource.

#### `arsc.map.flagged_items_overrun`

- Variant: `table::AnomalyKind::FlaggedMapItemsOverrun`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions:
  - android-17.0.0_r2 (`android17-qpr2-release`, commit `008444ab4b0b`, newer, format): knows the flag, impact `suspicious`

A map whose items carry feature flags (flag 0x20 of the entry), and whose count of items, at 14 bytes each, runs past the end of its chunk: a structural malformation. The reference, which does not know the flag, reads items of 12 bytes. No build tool writes such a map.

The kind stays suspicious, although the flag is a format that only newer versions of Android understand: that exemption covers sound files written by the official build tools, and a map whose items run past its chunk is never sound.

Reported values:

- `resource`: The resource.

#### `arsc.map.parent_cycle`

- Variant: `table::AnomalyKind::ParentCycle`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A map whose chain of parents comes back to one of its maps. Android detects the cycle and reads the map that closes it without its parent; no build tool writes such a chain.

Reported values:

- `resource`: The resource whose chain was followed.

#### `arsc.map.parent_missing`

- Variant: `table::AnomalyKind::ParentMissing`
- Component: none: the table, read by the loader that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A map whose parent is a resource of the table that does not exist for the package installer's configuration. Android fails to read the map.

Reported values:

- `resource`: The resource whose chain was followed.
- `parent`: The missing parent.

#### `arsc.map.parent_chain_long`

- Variant: `table::AnomalyKind::ParentChainLong`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A chain of parents longer than `MAX_PARENT_DEPTH` (64) maps. Android reads it by recursion, without a limit, and merges every level in memory; the reader stops at that depth, so that the rest of the chain is not checked.

Reported values:

- `resource`: The resource whose chain was followed.

#### `arsc.reference.cycle`

- Variant: `table::AnomalyKind::ReferenceCycle`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A chain of references that comes back to one of its resources. Android follows it for 21 lookups and stops on a reference, which the package installer then reads as an unresolved reference; no build tool writes such a chain.

Reported values:

- `resource`: The resource whose chain was followed.

#### `arsc.reference.chain_long`

- Variant: `table::AnomalyKind::ReferenceChainLong`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A chain of references longer than the 21 lookups that Android follows: Android stops on a reference, while a reader that follows the chain to its end sees a value.

Reported values:

- `resource`: The resource whose chain was followed.

#### `arsc.reference.missing`

- Variant: `table::AnomalyKind::ReferenceMissing`
- Component: none: the table, read by the loader that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A reference to a resource of a package of the table that does not exist for the package installer's configuration. Android fails to resolve it.

Reported values:

- `resource`: The resource that holds the reference.
- `target`: The resource that does not exist.
- `missing`: What is missing.

#### `arsc.list.invalid`

- Variant: `table::AnomalyKind::ListInvalid`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A chunk that lists libraries, overlayable resources or staged aliases fails Android's checks, and Android refuses the table.

Reported values:

- `chunk_type`: Type of the chunk.
- `problem`: The check that fails.

#### `arsc.list.staged_alias_ignored`

- Variant: `table::AnomalyKind::StagedAliasIgnored`
- Component: none: the table, read by the loader that every reader shares
- Impact: `informational`
- Known vulnerabilities: none
- Other platform versions: none

Staged aliases in a package other than the framework. Android ignores them.

#### `arsc.list.staged_alias_overrun`

- Variant: `table::AnomalyKind::StagedAliasOverrun`
- Component: none: the table, read by the loader that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2021-39664](https://nvd.nist.gov/vuln/detail/CVE-2021-39664): Android 12 in the bulletin, fixed by the 2022-02-01 security patch level.
- Other platform versions: none

Staged aliases of the framework whose number, as declared, does not fit in their chunk. Android refuses the package, and with it the table; Android without the fix read the aliases past the chunk.

Reported values:

- `declared`: Number of aliases, as declared.
- `room`: Number of aliases that the chunk holds.

#### `arsc.string.unreadable`

- Variant: `table::AnomalyKind::StringUnreadable`
- Component: none: the table, read by the loader that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none
- Other platform versions: none

A string of the global pool that a value uses and that Android cannot read. Reading the value fails.

Reported values:

- `index`: Index of the string in the pool.
- `problem`: Why it cannot be read.

#### `arsc.string.utf16_length_mismatch`

- Variant: `table::AnomalyKind::StringUtf16LengthMismatch`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string whose declared length in UTF-16 units differs from the length of its text. Android ignores the declared length; readers that trust it read another string.

Reported values:

- `index`: Index of the string.
- `declared`: Length in UTF-16 units, as declared (15 bits).
- `actual`: Length of the text in UTF-16 units.

#### `arsc.string.embedded_nul`

- Variant: `table::AnomalyKind::StringEmbeddedNul`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string with a zero byte before its end. The framework stops at it; readers that use the declared length read further.

Reported values:

- `index`: Index of the string.
- `read`: Bytes that the framework reads.
- `declared`: Bytes of the string.

#### `arsc.string.invalid_utf8`

- Variant: `table::AnomalyKind::StringInvalidUtf8`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string that is neither valid UTF-8 nor valid modified UTF-8, where a supplementary character may be a high surrogate then a low surrogate of three bytes each. Android decodes every sequence from the leading bits of its first byte, without checking the rest (ART's `NewStringUTF` for the package installer and the framework, libutils' `utf8_to_utf16` for native readers): a surrogate of three bytes becomes one UTF-16 unit, so that a pair is the supplementary character, and a surrogate outside a pair is kept alone in the string, which libutils' `utf16_to_utf8` then drops. Strict decoders fail or replace characters, and Android's own readers disagree on a lone surrogate.

Reported values:

- `index`: Index of the string.

#### `arsc.string.length_extended`

- Variant: `table::AnomalyKind::StringLengthExtended`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-8 string whose terminator Android finds only past its declared length, at the declared length plus a multiple of 0x8000: Android reads it with that length, readers that trust the declared length do not.

Reported values:

- `index`: Index of the string.
- `declared`: Length in bytes, as declared.
- `actual`: Length in bytes, as Android reads it.

#### `arsc.string.odd_offset`

- Variant: `table::AnomalyKind::StringOddOffset`
- Component: none: the table, read by the loader that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none
- Other platform versions: none

A UTF-16 string at an odd offset, which Android rounds down.

Reported values:

- `index`: Index of the string.
- `offset`: The offset, as stored.

#### `arsc.string.long`

- Variant: `table::AnomalyKind::LongString`
- Component: none: the table, read by the loader that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none
- Other platform versions: none

A string of the global pool that a value uses and that is at least `LONG_STRING_LEN` (32768) UTF-16 units long. Android reads it; such lengths serve to exhaust the memory of tools.

Reported values:

- `index`: Index of the string.
- `len`: Length in UTF-16 units.
