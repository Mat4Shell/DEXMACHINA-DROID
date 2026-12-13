<!-- Generated from crates/droid-archive/src/zip/anomaly.rs and crates/droid-axml/src/xml/anomaly.rs by `cargo test -p droid-report --test anomaly_catalog -- --ignored`. Do not edit by hand. -->

# Anomaly catalog

DROID reads the files of an Android package the way Android itself reads them, and reports every construction that Android rejects, that Android reads differently from a general-purpose reader or from common analysis tools, or that deserves the attention of an analyst, as an anomaly. This catalog lists every kind of anomaly that DROID's readers can report, one part per format: the ZIP container of the package, then the binary XML of its manifest. It is generated from the source code: the descriptions and the reported values are the documentation of each `AnomalyKind`, and the codes, impacts and known vulnerabilities are those that the libraries return. It is not meant to be edited by hand. After a change to the anomalies, regenerate it by running `cargo test -p droid-report --test anomaly_catalog -- --ignored` from the root of the repository; the continuous integration regenerates it for every pull request and fails if the result differs from the committed file.

Each kind of anomaly has a stable code, such as `zip.entry.duplicate_name` or `axml.attribute.unsorted`, which is never renamed and never reused: a kind whose meaning changes gets a new code, and the old one is deprecated. Errors that prevent a reader from opening a file or from reading a part of it, including the resource limits it enforces, have stable codes of their own, listed with each format. They are not anomalies and are not listed here, but they are findings all the same: a file or an entry that could not be read is never to be presented as absent or empty.

The readers follow a common rule: a small input must never make them build a disproportionate structure, nor do disproportionate work. A file can declare far more than its bytes hold, for instance an element whose attributes all overlap the same bytes, strings that overlap one another, or entries of an archive that share the same compressed data; DROID keeps only what the bytes can hold, and reports every such truncation with an anomaly of its own, so that what it left out is never presented as absent. These anomalies have the impact `informational`, since they describe what DROID kept rather than how Android reads the file, and they come with the anomaly that describes Android's reaction to the construction.

Android does not read a package with a single reader, and an anomaly names the component whose reaction its impact describes. What a component is depends on the format, and each part of the catalog explains it. The impact says what the anomaly means for an Android device, as seen by that component, and takes one of five values, shared by every format. The impacts speak of the input being analyzed, an archive or a document stored in it such as the manifest, and of its items, the entries of an archive or the nodes and values of a document. `input_rejected` means that Android refuses the whole input: it does not open the archive, or it refuses the document, so that the application cannot be installed as it is. `item_rejected` means that Android accepts the input, but fails on one of its items: when a component accesses an entry, or when the package parser reads a node or a value. `divergence` means that Android accepts the construction, but that a general-purpose reader sees different content, or fails: this is the mark of most anti-analysis tricks, which show one package to Android and another one to the tools that inspect it. `suspicious` means that Android and general-purpose readers agree, but that the construction is hostile, or so unusual that no build tool produces it. `informational` marks a construction worth recording that has no effect on how the file is read. The reference for every impact is an up-to-date Android, as found in the latest public security branch of the Android Open Source Project. The impact does not depend on the Android version, which DROID does not model, and the readers go on past the point where Android would give up whenever the layout of the file allows it, so that a file whose anomalies say `input_rejected` can still be analyzed as far as possible.

Known vulnerabilities are a separate dimension, independent of the impact. A kind of anomaly can carry references to known vulnerabilities of Android, as CVE identifiers, that its construction triggers on devices without their fix. They never change the impact, which keeps describing how a patched Android reads the file: a construction that crashes the installer of an unpatched device has the impact `suspicious` when a patched installer simply skips the entry. The references belong to the kind, not to one of its occurrences, so a CVE is linked only to a kind whose every occurrence is the construction of the vulnerability. A broader kind, such as `zip.prefix_data`, whose occurrences are mostly harmless, stays unlinked, and a narrower kind is defined next to it for the vulnerable construction. A link requires a published CVE and public sources, such as a security bulletin or the commit of the fix, that establish what triggers it, and the description of the kind says so when the link is inferred from the fix rather than from a published exploit. A reference is not a detection of the device's version: it says that the construction triggers the vulnerability on a device without the fix, not that the device the application targets is such a device. The affected versions and the security patch level of the fix, as published, are given with each reference. Vulnerabilities whose construction prevents a file from being read, and which DROID can therefore only report as an error, are not linked to any code.

Each part gives an overview of its kinds, in the order of the source, then describes each kind with its code, the Rust variant that represents it, the components it is reported for, its impact, the known vulnerabilities it carries, its description and the values reported with it.

## ZIP container

The ZIP reader of `droid-archive` reads the container of an Android package the way Android itself reads it. Android does not read an archive with a single reader. All its components locate entries through the same ZIP library, but each reads their content in its own way: the resource loader (`resources`) reads the manifest, the resource table, resources, assets and any entry that no other component claims; ART (`dex`) loads `classes.dex`, `classes2.dex` and the following ones; the native library installer and the dynamic linker (`native_libraries`) handle `lib/<abi>/<name>`; the JAR signature verifier of APK Signature Scheme v1 (`jar_signature`) reads the signature files under `META-INF/` and digests every other entry; and the APK Signature Scheme v2 and v3 verifiers (`signing_block`) treat the central directory and its end record as signed sections. An anomaly about an entry names the component that reads that kind of entry, chosen from its name, and is reported once more for every other component that reacts differently to the same entry. An anomaly about the structure of the archive, which the shared ZIP library reads for every component, names no component. Errors that prevent the reader from opening the archive or from reading an entry have codes under `zip.error`, `zip.limit` and `zip.read`.

### Overview

| Code | Component | Impact | Known vulnerabilities |
| :- | :- | :- | :- |
| [`zip.eocd.length_mismatch`](#zipeocdlength_mismatch) | none | `input_rejected` | none |
| [`zip.eocd.multiple_candidates`](#zipeocdmultiple_candidates) | none | `divergence` | none |
| [`zip.eocd.comment`](#zipeocdcomment) | none | `informational` | none |
| [`zip.eocd.multi_disk`](#zipeocdmulti_disk) | none | `divergence` | none |
| [`zip.zip64.used`](#zipzip64used) | `signing_block` | `suspicious` | none |
| [`zip.zip64.locator_missing`](#zipzip64locator_missing) | none | `input_rejected` | none |
| [`zip.zip64.eocd_mismatch`](#zipzip64eocd_mismatch) | none | `divergence` | none |
| [`zip.empty`](#zipempty) | none | `input_rejected` | none |
| [`zip.prefix_data`](#zipprefix_data) | none | `input_rejected` | none |
| [`zip.prefix_dex`](#zipprefix_dex) | none | `input_rejected` | CVE-2017-13156, CVE-2024-40673 |
| [`zip.prefix_dex_relocated`](#zipprefix_dex_relocated) | none | `input_rejected` | CVE-2024-40673 |
| [`zip.offsets_shifted`](#zipoffsets_shifted) | none | `input_rejected` | none |
| [`zip.cd.hidden_records`](#zipcdhidden_records) | none | `divergence` | none |
| [`zip.cd.trailing_bytes`](#zipcdtrailing_bytes) | none | `suspicious` | none |
| [`zip.cd.gap_before_eocd`](#zipcdgap_before_eocd) | `signing_block` | `suspicious` | none |
| [`zip.gap.unaccounted`](#zipgapunaccounted) | none | `suspicious`, `informational` | none |
| [`zip.gap.hidden_local_headers`](#zipgaphidden_local_headers) | none | `divergence` | none |
| [`zip.signing_block.malformed`](#zipsigning_blockmalformed) | none | `suspicious` | none |
| [`zip.entry.duplicate_name`](#zipentryduplicate_name) | entry's reader | `input_rejected` | CVE-2013-4787 |
| [`zip.entry.case_collision`](#zipentrycase_collision) | entry's reader | `informational` | none |
| [`zip.entry.invalid_name`](#zipentryinvalid_name) | entry's reader | `input_rejected` | none |
| [`zip.entry.name_not_utf8`](#zipentryname_not_utf8) | entry's reader | `divergence` | none |
| [`zip.entry.empty_name`](#zipentryempty_name) | entry's reader | `suspicious` | none |
| [`zip.entry.long_name`](#zipentrylong_name) | entry's reader | `suspicious` | none |
| [`zip.entry.name_length_overflow`](#zipentryname_length_overflow) | `native_libraries` | `suspicious` | CVE-2026-58995 |
| [`zip.entry.path_traversal`](#zipentrypath_traversal) | entry's reader | `suspicious` | none |
| [`zip.entry.absolute_path`](#zipentryabsolute_path) | entry's reader | `suspicious` | none |
| [`zip.entry.backslash`](#zipentrybackslash) | entry's reader | `suspicious` | none |
| [`zip.entry.symlink`](#zipentrysymlink) | entry's reader | `suspicious` | none |
| [`zip.entry.dex_unreachable`](#zipentrydex_unreachable) | `dex` | `suspicious` | none |
| [`zip.entry.lfh_out_of_range`](#zipentrylfh_out_of_range) | entry's reader | `input_rejected` | none |
| [`zip.entry.lfh_truncated`](#zipentrylfh_truncated) | entry's reader | `item_rejected` | none |
| [`zip.entry.lfh_missing`](#zipentrylfh_missing) | entry's reader | `item_rejected` | none |
| [`zip.entry.lfh_name_mismatch`](#zipentrylfh_name_mismatch) | entry's reader | `item_rejected` | none |
| [`zip.entry.lfh_method_mismatch`](#zipentrylfh_method_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.lfh_flags_mismatch`](#zipentrylfh_flags_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.lfh_value_mismatch`](#zipentrylfh_value_mismatch) | entry's reader | `item_rejected`, `divergence` | none |
| [`zip.entry.lfh_zip64_invalid`](#zipentrylfh_zip64_invalid) | entry's reader | `item_rejected` | none |
| [`zip.entry.zip64_extra_invalid`](#zipentryzip64_extra_invalid) | entry's reader | `item_rejected` | none |
| [`zip.entry.data_out_of_range`](#zipentrydata_out_of_range) | entry's reader | `item_rejected` | none |
| [`zip.entry.encrypted_flag`](#zipentryencrypted_flag) | entry's reader | `divergence` | none |
| [`zip.entry.unsupported_method`](#zipentryunsupported_method) | entry's reader, `jar_signature` | `item_rejected`, `divergence` | none |
| [`zip.entry.stored_size_mismatch`](#zipentrystored_size_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.overlap`](#zipentryoverlap) | entry's reader | `suspicious` | none |
| [`zip.entry.shared_data_unread`](#zipentryshared_data_unread) | entry's reader | `informational` | none |
| [`zip.entry.lfh_extra_unread`](#zipentrylfh_extra_unread) | entry's reader | `informational` | none |
| [`zip.entry.crc_mismatch`](#zipentrycrc_mismatch) | entry's reader | `divergence` | none |
| [`zip.entry.data_descriptor_mismatch`](#zipentrydata_descriptor_mismatch) | entry's reader | `item_rejected`, `divergence` | none |
| [`zip.entry.data_descriptor_unreadable`](#zipentrydata_descriptor_unreadable) | entry's reader | `item_rejected`, `divergence` | none |
| [`zip.entry.deflate_trailing_data`](#zipentrydeflate_trailing_data) | entry's reader | `divergence` | none |

### Kinds of anomaly

#### `zip.eocd.length_mismatch`

- Variant: `zip::AnomalyKind::EocdLengthMismatch`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none

The end of central directory record plus its comment does not end exactly at the end of the input: data was appended after the archive, or the comment length points past the end.

Reported values:

- `declared_end`: Where the record and its declared comment end.
- `actual_len`: Length of the input.

#### `zip.eocd.multiple_candidates`

- Variant: `zip::AnomalyKind::EocdMultipleCandidates`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

Other end of central directory signatures were found before the one Android selects. A reader that searches differently may select one of them and see another archive.

Reported values:

- `offsets`: Offsets of the other signatures, closest to the end first.

#### `zip.eocd.comment`

- Variant: `zip::AnomalyKind::EocdComment`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `informational`
- Known vulnerabilities: none

The archive has a non-empty comment.

Reported values:

- `len`: Length of the comment, in bytes.

#### `zip.eocd.multi_disk`

- Variant: `zip::AnomalyKind::EocdMultiDisk`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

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

The archive uses the ZIP64 end of central directory. Android's APK Signature Scheme v2 and v3 verifiers reject ZIP64 archives.

#### `zip.zip64.locator_missing`

- Variant: `zip::AnomalyKind::Zip64LocatorMissing`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none

A ZIP64 marker in the end of central directory record made Android look for a ZIP64 locator that is not there. A 65535-byte comment is enough to trigger this. Other readers use the classic record.

#### `zip.zip64.eocd_mismatch`

- Variant: `zip::AnomalyKind::Zip64EocdMismatch`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

The classic end of central directory record and the ZIP64 record disagree on a value that is not a ZIP64 marker.

#### `zip.empty`

- Variant: `zip::AnomalyKind::EmptyArchive`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none

The central directory declares no entry. Android refuses empty archives.

#### `zip.prefix_data`

- Variant: `zip::AnomalyKind::PrefixData`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none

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

The input starts with the DEX magic (`dex\n`), but the archive behind it is located only by a reader that compensates for prepended data ([`zip.offsets_shifted`](#zipoffsets_shifted)) or that reads ZIP64. Reported with [`zip.prefix_data`](#zipprefix_data).

`java.util.zip.ZipFile` computes where the archive starts from the end of central directory record and reads ZIP64, so on Android 12 to 14 before the 2024-10-01 security patch level, or the ART module update of the same month, it opens such a file while ART loads the prefix as a DEX file: CVE-2024-40673 (see [`zip.prefix_dex`](#zipprefix_dex)). The package installer of Android 5.0 to 8.0 did not open it, so it is not a construction of CVE-2017-13156. The impact is `input_rejected`.

No exploit chain has been published for CVE-2024-40673: the link is inferred from the public fix, which makes `java.util.zip.ZipFile` reject any archive that starts with neither a local header nor an end of central directory record, and from ART loading a file that starts with the DEX magic as a DEX file. It cannot point at a harmless construction: an archive that starts with the DEX magic is, by construction, a file that is both a DEX file and a ZIP archive, which no legitimate APK is.

#### `zip.offsets_shifted`

- Variant: `zip::AnomalyKind::OffsetsShifted`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `input_rejected`
- Known vulnerabilities: none

The central directory is not where the end of central directory says, but is found further, as if the archive had been prepended with `delta` bytes without adjusting its offsets. Android rejects it; some readers compensate and open it. Every offset of the archive has been shifted by `delta` to keep reading.

Reported values:

- `delta`: Number of prepended bytes.

#### `zip.cd.hidden_records`

- Variant: `zip::AnomalyKind::HiddenCentralRecords`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `divergence`
- Known vulnerabilities: none

More central directory records follow the number of entries declared by the end of central directory. Android ignores them; a reader that walks the whole central directory sees extra entries.

Reported values:

- `count`: Number of extra records.

#### `zip.cd.trailing_bytes`

- Variant: `zip::AnomalyKind::CentralDirectoryTrailingBytes`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious`
- Known vulnerabilities: none

Bytes remain in the central directory after the declared entries, and they are not central directory records.

Reported values:

- `len`: Number of bytes.

#### `zip.cd.gap_before_eocd`

- Variant: `zip::AnomalyKind::CentralDirectoryGap`
- Component: `signing_block`, for the whole archive
- Impact: `suspicious`
- Known vulnerabilities: none

The central directory is not immediately followed by the end of central directory record. Android's APK Signature Scheme v2 and v3 verifiers reject such archives.

Reported values:

- `offset`: Offset of the gap.
- `len`: Length of the gap.

#### `zip.gap.unaccounted`

- Variant: `zip::AnomalyKind::UnaccountedData`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious` when some bytes are not zero; `informational` when all the bytes are zero
- Known vulnerabilities: none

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

Local file header signatures found in bytes that belong to no entry of the central directory. A streaming reader, which follows local headers, sees entries that Android does not.

Reported values:

- `offset`: Offset of the bytes that contain them.
- `count`: Number of signatures found.

#### `zip.signing_block.malformed`

- Variant: `zip::AnomalyKind::SigningBlockMalformed`
- Component: none: the archive structure, read by the ZIP library that all components share
- Impact: `suspicious`
- Known vulnerabilities: none

The bytes before the central directory end with the APK Signing Block magic, but its size fields are inconsistent.

#### `zip.entry.duplicate_name`

- Variant: `zip::AnomalyKind::DuplicateName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2013-4787](https://nvd.nist.gov/vuln/detail/CVE-2013-4787) ("Master Key"): Android 1.6 to 4.2, fixed in Android 4.3.

Two entries have the same name. Android refuses the archive; other readers keep one or the other.

This is the construction of CVE-2013-4787 ("Master Key", Android bug 8219321), on Android 1.6 to 4.2, fixed in Android 4.3: the JAR signature verifier read the archive with `java.util.zip.ZipFile`, which kept the last entry of each name, while the code that installs and loads the application (the ZIP readers of Dalvik and of the framework) found the first one. An entry placed before a signed entry of the same name was installed without being verified. Every name was affected, and the fix rejects any duplicate. Names are compared byte by byte, like the native readers; names whose bytes differ but that decode to the same Java string are not reported.

Reported values:

- `first`: Index of the first entry with this name.

#### `zip.entry.case_collision`

- Variant: `zip::AnomalyKind::CaseCollision`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `informational`
- Known vulnerabilities: none

Two entry names differ only by ASCII case. They collide on case-insensitive file systems. Common in applications whose resource names were shortened by an obfuscator.

Reported values:

- `first`: Index of the first entry with this name.

#### `zip.entry.invalid_name`

- Variant: `zip::AnomalyKind::InvalidName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `input_rejected`
- Known vulnerabilities: none

The name contains a NUL byte or is not UTF-8 by Android's definition. Android refuses the archive.

#### `zip.entry.name_not_utf8`

- Variant: `zip::AnomalyKind::NameNotStrictUtf8`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The name passes Android's permissive UTF-8 check (overlong forms, surrogates, five-byte sequences) but is not valid UTF-8.

#### `zip.entry.empty_name`

- Variant: `zip::AnomalyKind::EmptyName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The entry has an empty name.

#### `zip.entry.long_name`

- Variant: `zip::AnomalyKind::LongName`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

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

The name contains a `..` path component.

#### `zip.entry.absolute_path`

- Variant: `zip::AnomalyKind::AbsolutePath`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The name is an absolute path (leading `/` or `\`, or a drive letter).

#### `zip.entry.backslash`

- Variant: `zip::AnomalyKind::Backslash`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The name contains a backslash, a path separator on Windows.

#### `zip.entry.symlink`

- Variant: `zip::AnomalyKind::Symlink`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The entry is a Unix symbolic link.

#### `zip.entry.dex_unreachable`

- Variant: `zip::AnomalyKind::DexUnreachable`
- Component: `dex`
- Impact: `suspicious`
- Known vulnerabilities: none

A DEX entry that ART never loads: ART opens `classes.dex`, then `classes2.dex`, `classes3.dex` and so on, and stops at the first name that is missing from the archive. Build tools number DEX files without gaps; code placed after a gap is invisible to the application's class loader but not to tools that read every DEX file.

Reported values:

- `missing`: Position of the first missing name in ART's loading order: 1 for `classes.dex`, `N` for `classesN.dex`.

#### `zip.entry.lfh_out_of_range`

- Variant: `zip::AnomalyKind::LocalHeaderOutOfRange`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `input_rejected`
- Known vulnerabilities: none

The local header offset is at or past the central directory. Android refuses the archive.

#### `zip.entry.lfh_truncated`

- Variant: `zip::AnomalyKind::LocalHeaderTruncated`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none

The local header does not fit before the central directory.

#### `zip.entry.lfh_missing`

- Variant: `zip::AnomalyKind::LocalHeaderMissing`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none

No local header signature at the offset given by the central directory.

#### `zip.entry.lfh_name_mismatch`

- Variant: `zip::AnomalyKind::LocalNameMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none

The local header names another file than the central directory. Android cannot read the entry; a streaming reader sees the local name.

#### `zip.entry.lfh_method_mismatch`

- Variant: `zip::AnomalyKind::LocalMethodMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The local header declares another compression method. Android uses the central directory and ignores it; a streaming reader does not.

Reported values:

- `central`: Method in the central directory.
- `local`: Method in the local header.

#### `zip.entry.lfh_flags_mismatch`

- Variant: `zip::AnomalyKind::LocalFlagsMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The local header declares other general purpose flags.

Reported values:

- `central`: Flags in the central directory.
- `local`: Flags in the local header.

#### `zip.entry.lfh_value_mismatch`

- Variant: `zip::AnomalyKind::LocalValueMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected` when the local header announces no data descriptor; `divergence` when the local header announces a data descriptor
- Known vulnerabilities: none

The local header declares another CRC or size. Without a data descriptor Android cannot read the entry; with one, Android ignores the local values but a streaming reader may use them.

Reported values:

- `field`: The field that differs.
- `data_descriptor`: Whether the local header announces a data descriptor.

#### `zip.entry.lfh_zip64_invalid`

- Variant: `zip::AnomalyKind::LocalZip64Invalid`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none

The local header uses ZIP64 sizes inconsistently.

#### `zip.entry.zip64_extra_invalid`

- Variant: `zip::AnomalyKind::Zip64ExtraInvalid`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none

The ZIP64 extended information of the central directory record is missing or malformed.

#### `zip.entry.data_out_of_range`

- Variant: `zip::AnomalyKind::DataOutOfRange`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected`
- Known vulnerabilities: none

The entry header or data extends past the start of the central directory.

#### `zip.entry.encrypted_flag`

- Variant: `zip::AnomalyKind::EncryptedFlag`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The encryption flag is set. Android ignores it and reads the entry in clear; general-purpose readers ask for a password or reject the entry.

Reported values:

- `strong`: Whether the strong encryption flag is set too.

#### `zip.entry.unsupported_method`

- Variant: `zip::AnomalyKind::UnsupportedMethod`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`), and once more `jar_signature` when that component is another one
- Impact: `item_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none

The compression method is neither stored nor deflate. The resource loader reads such an entry as stored, ART and the native library installer fail to extract it, the JAR signature verifier inflates it, and general-purpose readers reject it.

Reported values:

- `method`: The declared method.

#### `zip.entry.stored_size_mismatch`

- Variant: `zip::AnomalyKind::StoredSizeMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

A stored entry declares different compressed and uncompressed sizes. Android reads the uncompressed size.

#### `zip.entry.overlap`

- Variant: `zip::AnomalyKind::Overlap`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `suspicious`
- Known vulnerabilities: none

The entry's bytes overlap those of another entry.

Reported values:

- `other`: Index of the other entry.

#### `zip.entry.shared_data_unread`

- Variant: `zip::AnomalyKind::SharedDataUnread`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `informational`
- Known vulnerabilities: none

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

The extra field of the local header, which carries its ZIP64 sizes, is not parsed, so that the local sizes are not compared with the central directory.

Local headers can be nested in the extra fields of one another, so that parsing each of them walks the same bytes again. The reader parses each local header once, and parses local extra fields only as long as they add up to no more than the input. This is a choice of the reader, not a reaction of Android, which parses the local header on every access.

Reported values:

- `len`: Length of the extra field that was not parsed.

#### `zip.entry.crc_mismatch`

- Variant: `zip::AnomalyKind::CrcMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

The CRC-32 of the content does not match the declared value. Android does not check it; general-purpose readers do.

Reported values:

- `declared`: Declared CRC-32.
- `actual`: CRC-32 of the content.

#### `zip.entry.data_descriptor_mismatch`

- Variant: `zip::AnomalyKind::DataDescriptorMismatch`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none

The data descriptor disagrees with the central directory. The ZIP library's extraction fails (ART, native libraries); the resource loader and the JAR signature verifier do not check it.

#### `zip.entry.data_descriptor_unreadable`

- Variant: `zip::AnomalyKind::DataDescriptorUnreadable`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `item_rejected` for `dex` and `native_libraries`; `divergence` for `resources` and `jar_signature`
- Known vulnerabilities: none

The data descriptor announced by the local header cannot be read.

#### `zip.entry.deflate_trailing_data`

- Variant: `zip::AnomalyKind::DeflateTrailingData`
- Component: the component that reads the entry (`resources`, `dex`, `native_libraries` or `jar_signature`)
- Impact: `divergence`
- Known vulnerabilities: none

Compressed bytes remain after the end of the deflate stream.

Reported values:

- `len`: Number of unused bytes.

## Binary XML

The binary XML reader of `droid-axml` reads the compiled XML documents of an Android package, starting with its manifest, the way Android reads them, and `droid-manifest` reads the manifest entry of the archive the way the resource loader does. Every reader of a binary XML document goes through the same parser, so an anomaly about the structure of the document, its chunks, its string pool, its nodes or its strings names no component. The package parser, however, looks the attributes of the manifest up in two ways that react differently to the same bytes. The lookup by resource identifier (`attributes_by_id`) walks the attributes of an element against a sorted list of the identifiers it requests, and never looks at their names nor namespaces: the package parser reads almost every attribute of the manifest this way. The lookup by namespace and name (`attributes_by_name`) compares strings and ignores identifiers: it reads `package`, `split`, `coreApp`, `android:featureFlag`, and the attributes that the lightweight pass of the installer reads, such as `android:versionCode`. An anomaly about an attribute names the lookup whose reaction its impact describes, and is reported once more for the other lookup when it reacts too. The impacts are those of the manifest, the only document read so far: a manifest that Android refuses makes the application impossible to install, which is reported as `input_rejected`, and a value that Android fails to read makes the installation fail when the package parser needs it, which is reported as `item_rejected`. Values that reference resources are kept as raw resource identifiers. Errors that prevent the reader from parsing the document have codes under `axml.error` and `axml.limit`, and a manifest that cannot be found or read has the code `manifest.error.missing` or the code of the ZIP read error.

### Overview

| Code | Component | Impact | Known vulnerabilities |
| :- | :- | :- | :- |
| [`axml.header.type`](#axmlheadertype) | none | `input_rejected` | none |
| [`axml.header.size_invalid`](#axmlheadersize_invalid) | none | `input_rejected` | none |
| [`axml.header.header_size`](#axmlheaderheader_size) | none | `divergence` | none |
| [`axml.trailing_data`](#axmltrailing_data) | none | `divergence` | none |
| [`axml.chunk.invalid`](#axmlchunkinvalid) | none | `input_rejected` | none |
| [`axml.chunk.unknown`](#axmlchunkunknown) | none | `divergence` | none |
| [`axml.root.missing`](#axmlrootmissing) | none | `input_rejected` | none |
| [`axml.string_pool.missing`](#axmlstring_poolmissing) | none | `input_rejected` | none |
| [`axml.string_pool.ignored`](#axmlstring_poolignored) | none | `divergence` | none |
| [`axml.string_pool.invalid`](#axmlstring_poolinvalid) | none | `input_rejected` | none |
| [`axml.string_pool.style_offsets_overrun`](#axmlstring_poolstyle_offsets_overrun) | none | `input_rejected` | CVE-2026-0056 |
| [`axml.string_pool.style_offsets_overrun_unchecked`](#axmlstring_poolstyle_offsets_overrun_unchecked) | none | `input_rejected` | CVE-2026-0056, CVE-2026-55290 |
| [`axml.resource_map.ignored`](#axmlresource_mapignored) | none | `divergence` | none |
| [`axml.node.header_size`](#axmlnodeheader_size) | none | `divergence` | none |
| [`axml.element.attribute_layout`](#axmlelementattribute_layout) | none | `divergence` | none |
| [`axml.element.attribute_size_small`](#axmlelementattribute_size_small) | none | `input_rejected` | none |
| [`axml.element.attribute_overread`](#axmlelementattribute_overread) | none | `input_rejected` | CVE-2026-0076 |
| [`axml.element.attributes_truncated`](#axmlelementattributes_truncated) | none | `informational` | none |
| [`axml.element.feature_flag`](#axmlelementfeature_flag) | none | `informational` | none |
| [`axml.element.unbalanced`](#axmlelementunbalanced) | none | `divergence` | none |
| [`axml.element.after_root`](#axmlelementafter_root) | none | `divergence` | none |
| [`axml.string.unreadable`](#axmlstringunreadable) | none | `item_rejected` | none |
| [`axml.string.decoding_truncated`](#axmlstringdecoding_truncated) | none | `informational` | none |
| [`axml.string.utf16_length_mismatch`](#axmlstringutf16_length_mismatch) | none | `divergence` | none |
| [`axml.string.embedded_nul`](#axmlstringembedded_nul) | none | `divergence` | none |
| [`axml.string.invalid_utf8`](#axmlstringinvalid_utf8) | none | `divergence` | none |
| [`axml.string.length_extended`](#axmlstringlength_extended) | none | `divergence` | none |
| [`axml.string.odd_offset`](#axmlstringodd_offset) | none | `divergence` | none |
| [`axml.string.long`](#axmlstringlong) | none | `suspicious` | none |
| [`axml.attribute.name_mismatch`](#axmlattributename_mismatch) | `attributes_by_id` | `divergence` | none |
| [`axml.attribute.namespace_mismatch`](#axmlattributenamespace_mismatch) | `attributes_by_id` | `divergence` | none |
| [`axml.attribute.framework_id_missing`](#axmlattributeframework_id_missing) | `attributes_by_id` | `divergence` | none |
| [`axml.attribute.unknown_framework_id`](#axmlattributeunknown_framework_id) | `attributes_by_id` | `informational` | none |
| [`axml.attribute.unsorted`](#axmlattributeunsorted) | `attributes_by_id` | `divergence` | none |
| [`axml.attribute.duplicate`](#axmlattributeduplicate) | `attributes_by_id`, `attributes_by_name` | `divergence` | none |
| [`axml.attribute.raw_value_mismatch`](#axmlattributeraw_value_mismatch) | `attributes_by_name` | `divergence` | none |

### Kinds of anomaly

#### `axml.header.type`

- Variant: `xml::AnomalyKind::HeaderType`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

The first chunk is not a binary XML chunk (type 0x0003). Android refuses the document.

Reported values:

- `chunk_type`: Type of the first chunk.

#### `axml.header.size_invalid`

- Variant: `xml::AnomalyKind::HeaderSizeInvalid`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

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

The header of the first chunk is not 8 bytes long. Android starts reading the chunks after the declared header; a reader that assumes an 8-byte header, such as Apktool, reads other bytes.

Reported values:

- `header_size`: Header size of the first chunk.

#### `axml.trailing_data`

- Variant: `xml::AnomalyKind::TrailingData`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

Bytes follow the end of the document declared by its first chunk. Android ignores them; a reader that goes on to the end of the input sees them, and some tools fail. A manifest entry whose declared size is larger than the document has this anomaly.

Reported values:

- `offset`: Where the declared document ends.
- `len`: Number of bytes after it.

#### `axml.chunk.invalid`

- Variant: `xml::AnomalyKind::ChunkInvalid`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

A chunk or a node fails Android's checks of its header, size or layout. Android refuses the document. The reader skips the chunk when its size allows it, and stops otherwise.

Reported values:

- `chunk_type`: Type of the chunk.
- `problem`: The check that fails.

#### `axml.chunk.unknown`

- Variant: `xml::AnomalyKind::UnknownChunk`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

A chunk of a type that Android does not read. Android skips it, before the first node as among the nodes; some tools fail or stop.

Reported values:

- `chunk_type`: Type of the chunk.
- `size`: Size of the chunk.

#### `axml.root.missing`

- Variant: `xml::AnomalyKind::RootMissing`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

Android finds no node before the end of its scan of the chunks, and refuses the document. The scan stops at the first chunk that does not end strictly before the end of the document.

Reported values:

- `stopped_at`: Offset of the chunk that stopped the scan, if any.

#### `axml.string_pool.missing`

- Variant: `xml::AnomalyKind::StringPoolMissing`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

No string pool precedes the first node. Android refuses the document.

#### `axml.string_pool.ignored`

- Variant: `xml::AnomalyKind::StringPoolIgnored`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

A string pool that Android does not use: an earlier one, replaced by a later one, or one that comes after the first node. A reader that keeps the first pool, or that reads a pool wherever it finds one, as Apktool does, resolves strings differently from Android.

Reported values:

- `reason`: Why Android does not use it.

#### `axml.string_pool.invalid`

- Variant: `xml::AnomalyKind::StringPoolInvalid`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

The string pool that Android selects fails its checks, and Android refuses the document. The reader still resolves the strings that can be located.

Reported values:

- `problem`: The check that fails.

#### `axml.string_pool.style_offsets_overrun`

- Variant: `xml::AnomalyKind::StyleOffsetsOverrun`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0056](https://nvd.nist.gov/vuln/detail/CVE-2026-0056): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.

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

The table of style offsets of the selected string pool extends past the end of its chunk, in a pool that the check of the 2026-06-01 security patch level still accepts, because the string data starts before the table: only the check of the 2026-09-01 security patch level rejects it. Reading the string at `index` reads its style offset past the end of the chunk on devices without that patch level. Reported with [`axml.string_pool.invalid`](#axmlstring_poolinvalid); the impact is `input_rejected`.

The case that the fix of CVE-2026-55290 describes, a pool without strings, cannot be reached through the package parser, which never reads a string from such a pool, and is not reported.

The kind is linked to its vulnerabilities even when another part of the document would make Android refuse it, and whether the package parser actually reads the string at `index` is not checked: the construction is the string pool itself, as the fix describes it. The link cannot point at a harmless construction: a table of style offsets that runs past the end of its chunk exists in no legitimate file, since no build tool writes one.

Reported values:

- `index`: The first string whose style offset lies past the end of the chunk.

#### `axml.resource_map.ignored`

- Variant: `xml::AnomalyKind::ResourceMapIgnored`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

A resource map that Android does not use: an earlier one, replaced by a later one, or one that comes after the first node. Attributes are then identified differently by a reader that keeps it.

Reported values:

- `reason`: Why Android does not use it.

#### `axml.node.header_size`

- Variant: `xml::AnomalyKind::NodeHeaderSize`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

The header of a node is larger than 16 bytes. Android reads what follows the header after the declared size; a reader that assumes a 16-byte header, such as Apktool or jadx, reads other bytes.

Reported values:

- `header_size`: Header size of the node.

#### `axml.element.attribute_layout`

- Variant: `xml::AnomalyKind::AttributeLayout`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

The attributes of an element do not start right after the element structure, or are padded beyond 20 bytes each. Android follows the declared layout; a reader that assumes the standard one reads other bytes. The layout that announces a feature flag is not reported.

Reported values:

- `attribute_start`: Offset of the first attribute, from the element structure.
- `attribute_size`: Size of each attribute.

#### `axml.element.attribute_size_small`

- Variant: `xml::AnomalyKind::AttributeSizeSmall`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities: none

The attributes of an element are declared smaller than the 20 bytes that Android reads for each of them. Android refuses the document since the 2026-06-01 security patch level and Android 17; before, it read overlapping attributes.

Reported values:

- `attribute_size`: Size of each attribute.

#### `axml.element.attribute_overread`

- Variant: `xml::AnomalyKind::AttributeOverread`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `input_rejected`
- Known vulnerabilities:
  - [CVE-2026-0076](https://nvd.nist.gov/vuln/detail/CVE-2026-0076): Android 14 to 16 QPR2 in the bulletin, fixed by the 2026-06-01 security patch level.

The attributes of an element are declared smaller than 20 bytes, and the last one, read as 20 bytes, extends past the end of its node, in an element that Android accepted before the 2026-06-01 security patch level. On such a device, reading the attributes, as the package parser does for every element it visits, reads past the bounds that the element was checked against. Reported with [`axml.element.attribute_size_small`](#axmlelementattribute_size_small); the impact is `input_rejected`.

Reported values:

- `overread`: Number of bytes read past the end of the node.

#### `axml.element.attributes_truncated`

- Variant: `xml::AnomalyKind::AttributesTruncated`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `informational`
- Known vulnerabilities: none

The element declares more attributes than its bytes can hold as separate 20-byte attributes, because they overlap or run past the node. DROID keeps only the first `kept`, so that a small element never makes it build a disproportionate number of attributes, and reports the truncation. Android refuses such an element, which [`axml.element.attribute_size_small`](#axmlelementattribute_size_small) or [`axml.chunk.invalid`](#axmlchunkinvalid) reports with it; the impact, `informational`, is that of the truncation, which describes what DROID left out rather than how Android reads the document.

Reported values:

- `declared`: Number of attributes the element declares.
- `kept`: Number of attributes kept.

#### `axml.element.feature_flag`

- Variant: `xml::AnomalyKind::FeatureFlag`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `informational`
- Known vulnerabilities: none

The element carries a feature flag in its structure. Since Android 16 QPR1, the parser hides the element and its content when the flag is disabled on the device, so what Android reads depends on the device.

Reported values:

- `name`: String index of the flag name.
- `negated`: Whether the element is kept when the flag is disabled instead.

#### `axml.element.unbalanced`

- Variant: `xml::AnomalyKind::ElementUnbalanced`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

Start and end tags do not match. Android only counts them to compute the depth, and never compares their names; a reader that builds an XML tree nests the elements differently, or fails.

Reported values:

- `problem`: How the tags fail to match.

#### `axml.element.after_root`

- Variant: `xml::AnomalyKind::ElementAfterRoot`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

An element follows the end of the first element. The package parser stops at the end of the first element and never reads it; a reader that walks the whole document shows it.

#### `axml.string.unreadable`

- Variant: `xml::AnomalyKind::StringUnreadable`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `item_rejected`
- Known vulnerabilities: none

A string that the document uses cannot be read by Android. The document is accepted, but Android throws an exception if it reads this string, which makes the installation fail when the package parser needs it, as it does for the names of the elements it visits.

Reported values:

- `index`: Index of the string.
- `problem`: Why Android cannot read it.

#### `axml.string.decoding_truncated`

- Variant: `xml::AnomalyKind::StringsTruncated`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `informational`
- Known vulnerabilities: none

The strings that the document uses decode to more UTF-16 units than the string data of the pool has characters, which only strings that overlap one another can do, or than the configured limit. DROID decodes them in index order until that budget is spent, and leaves the others undecoded, so that a small string pool never makes it build disproportionate strings. An undecoded string is unknown, not empty. The impact, `informational`, is that of the truncation, which describes what DROID left out rather than how Android reads the document.

Reported values:

- `first`: Index of the first string left undecoded.
- `decoded`: UTF-16 units decoded.
- `skipped`: Number of strings left undecoded.

#### `axml.string.utf16_length_mismatch`

- Variant: `xml::AnomalyKind::StringUtf16LengthMismatch`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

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

A UTF-8 string is not valid UTF-8. Android decodes it leniently, from the leading bits of each sequence only; strict decoders fail or replace other characters.

Reported values:

- `index`: Index of the string.

#### `axml.string.length_extended`

- Variant: `xml::AnomalyKind::StringLengthExtended`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `divergence`
- Known vulnerabilities: none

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

A UTF-16 string at an odd byte offset. Android rounds the offset down to a whole character; a reader that uses the byte offset reads other characters.

Reported values:

- `index`: Index of the string.
- `offset`: Declared offset, in bytes.

#### `axml.string.long`

- Variant: `xml::AnomalyKind::LongString`
- Component: none: the structure of the document, read by the parser that every reader shares
- Impact: `suspicious`
- Known vulnerabilities: none

A string that the document uses is at least `LONG_STRING_LEN` (32768) UTF-16 units long. Android reads it, and ignores it when it names a namespace; very long strings are used to exhaust the memory of analysis tools.

Reported values:

- `index`: Index of the string.
- `len`: Length that Android reads, in UTF-16 units.

#### `axml.attribute.name_mismatch`

- Variant: `xml::AnomalyKind::AttributeNameMismatch`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none

An attribute whose resource identifier is a framework attribute, but whose name in the string pool is another one. The lookup by identifier reads it as the framework attribute; a reader that trusts the string pool, and the lookup by name, see another attribute.

Reported values:

- `resource_id`: Resource identifier of the attribute.
- `expected`: Name of the framework attribute with this identifier.

#### `axml.attribute.namespace_mismatch`

- Variant: `xml::AnomalyKind::AttributeNamespaceMismatch`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none

An attribute whose resource identifier is a framework attribute, but whose namespace is not the Android namespace. The lookup by identifier ignores namespaces and reads it; a reader that trusts the namespace, and the lookup by name, do not see an Android attribute. Some build tools strip the namespaces of attributes.

Reported values:

- `resource_id`: Resource identifier of the attribute.

#### `axml.attribute.framework_id_missing`

- Variant: `xml::AnomalyKind::FrameworkIdMissing`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none

An attribute in the Android namespace whose name is a framework attribute, but whose resource identifier is not that attribute's: the lookup by identifier never reads it as that attribute, while a reader that trusts names does.

Reported values:

- `resource_id`: Resource identifier of the attribute, zero when it has none.

#### `axml.attribute.unknown_framework_id`

- Variant: `xml::AnomalyKind::UnknownFrameworkId`
- Component: `attributes_by_id`
- Impact: `informational`
- Known vulnerabilities: none

An attribute whose resource identifier is in the framework package but names no public framework attribute known to DROID: either an attribute newer than DROID's table, or one that the package parser never requests.

Reported values:

- `resource_id`: Resource identifier of the attribute.

#### `axml.attribute.unsorted`

- Variant: `xml::AnomalyKind::AttributeUnsorted`
- Component: `attributes_by_id`
- Impact: `divergence`
- Known vulnerabilities: none

An attribute that the lookup by identifier misses, because the attributes of the element are not sorted by resource identifier: the lookup walks them in order and passes over identifiers smaller than one it has already reached. The package parser ignores the attribute that a naive reader sees.

Reported values:

- `resource_id`: Resource identifier of the attribute.

#### `axml.attribute.duplicate`

- Variant: `xml::AnomalyKind::DuplicateAttribute`
- Component: `attributes_by_id` or `attributes_by_name`, once for each lookup that finds the duplicate
- Impact: `divergence`
- Known vulnerabilities: none

The element has an earlier attribute with the same identity for this lookup: the same resource identifier for the lookup by identifier, the same namespace and name for the lookup by name. Android reads the first one only; readers that keep the last one, or that refuse duplicates, differ.

Reported values:

- `first`: Index of the earlier attribute, in the element.

#### `axml.attribute.raw_value_mismatch`

- Variant: `xml::AnomalyKind::RawValueMismatch`
- Component: `attributes_by_name`
- Impact: `divergence`
- Known vulnerabilities: none

An attribute of type string whose raw value differs from its typed value, or which has no raw value. The lookup by name returns the raw value, or no value when there is none, while the lookup by identifier returns the typed value.

Reported values:

- `missing`: Whether the raw value is missing, rather than different.
