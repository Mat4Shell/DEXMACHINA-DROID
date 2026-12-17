// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Builds resource tables byte by byte for the tests and the fuzzing seeds.
//! Nothing binary is committed: every table comes from here.

#![cfg(test)]
#![allow(dead_code)]

pub mod seeds;

pub const TYPE_REFERENCE: u8 = 0x01;
pub const TYPE_ATTRIBUTE: u8 = 0x02;
pub const TYPE_STRING: u8 = 0x03;
pub const TYPE_INT_DEC: u8 = 0x10;
pub const TYPE_INT_BOOLEAN: u8 = 0x12;
pub const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;

pub const RES_STRING_POOL: u16 = 0x0001;
pub const RES_TABLE: u16 = 0x0002;
pub const RES_PACKAGE: u16 = 0x0200;
pub const RES_TYPE: u16 = 0x0201;
pub const RES_SPEC: u16 = 0x0202;
pub const RES_LIBRARY: u16 = 0x0203;
pub const RES_OVERLAYABLE: u16 = 0x0204;
pub const RES_POLICY: u16 = 0x0205;
pub const RES_STAGED_ALIAS: u16 = 0x0206;
pub const RES_FLAGGED: u16 = 0x0207;
pub const RES_FLAG_LIST: u16 = 0x0208;
pub const RES_BY_NAME_MAP: u16 = 0x0209;

pub const FLAG_SPARSE: u8 = 0x01;
pub const FLAG_OFFSET16: u8 = 0x02;

pub const ENTRY_COMPLEX: u16 = 0x0001;
pub const ENTRY_COMPACT: u16 = 0x0008;
pub const ENTRY_CHILDREN_USE_FEATURE_FLAGS: u16 = 0x0020;

pub const APP: u8 = 0x7f;
pub const PACKAGE_NAME: &str = "com.example.app";

pub fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// A chunk: `type`, `header_size` and `size`, then `header_rest` and `body`.
pub fn chunk(chunk_type: u16, header_rest: &[u8], body: &[u8]) -> Vec<u8> {
    let header_size = header_rest.len().checked_add(8).unwrap();
    let size = header_size.checked_add(body.len()).unwrap();
    let mut out = Vec::new();
    u16le(&mut out, chunk_type);
    u16le(&mut out, u16::try_from(header_size).unwrap());
    u32le(&mut out, u32::try_from(size).unwrap());
    out.extend_from_slice(header_rest);
    out.extend_from_slice(body);
    out
}

/// Overwrites a little-endian `u16` at `at`.
pub fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..][..2].copy_from_slice(&value.to_le_bytes());
}

/// Overwrites a little-endian `u32` at `at`.
pub fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..][..4].copy_from_slice(&value.to_le_bytes());
}

/// Encodes one UTF-8 string pool entry.
pub fn utf8_entry(bytes: &[u8], utf16_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for len in [utf16_len, bytes.len()] {
        if len > 0x7f {
            out.push(0x80 | u8::try_from(len >> 8).unwrap());
            out.push(u8::try_from(len & 0xff).unwrap());
        } else {
            out.push(u8::try_from(len).unwrap());
        }
    }
    out.extend_from_slice(bytes);
    out.push(0);
    out
}

/// Encodes one UTF-16 string pool entry.
pub fn utf16_entry(text: &str) -> Vec<u8> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut out = Vec::new();
    if units.len() > 0x7fff {
        u16le(&mut out, 0x8000 | u16::try_from(units.len() >> 16).unwrap());
        u16le(&mut out, u16::try_from(units.len() & 0xffff).unwrap());
    } else {
        u16le(&mut out, u16::try_from(units.len()).unwrap());
    }
    for unit in units {
        u16le(&mut out, unit);
    }
    u16le(&mut out, 0);
    out
}

/// A string pool with the given offsets and string data, without styles.
pub fn pool_raw(offsets: &[u32], data: &[u8], utf8: bool) -> Vec<u8> {
    let count = u32::try_from(offsets.len()).unwrap();
    let strings_start = count
        .checked_mul(4)
        .and_then(|n| n.checked_add(28))
        .unwrap();
    let mut header = Vec::new();
    u32le(&mut header, count);
    u32le(&mut header, 0);
    u32le(&mut header, if utf8 { 0x100 } else { 0 });
    u32le(&mut header, if count == 0 { 0 } else { strings_start });
    u32le(&mut header, 0);
    let mut body = Vec::new();
    for offset in offsets {
        u32le(&mut body, *offset);
    }
    body.extend_from_slice(data);
    pad4(&mut body);
    chunk(RES_STRING_POOL, &header, &body)
}

/// A string pool from encoded entries, each at the offset where it lands.
pub fn pool_from_entries(entries: &[Vec<u8>], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for entry in entries {
        offsets.push(u32::try_from(data.len()).unwrap());
        data.extend_from_slice(entry);
    }
    pool_raw(&offsets, &data, utf8)
}

pub fn pool_utf8(strings: &[&str]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = strings
        .iter()
        .map(|s| utf8_entry(s.as_bytes(), s.encode_utf16().count()))
        .collect();
    pool_from_entries(&entries, true)
}

pub fn pool_utf16(strings: &[&str]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = strings.iter().map(|s| utf16_entry(s)).collect();
    pool_from_entries(&entries, false)
}

/// A string pool with styles whose table of style offsets overruns the
/// chunk. With `strings_before_table`, the string data starts before the
/// table, which the check of the 2026-06-01 security patch level misses.
pub fn overrunning_style_pool(strings_before_table: bool) -> Vec<u8> {
    let count: u32 = 8;
    let style_count: u32 = 8;
    let (strings_start, entry) = if strings_before_table {
        (32u32, 32u32)
    } else {
        (64u32, 0u32)
    };
    let styles_start: u32 = 68;
    let size: u32 = 80;
    let mut out = Vec::new();
    u16le(&mut out, RES_STRING_POOL);
    u16le(&mut out, 28);
    u32le(&mut out, size);
    u32le(&mut out, count);
    u32le(&mut out, style_count);
    u32le(&mut out, 0x100);
    u32le(&mut out, strings_start);
    u32le(&mut out, styles_start);
    for _ in 0..count {
        u32le(&mut out, entry);
    }
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&utf8_entry(b"a", 1));
    out.extend_from_slice(&[0xff; 12]);
    assert_eq!(out.len(), usize::try_from(size).unwrap());
    out
}

/// A configuration (`ResTable_config`) of 64 bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Config {
    pub size: u32,
    pub language: [u8; 2],
    pub country: [u8; 2],
    pub orientation: u8,
    pub density: u16,
    pub sdk: u16,
    pub minor: u16,
    pub night: bool,
}

impl Config {
    pub const fn new() -> Self {
        Self {
            size: 64,
            language: [0; 2],
            country: [0; 2],
            orientation: 0,
            density: 0,
            sdk: 0,
            minor: 0,
            night: false,
        }
    }

    pub const fn sdk(sdk: u16) -> Self {
        let mut config = Self::new();
        config.sdk = sdk;
        config
    }

    pub const fn density(density: u16) -> Self {
        let mut config = Self::new();
        config.density = density;
        config
    }

    pub const fn language(language: [u8; 2]) -> Self {
        let mut config = Self::new();
        config.language = language;
        config
    }

    pub fn bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        put32(&mut out, 0, self.size);
        out[8..10].copy_from_slice(&self.language);
        out[10..12].copy_from_slice(&self.country);
        out[12] = self.orientation;
        put16(&mut out, 14, self.density);
        put16(&mut out, 24, self.sdk);
        put16(&mut out, 26, self.minor);
        if self.night {
            out[29] = 0x20;
        }
        out
    }
}

/// A simple entry: size 8, flags, key, then a `Res_value`.
pub fn value_entry(key: u32, data_type: u8, data: u32) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, 8);
    u16le(&mut out, 0);
    u32le(&mut out, key);
    out.extend_from_slice(&res_value(data_type, data));
    out
}

/// A `Res_value` of 8 bytes.
pub fn res_value(data_type: u8, data: u32) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, 8);
    out.push(0);
    out.push(data_type);
    u32le(&mut out, data);
    out
}

/// A compact entry: the key in the size field, the type in the flags.
pub fn compact_entry(key: u16, data_type: u8, data: u32) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, key);
    u16le(&mut out, ENTRY_COMPACT | (u16::from(data_type) << 8));
    u32le(&mut out, data);
    out
}

/// A complex entry: size 16, the parent and the items.
pub fn map_entry(key: u32, parent: u32, items: &[(u32, u8, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, 16);
    u16le(&mut out, ENTRY_COMPLEX);
    u32le(&mut out, key);
    u32le(&mut out, parent);
    u32le(&mut out, u32::try_from(items.len()).unwrap());
    for (name, data_type, data) in items {
        u32le(&mut out, *name);
        out.extend_from_slice(&res_value(*data_type, *data));
    }
    out
}

/// A type: its configuration and its entries by index, dense unless `flags`
/// says sparse.
pub fn type_chunk(id: u8, flags: u8, config: Config, entries: &[Option<Vec<u8>>]) -> Vec<u8> {
    type_with_config(id, flags, &config.bytes(), entries)
}

/// A type whose configuration is `config`, of any length.
pub fn type_with_config(id: u8, flags: u8, config: &[u8], entries: &[Option<Vec<u8>>]) -> Vec<u8> {
    let count = u32::try_from(entries.len()).unwrap();
    let sparse = flags & FLAG_SPARSE != 0;
    let offset16 = flags & FLAG_OFFSET16 != 0;
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    let mut present: u32 = 0;
    for (index, entry) in entries.iter().enumerate() {
        match entry {
            Some(entry) => {
                let at = u32::try_from(data.len()).unwrap();
                if sparse {
                    u16le(&mut offsets, u16::try_from(index).unwrap());
                    u16le(&mut offsets, u16::try_from(at / 4).unwrap());
                } else if offset16 {
                    u16le(&mut offsets, u16::try_from(at / 4).unwrap());
                } else {
                    u32le(&mut offsets, at);
                }
                present = present.checked_add(1).unwrap();
                data.extend_from_slice(entry);
                pad4(&mut data);
            }
            None if sparse => {}
            None if offset16 => u16le(&mut offsets, 0xffff),
            None => u32le(&mut offsets, u32::MAX),
        }
    }
    pad4(&mut offsets);
    let header_size = config.len().checked_add(20).unwrap();
    let entries_start = u32::try_from(header_size.checked_add(offsets.len()).unwrap()).unwrap();
    let mut header = Vec::new();
    header.push(id);
    header.push(flags);
    u16le(&mut header, 0);
    u32le(&mut header, if sparse { present } else { count });
    u32le(&mut header, entries_start);
    header.extend_from_slice(config);
    let mut body = offsets;
    body.extend_from_slice(&data);
    chunk(RES_TYPE, &header, &body)
}

/// A type specification with the flags of its entries.
pub fn spec_chunk(id: u8, flags: &[u32]) -> Vec<u8> {
    let mut header = Vec::new();
    header.push(id);
    header.push(0);
    u16le(&mut header, 0);
    u32le(&mut header, u32::try_from(flags.len()).unwrap());
    let mut body = Vec::new();
    for flag in flags {
        u32le(&mut body, *flag);
    }
    chunk(RES_SPEC, &header, &body)
}

/// A package: header of 288 bytes, pools of type and key names, then
/// `children`.
pub fn package_chunk(
    id: u32,
    name: &str,
    types: &[&str],
    keys: &[&str],
    children: &[Vec<u8>],
) -> Vec<u8> {
    package_with_pools(id, name, &pool_utf16(types), &pool_utf8(keys), children)
}

pub fn package_with_pools(
    id: u32,
    name: &str,
    type_pool: &[u8],
    key_pool: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, id);
    let mut units: Vec<u16> = name.encode_utf16().collect();
    units.resize(128, 0);
    for unit in units {
        u16le(&mut header, unit);
    }
    u32le(&mut header, 288);
    u32le(&mut header, 0);
    u32le(
        &mut header,
        u32::try_from(type_pool.len().checked_add(288).unwrap()).unwrap(),
    );
    u32le(&mut header, 0);
    u32le(&mut header, 0);
    let mut body = Vec::new();
    body.extend_from_slice(type_pool);
    body.extend_from_slice(key_pool);
    for child in children {
        body.extend_from_slice(child);
    }
    chunk(RES_PACKAGE, &header, &body)
}

/// A table: its header with the number of packages, then `children`.
pub fn table_chunk(package_count: u32, children: &[Vec<u8>]) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, package_count);
    chunk(RES_TABLE, &header, &children.concat())
}

/// A flag list naming flags by index in the global pool.
pub fn flag_list(indices: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    for index in indices {
        u32le(&mut body, *index);
    }
    chunk(RES_FLAG_LIST, &[], &body)
}

/// A flagged chunk holding `children`, for the flag at `index` of the
/// global pool.
pub fn flagged_chunk(index: u32, negated: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, index);
    header.push(u8::from(negated));
    header.extend_from_slice(&[0; 3]);
    chunk(RES_FLAGGED, &header, &children.concat())
}

/// A library chunk naming shared libraries.
pub fn library_chunk(libraries: &[(u32, &str)]) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, u32::try_from(libraries.len()).unwrap());
    let mut body = Vec::new();
    for (id, name) in libraries {
        u32le(&mut body, *id);
        let mut units: Vec<u16> = name.encode_utf16().collect();
        units.resize(128, 0);
        for unit in units {
            u16le(&mut body, unit);
        }
    }
    chunk(RES_LIBRARY, &header, &body)
}

/// A staged alias chunk.
pub fn alias_chunk(aliases: &[(u32, u32)]) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, u32::try_from(aliases.len()).unwrap());
    let mut body = Vec::new();
    for (staged, finalized) in aliases {
        u32le(&mut body, *staged);
        u32le(&mut body, *finalized);
    }
    chunk(RES_STAGED_ALIAS, &header, &body)
}

/// An overlayable chunk with one policy chunk.
pub fn overlayable_chunk(name: &str, actor: &str, policy_ids: &[u32]) -> Vec<u8> {
    let mut header = Vec::new();
    for text in [name, actor] {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.resize(256, 0);
        for unit in units {
            u16le(&mut header, unit);
        }
    }
    let mut policy_header = Vec::new();
    u32le(&mut policy_header, 1);
    u32le(&mut policy_header, u32::try_from(policy_ids.len()).unwrap());
    let mut ids = Vec::new();
    for id in policy_ids {
        u32le(&mut ids, *id);
    }
    let policy = chunk(RES_POLICY, &policy_header, &ids);
    chunk(RES_OVERLAYABLE, &header, &policy)
}

/// Global strings of the standard table.
pub const G_APP_NAME: u32 = 0;
pub const G_NSC_PATH: u32 = 1;
pub const G_NSC_PATH_V31: u32 = 2;
pub const G_LABEL_FR: u32 = 3;

pub fn standard_global_strings() -> Vec<&'static str> {
    vec![
        "Example",
        "res/xml/network_security_config.xml",
        "res/xml-v31/network_security_config.xml",
        "Exemple",
    ]
}

/// Resources of the standard table.
pub const R_APP_NAME: u32 = 0x7f01_0000;
pub const R_LABEL: u32 = 0x7f01_0001;
pub const R_NSC: u32 = 0x7f02_0000;
pub const R_THEME: u32 = 0x7f03_0000;
pub const R_THEME_BASE: u32 = 0x7f03_0001;
pub const R_DEBUG: u32 = 0x7f04_0000;

/// The packages children of the standard table: strings with a French
/// translation, an XML file with a version 31 variant, two styles, a
/// boolean.
pub fn standard_package_children() -> Vec<Vec<u8>> {
    vec![
        spec_chunk(1, &[0x0004, 0x0004]),
        type_chunk(
            1,
            0,
            Config::new(),
            &[
                Some(value_entry(0, TYPE_STRING, G_APP_NAME)),
                Some(value_entry(1, TYPE_REFERENCE, R_APP_NAME)),
            ],
        ),
        type_chunk(
            1,
            0,
            Config::language(*b"fr"),
            &[Some(value_entry(0, TYPE_STRING, G_LABEL_FR)), None],
        ),
        spec_chunk(2, &[0x0400_0000]),
        type_chunk(
            2,
            0,
            Config::new(),
            &[Some(value_entry(2, TYPE_STRING, G_NSC_PATH))],
        ),
        type_chunk(
            2,
            0,
            Config::sdk(31),
            &[Some(value_entry(2, TYPE_STRING, G_NSC_PATH_V31))],
        ),
        spec_chunk(3, &[0, 0]),
        type_chunk(
            3,
            0,
            Config::new(),
            &[
                Some(map_entry(
                    3,
                    R_THEME_BASE,
                    &[(0x0101_0000, TYPE_INT_DEC, 1)],
                )),
                Some(map_entry(4, 0, &[])),
            ],
        ),
        spec_chunk(4, &[0]),
        type_chunk(
            4,
            0,
            Config::new(),
            &[Some(value_entry(5, TYPE_INT_BOOLEAN, 0))],
        ),
    ]
}

pub const STANDARD_TYPES: [&str; 4] = ["string", "xml", "style", "bool"];
pub const STANDARD_KEYS: [&str; 6] = [
    "app_name",
    "label",
    "network_security_config",
    "AppTheme",
    "BaseTheme",
    "debug",
];

/// A package of the standard table with `children`.
pub fn app_package(children: &[Vec<u8>]) -> Vec<u8> {
    package_chunk(
        u32::from(APP),
        PACKAGE_NAME,
        &STANDARD_TYPES,
        &STANDARD_KEYS,
        children,
    )
}

/// The standard table, as aapt2 writes one.
pub fn standard_table() -> Vec<u8> {
    table_with(&standard_package_children())
}

/// The standard global pool and a single application package with
/// `children`.
pub fn table_with(children: &[Vec<u8>]) -> Vec<u8> {
    table_chunk(
        1,
        &[pool_utf8(&standard_global_strings()), app_package(children)],
    )
}

/// The standard table, with the chunk at `index` of the package replaced.
pub fn standard_with(index: usize, replacement: Vec<u8>) -> Vec<u8> {
    let mut children = standard_package_children();
    children[index] = replacement;
    table_with(&children)
}

/// A type of the standard table whose entries are all `entries`, for type
/// 1 of 1 entry.
pub fn one_type(entries: &[Option<Vec<u8>>], spec_flags: &[u32]) -> Vec<u8> {
    table_with(&[
        spec_chunk(1, spec_flags),
        type_chunk(1, 0, Config::new(), entries),
    ])
}

/// An entry of `size` bytes without the complex flag (16 or more: Android
/// checks it as a map), whose `count` field is `count`, followed by `value`.
pub fn large_entry(size: u16, count: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, size);
    u16le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, count);
    out.resize(usize::from(size), 0);
    out.extend_from_slice(value);
    out
}

/// A map whose items carry feature flags, as the aapt2 of Android 17 QPR2
/// writes it: items of 14 bytes, the last two the flag of the item
/// (`0xffff` for none). `count` is the number of items it declares.
pub fn flagged_map_entry(items: &[(u32, u8, u32, u16)], count: u32) -> Vec<u8> {
    let mut out = Vec::new();
    u16le(&mut out, 16);
    u16le(&mut out, ENTRY_COMPLEX | ENTRY_CHILDREN_USE_FEATURE_FLAGS);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, count);
    for (name, data_type, data, flag) in items {
        u32le(&mut out, *name);
        out.extend_from_slice(&res_value(*data_type, *data));
        u16le(&mut out, *flag);
    }
    out
}

/// A shared library: a package with identifier 0 and one string resource.
pub fn library_package(name: &str) -> Vec<u8> {
    package_chunk(
        0,
        name,
        &["string"],
        &["a"],
        &[
            spec_chunk(1, &[0]),
            type_chunk(
                1,
                0,
                Config::new(),
                &[Some(value_entry(0, TYPE_INT_DEC, 7))],
            ),
        ],
    )
}

/// A by-name map of a package: the target package, by index in the pool of
/// entry names, then compile-time identifiers and names.
pub fn by_name_map(target: u32, entries: &[(u32, u32)]) -> Vec<u8> {
    by_name_map_declaring(target, u32::try_from(entries.len()).unwrap(), entries)
}

/// A by-name map that declares `count` entries.
pub fn by_name_map_declaring(target: u32, count: u32, entries: &[(u32, u32)]) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, target);
    u32le(&mut header, count);
    let mut body = Vec::new();
    for (id, name) in entries {
        u32le(&mut body, *id);
        u32le(&mut body, *name);
    }
    chunk(RES_BY_NAME_MAP, &header, &body)
}
