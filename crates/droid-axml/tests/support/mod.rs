// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Builds binary XML documents byte by byte for the tests and the fuzzing
//! seeds. Nothing binary is committed: every document comes from here.

#![cfg(test)]
#![allow(dead_code)]

pub mod seeds;

pub const NONE: u32 = u32::MAX;
pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

pub const TYPE_REFERENCE: u8 = 0x01;
pub const TYPE_STRING: u8 = 0x03;
pub const TYPE_INT_DEC: u8 = 0x10;
pub const TYPE_INT_BOOLEAN: u8 = 0x12;

pub const ID_NAME: u32 = 0x0101_0003;
pub const ID_LABEL: u32 = 0x0101_0001;
pub const ID_VERSION_CODE: u32 = 0x0101_021b;

/// Strings of the standard manifest, by index.
pub const S_VERSION_CODE: u32 = 0;
pub const S_NAME: u32 = 1;
pub const S_ANDROID: u32 = 2;
pub const S_NS: u32 = 3;
pub const S_MANIFEST: u32 = 4;
pub const S_PACKAGE: u32 = 5;
pub const S_PACKAGE_NAME: u32 = 6;
pub const S_APPLICATION: u32 = 7;
pub const S_APP_CLASS: u32 = 8;

pub fn standard_strings() -> Vec<String> {
    [
        "versionCode",
        "name",
        "android",
        ANDROID_NS,
        "manifest",
        "package",
        "com.example.app",
        "application",
        "com.example.app.App",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

pub fn standard_resource_map() -> Vec<u32> {
    vec![ID_VERSION_CODE, ID_NAME]
}

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn pad4(out: &mut Vec<u8>) {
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

/// Overwrites the `header_size` of a chunk.
pub fn set_header_size(chunk: &mut [u8], header_size: u16) {
    chunk[2..4].copy_from_slice(&header_size.to_le_bytes());
}

/// Overwrites the `size` of a chunk.
pub fn set_size(chunk: &mut [u8], size: u32) {
    chunk[4..8].copy_from_slice(&size.to_le_bytes());
}

/// Encodes one UTF-8 string pool entry: UTF-16 length, byte length, bytes,
/// terminator.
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

/// Encodes one UTF-16 string pool entry: length, units, terminator.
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

/// A string pool from encoded entries, each at the offset where it lands.
pub fn pool_from_entries(entries: &[Vec<u8>], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for entry in entries {
        offsets.push(u32::try_from(data.len()).unwrap());
        data.extend_from_slice(entry);
    }
    pad4(&mut data);
    pool_raw(&offsets, &data, utf8)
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
    u32le(&mut header, strings_start);
    u32le(&mut header, 0);
    let mut body = Vec::new();
    for offset in offsets {
        u32le(&mut body, *offset);
    }
    body.extend_from_slice(data);
    chunk(0x0001, &header, &body)
}

pub fn pool_utf8(strings: &[String]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = strings
        .iter()
        .map(|s| utf8_entry(s.as_bytes(), s.encode_utf16().count()))
        .collect();
    pool_from_entries(&entries, true)
}

pub fn pool_utf16(strings: &[String]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = strings.iter().map(|s| utf16_entry(s)).collect();
    pool_from_entries(&entries, false)
}

pub fn resource_map(ids: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    for id in ids {
        u32le(&mut body, *id);
    }
    chunk(0x0180, &[], &body)
}

fn node(node_type: u16, line: u32, ext: &[u8]) -> Vec<u8> {
    let mut header = Vec::new();
    u32le(&mut header, line);
    u32le(&mut header, NONE);
    chunk(node_type, &header, ext)
}

pub fn start_namespace(prefix: u32, uri: u32, line: u32) -> Vec<u8> {
    let mut ext = Vec::new();
    u32le(&mut ext, prefix);
    u32le(&mut ext, uri);
    node(0x0100, line, &ext)
}

pub fn end_namespace(prefix: u32, uri: u32, line: u32) -> Vec<u8> {
    let mut ext = Vec::new();
    u32le(&mut ext, prefix);
    u32le(&mut ext, uri);
    node(0x0101, line, &ext)
}

/// An attribute: namespace, name, raw value, then the typed value.
#[derive(Debug, Clone, Copy)]
pub struct Attr {
    pub ns: u32,
    pub name: u32,
    pub raw: u32,
    pub data_type: u8,
    pub data: u32,
}

impl Attr {
    pub fn string(ns: u32, name: u32, value: u32) -> Self {
        Self {
            ns,
            name,
            raw: value,
            data_type: TYPE_STRING,
            data: value,
        }
    }

    pub fn int(ns: u32, name: u32, value: u32) -> Self {
        Self {
            ns,
            name,
            raw: NONE,
            data_type: TYPE_INT_DEC,
            data: value,
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        u32le(&mut out, self.ns);
        u32le(&mut out, self.name);
        u32le(&mut out, self.raw);
        u16le(&mut out, 8);
        out.push(0);
        out.push(self.data_type);
        u32le(&mut out, self.data);
        out
    }
}

/// A start element node with a custom attribute layout: `gap` bytes between
/// the element structure and the attributes, and `padding` bytes after each
/// attribute.
pub fn start_element_layout(
    ns: u32,
    name: u32,
    attrs: &[Attr],
    line: u32,
    gap: &[u8],
    padding: usize,
) -> Vec<u8> {
    let mut ext = Vec::new();
    u32le(&mut ext, ns);
    u32le(&mut ext, name);
    u16le(
        &mut ext,
        u16::try_from(gap.len().checked_add(20).unwrap()).unwrap(),
    );
    u16le(
        &mut ext,
        u16::try_from(padding.checked_add(20).unwrap()).unwrap(),
    );
    u16le(&mut ext, u16::try_from(attrs.len()).unwrap());
    u16le(&mut ext, 0);
    u16le(&mut ext, 0);
    u16le(&mut ext, 0);
    ext.extend_from_slice(gap);
    for attr in attrs {
        ext.extend_from_slice(&attr.bytes());
        ext.extend(std::iter::repeat_n(0u8, padding));
    }
    node(0x0102, line, &ext)
}

pub fn start_element(ns: u32, name: u32, attrs: &[Attr], line: u32) -> Vec<u8> {
    start_element_layout(ns, name, attrs, line, &[], 0)
}

pub fn end_element(ns: u32, name: u32, line: u32) -> Vec<u8> {
    let mut ext = Vec::new();
    u32le(&mut ext, ns);
    u32le(&mut ext, name);
    node(0x0103, line, &ext)
}

pub fn cdata(text: u32, line: u32) -> Vec<u8> {
    let mut ext = Vec::new();
    u32le(&mut ext, text);
    u16le(&mut ext, 8);
    ext.push(0);
    ext.push(0);
    u32le(&mut ext, 0);
    node(0x0104, line, &ext)
}

/// Wraps chunks in a binary XML document.
pub fn document(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = chunks.concat();
    chunk(0x0003, &[], &body)
}

/// The nodes of the standard manifest: `<manifest android:versionCode="1"
/// package="com.example.app"><application android:name="..."/></manifest>`.
pub fn standard_nodes() -> Vec<Vec<u8>> {
    vec![
        start_namespace(S_ANDROID, S_NS, 1),
        start_element(
            NONE,
            S_MANIFEST,
            &[
                Attr::int(S_NS, S_VERSION_CODE, 1),
                Attr::string(NONE, S_PACKAGE, S_PACKAGE_NAME),
            ],
            2,
        ),
        start_element(
            NONE,
            S_APPLICATION,
            &[Attr::string(S_NS, S_NAME, S_APP_CLASS)],
            3,
        ),
        end_element(NONE, S_APPLICATION, 3),
        end_element(NONE, S_MANIFEST, 2),
        end_namespace(S_ANDROID, S_NS, 2),
    ]
}

/// The chunks of the standard manifest: string pool, resource map, nodes.
pub fn standard_chunks() -> Vec<Vec<u8>> {
    let mut chunks = vec![
        pool_utf8(&standard_strings()),
        resource_map(&standard_resource_map()),
    ];
    chunks.extend(standard_nodes());
    chunks
}

pub fn standard_manifest() -> Vec<u8> {
    document(&standard_chunks())
}

/// The standard manifest with these strings in place of the standard ones,
/// and these attributes on `<manifest>`.
pub fn manifest_with(strings: &[String], attrs: &[Attr]) -> Vec<u8> {
    document(&[
        pool_utf8(strings),
        resource_map(&standard_resource_map()),
        start_namespace(S_ANDROID, S_NS, 1),
        start_element(NONE, S_MANIFEST, attrs, 2),
        end_element(NONE, S_MANIFEST, 2),
        end_namespace(S_ANDROID, S_NS, 2),
    ])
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
    u16le(&mut out, 0x0001);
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
