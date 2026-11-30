// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Builds binary XML manifests from a tree of elements, the way aapt2 lays
//! them out: one UTF-16 string pool, the names of framework attributes first
//! with their resource map, attributes sorted by resource identifier.

#![cfg(test)]
#![allow(dead_code)]

use droid_axml::xml::{ANDROID_NAMESPACE, framework_attribute_id};

const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const NONE: u32 = u32::MAX;

/// A value of an attribute.
#[derive(Debug, Clone)]
pub enum V {
    /// A string, typed as a string with the same raw value.
    Str(String),
    /// A boolean.
    Bool(bool),
    /// A decimal integer.
    Int(i32),
    /// A reference to a resource.
    Ref(u32),
}

/// A string value.
pub fn s(text: &str) -> V {
    V::Str(text.to_string())
}

#[derive(Debug, Clone)]
struct Attr {
    android: bool,
    name: String,
    value: V,
}

/// An element.
#[derive(Debug, Clone)]
pub struct El {
    name: String,
    attrs: Vec<Attr>,
    children: Vec<El>,
}

impl El {
    /// An element named `name`.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    /// With an attribute of the Android namespace.
    pub fn a(mut self, name: &str, value: V) -> Self {
        self.attrs.push(Attr {
            android: true,
            name: name.to_string(),
            value,
        });
        self
    }

    /// With an attribute without namespace.
    pub fn plain(mut self, name: &str, value: V) -> Self {
        self.attrs.push(Attr {
            android: false,
            name: name.to_string(),
            value,
        });
        self
    }

    /// With a child.
    pub fn child(mut self, child: El) -> Self {
        self.children.push(child);
        self
    }

    /// With children.
    pub fn children(mut self, children: impl IntoIterator<Item = El>) -> Self {
        self.children.extend(children);
        self
    }
}

/// A manifest root for `package`, with `uses-sdk` targeting `target`.
pub fn manifest(package: &str, target: i32) -> El {
    El::new("manifest").plain("package", s(package)).child(
        El::new("uses-sdk")
            .a("minSdkVersion", V::Int(21))
            .a("targetSdkVersion", V::Int(target)),
    )
}

/// An intent filter with these actions and categories.
pub fn filter(actions: &[&str], categories: &[&str]) -> El {
    El::new("intent-filter")
        .children(
            actions
                .iter()
                .map(|action| El::new("action").a("name", s(action))),
        )
        .children(
            categories
                .iter()
                .map(|category| El::new("category").a("name", s(category))),
        )
}

fn add(a: u32, b: u32) -> u32 {
    a.checked_add(b).unwrap()
}

fn mul(a: u32, b: u32) -> u32 {
    a.checked_mul(b).unwrap()
}

struct Strings {
    list: Vec<String>,
}

impl Strings {
    fn index(&mut self, text: &str) -> u32 {
        if let Some(position) = self.list.iter().position(|s| s == text) {
            return u32::try_from(position).unwrap();
        }
        self.list.push(text.to_string());
        u32::try_from(self.list.len().checked_sub(1).unwrap()).unwrap()
    }
}

fn collect_names(element: &El, names: &mut Vec<String>) {
    for attr in &element.attrs {
        if attr.android
            && framework_attribute_id(&attr.name).is_some()
            && !names.contains(&attr.name)
        {
            names.push(attr.name.clone());
        }
    }
    for child in &element.children {
        collect_names(child, names);
    }
}

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn pool(strings: &[String]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for text in strings {
        offsets.push(u32::try_from(data.len()).unwrap());
        let units: Vec<u16> = text.encode_utf16().collect();
        assert!(units.len() < 0x8000);
        u16le(&mut data, u16::try_from(units.len()).unwrap());
        for unit in units {
            u16le(&mut data, unit);
        }
        u16le(&mut data, 0);
    }
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }
    let header = 28u32;
    let strings_start = add(header, mul(4, u32::try_from(strings.len()).unwrap()));
    let size = add(strings_start, u32::try_from(data.len()).unwrap());
    let mut out = Vec::new();
    u16le(&mut out, 0x0001);
    u16le(&mut out, 28);
    u32le(&mut out, size);
    u32le(&mut out, u32::try_from(strings.len()).unwrap());
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u32le(&mut out, strings_start);
    u32le(&mut out, 0);
    for offset in offsets {
        u32le(&mut out, offset);
    }
    out.extend_from_slice(&data);
    out
}

fn node(out: &mut Vec<u8>, node_type: u16, line: u32, ext: &[u8]) {
    u16le(out, node_type);
    u16le(out, 16);
    u32le(out, add(16, u32::try_from(ext.len()).unwrap()));
    u32le(out, line);
    u32le(out, NONE);
    out.extend_from_slice(ext);
}

struct Writer {
    strings: Strings,
    ids: Vec<(String, u32)>,
    line: u32,
    nodes: Vec<u8>,
    ns: u32,
}

impl Writer {
    fn element(&mut self, element: &El) {
        self.line = add(self.line, 1);
        let line = self.line;
        let name = self.strings.index(&element.name);
        let mut attrs: Vec<(u32, [u8; 20])> = element
            .attrs
            .iter()
            .map(|attr| {
                let id = if attr.android {
                    self.ids
                        .iter()
                        .find(|(n, _)| n == &attr.name)
                        .map_or(0, |(_, id)| *id)
                } else {
                    0
                };
                let ns = if attr.android { self.ns } else { NONE };
                let name = self.strings.index(&attr.name);
                let (raw, data_type, data) = match &attr.value {
                    V::Str(text) => {
                        let index = self.strings.index(text);
                        (index, TYPE_STRING, index)
                    }
                    V::Bool(value) => (NONE, TYPE_INT_BOOLEAN, if *value { u32::MAX } else { 0 }),
                    V::Int(value) => (NONE, TYPE_INT_DEC, u32::from_le_bytes(value.to_le_bytes())),
                    V::Ref(reference) => (NONE, TYPE_REFERENCE, *reference),
                };
                let mut bytes = [0u8; 20];
                bytes[0..4].copy_from_slice(&ns.to_le_bytes());
                bytes[4..8].copy_from_slice(&name.to_le_bytes());
                bytes[8..12].copy_from_slice(&raw.to_le_bytes());
                bytes[12..14].copy_from_slice(&8u16.to_le_bytes());
                bytes[15] = data_type;
                bytes[16..20].copy_from_slice(&data.to_le_bytes());
                (id, bytes)
            })
            .collect();
        attrs.sort_by_key(|(id, _)| *id);
        let mut ext = Vec::new();
        u32le(&mut ext, NONE);
        u32le(&mut ext, name);
        u16le(&mut ext, 20);
        u16le(&mut ext, 20);
        u16le(&mut ext, u16::try_from(attrs.len()).unwrap());
        u16le(&mut ext, 0);
        u16le(&mut ext, 0);
        u16le(&mut ext, 0);
        for (_, bytes) in &attrs {
            ext.extend_from_slice(bytes);
        }
        node(&mut self.nodes, 0x0102, line, &ext);
        for child in &element.children {
            self.element(child);
        }
        self.line = add(self.line, 1);
        let mut end = Vec::new();
        u32le(&mut end, NONE);
        u32le(&mut end, name);
        node(&mut self.nodes, 0x0103, self.line, &end);
    }
}

/// The binary XML document of `root`.
pub fn build(root: &El) -> Vec<u8> {
    let mut names = Vec::new();
    collect_names(root, &mut names);
    let ids: Vec<(String, u32)> = names
        .iter()
        .map(|name| (name.clone(), framework_attribute_id(name).unwrap()))
        .collect();
    let mut strings = Strings {
        list: names.clone(),
    };
    let prefix = strings.index("android");
    let ns = strings.index(ANDROID_NAMESPACE);
    let mut writer = Writer {
        strings,
        ids,
        line: 1,
        nodes: Vec::new(),
        ns,
    };
    let mut start = Vec::new();
    u32le(&mut start, prefix);
    u32le(&mut start, ns);
    node(&mut writer.nodes, 0x0100, 1, &start);
    writer.element(root);
    node(&mut writer.nodes, 0x0101, add(writer.line, 1), &start);

    let pool = pool(&writer.strings.list);
    let mut map = Vec::new();
    u16le(&mut map, 0x0180);
    u16le(&mut map, 8);
    u32le(
        &mut map,
        add(8, mul(4, u32::try_from(writer.ids.len()).unwrap())),
    );
    for (_, id) in &writer.ids {
        u32le(&mut map, *id);
    }
    let body_len = pool
        .len()
        .checked_add(map.len())
        .unwrap()
        .checked_add(writer.nodes.len())
        .unwrap();
    let mut out = Vec::new();
    u16le(&mut out, 0x0003);
    u16le(&mut out, 8);
    u32le(&mut out, add(8, u32::try_from(body_len).unwrap()));
    out.extend_from_slice(&pool);
    out.extend_from_slice(&map);
    out.extend_from_slice(&writer.nodes);
    out
}
