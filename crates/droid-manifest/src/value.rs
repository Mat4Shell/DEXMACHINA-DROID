// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Attribute values, read the way the package parser reads them.
//!
//! The lookup by resource identifier goes through `TypedArray`, whose
//! accessors convert the typed value of the attribute; the lookup by name
//! goes through `XmlPullParser.getAttributeValue`, which returns the raw
//! value. References to resources are resolved, like `TypedArray` resolves
//! them, by a [`Resolver`] when the attributes are read with one; without
//! one, or when the resolver cannot settle the value, they stay unresolved.

use droid_arsc::table::{ResourceTable, Value};
use droid_axml::xml::{Attribute, Element, XmlDocument, framework_attribute_id};

use crate::resources::{NATIVE_CONFIG_BITS, Outcome, Resolver};

/// Data type of a null value.
const TYPE_NULL: u8 = 0x00;
/// Data type of a reference to a resource.
const TYPE_REFERENCE: u8 = 0x01;
/// Data type of a reference to a theme attribute.
const TYPE_ATTRIBUTE: u8 = 0x02;
/// Data type of a string pool index.
const TYPE_STRING: u8 = 0x03;
/// Data type of a reference to a resource of a shared library.
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_FIRST_INT: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_FIRST_COLOR_INT: u8 = 0x1c;
const TYPE_LAST_INT: u8 = 0x1f;

/// Why DROID does not know a value that the package parser obtains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Pending {
    /// The value is a reference to this resource, which Android resolves
    /// through the resource tables.
    Reference(u32),
    /// The value is the string at this index of the string pool of the
    /// manifest, which the reader left undecoded, its limit being reached.
    /// Android reads it; DROID does not know it.
    Undecoded(u32),
}

impl std::fmt::Display for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reference(reference) => write!(f, "@0x{reference:08x}"),
            Self::Undecoded(index) => write!(f, "string {index} of the manifest, left undecoded"),
        }
    }
}

/// A value, as far as DROID can know it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Val<T> {
    /// The value the package parser obtains.
    Known(T),
    /// The package parser obtains a value that DROID does not know: a
    /// reference to a resource that is not resolved, or a string that the
    /// reader left undecoded. Rules read it at the worst case, and the
    /// findings that depend on it are incomplete.
    Unresolved(Pending),
    /// The package parser fails on this value (an exception, or a value it
    /// refuses), so that the installation fails; or the value has a type
    /// whose conversion DROID does not model. The text says which.
    Invalid(&'static str),
}

impl<T> Val<T> {
    /// The known value, if any.
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unresolved(_) | Self::Invalid(_) => None,
        }
    }

    /// The unresolved reference, if any.
    pub const fn reference(&self) -> Option<u32> {
        match self {
            Self::Unresolved(Pending::Reference(reference)) => Some(*reference),
            Self::Unresolved(Pending::Undecoded(_)) | Self::Known(_) | Self::Invalid(_) => None,
        }
    }

    /// Why DROID does not know the value, if it does not.
    pub const fn pending(&self) -> Option<Pending> {
        match self {
            Self::Unresolved(pending) => Some(*pending),
            Self::Known(_) | Self::Invalid(_) => None,
        }
    }

    /// The value converted, references and failures kept.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Val<U> {
        match self {
            Self::Known(value) => Val::Known(f(value)),
            Self::Unresolved(pending) => Val::Unresolved(pending),
            Self::Invalid(reason) => Val::Invalid(reason),
        }
    }
}

/// An attribute that a value was read from: its name as Android identifies
/// it, and its index in the element.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Source {
    /// The name, such as `android:exported`.
    pub name: String,
    /// Index of the attribute in its element.
    pub index: usize,
}

/// A value read from an element, with the attribute it comes from, if any.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Read<T> {
    /// The value.
    pub value: Val<T>,
    /// The attribute, `None` when the value is the default.
    pub source: Option<Source>,
}

impl<T> Read<T> {
    /// A default value, read from no attribute.
    pub const fn default_value(value: T) -> Self {
        Self {
            value: Val::Known(value),
            source: None,
        }
    }

    /// Whether the value comes from an attribute.
    pub const fn explicit(&self) -> bool {
        self.source.is_some()
    }
}

/// A typed value, classified the way `TypedArray` sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Typed<'d> {
    Null,
    Reference(u32),
    /// A string of the document; `None` when Android cannot read it.
    String(Option<&'d str>),
    /// A string of the document, at this index of its string pool, that the
    /// reader left undecoded: Android reads it, DROID does not know it.
    Undecoded(u32),
    Integer {
        data_type: u8,
        data: u32,
    },
    Attribute(u32),
    /// Floating point, dimension or fraction, which `coerceToString` writes
    /// with Java's number formatting; with its data.
    Number(u32),
    /// A type that `coerceToString` does not convert; with its data.
    Other(u32),
}

fn classify<'d>(
    data_type: u8,
    data: u32,
    string: impl FnOnce(u32) -> Option<&'d str>,
) -> Typed<'d> {
    match data_type {
        TYPE_NULL => Typed::Null,
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE if data == 0 => Typed::Null,
        TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => Typed::Reference(data),
        TYPE_ATTRIBUTE => Typed::Attribute(data),
        TYPE_STRING => Typed::String(string(data)),
        0x04..=0x06 => Typed::Number(data),
        TYPE_FIRST_INT..=TYPE_LAST_INT => Typed::Integer { data_type, data },
        _ => Typed::Other(data),
    }
}

fn typed<'d>(document: &'d XmlDocument, attribute: &Attribute) -> Typed<'d> {
    let value = attribute.value;
    if value.data_type == TYPE_STRING && document.string_skipped(value.data) {
        return Typed::Undecoded(value.data);
    }
    classify(value.data_type, value.data, |index| document.string(index))
}

/// A value of the resource table, classified like a value of the document.
fn table_typed(table: &ResourceTable, value: Value) -> Typed<'_> {
    classify(value.data_type, value.data, |index| table.string(index))
}

#[allow(clippy::cast_possible_wrap)]
const fn signed(data: u32) -> i32 {
    data as i32
}

/// `TypedValue.coerceToString` for the types it converts without number
/// formatting; `None` for `null`.
fn coerce_integer(data_type: u8, data: u32) -> String {
    match data_type {
        TYPE_INT_HEX => format!("0x{data:x}"),
        TYPE_INT_BOOLEAN => if data != 0 { "true" } else { "false" }.to_string(),
        TYPE_FIRST_COLOR_INT..=TYPE_LAST_INT => format!("#{data:x}"),
        _ => signed(data).to_string(),
    }
}

/// `XmlUtils.convertValueToBoolean`.
pub(crate) fn convert_to_boolean(text: &str, default: bool) -> bool {
    if text.is_empty() {
        return default;
    }
    matches!(text, "1" | "true" | "TRUE")
}

/// `XmlUtils.convertValueToInt`: `Integer.decode` without its range checks
/// on the sign, failing like `Integer.parseInt`.
fn convert_to_int(text: &str, default: i32) -> Option<i32> {
    if text.is_empty() {
        return Some(default);
    }
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = if rest == "0" {
        return Some(0);
    } else if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, hex)
    } else if let Some(octal) = rest.strip_prefix('0') {
        (8, octal)
    } else if let Some(hex) = rest.strip_prefix('#') {
        (16, hex)
    } else {
        (10, rest)
    };
    // Integer.parseInt accepts a sign of its own after the prefix.
    let value = i32::from_str_radix(digits, radix).ok()?;
    if negative {
        value.checked_neg()
    } else {
        Some(value)
    }
}

/// Reads the attributes of an element.
#[derive(Debug, Clone, Copy)]
pub struct Attributes<'d> {
    document: &'d XmlDocument,
    element: &'d Element,
    resolver: Option<&'d Resolver<'d>>,
}

impl<'d> Attributes<'d> {
    /// The attributes of `element`, references left unresolved.
    pub const fn new(document: &'d XmlDocument, element: &'d Element) -> Self {
        Self {
            document,
            element,
            resolver: None,
        }
    }

    /// The attributes of `element`, references resolved by `resolver`.
    pub const fn with_resolver(
        document: &'d XmlDocument,
        element: &'d Element,
        resolver: Option<&'d Resolver<'d>>,
    ) -> Self {
        Self {
            document,
            element,
            resolver,
        }
    }

    /// The value of `attribute` as `TypedArray` holds it: a reference
    /// resolved when the resolver settles it, with the configurations the
    /// value varies with; otherwise the value of the document.
    fn resolved(&self, attribute: &'d Attribute) -> (Typed<'d>, u32) {
        let raw = typed(self.document, attribute);
        let (Typed::Reference(reference), Some(resolver)) = (raw, self.resolver) else {
            return (raw, 0);
        };
        match resolver.resolve(reference) {
            Outcome::Resolved { value, flags } => (table_typed(resolver.table(), value), flags),
            Outcome::Unresolved { .. } => (raw, 0),
        }
    }

    /// The attribute that the lookup by resource identifier finds for the
    /// framework attribute `name`.
    fn by_id(&self, name: &str) -> Option<(usize, &'d Attribute)> {
        let id = framework_attribute_id(name)?;
        self.element
            .attributes
            .iter()
            .enumerate()
            .find(|(_, attribute)| attribute.found_by_id && attribute.resource_id == id)
    }

    /// The attribute that the lookup by namespace and name finds.
    fn by_name(&self, namespace: Option<&str>, name: &str) -> Option<(usize, &'d Attribute)> {
        self.element
            .attributes
            .iter()
            .enumerate()
            .find(|(_, attribute)| {
                attribute.found_by_name
                    && self.document.string_ref(attribute.name) == Some(name)
                    && match namespace {
                        None => attribute.namespace.is_none(),
                        Some(namespace) => {
                            self.document.string_ref(attribute.namespace) == Some(namespace)
                        }
                    }
            })
    }

    fn source(name: &str, index: usize) -> Option<Source> {
        Some(Source {
            name: format!("android:{name}"),
            index,
        })
    }

    /// Whether the lookup by identifier finds a value (`TypedArray.hasValue`).
    pub fn has_value(&self, name: &str) -> bool {
        self.by_id(name)
            .is_some_and(|(_, attribute)| self.resolved(attribute).0 != Typed::Null)
    }

    /// `TypedArray.getBoolean`.
    pub fn boolean(&self, name: &str, default: bool) -> Read<bool> {
        let Some((index, attribute)) = self.by_id(name) else {
            return Read::default_value(default);
        };
        let value = match self.resolved(attribute).0 {
            Typed::Null => return Read::default_value(default),
            Typed::Reference(reference) => Val::Unresolved(Pending::Reference(reference)),
            Typed::Undecoded(index) => Val::Unresolved(Pending::Undecoded(index)),
            Typed::Integer { data, .. } => Val::Known(data != 0),
            Typed::String(Some(text)) => Val::Known(convert_to_boolean(text, default)),
            Typed::String(None) => Val::Invalid("unreadable string"),
            // "?123" and the formatted numbers are never "1" nor "true".
            Typed::Attribute(_) | Typed::Number(_) => Val::Known(false),
            Typed::Other(_) => Val::Known(default),
        };
        Read {
            value,
            source: Self::source(name, index),
        }
    }

    /// The boolean with a default that may itself be unresolved.
    pub fn boolean_or(&self, name: &str, default: &Val<bool>) -> Read<bool> {
        match default {
            Val::Known(default) => self.boolean(name, *default),
            Val::Unresolved(_) | Val::Invalid(_) => {
                let read = self.boolean(name, false);
                if read.explicit() {
                    // The default only matters for an empty string.
                    let empty = self
                        .by_id(name)
                        .is_some_and(|(_, a)| self.resolved(a).0 == Typed::String(Some("")));
                    if !empty {
                        return read;
                    }
                }
                Read {
                    value: default.clone(),
                    source: read.source,
                }
            }
        }
    }

    /// The attribute, when the lookup by identifier finds it as a string
    /// rather than as a typed boolean: build tools always write booleans as
    /// typed values, and `TypedArray.getBoolean` reads only `"1"`, `"true"`
    /// and `"TRUE"` as true.
    ///
    /// A string left undecoded is returned unknown: it may be any string.
    pub fn string_boolean(&self, name: &str) -> Option<(Source, Val<String>)> {
        let (index, attribute) = self.by_id(name)?;
        match typed(self.document, attribute) {
            Typed::String(Some(text)) => {
                Some((Self::source(name, index)?, Val::Known(text.to_string())))
            }
            Typed::Undecoded(string) => Some((
                Self::source(name, index)?,
                Val::Unresolved(Pending::Undecoded(string)),
            )),
            Typed::Null
            | Typed::Reference(_)
            | Typed::String(None)
            | Typed::Integer { .. }
            | Typed::Attribute(_)
            | Typed::Number(_)
            | Typed::Other(_) => None,
        }
    }

    /// `TypedArray.getInt`.
    pub fn integer(&self, name: &str, default: i32) -> Read<i32> {
        let Some((index, attribute)) = self.by_id(name) else {
            return Read::default_value(default);
        };
        let value = match self.resolved(attribute).0 {
            Typed::Null => return Read::default_value(default),
            Typed::Reference(reference) => Val::Unresolved(Pending::Reference(reference)),
            Typed::Undecoded(index) => Val::Unresolved(Pending::Undecoded(index)),
            Typed::Integer { data, .. } => Val::Known(signed(data)),
            Typed::String(Some(text)) => convert_to_int(text, default).map_or(
                Val::Invalid("not an integer: the parser throws"),
                Val::Known,
            ),
            Typed::String(None) => Val::Invalid("unreadable string"),
            Typed::Attribute(_) | Typed::Number(_) => {
                Val::Invalid("not an integer: the parser throws")
            }
            Typed::Other(_) => Val::Known(default),
        };
        Read {
            value,
            source: Self::source(name, index),
        }
    }

    /// `TypedArray.getNonConfigurationString`: the typed string, or the
    /// conversion of the value to a string; null for a resolved value that
    /// varies with the configuration.
    pub fn string(&self, name: &str) -> Read<Option<String>> {
        let Some((index, attribute)) = self.by_id(name) else {
            return Read::default_value(None);
        };
        let (resolved, flags) = self.resolved(attribute);
        if flags & NATIVE_CONFIG_BITS != 0 {
            if let (Typed::Reference(reference), Some(resolver)) =
                (typed(self.document, attribute), self.resolver)
            {
                resolver.note_config_null(reference);
            }
            return Read {
                value: Val::Known(None),
                source: Self::source(name, index),
            };
        }
        let value = match resolved {
            Typed::Null => return Read::default_value(None),
            Typed::Reference(reference) => Val::Unresolved(Pending::Reference(reference)),
            Typed::Undecoded(index) => Val::Unresolved(Pending::Undecoded(index)),
            Typed::String(Some(text)) => Val::Known(Some(text.to_string())),
            Typed::String(None) => Val::Invalid("unreadable string"),
            Typed::Integer { data_type, data } => Val::Known(Some(coerce_integer(data_type, data))),
            Typed::Attribute(data) => Val::Known(Some(format!("?{}", signed(data)))),
            Typed::Number(_) => Val::Invalid("number formatting is not modeled"),
            Typed::Other(_) => Val::Known(None),
        };
        Read {
            value,
            source: Self::source(name, index),
        }
    }

    /// `TypedArray.getNonResourceString`: only a string of the document;
    /// anything else, references included, reads as no value.
    pub fn non_resource_string(&self, name: &str) -> Read<Option<String>> {
        let Some((index, attribute)) = self.by_id(name) else {
            return Read::default_value(None);
        };
        let value = match typed(self.document, attribute) {
            Typed::String(Some(text)) => Val::Known(Some(text.to_string())),
            Typed::String(None) => Val::Invalid("unreadable string"),
            Typed::Undecoded(index) => Val::Unresolved(Pending::Undecoded(index)),
            Typed::Null
            | Typed::Reference(_)
            | Typed::Integer { .. }
            | Typed::Attribute(_)
            | Typed::Number(_)
            | Typed::Other(_) => Val::Known(None),
        };
        Read {
            value,
            source: Self::source(name, index),
        }
    }

    /// `TypedArray.getResourceId`: the referenced resource, if the value is a
    /// reference.
    pub fn resource(&self, name: &str) -> Read<Option<u32>> {
        let Some((index, attribute)) = self.by_id(name) else {
            return Read::default_value(None);
        };
        match typed(self.document, attribute) {
            Typed::Reference(reference) => Read {
                value: Val::Known(Some(reference)),
                source: Self::source(name, index),
            },
            _ => Read::default_value(None),
        }
    }

    /// Whether the attribute is the boolean `false` (or a string that reads
    /// as false), as `peekValue` callers test it.
    pub fn is_false_boolean(&self, name: &str) -> bool {
        self.by_id(name).is_some_and(|(_, attribute)| {
            matches!(
                typed(self.document, attribute),
                Typed::Integer {
                    data_type: TYPE_INT_BOOLEAN,
                    data: 0
                }
            )
        })
    }

    /// `TypedArray.peekValue` as `parseUsesSdk` reads it: `None` without a
    /// value; a string is a codename; anything else is its raw data as an
    /// integer.
    pub fn peek_sdk(&self, name: &str) -> Option<Val<Result<i32, String>>> {
        let (_, attribute) = self.by_id(name)?;
        Some(match self.resolved(attribute).0 {
            Typed::Null => return None,
            Typed::Reference(reference) => Val::Unresolved(Pending::Reference(reference)),
            Typed::Undecoded(index) => Val::Unresolved(Pending::Undecoded(index)),
            Typed::String(Some(text)) => Val::Known(Err(text.to_string())),
            Typed::String(None) => Val::Invalid("unreadable string"),
            Typed::Integer { data, .. } | Typed::Attribute(data) => Val::Known(Ok(signed(data))),
            Typed::Number(data) | Typed::Other(data) => Val::Known(Ok(signed(data))),
        })
    }

    /// `XmlPullParser.getAttributeValue(namespace, name)`: the raw value if
    /// there is one, otherwise the conversion of the typed value; `None` when
    /// there is no such attribute.
    pub fn by_name_value(&self, namespace: Option<&str>, name: &str) -> Read<Option<String>> {
        let Some((index, attribute)) = self.by_name(namespace, name) else {
            return Read::default_value(None);
        };
        let source = Some(Source {
            name: match namespace {
                Some(_) => format!("android:{name}"),
                None => name.to_string(),
            },
            index,
        });
        let value = if let Some(raw) = attribute.raw_value {
            if self.document.string_skipped(raw) {
                Val::Unresolved(Pending::Undecoded(raw))
            } else {
                self.document
                    .string(raw)
                    .map_or(Val::Invalid("unreadable string"), |text| {
                        Val::Known(Some(text.to_string()))
                    })
            }
        } else {
            match typed(self.document, attribute) {
                Typed::Null | Typed::Other(_) | Typed::String(_) | Typed::Undecoded(_) => {
                    Val::Known(None)
                }
                Typed::Reference(reference) => Val::Known(Some(format!("@{}", signed(reference)))),
                Typed::Attribute(data) => Val::Known(Some(format!("?{}", signed(data)))),
                Typed::Integer { data_type, data } => {
                    Val::Known(Some(coerce_integer(data_type, data)))
                }
                Typed::Number(_) => Val::Invalid("number formatting is not modeled"),
            }
        };
        Read { value, source }
    }
}

#[cfg(test)]
mod tests {
    use super::{convert_to_boolean, convert_to_int};

    #[test]
    fn converts_strings_like_xml_utils() {
        assert!(convert_to_boolean("true", false));
        assert!(convert_to_boolean("TRUE", false));
        assert!(convert_to_boolean("1", false));
        assert!(!convert_to_boolean("True", true));
        assert!(!convert_to_boolean("yes", true));
        assert!(convert_to_boolean("", true));
        assert_eq!(convert_to_int("12", 0), Some(12));
        assert_eq!(convert_to_int("-0x10", 0), Some(-16));
        assert_eq!(convert_to_int("#ff", 0), Some(255));
        assert_eq!(convert_to_int("010", 0), Some(8));
        assert_eq!(convert_to_int("0", 5), Some(0));
        assert_eq!(convert_to_int("", 5), Some(5));
        assert_eq!(convert_to_int("signature", 0), None);
        assert_eq!(convert_to_int("1.0", 0), None);
    }
}
