// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! A minimal JSON writer, for a report whose layout the project controls.

use std::fmt::Write as _;

use crate::text::is_unsafe;

/// A JSON value. Object members keep their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An unsigned integer.
    Unsigned(u64),
    /// A signed integer.
    Signed(i64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, with its members in order.
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    /// A string value.
    pub fn str(text: &str) -> Self {
        Self::String(text.to_string())
    }

    /// A string, or `null`.
    pub fn opt_str(text: Option<&str>) -> Self {
        text.map_or(Self::Null, Self::str)
    }

    /// An array of strings.
    pub fn strings(items: &[&str]) -> Self {
        Self::Array(items.iter().map(|item| Self::str(item)).collect())
    }

    /// The value as indented JSON text, followed by a newline.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, depth: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Self::Unsigned(value) => {
                let _ = write!(out, "{value}");
            }
            Self::Signed(value) => {
                let _ = write!(out, "{value}");
            }
            Self::String(text) => write_string(out, text),
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    newline(out, depth.saturating_add(1));
                    item.write(out, depth.saturating_add(1));
                }
                newline(out, depth);
                out.push(']');
            }
            Self::Object(members) => {
                if members.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                for (index, (name, value)) in members.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    newline(out, depth.saturating_add(1));
                    write_string(out, name);
                    out.push_str(": ");
                    value.write(out, depth.saturating_add(1));
                }
                newline(out, depth);
                out.push('}');
            }
        }
    }
}

fn newline(out: &mut String, depth: usize) {
    out.push('\n');
    for _ in 0..depth {
        out.push_str("  ");
    }
}

/// Writes a JSON string. Besides what JSON requires, every character that
/// [`is_unsafe`] to display is escaped, so that printing the report cannot
/// send escape sequences to a terminal.
fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe(c) => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn renders_nested_values() {
        let value = Json::Object(vec![
            ("a", Json::Unsigned(1)),
            ("b", Json::Array(vec![Json::Bool(true), Json::Null])),
            ("c", Json::Object(Vec::new())),
            ("d", Json::Array(Vec::new())),
            ("e", Json::Signed(-2)),
        ]);
        assert_eq!(
            value.render(),
            "{\n  \"a\": 1,\n  \"b\": [\n    true,\n    null\n  ],\n  \"c\": {},\n  \"d\": [],\n  \"e\": -2\n}\n"
        );
    }

    #[test]
    fn escapes_strings() {
        assert_eq!(
            Json::str("q\"\\\n\u{1}\u{202e}é").render(),
            "\"q\\\"\\\\\\n\\u0001\\u202eé\"\n"
        );
    }
}
