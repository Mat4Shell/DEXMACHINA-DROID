// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Text taken from analyzed files, made safe to display.

use std::fmt::Write as _;

/// Bytes from an analyzed file as text: valid UTF-8 as is, every invalid
/// sequence as U+FFFD.
pub fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Whether a character must not reach a terminal or a viewer as is: control
/// characters, which can start terminal escape sequences, and the characters
/// that change the direction or the layout of the text around them.
pub const fn is_unsafe(c: char) -> bool {
    matches!(c,
        '\u{0000}'..='\u{001f}'
        | '\u{007f}'..='\u{009f}'
        | '\u{061c}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2069}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
    )
}

/// `text` with every unsafe character, and the backslash, written as an
/// escape (`\u{1b}`, `\\`), so that the result is printable as is and can be
/// read back unambiguously.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if is_unsafe(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn escapes_control_and_bidi_characters() {
        assert_eq!(escape("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(escape("x\u{202e}y\u{2066}"), "x\\u{202e}y\\u{2066}");
        assert_eq!(escape("line\nnext\r"), "line\\u{a}next\\u{d}");
        assert_eq!(escape("c:\\d"), "c:\\\\d");
        assert_eq!(escape("é漢字"), "é漢字");
    }
}
