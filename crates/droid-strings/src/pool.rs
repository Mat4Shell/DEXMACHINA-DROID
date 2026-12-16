// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The string pool, validated and read the way Android's package parser
//! reads it.
//!
//! The pool is validated like `ResStringPool::setTo`. Strings are read like
//! `StringBlock.getSequence`: for UTF-8 pools, `ResStringPool::string8At`
//! then ART's `NewStringUTF`, which stops at the first zero byte and decodes
//! leniently; for UTF-16 pools, `ResStringPool::stringAt`. The lookup of
//! attributes by name compares the raw bytes that `string8At` or `stringAt`
//! return, which are kept apart.

use crate::bytes::{slice, u8_at, u16_at, u32_at};

const HEADER_LEN: u64 = 28;
const UTF8_FLAG: u32 = 0x100;
const STYLE_END: [u8; 12] = [0xff; 12];
/// Lengths that old build tools truncated to 15 bits are searched in steps of
/// this many bytes.
const TRUNCATED_LENGTH_STEP: u64 = 0x8000;

/// Why Android refuses the string pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PoolProblem {
    /// The chunk is smaller than the 28-byte string pool header, or its header
    /// is.
    HeaderTooSmall,
    /// The table of string offsets extends past the chunk.
    EntriesPastEnd,
    /// The string data starts past the end of the chunk.
    StringsStartPastEnd,
    /// The style data starts past the end of the chunk.
    StylesStartPastEnd,
    /// The style data starts before the string data.
    StylesBeforeStrings,
    /// Strings are declared, but the string data is empty.
    EmptyStrings,
    /// The last character of the string data is not zero.
    StringsUnterminated,
    /// The table of style offsets extends past the chunk.
    StyleOffsetsPastEnd,
    /// The table of style offsets does not end before the string data.
    StyleOffsetsOverlapStrings,
    /// The style data does not end with the end-of-spans marker.
    StylesUnterminated,
}

/// Why Android cannot read a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StringProblem {
    /// No string pool was selected, or Android refuses it.
    NoPool,
    /// The index is not below the number of strings.
    IndexOutOfRange,
    /// The offset of the string cannot be read.
    EntryOutOfBounds,
    /// The offset points past the string data.
    OffsetOutOfRange,
    /// The string, with its length prefix, extends past the string data.
    TooLong,
    /// The string is not followed by a zero character.
    Unterminated,
}

impl PoolProblem {
    /// A short description, for messages.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::HeaderTooSmall => "header too small",
            Self::EntriesPastEnd => "string offsets extend past the chunk",
            Self::StringsStartPastEnd => "string data starts past the chunk",
            Self::StylesStartPastEnd => "style data starts past the chunk",
            Self::StylesBeforeStrings => "style data starts before the string data",
            Self::EmptyStrings => "strings declared without string data",
            Self::StringsUnterminated => "string data not terminated by zero",
            Self::StyleOffsetsPastEnd => "style offsets extend past the chunk",
            Self::StyleOffsetsOverlapStrings => "style offsets overlap the string data",
            Self::StylesUnterminated => "style data not terminated",
        }
    }
}

impl StringProblem {
    /// A short description, for messages.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::NoPool => "no usable string pool",
            Self::IndexOutOfRange => "index out of range",
            Self::EntryOutOfBounds => "offset cannot be read",
            Self::OffsetOutOfRange => "offset past the string data",
            Self::TooLong => "extends past the string data",
            Self::Unterminated => "not terminated by zero",
        }
    }
}

/// Something about how a string is encoded that the reader of the format
/// reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// A UTF-8 string whose terminator Android finds past its declared length,
    /// at the declared length plus a multiple of 0x8000 (`stringDecodeAt`),
    /// which it then reads as the length.
    LengthExtended {
        /// Length in bytes, as declared.
        declared: u64,
        /// Length in bytes, as Android reads it.
        actual: u64,
    },
    /// A UTF-8 string with a zero byte before its end, where the package
    /// parser stops.
    EmbeddedNul {
        /// Bytes that the package parser reads.
        read: u64,
        /// Bytes of the string.
        declared: u64,
    },
    /// A UTF-8 string whose declared length in UTF-16 units differs from the
    /// length of its text.
    Utf16LengthMismatch {
        /// Length in UTF-16 units, as declared (15 bits).
        declared: u32,
        /// Length of the text in UTF-16 units.
        actual: u64,
    },
    /// A UTF-8 string that is neither valid UTF-8 nor valid modified UTF-8
    /// (see [`is_modified_utf8`]).
    InvalidUtf8,
    /// A UTF-16 string at an odd offset, which Android rounds down.
    OddOffset {
        /// The offset, as stored.
        offset: u32,
    },
}

/// The overrun of the table of style offsets that the string pool checks of
/// older Android versions accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StyleOverrun {
    /// The first string whose style offset such a version reads past the end
    /// of the chunk.
    pub index: u32,
    /// Whether the checks of the 2026-06-01 security patch level accept the
    /// pool too.
    pub unchecked: bool,
}

/// Versions of Android's string pool checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checks {
    /// The reference: the 2026-09-01 security patch level and later.
    Current,
    /// The checks of the 2026-06-01 security patch level, before the
    /// 2026-09-01 one.
    June2026,
    /// The checks before the 2026-06-01 security patch level.
    BeforeJune2026,
}

/// A string as the package parser reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The text, with unpaired surrogates replaced.
    pub text: String,
    /// Length of the text in UTF-16 units, as Java sees it.
    pub units: u64,
    /// The bytes that `string8At` or `stringAt` return, which native code
    /// compares.
    pub key: Vec<u8>,
    /// How the string is encoded, when a reader reports it.
    pub encoding: Vec<Encoding>,
}

/// Where a UTF-8 string lies in the string data.
struct Utf8Span {
    /// Length in UTF-16 units, as declared.
    declared_units: u64,
    /// Length in bytes, as declared.
    declared: u64,
    /// Position of its first byte in the string data.
    start: u64,
    /// Length in bytes that Android reads.
    len: u64,
    /// How many times 0x8000 was added to the declared length to find the
    /// terminator.
    step: u64,
}

/// What can be told of a string from its first characters only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// The text as the package parser reads it, when it fits in the
    /// characters read; `None` when it is longer.
    pub text: Option<String>,
    /// The bytes that native code compares, when they fit; `None` when they
    /// are longer.
    pub key: Option<Vec<u8>>,
}

/// A string pool chunk.
#[derive(Debug, Clone)]
pub struct StringPool<'a> {
    chunk: &'a [u8],
    header_size: u64,
    /// Number of strings, as declared.
    pub string_count: u32,
    /// Number of styles, as declared.
    pub style_count: u32,
    /// Whether the strings are encoded in UTF-8 rather than UTF-16.
    pub utf8: bool,
    strings_start: u64,
    styles_start: u64,
    /// Size of the string data, in characters of the pool's encoding.
    pool_chars: u64,
}

impl<'a> StringPool<'a> {
    /// Reads the header of a string pool chunk of `chunk.len()` bytes.
    pub fn new(chunk: &'a [u8]) -> Self {
        let field = |offset| u32_at(chunk, offset).unwrap_or(0);
        let header_size = u64::from(u16_at(chunk, 2).unwrap_or(0));
        let mut pool = Self {
            chunk,
            header_size,
            string_count: field(8),
            style_count: field(12),
            utf8: field(16) & UTF8_FLAG != 0,
            strings_start: u64::from(field(20)),
            styles_start: u64::from(field(24)),
            pool_chars: 0,
        };
        pool.pool_chars = pool.compute_pool_chars();
        pool
    }

    fn size(&self) -> u64 {
        u64::try_from(self.chunk.len()).unwrap_or(u64::MAX)
    }

    const fn char_size(&self) -> u64 {
        if self.utf8 { 1 } else { 2 }
    }

    fn compute_pool_chars(&self) -> u64 {
        if self.string_count == 0 {
            return 0;
        }
        let end = if self.style_count == 0 {
            self.size()
        } else {
            self.styles_start
        };
        end.saturating_sub(self.strings_start)
            .checked_div(self.char_size())
            .unwrap_or(0)
    }

    fn style_offsets_start(&self) -> u64 {
        self.header_size
            .saturating_add(u64::from(self.string_count).saturating_mul(4))
    }

    /// Validates the pool like `ResStringPool::setTo`, with the checks of the
    /// given version of Android.
    pub fn validate(&self, checks: Checks) -> Result<(), PoolProblem> {
        let size = self.size();
        if size < HEADER_LEN || self.header_size < HEADER_LEN {
            return Err(PoolProblem::HeaderTooSmall);
        }
        if checks == Checks::Current {
            if self.strings_start > size {
                return Err(PoolProblem::StringsStartPastEnd);
            }
            if self.styles_start > size {
                return Err(PoolProblem::StylesStartPastEnd);
            }
        }
        if self.string_count > 0 {
            if self.style_offsets_start() > size {
                return Err(PoolProblem::EntriesPastEnd);
            }
            let last_valid_start = size.saturating_sub(2);
            if self.strings_start >= last_valid_start {
                return Err(PoolProblem::StringsStartPastEnd);
            }
            if self.style_count > 0 {
                if self.styles_start >= last_valid_start {
                    return Err(PoolProblem::StylesStartPastEnd);
                }
                if self.styles_start <= self.strings_start {
                    return Err(PoolProblem::StylesBeforeStrings);
                }
            }
            if self.pool_chars == 0 {
                return Err(PoolProblem::EmptyStrings);
            }
            let last = self.strings_start.saturating_add(
                self.pool_chars
                    .saturating_sub(1)
                    .saturating_mul(self.char_size()),
            );
            let terminated = slice(self.chunk, last, self.char_size())
                .is_some_and(|unit| unit.iter().all(|&b| b == 0));
            if !terminated {
                return Err(PoolProblem::StringsUnterminated);
            }
        }
        if self.style_count > 0 {
            self.validate_style_offsets(checks)?;
            if self.styles_start >= size {
                return Err(PoolProblem::StylesStartPastEnd);
            }
            let style_words = size.saturating_sub(self.styles_start) / 4;
            let terminated = style_words
                .checked_sub(3)
                .and_then(|word| {
                    slice(
                        self.chunk,
                        self.styles_start.saturating_add(word.saturating_mul(4)),
                        12,
                    )
                })
                .is_some_and(|end| end == STYLE_END);
            if !terminated {
                return Err(PoolProblem::StylesUnterminated);
            }
        }
        Ok(())
    }

    fn validate_style_offsets(&self, checks: Checks) -> Result<(), PoolProblem> {
        let size = self.size();
        let start = self.style_offsets_start();
        let len = u64::from(self.style_count).saturating_mul(4);
        match checks {
            Checks::Current => {
                if len > size || start > size.saturating_sub(len) {
                    return Err(PoolProblem::StyleOffsetsPastEnd);
                }
                if start > self.strings_start || len > self.strings_start.saturating_sub(start) {
                    return Err(PoolProblem::StyleOffsetsOverlapStrings);
                }
            }
            Checks::June2026 => {
                if start > size {
                    return Err(PoolProblem::StyleOffsetsPastEnd);
                }
                // The check of that version subtracts without checking for
                // underflow: a string data that starts before the table wraps
                // around and passes.
                if len > self.strings_start.wrapping_sub(start) {
                    return Err(PoolProblem::StyleOffsetsOverlapStrings);
                }
            }
            Checks::BeforeJune2026 => {
                if start > size {
                    return Err(PoolProblem::StyleOffsetsPastEnd);
                }
            }
        }
        Ok(())
    }

    /// The overrun of the table of style offsets, when the current checks
    /// refuse the pool, the checks before the 2026-06-01 security patch level
    /// accept it, and a string has a style offset past the end of the chunk:
    /// such a version reads it out of bounds when it reads the style of that
    /// string.
    pub fn style_overrun(&self) -> Option<StyleOverrun> {
        if self.validate(Checks::Current).is_ok() || self.validate(Checks::BeforeJune2026).is_err()
        {
            return None;
        }
        let index = self.first_overrun_style()?;
        Some(StyleOverrun {
            index,
            unchecked: self.validate(Checks::June2026).is_ok(),
        })
    }

    /// The first string whose style offset an older Android reads past the
    /// end of the chunk, when the table of style offsets overruns it.
    pub fn first_overrun_style(&self) -> Option<u32> {
        let size = self.size();
        let start = self.style_offsets_start();
        let fitting = size.saturating_sub(start) / 4;
        let first = u32::try_from(fitting).ok()?;
        (first < self.string_count.min(self.style_count)).then_some(first)
    }

    /// The offset of the string at `index`, relative to the string data, as
    /// stored.
    pub fn entry(&self, index: u32) -> Result<u32, StringProblem> {
        if index >= self.string_count {
            return Err(StringProblem::IndexOutOfRange);
        }
        let entry_offset = self
            .header_size
            .saturating_add(u64::from(index).saturating_mul(4));
        u32_at(self.chunk, entry_offset).ok_or(StringProblem::EntryOutOfBounds)
    }

    /// Reads the string whose offset is `entry`, as the package parser does.
    pub fn read_entry(&self, entry: u32) -> Result<Decoded, StringProblem> {
        if self.utf8 {
            self.read_utf8(u64::from(entry))
        } else {
            self.read_utf16(entry)
        }
    }

    /// Size of the string data, in characters of the pool's encoding: bytes
    /// for UTF-8, 16-bit units for UTF-16.
    pub const fn data_chars(&self) -> u64 {
        self.pool_chars
    }

    fn byte(&self, position: u64) -> Option<u8> {
        u8_at(self.chunk, self.strings_start.checked_add(position)?)
    }

    fn unit(&self, position: u64) -> Option<u16> {
        u16_at(
            self.chunk,
            self.strings_start.checked_add(position.checked_mul(2)?)?,
        )
    }

    /// Where the UTF-8 string at `offset` lies, as `string8At` and
    /// `stringDecodeAt` find it, without reading its bytes.
    fn utf8_span(&self, offset: u64) -> Result<Utf8Span, StringProblem> {
        if offset >= self.pool_chars.saturating_sub(1) {
            return Err(StringProblem::OffsetOutOfRange);
        }
        let mut position = offset;
        let declared_units = self.utf8_length(&mut position)?;
        let declared = self.utf8_length(&mut position)?;
        let start = position;
        if start.saturating_add(declared) >= self.pool_chars {
            return Err(StringProblem::TooLong);
        }
        // `stringDecodeAt`: look for the terminator at the declared length,
        // then at the declared length plus multiples of 0x8000.
        let mut len = declared;
        let mut step: u64 = 0;
        loop {
            if start.saturating_add(len) >= self.pool_chars {
                return Err(StringProblem::Unterminated);
            }
            if self.byte(start.saturating_add(len)) == Some(0) {
                break;
            }
            step = step.saturating_add(1);
            len = step.saturating_mul(TRUNCATED_LENGTH_STEP) | declared;
        }
        Ok(Utf8Span {
            declared_units,
            declared,
            start,
            len,
            step,
        })
    }

    fn read_utf8(&self, offset: u64) -> Result<Decoded, StringProblem> {
        let Utf8Span {
            declared_units,
            declared,
            start,
            len,
            step,
        } = self.utf8_span(offset)?;
        let bytes = slice(self.chunk, self.strings_start.saturating_add(start), len)
            .ok_or(StringProblem::TooLong)?;
        let mut encoding = Vec::new();
        if step > 0 {
            encoding.push(Encoding::LengthExtended {
                declared,
                actual: len,
            });
        }
        let read = bytes
            .iter()
            .position(|&b| b == 0)
            .map_or(bytes, |nul| bytes.get(..nul).unwrap_or_default());
        let read_len = u64::try_from(read.len()).unwrap_or(u64::MAX);
        if read_len < len {
            encoding.push(Encoding::EmbeddedNul {
                read: read_len,
                declared: len,
            });
        }
        if is_modified_utf8(bytes) {
            let actual = decode_modified_utf8(bytes).len();
            let actual = u64::try_from(actual).unwrap_or(u64::MAX);
            if actual & 0x7fff != declared_units {
                encoding.push(Encoding::Utf16LengthMismatch {
                    declared: u32::try_from(declared_units).unwrap_or(u32::MAX),
                    actual,
                });
            }
        } else {
            encoding.push(Encoding::InvalidUtf8);
        }
        let units = decode_modified_utf8(read);
        Ok(Decoded {
            text: String::from_utf16_lossy(&units),
            units: u64::try_from(units.len()).unwrap_or(u64::MAX),
            key: bytes.to_vec(),
            encoding,
        })
    }

    /// A length prefix of a UTF-8 string: one byte, or two when the high bit
    /// of the first is set.
    fn utf8_length(&self, position: &mut u64) -> Result<u64, StringProblem> {
        let first = self.byte(*position).ok_or(StringProblem::TooLong)?;
        *position = position.saturating_add(1);
        let mut len = u64::from(first);
        if first & 0x80 != 0 {
            let second = self.byte(*position).ok_or(StringProblem::TooLong)?;
            *position = position.saturating_add(1);
            len = ((len & 0x7f) << 8) | u64::from(second);
        }
        Ok(len)
    }

    /// Where the UTF-16 string at `offset` lies, as `stringAt` finds it:
    /// the position of its first unit and its length, without reading it.
    fn utf16_span(&self, offset: u32) -> Result<(u64, u64), StringProblem> {
        let start_unit = u64::from(offset / 2);
        if start_unit >= self.pool_chars.saturating_sub(1) {
            return Err(StringProblem::OffsetOutOfRange);
        }
        let mut position = start_unit;
        let first = self.unit(position).ok_or(StringProblem::TooLong)?;
        position = position.saturating_add(1);
        let mut len = u64::from(first);
        if first & 0x8000 != 0 {
            let second = self.unit(position).ok_or(StringProblem::TooLong)?;
            position = position.saturating_add(1);
            len = ((len & 0x7fff) << 16) | u64::from(second);
        }
        if position.saturating_add(len) >= self.pool_chars {
            return Err(StringProblem::TooLong);
        }
        if self.unit(position.saturating_add(len)) != Some(0) {
            return Err(StringProblem::Unterminated);
        }
        Ok((position, len))
    }

    /// What can be told of the string whose offset is `entry` from at most
    /// `max` characters of it (bytes for UTF-8, units for UTF-16), without
    /// decoding the rest: enough to compare it with names of at most
    /// `max - 1` characters, for a cost that does not depend on its length.
    pub fn probe_entry(&self, entry: u32, max: u64) -> Result<Probe, StringProblem> {
        if self.utf8 {
            let span = self.utf8_span(u64::from(entry))?;
            if span.len <= max {
                let decoded = self.read_utf8(u64::from(entry))?;
                return Ok(Probe {
                    text: Some(decoded.text),
                    key: Some(decoded.key),
                });
            }
            // The package parser reads the string up to its first zero byte:
            // within the first `max` bytes, the text is that short.
            let head = slice(
                self.chunk,
                self.strings_start.saturating_add(span.start),
                max,
            )
            .ok_or(StringProblem::TooLong)?;
            let text = head.iter().position(|&b| b == 0).map(|nul| {
                String::from_utf16_lossy(&decode_modified_utf8(head.get(..nul).unwrap_or_default()))
            });
            Ok(Probe { text, key: None })
        } else {
            let (_, len) = self.utf16_span(entry)?;
            if len <= max {
                let decoded = self.read_utf16(entry)?;
                return Ok(Probe {
                    text: Some(decoded.text),
                    key: Some(decoded.key),
                });
            }
            // A UTF-16 string keeps its zero units: longer than `max`.
            Ok(Probe {
                text: None,
                key: None,
            })
        }
    }

    fn read_utf16(&self, offset: u32) -> Result<Decoded, StringProblem> {
        let mut encoding = Vec::new();
        if !offset.is_multiple_of(2) {
            encoding.push(Encoding::OddOffset { offset });
        }
        let start_unit = u64::from(offset / 2);
        if start_unit >= self.pool_chars.saturating_sub(1) {
            return Err(StringProblem::OffsetOutOfRange);
        }
        let mut position = start_unit;
        let first = self.unit(position).ok_or(StringProblem::TooLong)?;
        position = position.saturating_add(1);
        let mut len = u64::from(first);
        if first & 0x8000 != 0 {
            let second = self.unit(position).ok_or(StringProblem::TooLong)?;
            position = position.saturating_add(1);
            len = ((len & 0x7fff) << 16) | u64::from(second);
        }
        if position.saturating_add(len) >= self.pool_chars {
            return Err(StringProblem::TooLong);
        }
        if self.unit(position.saturating_add(len)) != Some(0) {
            return Err(StringProblem::Unterminated);
        }
        let bytes = slice(
            self.chunk,
            self.strings_start
                .saturating_add(position.saturating_mul(2)),
            len.saturating_mul(2),
        )
        .ok_or(StringProblem::TooLong)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Ok(Decoded {
            text: String::from_utf16_lossy(&units),
            units: len,
            key: bytes.to_vec(),
            encoding,
        })
    }
}

/// Whether `bytes` are valid UTF-8, or valid modified UTF-8: UTF-8 where a
/// supplementary character may also be written as a high surrogate followed
/// by a low surrogate, each encoded in three bytes, as aapt2 writes it
/// (`util::Utf8ToModifiedUtf8`).
///
/// Android reads both the same way. ART's `NewStringUTF`, through which the
/// package installer and the framework read the strings of UTF-8 pools, and
/// libutils' `utf8_to_utf16`, through which native readers read them, take
/// the length of a sequence from its first byte and decode a sequence of
/// three bytes to one UTF-16 unit, surrogates included: the pair becomes the
/// supplementary character, as from its four bytes in UTF-8. A surrogate
/// outside such a pair is kept alone in the string, which libutils'
/// `utf16_to_utf8` drops when it converts the string back: it is invalid.
pub fn is_modified_utf8(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    loop {
        let valid = match std::str::from_utf8(rest) {
            Ok(_) => return true,
            Err(error) => error.valid_up_to(),
        };
        let Some(after) = rest.get(valid..) else {
            return false;
        };
        match after {
            [
                0xed,
                0xa0..=0xaf,
                0x80..=0xbf,
                0xed,
                0xb0..=0xbf,
                0x80..=0xbf,
                ..,
            ] => {
                rest = after.get(6..).unwrap_or_default();
            }
            _ => return false,
        }
    }
}

/// Decodes bytes the way ART's `NewStringUTF` does: the length of each
/// sequence comes from the leading bits of its first byte only, continuation
/// bytes are not checked, a sequence cut by the end becomes `?`, and 4-byte
/// sequences become surrogate pairs.
pub fn decode_modified_utf8(bytes: &[u8]) -> Vec<u16> {
    let mut units = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(&lead) = rest.first() {
        let len = if lead & 0x80 == 0 {
            1
        } else if lead & 0x20 == 0 {
            2
        } else if lead & 0x10 == 0 {
            3
        } else {
            4
        };
        let Some(sequence) = rest.get(..len) else {
            units.push(u16::from(b'?'));
            break;
        };
        let byte = |i: usize| u32::from(sequence.get(i).copied().unwrap_or(0));
        match len {
            1 => units.push(u16::from(lead)),
            2 => units.push(low16(((byte(0) & 0x1f) << 6) | (byte(1) & 0x3f))),
            3 => units.push(low16(
                ((byte(0) & 0x0f) << 12) | ((byte(1) & 0x3f) << 6) | (byte(2) & 0x3f),
            )),
            _ => {
                let code_point = ((byte(0) & 0x0f) << 18)
                    | ((byte(1) & 0x3f) << 12)
                    | ((byte(2) & 0x3f) << 6)
                    | (byte(3) & 0x3f);
                let bits = code_point.wrapping_sub(0x1_0000);
                units.push(low16(0xd800 | ((bits >> 10) & 0x3ff)));
                units.push(low16(0xdc00 | (bits & 0x3ff)));
            }
        }
        rest = rest.get(len..).unwrap_or_default();
    }
    units
}

fn low16(value: u32) -> u16 {
    u16::try_from(value & 0xffff).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_modified_utf8_of_aapt2() {
        assert!(is_modified_utf8("abc é € 😀".as_bytes()));
        // U+1F4C6 as a pair of surrogates, as aapt2 writes it.
        let pair = [0xed, 0xa0, 0xbd, 0xed, 0xb3, 0x86];
        assert!(is_modified_utf8(&pair));
        assert_eq!(decode_modified_utf8(&pair), [0xd83d, 0xdcc6]);
        assert!(is_modified_utf8(&[
            b'a', 0xed, 0xa0, 0xbd, 0xed, 0xb3, 0x86, b'b'
        ]));
        // A lone surrogate, a pair in the wrong order, a cut pair.
        assert!(!is_modified_utf8(&[0xed, 0xa0, 0xbd]));
        assert!(!is_modified_utf8(&[0xed, 0xb3, 0x86, 0xed, 0xa0, 0xbd]));
        assert!(!is_modified_utf8(&[0xed, 0xa0, 0xbd, 0xed, 0xb3]));
        assert!(!is_modified_utf8(&[0xc3, 0x41]));
        assert!(!is_modified_utf8(&[0xc0, 0x80]));
    }

    #[test]
    fn decodes_like_art() {
        assert_eq!(decode_modified_utf8(b"abc"), [0x61, 0x62, 0x63]);
        assert_eq!(decode_modified_utf8("é€".as_bytes()), [0xe9, 0x20ac]);
        assert_eq!(decode_modified_utf8("😀".as_bytes()), [0xd83d, 0xde00]);
        // Continuation bytes are not checked, and the length comes from the
        // leading bits only.
        assert_eq!(decode_modified_utf8(&[0xc3, 0x41]), [0xc1]);
        assert_eq!(decode_modified_utf8(&[0x80, 0x80]), [0]);
        // A sequence cut by the end of the string becomes `?`.
        assert_eq!(decode_modified_utf8(&[0x41, 0xe2, 0x82]), [0x41, 0x3f]);
        // The overlong encoding of zero used by modified UTF-8.
        assert_eq!(decode_modified_utf8(&[0xc0, 0x80]), [0]);
    }
}
