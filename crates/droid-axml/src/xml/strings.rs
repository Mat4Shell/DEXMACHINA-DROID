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

use super::anomaly::{AnomalyKind, PoolProblem, StringProblem};

const HEADER_LEN: u64 = 28;
const UTF8_FLAG: u32 = 0x100;
const STYLE_END: [u8; 12] = [0xff; 12];
/// Lengths that old build tools truncated to 15 bits are searched in steps of
/// this many bytes.
const TRUNCATED_LENGTH_STEP: u64 = 0x8000;

/// Versions of Android's string pool checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checks {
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
pub(crate) struct Decoded {
    /// The text, with unpaired surrogates replaced.
    pub(crate) text: String,
    /// Length of the text in UTF-16 units, as Java sees it.
    pub(crate) units: u64,
    /// The bytes that the lookup by name compares.
    pub(crate) key: Vec<u8>,
    /// Anomalies about how the string is encoded.
    pub(crate) anomalies: Vec<AnomalyKind>,
}

/// A string pool chunk.
#[derive(Debug, Clone)]
pub(crate) struct StringPool<'a> {
    chunk: &'a [u8],
    header_size: u64,
    pub(crate) string_count: u32,
    pub(crate) style_count: u32,
    pub(crate) utf8: bool,
    strings_start: u64,
    styles_start: u64,
    /// Size of the string data, in characters of the pool's encoding.
    pool_chars: u64,
}

impl<'a> StringPool<'a> {
    /// Reads the header of a string pool chunk of `chunk.len()` bytes.
    pub(crate) fn new(chunk: &'a [u8]) -> Self {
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
    pub(crate) fn validate(&self, checks: Checks) -> Result<(), PoolProblem> {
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

    /// The first string whose style offset an older Android reads past the
    /// end of the chunk, when the table of style offsets overruns it.
    pub(crate) fn first_overrun_style(&self) -> Option<u32> {
        let size = self.size();
        let start = self.style_offsets_start();
        let fitting = size.saturating_sub(start) / 4;
        let first = u32::try_from(fitting).ok()?;
        (first < self.string_count.min(self.style_count)).then_some(first)
    }

    /// The offset of the string at `index`, relative to the string data, as
    /// stored.
    pub(crate) fn entry(&self, index: u32) -> Result<u32, StringProblem> {
        if index >= self.string_count {
            return Err(StringProblem::IndexOutOfRange);
        }
        let entry_offset = self
            .header_size
            .saturating_add(u64::from(index).saturating_mul(4));
        u32_at(self.chunk, entry_offset).ok_or(StringProblem::EntryOutOfBounds)
    }

    /// Reads the string at `index`, whose offset is `entry`, as the package
    /// parser does.
    pub(crate) fn read_entry(&self, index: u32, entry: u32) -> Result<Decoded, StringProblem> {
        if self.utf8 {
            self.read_utf8(index, u64::from(entry))
        } else {
            self.read_utf16(index, entry)
        }
    }

    /// Size of the string data, in characters of the pool's encoding: bytes
    /// for UTF-8, 16-bit units for UTF-16.
    pub(crate) const fn data_chars(&self) -> u64 {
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

    fn read_utf8(&self, index: u32, offset: u64) -> Result<Decoded, StringProblem> {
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
        let bytes = slice(self.chunk, self.strings_start.saturating_add(start), len)
            .ok_or(StringProblem::TooLong)?;
        let mut anomalies = Vec::new();
        if step > 0 {
            anomalies.push(AnomalyKind::StringLengthExtended {
                index,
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
            anomalies.push(AnomalyKind::StringEmbeddedNul {
                index,
                read: read_len,
                declared: len,
            });
        }
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                let actual = text.encode_utf16().count();
                let actual = u64::try_from(actual).unwrap_or(u64::MAX);
                if actual & 0x7fff != declared_units {
                    anomalies.push(AnomalyKind::StringUtf16LengthMismatch {
                        index,
                        declared: u32::try_from(declared_units).unwrap_or(u32::MAX),
                        actual,
                    });
                }
            }
            Err(_) => anomalies.push(AnomalyKind::StringInvalidUtf8 { index }),
        }
        let units = decode_modified_utf8(read);
        Ok(Decoded {
            text: String::from_utf16_lossy(&units),
            units: u64::try_from(units.len()).unwrap_or(u64::MAX),
            key: bytes.to_vec(),
            anomalies,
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

    fn read_utf16(&self, index: u32, offset: u32) -> Result<Decoded, StringProblem> {
        let mut anomalies = Vec::new();
        if !offset.is_multiple_of(2) {
            anomalies.push(AnomalyKind::StringOddOffset { index, offset });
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
            anomalies,
        })
    }
}

/// Decodes bytes the way ART's `NewStringUTF` does: the length of each
/// sequence comes from the leading bits of its first byte only, continuation
/// bytes are not checked, a sequence cut by the end becomes `?`, and 4-byte
/// sequences become surrogate pairs.
pub(crate) fn decode_modified_utf8(bytes: &[u8]) -> Vec<u16> {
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
