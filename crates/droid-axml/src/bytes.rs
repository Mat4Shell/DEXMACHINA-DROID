// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Bounds-checked little-endian reads from the document bytes.

pub(crate) use droid_strings::bytes::{slice, u8_at, u16_at, u32_at};

/// A string pool reference: Android treats indices that are negative as
/// 32-bit signed integers as "no string".
pub(crate) const fn string_ref(index: u32) -> Option<u32> {
    if index > i32::MAX as u32 {
        None
    } else {
        Some(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_indices_are_no_string() {
        assert_eq!(string_ref(0), Some(0));
        assert_eq!(string_ref(0x7fff_ffff), Some(0x7fff_ffff));
        assert_eq!(string_ref(0x8000_0000), None);
        assert_eq!(string_ref(u32::MAX), None);
    }
}
