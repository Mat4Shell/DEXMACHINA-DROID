// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Bounds-checked little-endian reads from the document bytes.

/// Returns `len` bytes starting at `offset`, or `None` if any part of the
/// range falls outside `data`.
pub(crate) fn slice(data: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

fn array<const N: usize>(data: &[u8], offset: u64) -> Option<[u8; N]> {
    let len = u64::try_from(N).ok()?;
    slice(data, offset, len)?.try_into().ok()
}

pub(crate) fn u8_at(data: &[u8], offset: u64) -> Option<u8> {
    array(data, offset).map(u8::from_le_bytes)
}

pub(crate) fn u16_at(data: &[u8], offset: u64) -> Option<u16> {
    array(data, offset).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(data: &[u8], offset: u64) -> Option<u32> {
    array(data, offset).map(u32::from_le_bytes)
}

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
    fn reads_are_bounded() {
        let data = [1u8, 2, 3, 4];
        assert_eq!(u8_at(&data, 3), Some(4));
        assert_eq!(u16_at(&data, 0), Some(0x0201));
        assert_eq!(u32_at(&data, 0), Some(0x0403_0201));
        assert_eq!(u32_at(&data, 1), None);
        assert_eq!(slice(&data, u64::MAX, 2), None);
        assert_eq!(slice(&data, 4, 0), Some(&[][..]));
    }

    #[test]
    fn negative_indices_are_no_string() {
        assert_eq!(string_ref(0), Some(0));
        assert_eq!(string_ref(0x7fff_ffff), Some(0x7fff_ffff));
        assert_eq!(string_ref(0x8000_0000), None);
        assert_eq!(string_ref(u32::MAX), None);
    }
}
