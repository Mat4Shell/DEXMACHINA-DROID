// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Reading entry content in memory, under the configured limits.

use std::cell::Cell;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

use super::anomaly::{Anomaly, AnomalyKind};
use super::bytes::{Cursor, slice, u32_at};
use super::crc32::crc32;
use super::error::{LimitKind, ReadError};
use super::{DATA_DESCRIPTOR_SIGNATURE, Entry, METHOD_DEFLATED};
use crate::Limits;

/// The content of an entry, with the anomalies found while reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EntryContent {
    /// The uncompressed bytes.
    pub data: Vec<u8>,
    /// Anomalies found while reading the content.
    pub anomalies: Vec<Anomaly>,
}

/// Whether libziparchive reads 64-bit sizes in the data descriptor.
pub(crate) fn is_zip64_sized(entry: &Entry) -> bool {
    let max = u64::from(u32::MAX);
    entry.compressed_size >= max || entry.uncompressed_size >= max
}

/// The most uncompressed bytes that all reads from an archive of `input_len`
/// bytes may produce: [`Limits::max_total_size`], and never more than the
/// input could carry under the compression ratio limit, plus one entry exempt
/// from it.
pub(crate) fn total_budget(limits: &Limits, input_len: u64) -> u64 {
    input_len
        .saturating_mul(limits.max_compression_ratio)
        .saturating_add(limits.compression_ratio_min_size)
        .min(limits.max_total_size)
}

/// Whether [`read_entry`] can produce the content of the entry, as far as its
/// declared values tell: its size is within [`Limits::max_entry_size`] and,
/// when it is deflated, within the compression ratio limit.
pub(crate) fn within_entry_limits(entry: &Entry, limits: &Limits) -> bool {
    entry.uncompressed_size <= limits.max_entry_size
        && (entry.method != METHOD_DEFLATED || check_ratio(entry, limits).is_ok())
}

pub(crate) fn read_entry(
    data: &[u8],
    entry: &Entry,
    limits: &Limits,
    produced: &Cell<u64>,
) -> Result<EntryContent, ReadError> {
    let data_offset = entry.data_offset.ok_or(ReadError::NotLocatable)?;
    let size = entry.uncompressed_size;
    check_limit(LimitKind::EntrySize, size, limits.max_entry_size)?;
    if entry.method == METHOD_DEFLATED {
        check_ratio(entry, limits)?;
    }
    let total = produced.get().saturating_add(size);
    let input_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    check_limit(LimitKind::TotalSize, total, total_budget(limits, input_len))?;

    let mut anomalies = Vec::new();
    let content = if entry.method == METHOD_DEFLATED {
        let input =
            slice(data, data_offset, entry.compressed_size).ok_or(ReadError::OutOfBounds)?;
        let (content, unused) = match inflate(input, size) {
            Ok(inflated) => inflated,
            Err((error, written)) => {
                // A failed read still did the work: it counts against the
                // total, so that failing entries cannot be read for free.
                produced.set(produced.get().saturating_add(written.min(size)));
                return Err(error);
            }
        };
        if unused > 0 {
            Anomaly::report_entry(
                &mut anomalies,
                AnomalyKind::DeflateTrailingData { len: unused },
                entry.index,
                entry.component,
            );
        }
        content
    } else {
        // Stored, and any unsupported method: Android's resource loader maps
        // the uncompressed size from the data offset.
        let raw = slice(data, data_offset, size).ok_or(ReadError::OutOfBounds)?;
        let mut content = Vec::new();
        content
            .try_reserve_exact(raw.len())
            .map_err(|_| ReadError::Allocation)?;
        content.extend_from_slice(raw);
        content
    };
    produced.set(total);

    let actual = crc32(&content);
    if actual != entry.crc32 {
        Anomaly::report_entry(
            &mut anomalies,
            AnomalyKind::CrcMismatch {
                declared: entry.crc32,
                actual,
            },
            entry.index,
            entry.component,
        );
    }
    if entry.has_data_descriptor
        && let Some(kind) = check_data_descriptor(data, entry, data_offset)
    {
        Anomaly::report_entry(&mut anomalies, kind, entry.index, entry.component);
    }
    Ok(EntryContent {
        data: content,
        anomalies,
    })
}

fn check_limit(limit: LimitKind, value: u64, max: u64) -> Result<(), ReadError> {
    if value > max {
        return Err(ReadError::LimitExceeded { limit, value, max });
    }
    Ok(())
}

fn check_ratio(entry: &Entry, limits: &Limits) -> Result<(), ReadError> {
    let size = entry.uncompressed_size;
    if size <= limits.compression_ratio_min_size {
        return Ok(());
    }
    let compressed = entry.compressed_size.max(1);
    let allowed = compressed.saturating_mul(limits.max_compression_ratio);
    if size > allowed {
        return Err(ReadError::LimitExceeded {
            limit: LimitKind::CompressionRatio,
            value: size.checked_div(compressed).unwrap_or(u64::MAX),
            max: limits.max_compression_ratio,
        });
    }
    Ok(())
}

/// Smallest first size of the output buffer of [`inflate`], which starts at
/// four times the compressed size: the buffer grows with what the stream
/// actually produces, never with what the entry declares.
const INFLATE_INITIAL_CAPACITY: usize = 4096;

/// Inflates a raw deflate stream that must produce exactly `declared` bytes.
///
/// The output buffer starts small and doubles as the stream fills it, up to
/// one byte more than declared, so that a stream producing more is detected.
/// Memory therefore follows the bytes the stream really produces: an entry
/// that declares a large size over a short or invalid stream costs no more
/// than its stream. Returns the content and the number of input bytes left
/// after the end of the stream, or the error and the number of bytes
/// produced before it.
fn inflate(input: &[u8], declared: u64) -> Result<(Vec<u8>, u64), (ReadError, u64)> {
    let capacity = usize::try_from(declared)
        .ok()
        .and_then(|len| len.checked_add(1))
        .ok_or((ReadError::Allocation, 0))?;
    let mut output = Vec::new();
    let mut len = capacity.min(input.len().saturating_mul(4).max(INFLATE_INITIAL_CAPACITY));
    let mut state = Box::<DecompressorOxide>::default();
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut in_pos: usize = 0;
    let mut out_pos: usize = 0;
    loop {
        let more = len.saturating_sub(output.len());
        output
            .try_reserve_exact(more)
            .map_err(|_| (ReadError::Allocation, as_u64(out_pos)))?;
        output.resize(len, 0);
        let rest = input.get(in_pos..).unwrap_or_default();
        let (status, consumed, written) = decompress(&mut state, rest, &mut output, out_pos, flags);
        in_pos = in_pos.saturating_add(consumed);
        out_pos = out_pos.saturating_add(written);
        let produced = as_u64(out_pos);
        match status {
            TINFLStatus::Done if produced == declared => {
                output.truncate(out_pos);
                let unused = input.len().saturating_sub(in_pos);
                return Ok((output, as_u64(unused)));
            }
            TINFLStatus::HasMoreOutput if len < capacity => {
                len = len.saturating_mul(2).min(capacity);
            }
            TINFLStatus::Done | TINFLStatus::HasMoreOutput => {
                return Err((ReadError::SizeMismatch { declared, produced }, produced));
            }
            _ => return Err((ReadError::InvalidDeflate, produced)),
        }
    }
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Validates the data descriptor like libziparchive: 24 bytes must be
/// readable after the data, the signature is optional, and the sizes are
/// 64-bit when a central directory size does not fit in 32 bits.
fn check_data_descriptor(data: &[u8], entry: &Entry, data_offset: u64) -> Option<AnomalyKind> {
    let at = data_offset.checked_add(entry.data_len())?;
    let Some(bytes) = slice(data, at, 24) else {
        return Some(AnomalyKind::DataDescriptorUnreadable);
    };
    let skip = if u32_at(bytes, 0) == Some(DATA_DESCRIPTOR_SIGNATURE) {
        4
    } else {
        0
    };
    let mut cursor = Cursor::new(bytes.get(skip..)?);
    let crc = cursor.u32()?;
    let (compressed, uncompressed) = if is_zip64_sized(entry) {
        (cursor.u64()?, cursor.u64()?)
    } else {
        (u64::from(cursor.u32()?), u64::from(cursor.u32()?))
    };
    let matches = crc == entry.crc32
        && compressed == entry.compressed_size
        && uncompressed == entry.uncompressed_size;
    (!matches).then_some(AnomalyKind::DataDescriptorMismatch)
}
