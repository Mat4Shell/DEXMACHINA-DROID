// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The string pool chunk that Android's binary XML documents and resource
//! tables share, validated and read the way Android reads it.
//!
//! Both formats go through the same `ResStringPool` of libandroidfw, so the
//! same pool is accepted or refused, and the same strings are read, in
//! either. Each format reports what [`StringPool`] observes with anomalies of
//! its own.

#![forbid(unsafe_code)]

pub mod bytes;
mod pool;

pub use pool::{
    Checks, Decoded, Encoding, PoolProblem, Probe, StringPool, StringProblem, StyleOverrun,
    decode_modified_utf8,
};
