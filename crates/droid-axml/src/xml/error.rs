// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Errors that prevent a binary XML document from being read, and the
//! resource limits that the reader enforces.

use std::error::Error;
use std::fmt;

/// Upper bounds on the resources a binary XML document may consume.
///
/// The document itself is already in memory: these limits bound what the
/// reader builds from it. Android sets none of them, so exceeding one is a
/// finding in itself, never a reason to present the document as empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlLimits {
    /// Maximum number of nodes, of every type, that the reader keeps.
    pub max_nodes: usize,
    /// Maximum number of attributes, over all elements.
    pub max_attributes: usize,
    /// Maximum cost of the strings decoded from the string pool, over all the
    /// strings that the document uses: for each string, the larger of its
    /// UTF-16 units and the characters read for it. The limit measures the
    /// work of the reader, not the document: strings past it are left
    /// undecoded, never presented as empty, and
    /// [`XmlDocument::exhausted`](super::XmlDocument::exhausted) says so,
    /// without an anomaly. Whatever the limit, the reader never decodes past
    /// the characters of the string data, which only strings that overlap
    /// need, and which is reported by
    /// [`AnomalyKind::StringsOverlap`](super::AnomalyKind::StringsOverlap).
    pub max_string_units: u64,
}

impl XmlLimits {
    /// Default limits: 64 times what the largest manifests of a sample of 24
    /// current applications use (1994 nodes, 1278 attributes and 20549
    /// UTF-16 units of strings), rounded up to a power of two. At these
    /// limits, a document holds a few tens of megabytes at most (about 110
    /// bytes per node, and 230 bytes per attribute with the anomalies it can
    /// carry). Below them, what the reader builds stays proportional to the
    /// input: attributes that overlap and strings that overlap are truncated
    /// and reported as anomalies of the document.
    pub const DEFAULT: Self = Self {
        max_nodes: 1 << 17,
        max_attributes: 1 << 17,
        max_string_units: 1 << 21,
    };
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The limit that a document exceeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XmlLimitKind {
    /// [`XmlLimits::max_nodes`].
    Nodes,
    /// [`XmlLimits::max_attributes`].
    Attributes,
}

/// Why a binary XML document could not be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XmlError {
    /// The input is shorter than a chunk header.
    TooShort {
        /// Length of the input.
        len: u64,
    },
    /// The document exceeds a configured limit.
    LimitExceeded {
        /// The limit exceeded.
        limit: XmlLimitKind,
        /// The configured maximum.
        max: u64,
    },
}

impl XmlError {
    /// Stable identifier of the error. Codes are never reused nor renamed.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooShort { .. } => "axml.error.too_short",
            Self::LimitExceeded { limit, .. } => match limit {
                XmlLimitKind::Nodes => "axml.limit.nodes",
                XmlLimitKind::Attributes => "axml.limit.attributes",
            },
        }
    }
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(f, "{len} bytes, shorter than a chunk header"),
            Self::LimitExceeded { limit, max } => {
                let name = match limit {
                    XmlLimitKind::Nodes => "number of nodes",
                    XmlLimitKind::Attributes => "number of attributes",
                };
                write!(f, "{name} exceeds the limit of {max}")
            }
        }
    }
}

impl Error for XmlError {}
