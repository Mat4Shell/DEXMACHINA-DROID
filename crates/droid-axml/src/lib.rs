// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Parser for Android binary XML and resources.arsc.
//!
//! The [`xml`] module reads binary XML documents, such as the manifest of an
//! application, the way Android reads them, and reports every construction
//! that Android rejects, that Android reads differently from a naive reader or
//! from common analysis tools, or that is hostile. All reads happen in memory,
//! under the [`xml::XmlLimits`] given by the caller.

#![forbid(unsafe_code)]

mod bytes;
pub mod xml;
