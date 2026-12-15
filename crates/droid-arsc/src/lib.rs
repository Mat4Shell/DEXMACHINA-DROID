// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! Parser for Android resource tables (`resources.arsc`).
//!
//! The [`table`] module reads the resource table of an application the way
//! Android reads it, reports every construction that Android rejects, that
//! Android reads differently from a naive reader or from common analysis
//! tools, or that is hostile, and resolves references to resources like the
//! framework does for the package installer. All reads happen in memory,
//! under the [`table::TableLimits`] given by the caller.

#![forbid(unsafe_code)]

pub mod table;
