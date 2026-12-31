// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod date;
mod error;
mod export;
mod fold;
mod graph;
mod observation;
mod read;
mod restore;

pub use error::ArchiveError;
pub use export::{ExportOptions, Exported, export};
pub use observation::{Auxiliary, Content, Kind, Observation};
pub use read::Archive;
pub use restore::{Existing, RestoreOutcome, Restored, restore};
