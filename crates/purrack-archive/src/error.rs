// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_exchange::Unavailable;
use purrack_solid::ReadError;
use purrdf_gts::v2::{self, ContainerWriteError, FoldError, ProfileViolation};

/// Why a container is not exported, or an archive is not read or restored.
///
/// A failed export leaves the archive as it was.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArchiveError {
    /// The URL of the root names no container: it does not end in a slash, or it is not one of
    /// HTTP.
    NotContainer {
        /// The URL.
        url: String,
    },
    /// The root container could not be read, so there is nothing to export.
    Root(Box<ReadError>),
    /// The name of the export or of the agent is not an absolute IRI.
    Name {
        /// The text as it was given.
        value: String,
    },
    /// The container holds more resources than the options allow.
    Limit {
        /// The limit.
        limit: usize,
    },
    /// The host tells no time.
    Clock(Unavailable),
    /// The archive is one of another container.
    OtherRoot {
        /// The root of the archive.
        archived: String,
        /// The root that was asked for.
        asked: String,
    },
    /// The bytes are not a GTS file that can be read.
    Read(Box<v2::ReadError>),
    /// The file is no container archive.
    NotArchive,
    /// The file is damaged or not complete, so its latest state is not known.
    Incomplete,
    /// The archive breaks a rule of the container profile.
    Profile(ProfileViolation),
    /// The archive holds a triple term, or names bytes that are kept outside the file. The
    /// profile permits both, and this crate reads neither.
    Unsupported,
    /// The archive cannot hold a term or a statement.
    Fold(FoldError),
    /// The export could not be appended.
    Write(Box<ContainerWriteError>),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotContainer { url } => write!(f, "<{url}> is not the URL of a container"),
            Self::Root(error) => write!(f, "the root container was not read: {error}"),
            Self::Name { value } => write!(f, "{value:?} is not an absolute IRI"),
            Self::Limit { limit } => {
                write!(f, "the container holds more than {limit} resources")
            }
            Self::Clock(_) => f.write_str("the host cannot tell the time"),
            Self::OtherRoot { archived, asked } => {
                write!(f, "the archive is one of <{archived}>, not of <{asked}>")
            }
            Self::Read(_) => f.write_str("the archive is not a readable GTS file"),
            Self::NotArchive => f.write_str("the file is not a container archive"),
            Self::Incomplete => f.write_str("the archive is damaged or not complete"),
            Self::Profile(violation) => write!(
                f,
                "the archive fails check {} of the container profile",
                violation.check.number()
            ),
            Self::Unsupported => {
                f.write_str("the archive holds a triple term or names bytes outside the file")
            }
            Self::Fold(error) => write!(f, "the archive cannot hold a statement: {error}"),
            Self::Write(error) => write!(f, "the export was not appended: {error}"),
        }
    }
}

impl core::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Root(error) => Some(error.as_ref()),
            Self::Clock(error) => Some(error),
            Self::Read(error) => Some(error.as_ref()),
            Self::Fold(error) => Some(error),
            Self::Write(error) => Some(error.as_ref()),
            Self::NotContainer { .. }
            | Self::Name { .. }
            | Self::Limit { .. }
            | Self::OtherRoot { .. }
            | Self::NotArchive
            | Self::Incomplete
            | Self::Profile(_)
            | Self::Unsupported => None,
        }
    }
}

impl From<FoldError> for ArchiveError {
    fn from(error: FoldError) -> Self {
        Self::Fold(error)
    }
}
