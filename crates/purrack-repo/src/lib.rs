// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod blocks;
pub mod car;
mod commit;
mod coverage;
mod follower;
mod projection;
mod repository;
pub mod store;
pub mod tree;
mod view;

pub use blocks::{BlockMap, Blocks};
pub use commit::{Commit, CommitError, Draft};
pub use coverage::{Coverage, Outcome};
pub use follower::{Behind, Follower};
pub use projection::{LabelError, LabelToken, ProjectionError, Vocabulary, hidden_by_labels};
pub use repository::{
    Proof, Repository, RepositoryError, Slice, read_path, write_proof, write_repository,
    write_slice,
};
pub use tree::{Change, Tree, TreeError};
pub use view::RecordView;
