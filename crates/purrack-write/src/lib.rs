// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

pub mod loss;
mod patch;
mod request;

pub use patch::{Patch, PatchError, Section, Term, Triple, check_graph};
pub use request::{
    Format, GraphFormat, Method, Outcome, Precondition, RequestError, WriteRequest,
    choose_graph_format, choose_patch_format, create, create_container, create_in_container,
    delete, patch_request, post_graph, put_graph, replace,
};
