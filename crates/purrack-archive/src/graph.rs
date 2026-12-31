// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrack_solid::Resource;
use purrdf_rdf::ir::{CanonicalizationControl, SearchPolicy};
use purrdf_rdf::native_codecs::serialize_dataset;
use purrdf_rdf::{
    RdfDiagnostic, RdfQuad, RdfTerm, SerializeGraph, canonical_flat_nquads,
    flat_dataset_from_quads, flat_rdf_quads,
};

/// The search that a comparison of two graphs may take for each of them.
// Only blank nodes that their statements do not tell apart need a search.
const SEARCH_LIMIT: u64 = 100_000;

/// The statements of a resource, or `None` if they are not one graph of RDF 1.1: the body does
/// not parse, or it has a named graph or a triple term.
pub(crate) fn statements(resource: &Resource) -> Option<Vec<RdfQuad>> {
    let dataset = resource.dataset().ok()?;
    let mut quads: Vec<RdfQuad> = flat_rdf_quads(&dataset).collect();
    let is_triple = |term: &RdfTerm| matches!(term, RdfTerm::Triple(_));
    let plain = quads.iter().all(|quad| {
        quad.graph_name.is_none() && !is_triple(&quad.subject) && !is_triple(&quad.object)
    });
    for quad in &mut quads {
        quad.location = None;
    }
    plain.then_some(quads)
}

fn canonical(quads: &[RdfQuad]) -> Option<String> {
    let dataset = flat_dataset_from_quads(quads).ok()?;
    let mut control = CanonicalizationControl::new(SearchPolicy::Finite(SEARCH_LIMIT), None);
    let document = canonical_flat_nquads(&dataset, &mut control).ok()?;
    Some(document.nquads().to_owned())
}

/// Whether two graphs are equal apart from the labels of their blank nodes. A comparison that
/// takes too long gives `false`, so that a change is never missed.
pub(crate) fn is_isomorphic(one: &[RdfQuad], two: &[RdfQuad]) -> bool {
    match (canonical(one), canonical(two)) {
        (Some(one), Some(two)) => one == two,
        _ => false,
    }
}

/// The statements as Turtle with absolute IRIs.
pub(crate) fn to_turtle(quads: &[RdfQuad]) -> Result<Vec<u8>, RdfDiagnostic> {
    let dataset = flat_dataset_from_quads(quads)?;
    serialize_dataset(&*dataset, "text/turtle", SerializeGraph::DefaultGraph)
}
