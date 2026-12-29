// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::collections::BTreeMap;

use purrdf_iri::vocab::rdf;
use purrdf_rdf::{RdfDataset, TermRef};

use crate::vocab;

/// A type index: where the instances of a class are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeIndex {
    /// The registrations, in no order that has a meaning.
    pub registrations: Vec<Registration>,
}

/// One registration of a type index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registration {
    /// `solid:forClass`: the classes that it registers.
    pub classes: Vec<String>,
    /// Where their instances are.
    pub locations: Vec<Location>,
}

/// Where the instances of a class are.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Location {
    /// `solid:instance`: one resource.
    Instance(String),
    /// `solid:instanceContainer`: a container, whose members are the instances.
    Container(String),
}

impl TypeIndex {
    /// Read the registrations in the default graph of `dataset`. A subject counts
    /// only if it has the type `solid:TypeRegistration`.
    #[must_use]
    pub fn read(dataset: &RdfDataset) -> Self {
        let mut subjects = BTreeMap::<_, (bool, Registration)>::new();
        for quad in dataset.quads().filter(|quad| quad.g.is_none()) {
            let (TermRef::Iri(predicate), TermRef::Iri(object)) =
                (dataset.resolve(quad.p), dataset.resolve(quad.o))
            else {
                continue;
            };
            let (typed, registration) = subjects.entry(quad.s).or_default();
            let object = object.to_owned();
            match predicate {
                rdf::TYPE => *typed |= object == vocab::TYPE_REGISTRATION,
                vocab::FOR_CLASS => registration.classes.push(object),
                vocab::INSTANCE => registration.locations.push(Location::Instance(object)),
                vocab::INSTANCE_CONTAINER => {
                    registration.locations.push(Location::Container(object));
                }
                _ => {}
            }
        }
        let typed = subjects.into_values().filter(|(typed, _)| *typed);
        Self {
            registrations: typed.map(|(_, registration)| registration).collect(),
        }
    }

    /// Where the instances of `class` are, over all its registrations.
    pub fn locations<'a>(&'a self, class: &'a str) -> impl Iterator<Item = &'a Location> {
        let registrations = self.registrations.iter();
        registrations
            .filter(move |registration| registration.classes.iter().any(|known| known == class))
            .flat_map(|registration| &registration.locations)
    }
}
