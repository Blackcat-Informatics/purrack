// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Web Access Control on synthetic documents.

use std::convert::Infallible;

use purrack_acl::wac::{
    AUTHENTICATED, AclDocument, Authorization, DiscoveryError, Effective, Evaluation, Groups, Mode,
    PUBLIC, Request, Target,
};
use purrack_acl::{ACP_RESOURCE_TYPE, Dialect, Error, Graph, RdfTerm};

type Outcome = Result<(), Box<dyn std::error::Error>>;

const ROOT: &str = "https://pod.example/";
const NOTE: &str = "https://pod.example/work/2026/note";
const ANA: &str = "https://ana.example/#me";
const BO: &str = "https://bo.example/#me";
const LIMIT: u64 = 10_000;

const PREFIXES: &str = "@prefix acl: <http://www.w3.org/ns/auth/acl#> .
@prefix foaf: <http://xmlns.com/foaf/0.1/> .
@prefix ex: <https://vocabulary.example/> .
";

fn document(url: &str, body: &str) -> Result<AclDocument, Error> {
    AclDocument::from_turtle(format!("{PREFIXES}{body}").as_bytes(), url)
}

/// The effective document of the note when one container or resource has a document.
fn effective(holder: &str, body: &str) -> Result<Effective, Box<dyn std::error::Error>> {
    Ok(Effective::discover(NOTE, ROOT, |url| {
        (url == holder)
            .then(|| document(&format!("{holder}.acl"), body))
            .transpose()
    })?)
}

fn ask(effective: &Effective, mode: Mode, agent: Option<&str>) -> Evaluation {
    let request = Request {
        agent,
        origin: None,
    };
    effective.evaluate(mode, request, &Groups::default())
}

#[test]
fn the_type_of_the_document_selects_the_dialect() {
    let resource = "http://www.w3.org/ns/ldp#Resource";
    assert_eq!(Dialect::detect([resource]), Dialect::Wac);
    assert_eq!(Dialect::detect([resource, ACP_RESOURCE_TYPE]), Dialect::Acp);
}

#[test]
fn an_authorization_is_inherited_from_two_levels_up() -> Outcome {
    let mut asked = Vec::new();
    let found = Effective::discover(NOTE, ROOT, |url| {
        asked.push(url.to_owned());
        (url == ROOT)
            .then(|| {
                document(
                    "https://pod.example/.acl",
                    "<#down> a acl:Authorization ; acl:default <./> ;
                       acl:agent <https://ana.example/#me> ; acl:mode acl:Read .
                     <#here> a acl:Authorization ; acl:accessTo <./> ;
                       acl:agent <https://bo.example/#me> ; acl:mode acl:Read .",
                )
            })
            .transpose()
    })?;
    assert_eq!(
        asked,
        [
            NOTE,
            "https://pod.example/work/2026/",
            "https://pod.example/work/",
            ROOT
        ]
    );
    assert_eq!((found.source(), found.is_inherited()), (ROOT, true));

    let ana = ask(&found, Mode::Read, Some(ANA));
    assert!(ana.granted);
    assert_eq!(
        ana.agent_grants,
        [RdfTerm::iri("https://pod.example/.acl#down")]
    );
    assert!(!ask(&found, Mode::Write, Some(ANA)).granted);
    // `acl:accessTo` on the container gives nothing on its members.
    assert!(!ask(&found, Mode::Read, Some(BO)).granted);
    Ok(())
}

#[test]
fn the_nearest_document_stops_inheritance() -> Outcome {
    let empty = Effective::discover(NOTE, ROOT, |url| {
        let body = if url == ROOT {
            "<#a> a acl:Authorization ; acl:default <./> ; acl:agentClass foaf:Agent ;
               acl:mode acl:Read ."
        } else {
            ""
        };
        let has_document = url == ROOT || url == "https://pod.example/work/";
        has_document.then(|| document(url, body)).transpose()
    })?;
    assert_eq!(empty.source(), "https://pod.example/work/");
    assert!(!ask(&empty, Mode::Read, Some(ANA)).granted);
    Ok(())
}

#[test]
fn a_walk_stays_in_the_storage_and_keeps_failures() {
    let none = |_: &str| Ok::<_, Infallible>(None);
    for outside in [
        "https://other.example/x",
        "https://pod.example/work/../../x",
        "https://pod.example/work/%2E%2e/x",
    ] {
        let result = Effective::discover(outside, ROOT, none);
        assert!(matches!(result, Err(DiscoveryError::OutsideRoot)));
    }
    let result = Effective::discover(NOTE, "https://pod.example", none);
    assert!(matches!(result, Err(DiscoveryError::OutsideRoot)));
    let result = Effective::discover(NOTE, ROOT, none);
    assert!(matches!(result, Err(DiscoveryError::NoRootDocument)));
    let result = Effective::discover(NOTE, ROOT, |_| Err("403"));
    assert!(matches!(result, Err(DiscoveryError::Fetch("403"))));
}

#[test]
fn a_group_grants_its_members_from_its_own_document_only() -> Outcome {
    let group = "https://groups.example/team#editors";
    let acl = effective(
        NOTE,
        "<#g> a acl:Authorization ; acl:accessTo <note> ;
           acl:agentGroup <https://groups.example/team#editors> ; acl:mode acl:Write .",
    )?;
    let members = Graph::from_turtle(
        b"@prefix vcard: <http://www.w3.org/2006/vcard/ns#> .
          <#editors> a vcard:Group ; vcard:hasMember <https://ana.example/#me> .",
        "https://groups.example/team",
    )?;
    let request = |agent| Request {
        agent: Some(agent),
        origin: None,
    };

    let mut groups = Groups::default();
    let unknown = acl.evaluate(Mode::Write, request(ANA), &groups);
    assert!(!unknown.granted);
    assert_eq!(unknown.missing_groups, [group]);

    // The same statement in a document elsewhere adds no member.
    groups.insert("https://elsewhere.example/team", members.clone());
    assert!(!acl.evaluate(Mode::Write, request(ANA), &groups).granted);

    groups.insert("https://groups.example/team", members);
    assert!(acl.evaluate(Mode::Write, request(ANA), &groups).granted);
    let other = acl.evaluate(Mode::Write, request(BO), &groups);
    assert!(!other.granted);
    assert_eq!(other.missing_groups, [] as [String; 0]);
    Ok(())
}

#[test]
fn a_foreign_mode_is_kept_and_grants_nothing_extra() -> Outcome {
    let acl = effective(
        NOTE,
        "<#a> a acl:Authorization ; acl:accessTo <note> ; acl:agent <https://ana.example/#me> ;
           acl:mode acl:Read, ex:Write, acl:Access .
         <#b> a acl:Authorization ; acl:accessTo <note> ; acl:agent <https://bo.example/#me> ;
           acl:mode ex:Control .",
    )?;
    assert!(ask(&acl, Mode::Read, Some(ANA)).granted);
    for mode in [Mode::Write, Mode::Append, Mode::Control] {
        assert!(!ask(&acl, mode, Some(ANA)).granted);
    }
    for mode in [Mode::Read, Mode::Write, Mode::Append, Mode::Control] {
        assert!(!ask(&acl, mode, Some(BO)).granted);
    }
    let written = acl.document().to_turtle(Target::Other)?;
    let read = AclDocument::from_turtle(&written, NOTE)?;
    assert!(read.graph().is_isomorphic(acl.document().graph(), LIMIT)?);
    let foreign = "https://vocabulary.example/Control".to_owned();
    assert!(
        read.authorizations()
            .iter()
            .any(|authorization| authorization.modes == [foreign.clone()])
    );
    Ok(())
}

#[test]
fn incomplete_authorizations_and_agent_classes_follow_the_rules() -> Outcome {
    let acl = effective(
        NOTE,
        "<#untyped> acl:accessTo <note> ; acl:agentClass foaf:Agent ; acl:mode acl:Control .
         <#signed> a acl:Authorization ; acl:accessTo <note> ;
           acl:agentClass acl:AuthenticatedAgent ; acl:mode acl:Write .",
    )?;
    assert!(!ask(&acl, Mode::Control, Some(ANA)).granted);
    assert!(ask(&acl, Mode::Append, Some(ANA)).granted);
    assert!(!ask(&acl, Mode::Append, None).granted);
    assert!(!ask(&acl, Mode::Read, Some(ANA)).granted);
    Ok(())
}

#[test]
fn an_origin_is_tested_only_when_the_request_has_one() -> Outcome {
    let acl = effective(
        NOTE,
        "<#a> a acl:Authorization ; acl:accessTo <note> ; acl:agent <https://ana.example/#me> ;
           acl:mode acl:Write .
         <#o> a acl:Authorization ; acl:accessTo <note> ; acl:origin <https://app.example> ;
           acl:mode acl:Write .
         <#p> a acl:Authorization ; acl:accessTo <note> ; acl:agentClass foaf:Agent ;
           acl:mode acl:Read .",
    )?;
    let ask =
        |mode, agent, origin| acl.evaluate(mode, Request { agent, origin }, &Groups::default());
    let app = Some("https://app.example");
    let other = Some("https://other.example");
    assert!(ask(Mode::Write, Some(ANA), None).granted);
    assert!(ask(Mode::Write, Some(ANA), app).granted);
    let refused = ask(Mode::Write, Some(ANA), other);
    assert!(!refused.granted && !refused.agent_grants.is_empty());
    assert!(!ask(Mode::Write, Some(BO), app).granted);
    assert!(ask(Mode::Read, None, other).granted);
    Ok(())
}

#[test]
fn a_grant_for_one_agent_is_read_back_isomorphic() -> Outcome {
    let mut acl = document(
        "https://pod.example/work/2026/note.acl",
        "[] a acl:Authorization ; acl:accessTo <note> ; acl:agent <https://bo.example/#me> ;
           acl:mode acl:Read ; ex:until [ ex:day \"2027-01-01\" ] .",
    )?;
    let before = acl.graph().clone();
    let mut grant = Authorization::new(RdfTerm::iri("https://pod.example/work/2026/note.acl#ana"));
    grant.access_to.push(NOTE.to_owned());
    grant.agents.push(ANA.to_owned());
    grant.modes.push(Mode::Read.iri().to_owned());
    acl.insert(&grant)?;

    let written = acl.to_turtle(Target::Other)?;
    let read = AclDocument::from_turtle(&written, "https://pod.example/work/2026/note.acl")?;
    assert!(read.graph().is_isomorphic(acl.graph(), LIMIT)?);
    assert!(!read.graph().is_isomorphic(&before, LIMIT)?);
    assert!(read.authorizations().contains(&grant));

    assert!(matches!(acl.insert(&grant), Err(Error::NameInUse(_))));
    grant.agents.clear();
    assert!(matches!(acl.insert(&grant), Err(Error::Incomplete(_))));
    Ok(())
}

/// The corners of a cube, each linked to its three neighbors. The statements alone do
/// not tell the corners apart, so a comparison needs a search. `label` names a corner.
fn cube(label: impl Fn(usize) -> usize) -> Result<AclDocument, Error> {
    let edges: Vec<String> = (0..8)
        .flat_map(|corner| [1, 2, 4].map(|bit| (corner, corner ^ bit)))
        .map(|(from, to)| format!("_:c{} ex:next _:c{} .", label(from), label(to)))
        .collect();
    document(NOTE, &edges.join("\n"))
}

#[test]
fn a_comparison_ignores_labels_and_a_refusal_is_not_a_difference() -> Outcome {
    let first = cube(|corner| corner)?;
    let renamed = cube(|corner| 90 - corner * 3 % 8)?;
    assert!(first.graph().is_isomorphic(renamed.graph(), LIMIT)?);
    // Two corners merged: a different graph.
    let merged = cube(|corner| corner.min(6))?;
    assert!(!first.graph().is_isomorphic(merged.graph(), LIMIT)?);
    let refused = first.graph().is_isomorphic(renamed.graph(), 0);
    assert!(matches!(refused, Err(Error::Comparison(_))));
    Ok(())
}

#[test]
fn a_root_document_without_control_is_not_written() -> Outcome {
    let mut acl = AclDocument::default();
    let refused = |acl: &AclDocument| {
        matches!(
            acl.to_turtle(Target::Root(ROOT)),
            Err(Error::NoControl { .. })
        )
    };
    let mut add = |name: &str, fill: &dyn Fn(&mut Authorization)| {
        let mut authorization = Authorization::new(RdfTerm::blank_node(name));
        authorization.modes.push(Mode::Control.iri().to_owned());
        fill(&mut authorization);
        acl.insert(&authorization).map(|()| acl.clone())
    };
    // Control over the members only, and control for an origin without an agent.
    let members = add("members", &|a| {
        a.default.push(ROOT.to_owned());
        a.agent_classes.push(AUTHENTICATED.to_owned());
    })?;
    assert!(refused(&members));
    let origin = add("origin", &|a| {
        a.access_to.push(ROOT.to_owned());
        a.origins.push("https://app.example".to_owned());
    })?;
    assert!(refused(&origin));
    assert!(origin.to_turtle(Target::Other).is_ok());
    let owner = add("owner", &|a| {
        a.access_to.push(ROOT.to_owned());
        a.agents.push(ANA.to_owned());
    })?;
    assert!(owner.to_turtle(Target::Root(ROOT)).is_ok());
    Ok(())
}

#[test]
fn a_value_cannot_add_statements_to_the_written_document() -> Outcome {
    let mut acl = AclDocument::default();
    let mut grant = Authorization::new(RdfTerm::blank_node("a"));
    grant.access_to.push(NOTE.to_owned());
    grant.agents.push(format!("{ANA}> ; <{PUBLIC}"));
    grant.modes.push(Mode::Read.iri().to_owned());
    acl.insert(&grant)?;
    assert!(matches!(acl.to_turtle(Target::Other), Err(Error::Write(_))));
    Ok(())
}

#[test]
fn a_query_does_not_skip_the_container_that_controls_the_resource() -> Outcome {
    // The container `work/` has its own document. The query must not make the walk skip it.
    let fetched = |url: &str| {
        let body = if url == "https://pod.example/work/" {
            "<#p> a acl:Authorization ; acl:accessTo <./> ; acl:agent <https://bo.example/#me> ;
               acl:mode acl:Read ."
        } else {
            "<#q> a acl:Authorization ; acl:default <./> ; acl:agentClass foaf:Agent ;
               acl:mode acl:Read ."
        };
        (url == "https://pod.example/work/" || url == ROOT)
            .then(|| document(url, body))
            .transpose()
    };
    let found = Effective::discover("https://pod.example/work/?x=1", ROOT, fetched)?;
    assert_eq!(found.source(), "https://pod.example/work/");
    assert!(!found.is_inherited());
    assert!(!ask(&found, Mode::Read, Some(ANA)).granted);

    let root = Effective::discover("https://pod.example/?x=1", ROOT, |url| {
        (url == ROOT).then(|| document(url, "")).transpose()
    })?;
    assert_eq!(root.source(), ROOT);
    Ok(())
}
