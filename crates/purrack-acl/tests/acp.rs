// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Access Control Policy on synthetic documents, in the order of its resolution rules.

use purrack_acl::acp::{
    AccessControl, AccessControlResource, AcrDocument, Context, Controlled, Matcher, Policy,
    Resolution, resolve,
};
use purrack_acl::{Error, RdfTerm};

type Outcome = Result<(), Box<dyn std::error::Error>>;

const DOC: &str = "https://pod.example/shelf/.acr";
const SHELF: &str = "https://pod.example/shelf/";
const BOOK: &str = "https://pod.example/shelf/book";
const READ: &str = "http://www.w3.org/ns/auth/acl#Read";
const WRITE: &str = "http://www.w3.org/ns/auth/acl#Write";
const LEND: &str = "https://vocabulary.example/Lend";
const LIMIT: u64 = 10_000;

const PREFIXES: &str = "@prefix acp: <http://www.w3.org/ns/solid/acp#> .
@prefix acl: <http://www.w3.org/ns/auth/acl#> .
@prefix ex: <https://vocabulary.example/> .
";

fn document(body: &str) -> Result<AcrDocument, Error> {
    AcrDocument::from_turtle(format!("{PREFIXES}{body}").as_bytes(), DOC)
}

fn on<'a>(resource: &'a str, document: &'a AcrDocument) -> Controlled<'a> {
    Controlled { resource, document }
}

fn granted(resolution: &Resolution) -> Vec<&str> {
    resolution.granted.iter().map(String::as_str).collect()
}

/// A context whose presented credentials are the given types.
fn holding<'a>(credentials: &'a [&'a str]) -> Context<'a> {
    Context {
        credentials,
        ..Context::default()
    }
}

const P: &str = "https://vocabulary.example/p";
const Q: &str = "https://vocabulary.example/q";
const R: &str = "https://vocabulary.example/r";
const S: &str = "https://vocabulary.example/s";

/// Sections 6.1 and 6.2: own access controls apply to the resource, and member access
/// controls apply to everything below it.
#[test]
fn own_and_member_controls_give_the_effective_policies() -> Outcome {
    let shelf = document(
        "<#acr> acp:resource <./> ; acp:accessControl <#one>, <#two> ;
           acp:memberAccessControl <#three> .
         <#one> acp:apply <#read> . <#two> acp:apply <#write> . <#three> acp:apply <#lend> .
         <#read> acp:allow acl:Read ; acp:anyOf <#all> .
         <#write> acp:allow acl:Write ; acp:anyOf <#all> .
         <#lend> acp:allow ex:Lend ; acp:anyOf <#all> .
         <#all> acp:agent acp:PublicAgent .",
    )?;
    let book = document("<#acr> acp:resource <book> .")?;
    let anyone = Context::default();

    let on_shelf = resolve(on(SHELF, &shelf), &[], &anyone);
    assert_eq!(granted(&on_shelf), [READ, WRITE]);
    let on_book = resolve(on(BOOK, &book), &[on(SHELF, &shelf)], &anyone);
    assert_eq!(granted(&on_book), [LEND]);
    // They also apply to the members of a member.
    let box_url = "https://pod.example/shelf/box/";
    let inner = document("<#acr> acp:resource <box/> .")?;
    let page = document("<#acr> acp:resource <box/page> .")?;
    let above = [on(box_url, &inner), on(SHELF, &shelf)];
    let on_page = resolve(
        on("https://pod.example/shelf/box/page", &page),
        &above,
        &anyone,
    );
    assert_eq!(granted(&on_page), [LEND]);
    assert_eq!(on_book.unresolved, []);
    // The document controls the resource that it names, and no other.
    assert_eq!(
        resolve(on(BOOK, &shelf), &[], &anyone),
        Resolution::default()
    );
    Ok(())
}

/// Section 6.3: a mode is granted if a satisfied policy allows it and none denies it.
#[test]
fn a_denied_mode_overrules_an_allowed_mode() -> Outcome {
    let acr = document(
        "[] acp:resource <book> ; acp:accessControl [ acp:apply <#b>, <#c> ] .
         <#b> acp:allow acl:Read, acl:Write ; acp:allOf [ acp:vc ex:p ] .
         <#c> acp:deny acl:Write ; acp:allOf [ acp:vc ex:q ] .",
    )?;
    let case = |credentials: &[&str]| resolve(on(BOOK, &acr), &[], &holding(credentials));
    assert_eq!(granted(&case(&[P])), [READ, WRITE]);
    assert_eq!(granted(&case(&[P, Q])), [READ]);
    assert!(case(&[Q]).granted.is_empty());
    assert!(case(&[]).granted.is_empty());
    Ok(())
}

/// Section 6.4: all of, any of and none of.
#[test]
fn a_policy_combines_its_matchers() -> Outcome {
    let acr = document(
        "[] acp:resource <book> ; acp:accessControl [ acp:apply <#a> ] .
         <#a> acp:allow acl:Read ; acp:allOf [ acp:vc ex:p ], [ acp:vc ex:q ] ;
           acp:anyOf [ acp:vc ex:r ], [ acp:vc ex:s ] ; acp:noneOf [ acp:vc ex:out ], [ acp:vc ex:late ] .",
    )?;
    let out = "https://vocabulary.example/out";
    let case = |credentials: &[&str]| {
        !resolve(on(BOOK, &acr), &[], &holding(credentials))
            .granted
            .is_empty()
    };
    assert!(case(&[P, Q, R]));
    assert!(case(&[P, Q, S]));
    assert!(!case(&[P, R]));
    assert!(!case(&[P, Q]));
    assert!(!case(&[Q, R]));
    assert!(!case(&[P, Q, R, out]));
    assert!(!case(&[P, Q, R, "https://vocabulary.example/late"]));

    // Without an all-of or any-of matcher, a policy is never satisfied.
    let open = document(
        "[] acp:resource <book> ; acp:accessControl [ acp:apply <#x>, <#y> ] .
         <#x> acp:allow acl:Read . <#y> acp:allow acl:Read ; acp:noneOf [ acp:vc ex:out ] .",
    )?;
    let none = resolve(on(BOOK, &open), &[], &Context::default());
    assert!(none.granted.is_empty() && none.satisfied.is_empty());
    Ok(())
}

/// Section 6.5: one value of every attribute must match.
#[test]
fn a_matcher_needs_a_match_for_every_attribute() -> Outcome {
    let acr = document(
        "[] acp:resource <book> ; acp:accessControl [ acp:apply [
           acp:allow acl:Read ; acp:anyOf <#a>, <#b>, <#empty>, <#literal> ] ] .
         <#a> acp:agent ex:ana, ex:bo, acp:CreatorAgent, acp:OwnerAgent ;
           acp:client ex:app ; acp:issuer ex:idp .
         <#b> acp:vc ex:Family .
         <#empty> a acp:Matcher .
         <#literal> acp:agent \"https://vocabulary.example/cy\" ; acp:client acp:PublicClient .",
    )?;
    let allowed = |context: Context<'_>| !resolve(on(BOOK, &acr), &[], &context).granted.is_empty();
    let ana = Context {
        agent: Some("https://vocabulary.example/ana"),
        client: Some("https://vocabulary.example/app"),
        issuer: Some("https://vocabulary.example/idp"),
        ..Context::default()
    };
    assert!(allowed(ana));
    assert!(!allowed(Context {
        client: None,
        ..ana
    }));
    assert!(!allowed(Context {
        issuer: Some(P),
        ..ana
    }));

    let cy = Some("https://vocabulary.example/cy");
    let people = ["https://vocabulary.example/cy"];
    assert!(!allowed(Context { agent: cy, ..ana }));
    assert!(allowed(Context {
        agent: cy,
        owners: &people,
        ..ana
    }));
    assert!(allowed(Context {
        agent: cy,
        creators: &people,
        ..ana
    }));
    assert!(!allowed(Context {
        agent: None,
        owners: &people,
        ..ana
    }));
    assert!(allowed(holding(&["https://vocabulary.example/Family"])));
    Ok(())
}

#[test]
fn a_foreign_mode_is_granted_by_name_and_implies_no_other() -> Outcome {
    let acr = document(
        "[] acp:resource <book> ; acp:accessControl [ acp:apply [
           acp:allow ex:Lend, acl:Write ; acp:deny ex:Write ;
           acp:anyOf [ acp:agent acp:PublicAgent ] ] ] .",
    )?;
    let result = resolve(on(BOOK, &acr), &[], &Context::default());
    assert_eq!(granted(&result), [WRITE, LEND]);
    Ok(())
}

#[test]
fn records_that_the_document_does_not_describe_are_reported() -> Outcome {
    let acr = document(
        "[] acp:resource <book> ; acp:accessControl <#gone>, [ acp:apply <#a>, ex:elsewhere ] .
         <#a> acp:allow acl:Read ; acp:anyOf <#m>, <#lost> .
         <#m> acp:agent acp:PublicAgent ; ex:tag ex:Favorite .",
    )?;
    let result = resolve(on(BOOK, &acr), &[], &Context::default());
    let at = |fragment: &str| RdfTerm::iri(format!("{DOC}#{fragment}"));
    assert_eq!(result.unresolved.len(), 4);
    for name in [
        at("gone"),
        at("m"),
        at("lost"),
        RdfTerm::iri("https://vocabulary.example/elsewhere"),
    ] {
        assert!(result.unresolved.contains(&name), "{name:?}");
    }
    Ok(())
}

#[test]
fn a_written_document_is_isomorphic_and_grants_the_same() -> Outcome {
    let blank = RdfTerm::blank_node;
    let iri = |value: &str| vec![RdfTerm::iri(value)];
    let mut written = AcrDocument::default();
    written.insert_resource(&AccessControlResource {
        name: blank("acr"),
        resources: vec![BOOK.to_owned()],
        access_controls: vec![blank("control")],
        member_access_controls: Vec::new(),
    })?;
    written.insert_access_control(&AccessControl {
        name: blank("control"),
        policies: vec![blank("policy")],
    })?;
    written.insert_policy(&Policy {
        name: blank("policy"),
        allow: vec![READ.to_owned(), LEND.to_owned()],
        deny: vec![WRITE.to_owned()],
        all_of: vec![blank("matcher")],
        any_of: Vec::new(),
        none_of: Vec::new(),
    })?;
    written.insert_matcher(&Matcher {
        name: blank("matcher"),
        agents: Vec::new(),
        clients: Vec::new(),
        issuers: Vec::new(),
        credentials: iri(P),
        other: vec![(Q.to_owned(), RdfTerm::iri(R))],
    })?;
    let clash = AccessControl {
        name: blank("policy"),
        policies: Vec::new(),
    };
    assert!(matches!(
        written.insert_access_control(&clash),
        Err(Error::NameInUse(_))
    ));

    let read = AcrDocument::from_turtle(&written.to_turtle()?, DOC)?;
    assert!(read.graph().is_isomorphic(written.graph(), LIMIT)?);
    // The same graph by hand, with other labels, and with a denial in place of a grant.
    let body = |lend: &str| {
        format!(
            "_:w a acp:AccessControlResource ; acp:resource <book> ; acp:accessControl _:x .
             _:x a acp:AccessControl ; acp:apply _:y .
             _:y a acp:Policy ; acp:allow acl:Read ; {lend} ex:Lend ; acp:deny acl:Write ;
               acp:allOf _:z .
             _:z a acp:Matcher ; acp:vc ex:p ; ex:q ex:r ."
        )
    };
    let same = document(&body("acp:allow"))?;
    assert!(read.graph().is_isomorphic(same.graph(), LIMIT)?);
    let different = document(&body("acp:deny"))?;
    assert!(!read.graph().is_isomorphic(different.graph(), LIMIT)?);

    let result = resolve(on(BOOK, &read), &[], &holding(&[P]));
    assert_eq!(granted(&result), [READ, LEND]);
    assert_eq!(result.unresolved.len(), 1);
    Ok(())
}
