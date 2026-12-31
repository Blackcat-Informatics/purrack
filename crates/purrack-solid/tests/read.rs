// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The client over recorded exchanges of a synthetic pod.

use std::collections::BTreeSet;

use purrack_acl::wac::{DiscoveryError, Groups, Mode, Request};
use purrack_exchange::{Clock, FetchError, Unavailable, UnixTime};
use purrack_solid::{AccessDocument, AccessMode, Client, Location, ReadError, WacAllow, wac_allow};
use purrack_testkit::Replay;
use purrdf_xsd::temporal::parse_datetime;

const POD: &str = "https://pod.test/cat/";

/// A clock that stands still.
struct Still;

impl Clock for Still {
    fn now(&self) -> Result<UnixTime, Unavailable> {
        Ok(UnixTime::from_micros(0))
    }
}

/// Run `test` over a file, and check that it sent exactly the recorded requests.
#[expect(clippy::expect_used, reason = "a broken file must stop the test")]
fn with(file: &str, test: impl FnOnce(Client<&Replay, Still>)) {
    let replay = Replay::from_json(file).expect("a file of exchanges");
    test(Client::new(&replay, Still));
    assert_eq!(replay.finish(), Ok(()));
}

fn at(path: &str) -> String {
    format!("{POD}{path}")
}

#[test]
fn a_profile_leads_to_a_storage_that_its_server_confirms() {
    with(include_str!("pod/profile.json"), |client| {
        let webid = at("profile/card#me");
        let profile = client.profile(&webid).expect("a profile");
        // Another agent in the same document has another storage.
        assert_eq!(profile.storages, [POD]);
        assert_eq!(profile.oidc_issuers, ["https://login.test/"]);
        assert_eq!(profile.inboxes, [at("inbox/")]);
        assert_eq!(profile.see_also, [at("profile/more")]);
        assert_eq!(profile.primary_topic_of, [at("profile/card")]);
        assert_eq!(profile.public_type_indexes, [at("settings/public")]);
        assert_eq!(profile.private_type_indexes, [""; 0]);

        // The preferences document is JSON-LD and names the private index.
        assert_eq!(profile.preferences_files, [at("settings/prefs")]);
        let private = client
            .profile_in(&webid, &profile.preferences_files[0])
            .expect("the preferences");
        assert_eq!(private.private_type_indexes, [at("settings/private")]);

        let storage = client.get(&profile.storages[0]).expect("a storage");
        assert!(storage.is_storage());
    });
}

#[test]
fn the_walk_up_passes_a_refusal_and_finds_the_storage() {
    // The storage refuses its content and still names its type. The container below it
    // has a storage link with an anchor, which speaks for another resource.
    with(include_str!("pod/walk.json"), |client| {
        let storage = client.storage_of(&at("notes/a?v=1#part"));
        assert_eq!(storage.expect("an answer").as_deref(), Some(POD));
        // An anchor can name the resource that answers, in any spelling. A fragment
        // names another.
        let storage = client.storage_of("https://g.test/x");
        assert_eq!(
            storage.expect("an answer").as_deref(),
            Some("https://g.test/")
        );
    });
}

#[test]
fn a_webid_with_a_query_document_keeps_its_relative_subject() {
    with(include_str!("pod/profile-query.json"), |client| {
        let profile = client.profile(&format!("{POD}profile/card?user=1#me"));
        assert_eq!(profile.expect("a profile").storages, [POD]);
    });
}

#[test]
fn a_webid_in_another_spelling_finds_its_subject() {
    with(include_str!("pod/profile-spelling.json"), |client| {
        let profile = client.profile("https://POD.test:443/cat/profile/card#me");
        assert_eq!(profile.expect("a profile").storages, [POD]);
    });
}

#[test]
fn a_url_with_userinfo_is_refused_before_a_request_and_not_repeated() {
    with(r#"{"exchanges": []}"#, |client| {
        for url in [
            "https://User:PassWord@p.test/y",
            "https://PassWord@p.test/y",
            "ftp://User:PassWord@p.test/y",
            // These are no valid URLs, so where the userinfo ends is not certain.
            "https://User:Pass/PassWord@p.test/y",
            "https:/User:PassWord@p.test/y",
            "User:PassWord@p.test/y",
        ] {
            let error = client.get(url).expect_err("a refusal");
            assert!(matches!(error, ReadError::Url { .. }), "{url}");
            let text = format!("{error} {error:?}");
            assert!(text.contains("***@p.test/y"), "{text}");
            assert!(!text.contains("Pass"), "{text}");
        }
    });
}

#[test]
fn an_error_shows_no_private_part_of_a_response() {
    with(include_str!("pod/private.json"), |client| {
        // The refusal has a cookie, a token in its location and a body.
        let refused = client.get("https://p.test/y").expect_err("a refusal");
        // The location of this one is no valid URL, and its password has a `?`.
        let malformed = client.get("https://p.test/z").expect_err("a refusal");
        // The target of a link does not resolve and has userinfo.
        let resource = client.get("https://p.test/link").expect("a resource");
        let link = resource.related("acl").expect_err("a bad target");
        assert!(matches!(link, ReadError::Link { .. }));
        let text = format!("{refused} {refused:?} {malformed} {malformed:?} {link} {link:?}");
        assert!(text.contains("/login"), "{text}");
        for private in ["cookie-value", "token-value", "body-text", "Pass"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    });
}

#[test]
fn a_storage_named_only_in_a_named_graph_is_not_a_claim_of_the_profile() {
    with(include_str!("pod/named-graph.json"), |client| {
        let profile = client.profile(&format!("{POD}profile/named#me"));
        assert_eq!(profile.expect("a profile").storages, Vec::<String>::new());
    });
}

#[test]
fn a_webid_walks_up_to_the_storage_that_names_itself() {
    // The card and its container are no storage. The storage names itself by a link that
    // has no anchor, so the walk from the WebID reaches it, and its fragment is not sent.
    with(include_str!("pod/profile-walk.json"), |client| {
        let storage = client.storage_of(&at("profile/card#me"));
        assert_eq!(storage.expect("an answer").as_deref(), Some(POD));
    });
}

#[test]
fn a_webid_at_the_root_is_answered_by_the_storage_itself() {
    // The storage's own response names it by an unanchored link, so no walk is needed.
    with(include_str!("pod/storage-root.json"), |client| {
        let storage = client.storage_of(&format!("{POD}#me"));
        assert_eq!(storage.expect("an answer").as_deref(), Some(POD));
    });
}

#[test]
fn a_walk_gives_up_after_its_limit_of_requests() {
    with(include_str!("pod/walk-limit.json"), |client| {
        let url = "https://deep.test/s0/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/s18/s19/s20/s21/s22/s23/s24/s25/s26/s27/s28/s29/s30/s31/s32/s33/s34/s35/s36/s37/s38/s39/x";
        assert!(matches!(
            client.storage_of(url),
            Err(ReadError::WalkLimit { limit: 32, .. })
        ));
    });
}

#[test]
fn a_bare_origin_is_asked_as_its_root_in_one_spelling() {
    with(include_str!("pod/storage-origin.json"), |client| {
        let storage = client.storage_of("https://ROOT.test");
        assert_eq!(
            storage.expect("an answer").as_deref(),
            Some("https://root.test/")
        );
    });
}

#[test]
fn escaped_dot_segments_do_not_reach_a_storage_above_the_resource() {
    // /cat/ is a storage, but the path /cat/%2e%2e/dog/x is /dog/x.
    with(include_str!("pod/storage-dots.json"), |client| {
        let storage = client.storage_of("https://p.test/cat/%2e%2e/dog/x");
        assert!(matches!(storage, Ok(None)), "{storage:?}");
    });
}

#[test]
fn an_unknown_storage_differs_from_no_storage() {
    with(include_str!("pod/no-storage.json"), |client| {
        // Each container answers, and none is a storage.
        assert!(matches!(client.storage_of("https://a.test/x/y"), Ok(None)));
        // One refuses, and could be the storage.
        let unknown = client.storage_of("https://b.test/x/y");
        assert!(matches!(
            unknown,
            Err(ReadError::Status(response))
                if response.url() == "https://b.test/x/"
                    && response.status() == 403
                    && response.header("www-authenticate") == Some("DPoP algs=\"ES256\"")
        ));
        // One has a malformed line, which could name the storage.
        let malformed = client.storage_of("https://e.test/x");
        assert!(matches!(
            malformed,
            Err(ReadError::LinkField { url, .. }) if url == "https://e.test/"
        ));
        // A malformed line on the way does not hide the storage above it.
        assert_eq!(
            client
                .storage_of("https://f.test/x")
                .expect("an answer")
                .as_deref(),
            Some("https://f.test/")
        );
        // The root redirects to a storage that does not hold the resource.
        assert!(matches!(client.storage_of("https://c.test/x"), Ok(None)));
        // No response is no answer.
        assert!(matches!(
            client.storage_of("https://d.test/x"),
            Err(ReadError::Exchange {
                failure: FetchError::Unavailable(_),
                ..
            })
        ));
    });
}

#[test]
fn a_listing_holds_the_contained_resources_and_their_metadata() {
    with(include_str!("pod/container.json"), |client| {
        let listing = client.container(&at("notes/")).expect("a listing");
        assert_eq!(listing.url, at("notes/"));
        let urls: Vec<_> = listing.members.iter().map(|member| &member.url).collect();
        assert_eq!(
            urls,
            [&at("notes/a.ttl"), &at("notes/photos/"), &at("notes/plain")]
        );
        let [note, photos, plain] = listing.members.as_slice() else {
            panic!("three members");
        };
        assert!(photos.is_container() && !note.is_container());
        assert_eq!(note.size, Some(42));
        let noon = parse_datetime("2026-12-29T12:00:00Z").expect("a time");
        let modified = note.modified.as_ref().map(ToString::to_string);
        assert_eq!(modified, Some(noon.to_string()));
        // Invalid metadata does not hide the member.
        assert!(plain.size.is_none() && plain.modified.is_none());
        // The rest of the containment triples name resources elsewhere.
        let misplaced: BTreeSet<_> = listing.misplaced.iter().map(String::as_str).collect();
        let expected = [
            "https://other.test/x",
            &at(""),
            "https://pod.test/cat/notes/photos/deep",
            "https://pod.test/dog/x",
        ];
        assert_eq!(misplaced, BTreeSet::from(expected));

        // A query is part of the request: the members are those of the container.
        let query = client
            .container(&format!("{}?v=1", at("notes/")))
            .expect("a listing");
        assert_eq!(query.url, at("notes/"));
        assert_eq!(query.members.len(), 1);
        assert_eq!(query.members[0].url, at("notes/q.ttl"));

        // The spelling of the request does not change what the listing names.
        let absolute = client
            .container("https://POD.test:443/cat/abs/")
            .expect("a listing");
        let urls: Vec<_> = absolute.members.iter().map(|m| m.url.as_str()).collect();
        assert_eq!(urls, ["https://pod.test/cat/abs/x"]);

        assert!(matches!(
            client.container(&at("notes")),
            Err(ReadError::NotContainer { url }) if url == at("notes")
        ));
    });
}

#[test]
fn a_server_may_write_its_members_in_another_spelling() {
    with(include_str!("pod/container-spelling.json"), |client| {
        let mixed = client
            .container("https://pod.test/cat/mixed/")
            .expect("a listing");
        let urls: Vec<_> = mixed.members.iter().map(|m| m.url.as_str()).collect();
        assert_eq!(urls, ["https://pod.test/cat/mixed/x"]);
        let folder = client
            .container("https://pod.test/cat/my%2efolder/")
            .expect("a listing");
        let urls: Vec<_> = folder.members.iter().map(|m| m.url.as_str()).collect();
        assert_eq!(urls, ["https://pod.test/cat/my.folder/x"]);
    });
}

#[test]
fn a_fragment_names_another_resource_in_a_listing() {
    with(include_str!("pod/container-fragments.json"), |client| {
        let listing = client
            .container("https://pod.test/cat/frag/")
            .expect("a listing");
        let urls: Vec<_> = listing.members.iter().map(|m| m.url.as_str()).collect();
        assert_eq!(urls, ["https://pod.test/cat/frag/a"]);
        // The size of `a#part` is not the size of `a`.
        assert_eq!(listing.members[0].size, None);
        assert_eq!(listing.misplaced, ["https://pod.test/cat/frag/d#e"]);
    });
}

#[test]
fn a_type_index_gives_the_places_registered_for_a_class() {
    with(include_str!("pod/type-index.json"), |client| {
        let index = client.type_index(&at("settings/public")).expect("an index");
        let places = |class| index.locations(class).cloned().collect::<BTreeSet<_>>();
        let books = Location::Instance(at("books"));
        let notes = Location::Container(at("notes/"));
        // An entry without the type of a registration does not count.
        assert_eq!(
            places("https://words.test/Note"),
            BTreeSet::from([books.clone(), notes])
        );
        assert_eq!(places("https://words.test/Book"), BTreeSet::from([books]));
        assert_eq!(places("https://words.test/Cat"), BTreeSet::new());
    });
}

#[test]
fn a_resource_keeps_its_bytes_and_header_fields() {
    with(include_str!("pod/resource.json"), |client| {
        let photo = client.get(&at("photo")).expect("a photo");
        assert_eq!(photo.media_type(), Some("image/png"));
        assert_eq!(photo.body(), b"\x89PNG\xff");
        // A target resolves against the URL that answered, not the one asked for.
        assert_eq!(photo.url(), at("pictures/photo"));
        assert_eq!(photo.related("acl").expect("a URL"), [at("rules/7")]);
        assert_eq!(
            photo.related("describedby").expect("a URL"),
            ["https://meta.test/m"]
        );
        assert_eq!(photo.link_faults().len(), 1);
        // The unknown group and mode are passed over, and the malformed line ignored.
        let expected = WacAllow {
            user: Some(BTreeSet::from([AccessMode::Read, AccessMode::Write])),
            public: Some(BTreeSet::from([AccessMode::Read])),
        };
        assert_eq!(photo.wac_allow(), Some(expected));

        // Where RDF is needed, each fault is its own error.
        let not_rdf = client.type_index(&at("photo"));
        assert!(matches!(
            not_rdf,
            Err(ReadError::NotRdf { media_type: Some(name), .. }) if name == "image/png"
        ));
        let untyped = client.type_index(&at("untyped"));
        assert!(matches!(
            untyped,
            Err(ReadError::NotRdf {
                media_type: None,
                ..
            })
        ));
        let broken = client.type_index(&at("broken"));
        assert!(matches!(broken, Err(ReadError::Document { .. })));

        // The caller decides about a redirect that the host did not follow.
        assert!(matches!(
            client.get(&at("moved")),
            Err(ReadError::Status(response))
                if matches!(response.status(), 301 | 302 | 303 | 307 | 308)
                    && response.header("location") == Some("/cat/moved/")
        ));

        // A URL that is not one of HTTP sends no request.
        for url in [
            "/cat/",
            "file:///cat",
            "https:cat",
            "https:///cat",
            "did:web:cat.test",
        ] {
            assert!(
                matches!(client.get(url), Err(ReadError::Url { .. })),
                "{url}"
            );
        }
    });
}

#[test]
fn wac_allow_ignores_what_is_unknown_and_refuses_what_is_malformed() {
    let read = Some(BTreeSet::from([AccessMode::Read]));
    let known = wac_allow(" , User = \"\t READ fly\" ,public=\"\"").expect("a line");
    assert_eq!((known.user, known.public), (read, Some(BTreeSet::new())));
    // A server that names no group differs from one that grants it nothing.
    assert_eq!(wac_allow("robot=\"read\""), Ok(WacAllow::default()));
    let malformed = [
        "user",
        "user=read",
        "user=\"read",
        "user=\"read\" \"write\"",
        "=\"read\"",
        "us-er=\"read\"",
        "user=\"read, public=\"read\"",
    ];
    for line in malformed {
        assert!(wac_allow(line).is_err(), "{line}");
    }
    let error = wac_allow("user=\"read\", public").expect_err("no modes");
    assert_eq!(error.at, 12);
}

#[test]
fn an_access_control_document_is_read_in_the_language_its_server_states() {
    with(include_str!("pod/access.json"), |client| {
        // A WAC document states no type, and its authorization names the agent.
        let wac = client
            .access_control(&at("notes/a"))
            .expect("a read")
            .expect("a document");
        assert_eq!(wac.url(), at("notes/a.acl"));
        let AccessDocument::Wac(document) = wac.document() else {
            panic!("a WAC document");
        };
        let authorizations = document.authorizations();
        assert_eq!(authorizations.len(), 1);
        assert_eq!(authorizations[0].agents, ["https://alice.test/card#me"]);
        assert_eq!(authorizations[0].access_to, [at("notes/a")]);
        assert_eq!(authorizations[0].modes.len(), 3);

        // An ACP document states the type of its access control resource.
        let acp = client
            .access_control(&at("acp/photo"))
            .expect("a read")
            .expect("a document");
        assert_eq!(acp.url(), at("acp/photo.acr"));
        let AccessDocument::Acp(document) = acp.document() else {
            panic!("an ACP document");
        };
        let records = document.view().resources();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].resources, [at("acp/photo")]);
    });
}

#[test]
fn a_resource_with_no_document_gives_none_and_not_an_error() {
    // A 404 and a resource without an `acl` link both leave the rules to the walk up.
    with(include_str!("pod/access-absent.json"), |client| {
        assert!(
            client
                .access_control(&at("gone"))
                .expect("a 404 is no document")
                .is_none()
        );
        assert!(
            client
                .access_control(&at("bare"))
                .expect("no link is no document")
                .is_none()
        );
        // A document that answers 404 is no document either, so the walk up goes on.
        assert!(
            client
                .access_control(&at("hidden"))
                .expect("a 404 document is no document")
                .is_none()
        );
    });
}

#[test]
fn a_faulty_acl_link_or_document_is_an_error_that_shows_no_document_text() {
    with(include_str!("pod/access-faults.json"), |client| {
        // Two documents make the answer ambiguous, and a malformed line can hide the one link.
        assert!(matches!(
            client.access_control(&at("two")),
            Err(ReadError::AccessLinks { count: 2, .. })
        ));
        assert!(matches!(
            client.access_control(&at("garbled")),
            Err(ReadError::LinkField { .. })
        ));
        // A document that is not Turtle is refused by its media type.
        assert!(matches!(
            client.access_control(&at("json")),
            Err(ReadError::AccessMedia { .. })
        ));
        // A document that is Turtle but does not parse keeps its parser's text out of the error.
        let invalid = client
            .access_control(&at("bad"))
            .expect_err("a document that does not parse");
        assert!(matches!(invalid, ReadError::Access { .. }));
        // The parser quotes the token, so the check below can fail if the error showed it.
        let cause = std::error::Error::source(&invalid).map(ToString::to_string);
        assert!(cause.is_some_and(|cause| cause.contains("secret-token")));
        assert!(!invalid.to_string().contains("secret-token"), "{invalid}");
        // A link that is malformed on a WAC document hides a possible type, so it is refused.
        assert!(matches!(
            client.access_control(&at("mixed")),
            Err(ReadError::LinkField { .. })
        ));
    });
}

#[test]
fn an_inherited_rule_is_found_through_the_walk_past_a_document_that_is_absent() {
    // The resource has no document of its own, so the walk reads its container's, which
    // grants the agent Read and nothing else.
    with(include_str!("pod/access-inherited.json"), |client| {
        let effective = client
            .wac_effective(&at("inner/x"), POD)
            .expect("an effective document");
        assert_eq!(effective.source(), at("inner/"));
        let agent = "https://alice.test/card#me";
        let groups = Groups::default();
        let request = || Request {
            agent: Some(agent),
            origin: None,
        };
        assert!(effective.evaluate(Mode::Read, request(), &groups).granted);
        assert!(!effective.evaluate(Mode::Write, request(), &groups).granted);

        // The same resource in another spelling reaches the same document and grant, since the
        // walk takes its URLs in the spelling that the client sends.
        let spelled = client
            .wac_effective(
                "https://POD.test:443/cat/inner/x",
                "https://POD.test:443/cat/",
            )
            .expect("the same document");
        assert_eq!(spelled.source(), at("inner/"));
        assert!(spelled.evaluate(Mode::Read, request(), &groups).granted);
    });
}

#[test]
fn a_walk_refuses_a_document_in_another_language_rather_than_skipping_it() {
    with(include_str!("pod/access-walk-acp.json"), |client| {
        let error = client
            .wac_effective(&at("acp/x"), POD)
            .expect_err("an ACP document stops the walk");
        assert!(matches!(
            error,
            DiscoveryError::Fetch(ReadError::NotWac { .. })
        ));
    });
}
