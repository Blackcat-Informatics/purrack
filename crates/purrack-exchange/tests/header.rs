// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The grammars of the header fields.

use purrack_exchange::header::{
    Challenge, Credentials, HeaderError, Link, allow, etag, link, media_ranges, www_authenticate,
};

#[test]
fn a_malformed_line_does_not_hide_its_neighbor() {
    // The relations of the Solid Protocol, sections 4.1 and 4.3.
    let fields = [
        r#"<http://www.w3.org/ns/pim/space#Storage; rel="type""#,
        r#"<http://www.w3.org/ns/pim/space#Storage>; rel="type", <.acl>; rel="acl",<.meta>;rel=describedby"#,
    ];
    assert_eq!(
        link(fields[0]),
        Err(HeaderError {
            expected: "the closing angle bracket",
            at: 40
        })
    );
    let links = link(fields[1]).expect("valid links");
    let target = |rel| {
        let mut found = links.iter().filter(|link| link.relates(rel));
        (found.next().map(Link::target), found.count())
    };
    assert_eq!(
        target("type"),
        (Some("http://www.w3.org/ns/pim/space#Storage"), 0)
    );
    assert_eq!(target("acl"), (Some(".acl"), 0));
    assert_eq!(target("describedby"), (Some(".meta"), 0));
}

#[test]
fn links_follow_rfc_8288() {
    let value = r#", <a,b;c>; title="x, \"y\"; <z>"; REL="Next  http://example.com/Rel" ;; rel=prev; flag ,, <>; rel = up"#;
    let links = link(value).expect("valid links");
    assert_eq!(links.len(), 2);
    let (first, second) = (&links[0], &links[1]);
    assert_eq!(first.target(), "a,b;c");
    assert_eq!(first.parameter("title"), Some(r#"x, "y"; <z>"#));
    assert_eq!(first.parameter("flag"), Some(""));
    assert!(first.relates("next") && first.relates("HTTP://example.com/rel"));
    // Only the first `rel` counts.
    assert!(!first.relates("prev"));
    assert!(second.target().is_empty() && second.relates("up"));

    // A link that starts elsewhere says nothing about this resource.
    let other = link(r#"<evil.acl>; rel="acl"; anchor="/other""#).expect("a valid link");
    assert!(!other[0].relates("acl"));
    assert_eq!(other[0].anchor(), Some("/other"));

    assert_eq!(link(" , "), Ok(vec![]));
    // A link without a relation is left out and does not hide the next one.
    let links = link(r#"<a>, <b>; rel, <c>; rel=" ", <d>; title=x, <.acl>; rel="acl""#);
    let links = links.expect("valid links");
    assert_eq!(links.iter().map(Link::target).collect::<Vec<_>>(), [".acl"]);
    let languages = link("<a>; rel=alternate; hreflang=en; hreflang=de").expect("a valid link");
    assert_eq!(languages[0].parameters()[2].1, "de");
    for (value, at) in [
        ("<a>; title=my title; rel=acl", 14),
        (r#"<a>; "x"; rel=b"#, 5),
    ] {
        assert_eq!(link(value).map_err(|error| error.at), Err(at), "{value}");
    }
    for value in [
        "a; rel=next",
        "<a>; rel=next <b>; rel=next",
        "<a b>; rel=next",
        r#"<a>; rel="next"#,
        "<a>; rel=",
        "<a>; rel=n\u{0}",
    ] {
        assert!(link(value).is_err(), "{value:?}");
    }
}

#[test]
fn bytes_beyond_ascii_are_text_in_either_decoding() {
    // The letter in UTF-8, and its bytes C5 82 as one character each.
    for text in ["\u{142}", "\u{c5}\u{82}"] {
        let links = link(&format!(r#"<.acl>; rel="acl"; title="{text}\{text}""#));
        let links = links.expect("a valid link");
        assert!(links[0].relates("acl"));
        assert_eq!(links[0].parameter("title"), Some(&*text.repeat(2)));
        let tag = etag(&format!(r#""{text}""#)).expect("an entity tag");
        assert_eq!(tag.to_string(), format!(r#""{text}""#));
        let challenges = www_authenticate(&format!(r#"Basic realm="{text}""#));
        assert_eq!(
            challenges.expect("a challenge")[0].parameter("realm"),
            Some(text)
        );
    }
    for control in ['\u{0}', '\n', '\r', '\u{7f}'] {
        assert!(link(&format!(r#"<a>; rel="{control}""#)).is_err());
        assert!(etag(&format!(r#""{control}""#)).is_err());
    }
}

#[test]
fn a_challenge_with_many_parameters_is_read_in_little_work() {
    // Comparing each name with every other one would take minutes.
    let names: Vec<_> = (0..100_000).map(|at| format!("p{at}=1")).collect();
    let challenges = www_authenticate(&format!("Basic {}", names.join(",")));
    assert_eq!(
        challenges.expect("a challenge")[0].parameter("p99999"),
        Some("1")
    );
}

#[test]
fn challenges_are_told_apart_from_parameters() {
    let value = r#"Basic realm="a, \"b\"", DPoP algs="ES256 EdDSA" , error = invalid_token, Negotiate YWI=, Plain, Bearer"#;
    let challenges = www_authenticate(value).expect("valid challenges");
    let schemes: Vec<_> = challenges.iter().map(Challenge::scheme).collect();
    assert_eq!(schemes, ["basic", "dpop", "negotiate", "plain", "bearer"]);
    assert_eq!(challenges[0].parameter("realm"), Some(r#"a, "b""#));
    assert_eq!(challenges[1].parameter("algs"), Some("ES256 EdDSA"));
    assert_eq!(challenges[1].parameter("error"), Some("invalid_token"));
    assert_eq!(
        *challenges[2].credentials(),
        Credentials::Token("YWI=".to_owned())
    );
    let token = "aZ09-._~+/==";
    let bearer = www_authenticate(&format!("X {token}, Y")).expect("valid challenges");
    assert_eq!(
        *bearer[0].credentials(),
        Credentials::Token(token.to_owned())
    );
    assert_eq!(
        *challenges[3].credentials(),
        Credentials::Parameters(vec![])
    );
    for value in [
        r#"Basic realm="a"#,
        "Basic realm=a, REALM=b",
        "Basic realm=a b=c",
        "Basic realm=a=b",
        "=a",
        "Basic @",
        "Basic\trealm=a",
    ] {
        assert!(www_authenticate(value).is_err(), "{value:?}");
    }
}

#[test]
fn entity_tags_compare_by_strength() {
    let tag = |value| etag(value).expect("an entity tag");
    let (strong, weak) = (tag(r#""a\,b""#), tag(r#" W/"a\,b" "#));
    assert!(strong.strong_eq(&strong) && !strong.is_weak());
    assert!(weak.is_weak() && !weak.strong_eq(&weak) && !strong.strong_eq(&weak));
    assert!(strong.weak_eq(&weak) && !strong.weak_eq(&tag(r#""""#)));
    assert_eq!(weak.to_string(), r#"W/"a\,b""#);
    for value in ["", "a", r#"w/"a""#, r#""a"#, r#""a b""#, r#""a", "b""#, "*"] {
        assert!(etag(value).is_err(), "{value:?}");
    }
}

#[test]
fn methods_and_media_ranges_are_lists() {
    assert_eq!(allow("").as_deref(), Ok(&[][..]));
    let methods = allow("GET,head , ,PATCH").expect("methods");
    assert_eq!(methods, ["GET", "head", "PATCH"]);
    assert!(allow("GET HEAD").is_err());

    let ranges = media_ranges(r#"Text/N3, text/*;q=0.5 ; Charset="utf-8";, */*"#).expect("ranges");
    let included: Vec<_> = ranges
        .iter()
        .map(|range| (range.includes("TEXT", "n3"), range.includes("image", "png")))
        .collect();
    assert_eq!(included, [(true, false), (true, false), (true, true)]);
    assert_eq!((ranges[0].kind(), ranges[0].subtype()), ("text", "n3"));
    let parameters = [("q", "0.5"), ("charset", "utf-8")];
    assert_eq!(
        ranges[1].parameters(),
        parameters.map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
    for value in ["text", "text/", "*/n3", "text/n3;q", "text/n3 text/turtle"] {
        assert!(media_ranges(value).is_err(), "{value:?}");
    }
}
