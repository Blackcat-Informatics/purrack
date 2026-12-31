// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What an issuer, a holder and a verifier refuse, and a credential that all three handle.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failed step fails its test"
)]

mod common;

use std::cell::Cell;

use common::{ACCEPT, NOW, credential, encode, policy, signed, value};
use purrack_exchange::{Entropy, Unavailable, UnixTime};
use purrack_sdjwt::{
    Challenge, Hiding, Issuance, Jws, KeyBinding, MAX_DISCLOSURES, MAX_METADATA_BYTES,
    MAX_TEXT_BYTES, MAX_TYPES, PathStep, Policy, SdJwt, SdJwtError, SignError, SigningKey,
    TypeError, TypeMetadata, types_of,
};
use purrdf_lex::json::{self, Object, Value};
use thin_rust_sha2::Sha256;

const SHOP: &str = "https://shop.test";

/// Signs with a word and the digest of the message, so another message has another signature.
struct Key(&'static str);

impl Key {
    fn signs(&self, signed: &Jws<'_>) -> bool {
        self.sign(signed.message()).unwrap() == signed.signature()
    }
}

impl SigningKey for Key {
    fn algorithm(&self) -> &'static str {
        "ES256"
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok([self.0.as_bytes(), &Sha256::digest(message)].concat())
    }
}

/// Counts, so that each salt differs.
struct Host(Cell<u8>);

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        self.0.set(self.0.get() + 1);
        out.fill(self.0.get());
        Ok(())
    }
}

fn issue(claims: &str, hideable: &[&str]) -> Result<SdJwt, SdJwtError> {
    let Value::Object(ref claims) = value(claims) else {
        panic!("the claims are not an object");
    };
    Issuance {
        kind: "dc+sd-jwt",
        header: Object::new().with("kid", "key-1"),
        claims: claims.clone(),
        hideable,
    }
    .sign(&Key("issuer"), &Host(Cell::new(0)))
}

fn digest(disclosure: &str) -> String {
    let mut out = [0; 43];
    thin_rust_base64::encode_url_to_slice(&Sha256::digest(disclosure.as_bytes()), &mut out)
        .unwrap();
    String::from_utf8(out.to_vec()).unwrap()
}

fn decode(text: &str) -> String {
    let mut out = vec![0; thin_rust_base64::decoded_url_len(text.as_bytes()).unwrap()];
    thin_rust_base64::decode_url_to_slice(text.as_bytes(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn verify(text: &str, policy: &Policy<'_>) -> Result<Value, SdJwtError> {
    let seen = SdJwt::parse(text)?.verify(policy, SHOP, KeyBinding::NotRequired)?;
    Ok(Value::Object(seen.claims().clone()))
}

const PERSON: &str = r#"{
    "iss": "https://issuer.test",
    "aud": ["https://shop.test", "https://bank.test"],
    "exp": 1790000100,
    "cnf": {"kid": "holder"},
    "name": "Ada",
    "home": {"town": "Paris", "street": {"name": "Rue A", "number": 7}},
    "langs": ["fr", "en", ["de", "at"]]
}"#;

const HIDEABLE: [&str; 9] = [
    "/name",
    "/home",
    "/home/town",
    "/home/street",
    "/home/street/number",
    "/langs/1",
    "/langs/2",
    "/langs/2/0",
    "/aud/1",
];

#[test]
fn a_holder_shows_a_nested_claim_and_nothing_else() {
    let issued = issue(PERSON, &HIDEABLE).unwrap();
    let is_issuer = |signed: &Jws<'_>| Key("issuer").signs(signed);
    let policy = policy(&is_issuer);
    let held = issued.accept(&policy).unwrap();
    assert_eq!(held.claims(), &value(PERSON));
    let mut hideable: Vec<_> = held.hideable().collect();
    hideable.sort_unstable();
    let mut expected = HIDEABLE;
    expected.sort_unstable();
    assert_eq!(hideable, expected);

    let challenge = Challenge {
        audience: SHOP,
        nonce: "n-1",
        now: policy.now,
    };
    let sent = held
        .present(&["/home/street/number", "/langs/2"])
        .unwrap()
        .bind(&challenge, &Key("holder"))
        .unwrap();
    let is_holder = |proof: &Jws<'_>, key: &Value| {
        key.get("kid").and_then(Value::as_str) == Some("holder") && Key("holder").signs(proof)
    };
    let binding = KeyBinding::Required {
        nonce: "n-1",
        max_age: 60,
        holder: &is_holder,
    };
    let seen = SdJwt::parse(&sent).unwrap().verify(&policy, SHOP, binding);
    let expected = r#"{
        "iss": "https://issuer.test",
        "aud": ["https://shop.test"],
        "exp": 1790000100,
        "cnf": {"kid": "holder"},
        "home": {"street": {"name": "Rue A", "number": 7}},
        "langs": ["fr", ["at"]]
    }"#;
    assert_eq!(
        Value::Object(seen.unwrap().claims().clone()),
        value(expected)
    );
    assert_eq!(
        held.present(&["/name", "/age"]).unwrap_err(),
        SdJwtError::NoSuchClaim(1)
    );
}

/// Every list of digests in `value`.
fn digests(value: &Value, found: &mut Vec<Vec<String>>) {
    if let Some(object) = value.as_object() {
        if let Some(list) = object.get("_sd").and_then(Value::as_array) {
            let texts = list.iter().map(|one| one.as_str().unwrap().to_owned());
            found.push(texts.collect());
        }
        object.values().for_each(|value| digests(value, found));
    }
    let items = value.as_array().into_iter().flatten();
    items.for_each(|value| digests(value, found));
}

#[test]
fn the_order_of_the_digests_does_not_show_the_order_of_the_claims() {
    // Lists in the signed claims, in a visible object and in a hidden one.
    let claims = r#"{"a":1,"b":2,"c":3,"d":4,"e":5,"open":{"a":1,"b":2,"c":3,"d":4,"e":5},
        "shut":{"a":1,"b":2,"c":3,"d":4,"e":5}}"#;
    let names = ["a", "b", "c", "d", "e"];
    let mut hideable: Vec<_> = ["", "/open", "/shut"]
        .iter()
        .flat_map(|at| names.map(|name| format!("{at}/{name}")))
        .collect();
    hideable.push("/shut".into());
    let hideable: Vec<_> = hideable.iter().map(String::as_str).collect();
    let text = issue(claims, &hideable).unwrap().to_text();
    let mut found = Vec::new();
    for part in text.split('~').filter(|part| !part.is_empty()) {
        let part = part.split('.').nth(1).unwrap_or(part);
        digests(&value(&decode(part)), &mut found);
    }
    let mut lengths: Vec<_> = found.iter().map(Vec::len).collect();
    lengths.sort_unstable();
    assert_eq!(lengths, [5, 5, 6]);
    for list in found {
        assert!(list.is_sorted(), "{list:?}");
    }
}

#[test]
fn an_issuer_hides_no_claim_that_decides_validity() {
    let claims = r#"{"iss":"i","aud":["a"],"exp":1,"nbf":1,"cnf":{"kid":"k"},"vct":"v",
        "vct#integrity":"h","aka_vcts":["w"],"status":{"status_list":{}},"name":"Ada"}"#;
    for pointer in [
        "/iss",
        "/aud",
        "/exp",
        "/nbf",
        "/cnf",
        "/cnf/kid",
        "/vct",
        "/vct#integrity",
        "/aka_vcts/0",
        "/status/status_list",
    ] {
        assert_eq!(
            issue(claims, &["/name", pointer]).unwrap_err(),
            SdJwtError::MustStayVisible(1),
            "{pointer}"
        );
    }
    assert_eq!(
        issue(claims, &["/age"]).unwrap_err(),
        SdJwtError::NoSuchClaim(0)
    );
    for claims in [r#"{"a":{"_sd":[]}}"#, r#"{"a":[{"...":"x"}]}"#] {
        assert_eq!(issue(claims, &[]).unwrap_err(), SdJwtError::Reserved);
    }
}

#[test]
fn a_forged_credential_is_refused() {
    let name = encode(r#"["salt","name","Ada"]"#);
    let entry = encode(r#"["salt","Ada"]"#);
    let digests = |list: &[&str]| {
        let list: Vec<_> = list
            .iter()
            .map(|text| format!("\"{}\"", digest(text)))
            .collect();
        list.join(",")
    };
    let one = digests(&[&name]);
    // A payload, its disclosures and the refusal.
    let mut cases = vec![
        (
            format!(r#"{{"_sd":[{one},{one}]}}"#),
            vec![name.clone()],
            SdJwtError::RepeatedDigest,
        ),
        (
            format!(r#"{{"_sd":[{one}],"b":[{{"...":{one}}}]}}"#),
            vec![],
            SdJwtError::RepeatedDigest,
        ),
        (
            format!(r#"{{"_sd":[{one}],"name":"Eve"}}"#),
            vec![name.clone()],
            SdJwtError::Disclosure,
        ),
        (
            format!(r#"{{"_sd":[{one}]}}"#),
            vec![name.clone(), name.clone()],
            SdJwtError::UnknownDisclosure,
        ),
        (
            r#"{"_sd":[]}"#.into(),
            vec![name.clone()],
            SdJwtError::UnknownDisclosure,
        ),
        (r#"{"_sd":"x"}"#.into(), vec![], SdJwtError::Reserved),
        (r#"{"_sd":[1]}"#.into(), vec![], SdJwtError::Reserved),
        (
            r#"{"a":{"_sd_alg":"sha-256"}}"#.into(),
            vec![],
            SdJwtError::Reserved,
        ),
        (r#"{"...":"x"}"#.into(), vec![], SdJwtError::Reserved),
        (
            format!(r#"{{"b":[{{"...":{one},"c":1}}]}}"#),
            vec![],
            SdJwtError::Reserved,
        ),
        (r#"{"_sd_alg":"sha-512"}"#.into(), vec![], SdJwtError::Hash),
        (r#"{"a":1,"a":2}"#.into(), vec![], SdJwtError::Form),
        // A disclosure for the other kind of place.
        (
            format!(r#"{{"_sd":[{}]}}"#, digests(&[&entry])),
            vec![entry],
            SdJwtError::Disclosure,
        ),
        (
            format!(r#"{{"b":[{{"...":{one}}}]}}"#),
            vec![name],
            SdJwtError::Disclosure,
        ),
    ];
    for content in [
        r#"["salt","_sd",[]]"#,
        r#"["salt","...","x"]"#,
        r#"["salt",1,"x"]"#,
        r#"[1,"name","x"]"#,
        r#"["salt","name","x",1]"#,
        r#"{"salt":"name"}"#,
    ] {
        let text = encode(content);
        let payload = format!(r#"{{"_sd":[{}]}}"#, digests(&[&text]));
        cases.push((payload, vec![text], SdJwtError::Disclosure));
    }
    for (payload, disclosures, error) in cases {
        let text = credential(&payload, &disclosures);
        assert_eq!(verify(&text, &policy(ACCEPT)), Err(error), "{payload}");
    }
}

#[test]
fn a_verifier_applies_its_policy() {
    let with = |payload: &str| credential::<&str>(payload, &[]);
    let strict = Policy {
        required: &["iss", "exp"],
        ..policy(ACCEPT)
    };
    for (payload, error) in [
        (r#"{"iss":"i"}"#, SdJwtError::Required(1)),
        (r#"{"iss":"i","exp":1790000000}"#, SdJwtError::Expired),
        (
            r#"{"iss":"i","exp":"1"}"#,
            SdJwtError::Claim { name: "exp" },
        ),
        (
            r#"{"iss":"i","exp":1790000001,"nbf":1790000001}"#,
            SdJwtError::NotYetValid,
        ),
        (
            r#"{"iss":"i","exp":1790000001,"aud":"https://bank.test"}"#,
            SdJwtError::Mismatch { name: "aud" },
        ),
        (
            r#"{"iss":"i","exp":1790000001,"aud":["https://bank.test"]}"#,
            SdJwtError::Mismatch { name: "aud" },
        ),
    ] {
        assert_eq!(verify(&with(payload), &strict), Err(error), "{payload}");
    }
    let good = r#"{"iss":"i","exp":1790000001,"nbf":1790000000,"aud":"https://shop.test"}"#;
    assert_eq!(verify(&with(good), &strict), Ok(value(good)));
    let unsigned = Policy {
        issuer: &|_| false,
        ..strict
    };
    assert_eq!(
        verify(&with(good), &unsigned),
        Err(SdJwtError::IssuerSignature)
    );

    let any = Policy {
        algorithms: &["none", "None", "ES256"],
        ..policy(ACCEPT)
    };
    for (header, error) in [
        (r#"{"alg":"none","typ":"dc+sd-jwt"}"#, SdJwtError::Algorithm),
        (r#"{"alg":"None","typ":"dc+sd-jwt"}"#, SdJwtError::Algorithm),
        (
            r#"{"alg":"HS256","typ":"dc+sd-jwt"}"#,
            SdJwtError::Algorithm,
        ),
        (r#"{"typ":"dc+sd-jwt"}"#, SdJwtError::Algorithm),
        (r#"{"alg":"ES256","typ":"JWT"}"#, SdJwtError::Type),
        (r#"{"alg":"ES256"}"#, SdJwtError::Type),
        (
            r#"{"alg":"ES256","typ":"dc+sd-jwt","crit":["x"]}"#,
            SdJwtError::Critical,
        ),
    ] {
        let text = signed(header, "{}", "issuer") + "~";
        assert_eq!(verify(&text, &any), Err(error), "{header}");
    }
}

#[test]
fn a_key_binding_holds_for_one_presentation() {
    let hidden = encode(r#"["salt","name","Ada"]"#);
    let sd = digest(&hidden);
    let payload = format!(r#"{{"_sd":["{sd}"],"cnf":{{"kid":"holder"}}}}"#);
    let sent = credential(&payload, &[&hidden]);
    let hash = digest(&sent);
    let kind = r#"{"alg":"ES256","typ":"kb+jwt"}"#;
    let claims = |nonce: &str, audience: &str, made: u64, hash: &str| {
        format!(r#"{{"nonce":"{nonce}","aud":"{audience}","iat":{made},"sd_hash":"{hash}"}}"#)
    };
    let check = |text: &str| {
        let holder = |proof: &Jws<'_>, _: &Value| proof.signature() == b"holder";
        let binding = KeyBinding::Required {
            nonce: "n",
            max_age: 60,
            holder: &holder,
        };
        let text = SdJwt::parse(text).unwrap();
        text.verify(&policy(ACCEPT), SHOP, binding)
            .map(|seen| seen.is_bound())
    };
    let good = claims("n", SHOP, NOW - 60, &hash);
    assert_eq!(
        check(&(sent.clone() + &signed(kind, &good, "holder"))),
        Ok(true)
    );
    for (header, claims, signature, error) in [
        (kind, good.clone(), "issuer", SdJwtError::HolderSignature),
        (
            r#"{"alg":"ES256","typ":"dc+sd-jwt"}"#,
            good.clone(),
            "holder",
            SdJwtError::Type,
        ),
        (
            r#"{"alg":"none","typ":"kb+jwt"}"#,
            good.clone(),
            "holder",
            SdJwtError::Algorithm,
        ),
        (
            kind,
            claims("m", SHOP, NOW, &hash),
            "holder",
            SdJwtError::Mismatch { name: "nonce" },
        ),
        (
            kind,
            claims("n", "https://bank.test", NOW, &hash),
            "holder",
            SdJwtError::Mismatch { name: "aud" },
        ),
        (
            kind,
            claims("n", SHOP, NOW - 61, &hash),
            "holder",
            SdJwtError::Expired,
        ),
        (
            kind,
            claims("n", SHOP, NOW + 1, &hash),
            "holder",
            SdJwtError::NotYetValid,
        ),
        (
            kind,
            claims("n", SHOP, NOW, &sd),
            "holder",
            SdJwtError::Mismatch { name: "sd_hash" },
        ),
    ] {
        let text = sent.clone() + &signed(header, &claims, signature);
        assert_eq!(check(&text), Err(error), "{header} {claims}");
    }
    // Someone who removes a disclosure cannot keep the proof.
    let fewer = credential::<&str>(&payload, &[]) + &signed(kind, &good, "holder");
    assert_eq!(check(&fewer), Err(SdJwtError::Mismatch { name: "sd_hash" }));
    assert_eq!(check(&sent), Err(SdJwtError::NoKeyBinding));
    let unnamed = credential::<&str>("{}", &[]) + &signed(kind, &good, "holder");
    assert_eq!(check(&unnamed), Err(SdJwtError::Claim { name: "cnf" }));

    let bound = SdJwt::parse(&(sent + &signed(kind, &good, "holder"))).unwrap();
    assert_eq!(
        bound.accept(&policy(ACCEPT)).unwrap_err(),
        SdJwtError::KeyBinding
    );
}

#[test]
fn a_hostile_size_is_refused() {
    let long = "a".repeat(MAX_TEXT_BYTES) + "~";
    assert_eq!(SdJwt::parse(&long), Err(SdJwtError::Limit));
    let many = "a~".repeat(MAX_DISCLOSURES + 2);
    assert_eq!(SdJwt::parse(&many), Err(SdJwtError::Limit));
    assert!(SdJwt::parse(&"a~".repeat(MAX_DISCLOSURES + 1)).is_ok());

    // Each disclosure is shallow, and the claims are not.
    let mut disclosures = vec![encode(r#"["salt","a",1]"#)];
    for _ in 0..64 {
        let inner = digest(disclosures.last().unwrap());
        disclosures.push(encode(&format!(r#"["salt","a",{{"_sd":["{inner}"]}}]"#)));
    }
    for (count, expected) in [(64, None), (65, Some(SdJwtError::Limit))] {
        let outer = digest(&disclosures[count - 1]);
        let text = credential(&format!(r#"{{"_sd":["{outer}"]}}"#), &disclosures[..count]);
        assert_eq!(verify(&text, &policy(ACCEPT)).err(), expected, "{count}");
    }

    // The pointers to entries below a long name together exceed the longest text.
    let name = "n".repeat(MAX_TEXT_BYTES / 4);
    let entries: Vec<_> = (0..5)
        .map(|n| encode(&format!(r#"["salt",{n}]"#)))
        .collect();
    let list: Vec<_> = entries
        .iter()
        .map(|entry| format!(r#"{{"...":"{}"}}"#, digest(entry)))
        .collect();
    let text = credential(&format!(r#"{{"{name}":[{}]}}"#, list.join(",")), &entries);
    assert_eq!(verify(&text, &policy(ACCEPT)), Err(SdJwtError::Limit));
}

#[test]
fn no_debug_output_shows_a_claim() {
    let issued = issue(PERSON, &HIDEABLE).unwrap();
    let held = issued.clone().accept(&policy(ACCEPT)).unwrap();
    let sent = held.present(&["/name"]).unwrap();
    let challenge = Challenge {
        audience: SHOP,
        nonce: "n-secret",
        now: UnixTime::from_micros(0),
    };
    let seen = SdJwt::parse(sent.as_str()).unwrap();
    let seen = seen.verify(&policy(ACCEPT), SHOP, KeyBinding::NotRequired);
    let shown = format!(
        "{issued:?} {held:?} {sent:?} {challenge:?} {:?}",
        seen.unwrap()
    );
    let text = issued.to_text();
    let hidden = text.split('~').nth(1).unwrap();
    for secret in ["Ada", "Paris", "n-secret", hidden] {
        assert!(!shown.contains(secret));
    }
}

/// Read the metadata for a credential with these claims from these documents.
fn metadata(claims: &str, documents: &[(&str, &str)]) -> Result<TypeMetadata, TypeError> {
    let claims = value(claims);
    TypeMetadata::read(claims.as_object().unwrap(), |name| {
        let found = documents.iter().find(|(of, _)| *of == name)?;
        Some(found.1.as_bytes().to_vec())
    })
}

fn integrity(hash: &str, digest: &[u8]) -> String {
    let mut out = vec![0; thin_rust_base64::encoded_len(digest.len()).unwrap()];
    thin_rust_base64::encode_to_slice(digest, &mut out).unwrap();
    format!("{hash}-{}", String::from_utf8(out).unwrap())
}

#[test]
fn a_type_inherits_the_rules_of_the_type_that_it_extends() {
    let base = r#"{"vct":"base","display":[{"name":"Base"}],"claims":[
        {"path":["name"],"mandatory":true,"display":[{"label":"Name"},{"label":"Nom"}]},
        {"path":["langs",null],"sd":"always"},
        {"path":["langs",0]}]}"#;
    let child = format!(
        r#"{{"vct":"child","extends":"base","extends#integrity":"{}","claims":[
            {{"path":["name"],"sd":"always","display":[{{"label":"Naam"}}]}},
            {{"path":["age"]}}]}}"#,
        integrity("sha256", &Sha256::digest(base.as_bytes()))
    );
    let documents = [("child", child.as_str()), ("base", base)];
    let read = metadata(r#"{"vct":"child"}"#, &documents).unwrap();
    assert_eq!(read.chain(), ["child", "base"]);
    assert_eq!(read.display(), Some(&value(r#"[{"name":"Base"}]"#)));
    let claims: Vec<_> = read
        .claims()
        .iter()
        .map(|claim| (claim.path.as_slice(), claim.mandatory, claim.hiding))
        .collect();
    let name = |text: &str| PathStep::Name(text.into());
    assert_eq!(
        claims,
        [
            (&[name("name")][..], true, Hiding::Always),
            (&[name("langs"), PathStep::All], false, Hiding::Always),
            (&[name("langs"), PathStep::Index(0)], false, Hiding::Allowed),
            (&[name("age")], false, Hiding::Allowed),
        ]
    );
    assert_eq!(
        read.claims()[0].display,
        Some(value(r#"[{"label":"Naam"}]"#))
    );

    // What a child cannot take back.
    for (inherited, own) in [
        (r#""mandatory":true"#, r#""mandatory":false"#),
        (r#""sd":"always""#, r#""sd":"never""#),
        (r#""sd":"never""#, r#""sd":"allowed""#),
    ] {
        let base = format!(r#"{{"vct":"base","claims":[{{"path":["a"],{inherited}}}]}}"#);
        let child =
            format!(r#"{{"vct":"child","extends":"base","claims":[{{"path":["a"],{own}}}]}}"#);
        let documents = [("child", child.as_str()), ("base", base.as_str())];
        assert_eq!(
            metadata(r#"{"vct":"child"}"#, &documents),
            Err(TypeError::Weakened(0)),
            "{own}"
        );
    }
}

#[test]
fn metadata_that_does_not_belong_to_the_type_is_refused() {
    let plain = r#"{"vct":"a"}"#;
    let long = format!(r#"{{"vct":"a","x":"{}"}}"#, "x".repeat(MAX_METADATA_BYTES));
    for (document, error) in [
        (r#"{"vct":"b"}"#, TypeError::OtherType(0)),
        (r#"{"vct":"a","extends":"a"}"#, TypeError::Circular),
        (r#"{"vct":"a","extends":"b"}"#, TypeError::Unavailable(1)),
        (r#"{"vct":"a","extends":1}"#, TypeError::Document(0)),
        (r#"{"vct":"a","vct":"a"}"#, TypeError::Document(0)),
        (r#"["a"]"#, TypeError::Document(0)),
        (long.as_str(), TypeError::Document(0)),
    ] {
        assert_eq!(metadata(plain, &[("a", document)]), Err(error));
    }
    for claim in [
        "{}",
        r#"{"path":[]}"#,
        r#"{"path":[-1]}"#,
        r#"{"path":[1.5]}"#,
        r#"{"path":[["a"]]}"#,
        r#"{"path":["a"],"mandatory":"yes"}"#,
        r#"{"path":["a"],"sd":"maybe"}"#,
        r#"{"path":["a"],"sd":null}"#,
        "1",
    ] {
        let document = format!(r#"{{"vct":"a","claims":[{claim}]}}"#);
        assert_eq!(
            metadata(plain, &[("a", &document)]),
            Err(TypeError::Document(0)),
            "{claim}"
        );
    }
    // A chain without an end.
    let claims = value(r#"{"vct":"0"}"#);
    let mut next = 0;
    let endless = TypeMetadata::read(claims.as_object().unwrap(), |name| {
        next += 1;
        Some(format!(r#"{{"vct":"{name}","extends":"{next}"}}"#).into_bytes())
    });
    assert_eq!(endless, Err(TypeError::TooManyTypes));
    assert_eq!(next, MAX_TYPES);

    let types = |claims: &str| {
        let claims = value(claims);
        types_of(claims.as_object().unwrap()).map(|types| types.join(" "))
    };
    assert_eq!(
        types(r#"{"vct":"a","aka_vcts":["b","c"]}"#),
        Ok("a b c".into())
    );
    for wrong in ["[]", r#"["a"]"#, r#"["b",1]"#, r#""b""#] {
        assert_eq!(
            types(&format!(r#"{{"vct":"a","aka_vcts":{wrong}}}"#)),
            Err(TypeError::Claim("aka_vcts")),
            "{wrong}"
        );
    }
    assert_eq!(types(r#"{"vct":1}"#), Err(TypeError::NoType));
}

#[test]
fn the_strongest_digest_of_a_document_decides() {
    let document = r#"{"vct":"a"}"#;
    let bytes = document.as_bytes();
    let short = integrity("sha256", &Sha256::digest(bytes));
    let middle = integrity("sha384", &thin_rust_sha2::Sha384::digest(bytes));
    let strong = integrity("sha512", &thin_rust_sha2::Sha512::digest(bytes));
    let other = integrity("sha512", &thin_rust_sha2::Sha512::digest(b"other"));
    let check = |expected: &str| {
        let claims = format!(r#"{{"vct":"a","vct#integrity":"{expected}"}}"#);
        metadata(&claims, &[("a", document)]).map(|_| ())
    };
    for good in [
        short.clone(),
        middle.clone(),
        format!("{short}?option"),
        format!("{other} {strong}"),
        format!("md5-AAAA {short}"),
    ] {
        assert_eq!(check(&good), Ok(()), "{good}");
    }
    for bad in [
        String::new(),
        "md5-AAAA".into(),
        format!("{short} {other}"),
        format!("{middle} {other}"),
        short.replace("sha256", "sha384"),
    ] {
        assert_eq!(check(&bad), Err(TypeError::Integrity(0)), "{bad}");
    }
}

/// Check the credential with `claims`, first as its holder and then as a verifier who sees
/// `shown`, against one rule.
fn check(
    claims: &str,
    hideable: &[&str],
    shown: &[&str],
    rule: &str,
) -> [Result<(), TypeError>; 2] {
    let document = format!(r#"{{"vct":"t","claims":[{rule}]}}"#);
    let rules = metadata(r#"{"vct":"t"}"#, &[("t", &document)]).unwrap();
    let policy = policy(ACCEPT);
    let mut claims = value(claims).as_object().unwrap().clone();
    claims.push("vct", "t");
    let claims = json::write_compact(&Value::Object(claims));
    let held = issue(&claims, hideable).unwrap().accept(&policy).unwrap();
    let sent = held.present(shown).unwrap();
    let seen = SdJwt::parse(sent.as_str())
        .unwrap()
        .verify(&policy, SHOP, KeyBinding::NotRequired)
        .unwrap();
    [
        rules.check_credential(&held),
        rules.check_presentation(&seen),
    ]
}

#[test]
fn a_credential_keeps_the_rules_of_its_type() {
    let claims = r#"{"name":"Ada","open":{"a":1},"list":[{"x":1},{"x":2},{"y":3}],"none":[]}"#;
    let hideable = ["/name", "/list/0", "/list/2", "/list/1/x"];
    let missing = Err(TypeError::Missing(0));
    let hiding = Err(TypeError::Hideable(0));
    let path = Err(TypeError::Path(0));
    for (rule, holder, verifier) in [
        // The verifier cannot tell a hidden claim from an absent one.
        (r#"{"path":["name"],"mandatory":true}"#, Ok(()), Ok(())),
        (r#"{"path":["age"],"mandatory":true}"#, missing, Ok(())),
        (r#"{"path":["age"]}"#, Ok(()), Ok(())),
        // Left out or hidden, the issuer broke one of the two rules.
        (
            r#"{"path":["name"],"mandatory":true,"sd":"never"}"#,
            hiding,
            missing,
        ),
        (
            r#"{"path":["age","year"],"mandatory":true,"sd":"never"}"#,
            missing,
            Ok(()),
        ),
        // Nothing is hidden in this object, so both can tell.
        (
            r#"{"path":["open","b"],"mandatory":true}"#,
            missing,
            missing,
        ),
        // The places are those of the issuer.
        (r#"{"path":["list",2],"mandatory":true}"#, Ok(()), Ok(())),
        (r#"{"path":["list",3],"mandatory":true}"#, missing, missing),
        (
            r#"{"path":["list",2,"y"],"mandatory":true}"#,
            Ok(()),
            Ok(()),
        ),
        (
            r#"{"path":["list",null,"x"],"mandatory":true}"#,
            missing,
            Ok(()),
        ),
        (
            r#"{"path":["none",null,"x"],"mandatory":true}"#,
            Ok(()),
            Ok(()),
        ),
        (r#"{"path":["name"],"sd":"always"}"#, Ok(()), Ok(())),
        (r#"{"path":["name"],"sd":"never"}"#, hiding, Ok(())),
        (r#"{"path":["open"],"sd":"always"}"#, hiding, hiding),
        (r#"{"path":["open"],"sd":"never"}"#, Ok(()), Ok(())),
        (r#"{"path":["list",0],"sd":"never"}"#, hiding, hiding),
        (r#"{"path":["list",1],"sd":"never"}"#, Ok(()), Ok(())),
        (r#"{"path":["list",1],"sd":"always"}"#, hiding, hiding),
        (r#"{"path":["list",2],"sd":"always"}"#, Ok(()), Ok(())),
        (r#"{"path":["list",null],"sd":"never"}"#, hiding, hiding),
        // A part of a hidden element is not itself hidden.
        (r#"{"path":["list",0,"x"],"sd":"always"}"#, hiding, Ok(())),
        (r#"{"path":["open",0]}"#, path, path),
        (r#"{"path":["open",null]}"#, path, path),
        (r#"{"path":["list","x"]}"#, path, path),
    ] {
        assert_eq!(
            check(claims, &hideable, &[], rule),
            [holder, verifier],
            "{rule}"
        );
    }
    // The element at the place 1 keeps its place when the one before it is visible.
    let rule = r#"{"path":["list",1,"x"],"sd":"always","mandatory":true}"#;
    assert_eq!(
        check(claims, &hideable, &["/list/0", "/list/1/x"], rule),
        [Ok(()), Ok(())]
    );
}

#[test]
fn the_work_of_a_check_has_a_limit() {
    // Each rule searches the whole object for a member that is not there.
    let members: Vec<_> = (0..5_000).map(|n| format!(r#""{n}":0"#)).collect();
    let rules = vec![r#"{"path":["x"]}"#; 5_000].join(",");
    let claims = format!("{{{}}}", members.join(","));
    // Equal paths are one rule.
    assert_eq!(check(&claims, &[], &[], &rules), [Ok(()), Ok(())]);
    let rules: Vec<_> = (0..5_000)
        .map(|n| format!(r#"{{"path":["x{n}"]}}"#))
        .collect();
    let limit = Err(TypeError::Limit);
    assert_eq!(check(&claims, &[], &[], &rules.join(",")), [limit; 2]);
}

#[test]
fn metadata_checks_only_a_credential_of_its_type() {
    let document = r#"{"vct":"a"}"#;
    let rules = metadata(r#"{"vct":"a"}"#, &[("a", document)]).unwrap();
    let policy = policy(ACCEPT);
    let good = integrity("sha256", &Sha256::digest(document.as_bytes()));
    let bad = integrity("sha256", &Sha256::digest(b"other"));
    for (claims, expected) in [
        (r#"{"vct":"a"}"#.to_owned(), Ok(())),
        (format!(r#"{{"vct":"a","vct#integrity":"{good}"}}"#), Ok(())),
        (
            format!(r#"{{"vct":"a","vct#integrity":"{bad}"}}"#),
            Err(TypeError::Integrity(0)),
        ),
        (r#"{"vct":"b"}"#.to_owned(), Err(TypeError::OtherType(0))),
        // The first type decides which metadata counts.
        (
            r#"{"vct":"b","aka_vcts":["a"]}"#.to_owned(),
            Err(TypeError::OtherType(0)),
        ),
        ("{}".to_owned(), Err(TypeError::NoType)),
    ] {
        let issued = issue(&claims, &[]).unwrap();
        let seen = issued.verify(&policy, SHOP, KeyBinding::NotRequired);
        assert_eq!(
            rules.check_presentation(&seen.unwrap()),
            expected,
            "{claims}"
        );
        let held = issued.accept(&policy).unwrap();
        assert_eq!(rules.check_credential(&held), expected, "{claims}");
    }
}

#[test]
fn a_holder_signs_only_for_a_key_that_the_verifier_sees() {
    let hidden = encode(r#"["salt","cnf",{"kid":"holder"}]"#);
    let payload = format!(r#"{{"_sd":["{}"]}}"#, digest(&hidden));
    let issued = SdJwt::parse(&credential(&payload, &[&hidden])).unwrap();
    let held = issued.accept(&policy(ACCEPT)).unwrap();
    let challenge = Challenge {
        audience: SHOP,
        nonce: "n",
        now: policy(ACCEPT).now,
    };
    let bind = |shown: &[&str]| {
        let sent = held.present(shown).unwrap();
        sent.bind(&challenge, &Key("holder")).map(|_| ())
    };
    assert_eq!(bind(&[]), Err(SdJwtError::Claim { name: "cnf" }));
    assert_eq!(bind(&["/cnf"]), Ok(()));
}

/// A real key. The words of the other tests cannot show that the exact bytes are signed.
struct Ed25519(thin_rust_ed25519::SigningKey);

impl SigningKey for Ed25519 {
    fn algorithm(&self) -> &'static str {
        "Ed25519"
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
}

#[test]
fn real_signatures_of_an_issuer_and_a_holder_hold() {
    let issuer = Ed25519(thin_rust_ed25519::SigningKey::from_bytes(&[1; 32]));
    let holder = Ed25519(thin_rust_ed25519::SigningKey::from_bytes(&[2; 32]));
    let signs = |key: &Ed25519, signed: &Jws<'_>| {
        let signature =
            thin_rust_ed25519::Signature::from_bytes(signed.signature().try_into().unwrap());
        let public = key.0.verifying_key();
        public.verify_strict(signed.message(), &signature).is_ok()
    };
    let is_issuer = |signed: &Jws<'_>| signs(&issuer, signed);
    let policy = Policy {
        algorithms: &["Ed25519"],
        ..policy(&is_issuer)
    };
    let sealed = Issuance {
        kind: "dc+sd-jwt",
        header: Object::new(),
        claims: value(PERSON).as_object().unwrap().clone(),
        hideable: &["/name", "/home/town"],
    }
    .sign(&issuer, &Host(Cell::new(0)))
    .unwrap();
    let challenge = Challenge {
        audience: SHOP,
        nonce: "n",
        now: policy.now,
    };
    let held = sealed.accept(&policy).unwrap();
    let sent = held.present(&["/name"]).unwrap();
    let sent = sent.bind(&challenge, &holder).unwrap();
    let check = |text: &str, key: &Ed25519| {
        let is_holder = |proof: &Jws<'_>, _: &Value| signs(key, proof);
        let binding = KeyBinding::Required {
            nonce: "n",
            max_age: 60,
            holder: &is_holder,
        };
        let seen = SdJwt::parse(text)?.verify(&policy, SHOP, binding)?;
        Ok(seen.claims().contains_key("name"))
    };
    assert_eq!(check(&sent, &holder), Ok(true));
    assert_eq!(check(&sent, &issuer), Err(SdJwtError::HolderSignature));
    // Another payload under the same signature.
    let (_, after) = sent.split_once('.').unwrap();
    let (payload, _) = after.split_once('.').unwrap();
    let other = encode(&decode(payload).replace("issuer.test", "forger.test"));
    assert_eq!(
        check(&sent.replacen(payload, &other, 1), &holder),
        Err(SdJwtError::IssuerSignature)
    );
}
