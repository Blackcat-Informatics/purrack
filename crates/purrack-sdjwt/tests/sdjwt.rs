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
    Challenge, Issuance, Jws, KeyBinding, MAX_DISCLOSURES, MAX_TEXT_BYTES, Policy, SdJwt,
    SdJwtError, SignError, SigningKey,
};
use purrdf_lex::json::{Object, Value};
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
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}
