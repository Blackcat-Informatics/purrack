<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-sdjwt

Credentials whose holder chooses what a verifier sees, by
[RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html) (SD-JWT), in the compact form.

An issuer signs digests in place of claims and gives the holder a disclosure for each. The
holder passes on the disclosures it chooses. A verifier computes their digests and finds them
under the signature of the issuer.

| Party | Call | Result |
| --- | --- | --- |
| Issuer | [`Issuance::sign`] | A credential with all its disclosures |
| Holder | [`SdJwt::accept`] | A checked [`Credential`], with a JSON Pointer to each claim that can stay hidden |
| Holder | [`Credential::present`] | A [`Presentation`] with the chosen claims, and the claims around them |
| Holder | [`Presentation::bind`] | The presentation with a proof of the holder's key, for one verifier and one nonce |
| Verifier | [`SdJwt::verify`] | The [`Verified`] claims, without a trace of what stayed hidden |
| Holder, verifier | [`TypeMetadata::read`] | The rules of the credential's type and of each type that it extends |
| Holder | [`TypeMetadata::check_credential`] | The issuer kept the rules of the type |
| Verifier | [`TypeMetadata::check_presentation`] | The same, as far as a verifier can tell |

## What the caller supplies

| Subject | Rule |
| --- | --- |
| Signatures | A [`SigningKey`] signs, and the checks in [`Policy`] and [`KeyBinding`] verify. The crate has them for ES256 alone: [`Es256SigningKey`] for a key in memory, [`Es256PublicKey::has_signed`] and [`es256_holder`]. The caller supplies any other algorithm, and the signer of a key in a secure device |
| The key of the issuer | The check in [`Policy`] also decides that the key belongs to that issuer. The crate finds no key and trusts none |
| Algorithms and types | [`Policy`] lists what is accepted. The algorithm `none` is always refused |
| Required claims | [`Policy::required`] lists the claims that decide whether the credential is valid. An issuer can hide such a claim, and a holder can then leave it out, so a verifier must name each one that it needs. That includes `exp`, `nbf` and `aud`: each is checked when it is there. It also includes `status` and `vct#integrity`, which nobody misses when a holder leaves them out |
| Key binding | The verifier states whether it needs the proof before it sees a presentation |
| Nonce | The verifier makes it, and accepts it once |
| Time and random bytes | The caller passes the time, and an [`Entropy`](purrack_exchange::Entropy) of the host gives the salts |

## Rules

- The hash is SHA-256. Another value of `_sd_alg` is refused.
- An issuer cannot hide `iss`, `exp`, `nbf`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` or
  `status`, or anything in them. It can hide entries of `aud`, and not `aud` itself.
- A repeated member name, a repeated digest, and a disclosure without a digest are errors.
- The digests and signatures are checked over the bytes that came. The crate never writes a
  credential again to check it.
- A time is a whole number of seconds. A fraction is refused.
- A text has at most [`MAX_TEXT_BYTES`] bytes and [`MAX_DISCLOSURES`] disclosures, and its
  claims nest at most 64 deep, with the disclosures in their places.
- No error and no `Debug` output repeats a salt, a nonce, a signature or a claim, except the
  types in [`TypeMetadata`].

The crate does not read the JSON serialization of RFC 9901, section 8, and it adds no decoy
digests. It accepts decoys from others. It does not check the status of a credential:
`purrack-status` reads it from the claim `status`.

## Types

The rules are those of [draft 28 of SD-JWT VC](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28).
[`types_of`] gives the types that the issuer states in `vct` and `aka_vcts`. A type does not
show that the issuer may issue it.

- The caller gives the document of each type from a store that it trusts for that type. The
  crate sends no request.
- `vct#integrity` and `extends#integrity` are checked over the bytes of the document, before
  it is read. A value without a SHA-256, SHA-384 or SHA-512 digest is refused.
- A chain has at most [`MAX_TYPES`] types, and a document at most [`MAX_METADATA_BYTES`] bytes.
- A type can add to the claim rules that it inherits. It can change neither `always` nor
  `never`, and it cannot make a mandatory claim optional.
- A claim that a verifier does not see is no fault of the issuer if anything is hidden beside
  it. The holder has every disclosure and checks without this exception. The exception also
  does not cover a mandatory claim that nobody may hide: the issuer left it out or let the
  holder hide it, and both break a rule.
- Metadata checks only a credential whose `vct` it was read for, and compares the
  `vct#integrity` of that credential too.
- The number in a path counts the elements as the issuer wrote them, with the hidden ones.
- The texts and pictures for display are given out as they are. The crate does not check them.

## Example

```rust
use purrack_exchange::{Entropy, Unavailable, UnixTime};
use purrack_sdjwt::{
    Challenge, Es256SigningKey, Issuance, Jws, KeyBinding, Policy, SdJwt, es256_holder,
};
use purrdf_lex::json::{Object, Value};

# struct Host(std::cell::Cell<u8>);
# impl Entropy for Host {
#     fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
#         self.0.set(self.0.get() + 1);
#         out.fill(self.0.get());
#         Ok(())
#     }
# }
# let host = Host(0.into());
# let now = UnixTime::from_micros(1_790_000_000_000_000);
// Each party draws its own 32 bytes at random. These stand in for them.
let issuer_key = Es256SigningKey::from_scalar(&[1; 32])?;
let holder_key = Es256SigningKey::from_scalar(&[2; 32])?;

let issued = Issuance {
    kind: "dc+sd-jwt",
    header: Object::new().with("kid", "key-1"),
    claims: Object::new()
        .with("iss", "https://issuer.example")
        .with("cnf", Object::new().with("jwk", holder_key.public_key().to_jwk()))
        .with("name", "Ada")
        .with("over_18", true),
    hideable: &["/name", "/over_18"],
}
.sign(&issuer_key, &host)?;

// The verifier knows this key as the one of the issuer.
let trusted = issuer_key.public_key();
let issuer = |signed: &Jws<'_>| trusted.has_signed(signed);
let policy = Policy {
    algorithms: &["ES256"],
    types: &["dc+sd-jwt"],
    required: &["iss"],
    now,
    leeway: 60,
    issuer: &issuer,
};
let credential = issued.accept(&policy)?;
let challenge = Challenge { audience: "https://shop.example", nonce: "n-1", now };
let sent = credential.present(&["/over_18"])?.bind(&challenge, &holder_key)?;

let binding = KeyBinding::Required { nonce: "n-1", max_age: 300, holder: &es256_holder };
let seen = SdJwt::parse(&sent)?.verify(&policy, "https://shop.example", binding)?;
assert_eq!(seen.claims().get("over_18"), Some(&Value::Bool(true)));
assert!(!seen.claims().contains_key("name"));
# Ok::<(), Box<dyn std::error::Error>>(())
```
