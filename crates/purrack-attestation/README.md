<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-attestation

Electronic attestations of attributes (EAA) and person identification data (PID) of the
European Digital Identity Wallet, over the credentials of
[`purrack-sdjwt`](../purrack-sdjwt/README.md).

| Party | Call | Result |
| --- | --- | --- |
| Issuer | [`check_issuance`] | The attestation is complete and has its form, so the issuer can sign it |
| Issuer | [`check_published_text`] | The attestation also has what the errata of the Commission withdraw |
| Wallet | [`check_credential`] | The same check on a credential that the wallet accepted |
| Verifier | [`Attestation::new`] | A verified credential as an attestation of one [`Kind`] |
| Verifier | [`Attestation::pid`] | A [`Pid`] with a typed view of the claims that the holder shows |

## Sources

| Source | What it decides |
| --- | --- |
| [Implementing Regulation (EU) 2024/2977](https://eur-lex.europa.eu/eli/reg_impl/2024/2977/2026-08-11), the Annex, consolidated on 11 August 2026 | The claims of PID, which of them are mandatory, and their form as SD-JWT VC |
| [Implementing Regulation (EU) 2024/2979](https://eur-lex.europa.eu/eli/reg_impl/2024/2979/2026-08-11), Annex II, consolidated on 11 August 2026 | The changes to the ETSI specification |
| [ETSI TS 119 472-1 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11947201/01.02.01_60/ts_11947201v010201p.pdf), clause 5 | What each kind of attestation has as SD-JWT VC |
| [PID Rulebook 1.7](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/288d7b5d0cf6688a844bf596935fd2ae359fc9ba/rulebooks/pid/pid-rulebook.md), chapters 2 and 4 | The claims `address.house_number`, `trust_anchor` and `attestation_legal_category` |
| [Errata of the Commission](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) to these texts, as published on 17 December 2026 | How its conformance tests read them. See [Errata](#errata) |

## Rules for every kind

- The caller states the kind. It follows from the trusted list that names the issuer's key. An
  attestation of another kind cannot use a type of PID, and PID cannot use another type.
- `category` has the name of the kind for a qualified and a public-sector attestation. The
  other kinds do not have it.
- `nbf` and `exp` are mandatory. `aud` is not allowed.
- `oneTime` and `shortLived` have the value null. `adm_nbf` and `adm_exp` come together.
- A qualified or public-sector attestation has either `status` or `shortLived`.
- `cnf` holds the public key of the holder as a JWK. An attestation without `cnf` is not bound
  to a key.
- The header of a qualified or public-sector attestation has `x5u` and `x5t#S256`. The crate
  does not read the certificate.
- An [`Attestation`] comes from a verified credential alone. A value that a wallet computes,
  such as an age from a date of birth, cannot become a claim of the issuer.
- A verifier does not learn why a claim is absent. So `category`, `status` and the claims about
  the person are asked for at issue and in the wallet, and the forms everywhere. The technical
  claims are asked for everywhere, since an issuer cannot hide them.

## Rules for PID

- The type is [`PID_TYPE`] or a domestic type that begins with `urn:eudi:pid:`. The claims of
  a domestic type that the sources do not name are left to the caller.
- The holder can hide each claim about the person by itself, and each part of `address`.
- `cnf` is mandatory.
- A domestic type has [`PID_TYPE`] in `aka_vcts`. This and the absence of `adm_nbf` and `adm_exp`
  are checked at issue and in the wallet.
- [`check_picture`] is a check of its own, since the law makes `picture` mandatory from a later
  day than the other claims.
- A country is checked for its form of two capital letters. An `email` is checked for a name
  and a host around an `@`.
- No source has a common claim for an age, so none is asked for.

## Errata

The errata are advice without legal effect, and the published texts stay in force. The crate
refuses nothing that the errata allow, unless the caller asks for it.

| Subject | Published text | Errata | This crate |
| --- | --- | --- | --- |
| `vct#integrity` | Mandatory | Optional | [`check_published_text`] asks for it |
| `x5u` and `x5t#S256` of PID | Mandatory | Not to be implemented | [`check_published_text`] asks for them |
| `adm_nbf` and `adm_exp` | Optional, and only together | Void, and not used in PID | A provider of PID cannot write them. Other issuers write both or none. A verifier reads either |
| `aka_vcts` of a domestic type | Not named | Mandatory | An issuer must write it. A verifier does not ask for it |
| `cnf` | A key or a certificate | A key as `jwk` | A `jwk` is mandatory in it |
| Empty `picture` | No form given | An empty text | An empty text |

## Limits

The crate does not read trusted lists or certificates, so it does not decide which role can
sign, and it does not check the rules that depend on the content of a certificate: where the
name, country and registration number of the issuer stand. It does not compare `x5t#S256` with
a certificate. It does not read the mdoc encoding of PID, or a mobile driving licence. Type
metadata is checked by [`TypeMetadata`](purrack_sdjwt::TypeMetadata).
