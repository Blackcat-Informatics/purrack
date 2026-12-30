<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-attestation

Electronic attestations of attributes (EAA) and person identification data (PID) of the
European Digital Identity Wallet, over the credentials of
[`purrack-sdjwt`](../purrack-sdjwt/README.md).

| Party | Call | Result |
| --- | --- | --- |
| Provider of PID | [`check_issued`] | The claims are complete and have their forms, so the provider can sign them |
| Wallet | [`check_issued`] | The same check on a credential that came with every disclosure |
| Verifier | [`Attestation::new`] | A verified credential as an attestation of one [`Kind`] |
| Verifier | [`Attestation::pid`] | A [`Pid`] with a typed view of the claims that the holder shows |

## Rules

- The [PID Rulebook 1.7](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/288d7b5d0cf6688a844bf596935fd2ae359fc9ba/rulebooks/pid/pid-rulebook.md)
  gives the names, forms and mandatory claims, in chapters 2 and 4.
- The type is [`PID_TYPE`] or a domestic type that begins with `urn:eudi:pid:`. The claims of
  a domestic type that the rulebook does not name are left to the caller.
- The caller states the kind. It follows from the trusted list that names the issuer's key.
  An attestation of another kind cannot use a type of PID, and PID cannot use another type.
- An [`Attestation`] comes from a verified credential alone. A value that a wallet computes,
  such as an age from a date of birth, cannot become a claim of the issuer.
- A verifier does not learn why a claim is absent. The mandatory claims are therefore checked
  at issue, and the forms on both sides.
- `exp` is mandatory at issue, because each PID has a technical validity period.
- A country is checked for its form of two capital letters. An `email` is checked for a name
  and a host around an `@`.
- The rulebook has no common claim for an age, so none is asked for.

The crate does not read trusted lists or certificates, and it does not decide which role can
sign a credential. It does not read the mdoc encoding of PID, or a mobile driving licence.
Type metadata is checked by
[`TypeMetadata`](purrack_sdjwt::TypeMetadata).
