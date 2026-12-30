<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-oidc

Two parts of a [Solid-OIDC](https://solidproject.org/TR/2022/oidc-20220328) client:
the `DPoP` proofs that it sends and the checks of the ID token that it gets. The crate
opens no connection and holds no key.

- [`proof`] makes the value of the field `DPoP` for one request, by
  [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449). The host supplies the clock and
  the random bytes, and the caller supplies the key as a [`ProofKey`].
- [`PublicKey::thumbprint`] gives the thumbprint of
  [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638), to which a server binds a token.
- [`read_id_token`] checks the claims of an ID token. The result gives only the WebID until
  [`UnconfirmedToken::confirm`] finds the issuer in the profile of that WebID.

## Contract

| Subject | Rule |
| --- | --- |
| Algorithm | `ES256` alone. Some Solid servers offer other algorithms for a token and refuse them for a resource |
| Signature | The crate contains no signing code. A [`ProofKey`] signs |
| URL | A proof names the URL as the caller wrote it, without query and fragment. Servers compare it as text, so it must be the URL that is sent |
| Repetition | The same clock, random bytes and target give the same proof if the key signs by RFC 6979 |
| Access token | A request with an access token carries its hash. The token itself is not in the proof |
| ID token | Only a token directly from the token endpoint over TLS may be read, since its signature is not checked. [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) permits this |
| Claims | `iss`, `azp`, `nonce` and the key in `cnf` must be the expected ones. `aud` must be an array with `solid` and the client. `webid`, `iat` and `exp` must be present, and `exp` must lie ahead. No tolerance is added to the time |
| Errors | An error repeats no part of a token, a URL or a nonce |

Not in this crate: the discovery of an issuer, the authorization code flow, the refresh of
a token and the signing of a proof.
