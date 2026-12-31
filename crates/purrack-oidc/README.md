<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-oidc

The steps of a [Solid-OIDC](https://solidproject.org/TR/2022/oidc-20220328) login, the
`DPoP` proofs of its requests and the checks of the ID token that it gives. The crate
opens no connection. The caller sends each request. The private key is the caller's: it
implements [`ProofKey`], or passes a [`P256ProofKey`] that keeps the scalar it was given.

- [`client_id_document`] writes the Client ID Document of Solid-OIDC, section 5.1, from the
  [`ClientIdentity`] that the host supplies. The host serves it at its client identifier.
- [`Provider`] reads the metadata of a login provider.
- [`Login`] makes the URL for the browser, with a code challenge of
  [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), and reads the URL at which the
  browser comes back.
- [`Grant`] makes the token request for a code, for a refresh token or for an agent
  without a person. [`Tokens`] reads the answer.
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
| Client ID Document | The client identifier must be the address at which the document is served. That address and each address in the document is HTTPS. The scopes must have `openid` and `webid` |
| Provider | It must list the scope `webid` and name itself as the issuer that was asked, in the same spelling. If it lists its algorithms for proofs or challenges, `ES256` and `S256` must be among them |
| Return of the browser | The state is compared first, and an answer to another login has no effect. An issuer that [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) names must be the right one, and must be there if the provider says that it always is |
| Resource challenge | [`authorization_server`] reads `as_uri` from one line of `WWW-Authenticate`, whatever the scheme. It names the server that gives access tokens for the resource. The resource chooses it, so the caller does not log in there: only an issuer in the profile of the WebID gets a code or a secret |
| Grant | A grant keeps its issuer. A request to any other provider is refused, so a code, a refresh token or a secret goes only to the provider it belongs to |
| Agents | The grant `client_credentials` works only with a provider that lists it. Solid-OIDC does not define it |
| Tokens | Only a token of the type `DPoP` is accepted. A provider that needs its nonce gives [`FlowError::NonceNeeded`], and the caller sends the request once more |
| Algorithm | `ES256` alone. Some Solid servers offer other algorithms for a token and refuse them for a resource |
| Signature | [`P256ProofKey`] signs with ES256 in memory, by RFC 6979. A host with its key elsewhere implements [`ProofKey`] |
| URL | A proof names the URL as the caller wrote it, without query and fragment. Servers compare it as text, so it must be the URL that is sent. One with userinfo or without a path gives no proof |
| Repetition | The same clock, random bytes and target give the same proof if the key signs by RFC 6979 |
| Access token | A request with an access token carries its hash. The token itself is not in the proof |
| ID token | Only a token directly from the token endpoint over TLS may be read, since its signature is not checked. [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) permits this |
| Claims | `iss`, `azp`, `nonce` and the key in `cnf` must be the expected ones. `aud` must be an array with `solid`, the client and nothing else. `webid` must be a URL of HTTP. `iat` and `exp` must be present, and `exp` must lie ahead. No tolerance is added to the time |
| Community Solid Server | Version 7.3.1 gives an ID token that breaks two rules of Solid-OIDC, section 8.1: `aud` is the client alone, and `cnf` is absent. The caller accepts that form with [`TokenRules::CommunityServer`]. The other checks stay |
| Redirects | The token answer must come from the address that was asked. The issuer, the endpoints and the redirect URL are HTTPS, without an exception for a loopback address, so the crate sends no secret and no code in clear. A host must not follow a redirect of a token request, because it could send the body again to another address |
| Transport | [`is_https_url`] is the one rule for a request that carries a secret, a code or a token. The crate and `purrack-solid` call it for the issuer, the endpoints, the redirect URL, the client identifier, the token request and each origin of a session. Reads of resources are not under it |
| Errors | No error and no `Debug` text repeats a token, a secret, a code or a nonce. A refusal keeps the error code of the provider |

Not in this crate: the profile that lists an issuer and the transport of the requests. The
signature of a proof is made by the caller's [`ProofKey`], or by [`P256ProofKey`] for a key in memory.
