<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Provenance

This record names the origin and terms of material that was not written for
purrack. [Licensing](LICENSING.md) states the terms of everything else.

| Material | Origin and terms |
| --- | --- |
| `LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE-MULAN`, `LICENSES/CC-BY-4.0.txt` | Unchanged from the [PurRDF repository](https://github.com/Blackcat-Informatics/purrdf/tree/438a0bf07b62b082e4623c0e851272e95d39afa8). Each text states its own terms. |
| `LICENSING.md` | Adapted from the same PurRDF revision, © 2026 Blackcat Informatics® Inc., [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). |
| Code of conduct, citation record, issue forms, pull request template and the outline of the contribution guide and security policy | Adapted from the [thin-rust repository](https://github.com/Blackcat-Informatics/thin-rust/tree/f9a5c9085a1e4861a63217dc4554f2663595abfd), © 2026 Blackcat Informatics® Inc., [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The public key in `SECURITY.md` is unchanged. |
| `.githooks/pre-commit` and the outline of `.github/workflows/checks.yml` | From the same thin-rust revision, © 2026 Blackcat Informatics® Inc., under the [code terms](LICENSING.md#code). |
| `crates/purrack-archive/tests/vectors/` | Unchanged from the [GTS repository](https://github.com/Blackcat-Informatics/gmeow-gts/tree/5bcd04b02d8692021cf5b858d3981a6543700723/vectors/v2/PF-container): four files of the container profile, © 2026 Blackcat Informatics® Inc., under the [code terms](LICENSING.md#code). |
| `crates/purrack-atproto/tests/interop/` | Unchanged from the [AT Protocol interoperability tests](https://github.com/bluesky-social/atproto-interop-tests/tree/056e5741bb330757205d6b16db5266fffcae937b): the folders `data-model`, `lexicon` and `syntax` and the file `LICENSE-CC0`. The files are dedicated to the public domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). |
| `crates/purrack-identity/tests/interop/` | Unchanged from the same revision of those tests: the file `crypto/signature-fixtures.json` and the file `LICENSE-CC0`, under the same terms. |
| `crates/purrack-repo/tests/fixture/reference.json` | The output of version 0.13.0 of [`@atproto/repo`](https://www.npmjs.com/package/@atproto/repo/v/0.13.0) for the synthetic records of `tools/reference_repository.mjs`. It holds no code of that package, and is under the [code terms](LICENSING.md#code). |
| `crates/purrack-repo/tests/interop/` | Unchanged from the same revision of those tests: the files `firehose/commit-proof-fixtures.json`, `mst/key_heights.json` and `LICENSE-CC0`, under the same terms. |
| `crates/purrack-attestation/tests/certificate.rs`, the constant `D` | The private key of appendix A.3 of [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), under the [IETF Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/). The certificates in that file are made for this repository, all but one with that key. |
| `crates/purrack-solid/tests/login.rs`, the constant `D`, and `crates/purrack-testkit/tests/replay.rs`, the constants `X` and `D` and the text in `y_bytes` | The private key and public point of appendix A.3 of [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), copied as expected output, under the [IETF Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/). The files `login-agent.json`, `login-code.json`, `login-nonce.json` and `login-redirect.json` in `tests/pod/` of the first crate hold proofs made with that key. |
| `crates/purrack-oidc/tests/oidc.rs`, the constants `TOKEN_REQUEST`, `RESOURCE_REQUEST` and `THUMBPRINT`, and the access token, nonce and public key beside them | The examples of [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449), figures 2, 4, 9, 13, 14 and 20, without line wrapping, copied as expected output. The [IETF Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/) state the terms of RFC text. |
| `crates/purrack-oidc/tests/p256.rs`, the constants `D`, `X` and `Y`, and the signing input and signature of the test of a published signature | The private key, public point, signing input and signature of appendix A.3 of [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), copied as expected output, under the [IETF Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/). |
| `crates/purrack-oidc/tests/flow.rs`, the verifier and the challenge, and `crates/purrack-atoauth/tests/profile.rs`, the constants `VERIFIER` and `CHALLENGE` | The example of [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), appendix B, copied as expected output, under the same provisions. |
| `crates/purrack-solid/tests/pod/notify-community-server.json` and `notify-community-server-create.json` | The answers and socket messages of version 7.3.1 of [`@solid/community-server`](https://www.npmjs.com/package/@solid/community-server/v/7.3.1), recorded for synthetic resources with the default configuration, an in-memory store and the base URL `https://pod.test/`. No answer is changed. They hold no code of that package, and are under the [code terms](LICENSING.md#code). |
| `crates/purrack-solid/tests/pod/write-community-server.json`, `access-write-community-server-wac.json` and `access-write-community-server-acp.json` | The answers of the same version of that package to the requests of `crates/purrack-solid/tests/community_server.rs`, recorded with an in-memory store and the base URL `https://pod.test/`. The first two are from the default configuration, and the third from that configuration with its access control changed to ACP. The names of the header fields are in lower case, and nothing else is changed. They hold no code of that package, and are under the [code terms](LICENSING.md#code). |
| `crates/purrack-sdjwt/tests/rfc9901.rs`, the constants `ISSUED`, `PRESENTED`, `CLAIMS`, `ADDRESS` and `ISSUER_KEY` | Portions of sections 5 and 6.3 and of appendix A.5 of [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html), unmodified except for line breaks. Copyright (c) 2025 IETF Trust and the persons identified as the document authors. All rights reserved. Used under section 3.c.iii of the [Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/), which grant no right to modify them. |
| `crates/purrack-status/tests/rfc10100.rs`, the constants `CREDENTIAL`, `TOKEN`, `LIST_1`, `LIST_2`, `LIST_4`, `SET_1`, `SET_2` and `SET_4` | Portions of sections 6.2 and 8.2 and appendices C.1 to C.3 of [RFC 10100](https://www.rfc-editor.org/rfc/rfc10100.html). The texts are unmodified except for line breaks, and the indexes and values are written as pairs of numbers. Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved. Used under section 3.c.iii of the [Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/), which grant no right to modify them. |
| `crates/purrack-write/tests/write.rs`, the constant `EXAMPLE` | The example patch of Solid Protocol §5.3.1, Draft Community Group Report of 12 May 2024, copied as the expected output. The text was read from the published page through a reader, not from a repository. This repository does not state the terms of that document. |
| `Cargo.toml`, `rust-toolchain.toml` and `clippy.toml` at the root | The lints and layout are from the thin-rust revision above, under the [code terms](LICENSING.md#code). |

For other material, record the source, the exact revision, the paths, the terms
and any change made to it.

## Brand artwork

The [logo and sharing cards](docs/BRAND.md) use the cat, bite and glow of the
[PurRDF logo](https://github.com/Blackcat-Informatics/purrdf/blob/9c53340b1b5d73b4fd1ec73f396644ca0233620a/docs/purrdf-logo.svg),
unchanged, and the layout of the
[thin-rust sharing cards](https://github.com/Blackcat-Informatics/thin-rust/blob/c5efb38ff9656943caa929aa644b774b407113ac/docs/BRAND.md#sharing-cards).
The server rack is original to purrack. The SVG files and the rendered PNG files
are © 2026 Blackcat Informatics® Inc., under the [code terms](LICENSING.md#code).
