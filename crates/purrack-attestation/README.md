<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack-attestation

Electronic attestations of attributes (EAA) and person identification data (PID) of the
European Digital Identity Wallet, over the credentials of
[`purrack-sdjwt`](../purrack-sdjwt/README.md).

| Party | Call | Result |
| --- | --- | --- |
| Issuer | [`check_issuance`] | The attestation keeps the rules below. [Limits](#limits) names what the issuer checks itself |
| Issuer | [`check_published_text`] | The attestation also keeps the rules that the Commission advises against |
| Wallet | [`check_credential`] | The same check on a credential that the wallet accepted |
| Everyone | [`IssuerCertificate::read`] | The certificate that the signed header names, with its key |
| Everyone | [`IssuerCertificate::check_role`] | The certificate states the role that the kind of attestation needs |
| Issuer, wallet | [`IssuerCertificate::check_issuer`] | The certificate or the claims state the name and the country of the issuer |
| Verifier | [`Attestation::new`] | A verified credential as an attestation of one [`Kind`] |
| Verifier | [`Attestation::pid`] | A [`Pid`] with a typed view of the claims that the holder shows |
| Verifier | [`TrustedList::read`] | A signed list of providers of one [`ListProfile`], with its signature and scheme checked |
| Verifier | [`TrustedList::provider`] | The provider whose service lists a certificate |
| Wallet, verifier | [`TrustedList::issuer_of`] | The provider whose listed authority signed a certificate, such as the access certificate of a wallet relying party |
| Wallet | [`PresentationRequest::read`] | The signed request of a wallet relying party, with its signature, audience and times checked |
| Wallet | [`PresentationRequest::registration_certificate`] | The compact registration certificate in the `verifier_info` of the request, decoded and not checked |
| Wallet | [`PresentationRequest::registrar_dataset`] | The registrar-provided data in the `verifier_info` of the request, with its required members checked |
| Wallet | [`RegistrationCertificate::read`] | The signed registration of a wallet relying party, with its signature, times and form checked |
| Wallet | [`RegistrationCertificate::check_requester`] | The access certificate is that of the registered party, or of its intermediary |
| Wallet | [`RegistrationCertificate::excess`] | What a request asks for beyond the registration |
| Verifier | [`TrustedList::may_state_status`] | Whether a certificate states the status of what another one signed |

## Sources

| Source | What it decides |
| --- | --- |
| [Implementing Regulation (EU) 2024/2977](https://eur-lex.europa.eu/eli/reg_impl/2024/2977/2026-08-11), the Annex, consolidated on 11 August 2026 | The claims of PID, which of them are mandatory, and their form as SD-JWT VC |
| [Implementing Regulation (EU) 2024/2979](https://eur-lex.europa.eu/eli/reg_impl/2024/2979/2026-08-11), Annex II, consolidated on 11 August 2026 | The changes to the ETSI specification |
| [ETSI TS 119 472-1 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11947201/01.02.01_60/ts_11947201v010201p.pdf), clause 5 | What each kind of attestation has as SD-JWT VC, with the meaning from clause 4 |
| [ETSI TS 119 412-6 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11941206/01.02.01_60/ts_11941206v010201p.pdf), with [EN 319 412-2 V2.5.1](https://www.etsi.org/deliver/etsi_en/319400_319499/31941202/02.05.01_60/en_31941202v020501p.pdf) and [EN 319 412-3 V1.4.1](https://www.etsi.org/deliver/etsi_en/319400_319499/31941203/01.04.01_60/en_31941203v010401p.pdf) | The key usage and the subject of the certificate of an issuer |
| [ETSI EN 319 412-5 V2.6.1](https://www.etsi.org/deliver/etsi_en/319400_319499/31941205/02.06.01_60/en_31941205v020601p.pdf), clause 4.2, with clauses 4.5 and 8.3 of TS 119 412-6 | The statements of a certificate about the role of its subject |
| [ETSI EN 319 412-1 V1.6.1](https://www.etsi.org/deliver/etsi_en/319400_319499/31941201/01.06.01_60/en_31941201v010601p.pdf), clause 5.1.4 | The structure of `iss_reg_id` |
| [PID Rulebook 1.7](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/288d7b5d0cf6688a844bf596935fd2ae359fc9ba/rulebooks/pid/pid-rulebook.md), chapters 2 and 4 | The claims `address.house_number`, `trust_anchor` and `attestation_legal_category` |
| [ETSI TS 119 602 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/01.01.01_60/ts_119602v010101p.pdf), clause 6 and annexes D to F, H and I | The lists of the providers of PID, of wallets, of wallet relying party access certificates and of public-sector attestations, the list of registrars, and their profiles |
| [ETSI TS 119 182-1 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.02.01_60/ts_11918201v010201p.pdf), clauses 5 and 6.3 | The header of the signature of that list and of a registration certificate |
| [ETSI TS 119 475 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119400_119499/119475/01.02.01_60/ts_119475v010201p.pdf), clauses 5.1, 5.2 and 6.2.6 and annex A | The registration certificate of a wallet relying party |
| [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), sections 5 to 7 and annexes A and B | The signed request, its credential queries and the paths of claims |
| [ETSI TS 119 472-2 V1.3.1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11947202/01.03.01_60/ts_11947202v010301p.pdf), clause 6.3.2.2 | The registration certificate in the `verifier_info` of a request, with the format `registration_cert` and its base64url data |
| [ARF 3.0.0, Annex 2](https://eudi.dev/3.0.0/annexes/annex-2/annex-2.02-high-level-requirements-by-topic/#VCR_01b), `VCR_01b` | The longest validity without a status list |
| [Errata of the Commission](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) to these texts, as published on 17 December 2026 | How its conformance tests read them. See [Errata](#errata) |

## Rules for every kind

- The caller states the kind. It follows from the trusted list that names the issuer's key. An
  attestation of another kind cannot use a type of PID, and PID cannot use another type.
- The header parameter `typ` is `dc+sd-jwt`.
- `category` has the name of the kind for a qualified and a public-sector attestation. A
  non-qualified one does not have it. The law does not apply it to PID.
- `nbf` and `exp` are mandatory. `aud` is not allowed.
- `oneTime` and `shortLived` have the value null. No attestation has both `status` and
  `shortLived`. A qualified or public-sector one has one of them.
- PID and a qualified or public-sector attestation without `status_list` are valid for at most 24
  hours, from `nbf` to `exp`, by `VCR_01b` of ARF 3.0.0. [`check_issuance`] and [`check_credential`]
  ask for this. [`Attestation::new`] does not, since the rule binds the issuer.
- The holder cannot hide a claim of [`NEVER_HIDEABLE`](purrack_sdjwt::NEVER_HIDEABLE). The rule
  that the holder cannot hide `oneTime` or `shortLived` is the crate's own, since each states the
  issuer's choice of use.
- `cnf` holds the public key of the holder as a JWK, with no private or shared key. An
  attestation without `cnf` is not bound to a key.
- The header of a qualified or public-sector attestation has `x5u` and `x5t#S256`.
- An [`Attestation`] comes from a verified credential alone. A value that a wallet computes,
  such as an age from a date of birth, cannot become a claim of the issuer.
- A verifier does not learn why a claim is absent. So `category`, the
  subject and the claims about the person are asked for at issue and in the wallet, and the
  forms everywhere. `nbf`, `exp`, `cnf` of PID and the choice of `status` or `shortLived` are
  asked for everywhere, since no issuer may let the holder hide them.

## Rules for attestations other than PID

- `sub` is the identifier of the subject and `also_known_as` a pseudonym. No attestation has
  both. A qualified or public-sector one has one of them.
- `subAttrs` holds the attributes of another entity. Only a non-qualified attestation has it.
- `issuing_authority`, `issuing_country` and `iss_reg_id` are texts. A qualified or
  public-sector attestation with its certificate in `x5c` has none of them, since the
  certificate states them.
- The `iss_reg_id` of a qualified or public-sector attestation has the structure of a scheme, a
  country, a hyphen and a number, such as `VATBE-0876866142`. The scheme `PSD`, of payment
  service providers, is refused as [`AttestationError::Unsupported`].

## The certificate of the issuer

[`IssuerCertificate::read`] takes the DER bytes of the certificate. The caller takes them from
`x5u`, where the resource is PEM text, or from the first entry of `x5c`, which is base64 of DER,
and decodes them first. The signed header must name the certificate, by the digest `x5t#S256` or
by the first entry of `x5c`, and each of the two that is there must agree. The crate fetches
nothing.

- [`IssuerCertificate::key`] gives the key for ES256. A caller that checks the signature of the
  credential with it knows that the certificate is that of the signer.
- [`IssuerCertificate::check_key_usage`] applies table 1 of ETSI EN 319 412-2. A qualified or
  public-sector attestation needs type A, B or F, and PID needs A, B, C or F. A non-qualified
  attestation needs any type that signs, which is all but E.
- [`IssuerCertificate::check_role`] reads the statements in the certificate about its role. The
  certificate for PID has the type `id-etsi-qct-pid`. That for a qualified or public-sector
  attestation is a qualified certificate under the law of the Union, for a signature or a seal.
  That for a public-sector attestation also states the authentic source, the law that makes the
  body responsible for it, and the country of that law. [`IssuerCertificate::public_body`] gives
  the three, and [`IssuerCertificate::name`] the name of the body. A non-qualified attestation
  needs no role.
- [`IssuerCertificate::is_valid_at`] compares the period of the certificate with a time.
- The certificate must have the form that `thin-rust-x509` reads. That is version 3 in DER, with
  a key and a signature of ECDSA.

## Rules for PID

- The type is [`PID_TYPE`] or a domestic type that begins with `urn:eudi:pid:`. The claims of
  a domestic type that the sources do not name are left to the caller.
- With the common type alone, the provider cannot write a claim that the sources do not name.
  A verifier passes over such a claim.
- The holder can hide each claim about the person by itself, and each part of `address`. The
  law does not name `address.house_number`. The crate adds this rule for it, because it is a
  part of the address.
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
| `adm_nbf` and `adm_exp` | Optional, and only together | Void, and not used in PID | A provider of PID cannot write them. For the others, [`check_published_text`] asks for both or none |
| `aka_vcts` of a domestic type | Not named | Mandatory | An issuer must write it. A verifier does not ask for it |
| `cnf` | A key or a certificate | A key as `jwk` | A `jwk` is mandatory in it |
| Empty `picture` | No form given | An empty text | An empty text |

The Rulebook and the law differ in the same way. The Rulebook gives the common type of PID the
claims `trust_anchor`, `attestation_legal_category` and `address.house_number`. The law asks for a
domestic type for each claim that it does not name. [`check_published_text`] refuses the three in
the common type, and nothing else does.

## The lists of TS 119 602

`ListProfile` says which profile a list follows: `Pid` by annex D, `Wallet` by annex E, `WrpAc` by
annex F, `Registrar` by annex I. Each fixes the list type, the status approach, the scheme rules and
the service types, so a list of one profile is refused under another. The first three have a service
type for issuance and one for revocation. The list of registrars has one, `ServiceType::Register`,
for the certificate that verifies the register data. The crate does not read that data.

`PubEaa`, by annex H, is the profile whose services state a status. Its list keeps a history and has
no pointer to itself. A certificate of a `notified` service counts from the starting time of that
status on, or at once if the list states none. A `withdrawn` service gives nothing. History entries
are not read, and a service that names its key without a certificate lists nothing. It has a service type for issuance and one for revocation.

[`TrustedList::read`] takes the compact `JAdES` baseline B signature of the list, the profile that
it must follow, the DER bytes of the certificate that the caller trusts to sign it, the present time
and the highest sequence number that the caller accepted before. It accepts the list only with these
checks, and each refusal is a [`TrustedListError`] of its own:

- The signature is ES256. Its header has `iat` and names the trusted certificate, and it has
  none of the header parameters that the crate refuses.
- The certificate is valid. Its country is `EU` and its organisation is a name of the scheme
  operator.
- The scheme has the values of the profile. `NextUpdate` is ahead, and at most six calendar
  months after the date of issue. A date of issue in the future is not refused.
- The scheme has no `SchemeExtensions`. The crate reads none and cannot tell a critical one,
  which a reader must not pass over.
- The sequence number is not below the one that the caller gives. The caller keeps
  [`TrustedList::sequence_number`] for the next read.
- Each service has a service type of the profile, and states a status only where the profile uses one.

[`TrustedList::provider`] compares the bytes of a certificate with the listed ones. The crate reads
no history, so the list answers for the present only, and nothing once `NextUpdate` passes. A
service without a type is refused, and so is a closed list, which has no next update. The crate
fetches nothing.

[`TrustedList::issuer_of`] finds a listed authority from a certificate that it signed directly. The
list of annex F names the authorities that sign access certificates, so an access certificate itself
is not in it. The authority must have the CA flag and the key usage `keyCertSign`, both certificates
must be valid, and the signature must be ECDSA on P-256 with SHA-256. The issuer name must have the
same bytes as the subject name of the authority. An answer says who issued the certificate. It does
not say that the certificate is not revoked, that it is an access certificate, or that its holder
made a request. The list can carry information that tells access certificates from others, and the
crate does not read it. A certificate with an RSA key or signature is refused as unreadable.

## The request of a relying party and its registration

A wallet relying party has two certificates. The access certificate authenticates it. The
registration certificate states what it is registered to ask for. [`RegistrationCertificate::read`]
takes the second one as a JSON Web Token, with the certificate of its provider that the caller
trusts. A request carries it in `verifier_info`, and [`PresentationRequest::registration_certificate`]
returns it in that form. The wallet does these steps:

1. Read the request, with [`PresentationRequest::read`]. It checks that the key of the access
   certificate signed it, and that it is for this wallet and this exchange. [`RequestChannel`] says
   how the request came, since a link and the Digital Credentials API have different checks.
2. Find the authority that issued the access certificate, with [`TrustedList::issuer_of`].
3. Link the two certificates, with [`RegistrationCertificate::check_requester`]. The identifier of
   the organisation decides, and a different name does not matter. If the registration names an
   intermediary, the access certificate is that of the intermediary.
4. Compare the request, with [`RegistrationCertificate::excess`]. The answer names each credential
   query and each claim that is not registered. The crate does not decide what the wallet does then.
5. Read the status list that `status` names, with [`purrack-status`](../purrack-status/README.md).

A registered credential without `claim` declares no claim, so each claim that a request names there
is too much. A query that accepts several types needs the claim registered for each of them. A query
in which a name stands twice is refused, since another reader could take the other value.

Clause 5.2.4 names the intermediary in two ways, `intermediary.sub` and `act.sub`. The crate reads
the first. It refuses a certificate whose `act` names another party or stands alone, so that it never
takes a request through an intermediary for a direct one.

## Revocation

- **A credential.** Its claim `status` can name a status list, which
  [`purrack-status`](../purrack-status/README.md) reads. In the check `Trust::issuer` of that
  crate, accept the signer of the list only if [`TrustedList::may_state_status`] holds for the
  certificate of the issuer of the credential and that of the signer, the certificate of the
  signer is valid, and its key signed the list.
  - Check the first two again at each use of a status list that is kept, with the newest trusted
    list. `purrack-status` asks for the signer only when it reads the list.
  - The name that links a status list to a credential, `Trust::credential_issuer`, is one that no
    two issuers share, such as the SHA-256 digest of the certificate of the issuer. The name that
    [`TrustedList::provider`] gives is not unique.
  - A credential can have no claim `status`, or another mechanism in it. Neither says that the
    credential is valid. The caller decides if it accepts such a credential.
- **A certificate.** A listed provider that is no longer one, or a certificate that it gave up, is
  removed from the list, or under annex H has its service withdrawn. A list that is kept still has
  it until `NextUpdate`, which can be six months, so fetch the list more often. Read the newer list
  with the sequence number that was accepted before, so that an older one is not accepted again.

Neither a CRL nor OCSP is checked, for the certificate that signs the list or for a listed one,
because `thin-rust-x509` 0.1.0 does not decode distribution points.

## Limits

The crate reads the lists of annexes D, E, F, H and I of TS 119 602. It reads no list of annex G
(wallet relying party registration), so the caller decides which provider of registration
certificates to trust. A certificate that [`IssuerCertificate::read`] reads is not yet
one to trust, and the crate leaves these rules to the caller:

- A certificate has a path to a trusted list, its signature holds, and nobody revoked it.
  [`TrustedList::provider`] matches a listed certificate only, not one that it issued.
  [`TrustedList::issuer_of`] follows one step and no longer path, and checks no certificate policy
  and no signed certificate timestamp. The signature on the credential is a qualified one where the
  kind needs that.
- A role that a certificate states is the claim of whoever issued it, so
  [`IssuerCertificate::check_role`] does not replace the trusted list. It does not ask if the key
  is in a qualified device, which the statement `QcSSCD` claims.
- A registration number is mandatory for a legal person that has one. The crate cannot tell such
  an issuer from another, so [`IssuerCertificate::registration`] gives the number and no check
  asks for it.
- The scheme `PSD` needs the extended structure of ETSI TS 119 495, which the crate does not
  check. So it refuses a qualified or public-sector attestation with such an `iss_reg_id`, also
  a valid one. [`IssuerCertificate::registration`] gives the number of a certificate unchecked.
- A certificate whose key usage also has `cRLSign` is refused for every kind.
- The key of a certificate on P-384 or P-521 is not given, since only ES256 is checked here. A
  list that is signed with such a key is refused.
- The header of a list names its signer by `x5t#S256` or `x5c`. `x5t#o` and `sigX5ts` are not
  read, and no path is built from the certificates of `x5c`.
- A list is checked for what [its section](#the-lists-of-ts-119-602) names, not against the JSON schema of ETSI.
- `ServiceInformationExtensions` are not read, so the reference number of a wallet solution, which
  annex E puts in `ServiceUniqueIdentifier`, is neither checked nor given.
- `ServiceName` and `ServiceSupplyPoint` are not read, so the name and the address of a register,
  which annex I puts there, are neither checked nor given.
- A request is accepted only with the client identifier prefix `x509_hash`, in the compact form and
  with a `dcql_query`. One that also has a `scope` is refused. The `registration_cert` and
  `registrar_dataset` elements of `verifier_info` are read by
  [`PresentationRequest::registration_certificate`] and [`PresentationRequest::registrar_dataset`],
  with their required members checked but not their content against the registrar's API. A request
  without `verifier_info` is accepted although clause 6.3.2.2 requires one. The caller checks the
  other parameters, and refuses a
  `transaction_data` that it does not know. The crate keeps no `nonce`, so it accepts the same
  request again until `exp`, or until the access certificate ends if the request has none. The caller
  decrypts an encrypted request first.
- The `idx` in the `status` of a registration certificate is a JSON number, as in annex C of TS 119
  475 and in RFC 10100. The numeric string that its clause 6.2.6.1 names is refused.
- A registration certificate in the form of a CBOR Web Token is not read. `status`, `policy_id` and
  the texts for display are not checked beyond the place in the status list. A relying party that is
  a natural person is refused by [`RegistrationCertificate::check_requester`], since the reader of
  certificates does not give the `serialNumber` that identifies it.
- `status` is checked for its `status_list` only. Another mechanism is not checked. The form of
  `uri` is checked only as a non-empty text, not as a URI.
- A non-qualified attestation signed with a qualified certificate cannot be told apart from one
  signed with another, so its `x5c` rule is not applied.

It also does not check the content of `evidence`, whether every attribute is about the subject, or
the duration of a non-qualified short-lived attestation. It does not read a status list, which
`purrack-status` does. It also does not read the mdoc encoding of PID
or a mobile driving licence. Type metadata is checked by
[`TypeMetadata`](purrack_sdjwt::TypeMetadata).
