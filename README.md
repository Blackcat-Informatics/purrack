<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack

purrack is the purrdf RACK: Resources, Attestations, Codecs and Kernels. It is
the home for the host programs that build on
[PurRDF](https://github.com/Blackcat-Informatics/purrdf), the RDF 1.2 toolkit of
[Blackcat Informatics® Inc.](https://blackcatinformatics.ca/)

Its scope is four programs. None of them exists yet.

- A personal server with an AT Protocol personal data server
- A Solid pod server
- A host for the EU Digital Identity Wallet
- A Solid client

The repository holds its license terms, contribution rules and checks. It
contains no program code and has no release.

## Run the gates

Install Git, GNU Make and Python 3.11 or later.

| Command | Scope |
| --- | --- |
| `make check` | Compare the license texts with their reviewed digests, check that the SPDX header of every other file declares the expected license and no other, and test the checker |
| `make precommit` | Run `make check` and the prose checks. The tracked commit hook runs this |

Enable the commit hook once per clone.

```sh
git config core.hooksPath .githooks
```

The prose checks need `text-check` and `prose-check`, which are internal
tools of Blackcat Informatics®. Without them, leave the hook off and run
`make check`. The [checks workflow](.github/workflows/checks.yml) runs the
same command on every pull request.

## Glossary

| Term | Meaning |
| --- | --- |
| AT Protocol | The open protocol for social applications in which a personal data server holds each account's records |
| EU Digital Identity Wallet | The wallet for identity data and attestations that the European Union's eIDAS regulation defines |
| Solid | The specifications for personal data stores, called pods, that applications read and write with their owner's permission |
| Code terms | The choice of `MIT OR Apache-2.0 OR MulanPSL-2.0` that covers every file except documentation and the license texts |
| Documentation terms | `CC-BY-4.0`, which covers Markdown files, issue forms and the citation record |
| SPDX header | The two comment lines at the top of a file that name its copyright holder and its license |
| CLA | The Contributor License Agreement that the [contribution guide](CONTRIBUTING.md#contributor-license-agreement) refers to |

## Contribute

Read the [contribution guide](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md)
and [security policy](SECURITY.md). See the [changelog](CHANGELOG.md) and
[citation record](CITATION.cff).

## License

Choose [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE) or
[MulanPSL-2.0](LICENSE-MULAN) for code. Documentation uses
[CC-BY-4.0](LICENSES/CC-BY-4.0.txt). [Licensing](LICENSING.md) states the
full terms, including commercial licenses. [Provenance](PROVENANCE.md) records
the origin of the material.
