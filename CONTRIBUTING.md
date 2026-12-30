<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Contributing to purrack

Read the [code of conduct](CODE_OF_CONDUCT.md). Report a security concern
through the [private channel](SECURITY.md), never in a public issue.

## Describe the change

Search the [existing issues](https://github.com/Blackcat-Informatics/purrack/issues)
first. For a defect, give the commit, the smallest input that shows it, and the
expected and observed result. For a proposal, describe the task that needs it.

All issues and pull requests go on GitHub.

## Submit it

Create a branch from `main` for one focused change. Run `make check` before you
open the pull request. The [README](README.md#run-the-gates) lists the commands
and their tools.

Use a short descriptive commit subject. In the pull request, explain what
changes and why, and list the checks that you ran and any that you left out.
Commits on `main` are signed.

## Add a dependency

A crate depends only on crates of [PurRDF](https://github.com/Blackcat-Informatics/purrdf)
and [thin-rust](https://github.com/Blackcat-Informatics/thin-rust), by their
version on crates.io. Declare the version once, in the `Cargo.toml` at the root.

Use what those projects have before you write a part of your own. The one CBOR
codec is `purrdf_lex::cbor`, and the one JSON reader is `purrdf_lex::json`. A
general part that neither project has belongs in one of them. Propose it there.

## Install the dependency guidance

Each crate of PurRDF and thin-rust that this workspace locks has a file
`OPTIMIZATIONS.md` with advice on its use. Read it in the source of the crate,
below `registry/src` in Cargo's home directory, before you tune code that calls it.

`raf-skills.ttl` lists the skills for coding agents that a review approved, and
names the directories for their copies. It approves none from a crate, because no
locked dependency ships a skill. The one skill that is installed comes with the
tool, and tells an agent how to look for guidance.

On Linux, run this at the root of the repository:

```sh
cargo install cargo-raf-census --version 0.12.0 --locked
cargo fetch --locked
cargo raf-census discovery-skills --sync
```

Version 0.12.0 of the tool installs skills on Linux alone. It also looks for the
name `OPTIMIZATION.md`, so it does not list the files above. A repeated run
changes nothing. Git ignores the copies, and no gate needs them.

After a change of dependencies, run `cargo raf-census discovery-skills` and look
for guidance in the source of each new crate. Record an approved skill in
`raf-skills.ttl`.

`raf-deps.ttl` holds the policy for the dependencies of this workspace. The same
tool reads it and names the places where a crate of ours could replace a
dependency. No gate runs this scan:

```sh
cargo raf-census deps scan
```

## Establish the origin

Contributors are responsible for the provenance and licensing of everything
they submit, regardless of the tools, methods or assistance used in its
creation. Give each new file of your own its SPDX header, and submit only code
that you can offer under all three [licenses](LICENSING.md#code).

Submit work that is not your own separately from your contributions. Mark it
"Submitted on behalf of a third party: [named here]" and state its source and
license, as the agreement below requires. Follow the rules for
[third-party material](LICENSING.md#third-party-material).

## Contributor License Agreement

Contributions are accepted under the Blackcat Informatics® Inc. Individual
Contributor License Agreement:
https://gist.github.com/paudley/9dc0e45e79ad668b4c74b6c55a93e710

CLA Assistant asks for your signature on your first pull request. One
signature covers every Blackcat Informatics® repository that refers to it.
