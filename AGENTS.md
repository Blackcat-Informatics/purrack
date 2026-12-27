<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack agent instructions

This file is the contract for every coding agent in this repository.
`CLAUDE.md` imports it. Read the [README](README.md) and the
[contribution guide](CONTRIBUTING.md) before a change.

## Issues and pull requests

All issues and pull requests go on GitHub, in `Blackcat-Informatics/purrack`. Open none on
any other forge.

## Rules

- Give each file an SPDX header under the [licensing terms](LICENSING.md).
  Never edit a license text.
- Record the origin of material from elsewhere in [Provenance](PROVENANCE.md)
  in the same change.
- Keep tracker numbers, agent credits and personal names out of committed files.
- State only what the repository contains. A document describes no planned
  feature as present.
- Run `make check` for the repository gate. The commit hook runs
  `make precommit`. Never bypass a hook.
- Work in a worktree below `.worktrees/`. Keep notes and logs in `.stage/`.
  Git ignores both.
- A workflow keeps the rules that its `# Policy:` line names. It pins each
  action by its full commit, and it grants no write access to the whole workflow.
