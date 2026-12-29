<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Licensing

Blackcat Informatics® Inc. holds the copyright in purrack's first-party
material (© 2026). Two separate things are true about its licensing.

1. All first-party code is offered under **three open-source licenses, at
   your option**: MIT, Apache-2.0 or MulanPSL-2.0.
2. Separately, Blackcat Informatics® reserves the right, as copyright
   holder, to grant commercial or proprietary licenses outside those terms.

## Code

Choose any one of these licenses for the code, which includes tools, tests,
build files, workflows and the brand artwork. The PNG sharing cards carry no notice
of their own. [Provenance](PROVENANCE.md#brand-artwork) states their terms.

| License | Text |
| --- | --- |
| MIT License | [`LICENSE-MIT`](LICENSE-MIT) |
| Apache License 2.0 | [`LICENSE-APACHE`](LICENSE-APACHE) |
| Mulan Permissive Software License, Version 2 | [`LICENSE-MULAN`](LICENSE-MULAN) |

Each source file carries the copyright notice and the full choice.

```text
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
```

## Documentation

The [Creative Commons Attribution 4.0 International license](LICENSES/CC-BY-4.0.txt)
covers Markdown files, issue forms and the citation record. They carry
`SPDX-License-Identifier: CC-BY-4.0`. When you share the material, credit the
copyright holder, link to the source and the license, and state whether you
changed it.

## About MulanPSL-2.0

MulanPSL-2.0 is an [OSI-approved](https://opensource.org/license/MulanPSL-2.0)
permissive license published in Chinese and English. An adopter should know
these terms.

- The Chinese and English versions have equal legal effect. **The Chinese text
  governs if they conflict or differ** (§6). [`LICENSE-MULAN`](LICENSE-MULAN)
  carries both languages.
- Each contributor grants you a **patent license** within the scope and
  conditions of §2. That patent license **terminates from the date** you or your
  affiliates directly or indirectly initiate patent-infringement litigation,
  including counterclaims or crossclaims, or another patent enforcement action,
  alleging that the software or a contribution infringes a patent. The full §2
  controls the grant and its conditions.
- It grants **no trademark license except the use necessary for the notices of
  §4** (§3). Section 4 requires you to give recipients a copy of the license and
  to retain the copyright, patent, trademark and disclaimer statements.
- Unlike Apache-2.0, it does **not** require a statement of changes to modified
  files.

This summary does not replace the license text. `make check` compares each
license text with a reviewed SHA-256 digest.

## Third-party material

The repository contains this third-party material, besides the license texts
themselves.

| Path | Terms |
| --- | --- |
| `crates/purrack-atproto/tests/interop/` | [CC0 1.0](crates/purrack-atproto/tests/interop/LICENSE-CC0) |
| `crates/purrack-identity/tests/interop/` | [CC0 1.0](crates/purrack-identity/tests/interop/LICENSE-CC0) |
| `crates/purrack-repo/tests/interop/` | [CC0 1.0](crates/purrack-repo/tests/interop/LICENSE-CC0) |

Such material keeps its own terms under every choice above. A change
that adds some names its scope and license here, includes the full license text
and records the origin in [Provenance](PROVENANCE.md). It keeps the original
notices, and adds a rule for the files to `tools/check.py`, which otherwise
refuses them.

## Commercial licensing

The open licenses are offered **in addition to, and not in place of,** the right
of Blackcat Informatics®, as copyright holder, to license the software under
separate commercial or proprietary terms. Granting the open licenses does not
revoke or limit this reservation.

To obtain such a license, contact <licensing@blackcatinformatics.ca>.

## Trademarks

"Blackcat Informatics®" is a registered trademark of Blackcat Informatics® Inc.
None of the open licenses grants a right to use this name, its logos or its
marks, except as the license itself states. See Apache License 2.0 §6 and
MulanPSL-2.0 §3. Nominative references, such as "built on purrack", are
permitted. Uses that imply endorsement or origin are not.

## Contributions

Contributions are accepted under the
[Contributor License Agreement](CONTRIBUTING.md#contributor-license-agreement).
The project offers them to recipients under the terms above: code under
`MIT OR Apache-2.0 OR MulanPSL-2.0` and documentation under `CC-BY-4.0`.

The agreement also permits Blackcat Informatics® Inc. to license contributed
material under other terms, including proprietary ones, so that the commercial
reservation extends to it. You keep the copyright in your contribution.

## Copyright notice

> Copyright © 2026 Blackcat Informatics® Inc. All rights reserved, except as
> expressly granted under the licenses above.
