<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# purrack brand

Write **purrack** in lowercase, including at the start of a heading or a
sentence. Write **RACK** in capitals when it stands for Resources,
Attestations, Codecs and Kernels. Preserve the spelling of **Blackcat
Informatics® Inc.** in legal notices.

## The rack

The [purrack logo](purrack-logo.svg) shows the Blackcat family cat carrying a
server rack by its handle. The rack has one unit for each letter of the name.
The tagline is **Serve yourself.**

| Unit, from the top | Accent | Accent for text on the dark cards |
| --- | --- | --- |
| Resources | Red `#ea4335` | `#ff6b5e` |
| Attestations | Blue `#4285f4` | `#7aa7ff` |
| Codecs | Yellow `#fbbc05` | `#ffcf54` |
| Kernels | Green `#34a853` | `#5fd07e` |

The cat and the outlines are ink `rgb(17, 18, 20)`. The frame, handle and status lights
are paper `#fffdf5`, and the features of the face are white. Within the logo,
use an accent only on a rack unit.

Every logo of the family shares the `cat-head-core` and `mouth-bite` groups and
the `soft-white-glow` filter. Keep them intact. The `service-rack` group lies
between those two layers, so the teeth close over the handle. Check a change to
the mark at 32 pixels, on a light and on a dark background. See the
[artwork credits and license](../PROVENANCE.md#brand-artwork).

## Sharing cards

| Placement | Dimensions | Editable source | Upload |
| --- | --- | --- | --- |
| GitHub social preview | 1280 × 640 | [Wide SVG](social-preview.svg) | [Wide PNG](social-preview.png) |
| Square feed post | 1080 × 1080 | [Square SVG](social-preview-square.svg) | [Square PNG](social-preview-square.png) |

Each card includes the complete `purrack-logo` group and its styles and filter.
Keep the group identical to the standalone SVG and place the card transform on
its parent. Use DejaVu Sans, and keep the title and the mark clear of the edges.

From the repository root, render both cards with librsvg. Check the results at
thumbnail size.

```sh
rsvg-convert -w 1280 -h 640 docs/social-preview.svg -o docs/social-preview.png
rsvg-convert -w 1080 -h 1080 docs/social-preview-square.svg -o docs/social-preview-square.png
```

Upload the wide PNG under **Settings → Social preview** on GitHub, which has no
API for it.
