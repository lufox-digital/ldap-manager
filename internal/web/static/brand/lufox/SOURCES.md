# Lufox preset assets

Files under `/static/brand/lufox/` that the page uses when `UI_BRAND=lufox`. They are copied unchanged from these sources,
except that the three logo SVGs end with an added newline (end-of-file hook); the hashes below are those of the
upstream files.

| Source | Version | Licence | Files |
| --- | --- | --- | --- |
| npm `@fontsource-variable/manrope` | 5.3.2 | SIL OFL 1.1 (`licenses/Manrope-OFL.txt`) | `fonts/manrope-*` |
| npm `@fontsource-variable/ibm-plex-sans` | 5.3.1 | SIL OFL 1.1 (`licenses/IBM-Plex-Sans-OFL.txt`) | `fonts/ibm-plex-sans-*` |
| npm `@fontsource/ibm-plex-mono` | 5.3.2 | SIL OFL 1.1 (`licenses/IBM-Plex-Mono-OFL.txt`) | `fonts/ibm-plex-mono-*` |
| npm `@material-symbols/svg-400` | 0.50.0 | Apache 2.0 (`licenses/Material-Symbols-Apache-2.0.txt`) | path data in `internal/web/templates/material_symbols.go` |
| Lufox logo package (lufox-branding skill 0.5.2, `assets/logos/`) | 2026-11-16 | Lufox Digital GmbH trademark | `lufox_*.svg` |

The npm tarballs matched the `dist.integrity` hashes published by the registry.

| File | SHA-256 |
| --- | --- |
| `fonts/ibm-plex-mono-latin-400-normal.woff2` | `7ced53420784c93cecccb7c27237594f0e41e5a7990581565f0aef8eda9e9d2f` |
| `fonts/ibm-plex-mono-latin-ext-400-normal.woff2` | `7ba7a2b0f611cda114878d9412ed356481ee5232c7b188ac2fad4d01dd6c4263` |
| `fonts/ibm-plex-sans-latin-ext-wght-normal.woff2` | `d160e20920ae4d6556518d352d3af27a74e9b0de3d8fe17b1c1044fc75aa2f81` |
| `fonts/ibm-plex-sans-latin-wght-normal.woff2` | `e2291e842cf5af167122a22881a740c7f2dda7716f1e8cd76680264f4a859470` |
| `fonts/manrope-latin-ext-wght-normal.woff2` | `2f7335119075b2079f1d882530bbc18728461612bf90743203d73a74a48f4d9b` |
| `fonts/manrope-latin-wght-normal.woff2` | `8c2def024c1bf31aacf3624ae3c4d701269b4ec3dc765c04830839f0d36b2d9e` |
| `lufox_horizontal_blau-weiss.svg` | `abded5c7a4b718e35ac4eb4d8486c01b850c5e9931bd62aba0499405875fc4e1` |
| `lufox_horizontal_schwarz-blau.svg` | `bb14fee82adb185aa7f28d18197548543f718b813cfc27e891cc9cfbe8908f15` |
| `lufox_kopf_blau-favicon.svg` | `2bcfe8afd7489990f80e2c5510312725a4bc6369f4c94f551d5d37b8516e78ba` |
