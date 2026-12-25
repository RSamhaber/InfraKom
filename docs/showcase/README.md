# Vetting Sheet Audit Showcase (Static Demo)

A zero-backend, static HTML showcase of the **Immediatkommission** PI visual-audit viewer built for inspecting astronomy pipeline contact sheets (`Akte 2026-002`, run `5ae918f1b44a`, Abell 3128 Roman WFI L3 development field).

## What's Included

- **`index.html`** — Single-file browser-tabbed viewer with coordinate-locked SVG annotation overlays (`Freeform`, `Arrow`, `Rect`, `Ellipse`, `Text`, numbered `Pin` comments), linked comment drawer, in-browser `MediaRecorder` voice notes (with auto-truncated filing on sheet change), full-res annotated PNG export, Markdown notes export, and client-side ZIP packet export.
- **`sheets/`** — 9 fixed full-resolution PNG contact sheets (~9.8 MB total) capturing the exact diagnostic cases from the `vorlage/2026-002/001` visual audit (`REIECTIO`):
  - `top10_contact_sheet.png`
  - `kept_contact_sheet_p001.png`, `kept_contact_sheet_p002.png`
  - `vetoed_contact_sheet_p001.png`, `p002.png`, `p003.png`, `p007.png`, `p010.png`, `p013.png` (pre-loaded with the real visual-audit pins and markers)

## Running / Hosting

- **GitHub Pages:** Enable Pages on `main` → `/docs` and visit `https://rsamhaber.github.io/InfraKom/showcase/`.
- **Local static preview:**
  ```bash
  cd docs/showcase
  python -m http.server 8766
  # open http://127.0.0.1:8766/
  ```

> Edits persist locally in `localStorage` (use **↺ Reset Demo** in the toolbar to restore the original Akte `2026-002` audit markers).
