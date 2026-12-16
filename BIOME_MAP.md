# `cinema-fabric` Biome Map

High-level map of functional biomes and media/verification data flow across `cinema-fabric`.

## Biome Index

| Biome | Path | Role | Tour |
| :--- | :--- | :--- | :--- |
| **Engine** | `engine/` | Deterministic episode state machine, continuity validator, canonical SHA-256 checkpointing, CLI orchestrator | [`engine/TOUR.md`](./engine/TOUR.md) |
| **Viewer** | `viewer/` | Live RX 6400 WebGPU preview canvas (`index.html`) + deterministic `window.__CINEMA_FABRIC__.stepFrame` hook | [`viewer/TOUR.md`](./viewer/TOUR.md) |
| **GIF Engine** | `gif-engine/` | Code-invoked Python math/protocol GIF kernels + Playwright live WebGPU canvas-to-GIF capture | [`gif-engine/TOUR.md`](./gif-engine/TOUR.md) |
| **Scripts** | `scripts/` | EP001 video capture, SAPI 48 kHz voiceover + SRT generation, and FFmpeg master assembly/verification | [`scripts/TOUR.md`](./scripts/TOUR.md) |

*(Episode data & outputs live under `episodes/EP001/`: `story.json`, `shots.json`, `timeline.json`, `checkpoint.json`, `assets/`, `narration/`, `renders/`.)*

## Data Flow Between Biomes

```mermaid
flowchart LR
  FCC["../flux-chamber-core/dist/index.js<br/>WebGPUBridge + BLAKE3 + DCRI"]
  EP["episodes/EP001/<br/>story.json / shots.json / timeline.json"]
  ENG["engine/<br/>state_machine + continuity + checkpoint"]
  VIEW["viewer/<br/>index.html (#liveCanvas + stepFrame)"]
  GIF["gif-engine/<br/>code_gif_engine + ep001_gif_kernels + webgpu_canvas_to_gif"]
  SCR["scripts/<br/>capture_ep001 + generate_voiceover + assemble_ep001"]
  OUT["episodes/EP001/renders/EP001_master.mp4<br/>&amp; gif-engine/output/*.gif"]

  EP <-->|"Validate schemas &amp; seal checkpoint.json"| ENG
  FCC -->|"ESM import (live RX 6400 demos)"| VIEW
  VIEW -->|"Playwright stepFrame capture"| GIF
  VIEW -->|"Playwright raw MP4 capture"| SCR
  EP -->|"Narration &amp; timeline metadata"| SCR
  GIF -->|"Verified palette GIFs"| OUT
  SCR -->|"Muxed H.264 + 48kHz AAC + burned SRT"| OUT
  OUT -->|"SHA-256 verification"| ENG
```

## Boundary Rules
1. **Engine purity:** `engine/` stays stdlib-only and never imports Playwright, Pillow, NumPy, or FFmpeg helpers from `gif-engine/` or `scripts/`.
2. **Viewer capture contract:** `viewer/index.html` owns `#liveCanvas`, `window.__CINEMA_VIEWER_RESULT__`, and `window.__CINEMA_FABRIC__.stepFrame`; both `gif-engine/` and `scripts/` consume it over local HTTP without mutating viewer internals.
3. **Checkpoint authority:** All final renders in `episodes/EP001/renders/` are sealed and verified through `engine/checkpoint.py` (`create_checkpoint` / `verify_checkpoint`).
