# Biome Tour: `viewer` (Live WebGPU Canvas & `stepFrame`)

## Ecosystem Role
Hosts the live browser WebGPU preview surface for EP001 (`index.html`), executing real RX 6400 compute dispatches via `flux-chamber-core`'s `WebGPUBridge` and exposing a deterministic `stepFrame` hook for frame-accurate Playwright capture.

## Entry Points
- [`index.html`](./index.html):
  - `runPreview()` — runs 4 live demos (`COPY_DST` bitflag contract, 1,024-block BLAKE3 WGSL parity, DCRI delta memory, and Q32.32 vs Float32 drift) and publishes `window.__CINEMA_VIEWER_RESULT__`.
  - `window.__CINEMA_FABRIC__.stepFrame(idx, total)` -> `drawFrame(idx, total)` — renders deterministic frame `idx`/`total` onto `#liveCanvas` (`960x540`).

## Contracts & Invariants
- **Real WebGPU hardware execution:** `runPreview()` requests a `high-performance` adapter, enforces `!result.isFallbackAdapter`, zero `gpu_errors`, and `!deviceLost` before reporting `status: 'PASS'`.
- **Deterministic frame stepping:** `window.__CINEMA_FABRIC__.stepFrame(idx, total)` must remain synchronous and idempotent for any `(idx, total)` so `gif-engine/webgpu_canvas_to_gif.py` and `scripts/capture_ep001.py` capture repeatable frames.
- **Readiness handshake:** External capture scripts wait on `window.__CINEMA_VIEWER_RESULT__` before invoking `stepFrame`.
- **Compiled bundle import:** Imports `WebGPUBridge`, `WEBGPU_BUFFER_USAGE`, `blake3HashBlocksCpu`, `verifyProofToShaderParity`, and DCRI functions from the built `flux-chamber-core/dist/index.js` bundle.

## Safe Edit Paths
- Adding new HUD panels or canvas overlays inside `drawFrame(idx, total)` while keeping `#liveCanvas` dimensions (`960x540`) and the `stepFrame` signature stable.
- Adding additional demo tiles inside `runPreview()` that record structured `status: 'PASS' | 'FAIL'` entries in `result.demos`.

## Erosion Watchlist
- Cross-repo relative import `../../flux-chamber-core-v0.1.1/flux-chamber-core/dist/index.js` breaking if the HTTP server root is not the shared parent directory.
- Renaming `#liveCanvas`, `window.__CINEMA_FABRIC__.stepFrame`, or `window.__CINEMA_VIEWER_RESULT__` without updating `gif-engine/webgpu_canvas_to_gif.py` and `scripts/capture_ep001.py`.
- Introducing wall-clock `Date.now()` / `Math.random()` jitter into `drawFrame`, which breaks deterministic frame capture.
