# Biome Tour: `gif-engine` (Code-Invoked GIF Kernels & Playwright Capture)

## Ecosystem Role
Renders deterministic, telemetry-annotated technical GIFs directly from executable Python math/protocol kernels (`code_gif_engine.py`, `ep001_gif_kernels.py`) and captures live WebGPU canvas animations from `viewer/index.html` via Playwright (`webgpu_canvas_to_gif.py`).

## Entry Points
- [`code_gif_engine.py`](./code_gif_engine.py): `render_kernel_to_gif`, `FramePayload`, `TelemetryHUD`, `FontPack`, `encode_gif_ffmpeg`, `encode_gif_pillow`, `verify_gif`.
- [`ep001_gif_kernels.py`](./ep001_gif_kernels.py): `run_all`, `invoke_q32_vs_f32` (`step_q32_vs_f32`), `invoke_webgpu_blake3` (`validate_webgpu_flags`, `blake3_g`), `invoke_dcri_reconcile` (`dcri_reconcile_frame`).
- [`webgpu_canvas_to_gif.py`](./webgpu_canvas_to_gif.py): `main`, `capture_webgpu_canvas_to_gif`, `build_rx6400_chromium_args`.
- Artifacts: `output/*.gif` (`dcri_delta_reconcile.gif`, `q32_vs_f32_drift.gif`, `rx6400_live_webgpu.gif`, `webgpu_bitflag_blake3.gif`).

## Contracts & Invariants
- **Code-invoked telemetry (no fake mock plots):** Every frame produced by `render_kernel_to_gif` comes from an executed kernel returning `FramePayload` and is verified post-encode by `verify_gif`.
- **Two-pass FFmpeg palette / Pillow fallback:** `encode_gif_ffmpeg` uses palette generation for crisp monospace HUD legibility, with `encode_gif_pillow` as fallback.
- **RX 6400 Chromium flags:** `build_rx6400_chromium_args` supplies hardware WebGPU launch flags (`--enable-unsafe-webgpu`, D3D11/Vulkan) and steps `viewer/index.html` via `window.__CINEMA_FABRIC__.stepFrame`.

## Safe Edit Paths
- Adding new episode kernels in `ep001_gif_kernels.py` (or a new `epNNN_gif_kernels.py`) that yield `FramePayload` instances into `render_kernel_to_gif`.
- Adjusting palette, FPS, or `TelemetryHUD` typography in `code_gif_engine.py` while keeping `verify_gif` passing.

## Erosion Watchlist
- Hardcoded machine/user font or output paths instead of relative `Path(__file__).resolve().parent` or system font discovery (`_find_font`).
- Duplicating shader or fixed-point math out of sync with `flux-chamber-core` (`WEBGPU_BUFFER_USAGE`, BLAKE3 round constants, DCRI semantics).
- Unbounded frame counts or resolutions that inflate GIF sizes or exhaust memory during Playwright capture.
