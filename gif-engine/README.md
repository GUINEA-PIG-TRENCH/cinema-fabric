# Deterministic Code-Invoked GIF Engine Kit

## Components
- `code_gif_engine.py`: Core deterministic engine enforcing `invoke_frame(frame_idx, total_frames, state) -> FramePayload`, `TelemetryHUD`, `ffmpeg` `palettegen+paletteuse` (with Pillow adaptive palette fallback), and `verify_gif()`.
- `ep001_gif_kernels.py`: Three executable kernels:
  1. `q32_vs_f32_drift.gif` — 64-bit Q32.32 fixed-point vs `struct`-enforced IEEE-754 `float32` trajectory divergence and ULP bit-error delta.
  2. `webgpu_bitflag_blake3.gif` — WebGPU `GPUBufferUsage` bitflag validation (`COPY_DST = 0x0008` vs `VERTEX = 0x0020`, illegal `MAP_READ` collisions) + 32-bit BLAKE3 ARX quarter-round matrix and XOR parity.
  3. `dcri_delta_reconcile.gif` — Live `hashlib.sha256` content-addressed chunk hashing and delta-only memory reconciliation.
- `webgpu_canvas_to_gif.py`: Windows 11 / AMD Radeon RX 6400 `CINEMA-FABRIC` Playwright-to-GIF bridge for capturing live WebGPU `<canvas>` frames.

## Quickstart
```bash
python ep001_gif_kernels.py
```

## Windows 11 / RX 6400 WebGPU Bridge
```bash
pip install playwright pillow numpy
playwright install chromium
python webgpu_canvas_to_gif.py --url http://localhost:5173 --frames 48 --fps 12 --backend d3d12 --out capture.gif
```
