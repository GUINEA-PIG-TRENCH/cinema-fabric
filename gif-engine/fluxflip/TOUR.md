# Biome Tour: `gif-engine/fluxflip` (FLUXFLIP1.0 Self-Verifying GIF89a Container)

## Ecosystem Role
Implements the standalone, zero-side-effect **FLUXFLIP1.0** polyglot GIF89a receipt specification: embeds a 3-layer domain-separated BLAKE3-256 execution, provenance, and visual receipt inside a standard `0x21 0xFF` Application Extension block and independently re-executes kernels to verify artifacts fail-closed.

## Entry Points
- [`fluxflip_format.py`](./fluxflip_format.py): `FluxFlipReceipt`, `FrameReceipt`, `FluxFlipFormatError`, `hash_state`, `hash_provenance`, `hash_pixels`.
- [`gif_parser.py`](./gif_parser.py): `parse_gif_stream`, `extract_fluxflip_receipt`, `ParsedGif`, `GifParseError`.
- [`gif_injector.py`](./gif_injector.py): `encode_application_extension`, `inject_receipt`.
- [`webp_container.py`](./webp_container.py): RFC 9649 WebP RIFF `FXFP` chunk parser, injector, extractor (`parse_webp_stream`, `inject_webp_receipt`, `extract_webp_receipt`, `decode_webp_canonical_rgba`).
- [`gif_verifier.py`](./gif_verifier.py): `verify_artifact` / `verify_gif`, `build_fluxflip_artifact`, `EP001FixtureKernel`, `AlternateKernel`, `DEFAULT_KERNEL_REGISTRY`, `VerificationReport`.
- [`q32_rasterizer.py`](./q32_rasterizer.py): `EP001Q32GeometryKernel`, `q32_mul`, `q32_add`, `q32_sub`, `check_q32_overflow`, `draw_line_bresenham`, `draw_circle_midpoint`, `draw_bitmap_text`, `Q32_PALETTE_RGB`.
- [`q32_vs_f32_kernel.py`](./q32_vs_f32_kernel.py): `EP001Q32VsF32DriftKernel` (Flagship #1 Q32.32 vs IEEE-754 Float32 drift + visible `PASS -> FAIL` bit-28 fault injection at frame 12).
- [`dcri_merkle_kernel.py`](./dcri_merkle_kernel.py): `EP001DcriMerkleDiffKernel` (Priority #2 DCRI Causal Merkle Diff: 4 chunks, 1/4 delta rehash `L2->P23->ROOT`, adversarial version conflict `A!=B` fail-closed).
- [`double_pendulum_kernel.py`](./double_pendulum_kernel.py): `EP001DoublePendulumChaosKernel` (Milestone 2 Q32.32 Double Pendulum Chaos: reference vs `+eps` trajectories with onion-skin trails, dual-format GIF + WebP).
- [`fluxflip_cli.py`](./fluxflip_cli.py): `main` CLI (`verify [--json]`, `inspect [--json]`, `build [--kernel ...] [--json]`).
- [`verifier_b_js/verify_fluxflip.mjs`](./verifier_b_js/verify_fluxflip.mjs): Clean-room independent Node.js ESM Verifier B (zero deps: pure-JS BLAKE3-256, GIF89a LZW decoder, `BigInt` Q32.32 rasterizer, 4-pillar outcomes).
- [`negative_controls.py`](./negative_controls.py), [`test_fluxflip.py`](./test_fluxflip.py), & [`test_adversarial_conformance.py`](./test_adversarial_conformance.py): Adversarial tamper/truncation/corruption generators, unit conformance, and Phase 3 dual-verifier adversarial suite.

## Contracts & Invariants
- **Three independent BLAKE3-256 layers:** Execution (`FLUXFLIP1.0:STATE:`), Provenance chain (`FLUXFLIP1.0:CHAIN:`), and Visual (`FLUXFLIP1.0:PIXEL:`), anchored to `genesis_hash` and sealed by `receipt_digest`.
- **Fail-closed GIF89a framing:** `parse_gif_stream` rejects truncated sub-blocks, trailing bytes after `0x3B`, duplicate `FLUXFLIP1.0` blocks, and plain GIFs missing the extension.
- **Deterministic zero-float fixture:** `EP001FixtureKernel` uses exact Q16.16 integer rotation + Bresenham rasterization + a 4-color lossless palette so decoded GIF pixels match re-rendered RGBA bit-for-bit.
- **Zero-dependency BLAKE3 fallback:** Uses native `blake3` when installed and falls back to an exact pure-Python BLAKE3-256 implementation verified against official BLAKE3 test vectors.

## Safe Edit Paths
- Registering new `DeterministicKernel` adapters in `DEFAULT_KERNEL_REGISTRY` (e.g., wrapping `ep001_gif_kernels.py` or a Q32.32 rasterizer) without mutating existing `FLUXFLIP1.0` wire framing.
- Adding a thin CLI entrypoint (`fluxflip_cli.py`) around `verify_gif` and `build_ep001_fixture_gif`.

## Erosion Watchlist
- Allowing Pillow/FFmpeg lossy dithering or palette quantization on verified kernels (breaks Layer 3 `RENDER_REPRODUCTION_MISMATCH`).
- Relaxing `parse_gif_stream` trailing-byte or duplicate-extension checks.
- Mutating domain-separation prefixes (`DOMAIN_*`) without bumping `FORMAT_VERSION`.
