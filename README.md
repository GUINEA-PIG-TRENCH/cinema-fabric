# Cinema Fabric — EP001: "Why One Wrong Hex Number Breaks Your GPU"

A deterministic episode pipeline and a finished 3:00 film about a real WebGPU bug: `0x0020` (`VERTEX`) was hardcoded where `COPY_DST` (`0x0008`) was required, and 81/81 mocked unit tests stayed green until live RX 6400 Dawn verification rejected the call.

**Watch:** `episodes/EP001/renders/EP001_master.mp4` — 180.0s, 1920x1080, H.264 + AAC, 11.5 MB. Narration and captions are alongside it.

## What is here

- `engine/` — stdlib-only state machine, continuity validation, SHA-256 checkpoints, and the CLI orchestrator.
- `viewer/` — WebGPU preview with the deterministic `stepFrame` hook.
- `gif-engine/` — FLUXFLIP GIF kernels, Python conformance tests, a clean-room Node verifier, and 1-bit tamper negatives.
- `scripts/` — EP001 capture, SAPI voiceover/SRT generation, and FFmpeg master assembly/verification.
- `episodes/EP001/` — story, shots, timeline, checkpoint, raw assets, narration, and render.

## Verified

- `pytest -q` in `gif-engine/fluxflip`: **29/29 passing**.
- `node scripts/verify_fluxflip_cleanroom.mjs --tamper-test`: **PASS** (Layer 1 execution, Layer 2 provenance, Layer 3 visual, loop closure) plus two 1-bit tamper negatives rejected. WebP frame decoding uses the system `ffmpeg` binary; GIF verification is pure Node.
- CI: `.github/workflows/ci.yml` runs both on push and pull request.

## Quick start

```bash
# conformance suite + clean-room verifier
cd gif-engine/fluxflip && pytest -q
cd ../..
node scripts/verify_fluxflip_cleanroom.mjs --tamper-test

# inspect the master
ffprobe -v error -show_entries format=duration,size \
  -show_entries stream=codec_name,width,height \
  -of default=noprint_wrappers=1 episodes/EP001/renders/EP001_master.mp4
```

## Status / known gap

EP001 is rendered and verified. The engine checkpoint still records `SHOTS_PLANNED`; promoting it to `RENDERED`/`VERIFIED` is the next engine task. EP002 is not started.

## License

Code: MIT (see `LICENSE`). EP001 film, narration, and raw assets: © Guinea Pig Trench LLC, all rights reserved.