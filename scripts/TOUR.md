# Biome Tour: `scripts` (EP001 Capture, Voiceover & FFmpeg Assembly)

## Ecosystem Role
Orchestrates the end-to-end EP001 media build pipeline: captures raw video from the live WebGPU viewer (`capture_ep001.py`), synthesizes 48 kHz mono narration and SRT captions (`generate_voiceover.py`), and muxes + burns captions into `episodes/EP001/renders/EP001_master.mp4` (`assemble_ep001.ps1`).

## Entry Points
- [`capture_ep001.py`](./capture_ep001.py): `main`, `QuietHandler`, `QuietTCPServer` — serves the repo root on an ephemeral `127.0.0.1` port, runs Playwright Edge against `viewer/index.html`, and encodes `episodes/EP001/assets/raw/ep001_video.mp4`.
- [`generate_voiceover.py`](./generate_voiceover.py): `main`, `synthesize_sapi_wav`, `resample_to_48k_mono`, `_fmt_srt_ts` — generates `episodes/EP001/assets/raw/ep001_voiceover.wav` and `episodes/EP001/narration/ep001_captions.srt`.
- [`assemble_ep001.ps1`](./assemble_ep001.ps1): PowerShell FFmpeg muxer/subtitle burner + `ffprobe` verifier producing `episodes/EP001/renders/EP001_master.mp4`.

## Contracts & Invariants
- **Strict input guards:** `assemble_ep001.ps1` sets `$ErrorActionPreference = "Stop"` and fails closed if `ep001_video.mp4`, `ep001_voiceover.wav`, or `ep001_captions.srt` is missing, then verifies the master with `ffprobe`.
- **Broadcast-safe audio/video profile:** `generate_voiceover.py` resamples narration to 48 kHz mono WAV; `assemble_ep001.ps1` encodes H.264 `yuv420p` + AAC 192k 48 kHz with `+faststart` and `-threads 2` (Victus 15L thermal/RAM guardrail).
- **Relative path discipline:** All scripts derive paths from `__file__` / `$MyInvocation.MyCommand.Path` so no user-specific absolute paths are required.

## Safe Edit Paths
- Adjusting FFmpeg CRF, caption styling (`force_style`), or `ffprobe` fields in `assemble_ep001.ps1`.
- Updating narration timing or SAPI voice parameters in `generate_voiceover.py` while keeping 48 kHz mono WAV and valid SRT timestamp formatting (`_fmt_srt_ts`).

## Erosion Watchlist
- Hardcoded user-profile absolute paths or unquoted Windows paths passed to FFmpeg subtitle filters (FFmpeg `subtitles=` filter requires relative POSIX-style paths from `Push-Location $Root`).
- Dropping `-threads 2` or `-pix_fmt yuv420p` in `assemble_ep001.ps1` (breaks player compatibility or spikes CPU/RAM on Victus 15L).
- Capture scripts failing to terminate the ephemeral HTTP server or Playwright browser cleanly on error.
