#!/usr/bin/env python3
"""Generate EP001 voiceover WAV from episodes/EP001/shots.json using Windows SAPI + stdlib wave."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EP_DIR = ROOT / "episodes" / "EP001"
SHOTS_PATH = EP_DIR / "shots.json"
OUT_WAV = EP_DIR / "assets" / "raw" / "ep001_voiceover.wav"
OUT_SRT = EP_DIR / "narration" / "ep001_captions.srt"

TARGET_RATE = 48000
TARGET_CHANNELS = 1
TARGET_SAMPLE_WIDTH = 2  # 16-bit PCM


def synthesize_sapi_wav(text: str, wav_path: Path) -> None:
    safe_text = text.replace("'", "''")
    ps = (
        "Add-Type -AssemblyName System.Speech; "
        "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
        "$s.Rate = 0; "
        f"$s.SetOutputToWaveFile('{wav_path}'); "
        f"$s.Speak('{safe_text}'); "
        "$s.Dispose();"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or not wav_path.is_file():
        raise RuntimeError(f"SAPI TTS failed: {proc.stderr.strip()}")


def resample_to_48k_mono(src_wav: Path, dst_wav: Path) -> bytes:
    proc = subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-loglevel",
            "error",
            "-i",
            str(src_wav),
            "-ar",
            str(TARGET_RATE),
            "-ac",
            str(TARGET_CHANNELS),
            "-sample_fmt",
            "s16",
            str(dst_wav),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ffmpeg resample failed: {proc.stderr.strip()}")
    with wave.open(str(dst_wav), "rb") as w:
        return w.readframes(w.getnframes())


def _fmt_srt_ts(seconds: float) -> str:
    ms_total = int(round(seconds * 1000.0))
    hrs, rem = divmod(ms_total, 3_600_000)
    mins, rem = divmod(rem, 60_000)
    secs, ms = divmod(rem, 1000)
    return f"{hrs:02d}:{mins:02d}:{secs:02d},{ms:03d}"


def main() -> int:
    shots_doc = json.loads(SHOTS_PATH.read_text(encoding="utf-8"))
    shots = shots_doc["shots"]
    OUT_WAV.parent.mkdir(parents=True, exist_ok=True)
    OUT_SRT.parent.mkdir(parents=True, exist_ok=True)

    bytes_per_sec = TARGET_RATE * TARGET_CHANNELS * TARGET_SAMPLE_WIDTH
    pcm_chunks: list[bytes] = []
    srt_entries: list[str] = []
    cursor_sec = 0.0

    with tempfile.TemporaryDirectory(prefix="ep001_tts_") as tmp:
        tmp_dir = Path(tmp)
        for idx, shot in enumerate(shots):
            dur_sec = float(shot["duration_sec"])
            target_bytes = int(round(dur_sec * bytes_per_sec))
            target_bytes -= target_bytes % (TARGET_CHANNELS * TARGET_SAMPLE_WIDTH)

            raw_wav = tmp_dir / f"shot_{idx}_raw.wav"
            norm_wav = tmp_dir / f"shot_{idx}_48k.wav"
            narration = f"Shot {idx + 1}. {shot['narration']}"
            synthesize_sapi_wav(narration, raw_wav)
            pcm = resample_to_48k_mono(raw_wav, norm_wav)

            lead_bytes = int(0.5 * bytes_per_sec)
            lead_bytes -= lead_bytes % 2
            segment = (b"\x00" * lead_bytes) + pcm
            if len(segment) > target_bytes:
                segment = segment[:target_bytes]
            elif len(segment) < target_bytes:
                segment = segment + (b"\x00" * (target_bytes - len(segment)))
            pcm_chunks.append(segment)

            speech_sec = len(pcm) / bytes_per_sec
            sub_start = cursor_sec + 0.5
            sub_end = min(cursor_sec + dur_sec - 0.25, sub_start + max(speech_sec, 4.0))
            srt_entries.append(
                f"{idx + 1}\n{_fmt_srt_ts(sub_start)} --> {_fmt_srt_ts(sub_end)}\n"
                f"[{shot['shot_id']}] {shot['narration']}\n"
            )
            cursor_sec += dur_sec
            print(f"  [TTS] {shot['shot_id']}: {dur_sec:.1f}s ({speech_sec:.2f}s speech)")

    full_pcm = b"".join(pcm_chunks)
    with wave.open(str(OUT_WAV), "wb") as out:
        out.setnchannels(TARGET_CHANNELS)
        out.setsampwidth(TARGET_SAMPLE_WIDTH)
        out.setframerate(TARGET_RATE)
        out.writeframes(full_pcm)

    OUT_SRT.write_text("\n".join(srt_entries), encoding="utf-8")
    total_sec = len(full_pcm) / bytes_per_sec
    print(f"Wrote {OUT_WAV} ({total_sec:.2f}s, {OUT_WAV.stat().st_size:,} bytes)")
    print(f"Wrote {OUT_SRT} ({len(srt_entries)} caption cues)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
