#!/usr/bin/env python3
"""
External Decoder Compatibility Check for FLUXFLIP polyglot GIF89a artifacts.

Independently decodes the exact same polyglot .gif using three distinct decoders:
  1. Pillow (PIL.Image): frame-by-frame RGBA SHA-256, frame count, duration, disposal
  2. FFmpeg (ffmpeg raw RGBA pipe + ffprobe): per-frame SHA-256, frame count, dimensions
  3. Headless Edge/Chromium (playwright msedge): <img> + createImageBitmap + WebCodecs
     ImageDecoder -> canvas RGBA per-frame SHA-256

Asserts identical frame count, dimensions, per-frame RGBA hashes, and zero decode errors
across all 3 decoders, logging exact per-decoder hashes and timing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional

from PIL import Image, ImageSequence
from playwright.sync_api import sync_playwright

DEFAULT_ARTIFACT = (
    Path(__file__).resolve().parent.parent
    / "gif-engine"
    / "output"
    / "ep001_double_pendulum_periodic_loop.gif"
)


@dataclass
class DecoderResult:
    decoder: str
    ok: bool
    width: int = 0
    height: int = 0
    frame_count: int = 0
    frame_sha256: List[str] = field(default_factory=list)
    durations_ms: List[Optional[int]] = field(default_factory=list)
    disposals: List[Optional[int]] = field(default_factory=list)
    elapsed_ms: float = 0.0
    extra: dict = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


def decode_pillow(gif_path: Path) -> DecoderResult:
    t0 = time.perf_counter()
    res = DecoderResult(decoder="pillow", ok=False)
    try:
        with Image.open(gif_path) as im:
            if im.format != "GIF":
                res.errors.append(f"Unexpected PIL format: {im.format}")
                return res
            width, height = im.size
            res.width = width
            res.height = height
            for idx, frame in enumerate(ImageSequence.Iterator(im)):
                dur = frame.info.get("duration")
                disp = getattr(frame, "disposal_method", frame.info.get("disposal"))
                rgba = frame.convert("RGBA")
                if rgba.size != (width, height):
                    res.errors.append(
                        f"Frame {idx} size {rgba.size} != logical screen {(width, height)}"
                    )
                    return res
                digest = hashlib.sha256(rgba.tobytes()).hexdigest()
                res.frame_sha256.append(digest)
                res.durations_ms.append(int(dur) if dur is not None else None)
                res.disposals.append(int(disp) if disp is not None else None)
            res.frame_count = len(res.frame_sha256)
            res.extra = {
                "pil_version": Image.__version__,
                "loop": im.info.get("loop"),
                "gif_version": im.info.get("version").decode("ascii", errors="replace")
                if isinstance(im.info.get("version"), bytes)
                else im.info.get("version"),
            }
            res.ok = res.frame_count > 0 and not res.errors
    except Exception as exc:
        res.errors.append(f"Pillow decode error: {exc}")
    finally:
        res.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


def decode_ffmpeg(gif_path: Path) -> DecoderResult:
    t0 = time.perf_counter()
    res = DecoderResult(decoder="ffmpeg", ok=False)
    try:
        probe = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=width,height,codec_name",
                "-of",
                "json",
                str(gif_path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if probe.returncode != 0:
            res.errors.append(f"ffprobe exited {probe.returncode}: {probe.stderr.strip()}")
            return res
        probe_data = json.loads(probe.stdout)
        streams = probe_data.get("streams", [])
        if not streams:
            res.errors.append("ffprobe returned no video streams")
            return res
        width = int(streams[0]["width"])
        height = int(streams[0]["height"])
        res.width = width
        res.height = height

        proc = subprocess.run(
            [
                "ffmpeg",
                "-v",
                "error",
                "-i",
                str(gif_path),
                "-fps_mode",
                "passthrough",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "rgba",
                "-",
            ],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            res.errors.append(
                f"ffmpeg exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
            return res
        if proc.stderr:
            stderr_txt = proc.stderr.decode("utf-8", errors="replace").strip()
            if stderr_txt:
                res.errors.append(f"ffmpeg stderr: {stderr_txt}")
                return res

        raw = proc.stdout
        frame_bytes = width * height * 4
        if frame_bytes <= 0 or len(raw) == 0:
            res.errors.append("ffmpeg produced empty RGBA output")
            return res
        if len(raw) % frame_bytes != 0:
            res.errors.append(
                f"ffmpeg output length {len(raw)} not divisible by frame size {frame_bytes}"
            )
            return res

        n_frames = len(raw) // frame_bytes
        for i in range(n_frames):
            chunk = raw[i * frame_bytes : (i + 1) * frame_bytes]
            res.frame_sha256.append(hashlib.sha256(chunk).hexdigest())
        res.frame_count = n_frames
        res.extra = {
            "codec_name": streams[0].get("codec_name"),
            "raw_rgba_bytes": len(raw),
        }
        res.ok = res.frame_count > 0 and not res.errors
    except Exception as exc:
        res.errors.append(f"FFmpeg decode error: {exc}")
    finally:
        res.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


def decode_msedge(gif_path: Path) -> DecoderResult:
    t0 = time.perf_counter()
    res = DecoderResult(decoder="msedge", ok=False)
    gif_bytes = gif_path.read_bytes()
    console_errors: List[str] = []
    page_errors: List[str] = []

    html = (
        "<!doctype html><html><head><meta charset='utf-8'></head>"
        "<body><img id='gif' alt='fluxflip'><canvas id='cv'></canvas></body></html>"
    )

    js_decode = """async (gifUrl) => {
      async function sha256Hex(u8) {
        const digest = await crypto.subtle.digest('SHA-256', u8);
        return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
      }

      const resp = await fetch(gifUrl);
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      const buf = await resp.arrayBuffer();
      const blob = new Blob([buf], { type: 'image/gif' });

      // 1) <img> element render & decode check
      const img = document.getElementById('gif');
      img.src = gifUrl;
      await img.decode();
      if (!img.complete || img.naturalWidth === 0 || img.naturalHeight === 0) {
        throw new Error('<img> failed to decode');
      }

      const canvas = document.getElementById('cv');
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });

      // 2) createImageBitmap -> canvas RGBA check (frame 0)
      const bmp = await createImageBitmap(blob);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(bmp, 0, 0);
      const bmpHash = await sha256Hex(ctx.getImageData(0, 0, canvas.width, canvas.height).data);
      const bmpW = bmp.width;
      const bmpH = bmp.height;
      bmp.close();

      // 3) Full animated frame-by-frame decode via Chromium WebCodecs ImageDecoder
      if (typeof ImageDecoder === 'undefined') {
        throw new Error('ImageDecoder API unavailable in this Chromium/Edge build');
      }
      const decoder = new ImageDecoder({ data: buf, type: 'image/gif' });
      await decoder.tracks.ready;
      await decoder.completed;
      const track = decoder.tracks.selectedTrack;
      const frameCount = track.frameCount;
      const frameHashes = [];
      const durationsMs = [];

      for (let i = 0; i < frameCount; i++) {
        const { image } = await decoder.decode({ frameIndex: i });
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(image, 0, 0);
        const rgba = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
        frameHashes.push(await sha256Hex(rgba));
        durationsMs.push(image.duration != null ? Math.round(image.duration / 1000) : null);
        image.close();
      }
      decoder.close();

      return {
        width: img.naturalWidth,
        height: img.naturalHeight,
        bmpWidth: bmpW,
        bmpHeight: bmpH,
        bmpFrame0Sha256: bmpHash,
        frameCount,
        frameHashes,
        durationsMs,
        imgComplete: img.complete,
      };
    }"""

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="msedge", headless=True)
            browser_version = browser.version
            try:
                context = browser.new_context()
                page = context.new_page()
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text)
                    if msg.type == "error"
                    else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                page.route(
                    "https://fluxflip.local/index.html",
                    lambda route: route.fulfill(
                        status=200, content_type="text/html", body=html
                    ),
                )
                page.route(
                    "https://fluxflip.local/artifact.gif",
                    lambda route: route.fulfill(
                        status=200, content_type="image/gif", body=gif_bytes
                    ),
                )

                page.goto("https://fluxflip.local/index.html", wait_until="load")
                out = page.evaluate(js_decode, "https://fluxflip.local/artifact.gif")

                res.width = int(out["width"])
                res.height = int(out["height"])
                res.frame_count = int(out["frameCount"])
                res.frame_sha256 = list(out["frameHashes"])
                res.durations_ms = list(out["durationsMs"])
                res.extra = {
                    "msedge_version": browser_version,
                    "img_complete": out["imgComplete"],
                    "createImageBitmap_size": [out["bmpWidth"], out["bmpHeight"]],
                    "createImageBitmap_frame0_sha256": out["bmpFrame0Sha256"],
                    "createImageBitmap_matches_frame0": (
                        len(res.frame_sha256) > 0
                        and out["bmpFrame0Sha256"] == res.frame_sha256[0]
                    ),
                }

                if out["bmpWidth"] != res.width or out["bmpHeight"] != res.height:
                    res.errors.append(
                        f"createImageBitmap size {(out['bmpWidth'], out['bmpHeight'])} != <img> {(res.width, res.height)}"
                    )
                if not res.extra["createImageBitmap_matches_frame0"]:
                    res.errors.append("createImageBitmap frame 0 SHA-256 != ImageDecoder frame 0")
                if console_errors:
                    res.errors.extend(f"console.error: {e}" for e in console_errors)
                if page_errors:
                    res.errors.extend(f"pageerror: {e}" for e in page_errors)

                res.ok = res.frame_count > 0 and not res.errors
                context.close()
            finally:
                browser.close()
    except Exception as exc:
        res.errors.append(f"Headless msedge decode error: {exc}")
    finally:
        res.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


def main() -> int:
    parser = argparse.ArgumentParser(
        description="External 3-decoder compatibility check for FLUXFLIP polyglot GIFs."
    )
    parser.add_argument(
        "artifact",
        nargs="?",
        default=str(DEFAULT_ARTIFACT),
        help="Path to polyglot GIF artifact (default: ep001_double_pendulum_periodic_loop.gif)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args()

    gif_path = Path(args.artifact).resolve()
    if not gif_path.is_file():
        print(f"FAIL | Artifact not found: {gif_path}", file=sys.stderr)
        return 2

    artifact_sha256 = hashlib.sha256(gif_path.read_bytes()).hexdigest()
    artifact_bytes = gif_path.stat().st_size

    results = [
        decode_pillow(gif_path),
        decode_ffmpeg(gif_path),
        decode_msedge(gif_path),
    ]

    failures: List[str] = []
    for r in results:
        if not r.ok or r.errors:
            failures.append(f"{r.decoder}: decode failed ({'; '.join(r.errors) or 'unknown'})")

    if not failures:
        ref = results[0]
        for r in results[1:]:
            if r.frame_count != ref.frame_count:
                failures.append(
                    f"frame_count mismatch: {ref.decoder}={ref.frame_count} vs {r.decoder}={r.frame_count}"
                )
            if (r.width, r.height) != (ref.width, ref.height):
                failures.append(
                    f"dimensions mismatch: {ref.decoder}={(ref.width, ref.height)} vs {r.decoder}={(r.width, r.height)}"
                )
            if r.frame_sha256 != ref.frame_sha256:
                mismatched = [
                    i
                    for i, (a, b) in enumerate(zip(ref.frame_sha256, r.frame_sha256))
                    if a != b
                ]
                failures.append(
                    f"per-frame RGBA SHA-256 mismatch between {ref.decoder} and {r.decoder} at frames {mismatched[:5]}"
                )

    passed = len(failures) == 0

    if args.json:
        payload = {
            "passed": passed,
            "artifact": str(gif_path),
            "artifact_bytes": artifact_bytes,
            "artifact_sha256": artifact_sha256,
            "failures": failures,
            "decoders": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
        return 0 if passed else 1

    print("=" * 78)
    print("FLUXFLIP EXTERNAL DECODER COMPATIBILITY CHECK")
    print("=" * 78)
    print(f"Artifact : {gif_path.name} ({artifact_bytes} bytes)")
    print(f"SHA-256  : {artifact_sha256}")
    print("-" * 78)
    for r in results:
        status = "PASS" if r.ok else "FAIL"
        print(
            f"[{status}] {r.decoder:<8} | {r.width}x{r.height} | frames={r.frame_count} "
            f"| errors={len(r.errors)} | time={r.elapsed_ms:.2f} ms"
        )
        if r.durations_ms:
            uniq_dur = sorted({d for d in r.durations_ms if d is not None})
            print(f"         durations_ms={uniq_dur} (count={len(r.durations_ms)})")
        if r.disposals:
            uniq_disp = sorted({d for d in r.disposals if d is not None})
            print(f"         disposals={uniq_disp}")
        if r.extra:
            print(f"         meta={json.dumps(r.extra)}")
        for i, h in enumerate(r.frame_sha256):
            print(f"         frame[{i:02d}] sha256={h}")
        for err in r.errors:
            print(f"         ERROR: {err}")
    print("-" * 78)
    if passed:
        ref = results[0]
        print(
            f"OVERALL: PASS | 3/3 decoders matched ({ref.width}x{ref.height}, "
            f"{ref.frame_count} frames, 24/24 bit-identical RGBA SHA-256, 0 errors)"
            if ref.frame_count == 24
            else f"OVERALL: PASS | 3/3 decoders matched ({ref.width}x{ref.height}, "
            f"{ref.frame_count} frames, {ref.frame_count}/{ref.frame_count} bit-identical RGBA SHA-256, 0 errors)"
        )
        return 0

    print("OVERALL: FAIL")
    for f in failures:
        print(f"  - {f}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
