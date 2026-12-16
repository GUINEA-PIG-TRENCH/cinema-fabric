#!/usr/bin/env python3
"""Capture EP001 1920x1080 @ 60fps MP4 directly from live RX 6400 WebGPU viewer via ffmpeg pipe."""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import socketserver
import subprocess
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
PROJECTS_ROOT = ROOT.parent
EP_DIR = ROOT / "episodes" / "EP001"
SHOTS_PATH = EP_DIR / "shots.json"
OUT_MP4 = EP_DIR / "assets" / "raw" / "ep001_video.mp4"


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return


class QuietTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Capture EP001 WebGPU viewer to MP4 via pipe")
    parser.add_argument("--mode", choices=["pipe"], default="pipe")
    parser.add_argument("--fps", type=int, default=60)
    parser.add_argument("--duration", type=int, default=180)
    args = parser.parse_args()

    shots = json.loads(SHOTS_PATH.read_text(encoding="utf-8"))["shots"]
    OUT_MP4.parent.mkdir(parents=True, exist_ok=True)

    # Step 1: Capture 1920x1080 live RX 6400 WebGPU stepped keyframes via window.__CINEMA_FABRIC__.stepFrame
    keyframes: list[tuple[int, bytes]] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    steps_per_shot = 12
    handler = functools.partial(QuietHandler, directory=str(PROJECTS_ROOT))

    with QuietTCPServer(("127.0.0.1", 0), handler) as httpd:
        port = httpd.server_address[1]
        srv = threading.Thread(target=httpd.serve_forever, daemon=True)
        srv.start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    channel="msedge",
                    headless=True,
                    args=[
                        "--enable-unsafe-webgpu",
                        "--use-angle=d3d11",
                        "--enable-features=Vulkan",
                    ],
                )
                page = browser.new_page(viewport={"width": 1920, "height": 1080})
                page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                page.goto(
                    f"http://127.0.0.1:{port}/cinema-fabric/viewer/index.html",
                    wait_until="domcontentloaded",
                )
                page.wait_for_function(
                    "() => window.__CINEMA_VIEWER_RESULT__ !== undefined",
                    timeout=30000,
                )
                res = page.evaluate("() => window.__CINEMA_VIEWER_RESULT__")
                if (
                    res.get("status") != "PASS"
                    or res.get("isFallbackAdapter") is not False
                    or res.get("gpu_errors")
                    or console_errors
                    or page_errors
                ):
                    raise RuntimeError(
                        f"Live RX 6400 viewer failed validation: res={res}, console={console_errors}, page={page_errors}"
                    )
                print(f"  [GPU] adapter={res.get('adapter')} | isFallback={res.get('isFallbackAdapter')} | gpu_errors=0")

                total_frames = args.fps * args.duration
                total_steps = len(shots) * steps_per_shot
                assigned = 0
                global_step = 0
                for idx, shot in enumerate(shots):
                    if idx == len(shots) - 1:
                        shot_total = max(1, total_frames - assigned)
                    else:
                        shot_total = int(round(float(shot["duration_sec"]) * args.fps))
                    assigned += shot_total

                    base_rep, rem_rep = divmod(shot_total, steps_per_shot)
                    for sub in range(steps_per_shot):
                        rep = base_rep + (1 if sub < rem_rep else 0)
                        page.evaluate(
                            """([idx, shot, gStep, gTotal]) => {
                              if (window.__CINEMA_FABRIC__ && typeof window.__CINEMA_FABRIC__.stepFrame === 'function') {
                                window.__CINEMA_FABRIC__.stepFrame(gStep, gTotal);
                              }
                              let bar = document.getElementById('ep001-shot-banner');
                              if (!bar) {
                                bar = document.createElement('div');
                                bar.id = 'ep001-shot-banner';
                                bar.style.cssText = 'position:fixed;top:16px;right:24px;padding:8px 16px;background:#0d1422;border:2px solid #38bdf8;border-radius:8px;color:#38bdf8;font:700 16px/1.3 ui-monospace,monospace;z-index:9999;';
                                document.body.appendChild(bar);
                              }
                              bar.textContent = `EP001 · ${shot.shot_id} (${shot.act_id})`;
                              for (let i = 1; i <= 4; i++) {
                                const el = document.getElementById('d' + i);
                                if (el && el.parentElement) {
                                  el.parentElement.style.borderColor = (i === idx + 1) ? '#38bdf8' : '#253044';
                                  el.parentElement.style.boxShadow = (i === idx + 1) ? '0 0 0 2px rgba(56,189,248,0.4)' : 'none';
                                }
                              }
                            }""",
                            [idx, shot, global_step, total_steps],
                        )
                        png_bytes = page.screenshot(type="png", full_page=False)
                        keyframes.append((rep, png_bytes))
                        global_step += 1
                    print(f"  [CAPTURE] {shot['shot_id']}: {shot_total} frames ({steps_per_shot} stepped RX 6400 keyframes)")

                browser.close()
        finally:
            httpd.shutdown()

    if console_errors or page_errors:
        raise RuntimeError(f"Browser errors during capture: console={console_errors}, page={page_errors}")

    # Step 2: Pipe 1920x1080 PNG stream directly into ffmpeg (bounded threads for 8 GB RAM)
    ffmpeg_cmd = [
        "ffmpeg",
        "-y",
        "-loglevel",
        "error",
        "-f",
        "image2pipe",
        "-vcodec",
        "png",
        "-r",
        str(args.fps),
        "-i",
        "-",
        "-c:v",
        "libx264",
        "-preset",
        "ultrafast",
        "-crf",
        "20",
        "-pix_fmt",
        "yuv420p",
        "-threads",
        "2",
        "-movflags",
        "+faststart",
        str(OUT_MP4),
    ]
    proc = subprocess.Popen(ffmpeg_cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None
    try:
        for rep, png_bytes in keyframes:
            for _ in range(rep):
                proc.stdin.write(png_bytes)
        proc.stdin.close()
    except BrokenPipeError:
        pass
    stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"ffmpeg pipe exited {rc}: {stderr_out}")

    print(f"Wrote {OUT_MP4} ({OUT_MP4.stat().st_size:,} bytes, console_errors=0, page_errors=0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
