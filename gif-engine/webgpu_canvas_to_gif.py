"""
CINEMA-FABRIC Playwright-to-GIF Bridge (webgpu_canvas_to_gif.py)
Target Environment: Windows 11 + AMD Radeon RX 6400 (D3D12 / Vulkan WebGPU)

Captures deterministic frames from a live WebGPU <canvas> via Playwright,
invoking an optional per-frame JS hook (`window.__CINEMA_FABRIC__.stepFrame`)
or capturing live animation frames, then encodes to a crisp animated GIF
via ffmpeg palettegen+paletteuse (or Pillow adaptive palette fallback)
and runs post-encode verification via code_gif_engine.verify_gif().
"""

from __future__ import annotations

import argparse
import base64
import io
import shutil
from pathlib import Path
from typing import List, Optional

from PIL import Image

from code_gif_engine import encode_gif_ffmpeg, encode_gif_pillow, verify_gif


def build_rx6400_chromium_args(backend: str = "d3d12") -> List[str]:
    """
    Chromium GPU launch flags tuned for Windows 11 + AMD Radeon RX 6400.
    Supports 'd3d12' (default ANGLE D3D11/DX12 WebGPU) or 'vulkan'.
    """
    base_args = [
        "--enable-unsafe-webgpu",
        "--ignore-gpu-blocklist",
        "--disable-gpu-sandbox",
        "--enable-gpu-rasterization",
        "--enable-zero-copy",
    ]
    if backend == "vulkan":
        base_args.extend([
            "--use-angle=vulkan",
            "--enable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE",
        ])
    else:
        base_args.extend([
            "--use-angle=d3d11",
            "--enable-features=WebGPUDeveloperFeatures",
        ])
    return base_args


def capture_webgpu_canvas_to_gif(
    url: str,
    out_gif: Path,
    selector: str = "canvas",
    total_frames: int = 48,
    fps: int = 12,
    backend: str = "d3d12",
    viewport_width: int = 1280,
    viewport_height: int = 720,
    deterministic_hook: Optional[str] = "__CINEMA_FABRIC__.stepFrame",
) -> dict:
    """
    Launch Playwright Chromium with RX 6400 WebGPU flags, step/capture
    `total_frames` from the target <canvas>, encode to GIF, and verify.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is required on the target machine: pip install playwright && playwright install chromium"
        ) from exc

    frames: List[Image.Image] = []
    console_errors: List[str] = []
    page_errors: List[str] = []
    viewer_result: Optional[dict] = None
    launch_args = build_rx6400_chromium_args(backend=backend)

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True, args=launch_args)
        page = browser.new_page(viewport={"width": viewport_width, "height": viewport_height})
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.goto(url, wait_until="networkidle")
        canvas = page.locator(selector).first
        canvas.wait_for(state="visible", timeout=15000)
        # Wait for async WebGPU preview completion if exposed
        page.wait_for_function(
            "() => window.__CINEMA_VIEWER_RESULT__ !== undefined || !navigator.gpu",
            timeout=20000,
        )
        viewer_result = page.evaluate("() => window.__CINEMA_VIEWER_RESULT__ || null")

        for frame_idx in range(total_frames):
            if deterministic_hook:
                page.evaluate(
                    """([hookPath, idx, total]) => {
                        const clean = hookPath.replace(/^window\\./, '').replace(/\\?/g, '');
                        const parts = clean.split('.');
                        let ctx = window;
                        for (let i = 0; i < parts.length - 1; i++) {
                            ctx = ctx ? ctx[parts[i]] : undefined;
                        }
                        const fn = ctx ? ctx[parts[parts.length - 1]] : undefined;
                        if (typeof fn === 'function') {
                            return fn.call(ctx, idx, total);
                        }
                        return null;
                    }""",
                    [deterministic_hook, frame_idx, total_frames],
                )

            data_url = page.evaluate(
                """(sel) => {
                    const el = document.querySelector(sel);
                    if (!el || typeof el.toDataURL !== 'function') return null;
                    try { return el.toDataURL('image/png'); } catch { return null; }
                }""",
                selector,
            )

            if data_url and data_url.startswith("data:image/png;base64,"):
                raw = base64.b64decode(data_url.split(",", 1)[1])
                img = Image.open(io.BytesIO(raw)).convert("RGB")
            else:
                png_bytes = canvas.screenshot(type="png")
                img = Image.open(io.BytesIO(png_bytes)).convert("RGB")

            frames.append(img)
            if not deterministic_hook:
                page.wait_for_timeout(int(1000 / max(1, fps)))

        browser.close()

    out_gif.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("ffmpeg") is not None:
        encode_gif_ffmpeg(frames, out_gif, fps=fps)
    else:
        encode_gif_pillow(frames, out_gif, fps=fps)

    report = verify_gif(out_gif, expected_frames=total_frames)
    report["console_errors"] = console_errors
    report["page_errors"] = page_errors
    if viewer_result is not None:
        report["adapter"] = viewer_result.get("adapter")
        report["isFallbackAdapter"] = viewer_result.get("isFallbackAdapter")
        report["gpu_errors"] = viewer_result.get("gpu_errors", [])
        if viewer_result.get("status") != "PASS" or viewer_result.get("gpu_errors") or console_errors or page_errors:
            raise RuntimeError(f"Live WebGPU capture failed validation: {report}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="CINEMA-FABRIC WebGPU Canvas-to-GIF Bridge (Win11 / RX 6400)")
    parser.add_argument("--url", required=True, help="Target WebGPU page URL (e.g. http://localhost:5173)")
    parser.add_argument("--selector", default="canvas", help="CSS selector for target WebGPU <canvas>")
    parser.add_argument("--frames", type=int, default=48, help="Exact frame count to capture")
    parser.add_argument("--fps", type=int, default=12, help="Output GIF framerate")
    parser.add_argument("--backend", choices=["d3d12", "vulkan"], default="d3d12", help="RX 6400 WebGPU backend")
    parser.add_argument("--out", default="cinema_fabric_capture.gif", help="Output GIF path")
    args = parser.parse_args()

    report = capture_webgpu_canvas_to_gif(
        url=args.url,
        out_gif=Path(args.out),
        selector=args.selector,
        total_frames=args.frames,
        fps=args.fps,
        backend=args.backend,
    )
    print(f"[VERIFIED] {report}")


if __name__ == "__main__":
    main()
