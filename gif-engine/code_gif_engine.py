"""
Deterministic, Code-Invoked GIF Generation Engine (code_gif_engine.py)

Every frame strictly invokes an executable Python/WebGPU-aligned kernel via:
    invoke_frame(frame_idx: int, total_frames: int, state: dict) -> FramePayload

Zero AI-hallucinated imagery: all plots, bitflags, matrices, hashes, telemetry,
and executing source code are computed deterministically per frame and rendered
with Pillow + ffmpeg palettegen/paletteuse (or Pillow adaptive palette fallback).
"""

from __future__ import annotations

import inspect
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageSequence

# ---------------------------------------------------------------------------
# Color Palette (High-Contrast Dark Engineering HUD)
# ---------------------------------------------------------------------------
BG_DARK = (11, 15, 23)        # #0B0F17
PANEL_BG = (17, 24, 39)       # #111827
PANEL_ALT = (22, 31, 48)      # #161F30
BORDER = (38, 52, 74)         # #26344A
TEXT_PRIMARY = (226, 232, 240)  # #E2E8F0
TEXT_MUTED = (148, 163, 184)    # #94A3B8
TEXT_DIM = (100, 116, 139)      # #64748B

CYAN = (56, 189, 248)         # #38BDF8
EMERALD = (16, 185, 129)      # #10B981
AMBER = (245, 158, 11)        # #F59E0B
CRIMSON = (239, 68, 68)       # #EF4444
VIOLET = (167, 139, 250)      # #A78BFA
GRID_LINE = (30, 41, 59)      # #1E293B


def _find_font(candidates: List[str], size: int) -> ImageFont.FreeTypeFont:
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


class FontPack:
    def __init__(self) -> None:
        mono_reg = [
            "/usr/share/fonts/truetype/remy-style-packs/RobotoMono-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "C:/Windows/Fonts/consola.ttf",
        ]
        mono_bold = [
            "/usr/share/fonts/truetype/remy-style-packs/RobotoMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "C:/Windows/Fonts/consolab.ttf",
        ]
        sans_bold = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
        ]
        sans_reg = [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
        ]
        self.title = _find_font(sans_bold, 18)
        self.subtitle = _find_font(mono_reg, 12)
        self.section = _find_font(sans_bold, 13)
        self.mono = _find_font(mono_reg, 12)
        self.mono_sm = _find_font(mono_reg, 11)
        self.mono_bold = _find_font(mono_bold, 12)
        self.mono_lg = _find_font(mono_bold, 14)
        self.sans_sm = _find_font(sans_reg, 11)


FONTS = FontPack()


@dataclass
class FramePayload:
    """Strict output contract for every invoked frame."""
    image: Image.Image
    telemetry: Dict[str, str]
    assertions_passed: bool
    active_line: int = 0
    error_count: int = 0
    notes: List[str] = field(default_factory=list)


InvokeFrameFn = Callable[[int, int, dict], FramePayload]


class TelemetryHUD:
    """Reusable deterministic 960x540 engineering HUD renderer."""

    def __init__(self, width: int = 960, height: int = 540) -> None:
        self.width = width
        self.height = height

    def new_canvas(self) -> Tuple[Image.Image, ImageDraw.ImageDraw]:
        img = Image.new("RGB", (self.width, self.height), BG_DARK)
        draw = ImageDraw.Draw(img)
        return img, draw

    def draw_header(
        self,
        draw: ImageDraw.ImageDraw,
        title: str,
        subtitle: str,
        frame_idx: int,
        total_frames: int,
        status_text: str = "VERIFIED 0 ERR",
        status_ok: bool = True,
    ) -> None:
        draw.rectangle([12, 10, self.width - 12, 54], fill=PANEL_BG, outline=BORDER, width=1)
        draw.text((24, 16), title, font=FONTS.title, fill=TEXT_PRIMARY)
        draw.text((24, 37), subtitle, font=FONTS.subtitle, fill=TEXT_MUTED)

        # Frame counter badge
        frame_str = f"FRAME {frame_idx + 1:03d}/{total_frames:03d}"
        draw.rectangle([self.width - 285, 18, self.width - 170, 46], fill=PANEL_ALT, outline=BORDER, width=1)
        draw.text((self.width - 275, 25), frame_str, font=FONTS.mono_bold, fill=CYAN)

        # Status badge
        badge_col = EMERALD if status_ok else CRIMSON
        badge_bg = (14, 48, 38) if status_ok else (58, 20, 24)
        draw.rectangle([self.width - 160, 18, self.width - 22, 46], fill=badge_bg, outline=badge_col, width=1)
        draw.text((self.width - 150, 25), status_text[:16], font=FONTS.mono_bold, fill=badge_col)

    def draw_panel(
        self,
        draw: ImageDraw.ImageDraw,
        box: Tuple[int, int, int, int],
        title: str,
        accent: Tuple[int, int, int] = CYAN,
    ) -> Tuple[int, int, int, int]:
        x0, y0, x1, y1 = box
        draw.rectangle([x0, y0, x1, y1], fill=PANEL_BG, outline=BORDER, width=1)
        draw.rectangle([x0, y0, x1, y0 + 24], fill=PANEL_ALT, outline=BORDER, width=1)
        draw.rectangle([x0, y0, x0 + 4, y0 + 24], fill=accent)
        draw.text((x0 + 12, y0 + 5), title, font=FONTS.section, fill=TEXT_PRIMARY)
        return (x0 + 10, y0 + 30, x1 - 10, y1 - 8)

    def draw_code_panel(
        self,
        draw: ImageDraw.ImageDraw,
        box: Tuple[int, int, int, int],
        fn_or_source: object,
        active_rel_line: int = -1,
        title: str = "EXECUTING KERNEL (LIVE)",
    ) -> None:
        inner = self.draw_panel(draw, box, title, accent=VIOLET)
        x0, y0, x1, y1 = inner
        if isinstance(fn_or_source, str):
            lines = fn_or_source.strip("\n").splitlines()
        else:
            lines = inspect.getsource(fn_or_source).strip("\n").splitlines()

        max_lines = max(1, (y1 - y0) // 15)
        start = 0
        if active_rel_line >= max_lines:
            start = min(len(lines) - max_lines, active_rel_line - max_lines // 2)
        visible = lines[start : start + max_lines]

        for idx, raw_line in enumerate(visible):
            line_no = start + idx + 1
            ry = y0 + idx * 15
            is_active = (start + idx) == active_rel_line
            if is_active:
                draw.rectangle([x0 - 4, ry - 1, x1 + 4, ry + 13], fill=(34, 48, 74))
                draw.rectangle([x0 - 4, ry - 1, x0 - 1, ry + 13], fill=CYAN)

            num_str = f"{line_no:02d}"
            draw.text((x0, ry), num_str, font=FONTS.mono_sm, fill=CYAN if is_active else TEXT_DIM)
            trimmed = raw_line[:52]
            col = TEXT_PRIMARY if is_active else (186, 198, 214)
            if trimmed.lstrip().startswith("#"):
                col = TEXT_DIM
            elif trimmed.lstrip().startswith("def ") or trimmed.lstrip().startswith("return "):
                col = VIOLET
            draw.text((x0 + 22, ry), trimmed, font=FONTS.mono_sm, fill=col)

    def draw_telemetry_panel(
        self,
        draw: ImageDraw.ImageDraw,
        box: Tuple[int, int, int, int],
        telemetry: Dict[str, str],
        title: str = "LIVE TELEMETRY & ASSERTIONS",
    ) -> None:
        inner = self.draw_panel(draw, box, title, accent=EMERALD)
        x0, y0, x1, y1 = inner
        row_h = 18
        for i, (k, v) in enumerate(telemetry.items()):
            ry = y0 + i * row_h
            if ry + row_h > y1:
                break
            draw.text((x0, ry), f"{k}:", font=FONTS.mono_sm, fill=TEXT_MUTED)
            val_col = TEXT_PRIMARY
            if "PASS" in v or "VALID" in v or "CLEAN" in v:
                val_col = EMERALD
            elif "COLLISION" in v or "DRIFT" in v or "DIRTY" in v or "FAIL" in v:
                val_col = AMBER
            draw.text((x0 + 130, ry), v[:34], font=FONTS.mono_bold, fill=val_col)


# ---------------------------------------------------------------------------
# GIF Encoding & Verification
# ---------------------------------------------------------------------------

def encode_gif_ffmpeg(
    frames: List[Image.Image],
    out_path: Path,
    fps: int = 12,
    stats_mode: str = "diff",
) -> None:
    """High-clarity GIF encoding using ffmpeg palettegen + paletteuse."""
    with tempfile.TemporaryDirectory(prefix="code_gif_") as tmpdir:
        tmp = Path(tmpdir)
        for i, frame in enumerate(frames):
            frame.convert("RGB").save(tmp / f"frame_{i:04d}.png", format="PNG")

        palette_path = tmp / "palette.png"
        input_pattern = str(tmp / "frame_%04d.png")

        cmd_pal = [
            "ffmpeg", "-y", "-loglevel", "error",
            "-framerate", str(fps),
            "-i", input_pattern,
            "-vf", f"palettegen=max_colors=256:stats_mode={stats_mode}",
            str(palette_path),
        ]
        subprocess.run(cmd_pal, check=True)

        cmd_gif = [
            "ffmpeg", "-y", "-loglevel", "error",
            "-framerate", str(fps),
            "-i", input_pattern,
            "-i", str(palette_path),
            "-lavfi", "paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle",
            "-loop", "0",
            str(out_path),
        ]
        subprocess.run(cmd_gif, check=True)


def encode_gif_pillow(
    frames: List[Image.Image],
    out_path: Path,
    fps: int = 12,
) -> None:
    """Fallback deterministic GIF encoder using Pillow adaptive palette."""
    duration_ms = max(20, int(round(1000.0 / fps)))
    paletted = [
        f.convert("RGB").quantize(colors=256, method=Image.Quantize.MEDIANCUT)
        for f in frames
    ]
    paletted[0].save(
        out_path,
        save_all=True,
        append_images=paletted[1:],
        optimize=False,
        duration=duration_ms,
        loop=0,
    )


def verify_gif(out_path: Path, expected_frames: int) -> dict:
    """Independently verify non-zero file size, exact frame count, and pixel variance."""
    if not out_path.exists():
        raise FileNotFoundError(f"Missing GIF output: {out_path}")
    size_bytes = out_path.stat().st_size
    if size_bytes <= 0:
        raise ValueError(f"GIF is empty (0 bytes): {out_path}")

    with Image.open(out_path) as im:
        frames = [frame.copy().convert("RGB") for frame in ImageSequence.Iterator(im)]
        actual_frames = len(frames)
        width, height = im.size

    if actual_frames != expected_frames:
        raise AssertionError(
            f"Frame count mismatch for {out_path.name}: expected {expected_frames}, got {actual_frames}"
        )

    arr0 = np.asarray(frames[0], dtype=np.int16)
    arr_last = np.asarray(frames[-1], dtype=np.int16)
    mean_diff = float(np.mean(np.abs(arr0 - arr_last)))
    if mean_diff <= 0.0:
        raise AssertionError(f"GIF frames are identical (zero motion): {out_path.name}")

    return {
        "file": str(out_path),
        "bytes": size_bytes,
        "frames": actual_frames,
        "resolution": f"{width}x{height}",
        "motion_delta": round(mean_diff, 3),
        "errors": 0,
    }


def render_kernel_to_gif(
    invoke_frame: InvokeFrameFn,
    out_path: str | Path,
    total_frames: int = 48,
    fps: int = 12,
    initial_state: Optional[dict] = None,
    encoder: str = "auto",
) -> dict:
    """
    Execute a deterministic kernel frame-by-frame under the strict
    invoke_frame(frame_idx, total_frames, state) contract, encode to GIF,
    and run post-encode verification.
    """
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    state: dict = dict(initial_state) if initial_state is not None else {}

    frames: List[Image.Image] = []
    total_errors = 0

    for frame_idx in range(total_frames):
        payload = invoke_frame(frame_idx, total_frames, state)
        if not isinstance(payload, FramePayload):
            raise TypeError(f"invoke_frame must return FramePayload, got {type(payload)}")
        total_errors += payload.error_count
        frames.append(payload.image)

    if total_errors > 0:
        raise RuntimeError(f"Kernel reported {total_errors} execution errors")

    use_ffmpeg = (encoder == "ffmpeg") or (encoder == "auto" and shutil.which("ffmpeg") is not None)
    if use_ffmpeg:
        encode_gif_ffmpeg(frames, out, fps=fps)
    else:
        encode_gif_pillow(frames, out, fps=fps)

    report = verify_gif(out, expected_frames=total_frames)
    report["encoder"] = "ffmpeg(palettegen+paletteuse)" if use_ffmpeg else "pillow(adaptive)"
    return report
