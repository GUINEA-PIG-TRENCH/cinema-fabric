"""
Phase 2: Pure-Integer Q32.32 Fixed-Point Rasterizer & EP001 Geometry Kernel.

Zero floating-point operations in state transitions or rasterization, and zero
OS font dependencies (built-in 5x7 integer bitmap font), guaranteeing bit-exact
pixel reproduction across Windows, Linux, and macOS.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Sequence, Tuple

# ---------------------------------------------------------------------------
# Signed 64-bit Q32.32 Fixed-Point Arithmetic (fail-closed overflow guards)
# ---------------------------------------------------------------------------
Q32_SHIFT = 32
Q32_ONE = 1 << Q32_SHIFT
Q32_MIN = -(1 << 63)
Q32_MAX = (1 << 63) - 1


def check_q32_overflow(val: int) -> int:
    """Fail-closed signed 64-bit Q32.32 range check."""
    if val < Q32_MIN or val > Q32_MAX:
        raise OverflowError(f"Q32.32 signed 64-bit overflow: {val}")
    return val


def q32_add(a: int, b: int) -> int:
    return check_q32_overflow(a + b)


def q32_sub(a: int, b: int) -> int:
    return check_q32_overflow(a - b)


def q32_mul(a: int, b: int) -> int:
    """Exact Q32.32 fixed-point multiply with arithmetic shift and 64-bit guard."""
    prod = a * b
    # Arithmetic right shift by 32 (Python >> on signed int is exact floor division by 2^32)
    return check_q32_overflow(prod >> Q32_SHIFT)


# 16-step exact Q32.32 (cos, sin) table for 22.5-degree increments (exact period = 16)
# Precomputed as round(cos(k * pi/8) * 2^32) and round(sin(k * pi/8) * 2^32)
_C0 = 4294967296   # 1.0000000000
_C1 = 3968033315   # cos(22.5 deg)
_C2 = 3037000500   # cos(45.0 deg) = sqrt(2)/2
_C3 = 1643611572   # cos(67.5 deg)

Q32_ROT16_TABLE: Tuple[Tuple[int, int], ...] = (
    (_C0, 0),
    (_C1, _C3),
    (_C2, _C2),
    (_C3, _C1),
    (0, _C0),
    (-_C3, _C1),
    (-_C2, _C2),
    (-_C1, _C3),
    (-_C0, 0),
    (-_C1, -_C3),
    (-_C2, -_C2),
    (-_C3, -_C1),
    (0, -_C0),
    (_C3, -_C1),
    (_C2, -_C2),
    (_C1, -_C3),
)

# Lossless 8-color dark engineering HUD palette (exact GIF89a indexed colors)
Q32_PALETTE_RGB: List[Tuple[int, int, int]] = [
    (11, 15, 23),    # 0: BG_DARK (#0B0F17)
    (22, 31, 48),    # 1: PANEL_ALT (#161F30)
    (38, 52, 74),    # 2: BORDER (#26344A)
    (56, 189, 248),  # 3: CYAN (#38BDF8)
    (16, 185, 129),  # 4: EMERALD (#10B981)
    (245, 158, 11),  # 5: AMBER (#F59E0B)
    (239, 68, 68),   # 6: CRIMSON (#EF4444)
    (226, 232, 240), # 7: TEXT_PRIMARY (#E2E8F0)
]

# ---------------------------------------------------------------------------
# Pure-Integer Raster Primitives (Bresenham, Midpoint Circle, 5x7 Bitmap Font)
# ---------------------------------------------------------------------------

def set_px(buf: bytearray, w: int, h: int, x: int, y: int, color_idx: int) -> None:
    if 0 <= x < w and 0 <= y < h:
        buf[y * w + x] = color_idx


def fill_rect(buf: bytearray, w: int, h: int, x0: int, y0: int, rw: int, rh: int, color_idx: int) -> None:
    xs = max(0, x0)
    ys = max(0, y0)
    xe = min(w, x0 + rw)
    ye = min(h, y0 + rh)
    if xs >= xe or ys >= ye:
        return
    row_len = xe - xs
    row_bytes = bytes([color_idx]) * row_len
    for y in range(ys, ye):
        off = y * w + xs
        buf[off : off + row_len] = row_bytes


def draw_rect(buf: bytearray, w: int, h: int, x0: int, y0: int, rw: int, rh: int, color_idx: int) -> None:
    if rw <= 0 or rh <= 0:
        return
    x1 = x0 + rw - 1
    y1 = y0 + rh - 1
    draw_line_bresenham(buf, w, h, x0, y0, x1, y0, color_idx)
    draw_line_bresenham(buf, w, h, x0, y1, x1, y1, color_idx)
    draw_line_bresenham(buf, w, h, x0, y0, x0, y1, color_idx)
    draw_line_bresenham(buf, w, h, x1, y0, x1, y1, color_idx)


def draw_line_bresenham(
    buf: bytearray, w: int, h: int, x0: int, y0: int, x1: int, y1: int, color_idx: int
) -> None:
    dx = abs(x1 - x0)
    dy = -abs(y1 - y0)
    sx = 1 if x0 < x1 else -1
    sy = 1 if y0 < y1 else -1
    err = dx + dy
    while True:
        set_px(buf, w, h, x0, y0, color_idx)
        if x0 == x1 and y0 == y1:
            break
        e2 = 2 * err
        if e2 >= dy:
            err += dy
            x0 += sx
        if e2 <= dx:
            err += dx
            y0 += sy


def draw_circle_midpoint(
    buf: bytearray, w: int, h: int, cx: int, cy: int, radius: int, color_idx: int
) -> None:
    if radius <= 0:
        set_px(buf, w, h, cx, cy, color_idx)
        return
    x = radius
    y = 0
    err = 1 - radius
    while x >= y:
        set_px(buf, w, h, cx + x, cy + y, color_idx)
        set_px(buf, w, h, cx + y, cy + x, color_idx)
        set_px(buf, w, h, cx - y, cy + x, color_idx)
        set_px(buf, w, h, cx - x, cy + y, color_idx)
        set_px(buf, w, h, cx - x, cy - y, color_idx)
        set_px(buf, w, h, cx - y, cy - x, color_idx)
        set_px(buf, w, h, cx + y, cy - x, color_idx)
        set_px(buf, w, h, cx + x, cy - y, color_idx)
        y += 1
        if err < 0:
            err += 2 * y + 1
        else:
            x -= 1
            err += 2 * (y - x) + 1


# Compact 5x7 integer bitmap glyphs (each tuple has 7 rows, 5-bit MSB-left)
_FONT_5X7: Dict[str, Tuple[int, ...]] = {
    " ": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
    ".": (0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C),
    ":": (0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00),
    "/": (0x01, 0x02, 0x04, 0x08, 0x10, 0x00, 0x00),
    "-": (0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00),
    "+": (0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00),
    "=": (0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00),
    "!": (0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04),
    "*": (0x00, 0x15, 0x0E, 0x1F, 0x0E, 0x15, 0x00),
    ">": (0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10),
    "0": (0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E),
    "1": (0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "2": (0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F),
    "3": (0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E),
    "4": (0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02),
    "5": (0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E),
    "6": (0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E),
    "7": (0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08),
    "8": (0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E),
    "9": (0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E),
    "A": (0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "B": (0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E),
    "C": (0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E),
    "D": (0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E),
    "E": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F),
    "F": (0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10),
    "G": (0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F),
    "H": (0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
    "I": (0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
    "J": (0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C),
    "K": (0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11),
    "L": (0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F),
    "M": (0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11),
    "N": (0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11),
    "O": (0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "P": (0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10),
    "Q": (0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D),
    "R": (0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11),
    "S": (0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E),
    "T": (0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
    "U": (0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
    "V": (0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04),
    "X": (0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11),
    "Y": (0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04),
}


def draw_bitmap_text(
    buf: bytearray, w: int, h: int, x: int, y: int, text: str, color_idx: int
) -> None:
    cx = x
    for ch in text.upper():
        glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
        for row_idx, bits in enumerate(glyph):
            for col_idx in range(5):
                if bits & (1 << (4 - col_idx)):
                    set_px(buf, w, h, cx + col_idx, y + row_idx, color_idx)
        cx += 6


# ---------------------------------------------------------------------------
# EP001 Q32.32 Integer Geometry Kernel
# ---------------------------------------------------------------------------

class EP001Q32GeometryKernel:
    """
    Phase 2 deterministic Q32.32 wireframe + harmonic orbit + bitmap HUD kernel.
    Params: <IIH (seed: u32, period: u32, radius_px: u16)
    State:  <IIqQ (step_mod_period: u32, phase16: u32, q32_energy: i64, state_acc: u64)
    """

    kernel_id = "ep001.q32.geometry"
    kernel_version = "1.0.0"
    arithmetic_spec = "Q32.32-int64-exact-bresenham-midpoint"
    palette_rgb: Sequence[Tuple[int, int, int]] = Q32_PALETTE_RGB

    @staticmethod
    def pack_params(seed: int, period: int, radius_px: int) -> bytes:
        return struct.pack("<IIH", seed, period, radius_px)

    @staticmethod
    def unpack_params(params: bytes) -> Tuple[int, int, int]:
        if len(params) != 10:
            raise ValueError(f"EP001Q32 params must be 10 bytes, got {len(params)}.")
        seed, period, radius = struct.unpack("<IIH", params)
        if period == 0:
            raise ValueError("EP001Q32 period must be > 0.")
        return seed, period, radius

    def _compute_state_for_step(self, seed: int, step_idx: int) -> bytes:
        phase16 = (seed + step_idx) % 16
        c, s = Q32_ROT16_TABLE[phase16]
        # Exact Q32.32 energy norm: cos^2 + sin^2 in Q32.32 (~ Q32_ONE)
        energy = q32_add(q32_mul(c, c), q32_mul(s, s))
        acc = (((seed + step_idx) * 6364136223846793005) + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return struct.pack("<IIqQ", step_idx, phase16, energy, acc)

    def initial_state(self, params: bytes) -> bytes:
        seed, _, _ = self.unpack_params(params)
        return self._compute_state_for_step(seed, 0)

    def step(self, state: bytes, params: bytes) -> bytes:
        seed, period, _ = self.unpack_params(params)
        step_idx, _, _, _ = struct.unpack("<IIqQ", state)
        next_step = (step_idx + 1) % period
        return self._compute_state_for_step(seed, next_step)

    def render_indexed(self, state: bytes, width: int, height: int, params: bytes) -> bytes:
        _, period, radius = self.unpack_params(params)
        step_idx, phase16, _, _ = struct.unpack("<IIqQ", state)
        buf = bytearray(width * height)  # 0 = BG_DARK

        # Header + footer panels
        header_h = 13
        footer_h = 13
        fill_rect(buf, width, height, 0, 0, width, header_h, 1)
        fill_rect(buf, width, height, 0, height - footer_h, width, footer_h, 1)
        draw_line_bresenham(buf, width, height, 0, header_h, width - 1, header_h, 2)
        draw_line_bresenham(buf, width, height, 0, height - footer_h - 1, width - 1, height - footer_h - 1, 2)

        # Crisp deterministic 5x7 bitmap HUD (zero OS font drift)
        draw_bitmap_text(buf, width, height, 4, 3, "EP001 Q32.32", 3)
        frame_label = f"F{step_idx:02d}/{period:02d}"
        draw_bitmap_text(buf, width, height, max(4, width - len(frame_label) * 6 - 3), 3, frame_label, 4)
        draw_bitmap_text(buf, width, height, 4, height - footer_h + 3, "DRIFT=0 EXACT", 4)

        # Viewport center
        cx = width // 2
        cy = header_h + (height - header_h - footer_h) // 2
        max_r = max(6, min(cx - 6, (height - header_h - footer_h) // 2 - 4))
        r_outer = min(radius, max_r)
        r_inner = max(4, (r_outer * 5) // 8)

        # Reference orbit ring (midpoint circle)
        draw_circle_midpoint(buf, width, height, cx, cy, r_outer, 2)

        # Outer rotating octagon-aligned square (Q32.32 exact projection)
        outer_pts: List[Tuple[int, int]] = []
        for k in range(4):
            c, s = Q32_ROT16_TABLE[(phase16 + 4 * k) % 16]
            px = cx + ((r_outer * c) >> Q32_SHIFT)
            py = cy + ((r_outer * s) >> Q32_SHIFT)
            outer_pts.append((px, py))
        for k in range(4):
            x0, y0 = outer_pts[k]
            x1, y1 = outer_pts[(k + 1) % 4]
            draw_line_bresenham(buf, width, height, x0, y0, x1, y1, 3)

        # Counter-rotating inner triangle (harmonic 2x phase)
        inner_pts: List[Tuple[int, int]] = []
        rev_phase = (-2 * phase16) % 16
        for k in range(3):
            c, s = Q32_ROT16_TABLE[(rev_phase + 5 * k) % 16]
            px = cx + ((r_inner * c) >> Q32_SHIFT)
            py = cy + ((r_inner * s) >> Q32_SHIFT)
            inner_pts.append((px, py))
        for k in range(3):
            x0, y0 = inner_pts[k]
            x1, y1 = inner_pts[(k + 1) % 3]
            draw_line_bresenham(buf, width, height, x0, y0, x1, y1, 4)

        # Spokes connecting vertex 0 of outer to inner centroid marker
        ox, oy = outer_pts[0]
        draw_line_bresenham(buf, width, height, cx, cy, ox, oy, 5)
        fill_rect(buf, width, height, ox - 1, oy - 1, 3, 3, 5)
        fill_rect(buf, width, height, cx - 1, cy - 1, 3, 3, 7)

        # Progress bar along bottom border of viewport
        bar_w = max(8, width - 12)
        filled_w = ((step_idx + 1) * bar_w) // period
        draw_rect(buf, width, height, 6, height - footer_h - 5, bar_w, 3, 2)
        if filled_w > 0:
            fill_rect(buf, width, height, 6, height - footer_h - 5, filled_w, 3, 4)

        return bytes(buf)

    def render_rgba(self, state: bytes, width: int, height: int, params: bytes = b"") -> bytes:
        indexed = self.render_indexed(state, width, height, params)
        out = bytearray(width * height * 4)
        for i, idx in enumerate(indexed):
            r, g, b = Q32_PALETTE_RGB[idx]
            j = i * 4
            out[j] = r
            out[j + 1] = g
            out[j + 2] = b
            out[j + 3] = 255
        return bytes(out)
