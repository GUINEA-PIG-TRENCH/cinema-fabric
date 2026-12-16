"""
Stylized Periodic 24-Frame Q32.32 Double Pendulum Loop (`ep001.double.pendulum.periodic@1.0.0`).

12 fps (83 ms/frame -> ~2.0s seamless loop), F00..F23 (F24 == F00 seam-reference,
not an extra rendered frame). Uses pure-integer Q32.32 phase-matched sinusoidal
harmonics (integer cycles over 24 frames) for 4 beats x 6 frames:
  - F00-F05 Anticipation: slight CCW drift, outer tip lags by 2 frames
  - F06-F11 Drive: primary arm swings CW, outer segment follows with 2-frame overlap
  - F12-F17 Follow-through: outer tip overshoots with 2x counter-sway, max amplitude
  - F18-F23 Recovery: eased return to exact F00 pose with matching tangent velocity
"""
from __future__ import annotations

import struct
from typing import Sequence, Tuple

from double_pendulum_kernel import Q32_SIN256, q32_cos_turns, q32_sin_turns
from q32_rasterizer import (
    Q32_ONE,
    Q32_PALETTE_RGB,
    Q32_SHIFT,
    draw_bitmap_text,
    draw_circle_midpoint,
    draw_line_bresenham,
    draw_rect,
    fill_rect,
    q32_add,
    q32_mul,
)

# Exact Q32.32 turn constants (1 turn = 360 deg = 2^32)
# Start pose near 135 deg (0.375 turns) matching Q32 DOUBLE PENDULUM reference
BASE_THETA1 = (3 * Q32_ONE) // 8                # 135.0 deg
BASE_THETA2 = (3 * Q32_ONE) // 8                # 135.0 deg

# Phase-matched harmonic amplitudes (in Q32.32 turns):
# Primary arm: 1-cycle fundamental + small 2-cycle anticipation shaping
# Using sin(2*pi*t/24): positive during F00-F05 (CCW anticipation), swings negative CW during F06-F17, recovers F18-F23
AMP1_FUND = (Q32_ONE * 52) // 360               # 52 deg primary swing amplitude
AMP1_H2 = (Q32_ONE * 14) // 360                 # 14 deg 2nd harmonic for anticipation/drive asymmetry

# Secondary arm: follows primary with exact 2-frame lag (phase offset = -2/24 turns)
# plus 1 small counter-sway per primary swing (2-cycle harmonic)
AMP2_FUND = (Q32_ONE * 74) // 360               # 74 deg outer swing amplitude
AMP2_SWAY = (Q32_ONE * 20) // 360               # 20 deg 2-cycle counter-sway

PERIOD_24 = 24
LAG_FRAMES = 2


def _eval_periodic_angles(frame_idx: int) -> Tuple[int, int]:
    """Pure-integer Q32.32 phase-matched sinusoidal angles for frame_idx (mod 24).
    Guarantees angle(24) == angle(0) and smooth tangent velocity across F23->F00->F01."""
    t = frame_idx % PERIOD_24
    # Phase in turns: t / 24 in Q32.32
    p1 = (t * Q32_ONE) // PERIOD_24
    p2 = ((2 * t) * Q32_ONE) // PERIOD_24

    # Lagged phase for outer segment (2-frame overlap/lag)
    tl = (t - LAG_FRAMES) % PERIOD_24
    pl1 = (tl * Q32_ONE) // PERIOD_24
    pl2 = ((2 * tl) * Q32_ONE) // PERIOD_24

    # Primary arm: CCW anticipation F00..F05, CW drive F06..F11, peak F12..F17, eased recovery F18..F23
    th1 = q32_add(
        BASE_THETA1,
        q32_add(q32_mul(AMP1_FUND, q32_sin_turns(p1)), q32_mul(AMP1_H2, q32_sin_turns(p2))),
    )
    # Outer arm: 2-frame lagged follow + 2x counter-sway
    th2 = q32_add(
        BASE_THETA2,
        q32_add(q32_mul(AMP2_FUND, q32_sin_turns(pl1)), -q32_mul(AMP2_SWAY, q32_sin_turns(pl2))),
    )
    return th1, th2


def _bob_xy(th1: int, th2: int, cx: int, cy: int, arm_px: int) -> Tuple[int, int, int, int]:
    x1 = cx + ((arm_px * q32_sin_turns(th1)) >> Q32_SHIFT)
    y1 = cy + ((arm_px * q32_cos_turns(th1)) >> Q32_SHIFT)
    x2 = x1 + ((arm_px * q32_sin_turns(th2)) >> Q32_SHIFT)
    y2 = y1 + ((arm_px * q32_cos_turns(th2)) >> Q32_SHIFT)
    return x1, y1, x2, y2


class EP001PeriodicPendulumKernel:
    """
    24-frame stylized periodic Q32.32 double-pendulum loop (12 fps = 2.0s).
    Params: <III (seed: u32, period: u32, arm_scale: u32) (12 bytes)
    State:  <Iqq (frame_idx: u32, theta1_q32: i64, theta2_q32: i64) (20 bytes)
    """

    kernel_id = "ep001.double.pendulum.periodic"
    kernel_version = "1.0.0"
    arithmetic_spec = "Q32.32-int64-periodic-harmonic24-exact-integer-hud"
    palette_rgb: Sequence[Tuple[int, int, int]] = Q32_PALETTE_RGB
    frame_duration_ms: int = 83  # ~12 fps (24 * 83ms = 1.992s ~ 2.0s seamless loop)

    @staticmethod
    def pack_params(seed: int = 1, period: int = 24, radius_px: int = 1) -> bytes:
        return struct.pack("<III", int(seed), PERIOD_24, max(1, int(radius_px)))

    @staticmethod
    def unpack_params(params: bytes) -> Tuple[int, int, int]:
        if len(params) != 12:
            raise ValueError(f"PeriodicPendulum params must be 12 bytes, got {len(params)}.")
        seed, period, arm_scale = struct.unpack("<III", params)
        if period != PERIOD_24:
            raise ValueError(f"PeriodicPendulum requires period == {PERIOD_24}, got {period}.")
        return seed, period, arm_scale

    def initial_state(self, params: bytes) -> bytes:
        self.unpack_params(params)
        th1, th2 = _eval_periodic_angles(0)
        return struct.pack("<Iqq", 0, th1, th2)

    def step(self, state: bytes, params: bytes) -> bytes:
        self.unpack_params(params)
        frame_idx, _, _ = struct.unpack("<Iqq", state)
        next_idx = (frame_idx + 1) % PERIOD_24
        th1, th2 = _eval_periodic_angles(next_idx)
        return struct.pack("<Iqq", next_idx, th1, th2)

    def render_indexed(self, state: bytes, width: int, height: int, params: bytes) -> bytes:
        self.unpack_params(params)
        frame_idx, th1, th2 = struct.unpack("<Iqq", state)

        buf = bytearray(width * height)  # 0 = BG_DARK (near-black)
        draw_rect(buf, width, height, 0, 0, width, height, 2)

        # Static retro CRT/terminal header (only frame counter F00/24..F23/24 animates)
        fill_rect(buf, width, height, 1, 1, width - 2, 16, 1)
        draw_line_bresenham(buf, width, height, 1, 17, width - 2, 17, 2)
        draw_bitmap_text(buf, width, height, 5, 5, "Q32 DOUBLE PENDULUM", 3)
        flbl = f"F{frame_idx:02d}/24"
        draw_bitmap_text(buf, width, height, max(6, width - len(flbl) * 6 - 5), 5, flbl, 4)

        # Static guide circle + pivot center
        cx = width // 2
        cy = 18 + (height - 38) // 2
        arm_px = max(14, min((width - 28) // 4, (height - 48) // 4))
        draw_circle_midpoint(buf, width, height, cx, cy, arm_px * 2, 2)

        # Animated cyan two-segment pendulum, small cyan joint bob, green square tip bob
        x1, y1, x2, y2 = _bob_xy(th1, th2, cx, cy, arm_px)
        draw_line_bresenham(buf, width, height, cx, cy, x1, y1, 3)
        draw_line_bresenham(buf, width, height, x1, y1, x2, y2, 3)
        fill_rect(buf, width, height, x1 - 1, y1 - 1, 3, 3, 3)   # small cyan joint bob
        fill_rect(buf, width, height, x2 - 2, y2 - 2, 5, 5, 4)   # green square tip bob

        # Static white square pivot at center
        fill_rect(buf, width, height, cx - 1, cy - 1, 3, 3, 7)

        # Static footer (DIV=000.0DEG — zero chaotic drift!)
        foot_y = height - 19
        fill_rect(buf, width, height, 1, foot_y, width - 2, 18, 1)
        draw_line_bresenham(buf, width, height, 1, foot_y, width - 2, foot_y, 2)
        draw_bitmap_text(buf, width, height, 6, foot_y + 5, "REF VS +EPS  DIV=000.0DEG", 4)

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
