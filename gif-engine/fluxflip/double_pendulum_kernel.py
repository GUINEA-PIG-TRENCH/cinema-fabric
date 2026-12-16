"""
Milestone 2: Deterministic Q32.32 Double Pendulum Chaos Kernel (`ep001.double.pendulum.chaos@1.0.0`).

Demonstrates sensitivity to initial conditions where a still image is a lie by omission:
  - Trajectory A (Cyan):  Exact Q32.32 double pendulum from (135 deg, 135 deg)
  - Trajectory B (Amber): Exact Q32.32 double pendulum from (135 deg + eps, 135 deg)
  - Onion-skin trails rendered strictly from computed integer Q32.32 states
  - Zero transcendental float calls (256-entry exact Q32.32 sine table + linear interpolation)
  - Exportable in both GIF89a and RFC 9649 Animated Lossless WebP with bit-identical receipts
"""
from __future__ import annotations

import math
import struct
from typing import List, Sequence, Tuple

from q32_rasterizer import (
    Q32_ONE,
    Q32_PALETTE_RGB,
    Q32_SHIFT,
    check_q32_overflow,
    draw_bitmap_text,
    draw_circle_midpoint,
    draw_line_bresenham,
    draw_rect,
    fill_rect,
    q32_add,
    q32_mul,
    q32_sub,
)

# Precomputed exact 256-entry Q32.32 sine table: round(sin(2*pi*i/256) * 2^32)
# Computed deterministically from integer index; identical constants live in Verifier B (JS).
Q32_SIN256: Tuple[int, ...] = tuple(
    int(round(math.sin(2.0 * math.pi * i / 256.0) * Q32_ONE)) for i in range(256)
)

# Physical constants in Q32.32
Q32_G = int(round(9.81 * Q32_ONE))              # 42133629174
Q32_DT = int(round(0.015 * Q32_ONE))            # 64424509  (15 ms substep)
Q32_INV_TWO_PI = int(round((1.0 / (2.0 * math.pi)) * Q32_ONE))  # 683565276
Q32_THREE = 3 * Q32_ONE
Q32_TWO = 2 * Q32_ONE

# Initial angles in turns (1 turn = 2*pi rad = Q32_ONE): 0.375 turns = 135 degrees
INIT_THETA1 = (3 * Q32_ONE) // 8                # 1610612736
INIT_THETA2 = (3 * Q32_ONE) // 8                # 1610612736
DEFAULT_EPS = 1 << 22                           # ~0.000977 turns (~0.35 deg perturbation)


def q32_trunc_div(num_q32: int, den_q32: int) -> int:
    """Exact Q32.32 truncating-toward-zero division (identical in Python int and JS BigInt)."""
    if den_q32 == 0:
        raise ZeroDivisionError("Q32.32 division by zero")
    sign = -1 if ((num_q32 < 0) ^ (den_q32 < 0)) else 1
    mag = (abs(num_q32) << Q32_SHIFT) // abs(den_q32)
    return check_q32_overflow(sign * mag)


def q32_sin_turns(turn_q32: int) -> int:
    """Pure-integer Q32.32 sine of angle in turns (1 turn = 2^32)."""
    u = turn_q32 & 0xFFFFFFFF
    idx = (u >> 24) & 0xFF
    frac = (u >> 8) & 0xFFFF
    s0 = Q32_SIN256[idx]
    s1 = Q32_SIN256[(idx + 1) & 0xFF]
    diff = s1 - s0
    # Truncating-toward-zero interpolation matching JS BigInt
    interp = ((abs(diff) * frac) >> 16) * (-1 if diff < 0 else 1)
    return s0 + interp


def q32_cos_turns(turn_q32: int) -> int:
    return q32_sin_turns(turn_q32 + (Q32_ONE >> 2))


def _step_pendulum(th1: int, th2: int, w1: int, w2: int) -> Tuple[int, int, int, int]:
    """Single symplectic Euler substep for equal-mass, equal-length double pendulum in Q32.32."""
    delta = th1 - th2
    s1 = q32_sin_turns(th1)
    c1 = q32_cos_turns(th1)
    s_1m22 = q32_sin_turns(th1 - 2 * th2)
    s_d = q32_sin_turns(delta)
    c_d = q32_cos_turns(delta)
    c_2d = q32_cos_turns(2 * delta)

    den = q32_sub(Q32_THREE, c_2d)  # strictly in [2, 4] in Q32.32
    w1_sq = q32_mul(w1, w1)
    w2_sq = q32_mul(w2, w2)

    # alpha1 = (-g*(3*s1 + s(th1-2*th2)) - 2*s_d*(w2^2 + w1^2*c_d)) / (3 - cos(2*delta))
    term1_a = q32_mul(-Q32_G, q32_add(3 * s1, s_1m22))
    term1_b = q32_mul(2 * s_d, q32_add(w2_sq, q32_mul(w1_sq, c_d)))
    a1 = q32_trunc_div(q32_sub(term1_a, term1_b), den)

    # alpha2 = (2*s_d*(2*w1^2 + 2*g*c1 + w2^2*c_d)) / (3 - cos(2*delta))
    inner2 = q32_add(q32_add(2 * w1_sq, 2 * q32_mul(Q32_G, c1)), q32_mul(w2_sq, c_d))
    a2 = q32_trunc_div(q32_mul(2 * s_d, inner2), den)

    nw1 = q32_add(w1, q32_mul(a1, Q32_DT))
    nw2 = q32_add(w2, q32_mul(a2, Q32_DT))
    nth1 = q32_add(th1, q32_mul(q32_mul(nw1, Q32_DT), Q32_INV_TWO_PI))
    nth2 = q32_add(th2, q32_mul(q32_mul(nw2, Q32_DT), Q32_INV_TWO_PI))
    return nth1, nth2, nw1, nw2


def _bob_positions(
    th1: int, th2: int, cx: int, cy: int, arm_px: int
) -> Tuple[int, int, int, int]:
    x1 = cx + ((arm_px * q32_sin_turns(th1)) >> Q32_SHIFT)
    y1 = cy + ((arm_px * q32_cos_turns(th1)) >> Q32_SHIFT)
    x2 = x1 + ((arm_px * q32_sin_turns(th2)) >> Q32_SHIFT)
    y2 = y1 + ((arm_px * q32_cos_turns(th2)) >> Q32_SHIFT)
    return x1, y1, x2, y2


class EP001DoublePendulumChaosKernel:
    """
    Milestone 2: Q32.32 Double Pendulum Chaos kernel (reference vs +eps perturbed).
    Params: <IIII (seed: u32, total_frames: u32, substeps_per_frame: u32, eps_q32: u32) (16 bytes)
    State:  <II8q (frame_idx, div_mdeg, th1_a, th2_a, w1_a, w2_a, th1_b, th2_b, w1_b, w2_b) (72 bytes)
    """

    kernel_id = "ep001.double.pendulum.chaos"
    kernel_version = "1.0.0"
    arithmetic_spec = "Q32.32-int64-symplectic-sin256-exact-integer-hud"
    palette_rgb: Sequence[Tuple[int, int, int]] = Q32_PALETTE_RGB

    @staticmethod
    def pack_params(
        seed: int = 1,
        period: int = 24,
        radius_px: int = 8,
        eps_q32: int = DEFAULT_EPS,
    ) -> bytes:
        # period -> total_frames (default 24), radius_px -> substeps_per_frame (default 8)
        return struct.pack("<IIII", int(seed), max(4, int(period)), max(1, int(radius_px)), int(eps_q32))

    @staticmethod
    def unpack_params(params: bytes) -> Tuple[int, int, int, int]:
        if len(params) != 16:
            raise ValueError(f"DoublePendulum params must be 16 bytes, got {len(params)}.")
        seed, total_frames, substeps, eps_q32 = struct.unpack("<IIII", params)
        if total_frames == 0 or substeps == 0:
            raise ValueError("total_frames and substeps must be > 0.")
        return seed, total_frames, substeps, eps_q32

    def _simulate_to_frame(
        self, target_frame: int, substeps: int, eps_q32: int
    ) -> Tuple[Tuple[int, int, int, int], Tuple[int, int, int, int], List[Tuple[int, int, int, int]]]:
        """Simulate both pendulums from frame 0 to target_frame, returning states and trail angles."""
        a = (INIT_THETA1, INIT_THETA2, 0, 0)
        b = (q32_add(INIT_THETA1, eps_q32), INIT_THETA2, 0, 0)
        trails: List[Tuple[int, int, int, int]] = [(a[0], a[1], b[0], b[1])]

        for _ in range(target_frame):
            for _ in range(substeps):
                a = _step_pendulum(*a)
                b = _step_pendulum(*b)
            trails.append((a[0], a[1], b[0], b[1]))
        return a, b, trails

    @staticmethod
    def _angular_div_mdeg(th2_a: int, th2_b: int) -> int:
        """Absolute angular separation of outer bobs in millidegrees (0..180000)."""
        diff = (th2_a - th2_b) & 0xFFFFFFFF
        if diff > (Q32_ONE >> 1):
            diff = Q32_ONE - diff
        return (diff * 360_000) >> Q32_SHIFT

    def initial_state(self, params: bytes) -> bytes:
        _, _, substeps, eps_q32 = self.unpack_params(params)
        a, b, _ = self._simulate_to_frame(0, substeps, eps_q32)
        div_md = self._angular_div_mdeg(a[1], b[1])
        return struct.pack("<II8q", 0, div_md, *a, *b)

    def step(self, state: bytes, params: bytes) -> bytes:
        _, total_frames, substeps, eps_q32 = self.unpack_params(params)
        unpacked = struct.unpack("<II8q", state)
        frame_idx = unpacked[0]
        next_frame = frame_idx + 1
        if next_frame >= total_frames:
            return self.initial_state(params)

        a = unpacked[2:6]
        b = unpacked[6:10]
        for _ in range(substeps):
            a = _step_pendulum(*a)
            b = _step_pendulum(*b)
        div_md = self._angular_div_mdeg(a[1], b[1])
        return struct.pack("<II8q", next_frame, div_md, *a, *b)

    def render_indexed(self, state: bytes, width: int, height: int, params: bytes) -> bytes:
        _, total_frames, substeps, eps_q32 = self.unpack_params(params)
        unpacked = struct.unpack("<II8q", state)
        frame_idx, div_md = unpacked[0], unpacked[1]
        a = unpacked[2:6]
        b = unpacked[6:10]
        _, _, trails = self._simulate_to_frame(frame_idx, substeps, eps_q32)

        buf = bytearray(width * height)  # 0 = BG_DARK
        draw_rect(buf, width, height, 0, 0, width, height, 2)

        # Header bar
        fill_rect(buf, width, height, 1, 1, width - 2, 16, 1)
        draw_line_bresenham(buf, width, height, 1, 17, width - 2, 17, 2)
        draw_bitmap_text(buf, width, height, 5, 5, "Q32 DOUBLE PENDULUM", 3)
        flbl = f"F{frame_idx:02d}/{total_frames:02d}"
        draw_bitmap_text(buf, width, height, max(6, width - len(flbl) * 6 - 5), 5, flbl, 4)

        # Pivot & arm length
        cx = width // 2
        cy = 18 + (height - 38) // 2
        arm_px = max(14, min((width - 28) // 4, (height - 48) // 4))

        # Subtle reference ring
        draw_circle_midpoint(buf, width, height, cx, cy, arm_px * 2, 1)

        # Onion-skin trails (last 12 steps) for both Reference (cyan=3) and Perturbed (amber=5)
        start_t = max(0, len(trails) - 12)
        prev_a = None
        prev_b = None
        for idx in range(start_t, len(trails)):
            t1a, t2a, t1b, t2b = trails[idx]
            _, _, x2a, y2a = _bob_positions(t1a, t2a, cx, cy, arm_px)
            _, _, x2b, y2b = _bob_positions(t1b, t2b, cx, cy, arm_px)
            is_recent = idx >= len(trails) - 5
            if prev_a is not None:
                draw_line_bresenham(buf, width, height, prev_a[0], prev_a[1], x2a, y2a, 3 if is_recent else 2)
                draw_line_bresenham(buf, width, height, prev_b[0], prev_b[1], x2b, y2b, 5 if is_recent else 1)
            prev_a = (x2a, y2a)
            prev_b = (x2b, y2b)

        # Draw Perturbed pendulum (B: amber=5) then Reference pendulum (A: cyan=3)
        bx1, by1, bx2, by2 = _bob_positions(b[0], b[1], cx, cy, arm_px)
        draw_line_bresenham(buf, width, height, cx, cy, bx1, by1, 5)
        draw_line_bresenham(buf, width, height, bx1, by1, bx2, by2, 5)
        fill_rect(buf, width, height, bx1 - 1, by1 - 1, 3, 3, 5)
        fill_rect(buf, width, height, bx2 - 2, by2 - 2, 5, 5, 6 if div_md > 15000 else 5)

        ax1, ay1, ax2, ay2 = _bob_positions(a[0], a[1], cx, cy, arm_px)
        draw_line_bresenham(buf, width, height, cx, cy, ax1, ay1, 3)
        draw_line_bresenham(buf, width, height, ax1, ay1, ax2, ay2, 3)
        fill_rect(buf, width, height, ax1 - 1, ay1 - 1, 3, 3, 3)
        fill_rect(buf, width, height, ax2 - 2, ay2 - 2, 5, 5, 4)

        # Center pivot
        fill_rect(buf, width, height, cx - 1, cy - 1, 3, 3, 7)

        # Footer telemetry bar
        foot_y = height - 19
        fill_rect(buf, width, height, 1, foot_y, width - 2, 18, 1)
        draw_line_bresenham(buf, width, height, 1, foot_y, width - 2, foot_y, 2)
        deg_whole = div_md // 1000
        deg_frac = (div_md % 1000) // 100
        div_col = 6 if deg_whole >= 15 else (5 if deg_whole >= 2 else 4)
        draw_bitmap_text(buf, width, height, 6, foot_y + 5, f"REF VS +EPS  DIV={deg_whole:03d}.{deg_frac}DEG", div_col)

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
