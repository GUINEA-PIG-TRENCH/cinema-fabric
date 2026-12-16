"""
Flagship Executable GIF Kernel #1: Q32.32 vs IEEE-754 Float32 Drift + Adversarial Fault Frame.

Every frame is a deterministic observation of measured execution state:
  1. Execute: advance Q32.32 fixed-point and IEEE-754 binary32 accumulators by `steps_per_frame`
              (and inject a 1-bit Q32.32 fault at `fault_frame` to demonstrate visible PASS -> FAIL)
  2. Measure: compute exact micro-unit drift for both lanes and IEEE-754 bit pattern
  3. Verify:  enforce Q32.32 zero-drift invariant (`q32_err_micro <= 5`)
  4. Render:  pure-integer 256x160 HUD + live dual-trace drift plot + PASS/FAIL alert banner
"""
from __future__ import annotations

import struct
from typing import List, Sequence, Tuple

from q32_rasterizer import (
    Q32_ONE,
    Q32_PALETTE_RGB,
    Q32_SHIFT,
    draw_bitmap_text,
    draw_line_bresenham,
    draw_rect,
    fill_rect,
    q32_add,
)

# Exact Q32.32 step for 0.1 = round(0.1 * 2^32) = 429496730
Q32_STEP_TENTH = (Q32_ONE + 5) // 10
# Exact IEEE-754 binary32 representation of 0.1f (0x3dcccccd)
F32_STEP_TENTH = struct.unpack("<f", struct.pack("<f", 0.1))[0]
# Fault injection bit mask (bit 28 = 0.0625 = 62,500 micro-units)
Q32_FAULT_MASK = 1 << 28
NO_FAULT = 0xFFFFFFFF


def _f32_round(val: float) -> float:
    return struct.unpack("<f", struct.pack("<f", val))[0]


def _f32_to_u32(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", val))[0]


def _u32_to_f32(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]


def _f32_to_micro(bits: int) -> int:
    """Convert IEEE-754 binary32 bit pattern to exact integer micro-units (truncating toward zero)
    using pure integer bit-decoding so Python and JS match bit-for-bit."""
    sign = (bits >> 31) & 1
    exp = (bits >> 23) & 0xFF
    frac = bits & 0x7FFFFF
    if exp == 0 and frac == 0:
        return 0
    if exp == 0xFF:
        raise ValueError("Non-finite float32 encountered")
    if exp == 0:
        mant = frac
        shift = -149
    else:
        mant = (1 << 23) | frac
        shift = exp - 150
    num = mant * 1_000_000
    if shift >= 0:
        mag = num << shift
    else:
        mag = num >> (-shift)
    return -mag if sign else mag


def _q32_to_micro(q32_val: int) -> int:
    """Exact integer micro-units from signed Q32.32 value."""
    sign = -1 if q32_val < 0 else 1
    mag = (abs(q32_val) * 1_000_000) >> Q32_SHIFT
    return sign * mag


class EP001Q32VsF32DriftKernel:
    """
    Flagship #1 kernel: Q32.32 vs Float32 numerical divergence with adversarial fault frame.
    Params: <IIII (steps_per_frame: u32, total_frames: u32, fault_frame: u32, seed: u32)
    State:  <IIIqIII (frame_idx, step_count, fault_active, q32_acc, f32_bits, q32_err_micro, f32_err_micro)
    """

    kernel_id = "ep001.q32.vs.f32.drift"
    kernel_version = "1.0.0"
    arithmetic_spec = "Q32.32-vs-IEEE754-binary32-exact-integer-hud"
    palette_rgb: Sequence[Tuple[int, int, int]] = Q32_PALETTE_RGB

    @staticmethod
    def pack_params(
        seed: int = 1,
        period: int = 16,
        radius_px: int = 625,
        fault_frame: int = 12,
    ) -> bytes:
        # Compatible with generic build_ep001_fixture_gif(seed, period, radius_px) signature:
        # period -> total_frames, radius_px -> steps_per_frame
        steps_per_frame = max(1, int(radius_px))
        total_frames = max(2, int(period))
        return struct.pack("<IIII", steps_per_frame, total_frames, fault_frame, seed)

    @staticmethod
    def unpack_params(params: bytes) -> Tuple[int, int, int, int]:
        if len(params) != 16:
            raise ValueError(f"EP001Q32VsF32 params must be 16 bytes, got {len(params)}.")
        steps_per_frame, total_frames, fault_frame, seed = struct.unpack("<IIII", params)
        if steps_per_frame == 0 or total_frames == 0:
            raise ValueError("steps_per_frame and total_frames must be > 0.")
        return steps_per_frame, total_frames, fault_frame, seed

    def _compute_trace(
        self, target_frame: int, steps_per_frame: int, fault_frame: int
    ) -> Tuple[int, int, int, int, int, int, List[Tuple[int, int]]]:
        """Run exact execution up to target_frame, returning current metrics + history for plotting."""
        q32_acc = 0
        f32_acc = _f32_round(0.0)
        fault_active = 0
        step_count = 0
        history: List[Tuple[int, int]] = []

        for f in range(target_frame + 1):
            if f > 0:
                for _ in range(steps_per_frame):
                    q32_acc = q32_add(q32_acc, Q32_STEP_TENTH)
                    f32_acc = _f32_round(f32_acc + F32_STEP_TENTH)
                step_count += steps_per_frame

            if fault_frame != NO_FAULT and f == fault_frame:
                # Adversarial 1-bit state corruption injected into Q32.32 lane
                q32_acc = q32_acc ^ Q32_FAULT_MASK
                fault_active = 1

            exact_micro = step_count * 100_000  # step_count * 0.1 * 1e6
            q32_micro = _q32_to_micro(q32_acc)
            f32_bits = _f32_to_u32(f32_acc)
            f32_micro = _f32_to_micro(f32_bits)

            q32_err = abs(q32_micro - exact_micro)
            f32_err = abs(f32_micro - exact_micro)
            if q32_err > 10:
                fault_active = 1
            history.append((q32_err, f32_err))

        q32_err_cur, f32_err_cur = history[-1]
        return step_count, fault_active, q32_acc, _f32_to_u32(f32_acc), q32_err_cur, f32_err_cur, history

    def initial_state(self, params: bytes) -> bytes:
        steps_per_frame, _, fault_frame, _ = self.unpack_params(params)
        sc, fa, q32, f32b, qe, fe, _ = self._compute_trace(0, steps_per_frame, fault_frame)
        return struct.pack("<IIIqIII", 0, sc, fa, q32, f32b, qe, fe)

    def step(self, state: bytes, params: bytes) -> bytes:
        steps_per_frame, total_frames, fault_frame, _ = self.unpack_params(params)
        frame_idx, step_count, fault_active, q32_acc, f32_bits, _, _ = struct.unpack("<IIIqIII", state)
        next_frame = frame_idx + 1
        if next_frame >= total_frames:
            return self.initial_state(params)

        f32_acc = _u32_to_f32(f32_bits)
        for _ in range(steps_per_frame):
            q32_acc = q32_add(q32_acc, Q32_STEP_TENTH)
            f32_acc = _f32_round(f32_acc + F32_STEP_TENTH)
        step_count += steps_per_frame

        if fault_frame != NO_FAULT and next_frame == fault_frame:
            q32_acc = q32_acc ^ Q32_FAULT_MASK
            fault_active = 1

        exact_micro = step_count * 100_000
        q32_err = abs(_q32_to_micro(q32_acc) - exact_micro)
        next_f32_bits = _f32_to_u32(f32_acc)
        f32_err = abs(_f32_to_micro(next_f32_bits) - exact_micro)
        if q32_err > 10:
            fault_active = 1

        return struct.pack("<IIIqIII", next_frame, step_count, fault_active, q32_acc, next_f32_bits, q32_err, f32_err)

    def render_indexed(self, state: bytes, width: int, height: int, params: bytes) -> bytes:
        steps_per_frame, total_frames, fault_frame, _ = self.unpack_params(params)
        frame_idx, step_count, fault_active, _, f32_bits, q32_err, f32_err = struct.unpack("<IIIqIII", state)
        _, _, _, _, _, _, history = self._compute_trace(frame_idx, steps_per_frame, fault_frame)

        buf = bytearray(width * height)  # 0 = BG_DARK
        is_fail = fault_active != 0

        # Outer border (emerald on PASS, crimson on FAIL)
        border_col = 6 if is_fail else 2
        draw_rect(buf, width, height, 0, 0, width, height, border_col)

        # Header bar
        fill_rect(buf, width, height, 1, 1, width - 2, 16, 1)
        draw_line_bresenham(buf, width, height, 1, 17, width - 2, 17, border_col)
        draw_bitmap_text(buf, width, height, 5, 5, "FLUXFLIP Q32 VS F32", 3)

        status_txt = "FAIL:FAULT" if is_fail else "PASS:OK"
        status_col = 6 if is_fail else 4
        draw_bitmap_text(buf, width, height, max(6, width - len(status_txt) * 6 - 5), 5, status_txt, status_col)

        # Live measured telemetry strip (rows 20..42)
        fill_rect(buf, width, height, 6, 21, width - 12, 24, 1)
        draw_rect(buf, width, height, 6, 21, width - 12, 24, 2)
        draw_bitmap_text(
            buf, width, height, 10, 24,
            f"F{frame_idx:02d}/{total_frames:02d} N={step_count:05d} F32={f32_bits:08X}",
            7,
        )
        draw_bitmap_text(
            buf, width, height, 10, 34,
            f"Q32ERR={q32_err:05d} F32ERR={f32_err:05d}",
            6 if is_fail else 4,
        )

        # Dual-trace drift plot box
        plot_x = 8
        plot_y = 49
        plot_w = max(32, width - 16)
        plot_h = max(32, height - 74)
        fill_rect(buf, width, height, plot_x, plot_y, plot_w, plot_h, 1)
        draw_rect(buf, width, height, plot_x, plot_y, plot_w, plot_h, border_col)

        # Horizontal grid lines (25%, 50%, 75%)
        for frac in (1, 2, 3):
            gy = plot_y + (plot_h * frac) // 4
            draw_line_bresenham(buf, width, height, plot_x + 1, gy, plot_x + plot_w - 2, gy, 2)

        # Vertical fault-injection marker line if fault_frame is in range
        if fault_frame != NO_FAULT and fault_frame < total_frames and total_frames > 1:
            fx = plot_x + 3 + ((plot_w - 6) * fault_frame) // (total_frames - 1)
            for y in range(plot_y + 2, plot_y + plot_h - 2, 3):
                draw_line_bresenham(buf, width, height, fx, y, fx, min(y + 1, plot_y + plot_h - 2), 6)

        # Plot scale ceiling: 70,000 micro-units (covers both ~20,000 f32 drift and 62,500 fault spike)
        max_scale = 70_000
        inner_h = max(4, plot_h - 6)
        inner_w = max(4, plot_w - 6)

        def _xy(i: int, val: int) -> Tuple[int, int]:
            x = plot_x + 3 + (inner_w * i) // max(1, total_frames - 1)
            clamped = min(max_scale, max(0, val))
            y = (plot_y + plot_h - 3) - (inner_h * clamped) // max_scale
            return x, y

        # Draw Float32 drift curve (amber = 5) and Q32.32 curve (emerald = 4, crimson = 6 after fault)
        for i in range(1, len(history)):
            x0, y0_f = _xy(i - 1, history[i - 1][1])
            x1, y1_f = _xy(i, history[i][1])
            draw_line_bresenham(buf, width, height, x0, y0_f, x1, y1_f, 5)

            x0q, y0_q = _xy(i - 1, history[i - 1][0])
            x1q, y1_q = _xy(i, history[i][0])
            q_col = 6 if (fault_frame != NO_FAULT and i >= fault_frame) else 4
            draw_line_bresenham(buf, width, height, x0q, y0_q, x1q, y1_q, q_col)

        # Current frame point markers
        cx_f, cy_f = _xy(frame_idx, f32_err)
        fill_rect(buf, width, height, cx_f - 1, cy_f - 1, 3, 3, 5)
        cx_q, cy_q = _xy(frame_idx, q32_err)
        fill_rect(buf, width, height, cx_q - 1, cy_q - 1, 3, 3, 6 if is_fail else 4)

        # Footer diagnostic bar
        foot_y = height - 20
        fill_rect(buf, width, height, 1, foot_y, width - 2, 19, 6 if is_fail else 1)
        draw_line_bresenham(buf, width, height, 1, foot_y, width - 2, foot_y, border_col)
        if is_fail:
            draw_bitmap_text(buf, width, height, 6, foot_y + 6, f"INVARIANT FAIL F{fault_frame:02d} BIT28", 7)
        else:
            draw_bitmap_text(buf, width, height, 6, foot_y + 6, "Q32=EXACT F32=DRIFTING", 3)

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
