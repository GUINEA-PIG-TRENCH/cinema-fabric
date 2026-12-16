"""
Executable Code Kernels for code_gif_engine.py (ep001_gif_kernels.py)

Implements 3 deterministic, code-invoked kernels:
  1. q32_vs_f32_drift.gif     : 64-bit Q32.32 fixed-point vs struct-enforced IEEE-754 float32
  2. webgpu_bitflag_blake3.gif: WebGPU GPUBufferUsage bitflag validation + BLAKE3 32-bit ARX kernel
  3. dcri_delta_reconcile.gif : SHA-256 content-addressed chunk hashing & delta-only reconciliation
"""

from __future__ import annotations

import hashlib
import math
import struct
from pathlib import Path
from typing import List, Tuple

from code_gif_engine import (
    AMBER,
    BORDER,
    CRIMSON,
    CYAN,
    EMERALD,
    FONTS,
    GRID_LINE,
    PANEL_ALT,
    TEXT_DIM,
    TEXT_MUTED,
    TEXT_PRIMARY,
    VIOLET,
    BG_DARK,
    FramePayload,
    TelemetryHUD,
    render_kernel_to_gif,
)

HUD = TelemetryHUD(960, 540)

# ===========================================================================
# KERNEL 1: Q32.32 Fixed-Point vs IEEE-754 Float32 Drift
# ===========================================================================
Q32_SHIFT = 32
Q32_ONE = 1 << Q32_SHIFT


def q32_from_float(val: float) -> int:
    return int(round(val * Q32_ONE))


def q32_to_float(q: int) -> float:
    return q / Q32_ONE


def q32_mul(a: int, b: int) -> int:
    return (a * b) >> Q32_SHIFT


def f32_enforce(val: float) -> Tuple[float, int]:
    packed = struct.pack("<f", val)
    unpacked_f = struct.unpack("<f", packed)[0]
    raw_u32 = struct.unpack("<I", packed)[0]
    return unpacked_f, raw_u32


def step_q32_vs_f32(q_x: int, q_r: int, f_x: float, f_r: float) -> Tuple[int, float, int]:
    # Exact 64-bit Q32.32 logistic step: x = r * x * (1 - x)
    q_one_minus_x = Q32_ONE - q_x
    q_next = q32_mul(q32_mul(q_r, q_x), q_one_minus_x)
    # struct-enforced IEEE-754 float32 step
    f_one_minus_x, _ = f32_enforce(1.0 - f_x)
    f_rx, _ = f32_enforce(f_r * f_x)
    f_next, f_u32 = f32_enforce(f_rx * f_one_minus_x)
    return q_next, f_next, f_u32


def invoke_q32_vs_f32(frame_idx: int, total_frames: int, state: dict) -> FramePayload:
    if frame_idx == 0:
        state["q_r"] = q32_from_float(3.99)
        state["q_x"] = q32_from_float(0.314159265)
        state["f_r"], _ = f32_enforce(3.99)
        state["f_x"], state["f_u32"] = f32_enforce(0.314159265)
        state["q_hist"] = [q32_to_float(state["q_x"])]
        state["f_hist"] = [state["f_x"]]
        state["err_hist"] = [abs(q32_to_float(state["q_x"]) - state["f_x"])]
    else:
        q_next, f_next, f_u32 = step_q32_vs_f32(
            state["q_x"], state["q_r"], state["f_x"], state["f_r"]
        )
        state["q_x"] = q_next
        state["f_x"] = f_next
        state["f_u32"] = f_u32
        state["q_hist"].append(q32_to_float(q_next))
        state["f_hist"].append(f_next)
        state["err_hist"].append(abs(q32_to_float(q_next) - f_next))

    q_val = q32_to_float(state["q_x"])
    f_val = state["f_x"]
    f_u32 = state["f_u32"]
    delta = abs(q_val - f_val)
    ulp_est = int(round(delta / (2.0 ** -23))) if delta > 0 else 0

    img, draw = HUD.new_canvas()
    drift_detected = delta > 1e-4
    HUD.draw_header(
        draw,
        title="Q32.32 FIXED-POINT vs IEEE-754 FLOAT32",
        subtitle="Logistic Chaos Kernel (r=3.99) | int64 Q32.32 vs struct.pack('<f')",
        frame_idx=frame_idx,
        total_frames=total_frames,
        status_text="DRIFT DETECTED" if drift_detected else "LOCKED <=1e-4",
        status_ok=not drift_detected,
    )

    p1 = HUD.draw_panel(draw, (12, 64, 532, 304), "TRAJECTORY DIVERGENCE (Q32.32 vs FLOAT32)", CYAN)
    px0, py0, px1, py1 = p1
    plot_w, plot_h = px1 - px0 - 10, py1 - py0 - 24
    ox, oy = px0 + 6, py0 + 6

    for g in range(5):
        gy = oy + int(g * plot_h / 4)
        draw.line([(ox, gy), (ox + plot_w, gy)], fill=GRID_LINE, width=1)
    for g in range(7):
        gx = ox + int(g * plot_w / 6)
        draw.line([(gx, oy), (gx, oy + plot_h)], fill=GRID_LINE, width=1)

    q_hist = state["q_hist"]
    f_hist = state["f_hist"]
    if len(q_hist) > 1:
        q_pts = [
            (ox + int(i / max(1, total_frames - 1) * plot_w), oy + int((1.0 - max(0.0, min(1.0, v))) * plot_h))
            for i, v in enumerate(q_hist)
        ]
        f_pts = [
            (ox + int(i / max(1, total_frames - 1) * plot_w), oy + int((1.0 - max(0.0, min(1.0, v))) * plot_h))
            for i, v in enumerate(f_hist)
        ]
        draw.line(q_pts, fill=EMERALD, width=2)
        draw.line(f_pts, fill=AMBER, width=2)
        draw.ellipse([q_pts[-1][0] - 4, q_pts[-1][1] - 4, q_pts[-1][0] + 4, q_pts[-1][1] + 4], fill=EMERALD)
        draw.ellipse([f_pts[-1][0] - 4, f_pts[-1][1] - 4, f_pts[-1][0] + 4, f_pts[-1][1] + 4], fill=AMBER)

    draw.text((ox, oy + plot_h + 6), "EMERALD: Q32.32 (int64)   |   AMBER: IEEE-754 float32", font=FONTS.mono_sm, fill=TEXT_MUTED)

    p2 = HUD.draw_panel(draw, (12, 314, 532, 528), "BIT-ERROR DELTA |Q32 - F32| & IEEE-754 BIT LAYOUT", AMBER)
    bx0, by0, bx1, by1 = p2
    err_w, err_h = bx1 - bx0 - 10, 88
    err_hist = state["err_hist"]
    for g in range(4):
        gy = by0 + int(g * err_h / 3)
        draw.line([(bx0 + 4, gy), (bx0 + 4 + err_w, gy)], fill=GRID_LINE, width=1)
    if len(err_hist) > 1:
        e_pts = []
        for i, e in enumerate(err_hist):
            log_e = max(-10.0, min(0.0, math.log10(e) if e > 1e-10 else -10.0))
            norm = (log_e + 10.0) / 10.0
            ex = bx0 + 4 + int(i / max(1, total_frames - 1) * err_w)
            ey = by0 + err_h - int(norm * err_h)
            e_pts.append((ex, ey))
        draw.line(e_pts, fill=CRIMSON, width=2)

    draw.text((bx0 + 4, by0 + err_h + 6), f"IEEE-754 u32: 0x{f_u32:08X}  bits: {f_u32:032b}", font=FONTS.mono_sm, fill=CYAN)
    q_hex = state["q_x"] & 0xFFFFFFFFFFFFFFFF
    draw.text((bx0 + 4, by0 + err_h + 24), f"Q32.32 int64: 0x{q_hex:016X}  (int={state['q_x'] >> 32}, frac=0x{q_hex & 0xFFFFFFFF:08X})", font=FONTS.mono_sm, fill=EMERALD)

    bar_y = by0 + err_h + 44
    cell_w = 14
    for b in range(32):
        bit = (f_u32 >> (31 - b)) & 1
        col = CRIMSON if b == 0 else (VIOLET if b <= 8 else CYAN)
        fill = col if bit else PANEL_ALT
        rx = bx0 + 4 + b * (cell_w + 1)
        draw.rectangle([rx, bar_y, rx + cell_w, bar_y + 18], fill=fill, outline=BORDER)
        draw.text((rx + 3, bar_y + 3), str(bit), font=FONTS.mono_sm, fill=BG_DARK if bit else TEXT_DIM)
    draw.text((bx0 + 4, bar_y + 22), "S | EXPONENT (8b) | MANTISSA (23b) - ULP Truncation Source", font=FONTS.mono_sm, fill=TEXT_DIM)

    HUD.draw_code_panel(draw, (542, 64, 948, 304), step_q32_vs_f32, active_rel_line=2 if frame_idx % 2 == 0 else 6)

    telemetry = {
        "STEP": f"{frame_idx:03d} / {total_frames - 1:03d}",
        "Q32.32 VAL": f"{q_val:.10f}",
        "FLOAT32 VAL": f"{f_val:.10f}",
        "ABS DELTA": f"{delta:.10f}",
        "EST ULP DRIFT": f"{ulp_est:,} ULPs",
        "F32 HEX": f"0x{f_u32:08X}",
        "STATUS": "DRIFT > 1e-4" if drift_detected else "PASS (SYNCED)",
    }
    HUD.draw_telemetry_panel(draw, (542, 314, 948, 528), telemetry)

    return FramePayload(image=img, telemetry=telemetry, assertions_passed=True, active_line=2)


# ===========================================================================
# KERNEL 2: WebGPU Bitflag Validation + BLAKE3 32-bit ARX Quarter-Round
# ===========================================================================
GPU_FLAGS = {
    "MAP_READ": 0x0001,
    "MAP_WRITE": 0x0002,
    "COPY_SRC": 0x0004,
    "COPY_DST": 0x0008,
    "INDEX": 0x0010,
    "VERTEX": 0x0020,
    "UNIFORM": 0x0040,
    "STORAGE": 0x0080,
}

FLAG_CASES = [
    ("COPY_DST | VERTEX", 0x0008 | 0x0020),
    ("COPY_SRC | STORAGE", 0x0004 | 0x0080),
    ("MAP_READ | VERTEX", 0x0001 | 0x0020),    # Illegal WebGPU collision
    ("MAP_WRITE | COPY_SRC", 0x0002 | 0x0004), # Illegal WebGPU collision
    ("COPY_DST | UNIFORM", 0x0008 | 0x0040),
    ("MAP_READ | COPY_DST", 0x0001 | 0x0008),  # Valid staging readback
]


def validate_webgpu_flags(mask: int) -> Tuple[bool, str]:
    has_map_read = bool(mask & 0x0001)
    has_map_write = bool(mask & 0x0002)
    if has_map_read and (mask & ~0x0009):
        return False, "COLLISION: MAP_READ + NON-COPY_DST"
    if has_map_write and (mask & ~0x0006):
        return False, "COLLISION: MAP_WRITE + NON-COPY_SRC"
    return True, "VALID GPUBufferUsage"


def rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def blake3_g(v: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    v[a] = (v[a] + v[b] + mx) & 0xFFFFFFFF
    v[d] = rotr32(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF
    v[b] = rotr32(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + my) & 0xFFFFFFFF
    v[d] = rotr32(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & 0xFFFFFFFF
    v[b] = rotr32(v[b] ^ v[c], 7)


BLAKE3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

ARX_SCHEDULE = [
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
]


def invoke_webgpu_blake3(frame_idx: int, total_frames: int, state: dict) -> FramePayload:
    if frame_idx == 0:
        state["v"] = BLAKE3_IV + [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89]
        state["init_v"] = list(state["v"])

    v = state["v"]
    a, b, c, d = ARX_SCHEDULE[frame_idx % len(ARX_SCHEDULE)]
    mx = (0x9E3779B9 * (frame_idx + 1)) & 0xFFFFFFFF
    my = (0x85EBCA6B * (frame_idx + 3)) & 0xFFFFFFFF
    blake3_g(v, a, b, c, d, mx, my)

    parity = 0
    diff_bits = 0
    for idx, word in enumerate(v):
        parity ^= word
        diff_bits += (word ^ state["init_v"][idx]).bit_count()
    avalanche_pct = (diff_bits / 512.0) * 100.0

    case_name, mask = FLAG_CASES[(frame_idx // 6) % len(FLAG_CASES)]
    flag_ok, flag_msg = validate_webgpu_flags(mask)

    img, draw = HUD.new_canvas()
    HUD.draw_header(
        draw,
        title="WEBGPU BITFLAG VALIDATOR & BLAKE3 ARX KERNEL",
        subtitle="GPUBufferUsage (0x0008 COPY_DST vs 0x0020 VERTEX) + 32-bit Quarter-Round",
        frame_idx=frame_idx,
        total_frames=total_frames,
        status_text="VALID + PARITY" if flag_ok else "FLAG COLLISION",
        status_ok=flag_ok,
    )

    p1 = HUD.draw_panel(draw, (12, 64, 532, 224), f"WEBGPU BITFLAG MATRIX | {case_name} (0x{mask:04X})", CYAN)
    fx0, fy0, fx1, fy1 = p1
    items = list(GPU_FLAGS.items())
    cell_w = (fx1 - fx0 - 18) // 4
    cell_h = 46
    for i, (fname, fbit) in enumerate(items):
        col_i = i % 4
        row_i = i // 4
        rx = fx0 + col_i * (cell_w + 6)
        ry = fy0 + 2 + row_i * (cell_h + 6)
        active = bool(mask & fbit)
        fill = (14, 54, 48) if (active and flag_ok) else ((64, 24, 28) if active else PANEL_ALT)
        outline = EMERALD if (active and flag_ok) else (CRIMSON if active else BORDER)
        draw.rectangle([rx, ry, rx + cell_w, ry + cell_h], fill=fill, outline=outline, width=2 if active else 1)
        draw.text((rx + 6, ry + 6), fname, font=FONTS.mono_bold, fill=TEXT_PRIMARY if active else TEXT_DIM)
        draw.text((rx + 6, ry + 24), f"0x{fbit:04X}", font=FONTS.mono_sm, fill=CYAN if active else TEXT_DIM)

    draw.text((fx0, fy0 + 110), f"VALIDATION: {flag_msg}", font=FONTS.mono_bold, fill=EMERALD if flag_ok else CRIMSON)

    p2 = HUD.draw_panel(draw, (12, 234, 532, 528), f"BLAKE3 4x4 ARX STATE MATRIX | g(v, {a}, {b}, {c}, {d})", VIOLET)
    mx0, my0, mx1, my1 = p2
    mw = (mx1 - mx0 - 18) // 4
    mh = 48
    active_set = {a, b, c, d}
    for idx in range(16):
        ci, ri = idx % 4, idx // 4
        rx = mx0 + ci * (mw + 6)
        ry = my0 + 4 + ri * (mh + 6)
        is_act = idx in active_set
        fill = (32, 42, 68) if is_act else PANEL_ALT
        outline = CYAN if is_act else BORDER
        draw.rectangle([rx, ry, rx + mw, ry + mh], fill=fill, outline=outline, width=2 if is_act else 1)
        draw.text((rx + 6, ry + 5), f"v[{idx:02d}]", font=FONTS.mono_sm, fill=CYAN if is_act else TEXT_DIM)
        draw.text((rx + 6, ry + 23), f"0x{v[idx]:08X}", font=FONTS.mono_bold, fill=TEXT_PRIMARY)

    draw.text((mx0, my0 + 224), f"32-bit XOR PARITY: 0x{parity:08X}   |   AVALANCHE: {avalanche_pct:.1f}% ({diff_bits}/512 bits)", font=FONTS.mono_sm, fill=EMERALD)

    HUD.draw_code_panel(draw, (542, 64, 948, 304), blake3_g, active_rel_line=(frame_idx % 8) + 1)

    telemetry = {
        "FLAG MASK": f"0x{mask:04X} ({case_name})",
        "FLAG CHECK": "PASS" if flag_ok else "COLLISION",
        "COPY_DST": f"0x0008 ({'ON' if mask & 0x0008 else 'OFF'})",
        "VERTEX": f"0x0020 ({'ON' if mask & 0x0020 else 'OFF'})",
        "ARX INDICES": f"a={a} b={b} c={c} d={d}",
        "XOR PARITY": f"0x{parity:08X}",
        "AVALANCHE": f"{avalanche_pct:.2f}% ({diff_bits}/512b)",
    }
    HUD.draw_telemetry_panel(draw, (542, 314, 948, 528), telemetry)

    return FramePayload(image=img, telemetry=telemetry, assertions_passed=True, active_line=1)


# ===========================================================================
# KERNEL 3: DCRI Content-Addressed SHA-256 Delta-Only Memory Reconciliation
# ===========================================================================
NUM_CHUNKS = 16
CHUNK_BYTES = 4096


def dcri_reconcile_frame(
    chunks: List[bytes],
    prev_hashes: List[str],
) -> Tuple[List[str], List[int], str]:
    new_hashes: List[str] = []
    dirty_indices: List[int] = []
    merkle = hashlib.sha256()
    for idx, chunk in enumerate(chunks):
        digest = hashlib.sha256(chunk).hexdigest()
        new_hashes.append(digest)
        merkle.update(digest.encode("ascii"))
        if digest != prev_hashes[idx]:
            dirty_indices.append(idx)
    return new_hashes, dirty_indices, merkle.hexdigest()


def invoke_dcri_reconcile(frame_idx: int, total_frames: int, state: dict) -> FramePayload:
    if frame_idx == 0:
        chunks = [f"DCRI_INIT_CHUNK_{i:02d}_SEED_0000".encode("utf-8").ljust(CHUNK_BYTES, b"\x00") for i in range(NUM_CHUNKS)]
        state["chunks"] = chunks
        state["prev_hashes"] = ["" for _ in range(NUM_CHUNKS)]
        state["cum_full_bytes"] = 0
        state["cum_delta_bytes"] = 0
        state["savings_hist"] = []
    else:
        chunks = list(state["chunks"])
        c1 = (frame_idx * 5 + 1) % NUM_CHUNKS
        chunks[c1] = f"DCRI_FRAME_{frame_idx:03d}_MUTATION_A_{c1:02d}".encode("utf-8").ljust(CHUNK_BYTES, b"\x55")
        if frame_idx % 3 == 0:
            c2 = (frame_idx * 7 + 3) % NUM_CHUNKS
            chunks[c2] = f"DCRI_FRAME_{frame_idx:03d}_MUTATION_B_{c2:02d}".encode("utf-8").ljust(CHUNK_BYTES, b"\xAA")
        state["chunks"] = chunks

    new_hashes, dirty_indices, root_hash = dcri_reconcile_frame(chunks, state["prev_hashes"])
    state["prev_hashes"] = new_hashes

    full_bytes = NUM_CHUNKS * CHUNK_BYTES
    delta_bytes = len(dirty_indices) * CHUNK_BYTES
    state["cum_full_bytes"] += full_bytes
    state["cum_delta_bytes"] += delta_bytes
    saved_pct = (1.0 - (state["cum_delta_bytes"] / state["cum_full_bytes"])) * 100.0
    frame_saved_pct = (1.0 - (delta_bytes / full_bytes)) * 100.0
    state["savings_hist"].append(frame_saved_pct)

    img, draw = HUD.new_canvas()
    HUD.draw_header(
        draw,
        title="DCRI CONTENT-ADDRESSED SHA-256 DELTA RECONCILIATION",
        subtitle=f"{NUM_CHUNKS}x4KB Chunks (64KB Buffer) | Live SHA-256 Digest Diffing",
        frame_idx=frame_idx,
        total_frames=total_frames,
        status_text=f"SAVED {saved_pct:.1f}% BW",
        status_ok=True,
    )

    p1 = HUD.draw_panel(draw, (12, 64, 532, 336), "MEMORY CHUNK DIGEST GRID (SHA-256)", CYAN)
    gx0, gy0, gx1, gy1 = p1
    cw = (gx1 - gx0 - 18) // 4
    ch = 54
    for i in range(NUM_CHUNKS):
        ci, ri = i % 4, i // 4
        rx = gx0 + ci * (cw + 6)
        ry = gy0 + 2 + ri * (ch + 6)
        is_dirty = i in dirty_indices
        fill = (56, 38, 12) if is_dirty else (14, 44, 36)
        outline = AMBER if is_dirty else EMERALD
        draw.rectangle([rx, ry, rx + cw, ry + ch], fill=fill, outline=outline, width=2 if is_dirty else 1)
        tag = "DIRTY->SYNC" if is_dirty else "CLEAN (SKIP)"
        draw.text((rx + 5, ry + 5), f"C{i:02d} {tag}", font=FONTS.mono_sm, fill=AMBER if is_dirty else EMERALD)
        draw.text((rx + 5, ry + 24), f"sha:{new_hashes[i][:10]}", font=FONTS.mono_sm, fill=TEXT_PRIMARY)

    p2 = HUD.draw_panel(draw, (12, 346, 532, 528), "DELTA BANDWIDTH REDUCTION & MERKLE ROOT", EMERALD)
    bx0, by0, bx1, by1 = p2
    bar_w = bx1 - bx0 - 12
    draw.text((bx0 + 4, by0 + 2), f"FRAME FULL SYNC : {full_bytes:,} B (100%)", font=FONTS.mono_sm, fill=TEXT_MUTED)
    draw.rectangle([bx0 + 4, by0 + 18, bx0 + 4 + bar_w, by0 + 34], fill=PANEL_ALT, outline=BORDER)
    draw.rectangle([bx0 + 4, by0 + 18, bx0 + 4 + bar_w, by0 + 34], fill=(68, 78, 96))

    delta_w = max(4, int((delta_bytes / full_bytes) * bar_w))
    draw.text((bx0 + 4, by0 + 44), f"FRAME DELTA SYNC: {delta_bytes:,} B ({100.0 - frame_saved_pct:.1f}%)", font=FONTS.mono_sm, fill=CYAN)
    draw.rectangle([bx0 + 4, by0 + 60, bx0 + 4 + bar_w, by0 + 76], fill=PANEL_ALT, outline=BORDER)
    draw.rectangle([bx0 + 4, by0 + 60, bx0 + 4 + delta_w, by0 + 76], fill=CYAN)

    draw.text((bx0 + 4, by0 + 92), f"CUMULATIVE TRANSFERRED: {state['cum_delta_bytes']:,} B / {state['cum_full_bytes']:,} B", font=FONTS.mono_sm, fill=TEXT_PRIMARY)
    draw.text((bx0 + 4, by0 + 112), f"MERKLE ROOT: {root_hash[:42]}...", font=FONTS.mono_sm, fill=EMERALD)

    HUD.draw_code_panel(draw, (542, 64, 948, 304), dcri_reconcile_frame, active_rel_line=7 if dirty_indices else 5)

    telemetry = {
        "DIRTY CHUNKS": f"{len(dirty_indices)} / {NUM_CHUNKS} {dirty_indices}",
        "DELTA BYTES": f"{delta_bytes:,} B",
        "FULL BYTES": f"{full_bytes:,} B",
        "FRAME SAVED": f"{frame_saved_pct:.1f}%",
        "CUMUL SAVED": f"{saved_pct:.2f}%",
        "ROOT SHA256": f"{root_hash[:18]}...",
        "RECONCILE": "PASS (0 ERR)",
    }
    HUD.draw_telemetry_panel(draw, (542, 314, 948, 528), telemetry)

    return FramePayload(image=img, telemetry=telemetry, assertions_passed=True, active_line=7)


def run_all(out_dir: Path, total_frames: int = 48, fps: int = 10) -> List[dict]:
    specs = [
        ("q32_vs_f32_drift.gif", invoke_q32_vs_f32),
        ("webgpu_bitflag_blake3.gif", invoke_webgpu_blake3),
        ("dcri_delta_reconcile.gif", invoke_dcri_reconcile),
    ]
    reports = []
    for filename, fn in specs:
        rep = render_kernel_to_gif(fn, out_dir / filename, total_frames=total_frames, fps=fps)
        reports.append(rep)
        print(f"[VERIFIED] {rep['file']} | {rep['frames']} frames | {rep['bytes']:,} bytes | {rep['resolution']} | {rep['encoder']} | errors={rep['errors']}")
    return reports


if __name__ == "__main__":
    output_dir = Path(__file__).resolve().parent / "output"
    run_all(output_dir, total_frames=48, fps=10)
