"""
Milestone 1 — Cross-Container (GIF89a vs RFC 9649 WebP FXFP) Conformance Suite.

Verifies:
  1. Identical FLUXFLIP1.0 receipt bytes across GIF89a and Animated Lossless WebP.
  2. Both Python Verifier A and clean-room Node.js Verifier B PASS all 4 pillars on both.
  3. Adversarial WebP mutations fail closed on BOTH verifiers:
     - Single-pixel frame tamper (localized)
     - 1-bit receipt tamper inside FXFP chunk
     - Missing FXFP chunk (stripped / re-encoded WebP)
     - Truncated FXFP chunk / RIFF size mismatch
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any, Dict, Tuple

from PIL import Image, ImageSequence

from gif_parser import extract_fluxflip_receipt
from gif_verifier import build_fluxflip_artifact
from q32_rasterizer import EP001Q32GeometryKernel
from webp_container import (
    extract_webp_receipt,
    inject_webp_receipt,
    parse_webp_stream,
)

FLUXFLIP_DIR = Path(__file__).resolve().parent
VERIFIER_A = FLUXFLIP_DIR / "fluxflip_cli.py"
VERIFIER_B = FLUXFLIP_DIR / "verifier_b_js" / "verify_fluxflip.mjs"


def _run_a(path: Path) -> Tuple[int, Dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(VERIFIER_A), "verify", str(path), "--json"],
        capture_output=True, text=True, timeout=60, check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def _run_b(path: Path) -> Tuple[int, Dict[str, Any]]:
    proc = subprocess.run(
        ["node", str(VERIFIER_B), str(path), "--json"],
        capture_output=True, text=True, timeout=60, check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def _attack_webp_modify_pixel(webp_bytes: bytes, target_frame: int = 4) -> bytes:
    _, receipt = extract_webp_receipt(webp_bytes)
    with Image.open(io.BytesIO(webp_bytes)) as im:
        frames = [f.convert("RGBA").copy() for f in ImageSequence.Iterator(im)]
    px = frames[target_frame].load()
    r, g, b, a = px[0, 0]
    px[0, 0] = ((r ^ 0xFF), g, b, a)
    buf = io.BytesIO()
    frames[0].save(
        buf, format="WEBP", save_all=True, append_images=frames[1:],
        duration=80, loop=0, lossless=True, quality=100, method=4, minimize_size=False,
    )
    return inject_webp_receipt(buf.getvalue(), receipt)


def _attack_webp_strip_fxfp(webp_bytes: bytes) -> bytes:
    parsed = parse_webp_stream(webp_bytes)
    assert parsed.fxfp_span is not None
    start, end = parsed.fxfp_span
    out = bytearray(webp_bytes[:start] + webp_bytes[end:])
    struct.pack_into("<I", out, 4, len(out) - 8)
    return bytes(out)


def _attack_webp_reencode_drops_fxfp(webp_bytes: bytes) -> bytes:
    """Re-encoding via Pillow without FXFP preservation must fail closed as MISSING_FXFP_CHUNK."""
    with Image.open(io.BytesIO(webp_bytes)) as im:
        frames = [f.convert("RGBA").copy() for f in ImageSequence.Iterator(im)]
    buf = io.BytesIO()
    frames[0].save(
        buf, format="WEBP", save_all=True, append_images=frames[1:],
        duration=80, loop=0, lossless=True, quality=100,
    )
    return buf.getvalue()


def _attack_webp_flip_fxfp_bit(webp_bytes: bytes) -> bytes:
    parsed = parse_webp_stream(webp_bytes)
    assert parsed.fxfp_span is not None
    start, end = parsed.fxfp_span
    mutated = bytearray(webp_bytes)
    # Flip last byte of receipt_digest inside FXFP payload
    mutated[end - 2] ^= 0x01
    return bytes(mutated)


def _attack_webp_truncate_fxfp(webp_bytes: bytes) -> bytes:
    return webp_bytes[:-16]


def test_m1_cross_container_receipt_equivalence_and_dual_verifiers(tmp_path: Path) -> None:
    """GIF89a and WebP built from the same kernel carry bit-identical FLUXFLIP1.0 receipts and both PASS."""
    k = EP001Q32GeometryKernel()
    gif_bytes = build_fluxflip_artifact(
        fmt="gif", width=128, height=128, frame_count=16, seed=7, period=16, radius_px=38, kernel=k
    )
    webp_bytes = build_fluxflip_artifact(
        fmt="webp", width=128, height=128, frame_count=16, seed=7, period=16, radius_px=38, kernel=k
    )

    _, r_gif = extract_fluxflip_receipt(gif_bytes)
    _, r_webp = extract_webp_receipt(webp_bytes)
    assert r_gif.to_bytes() == r_webp.to_bytes()
    assert r_gif.genesis_hash == r_webp.genesis_hash
    assert r_gif.receipt_digest == r_webp.receipt_digest

    gif_path = tmp_path / "q32_geom.gif"
    webp_path = tmp_path / "q32_geom.webp"
    gif_path.write_bytes(gif_bytes)
    webp_path.write_bytes(webp_bytes)

    for p, expected_fmt in ((gif_path, "gif"), (webp_path, "webp")):
        rc_a, rep_a = _run_a(p)
        rc_b, rep_b = _run_b(p)
        assert rc_a == 0 and rep_a["passed"] is True and rep_a["container_format"] == expected_fmt
        assert rc_b == 0 and rep_b["passed"] is True and rep_b["container_format"] == expected_fmt
        for pillar in ("state_validity", "receipt_validity", "artifact_validity", "reproducibility"):
            assert rep_a["outcomes"][pillar] is True
            assert rep_b["outcomes"][pillar] is True


def test_m1_webp_adversarial_controls_dual_verifiers(tmp_path: Path) -> None:
    """Tampered frame, tampered receipt, stripped/re-encoded FXFP, and truncated WebP all fail BOTH verifiers."""
    webp_bytes = build_fluxflip_artifact(
        fmt="webp", width=128, height=128, frame_count=16, seed=7, period=16, radius_px=38,
        kernel=EP001Q32GeometryKernel(),
    )

    # 1. Tampered pixel at frame 4
    p_px = tmp_path / "bad_px.webp"
    p_px.write_bytes(_attack_webp_modify_pixel(webp_bytes, target_frame=4))
    rc_a, rep_a = _run_a(p_px)
    rc_b, rep_b = _run_b(p_px)
    assert rc_a == 1 and any(f["layer"] == "VISUAL" and f["frame_index"] == 4 for f in rep_a["failures"])
    assert rc_b == 1 and any(f["layer"] == "VISUAL" and f["frame_index"] == 4 for f in rep_b["failures"])

    # 2. Tampered FXFP receipt digest
    p_rcpt = tmp_path / "bad_rcpt.webp"
    p_rcpt.write_bytes(_attack_webp_flip_fxfp_bit(webp_bytes))
    rc_a, rep_a = _run_a(p_rcpt)
    rc_b, rep_b = _run_b(p_rcpt)
    assert rc_a == 1 and rep_a["outcomes"]["receipt_validity"] is False
    assert rc_b == 1 and rep_b["outcomes"]["receipt_validity"] is False

    # 3. Missing FXFP (stripped) & Re-encoded WebP (drops unknown FXFP chunk)
    for name, payload in (
        ("stripped.webp", _attack_webp_strip_fxfp(webp_bytes)),
        ("reencoded.webp", _attack_webp_reencode_drops_fxfp(webp_bytes)),
    ):
        p = tmp_path / name
        p.write_bytes(payload)
        rc_a, rep_a = _run_a(p)
        rc_b, rep_b = _run_b(p)
        assert rc_a == 1 and any(f["code"] == "MISSING_FXFP_CHUNK" for f in rep_a["failures"])
        assert rc_b == 1 and any(f["code"] == "MISSING_FXFP_CHUNK" for f in rep_b["failures"])

    # 4. Truncated FXFP / RIFF size mismatch
    p_trunc = tmp_path / "truncated.webp"
    p_trunc.write_bytes(_attack_webp_truncate_fxfp(webp_bytes))
    rc_a, rep_a = _run_a(p_trunc)
    rc_b, rep_b = _run_b(p_trunc)
    assert rc_a == 1 and any(f["code"] == "RIFF_SIZE_MISMATCH" for f in rep_a["failures"])
    assert rc_b == 1 and any(f["code"] == "RIFF_SIZE_MISMATCH" for f in rep_b["failures"])
