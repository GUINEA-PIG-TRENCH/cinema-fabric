"""
FLUXFLIP1.1 — Phase 3 Independent Adversarial Conformance Suite.

"One artifact. Two verifiers. One adversary."
Runs Verifier A (Python CLI) and Verifier B (clean-room Node.js ESM LZW+BLAKE3+BigInt)
side-by-side against canonical and adversarially mutated artifacts, checking all 4
separate verification outcomes:
  - state_validity
  - receipt_validity
  - artifact_validity
  - reproducibility
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Tuple

from PIL import Image, ImageSequence
import pytest

from gif_injector import inject_receipt
from gif_parser import extract_fluxflip_receipt, parse_gif_stream
from gif_verifier import build_ep001_fixture_gif
from negative_controls import (
    attack_modify_gif_pixel,
    attack_modify_state_digest,
    attack_reorder_frame_receipts,
    attack_truncate_application_extension,
    attack_wrong_kernel_identity,
)
from q32_rasterizer import (
    EP001Q32GeometryKernel,
    Q32_MAX,
    Q32_MIN,
    Q32_ONE,
    q32_add,
    q32_mul,
    q32_sub,
)

FLUXFLIP_DIR = Path(__file__).resolve().parent
VERIFIER_A = FLUXFLIP_DIR / "fluxflip_cli.py"
VERIFIER_B = FLUXFLIP_DIR / "verifier_b_js" / "verify_fluxflip.mjs"


def run_verifier_a(gif_path: Path) -> Tuple[int, Dict[str, Any]]:
    proc = subprocess.run(
        [sys.executable, str(VERIFIER_A), "verify", str(gif_path), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def run_verifier_b(gif_path: Path) -> Tuple[int, Dict[str, Any]]:
    proc = subprocess.run(
        ["node", str(VERIFIER_B), str(gif_path), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


@pytest.fixture(scope="module")
def canonical_q32_gif() -> bytes:
    return build_ep001_fixture_gif(
        width=128,
        height=128,
        frame_count=16,
        seed=7,
        period=16,
        radius_px=38,
        loop_closure_asserted=True,
        kernel=EP001Q32GeometryKernel(),
    )


def _attack_corrupt_image_subblock(gif_bytes: bytes, frame_idx: int = 4) -> bytes:
    """Challenge 3: Flip a byte inside a raw GIF image-data LZW sub-block without touching the receipt."""
    parsed = parse_gif_stream(gif_bytes)
    start, end = parsed.image_block_offsets[frame_idx]
    mutated = bytearray(gif_bytes)
    # Flip a byte in the middle of the LZW compressed payload (well past the 10-byte descriptor)
    target = start + (end - start) // 2
    mutated[target] ^= 0x55
    return bytes(mutated)


def _attack_swap_gif_frames(gif_bytes: bytes, i: int = 2, j: int = 7) -> bytes:
    """Challenge 5: Swap two decoded GIF frames while preserving frame count and original receipt."""
    _, receipt = extract_fluxflip_receipt(gif_bytes)
    with Image.open(io.BytesIO(gif_bytes)) as im:
        palette_img = Image.new("P", (1, 1))
        base_palette = im.getpalette() or []
        palette_img.putpalette(base_palette + [0] * max(0, 768 - len(base_palette)))
        frames = [
            f.copy() if f.mode == "P" else f.convert("RGB").quantize(palette=palette_img, dither=Image.Dither.NONE)
            for f in ImageSequence.Iterator(im)
        ]
    frames[i], frames[j] = frames[j], frames[i]
    buf = io.BytesIO()
    frames[0].save(
        buf,
        format="GIF",
        save_all=True,
        append_images=frames[1:],
        duration=80,
        loop=0,
        disposal=2,
        optimize=False,
    )
    return inject_receipt(buf.getvalue(), receipt)


def _attack_mutate_timing_and_loop(gif_bytes: bytes) -> bytes:
    """Challenge 6: Alter GCE frame delay (8cs -> 250cs) and NETSCAPE2.0 loop count (0 -> 1)."""
    mutated = bytearray(gif_bytes)
    # Mutate first GCE (0x21 0xF9 0x04 <packed> <delay_lo> <delay_hi> <trans> 0x00)
    gce_pos = mutated.find(b"\x21\xf9\x04")
    assert gce_pos != -1
    mutated[gce_pos + 4] = 250  # 2.50s delay
    mutated[gce_pos + 5] = 0
    # Mutate NETSCAPE2.0 loop count (0x21 0xFF 0x0B NETSCAPE2.0 0x03 0x01 <lo> <hi> 0x00)
    ns_pos = mutated.find(b"NETSCAPE2.0\x03\x01")
    if ns_pos != -1:
        mutated[ns_pos + 13] = 1
        mutated[ns_pos + 14] = 0
    return bytes(mutated)


def _attack_malform_app_extension_header(gif_bytes: bytes) -> bytes:
    """Challenge 7: Corrupt the Application Extension block size byte (0x0B -> 0x0A)."""
    parsed = parse_gif_stream(gif_bytes)
    assert parsed.fluxflip_span is not None
    start, _ = parsed.fluxflip_span
    mutated = bytearray(gif_bytes)
    mutated[start + 2] = 0x0A  # violates GIF89a spec (must be 0x0B)
    return bytes(mutated)


def test_c1_c2_dual_verifiers_pass_canonical_artifact(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Challenges 1 & 2: Both Verifier A (Python) and clean-room Verifier B (Node.js) PASS all 4 pillars."""
    artifact = tmp_path / "canonical_q32.gif"
    artifact.write_bytes(canonical_q32_gif)

    rc_a, rep_a = run_verifier_a(artifact)
    rc_b, rep_b = run_verifier_b(artifact)

    assert rc_a == 0 and rep_a["passed"] is True
    assert rc_b == 0 and rep_b["passed"] is True
    for pillar in ("state_validity", "receipt_validity", "artifact_validity", "reproducibility"):
        assert rep_a["outcomes"][pillar] is True
        assert rep_b["outcomes"][pillar] is True


def test_c3_dual_verifiers_reject_corrupted_image_subblock(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Challenge 3: Altering a raw GIF image-data sub-block without touching the receipt fails BOTH verifiers."""
    artifact = tmp_path / "corrupt_subblock.gif"
    artifact.write_bytes(_attack_corrupt_image_subblock(canonical_q32_gif, frame_idx=4))

    rc_a, rep_a = run_verifier_a(artifact)
    rc_b, rep_b = run_verifier_b(artifact)

    assert rc_a == 1 and rep_a["passed"] is False
    assert rc_b == 1 and rep_b["passed"] is False
    assert rep_a["outcomes"]["artifact_validity"] is False
    assert rep_b["outcomes"]["artifact_validity"] is False


def test_c3b_dual_verifiers_localize_single_pixel_tamper(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Single-pixel tamper at frame 6 is localized to frame 6 by BOTH verifiers."""
    artifact = tmp_path / "tamper_pixel_f6.gif"
    artifact.write_bytes(attack_modify_gif_pixel(canonical_q32_gif, target_frame=6))

    rc_a, rep_a = run_verifier_a(artifact)
    rc_b, rep_b = run_verifier_b(artifact)

    assert rc_a == 1 and rep_a["passed"] is False
    assert rc_b == 1 and rep_b["passed"] is False
    assert rep_a["outcomes"]["state_validity"] is True
    assert rep_b["outcomes"]["state_validity"] is True
    assert rep_a["outcomes"]["artifact_validity"] is False
    assert rep_b["outcomes"]["artifact_validity"] is False
    assert any(f["layer"] == "VISUAL" and f["frame_index"] == 6 for f in rep_a["failures"])
    assert any(f["layer"] == "VISUAL" and f["frame_index"] == 6 for f in rep_b["failures"])


def test_c4_dual_verifiers_reject_substituted_kernel(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Challenge 4: Substituting a different kernel ID fails BOTH verifiers on state/reproducibility."""
    artifact = tmp_path / "wrong_kernel.gif"
    artifact.write_bytes(attack_wrong_kernel_identity(canonical_q32_gif, registered=False))

    rc_a, rep_a = run_verifier_a(artifact)
    rc_b, rep_b = run_verifier_b(artifact)

    assert rc_a == 1 and rep_a["passed"] is False
    assert rc_b == 1 and rep_b["passed"] is False
    assert rep_a["outcomes"]["state_validity"] is False
    assert rep_b["outcomes"]["state_validity"] is False
    assert rep_a["outcomes"]["reproducibility"] is False
    assert rep_b["outcomes"]["reproducibility"] is False


def test_c5_dual_verifiers_reject_reordered_frames_and_receipts(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Challenge 5: Reordering either GIF frames or receipt records while preserving frame count fails BOTH."""
    swapped_gif = tmp_path / "swapped_frames.gif"
    swapped_gif.write_bytes(_attack_swap_gif_frames(canonical_q32_gif, i=2, j=7))

    rc_a, rep_a = run_verifier_a(swapped_gif)
    rc_b, rep_b = run_verifier_b(swapped_gif)
    assert rc_a == 1 and rep_a["outcomes"]["artifact_validity"] is False
    assert rc_b == 1 and rep_b["outcomes"]["artifact_validity"] is False
    assert any(f["frame_index"] == 2 for f in rep_a["failures"])
    assert any(f["frame_index"] == 2 for f in rep_b["failures"])

    swapped_rcpt = tmp_path / "swapped_receipts.gif"
    swapped_rcpt.write_bytes(attack_reorder_frame_receipts(canonical_q32_gif, i=3, j=9))

    rc_a2, rep_a2 = run_verifier_a(swapped_rcpt)
    rc_b2, rep_b2 = run_verifier_b(swapped_rcpt)
    assert rc_a2 == 1 and rep_a2["outcomes"]["receipt_validity"] is False
    assert rc_b2 == 1 and rep_b2["outcomes"]["receipt_validity"] is False
    assert any(f["code"] == "FRAME_ORDER_VIOLATION" and f["frame_index"] == 3 for f in rep_a2["failures"])
    assert any(f["code"] == "FRAME_ORDER_VIOLATION" and f["frame_index"] == 3 for f in rep_b2["failures"])


def test_c6_timing_and_loop_metadata_boundary_observable(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Challenge 6: Mutating GCE delay and NETSCAPE2.0 loop count is surfaced in container_metadata."""
    mutated_path = tmp_path / "mutated_timing.gif"
    mutated_path.write_bytes(_attack_mutate_timing_and_loop(canonical_q32_gif))

    rc_b, rep_b = run_verifier_b(mutated_path)
    # FLUXFLIP1.0 commits to state + RGBA pixels + provenance (not GCE delay); Verifier B exposes the drift
    assert rc_b == 0
    assert rep_b["container_metadata"]["gce_delays_cs"][0] == 250
    assert rep_b["container_metadata"]["netscape_loop_count"] == 1


def test_c7_dual_verifiers_reject_truncated_and_malformed_extensions(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Challenge 7: Both truncated and malformed Application Extensions fail closed on BOTH verifiers."""
    trunc_path = tmp_path / "truncated_ext.gif"
    trunc_path.write_bytes(attack_truncate_application_extension(canonical_q32_gif))

    rc_a, rep_a = run_verifier_a(trunc_path)
    rc_b, rep_b = run_verifier_b(trunc_path)
    assert rc_a == 1 and rep_a["outcomes"]["receipt_validity"] is False
    assert rc_b == 1 and rep_b["outcomes"]["receipt_validity"] is False

    mal_path = tmp_path / "malformed_ext.gif"
    mal_path.write_bytes(_attack_malform_app_extension_header(canonical_q32_gif))

    rc_a2, rep_a2 = run_verifier_a(mal_path)
    rc_b2, rep_b2 = run_verifier_b(mal_path)
    assert rc_a2 == 1 and any(f["code"] == "MALFORMED_APP_EXTENSION" for f in rep_a2["failures"])
    assert rc_b2 == 1 and any(f["code"] == "MALFORMED_APP_EXTENSION" for f in rep_b2["failures"])


def test_c8_signed_64bit_q32_boundary_overflow() -> None:
    """Challenge 8: Exact signed 64-bit Q32.32 boundary arithmetic fails closed on overflow."""
    assert q32_add(Q32_MAX, 0) == Q32_MAX
    assert q32_sub(Q32_MIN, 0) == Q32_MIN
    with pytest.raises(OverflowError):
        q32_add(Q32_MAX, 1)
    with pytest.raises(OverflowError):
        q32_sub(Q32_MIN, 1)
    with pytest.raises(OverflowError):
        q32_mul(Q32_MAX, 2 * Q32_ONE)


def test_c9_state_tamper_resealed_caught_by_both_verifiers(tmp_path: Path, canonical_q32_gif: bytes) -> None:
    """Adversary mutates frame 8 state_hash and re-seals receipt_digest; BOTH verifiers catch frame 8."""
    bad = tmp_path / "resealed_state_f8.gif"
    bad.write_bytes(attack_modify_state_digest(canonical_q32_gif, target_frame=8, reseal=True))

    rc_a, rep_a = run_verifier_a(bad)
    rc_b, rep_b = run_verifier_b(bad)
    assert rc_a == 1 and rep_a["outcomes"]["state_validity"] is False
    assert rc_b == 1 and rep_b["outcomes"]["state_validity"] is False
    assert any(f["layer"] == "EXECUTION" and f["frame_index"] == 8 for f in rep_a["failures"])
    assert any(f["layer"] == "EXECUTION" and f["frame_index"] == 8 for f in rep_b["failures"])


def test_c10_flagship_q32_vs_f32_dual_verifiers_and_adversarial_tamper(tmp_path: Path) -> None:
    """Flagship #1 (Q32.32 vs Float32 + fault frame 12): BOTH verifiers PASS clean and localize pixel tamper."""
    flagship_gif = tmp_path / "flagship_q32_vs_f32.gif"
    receipt_json = tmp_path / "flagship_q32_vs_f32.receipt.json"
    proc = subprocess.run(
        [
            sys.executable, str(VERIFIER_A), "build", str(flagship_gif),
            "--kernel", "ep001.q32.vs.f32.drift",
            "--width", "256", "--height", "160",
            "--frames", "16", "--period", "16", "--radius", "625",
            "--emit-receipt", str(receipt_json), "--json",
        ],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert proc.returncode == 0
    assert receipt_json.is_file()
    rcpt_data = json.loads(receipt_json.read_text(encoding="utf-8"))
    assert rcpt_data["kernel_id"] == "ep001.q32.vs.f32.drift"
    assert len(rcpt_data["frames"]) == 16

    rc_a, rep_a = run_verifier_a(flagship_gif)
    rc_b, rep_b = run_verifier_b(flagship_gif)
    assert rc_a == 0 and rep_a["passed"] is True
    assert rc_b == 0 and rep_b["passed"] is True

    # Tamper frame 12 (the fault-injection frame) and confirm BOTH verifiers localize frame 12
    tampered = tmp_path / "flagship_tampered_f12.gif"
    tampered.write_bytes(attack_modify_gif_pixel(flagship_gif.read_bytes(), target_frame=12))
    rc_a2, rep_a2 = run_verifier_a(tampered)
    rc_b2, rep_b2 = run_verifier_b(tampered)
    assert rc_a2 == 1 and any(f["layer"] == "VISUAL" and f["frame_index"] == 12 for f in rep_a2["failures"])
    assert rc_b2 == 1 and any(f["layer"] == "VISUAL" and f["frame_index"] == 12 for f in rep_b2["failures"])
