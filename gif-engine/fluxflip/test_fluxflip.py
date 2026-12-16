"""
Automated conformance test suite for FLUXFLIP1.0 Prototype 1.
Run with: pytest -v test_fluxflip.py
"""
from __future__ import annotations

import io
import json
from pathlib import Path
from PIL import Image, ImageSequence
import pytest

import fluxflip_cli
from fluxflip_format import _blake3_256_pure
from gif_verifier import build_ep001_fixture_gif, verify_gif
from q32_rasterizer import (
    EP001Q32GeometryKernel,
    Q32_MAX,
    Q32_MIN,
    Q32_ONE,
    check_q32_overflow,
    q32_add,
    q32_mul,
)
from negative_controls import (
    attack_drop_final_receipt,
    attack_invalid_loop_closure,
    attack_modify_gif_pixel,
    attack_modify_state_digest,
    attack_reorder_frame_receipts,
    attack_strip_extension,
    attack_transplant_valid_receipt_to_different_gif,
    attack_truncate_application_extension,
    attack_wrong_kernel_identity,
)


def test_blake3_official_vectors() -> None:
    """Verify pure-Python BLAKE3-256 matches official BLAKE3 test vectors (0 B and 2048 B)."""
    # Official BLAKE3 vector for input_len=0
    assert _blake3_256_pure(b"").hex() == (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )
    # Official BLAKE3 vector for input_len=2048 (bytes[i] = i % 251; matches flux-chamber-core)
    vec2048 = bytes(i % 251 for i in range(2048))
    assert _blake3_256_pure(vec2048).hex() == (
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
    )


def test_reproducibility_and_pass() -> None:
    gif_a = build_ep001_fixture_gif(seed=7, frame_count=8, period=8)
    gif_b = build_ep001_fixture_gif(seed=7, frame_count=8, period=8)
    assert gif_a == gif_b, "Deterministic build must produce bit-identical artifacts."

    report = verify_gif(gif_a)
    assert report.passed, report.summary()
    assert report.frame_count == 8


def test_standard_decoder_viewer_compatibility() -> None:
    gif_bytes = build_ep001_fixture_gif(width=64, height=64, frame_count=8)
    with Image.open(io.BytesIO(gif_bytes)) as im:
        assert im.format == "GIF"
        assert im.size == (64, 64)
        frames = [f.convert("RGBA") for f in ImageSequence.Iterator(im)]
        assert len(frames) == 8


def test_nc1_modified_gif_image_data_localized() -> None:
    gif = build_ep001_fixture_gif()
    tampered = attack_modify_gif_pixel(gif, target_frame=3)
    report = verify_gif(tampered)
    assert not report.passed
    visual_failures = [f for f in report.failures if f.layer == "VISUAL"]
    assert any(f.frame_index == 3 for f in visual_failures), report.summary()


def test_nc2_modified_state_digest_localized() -> None:
    gif = build_ep001_fixture_gif()
    tampered = attack_modify_state_digest(gif, target_frame=4, reseal=True)
    report = verify_gif(tampered)
    assert not report.passed
    assert any(f.layer == "EXECUTION" and f.frame_index == 4 for f in report.failures), report.summary()


def test_nc3_reordered_frame_receipts_localized() -> None:
    gif = build_ep001_fixture_gif()
    tampered = attack_reorder_frame_receipts(gif, i=2, j=5)
    report = verify_gif(tampered)
    assert not report.passed
    assert any(f.code == "FRAME_ORDER_VIOLATION" and f.frame_index == 2 for f in report.failures), report.summary()


def test_nc4_missing_final_receipt() -> None:
    gif = build_ep001_fixture_gif()
    tampered = attack_drop_final_receipt(gif)
    report = verify_gif(tampered)
    assert not report.passed
    assert any(f.code == "FRAME_COUNT_MISMATCH" for f in report.failures), report.summary()


def test_nc5_incorrect_kernel_identity_unregistered_and_registered() -> None:
    gif = build_ep001_fixture_gif()

    unregistered = attack_wrong_kernel_identity(gif, registered=False)
    rep_unreg = verify_gif(unregistered)
    assert not rep_unreg.passed
    assert any(f.code == "UNSUPPORTED_KERNEL" for f in rep_unreg.failures), rep_unreg.summary()

    wrong_reg = attack_wrong_kernel_identity(gif, registered=True)
    rep_reg = verify_gif(wrong_reg)
    assert not rep_reg.passed
    # Frame 0 matches initial_state, frame 1 diverges on step()
    assert any(f.layer == "EXECUTION" and f.frame_index == 1 for f in rep_reg.failures), rep_reg.summary()


def test_nc6_invalid_loop_closure_assertion() -> None:
    bad_loop = attack_invalid_loop_closure()
    report = verify_gif(bad_loop)
    assert not report.passed
    assert any(
        f.layer == "LOOP_CLOSURE" and f.code == "LOOP_CLOSURE_VIOLATION" and f.frame_index == 4
        for f in report.failures
    ), report.summary()


def test_nc7_valid_receipt_transplanted_to_different_gif() -> None:
    gif = build_ep001_fixture_gif(seed=7)
    transplanted = attack_transplant_valid_receipt_to_different_gif(gif)
    report = verify_gif(transplanted)
    assert not report.passed
    assert any(f.layer == "VISUAL" and f.frame_index == 0 for f in report.failures), report.summary()


def test_nc8_truncated_application_extension() -> None:
    gif = build_ep001_fixture_gif()
    truncated = attack_truncate_application_extension(gif)
    report = verify_gif(truncated)
    assert not report.passed
    assert any(f.layer == "CONTAINER" for f in report.failures), report.summary()


def test_nc9_missing_extension_fails_closed() -> None:
    gif = build_ep001_fixture_gif()
    stripped = attack_strip_extension(gif)
    report = verify_gif(stripped)
    assert not report.passed
    assert any(f.code == "MISSING_FLUXFLIP_EXTENSION" for f in report.failures), report.summary()


def test_q32_arithmetic_and_overflow_guard() -> None:
    assert q32_mul(Q32_ONE, Q32_ONE) == Q32_ONE
    assert q32_add(Q32_ONE, Q32_ONE) == 2 * Q32_ONE
    with pytest.raises(OverflowError):
        check_q32_overflow(Q32_MAX + 1)
    with pytest.raises(OverflowError):
        check_q32_overflow(Q32_MIN - 1)


def test_q32_geometry_kernel_reproducibility_and_tamper() -> None:
    k = EP001Q32GeometryKernel()
    gif_a = build_ep001_fixture_gif(
        width=128, height=128, frame_count=16, seed=7, period=16, radius_px=38, kernel=k
    )
    gif_b = build_ep001_fixture_gif(
        width=128, height=128, frame_count=16, seed=7, period=16, radius_px=38, kernel=k
    )
    assert gif_a == gif_b

    rep_ok = verify_gif(gif_a)
    assert rep_ok.passed, rep_ok.summary()
    assert rep_ok.kernel_id == "ep001.q32.geometry"
    assert rep_ok.frame_count == 16

    # Non-closing trajectory must fail closed on LOOP_CLOSURE
    gif_open = build_ep001_fixture_gif(
        width=128, height=128, frame_count=11, seed=7, period=16, radius_px=38,
        loop_closure_asserted=True, kernel=k,
    )
    rep_open = verify_gif(gif_open)
    assert not rep_open.passed
    assert any(f.layer == "LOOP_CLOSURE" for f in rep_open.failures), rep_open.summary()

    # Single-pixel tamper on Q32.32 geometry GIF must localize to target frame
    tampered = attack_modify_gif_pixel(gif_a, target_frame=5)
    rep_tamp = verify_gif(tampered)
    assert not rep_tamp.passed
    assert any(f.layer == "VISUAL" and f.frame_index == 5 for f in rep_tamp.failures), rep_tamp.summary()


def test_cli_build_inspect_verify_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_gif = tmp_path / "ep001_q32.gif"

    rc_build = fluxflip_cli.main([
        "build", str(out_gif),
        "--kernel", "ep001.q32.geometry",
        "--width", "128", "--height", "128",
        "--frames", "16", "--period", "16", "--json",
    ])
    assert rc_build == 0
    build_json = json.loads(capsys.readouterr().out)
    assert build_json["passed"] is True
    assert build_json["kernel_id"] == "ep001.q32.geometry"
    assert out_gif.is_file()

    rc_inspect = fluxflip_cli.main(["inspect", str(out_gif), "--json"])
    assert rc_inspect == 0
    inspect_json = json.loads(capsys.readouterr().out)
    assert inspect_json["ok"] is True
    assert inspect_json["arithmetic_spec"] == "Q32.32-int64-exact-bresenham-midpoint"

    rc_verify = fluxflip_cli.main(["verify", str(out_gif), "--json"])
    assert rc_verify == 0
    verify_json = json.loads(capsys.readouterr().out)
    assert verify_json["passed"] is True
    assert verify_json["failure_count"] == 0

    # Tampered artifact must return exit code 1 and structured JSON failures
    bad_gif = tmp_path / "ep001_q32_tampered.gif"
    bad_gif.write_bytes(attack_modify_gif_pixel(out_gif.read_bytes(), target_frame=2))
    rc_bad = fluxflip_cli.main(["verify", str(bad_gif), "--json"])
    assert rc_bad == 1
    bad_json = json.loads(capsys.readouterr().out)
    assert bad_json["passed"] is False
    assert any(f["layer"] == "VISUAL" and f["frame_index"] == 2 for f in bad_json["failures"])
