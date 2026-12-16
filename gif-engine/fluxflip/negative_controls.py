"""
Adversarial negative-control generators for FLUXFLIP1.0.
Covers all 8 required tamper/corruption classes plus container-level mutations.
"""
from __future__ import annotations

import io
from PIL import Image, ImageSequence

from fluxflip_format import FluxFlipReceipt, FrameReceipt
from gif_injector import inject_receipt
from gif_parser import extract_fluxflip_receipt, parse_gif_stream
from gif_verifier import AlternateKernel, build_ep001_fixture_gif


def _reseal_receipt(receipt: FluxFlipReceipt) -> FluxFlipReceipt:
    """Recompute outer receipt_digest (simulating an adversary who knows the envelope format)."""
    digest = receipt.compute_receipt_digest()
    return FluxFlipReceipt(**{**receipt.__dict__, "receipt_digest": digest})


def attack_modify_gif_pixel(gif_bytes: bytes, target_frame: int = 3) -> bytes:
    """1. Modify a single pixel in GIF image data while preserving the embedded receipt."""
    _, receipt = extract_fluxflip_receipt(gif_bytes)
    with Image.open(io.BytesIO(gif_bytes)) as im:
        palette_img = Image.new("P", (1, 1))
        base_palette = im.getpalette() or []
        palette_img.putpalette(base_palette + [0] * max(0, 768 - len(base_palette)))

        frames = []
        for idx, f in enumerate(ImageSequence.Iterator(im)):
            if f.mode == "P":
                p_frame = f.copy()
            else:
                p_frame = f.convert("RGB").quantize(palette=palette_img, dither=Image.Dither.NONE)
            if idx == target_frame:
                px = p_frame.load()
                px[0, 0] = (int(px[0, 0]) + 1) % 4
            frames.append(p_frame)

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


def attack_modify_state_digest(gif_bytes: bytes, target_frame: int = 4, *, reseal: bool = True) -> bytes:
    """2. Flip 1 bit in the embedded state_hash of target_frame."""
    _, receipt = extract_fluxflip_receipt(gif_bytes)
    frames = list(receipt.frames)
    fr = frames[target_frame]
    mutated_hash = bytes([fr.state_hash[0] ^ 0x01]) + fr.state_hash[1:]
    frames[target_frame] = FrameReceipt(
        frame_index=fr.frame_index,
        state_hash=mutated_hash,
        provenance_hash=fr.provenance_hash,
        pixel_hash=fr.pixel_hash,
    )
    bad = FluxFlipReceipt(**{**receipt.__dict__, "frames": frames})
    if reseal:
        bad = _reseal_receipt(bad)
    return inject_receipt(gif_bytes, bad, replace_existing=True)


def attack_reorder_frame_receipts(gif_bytes: bytes, i: int = 2, j: int = 5) -> bytes:
    """3. Swap two frame receipts (re-sealed)."""
    _, receipt = extract_fluxflip_receipt(gif_bytes)
    frames = list(receipt.frames)
    frames[i], frames[j] = frames[j], frames[i]
    bad = _reseal_receipt(FluxFlipReceipt(**{**receipt.__dict__, "frames": frames}))
    return inject_receipt(gif_bytes, bad, replace_existing=True)


def attack_drop_final_receipt(gif_bytes: bytes) -> bytes:
    """4. Remove the final frame receipt and decrement header frame_count (re-sealed)."""
    _, receipt = extract_fluxflip_receipt(gif_bytes)
    truncated_frames = receipt.frames[:-1]
    bad = FluxFlipReceipt(
        **{
            **receipt.__dict__,
            "frame_count": len(truncated_frames),
            "frames": truncated_frames,
        }
    )
    bad = FluxFlipReceipt(**{**bad.__dict__, "genesis_hash": bad.compute_genesis_hash()})
    bad = _reseal_receipt(bad)
    return inject_receipt(gif_bytes, bad, replace_existing=True)


def attack_wrong_kernel_identity(gif_bytes: bytes, *, registered: bool = True) -> bytes:
    """5. Replace kernel_id with either an unsupported kernel or a different registered kernel."""
    _, receipt = extract_fluxflip_receipt(gif_bytes)
    new_id = AlternateKernel.kernel_id if registered else "ep999.unknown.kernel"
    bad = FluxFlipReceipt(**{**receipt.__dict__, "kernel_id": new_id})
    bad = FluxFlipReceipt(**{**bad.__dict__, "genesis_hash": bad.compute_genesis_hash()})
    bad = _reseal_receipt(bad)
    return inject_receipt(gif_bytes, bad, replace_existing=True)


def attack_invalid_loop_closure() -> bytes:
    """6. Generate a valid non-closing trajectory (frame_count=5, period=8) asserting loop_closure=True."""
    return build_ep001_fixture_gif(frame_count=5, period=8, loop_closure_asserted=True)


def attack_transplant_valid_receipt_to_different_gif(source_gif: bytes) -> bytes:
    """7. Pair a completely valid receipt from seed=7 with a different GIF (seed=13)."""
    _, valid_receipt = extract_fluxflip_receipt(source_gif)
    other_gif = build_ep001_fixture_gif(seed=13)
    return inject_receipt(other_gif, valid_receipt, replace_existing=True)


def attack_truncate_application_extension(gif_bytes: bytes) -> bytes:
    """8. Truncate bytes inside the FLUXFLIP1.0 Application Extension block."""
    parsed = parse_gif_stream(gif_bytes)
    assert parsed.fluxflip_span is not None
    start, end = parsed.fluxflip_span
    # Cut off the second half of the extension block (leaves broken sub-block framing)
    mid = start + (end - start) // 2
    return gif_bytes[:mid] + gif_bytes[end:]


def attack_strip_extension(gif_bytes: bytes) -> bytes:
    """9. Remove FLUXFLIP1.0 extension entirely (plain GIF must fail-closed)."""
    parsed = parse_gif_stream(gif_bytes)
    assert parsed.fluxflip_span is not None
    start, end = parsed.fluxflip_span
    return gif_bytes[:start] + gif_bytes[end:]
