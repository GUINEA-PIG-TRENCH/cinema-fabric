"""
Fail-closed FLUXFLIP1.0 verifier with independent 3-layer verification:
  Layer 1: Execution integrity  H(state_t)
  Layer 2: Provenance integrity H(prev || frame_index || state_hash_t || pixel_hash_t)
  Layer 3: Visual integrity     H(canonical_pixels_t) vs decoded GIF & re-rendered output

Includes a self-contained deterministic EP001 conformance fixture kernel
(Q16.16 integer fixed-point + Bresenham rasterizer) that leaves existing EP001 code untouched.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import io
import struct
from typing import Dict, List, Optional, Protocol, Tuple

from PIL import Image, ImageSequence

from fluxflip_format import (
    FluxFlipFormatError,
    FluxFlipReceipt,
    hash_pixels,
    hash_provenance,
    hash_state,
)
from dcri_merkle_kernel import EP001DcriMerkleDiffKernel
from double_pendulum_kernel import EP001DoublePendulumChaosKernel
from gif_injector import inject_receipt
from gif_parser import GifParseError, extract_fluxflip_receipt
from periodic_pendulum_kernel import EP001PeriodicPendulumKernel
from q32_rasterizer import EP001Q32GeometryKernel
from q32_vs_f32_kernel import EP001Q32VsF32DriftKernel
from webp_container import (
    WebPParseError,
    decode_webp_canonical_rgba,
    extract_webp_receipt,
    inject_webp_receipt,
)


@dataclass(frozen=True)
class VerificationFailure:
    layer: str              # CONTAINER | RECEIPT | EXECUTION | PROVENANCE | VISUAL | LOOP_CLOSURE
    code: str
    frame_index: Optional[int]
    detail: str


@dataclass(frozen=True)
class VerificationReport:
    passed: bool
    kernel_id: Optional[str] = None
    kernel_version: Optional[str] = None
    frame_count: int = 0
    failures: List[VerificationFailure] = field(default_factory=list)
    state_validity: bool = False
    receipt_validity: bool = False
    artifact_validity: bool = False
    reproducibility: bool = False

    def summary(self) -> str:
        pillars = (
            f"state={self.state_validity} receipt={self.receipt_validity} "
            f"artifact={self.artifact_validity} repro={self.reproducibility}"
        )
        if self.passed:
            return (
                f"PASS | kernel={self.kernel_id}@{self.kernel_version} "
                f"| frames={self.frame_count} | {pillars}"
            )
        lines = [f"FAIL | {pillars}"]
        for f in self.failures:
            loc = f"frame={f.frame_index}" if f.frame_index is not None else "frame=GLOBAL"
            lines.append(f"  - [{f.layer}] {f.code} ({loc}): {f.detail}")
        return "\n".join(lines)


class DeterministicKernel(Protocol):
    kernel_id: str
    kernel_version: str
    arithmetic_spec: str

    def initial_state(self, params: bytes) -> bytes: ...
    def step(self, state: bytes, params: bytes) -> bytes: ...
    def render_rgba(self, state: bytes, width: int, height: int, params: bytes = b"") -> bytes: ...


# ---------------------------------------------------------------------------
# EP001 Conformance Fixture Kernel (pure integer Q16.16, zero floats)
# ---------------------------------------------------------------------------
# Fixed 4-color palette so GIF89a encoding is 100% lossless (no dithering drift)
EP001_PALETTE_RGB: List[Tuple[int, int, int]] = [
    (10, 14, 24),    # 0: dark slate background
    (46, 213, 115),  # 1: wireframe primary
    (255, 165, 2),   # 2: state marker
    (236, 240, 241), # 3: origin crosshair
]

# 8-step exact Q16.16 rotation table (cos, sin) for 45-degree increments (periodic orbit = 8)
_Q16_ONE = 65536
_Q16_SQRT2_2 = 46341  # round(65536 * sqrt(2) / 2)
_ROT_TABLE: List[Tuple[int, int]] = [
    (_Q16_ONE, 0),
    (_Q16_SQRT2_2, _Q16_SQRT2_2),
    (0, _Q16_ONE),
    (-_Q16_SQRT2_2, _Q16_SQRT2_2),
    (-_Q16_ONE, 0),
    (-_Q16_SQRT2_2, -_Q16_SQRT2_2),
    (0, -_Q16_ONE),
    (_Q16_SQRT2_2, -_Q16_SQRT2_2),
]


def _bresenham_line(buf: bytearray, w: int, h: int, x0: int, y0: int, x1: int, y1: int, color_idx: int) -> None:
    dx = abs(x1 - x0)
    dy = -abs(y1 - y0)
    sx = 1 if x0 < x1 else -1
    sy = 1 if y0 < y1 else -1
    err = dx + dy
    while True:
        if 0 <= x0 < w and 0 <= y0 < h:
            buf[y0 * w + x0] = color_idx
        if x0 == x1 and y0 == y1:
            break
        e2 = 2 * err
        if e2 >= dy:
            err += dy
            x0 += sx
        if e2 <= dx:
            err += dx
            y0 += sy


class EP001FixtureKernel:
    """
    Deterministic fixed-point wireframe polygon kernel.
    Params: <IIH (seed: u32, period: u32, radius_px: u16)
    State:  <III (step_mod_period: u32, phase_idx: u32, checksum_acc: u32)
    """

    kernel_id = "ep001.wireframe.orbit"
    kernel_version = "1.0.0"
    arithmetic_spec = "Q16.16-int64-exact-bresenham"

    @staticmethod
    def pack_params(seed: int, period: int, radius_px: int) -> bytes:
        return struct.pack("<IIH", seed, period, radius_px)

    @staticmethod
    def unpack_params(params: bytes) -> Tuple[int, int, int]:
        if len(params) != 10:
            raise ValueError(f"EP001 params must be 10 bytes, got {len(params)}.")
        seed, period, radius = struct.unpack("<IIH", params)
        if period == 0:
            raise ValueError("EP001 period must be > 0.")
        return seed, period, radius

    def initial_state(self, params: bytes) -> bytes:
        seed, _, _ = self.unpack_params(params)
        phase_idx = seed % 8
        acc = (seed * 2654435761) & 0xFFFFFFFF
        return struct.pack("<III", 0, phase_idx, acc)

    def step(self, state: bytes, params: bytes) -> bytes:
        seed, period, _ = self.unpack_params(params)
        step_idx, _, _ = struct.unpack("<III", state)
        next_step = (step_idx + 1) % period
        next_phase = (seed + next_step) % 8
        # Deterministic pure function of (seed, next_step) so period closure is exact
        next_acc = ((seed + next_step) * 2654435761) & 0xFFFFFFFF
        return struct.pack("<III", next_step, next_phase, next_acc)

    def render_indexed(self, state: bytes, width: int, height: int, params: bytes) -> bytes:
        _, _, radius = self.unpack_params(params)
        _, phase_idx, _ = struct.unpack("<III", state)
        buf = bytearray(width * height)  # index 0 = background
        cx, cy = width // 2, height // 2

        # Draw 4 rotated wireframe vertices (diamond/square orbit)
        pts: List[Tuple[int, int]] = []
        for k in range(4):
            c, s = _ROT_TABLE[(phase_idx + 2 * k) % 8]
            px = cx + ((radius * c) >> 16)
            py = cy + ((radius * s) >> 16)
            pts.append((px, py))

        for k in range(4):
            x0, y0 = pts[k]
            x1, y1 = pts[(k + 1) % 4]
            _bresenham_line(buf, width, height, x0, y0, x1, y1, 1)

        # Draw vertex 0 marker (color 2) and center pixel (color 3)
        mx, my = pts[0]
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                if 0 <= mx + dx < width and 0 <= my + dy < height:
                    buf[(my + dy) * width + (mx + dx)] = 2
        if 0 <= cx < width and 0 <= cy < height:
            buf[cy * width + cx] = 3
        return bytes(buf)

    def render_rgba(self, state: bytes, width: int, height: int, params: bytes = b"") -> bytes:
        indexed = self.render_indexed(state, width, height, params)
        out = bytearray(width * height * 4)
        for i, idx in enumerate(indexed):
            r, g, b = EP001_PALETTE_RGB[idx]
            j = i * 4
            out[j] = r
            out[j + 1] = g
            out[j + 2] = b
            out[j + 3] = 255
        return bytes(out)


class AlternateKernel(EP001FixtureKernel):
    """Second registered kernel used to test incorrect-kernel-identity negative controls."""

    kernel_id = "ep001.wireframe.alt"
    kernel_version = "1.0.0"

    def step(self, state: bytes, params: bytes) -> bytes:
        seed, period, _ = self.unpack_params(params)
        step_idx, _, _ = struct.unpack("<III", state)
        next_step = (step_idx + 1) % period
        next_phase = (seed + next_step + 1) % 8  # intentionally diverges from EP001FixtureKernel
        next_acc = ((seed + next_step + 99) * 2654435761) & 0xFFFFFFFF
        return struct.pack("<III", next_step, next_phase, next_acc)


DEFAULT_KERNEL_REGISTRY: Dict[Tuple[str, str], DeterministicKernel] = {
    (EP001FixtureKernel.kernel_id, EP001FixtureKernel.kernel_version): EP001FixtureKernel(),
    (AlternateKernel.kernel_id, AlternateKernel.kernel_version): AlternateKernel(),
    (EP001Q32GeometryKernel.kernel_id, EP001Q32GeometryKernel.kernel_version): EP001Q32GeometryKernel(),
    (EP001Q32VsF32DriftKernel.kernel_id, EP001Q32VsF32DriftKernel.kernel_version): EP001Q32VsF32DriftKernel(),
    (EP001DcriMerkleDiffKernel.kernel_id, EP001DcriMerkleDiffKernel.kernel_version): EP001DcriMerkleDiffKernel(),
    (EP001DoublePendulumChaosKernel.kernel_id, EP001DoublePendulumChaosKernel.kernel_version): EP001DoublePendulumChaosKernel(),
    (EP001PeriodicPendulumKernel.kernel_id, EP001PeriodicPendulumKernel.kernel_version): EP001PeriodicPendulumKernel(),
}


def decode_gif_canonical_rgba(gif_bytes: bytes) -> Tuple[int, int, List[bytes]]:
    """Decode GIF frames via standard Pillow decoder into canonical RGBA buffers."""
    try:
        with Image.open(io.BytesIO(gif_bytes)) as im:
            if im.format != "GIF":
                raise ValueError(f"Decoded format is {im.format}, expected GIF.")
            width, height = im.size
            frames: List[bytes] = []
            for frame in ImageSequence.Iterator(im):
                rgba = frame.convert("RGBA")
                if rgba.size != (width, height):
                    raise ValueError(f"Frame size {rgba.size} != logical screen {(width, height)}.")
                frames.append(rgba.tobytes())
            return width, height, frames
    except Exception as exc:
        raise GifParseError("GIF_DECODE_FAILED", f"Standard GIF decoder failed: {exc}") from exc


def build_fluxflip_artifact(
    *,
    fmt: str = "gif",
    width: int = 64,
    height: int = 64,
    frame_count: int = 8,
    seed: int = 7,
    period: int = 8,
    radius_px: int = 20,
    loop_closure_asserted: bool = True,
    kernel: Optional[object] = None,
) -> bytes:
    """Produce a valid, lossless GIF89a or Animated WebP with embedded FLUXFLIP1.0 receipt."""
    fmt_norm = fmt.lower().strip()
    if fmt_norm not in ("gif", "webp"):
        raise ValueError(f"Unsupported format {fmt!r}; expected 'gif' or 'webp'.")

    k = kernel if kernel is not None else EP001FixtureKernel()
    params = k.pack_params(seed=seed, period=period, radius_px=radius_px)

    palette_rgb = getattr(k, "palette_rgb", EP001_PALETTE_RGB)
    palette_flat: List[int] = []
    for r, g, b in palette_rgb:
        palette_flat.extend([r, g, b])
    palette_flat.extend([0] * (768 - len(palette_flat)))

    pil_frames: List[Image.Image] = []
    state_hashes: List[bytes] = []
    pixel_hashes: List[bytes] = []

    state = k.initial_state(params)
    for t in range(frame_count):
        state_hashes.append(hash_state(state))
        rgba = k.render_rgba(state, width, height, params)
        pixel_hashes.append(hash_pixels(t, width, height, rgba))

        if fmt_norm == "gif":
            indexed = k.render_indexed(state, width, height, params)
            img = Image.frombytes("P", (width, height), indexed)
            img.putpalette(palette_flat)
        else:
            img = Image.frombytes("RGBA", (width, height), rgba)
        pil_frames.append(img)
        state = k.step(state, params)

    receipt = FluxFlipReceipt.build(
        width=width,
        height=height,
        kernel_id=k.kernel_id,
        kernel_version=k.kernel_version,
        arithmetic_spec=k.arithmetic_spec,
        initial_params=params,
        loop_closure_asserted=loop_closure_asserted,
        state_hashes=state_hashes,
        pixel_hashes=pixel_hashes,
    )

    frame_dur = int(getattr(k, "frame_duration_ms", 80))
    buf = io.BytesIO()
    if fmt_norm == "gif":
        pil_frames[0].save(
            buf,
            format="GIF",
            save_all=True,
            append_images=pil_frames[1:],
            duration=frame_dur,
            loop=0,
            disposal=2,
            optimize=False,
        )
        return inject_receipt(buf.getvalue(), receipt)

    pil_frames[0].save(
        buf,
        format="WEBP",
        save_all=True,
        append_images=pil_frames[1:],
        duration=frame_dur,
        loop=0,
        lossless=True,
        quality=100,
        method=4,
        minimize_size=False,
    )
    return inject_webp_receipt(buf.getvalue(), receipt)


def build_ep001_fixture_gif(
    *,
    width: int = 64,
    height: int = 64,
    frame_count: int = 8,
    seed: int = 7,
    period: int = 8,
    radius_px: int = 20,
    loop_closure_asserted: bool = True,
    kernel: Optional[object] = None,
) -> bytes:
    """Produce a valid, lossless GIF89a with embedded FLUXFLIP1.0 receipt."""
    return build_fluxflip_artifact(
        fmt="gif",
        width=width,
        height=height,
        frame_count=frame_count,
        seed=seed,
        period=period,
        radius_px=radius_px,
        loop_closure_asserted=loop_closure_asserted,
        kernel=kernel,
    )


def detect_container_format(artifact_bytes: bytes) -> str:
    if len(artifact_bytes) >= 12 and artifact_bytes[0:4] == b"RIFF" and artifact_bytes[8:12] == b"WEBP":
        return "webp"
    return "gif"


def verify_artifact(
    artifact_bytes: bytes,
    registry: Optional[Dict[Tuple[str, str], DeterministicKernel]] = None,
) -> VerificationReport:
    """
    Fail-closed independent verifier supporting both GIF89a and RFC 9649 WebP containers.
    Returns PASS iff container, receipt digest, genesis, Layer 1 (Execution),
    Layer 2 (Provenance), Layer 3 (Visual), and optional loop-closure all pass.
    """
    reg = registry if registry is not None else DEFAULT_KERNEL_REGISTRY
    failures: List[VerificationFailure] = []
    container = detect_container_format(artifact_bytes)

    # 1. Container & Receipt Structural Extraction (Fail-Closed)
    try:
        if container == "webp":
            _, receipt = extract_webp_receipt(artifact_bytes)
        else:
            _, receipt = extract_fluxflip_receipt(artifact_bytes)
    except (GifParseError, WebPParseError, FluxFlipFormatError) as exc:
        return VerificationReport(
            passed=False,
            failures=[VerificationFailure("CONTAINER", exc.code, None, exc.message)],
        )

    # 2. Receipt Whole-Payload Integrity & Genesis Binding
    if receipt.compute_receipt_digest() != receipt.receipt_digest:
        failures.append(
            VerificationFailure(
                "RECEIPT",
                "RECEIPT_DIGEST_MISMATCH",
                None,
                "Embedded receipt_digest does not match serialized payload.",
            )
        )
    expected_genesis = receipt.compute_genesis_hash()
    if expected_genesis != receipt.genesis_hash:
        failures.append(
            VerificationFailure(
                "PROVENANCE",
                "GENESIS_HASH_MISMATCH",
                None,
                "Embedded genesis_hash does not match header metadata.",
            )
        )

    # 3. Kernel Resolution & Specification Check
    key = (receipt.kernel_id, receipt.kernel_version)
    kernel = reg.get(key)
    if kernel is None:
        failures.append(
            VerificationFailure(
                "EXECUTION",
                "UNSUPPORTED_KERNEL",
                None,
                f"Kernel {receipt.kernel_id}@{receipt.kernel_version} is not registered.",
            )
        )
        return VerificationReport(
            passed=False,
            kernel_id=receipt.kernel_id,
            kernel_version=receipt.kernel_version,
            frame_count=receipt.frame_count,
            failures=failures,
        )

    if receipt.arithmetic_spec != kernel.arithmetic_spec:
        failures.append(
            VerificationFailure(
                "EXECUTION",
                "ARITHMETIC_SPEC_MISMATCH",
                None,
                f"Receipt declares '{receipt.arithmetic_spec}', kernel uses '{kernel.arithmetic_spec}'.",
            )
        )

    # 4. Standard Container Decoding (Viewer Compatibility + Visual Evidence Extraction)
    try:
        if container == "webp":
            dec_w, dec_h, decoded_rgba_frames = decode_webp_canonical_rgba(artifact_bytes)
        else:
            dec_w, dec_h, decoded_rgba_frames = decode_gif_canonical_rgba(artifact_bytes)
    except (GifParseError, WebPParseError) as exc:
        failures.append(VerificationFailure("VISUAL", exc.code, None, exc.message))
        return VerificationReport(
            passed=False,
            kernel_id=receipt.kernel_id,
            kernel_version=receipt.kernel_version,
            frame_count=receipt.frame_count,
            failures=failures,
        )

    if (dec_w, dec_h) != (receipt.width, receipt.height):
        failures.append(
            VerificationFailure(
                "VISUAL",
                "DIMENSION_MISMATCH",
                None,
                f"GIF dimensions {(dec_w, dec_h)} != receipt {(receipt.width, receipt.height)}.",
            )
        )
        return VerificationReport(
            passed=False,
            kernel_id=receipt.kernel_id,
            kernel_version=receipt.kernel_version,
            frame_count=receipt.frame_count,
            failures=failures,
        )

    if len(decoded_rgba_frames) != receipt.frame_count or len(receipt.frames) != receipt.frame_count:
        failures.append(
            VerificationFailure(
                "RECEIPT",
                "FRAME_COUNT_MISMATCH",
                None,
                f"GIF has {len(decoded_rgba_frames)} frames, receipt has {len(receipt.frames)} (header={receipt.frame_count}).",
            )
        )
        return VerificationReport(
            passed=False,
            kernel_id=receipt.kernel_id,
            kernel_version=receipt.kernel_version,
            frame_count=receipt.frame_count,
            failures=failures,
        )

    # 5. Frame-by-Frame 3-Layer Verification
    try:
        state = kernel.initial_state(receipt.initial_params)
    except Exception as exc:
        failures.append(
            VerificationFailure("EXECUTION", "INVALID_INITIAL_PARAMS", 0, str(exc))
        )
        return VerificationReport(
            passed=False,
            kernel_id=receipt.kernel_id,
            kernel_version=receipt.kernel_version,
            frame_count=receipt.frame_count,
            failures=failures,
        )

    initial_state_hash = hash_state(state)
    prev_provenance = expected_genesis

    for t, (fr, gif_rgba) in enumerate(zip(receipt.frames, decoded_rgba_frames)):
        # Frame ordering check
        if fr.frame_index != t:
            failures.append(
                VerificationFailure(
                    "PROVENANCE",
                    "FRAME_ORDER_VIOLATION",
                    t,
                    f"Expected frame_index={t}, found {fr.frame_index}.",
                )
            )

        # Layer 1: Execution Integrity
        expected_state_hash = hash_state(state)
        if fr.state_hash != expected_state_hash:
            failures.append(
                VerificationFailure(
                    "EXECUTION",
                    "STATE_DIGEST_MISMATCH",
                    t,
                    f"Re-executed state digest {expected_state_hash.hex()[:16]} != embedded {fr.state_hash.hex()[:16]}.",
                )
            )

        # Layer 3: Visual Integrity (both GIF->receipt binding AND kernel renderer->GIF reproduction)
        decoded_pixel_hash = hash_pixels(t, dec_w, dec_h, gif_rgba)
        if fr.pixel_hash != decoded_pixel_hash:
            failures.append(
                VerificationFailure(
                    "VISUAL",
                    "GIF_PIXEL_HASH_MISMATCH",
                    t,
                    f"Decoded GIF pixels {decoded_pixel_hash.hex()[:16]} != receipt {fr.pixel_hash.hex()[:16]}.",
                )
            )
        rendered_rgba = kernel.render_rgba(state, dec_w, dec_h, receipt.initial_params)
        rendered_pixel_hash = hash_pixels(t, dec_w, dec_h, rendered_rgba)
        if decoded_pixel_hash != rendered_pixel_hash:
            failures.append(
                VerificationFailure(
                    "VISUAL",
                    "RENDER_REPRODUCTION_MISMATCH",
                    t,
                    f"Decoded GIF pixels {decoded_pixel_hash.hex()[:16]} != re-rendered {rendered_pixel_hash.hex()[:16]}.",
                )
            )

        # Layer 2: Provenance Integrity
        expected_prov = hash_provenance(prev_provenance, t, expected_state_hash, rendered_pixel_hash)
        if fr.provenance_hash != expected_prov:
            failures.append(
                VerificationFailure(
                    "PROVENANCE",
                    "PROVENANCE_CHAIN_MISMATCH",
                    t,
                    f"Expected chain digest {expected_prov.hex()[:16]} != embedded {fr.provenance_hash.hex()[:16]}.",
                )
            )

        prev_provenance = expected_prov
        state = kernel.step(state, receipt.initial_params)

    # 6. Loop-Closure Invariant (if asserted, T(S_{N-1}) must equal S_0)
    if receipt.loop_closure_asserted:
        closure_state_hash = hash_state(state)
        if closure_state_hash != initial_state_hash:
            failures.append(
                VerificationFailure(
                    "LOOP_CLOSURE",
                    "LOOP_CLOSURE_VIOLATION",
                    receipt.frame_count - 1,
                    f"Post-final state {closure_state_hash.hex()[:16]} != initial state {initial_state_hash.hex()[:16]}.",
                )
            )

    passed = len(failures) == 0
    state_ok = not any(f.layer in ("EXECUTION", "LOOP_CLOSURE") for f in failures)
    receipt_ok = not any(f.layer in ("CONTAINER", "RECEIPT", "PROVENANCE") for f in failures)
    artifact_ok = not any(f.layer in ("CONTAINER", "VISUAL") for f in failures)
    repro_ok = state_ok and artifact_ok and not any(
        f.code in ("RENDER_REPRODUCTION_MISMATCH", "STATE_DIGEST_MISMATCH", "UNSUPPORTED_KERNEL")
        for f in failures
    )

    return VerificationReport(
        passed=passed,
        kernel_id=receipt.kernel_id,
        kernel_version=receipt.kernel_version,
        frame_count=receipt.frame_count,
        failures=failures,
        state_validity=state_ok,
        receipt_validity=receipt_ok,
        artifact_validity=artifact_ok,
        reproducibility=repro_ok,
    )


def verify_gif(
    gif_bytes: bytes,
    registry: Optional[Dict[Tuple[str, str], DeterministicKernel]] = None,
) -> VerificationReport:
    """Backwards-compatible alias for verify_artifact."""
    return verify_artifact(gif_bytes, registry=registry)
