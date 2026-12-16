"""
FLUXFLIP1.0 binary specification, domain-separated BLAKE3 hashing,
and fail-closed canonical serialization.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import List

try:
    import blake3 as _blake3_mod
except ImportError:
    _blake3_mod = None

APP_IDENTIFIER = b"FLUXFLIP"
APP_AUTH_CODE = b"1.0"
PAYLOAD_MAGIC = b"FXFP\x01\x00\x00\x00"

FORMAT_VERSION = 1
SERIALIZATION_VERSION = 1
HASH_ALG_BLAKE3_256 = 1

FLAG_LOOP_CLOSURE = 0x01
KNOWN_FLAGS_MASK = FLAG_LOOP_CLOSURE

DOMAIN_GENESIS = b"FLUXFLIP1.0:GENESIS:"
DOMAIN_STATE = b"FLUXFLIP1.0:STATE:"
DOMAIN_PIXEL = b"FLUXFLIP1.0:PIXEL:"
DOMAIN_CHAIN = b"FLUXFLIP1.0:CHAIN:"
DOMAIN_RECEIPT = b"FLUXFLIP1.0:RECEIPT:"

# ---------------------------------------------------------------------------
# Pure-Python BLAKE3-256 fallback (spec §2.2 / §2.4, zero external deps)
# Used automatically if the native `blake3` wheel is not installed.
# ---------------------------------------------------------------------------
_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8
_B3_BLOCK_LEN = 64
_B3_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


def _b3_g(v: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    va = (v[a] + v[b] + mx) & _MASK32
    vd = _rotr32(v[d] ^ va, 16)
    vc = (v[c] + vd) & _MASK32
    vb = _rotr32(v[b] ^ vc, 12)
    va = (va + vb + my) & _MASK32
    vd = _rotr32(vd ^ va, 8)
    vc = (vc + vd) & _MASK32
    vb = _rotr32(vb ^ vc, 7)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _b3_compress(
    cv: List[int],
    block_words: List[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    v = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _MASK32, (counter >> 32) & _MASK32, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_g(v, 0, 4, 8, 12, m[0], m[1])
        _b3_g(v, 1, 5, 9, 13, m[2], m[3])
        _b3_g(v, 2, 6, 10, 14, m[4], m[5])
        _b3_g(v, 3, 7, 11, 15, m[6], m[7])
        _b3_g(v, 0, 5, 10, 15, m[8], m[9])
        _b3_g(v, 1, 6, 11, 12, m[10], m[11])
        _b3_g(v, 2, 7, 8, 13, m[12], m[13])
        _b3_g(v, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_MSG_PERM]
    return [(v[i] ^ v[i + 8]) & _MASK32 for i in range(8)]


def _bytes_to_u32_16(block: bytes) -> List[int]:
    padded = block + b"\x00" * (_B3_BLOCK_LEN - len(block))
    return list(struct.unpack("<16I", padded))


def _b3_chunk_cv(chunk: bytes, chunk_counter: int, is_root: bool) -> List[int]:
    cv = list(_B3_IV)
    n_blocks = max(1, (len(chunk) + _B3_BLOCK_LEN - 1) // _B3_BLOCK_LEN)
    for idx in range(n_blocks):
        start = idx * _B3_BLOCK_LEN
        blk = chunk[start : start + _B3_BLOCK_LEN]
        flags = 0
        if idx == 0:
            flags |= _B3_CHUNK_START
        if idx == n_blocks - 1:
            flags |= _B3_CHUNK_END
            if is_root:
                flags |= _B3_ROOT
        cv = _b3_compress(cv, _bytes_to_u32_16(blk), chunk_counter, len(blk), flags)
    return cv


def _blake3_256_pure(data: bytes) -> bytes:
    if len(data) <= _B3_CHUNK_LEN:
        return struct.pack("<8I", *_b3_chunk_cv(data, 0, is_root=True))

    cv_stack: List[List[int]] = []
    total_chunks = (len(data) + _B3_CHUNK_LEN - 1) // _B3_CHUNK_LEN
    for chunk_idx in range(total_chunks):
        start = chunk_idx * _B3_CHUNK_LEN
        chunk = data[start : start + _B3_CHUNK_LEN]
        new_cv = _b3_chunk_cv(chunk, chunk_idx, is_root=False)
        if chunk_idx < total_chunks - 1:
            merges = chunk_idx + 1
            while (merges & 1) == 0:
                left = cv_stack.pop()
                new_cv = _b3_compress(list(_B3_IV), left + new_cv, 0, _B3_BLOCK_LEN, _B3_PARENT)
                merges >>= 1
            cv_stack.append(new_cv)
        else:
            # Finalize remaining stack into root
            while len(cv_stack) > 1:
                left = cv_stack.pop()
                new_cv = _b3_compress(list(_B3_IV), left + new_cv, 0, _B3_BLOCK_LEN, _B3_PARENT)
            left = cv_stack.pop()
            root_cv = _b3_compress(
                list(_B3_IV), left + new_cv, 0, _B3_BLOCK_LEN, _B3_PARENT | _B3_ROOT
            )
            return struct.pack("<8I", *root_cv)
    raise AssertionError("unreachable")


class FluxFlipFormatError(ValueError):
    """Raised on any malformed, truncated, or unsupported receipt payload."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def _b3(domain: bytes, *parts: bytes) -> bytes:
    if _blake3_mod is not None:
        h = _blake3_mod.blake3()
        h.update(domain)
        for part in parts:
            h.update(part)
        return h.digest()
    return _blake3_256_pure(b"".join((domain, *parts)))


def hash_state(canonical_state_bytes: bytes) -> bytes:
    """Layer 1: Execution integrity digest H(state_t)."""
    return _b3(DOMAIN_STATE, canonical_state_bytes)


def hash_pixels(frame_index: int, width: int, height: int, rgba_bytes: bytes) -> bytes:
    """Layer 3: Visual integrity digest H(canonical_pixels_t)."""
    expected_len = width * height * 4
    if len(rgba_bytes) != expected_len:
        raise FluxFlipFormatError(
            "INVALID_PIXEL_BUFFER",
            f"Expected {expected_len} RGBA bytes for {width}x{height}, got {len(rgba_bytes)}",
        )
    meta = struct.pack("<III", frame_index, width, height)
    return _b3(DOMAIN_PIXEL, meta, rgba_bytes)


def hash_provenance(
    prev_provenance: bytes,
    frame_index: int,
    state_hash: bytes,
    pixel_hash: bytes,
) -> bytes:
    """Layer 2: Provenance integrity digest H(prev || frame_idx || state_hash || pixel_hash)."""
    if len(prev_provenance) != 32 or len(state_hash) != 32 or len(pixel_hash) != 32:
        raise FluxFlipFormatError("INVALID_DIGEST_LEN", "All digests must be 32 bytes.")
    return _b3(
        DOMAIN_CHAIN,
        prev_provenance,
        struct.pack("<I", frame_index),
        state_hash,
        pixel_hash,
    )


def _pack_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > 0xFFFF:
        raise FluxFlipFormatError("STRING_TOO_LONG", "UTF-8 field exceeds 65535 bytes.")
    return struct.pack("<H", len(raw)) + raw


def _unpack_str(buf: bytes, offset: int) -> tuple[str, int]:
    if offset + 2 > len(buf):
        raise FluxFlipFormatError("TRUNCATED_PAYLOAD", "Unexpected EOF reading string length.")
    (length,) = struct.unpack_from("<H", buf, offset)
    offset += 2
    if offset + length > len(buf):
        raise FluxFlipFormatError("TRUNCATED_PAYLOAD", "Unexpected EOF reading string bytes.")
    try:
        text = buf[offset : offset + length].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FluxFlipFormatError("INVALID_UTF8", "Invalid UTF-8 in receipt header.") from exc
    return text, offset + length


@dataclass(frozen=True)
class FrameReceipt:
    frame_index: int
    state_hash: bytes       # Layer 1: Execution integrity (32 bytes)
    provenance_hash: bytes  # Layer 2: Provenance chain (32 bytes)
    pixel_hash: bytes       # Layer 3: Visual integrity (32 bytes)


@dataclass(frozen=True)
class FluxFlipReceipt:
    format_version: int
    serialization_version: int
    hash_alg_id: int
    loop_closure_asserted: bool
    frame_count: int
    width: int
    height: int
    kernel_id: str
    kernel_version: str
    arithmetic_spec: str
    initial_params: bytes
    genesis_hash: bytes
    frames: List[FrameReceipt]
    receipt_digest: bytes

    def header_core_bytes(self) -> bytes:
        flags = FLAG_LOOP_CLOSURE if self.loop_closure_asserted else 0
        fixed = struct.pack(
            "<8sHHBBIHH",
            PAYLOAD_MAGIC,
            self.format_version,
            self.serialization_version,
            self.hash_alg_id,
            flags,
            self.frame_count,
            self.width,
            self.height,
        )
        return b"".join(
            [
                fixed,
                _pack_str(self.kernel_id),
                _pack_str(self.kernel_version),
                _pack_str(self.arithmetic_spec),
                struct.pack("<I", len(self.initial_params)),
                self.initial_params,
            ]
        )

    def compute_genesis_hash(self) -> bytes:
        return _b3(DOMAIN_GENESIS, self.header_core_bytes())

    def body_without_receipt_digest(self) -> bytes:
        parts = [self.header_core_bytes(), self.genesis_hash]
        for fr in self.frames:
            parts.append(struct.pack("<I", fr.frame_index))
            parts.append(fr.state_hash)
            parts.append(fr.provenance_hash)
            parts.append(fr.pixel_hash)
        return b"".join(parts)

    def compute_receipt_digest(self) -> bytes:
        return _b3(DOMAIN_RECEIPT, self.body_without_receipt_digest())

    def to_bytes(self) -> bytes:
        return self.body_without_receipt_digest() + self.receipt_digest

    @classmethod
    def build(
        cls,
        *,
        width: int,
        height: int,
        kernel_id: str,
        kernel_version: str,
        arithmetic_spec: str,
        initial_params: bytes,
        loop_closure_asserted: bool,
        state_hashes: List[bytes],
        pixel_hashes: List[bytes],
    ) -> "FluxFlipReceipt":
        if len(state_hashes) != len(pixel_hashes) or not state_hashes:
            raise FluxFlipFormatError(
                "INVALID_FRAME_LIST",
                "state_hashes and pixel_hashes must be non-empty and equal length.",
            )

        draft = cls(
            format_version=FORMAT_VERSION,
            serialization_version=SERIALIZATION_VERSION,
            hash_alg_id=HASH_ALG_BLAKE3_256,
            loop_closure_asserted=loop_closure_asserted,
            frame_count=len(state_hashes),
            width=width,
            height=height,
            kernel_id=kernel_id,
            kernel_version=kernel_version,
            arithmetic_spec=arithmetic_spec,
            initial_params=initial_params,
            genesis_hash=b"\x00" * 32,
            frames=[],
            receipt_digest=b"\x00" * 32,
        )
        genesis = draft.compute_genesis_hash()

        frames: List[FrameReceipt] = []
        prev = genesis
        for idx, (s_hash, p_hash) in enumerate(zip(state_hashes, pixel_hashes)):
            prov = hash_provenance(prev, idx, s_hash, p_hash)
            frames.append(
                FrameReceipt(
                    frame_index=idx,
                    state_hash=s_hash,
                    provenance_hash=prov,
                    pixel_hash=p_hash,
                )
            )
            prev = prov

        assembled = cls(
            format_version=draft.format_version,
            serialization_version=draft.serialization_version,
            hash_alg_id=draft.hash_alg_id,
            loop_closure_asserted=draft.loop_closure_asserted,
            frame_count=draft.frame_count,
            width=draft.width,
            height=draft.height,
            kernel_id=draft.kernel_id,
            kernel_version=draft.kernel_version,
            arithmetic_spec=draft.arithmetic_spec,
            initial_params=draft.initial_params,
            genesis_hash=genesis,
            frames=frames,
            receipt_digest=b"\x00" * 32,
        )
        digest = assembled.compute_receipt_digest()
        return cls(**{**assembled.__dict__, "receipt_digest": digest})

    @classmethod
    def from_bytes(cls, data: bytes) -> "FluxFlipReceipt":
        fixed_fmt = "<8sHHBBIHH"
        fixed_size = struct.calcsize(fixed_fmt)
        if len(data) < fixed_size:
            raise FluxFlipFormatError("TRUNCATED_PAYLOAD", "Payload shorter than fixed header.")

        (
            magic,
            fmt_ver,
            ser_ver,
            hash_alg,
            flags,
            frame_count,
            width,
            height,
        ) = struct.unpack_from(fixed_fmt, data, 0)

        if magic != PAYLOAD_MAGIC:
            raise FluxFlipFormatError("INVALID_MAGIC", f"Unexpected magic: {magic!r}")
        if fmt_ver != FORMAT_VERSION:
            raise FluxFlipFormatError("UNSUPPORTED_FORMAT_VERSION", f"Unsupported version: {fmt_ver}")
        if ser_ver != SERIALIZATION_VERSION:
            raise FluxFlipFormatError(
                "UNSUPPORTED_SERIALIZATION_VERSION", f"Unsupported serialization version: {ser_ver}"
            )
        if hash_alg != HASH_ALG_BLAKE3_256:
            raise FluxFlipFormatError("UNSUPPORTED_HASH_ALG", f"Unsupported hash alg ID: {hash_alg}")
        if flags & ~KNOWN_FLAGS_MASK:
            raise FluxFlipFormatError("UNKNOWN_FLAGS", f"Unknown flag bits set: 0x{flags:02x}")
        if frame_count == 0:
            raise FluxFlipFormatError("ZERO_FRAMES", "Receipt declares zero frames.")

        offset = fixed_size
        kernel_id, offset = _unpack_str(data, offset)
        kernel_version, offset = _unpack_str(data, offset)
        arithmetic_spec, offset = _unpack_str(data, offset)

        if offset + 4 > len(data):
            raise FluxFlipFormatError("TRUNCATED_PAYLOAD", "Unexpected EOF reading params length.")
        (params_len,) = struct.unpack_from("<I", data, offset)
        offset += 4
        if offset + params_len > len(data):
            raise FluxFlipFormatError("TRUNCATED_PAYLOAD", "Unexpected EOF reading initial_params.")
        initial_params = data[offset : offset + params_len]
        offset += params_len

        if offset + 32 > len(data):
            raise FluxFlipFormatError("TRUNCATED_PAYLOAD", "Unexpected EOF reading genesis_hash.")
        genesis_hash = data[offset : offset + 32]
        offset += 32

        frame_record_size = 4 + 32 + 32 + 32
        expected_remaining = frame_count * frame_record_size + 32
        actual_remaining = len(data) - offset
        if actual_remaining < expected_remaining:
            raise FluxFlipFormatError(
                "TRUNCATED_PAYLOAD",
                f"Expected {expected_remaining} bytes for {frame_count} frames + digest, got {actual_remaining}.",
            )
        if actual_remaining > expected_remaining:
            raise FluxFlipFormatError(
                "TRAILING_BYTES",
                f"Found {actual_remaining - expected_remaining} unexpected trailing bytes.",
            )

        frames: List[FrameReceipt] = []
        for _ in range(frame_count):
            (frame_index,) = struct.unpack_from("<I", data, offset)
            offset += 4
            state_hash = data[offset : offset + 32]
            offset += 32
            provenance_hash = data[offset : offset + 32]
            offset += 32
            pixel_hash = data[offset : offset + 32]
            offset += 32
            frames.append(
                FrameReceipt(
                    frame_index=frame_index,
                    state_hash=state_hash,
                    provenance_hash=provenance_hash,
                    pixel_hash=pixel_hash,
                )
            )

        receipt_digest = data[offset : offset + 32]
        return cls(
            format_version=fmt_ver,
            serialization_version=ser_ver,
            hash_alg_id=hash_alg,
            loop_closure_asserted=bool(flags & FLAG_LOOP_CLOSURE),
            frame_count=frame_count,
            width=width,
            height=height,
            kernel_id=kernel_id,
            kernel_version=kernel_version,
            arithmetic_spec=arithmetic_spec,
            initial_params=initial_params,
            genesis_hash=genesis_hash,
            frames=frames,
            receipt_digest=receipt_digest,
        )
