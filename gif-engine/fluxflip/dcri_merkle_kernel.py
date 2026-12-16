"""
Priority #2 Executable GIF Kernel: DCRI Causal Merkle Diff (`ep001.dcri.merkle.diff@1.0.0`).

Makes causal delta-reconciliation visible in 16 deterministic frames:
  Frames  0-2: Establish baseline (4 chunks, 4 leaf hashes, P01, P23, ROOT)
  Frames  3-5: Modify ONLY chunk 2 (dirty_mask=0x04; C0, C1, C3 untouched)
  Frames  6-8: Delta reconcile (F6: L2, F7: P23, F8: ROOT; P01 untouched)
  Frames 9-11: Verify causal invariants (1/4 leaves changed, 3/4 retained)
  Frames 12-13: Adversarial version conflict on C2 (Branch A != Branch B)
  Frames 14-15: Fail closed (PASS -> FAIL, conflict evidence retained, ROOT preserved)

Note: Uses explicit *version conflict* semantics (two competing updates for the same
chunk), NOT a simulated cryptographic hash collision.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Sequence, Tuple

from fluxflip_format import _b3
from q32_rasterizer import (
    Q32_PALETTE_RGB,
    draw_bitmap_text,
    draw_line_bresenham,
    draw_rect,
    fill_rect,
)

DCRI_DOMAIN_LEAF = b"FLUXFLIP1.0:DCRI:LEAF:"
DCRI_DOMAIN_NODE = b"FLUXFLIP1.0:DCRI:NODE:"
DCRI_DOMAIN_ROOT = b"FLUXFLIP1.0:DCRI:ROOT:"

PHASE_BASELINE = 0
PHASE_MODIFY = 1
PHASE_RECONCILE = 2
PHASE_VERIFY = 3
PHASE_CONFLICT = 4
PHASE_FAIL_CLOSED = 5

STATUS_PASS = 0
STATUS_FAIL_VERSION_CONFLICT = 1

STATE_HEADER_FMT = "<BBBBBBBBI"  # 12 bytes
STATE_SIZE = 12 + 4 * 32 + 3 * 32 + 32  # 268 bytes


def dcri_leaf_hash(chunk_idx: int, chunk_bytes: bytes) -> bytes:
    return _b3(DCRI_DOMAIN_LEAF, struct.pack("<I", chunk_idx), chunk_bytes)


def dcri_node_hash(left: bytes, right: bytes) -> bytes:
    return _b3(DCRI_DOMAIN_NODE, left, right)


def dcri_root_hash(p01: bytes, p23: bytes) -> bytes:
    return _b3(DCRI_DOMAIN_ROOT, p01, p23)


def make_base_chunks(seed: int) -> List[bytes]:
    """Generate 4 deterministic 64-byte chunks from seed."""
    chunks: List[bytes] = []
    for c_idx in range(4):
        buf = bytearray(64)
        for i in range(64):
            buf[i] = ((seed * 31) + (c_idx * 53) + (i * 17) + 7) & 0xFF
        chunks.append(bytes(buf))
    return chunks


def mutate_chunk(chunk: bytes, xor_mask: int) -> bytes:
    b = bytearray(chunk)
    b[0] ^= xor_mask & 0xFF
    b[1] ^= ((xor_mask * 3) + 1) & 0xFF
    return bytes(b)


class EP001DcriMerkleDiffKernel:
    """
    Deterministic DCRI Causal Merkle Diff kernel.
    Params: <III (seed: u32, total_frames: u32, target_chunk: u32)  (12 bytes)
    State:  268 bytes (<BBBBBBBBI + L0..L3 + P01,P23,ROOT + conflict_digest)
    """

    kernel_id = "ep001.dcri.merkle.diff"
    kernel_version = "1.0.0"
    arithmetic_spec = "BLAKE3-256-DCRI-4chunk-merkle-exact-integer-hud"
    palette_rgb: Sequence[Tuple[int, int, int]] = Q32_PALETTE_RGB

    @staticmethod
    def pack_params(
        seed: int = 7,
        period: int = 16,
        radius_px: int = 2,
    ) -> bytes:
        # Compatible with generic build_ep001_fixture_gif(seed, period, radius_px):
        # period -> total_frames (default 16), radius_px -> target_chunk (clamped to 2 for C2)
        target_chunk = int(radius_px) % 4
        return struct.pack("<III", int(seed), max(16, int(period)), target_chunk)

    @staticmethod
    def unpack_params(params: bytes) -> Tuple[int, int, int]:
        if len(params) != 12:
            raise ValueError(f"DCRI params must be 12 bytes, got {len(params)}.")
        seed, total_frames, target_chunk = struct.unpack("<III", params)
        if total_frames < 16:
            raise ValueError("DCRI narrative requires at least 16 frames.")
        if target_chunk >= 4:
            raise ValueError(f"target_chunk must be 0..3, got {target_chunk}.")
        return seed, total_frames, target_chunk

    def compute_frame_record(self, frame_idx: int, params: bytes) -> Dict[str, object]:
        seed, _, target_chunk = self.unpack_params(params)
        base_chunks = make_base_chunks(seed)
        base_leaves = [dcri_leaf_hash(i, base_chunks[i]) for i in range(4)]
        base_p01 = dcri_node_hash(base_leaves[0], base_leaves[1])
        base_p23 = dcri_node_hash(base_leaves[2], base_leaves[3])
        base_root = dcri_root_hash(base_p01, base_p23)

        # Branch A (normal delta edit on target_chunk) and Branch B (competing conflicting version)
        chunk_a = mutate_chunk(base_chunks[target_chunk], 0xA5)
        chunk_b = mutate_chunk(base_chunks[target_chunk], 0x3C)
        leaf_a = dcri_leaf_hash(target_chunk, chunk_a)
        leaf_b = dcri_leaf_hash(target_chunk, chunk_b)

        leaves_a = list(base_leaves)
        leaves_a[target_chunk] = leaf_a
        p01_a = dcri_node_hash(leaves_a[0], leaves_a[1]) if target_chunk < 2 else base_p01
        p23_a = dcri_node_hash(leaves_a[2], leaves_a[3]) if target_chunk >= 2 else base_p23
        root_a = dcri_root_hash(p01_a, p23_a)

        parent_bit = 0x04 if target_chunk < 2 else 0x01  # bit 2 = P01, bit 0 = P23, bit 1 = ROOT
        chunk_bit = 1 << target_chunk

        leaves = list(base_leaves)
        p01, p23, root = base_p01, base_p23, base_root
        dirty_mask = 0
        conflict_mask = 0
        rehashed_leaf_mask = 0
        rehashed_node_mask = 0
        status_code = STATUS_PASS
        version = 1
        conflict_digest = b"\x00" * 32

        if frame_idx <= 2:
            phase = PHASE_BASELINE
        elif frame_idx <= 5:
            phase = PHASE_MODIFY
            dirty_mask = chunk_bit
        elif frame_idx == 6:
            phase = PHASE_RECONCILE
            dirty_mask = chunk_bit
            leaves[target_chunk] = leaf_a
            rehashed_leaf_mask = chunk_bit
        elif frame_idx == 7:
            phase = PHASE_RECONCILE
            dirty_mask = chunk_bit
            leaves[target_chunk] = leaf_a
            p01, p23 = p01_a, p23_a
            rehashed_leaf_mask = chunk_bit
            rehashed_node_mask = parent_bit
        elif frame_idx == 8:
            phase = PHASE_RECONCILE
            dirty_mask = chunk_bit
            leaves[target_chunk] = leaf_a
            p01, p23, root = p01_a, p23_a, root_a
            rehashed_leaf_mask = chunk_bit
            rehashed_node_mask = parent_bit | 0x02
            version = 2
        elif frame_idx <= 11:
            phase = PHASE_VERIFY
            dirty_mask = chunk_bit
            leaves[target_chunk] = leaf_a
            p01, p23, root = p01_a, p23_a, root_a
            rehashed_leaf_mask = chunk_bit
            rehashed_node_mask = parent_bit | 0x02
            version = 2
        elif frame_idx <= 13:
            phase = PHASE_CONFLICT
            dirty_mask = chunk_bit
            conflict_mask = chunk_bit
            leaves[target_chunk] = leaf_a
            p01, p23, root = p01_a, p23_a, root_a
            rehashed_leaf_mask = chunk_bit
            rehashed_node_mask = parent_bit | 0x02
            status_code = STATUS_FAIL_VERSION_CONFLICT
            version = 2
            conflict_digest = leaf_b
        else:
            phase = PHASE_FAIL_CLOSED
            dirty_mask = chunk_bit
            conflict_mask = chunk_bit
            leaves[target_chunk] = leaf_a
            p01, p23, root = p01_a, p23_a, root_a
            rehashed_leaf_mask = chunk_bit
            rehashed_node_mask = parent_bit | 0x02
            status_code = STATUS_FAIL_VERSION_CONFLICT
            version = 2
            conflict_digest = leaf_b

        return {
            "frame_idx": frame_idx,
            "phase": phase,
            "dirty_mask": dirty_mask,
            "conflict_mask": conflict_mask,
            "rehashed_leaf_mask": rehashed_leaf_mask,
            "rehashed_node_mask": rehashed_node_mask,
            "status_code": status_code,
            "version": version,
            "leaves": leaves,
            "p01": p01,
            "p23": p23,
            "root": root,
            "conflict_digest": conflict_digest,
            "target_chunk": target_chunk,
        }

    def pack_state(self, rec: Dict[str, object]) -> bytes:
        hdr = struct.pack(
            STATE_HEADER_FMT,
            int(rec["frame_idx"]),
            int(rec["phase"]),
            int(rec["dirty_mask"]),
            int(rec["conflict_mask"]),
            int(rec["rehashed_leaf_mask"]),
            int(rec["rehashed_node_mask"]),
            int(rec["status_code"]),
            0,
            int(rec["version"]),
        )
        leaves: List[bytes] = rec["leaves"]  # type: ignore[assignment]
        return b"".join([
            hdr,
            leaves[0], leaves[1], leaves[2], leaves[3],
            rec["p01"], rec["p23"], rec["root"], rec["conflict_digest"],  # type: ignore[list-item]
        ])

    def initial_state(self, params: bytes) -> bytes:
        return self.pack_state(self.compute_frame_record(0, params))

    def step(self, state: bytes, params: bytes) -> bytes:
        _, total_frames, _ = self.unpack_params(params)
        frame_idx = state[0]
        next_idx = (frame_idx + 1) % total_frames
        return self.pack_state(self.compute_frame_record(next_idx, params))

    def render_indexed(self, state: bytes, width: int, height: int, params: bytes) -> bytes:
        _, total_frames, target_chunk = self.unpack_params(params)
        (
            frame_idx, phase, dirty_mask, conflict_mask,
            rehashed_leaf_mask, rehashed_node_mask, status_code, _, version,
        ) = struct.unpack_from(STATE_HEADER_FMT, state, 0)

        off = 12
        leaves = [state[off + i * 32 : off + (i + 1) * 32] for i in range(4)]
        off += 128
        p01 = state[off : off + 32]
        p23 = state[off + 32 : off + 64]
        root = state[off + 64 : off + 96]
        conflict_digest = state[off + 96 : off + 128]

        buf = bytearray(width * height)  # 0 = BG_DARK
        is_fail = status_code != STATUS_PASS
        border_col = 6 if is_fail else 2

        draw_rect(buf, width, height, 0, 0, width, height, border_col)

        # Header bar
        fill_rect(buf, width, height, 1, 1, width - 2, 16, 1)
        draw_line_bresenham(buf, width, height, 1, 17, width - 2, 17, border_col)
        draw_bitmap_text(buf, width, height, 5, 5, "DCRI MERKLE DIFF", 3)

        status_txt = f"FAIL F{frame_idx:02d}/{total_frames:02d}" if is_fail else f"PASS F{frame_idx:02d}/{total_frames:02d}"
        draw_bitmap_text(
            buf, width, height,
            max(6, width - len(status_txt) * 6 - 5), 5,
            status_txt, 6 if is_fail else 4,
        )

        # Geometry layout for 3-level Merkle tree (centered for 256x160)
        root_x, root_y, root_w, root_h = (width - 84) // 2, 24, 84, 22
        p01_x, p01_y, p_w, p_h = 26, 58, 76, 22
        p23_x, p23_y = width - 26 - p_w, 58

        leaf_w, leaf_h, leaf_y = 54, 28, 96
        gap = (width - 12 - 4 * leaf_w) // 3
        leaf_xs = [6 + i * (leaf_w + gap) for i in range(4)]

        root_rehashed = bool(rehashed_node_mask & 0x02)
        p23_rehashed = bool(rehashed_node_mask & 0x01)
        p01_rehashed = bool(rehashed_node_mask & 0x04)

        # Edges: Root -> P01, Root -> P23
        root_cx, root_by = root_x + root_w // 2, root_y + root_h
        p01_cx, p01_by = p01_x + p_w // 2, p01_y + p_h
        p23_cx, p23_by = p23_x + p_w // 2, p23_y + p_h

        e_p01_col = 3 if p01_rehashed else 2
        e_p23_col = 6 if (is_fail and target_chunk >= 2) else (4 if (root_rehashed and target_chunk >= 2) else (3 if p23_rehashed else 2))
        draw_line_bresenham(buf, width, height, root_cx, root_by, p01_cx, p01_y, e_p01_col)
        draw_line_bresenham(buf, width, height, root_cx, root_by, p23_cx, p23_y, e_p23_col)

        # Edges: Parents -> Leaves
        for i in range(4):
            lx = leaf_xs[i] + leaf_w // 2
            px = p01_cx if i < 2 else p23_cx
            py = p01_by if i < 2 else p23_by
            is_dirty = bool(dirty_mask & (1 << i))
            is_conf = bool(conflict_mask & (1 << i))
            is_re = bool(rehashed_leaf_mask & (1 << i))
            ecol = 6 if is_conf else (4 if (is_re and phase == PHASE_VERIFY) else (3 if is_re else (5 if is_dirty else 2)))
            draw_line_bresenham(buf, width, height, px, py, lx, leaf_y, ecol)

        # Draw ROOT box
        root_col = 6 if is_fail else (4 if (root_rehashed and phase == PHASE_VERIFY) else (3 if root_rehashed else 2))
        fill_rect(buf, width, height, root_x, root_y, root_w, root_h, 1)
        draw_rect(buf, width, height, root_x, root_y, root_w, root_h, root_col)
        draw_bitmap_text(buf, width, height, root_x + 4, root_y + 3, f"ROOT V{version}", 7)
        draw_bitmap_text(buf, width, height, root_x + 4, root_y + 12, root.hex()[:8].upper(), root_col if root_col != 2 else 7)

        # Draw P01 & P23 boxes
        for bx, by, lbl, digest, is_re, active_side in (
            (p01_x, p01_y, "P01", p01, p01_rehashed, target_chunk < 2),
            (p23_x, p23_y, "P23", p23, p23_rehashed, target_chunk >= 2),
        ):
            col = 6 if (is_fail and active_side) else (4 if (is_re and phase == PHASE_VERIFY) else (3 if is_re else 2))
            fill_rect(buf, width, height, bx, by, p_w, p_h, 1)
            draw_rect(buf, width, height, bx, by, p_w, p_h, col)
            draw_bitmap_text(buf, width, height, bx + 4, by + 3, lbl, 7 if is_re else 2)
            draw_bitmap_text(buf, width, height, bx + 4, by + 12, digest.hex()[:8].upper(), col if col != 2 else 7)

        # Draw 4 Chunk / Leaf boxes
        for i in range(4):
            bx = leaf_xs[i]
            is_dirty = bool(dirty_mask & (1 << i))
            is_conf = bool(conflict_mask & (1 << i))
            is_re = bool(rehashed_leaf_mask & (1 << i))
            col = 6 if is_conf else (4 if (is_re and phase == PHASE_VERIFY) else (3 if is_re else (5 if is_dirty else 2)))
            fill_rect(buf, width, height, bx, leaf_y, leaf_w, leaf_h, 1)
            draw_rect(buf, width, height, bx, leaf_y, leaf_w, leaf_h, col)
            tag = f"C{i}!" if is_conf else (f"C{i}*" if is_dirty else f"C{i}")
            draw_bitmap_text(buf, width, height, bx + 4, leaf_y + 4, tag, col if col != 2 else 7)
            draw_bitmap_text(buf, width, height, bx + 4, leaf_y + 15, leaves[i].hex()[:6].upper(), col if col != 2 else 7)

        # Conflict comparison badge on frames 12-15
        if is_fail:
            draw_bitmap_text(
                buf, width, height, 6, 128,
                f"A={leaves[target_chunk].hex()[:6].upper()} B={conflict_digest.hex()[:6].upper()} A!=B",
                6,
            )
        else:
            untouched = 4 - bin(rehashed_leaf_mask).count("1")
            draw_bitmap_text(
                buf, width, height, 6, 128,
                f"REHASHED={bin(rehashed_leaf_mask).count('1')}/4 KEPT={untouched}/4",
                4 if phase == PHASE_VERIFY else 7,
            )

        # Footer causal caption bar
        foot_y = height - 19
        fill_rect(buf, width, height, 1, foot_y, width - 2, 18, 6 if is_fail else 1)
        draw_line_bresenham(buf, width, height, 1, foot_y, width - 2, foot_y, border_col)
        captions = {
            PHASE_BASELINE: "BASELINE: 4 CHUNKS SEALED",
            PHASE_MODIFY: f"EDIT C{target_chunk}: ONLY 1/4 DIRTY",
            PHASE_RECONCILE: f"RECONCILE: L{target_chunk}->P23->ROOT",
            PHASE_VERIFY: "VERIFY: 3/4 LEAVES KEPT",
            PHASE_CONFLICT: f"CONFLICT: C{target_chunk} VERSION A!=B",
            PHASE_FAIL_CLOSED: "FAIL CLOSED: MERGE REJECT",
        }
        draw_bitmap_text(buf, width, height, 6, foot_y + 5, captions[phase], 7 if is_fail else 3)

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
