# DCRI Independent Conformance 1.0 — Canonical Serialization Specification

## 1. Hash Algorithm & Domain Separation
All cryptographic digests are **BLAKE3-256** (full 32 bytes stored in receipts, test vectors, and manifests; 8-hex-character prefixes are display-only visual identifiers):

```text
leaf_hash   = BLAKE3("FLUXFLIP:DCRI:LEAF:1"  || canonical_chunk_bytes)
parent_hash = BLAKE3("FLUXFLIP:DCRI:NODE:1"  || left_digest || right_digest)
state_hash  = BLAKE3("FLUXFLIP:DCRI:STATE:1" || canonical_state_bytes)
index_hash  = BLAKE3("FLUXFLIP:DCRI:INDEX:1" || u32le(frame_idx) || u32le(w) || u32le(h) || index_bytes)
rgba_hash   = BLAKE3("FLUXFLIP:DCRI:RGBA:1"  || u32le(frame_idx) || u32le(w) || u32le(h) || rgba_bytes)
```

## 2. Binary Tree Layout (4 Chunks / 7 Nodes)
- **Baseline fixture (`fixtures/baseline.bin`):** 256 bytes = 4 contiguous 64-byte chunks (`C0`, `C1`, `C2`, `C3`).
- **Changed chunk fixture (`fixtures/changed_c1.bin`):** 64 bytes replacing `C1` only (`dirty_set = {C1}`).
- **Nodes (7 total):**
  - Leaves (4): `L0 = leaf_hash(C0)`, `L1 = leaf_hash(C1)`, `L2 = leaf_hash(C2)`, `L3 = leaf_hash(C3)`
  - Internal parents (2): `P01 = parent_hash(L0, L1)`, `P23 = parent_hash(L2, L3)`
  - Root (1): `ROOT = parent_hash(P01, P23)`
- **Normal reconciliation accounting:**
  - `CHUNKS REHASHED = 1/4` (`C1`)
  - `CHUNKS KEPT = 3/4` (`C0, C2, C3`)
  - `TREE NODES UPDATED = 3/7` (`C1`, `P01`, `ROOT`); `P23` unchanged.

## 3. Canonical Frame State (`264` bytes, little-endian)
```text
offset   size   field
0        1      logical_frame_id   (0 for F00 & F15 so F15 state == F00 state; 1..14 for F01..F14)
1        1      phase_code         (0=BASELINE, 1=DIRTY_C1, 2=REHASH_C1, 3=RECOMPUTE_P01,
                                    4=RECOMPUTE_ROOT, 5=VERIFIED, 6=CANDIDATE_INTRO,
                                    7=CANDIDATE_REJECTED, 8=REWIND)
2        1      dirty_mask         (bit 1 = C1)
3        1      rehashed_leaf_mask (bit 1 = C1)
4        1      updated_node_mask  (bit 0=C1, bit 1=P01, bit 2=ROOT; popcount=3 -> 3/7)
5        1      candidate_status   (0=NONE, 1=INTRODUCED, 2=REJECTED)
6        1      accepted_version   (1=baseline ROOT, 2=accepted ROOT')
7        1      reserved           (0)
8        128    leaves             (L0 || L1 || L2 || L3, 4 x 32 bytes)
136      32     p01                (32 bytes)
168      32     p23                (32 bytes)
200      32     accepted_root      (32 bytes; remains ROOT' across F08..F11!)
232      32     candidate_digest   (32 zero bytes when inactive, or competing C1 candidate leaf hash)
```

## 4. Loop Closure & Frame Identity
- `F15` uses `logical_frame_id = 0` and identical canonical pixels to `F00`, so:
  - `F15.state_digest == F00.state_digest`
  - `F15.index_buffer_digest` (normalized to `logical_frame_id=0`) `== F00.index_buffer_digest`
  - `F15.decoded_rgba_digest` (normalized to `logical_frame_id=0`) `== F00.decoded_rgba_digest`
- Every intermediate frame (`F01..F14`) renders its distinct frame indicator so GIF89a encoders never collapse consecutive frames.

## 5. Adversarial Rejection Contract
- **`CONTENT_DIGEST_MISMATCH`**: Untrusted input supplies a stale digest paired with different chunk bytes. Verifier recomputes BLAKE3 over actual bytes, rejects candidate, retains accepted `ROOT'`, leaves baseline unmutated, and emits no artifact.
- **`HASH_PROVIDER_COLLISION_TEST`**: Explicitly labeled simulated hash-provider test double returns an identical digest for two distinct byte payloads. Verifier compares canonical content bytes directly, rejects with `HASH_PROVIDER_COLLISION_TEST`, retains accepted `ROOT'`, and emits no artifact.
- **`VERSION_CONFLICT`**: Separate candidate branch proposes incompatible `C1` state against already-accepted `ROOT'`. Rejected; accepted root remains `ROOT'`.
