"""
DCRI Causal Merkle Diff (`ep001.dcri.merkle.diff@1.0.0`) Acceptance & Dual-Verifier Suite.

Verifies all 7 acceptance criteria:
  1. Exactly 1 of 4 chunks changes in normal demonstration (dirty_mask == 0x04).
  2. Exactly 1 leaf digest changes (L2' != L2; L0, L1, L3 untouched).
  3. Only necessary ancestor hashes recomputed (P01 untouched; P23 and ROOT recomputed).
  4. Final root matches independent Merkle reconstruction.
  5. Both Verifier A (Python) and clean-room Verifier B (Node.js) agree on every frame's
     state and pixel digest (0 mismatches across 16 frames / 2,621,440 RGBA bytes).
  6. Conflicting version update on C2 produces a reproducible fail-closed state
     (status_code == 1, conflict_mask == 0x04) without overwriting ROOT.
  7. Loop closure returns to S_0 after frame 15 without concealing adversarial frames 12-15.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Tuple

from dcri_merkle_kernel import (
    EP001DcriMerkleDiffKernel,
    PHASE_BASELINE,
    PHASE_CONFLICT,
    PHASE_FAIL_CLOSED,
    PHASE_MODIFY,
    PHASE_RECONCILE,
    PHASE_VERIFY,
    STATUS_FAIL_VERSION_CONFLICT,
    STATUS_PASS,
    dcri_leaf_hash,
    dcri_node_hash,
    dcri_root_hash,
    make_base_chunks,
    mutate_chunk,
)
from gif_verifier import build_ep001_fixture_gif
from negative_controls import attack_modify_gif_pixel, attack_modify_state_digest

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


def test_dcri_causal_invariants_and_version_conflict() -> None:
    """Acceptance criteria 1-4, 6, 7: causal delta-rehash, independent root, version conflict, loop closure."""
    k = EP001DcriMerkleDiffKernel()
    params = k.pack_params(seed=7, period=16, radius_px=2)

    recs = [k.compute_frame_record(f, params) for f in range(16)]

    # Frames 0-2: baseline
    for f in (0, 1, 2):
        assert recs[f]["phase"] == PHASE_BASELINE
        assert recs[f]["dirty_mask"] == 0
        assert recs[f]["rehashed_leaf_mask"] == 0
        assert recs[f]["status_code"] == STATUS_PASS

    base_leaves = recs[0]["leaves"]
    base_p01 = recs[0]["p01"]
    base_p23 = recs[0]["p23"]
    base_root = recs[0]["root"]

    # Frames 3-5: modify ONLY chunk 2 (1/4 dirty)
    for f in (3, 4, 5):
        assert recs[f]["phase"] == PHASE_MODIFY
        assert recs[f]["dirty_mask"] == 0x04
        assert recs[f]["rehashed_leaf_mask"] == 0

    # Frames 6-8: step-by-step delta reconciliation (L2 -> P23 -> ROOT)
    assert recs[6]["phase"] == PHASE_RECONCILE and recs[6]["rehashed_leaf_mask"] == 0x04 and recs[6]["rehashed_node_mask"] == 0x00
    assert recs[7]["phase"] == PHASE_RECONCILE and recs[7]["rehashed_node_mask"] == 0x01  # P23 only
    assert recs[8]["phase"] == PHASE_RECONCILE and recs[8]["rehashed_node_mask"] == 0x03  # P23 + ROOT (P01 untouched)

    # Frames 9-11: verify exactly 1 leaf changed, 3 untouched, P01 untouched, independent root matches
    v_rec = recs[9]
    assert v_rec["phase"] == PHASE_VERIFY
    v_leaves = v_rec["leaves"]
    assert v_leaves[0] == base_leaves[0]
    assert v_leaves[1] == base_leaves[1]
    assert v_leaves[2] != base_leaves[2]
    assert v_leaves[3] == base_leaves[3]
    assert v_rec["p01"] == base_p01
    assert v_rec["p23"] != base_p23
    assert v_rec["root"] != base_root

    # Independent Merkle reconstruction
    chunks = make_base_chunks(7)
    chunks[2] = mutate_chunk(chunks[2], 0xA5)
    ind_leaves = [dcri_leaf_hash(i, chunks[i]) for i in range(4)]
    ind_p01 = dcri_node_hash(ind_leaves[0], ind_leaves[1])
    ind_p23 = dcri_node_hash(ind_leaves[2], ind_leaves[3])
    ind_root = dcri_root_hash(ind_p01, ind_p23)
    assert v_rec["root"] == ind_root

    # Frames 12-15: adversarial version conflict (distinct from hash collision!) fails closed without mutating ROOT
    for f in (12, 13):
        assert recs[f]["phase"] == PHASE_CONFLICT
        assert recs[f]["status_code"] == STATUS_FAIL_VERSION_CONFLICT
        assert recs[f]["conflict_mask"] == 0x04
        assert recs[f]["conflict_digest"] != recs[f]["leaves"][2]
        assert recs[f]["root"] == ind_root
    for f in (14, 15):
        assert recs[f]["phase"] == PHASE_FAIL_CLOSED
        assert recs[f]["status_code"] == STATUS_FAIL_VERSION_CONFLICT
        assert recs[f]["root"] == ind_root

    # Loop closure: step(S_15) == S_0
    s0 = k.initial_state(params)
    s = s0
    for _ in range(16):
        s = k.step(s, params)
    assert s == s0


def test_dcri_dual_verifiers_pass_and_reject_tamper(tmp_path: Path) -> None:
    """Acceptance criterion 5: Both Verifier A (Python) and Verifier B (Node.js) agree on clean & tampered GIFs."""
    gif_bytes = build_ep001_fixture_gif(
        width=256, height=160, frame_count=16, seed=7, period=16, radius_px=2,
        loop_closure_asserted=True, kernel=EP001DcriMerkleDiffKernel(),
    )
    clean_path = tmp_path / "dcri_clean.gif"
    clean_path.write_bytes(gif_bytes)

    rc_a, rep_a = _run_a(clean_path)
    rc_b, rep_b = _run_b(clean_path)
    assert rc_a == 0 and rep_a["passed"] is True
    assert rc_b == 0 and rep_b["passed"] is True
    for pillar in ("state_validity", "receipt_validity", "artifact_validity", "reproducibility"):
        assert rep_a["outcomes"][pillar] is True
        assert rep_b["outcomes"][pillar] is True

    # Pixel tamper at frame 7 (P23 recompute frame) localized by BOTH verifiers
    bad_px = tmp_path / "dcri_bad_px_f7.gif"
    bad_px.write_bytes(attack_modify_gif_pixel(gif_bytes, target_frame=7))
    rc_a2, rep_a2 = _run_a(bad_px)
    rc_b2, rep_b2 = _run_b(bad_px)
    assert rc_a2 == 1 and any(f["layer"] == "VISUAL" and f["frame_index"] == 7 for f in rep_a2["failures"])
    assert rc_b2 == 1 and any(f["layer"] == "VISUAL" and f["frame_index"] == 7 for f in rep_b2["failures"])

    # Re-sealed state digest tamper at frame 14 (fail-closed frame) localized by BOTH verifiers
    bad_st = tmp_path / "dcri_bad_state_f14.gif"
    bad_st.write_bytes(attack_modify_state_digest(gif_bytes, target_frame=14, reseal=True))
    rc_a3, rep_a3 = _run_a(bad_st)
    rc_b3, rep_b3 = _run_b(bad_st)
    assert rc_a3 == 1 and any(f["layer"] == "EXECUTION" and f["frame_index"] == 14 for f in rep_a3["failures"])
    assert rc_b3 == 1 and any(f["layer"] == "EXECUTION" and f["frame_index"] == 14 for f in rep_b3["failures"])
