"""Strict Schema & Cross-Manifest Continuity Verifier for CINEMA-FABRIC."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple


def _expect_keys(obj: Dict[str, Any], required: Dict[str, type], ctx: str, errors: List[str]) -> None:
    for key, expected_type in required.items():
        if key not in obj:
            errors.append(f"{ctx}: missing required key '{key}'")
        elif not isinstance(obj[key], expected_type):
            errors.append(
                f"{ctx}.{key}: expected {expected_type.__name__}, got {type(obj[key]).__name__}"
            )


def validate_story(story: Any) -> List[str]:
    errors: List[str] = []
    if not isinstance(story, dict):
        return ["story.json: root must be a JSON object"]
    _expect_keys(
        story,
        {
            "schema_version": str,
            "episode_id": str,
            "title": str,
            "logline": str,
            "target_runtime_sec": (int, float),
            "hardware_profile": dict,
            "acts": list,
        },
        "story.json",
        errors,
    )
    if isinstance(story.get("target_runtime_sec"), (int, float)) and story["target_runtime_sec"] <= 0:
        errors.append("story.json.target_runtime_sec: must be > 0")
    acts = story.get("acts")
    if isinstance(acts, list):
        if len(acts) == 0:
            errors.append("story.json.acts: must contain at least 1 act")
        seen_acts = set()
        for idx, act in enumerate(acts):
            ctx = f"story.json.acts[{idx}]"
            if not isinstance(act, dict):
                errors.append(f"{ctx}: must be object")
                continue
            _expect_keys(act, {"act_id": str, "name": str, "beats": list}, ctx, errors)
            aid = act.get("act_id")
            if isinstance(aid, str):
                if aid in seen_acts:
                    errors.append(f"{ctx}.act_id: duplicate '{aid}'")
                seen_acts.add(aid)
    return errors


def validate_shots(shots: Any, valid_act_ids: set[str]) -> Tuple[List[str], Dict[str, Dict[str, Any]]]:
    errors: List[str] = []
    shot_map: Dict[str, Dict[str, Any]] = {}
    if not isinstance(shots, dict):
        return ["shots.json: root must be a JSON object"], shot_map
    _expect_keys(shots, {"schema_version": str, "episode_id": str, "shots": list}, "shots.json", errors)
    items = shots.get("shots")
    if isinstance(items, list):
        if len(items) == 0:
            errors.append("shots.json.shots: must contain at least 1 shot")
        for idx, s in enumerate(items):
            ctx = f"shots.json.shots[{idx}]"
            if not isinstance(s, dict):
                errors.append(f"{ctx}: must be object")
                continue
            _expect_keys(
                s,
                {
                    "shot_id": str,
                    "act_id": str,
                    "duration_sec": (int, float),
                    "visual_mode": str,
                    "demo_key": str,
                    "narration": str,
                    "acceptance_check": str,
                },
                ctx,
                errors,
            )
            sid = s.get("shot_id")
            if isinstance(sid, str):
                if sid in shot_map:
                    errors.append(f"{ctx}.shot_id: duplicate '{sid}'")
                shot_map[sid] = s
            aid = s.get("act_id")
            if isinstance(aid, str) and valid_act_ids and aid not in valid_act_ids:
                errors.append(f"{ctx}.act_id: '{aid}' not found in story.json acts")
            dur = s.get("duration_sec")
            if isinstance(dur, (int, float)) and dur <= 0:
                errors.append(f"{ctx}.duration_sec: must be > 0")
    return errors, shot_map


def validate_timeline(timeline: Any, shot_map: Dict[str, Dict[str, Any]]) -> List[str]:
    errors: List[str] = []
    if not isinstance(timeline, dict):
        return ["timeline.json: root must be a JSON object"]
    _expect_keys(
        timeline,
        {
            "schema_version": str,
            "episode_id": str,
            "fps": int,
            "resolution": list,
            "tracks": list,
        },
        "timeline.json",
        errors,
    )
    if isinstance(timeline.get("fps"), int) and timeline["fps"] <= 0:
        errors.append("timeline.json.fps: must be > 0")
    res = timeline.get("resolution")
    if isinstance(res, list) and (len(res) != 2 or not all(isinstance(v, int) and v > 0 for v in res)):
        errors.append("timeline.json.resolution: must be [width, height] positive ints")

    tracks = timeline.get("tracks")
    referenced_shots = set()
    if isinstance(tracks, list):
        if len(tracks) == 0:
            errors.append("timeline.json.tracks: must contain at least 1 track")
        for tidx, tr in enumerate(tracks):
            tctx = f"timeline.json.tracks[{tidx}]"
            if not isinstance(tr, dict):
                errors.append(f"{tctx}: must be object")
                continue
            _expect_keys(tr, {"track_id": str, "kind": str, "clips": list}, tctx, errors)
            clips = tr.get("clips")
            if isinstance(clips, list):
                prev_end = 0.0
                for cidx, cl in enumerate(clips):
                    cctx = f"{tctx}.clips[{cidx}]"
                    if not isinstance(cl, dict):
                        errors.append(f"{cctx}: must be object")
                        continue
                    _expect_keys(
                        cl,
                        {"shot_id": str, "start_sec": (int, float), "end_sec": (int, float)},
                        cctx,
                        errors,
                    )
                    sid = cl.get("shot_id")
                    start_s = cl.get("start_sec")
                    end_s = cl.get("end_sec")
                    if isinstance(sid, str):
                        referenced_shots.add(sid)
                        if sid not in shot_map:
                            errors.append(f"{cctx}.shot_id: '{sid}' not defined in shots.json")
                    if isinstance(start_s, (int, float)) and isinstance(end_s, (int, float)):
                        if end_s <= start_s:
                            errors.append(f"{cctx}: end_sec ({end_s}) must be > start_sec ({start_s})")
                        if start_s < prev_end - 1e-6:
                            errors.append(f"{cctx}: overlapping clip start_sec ({start_s}) < prev_end ({prev_end})")
                        prev_end = float(end_s)
                        if isinstance(sid, str) and sid in shot_map:
                            expected_dur = float(shot_map[sid]["duration_sec"])
                            actual_dur = float(end_s) - float(start_s)
                            if abs(actual_dur - expected_dur) > 1e-3:
                                errors.append(
                                    f"{cctx}: clip duration {actual_dur:.3f}s != shots.json duration {expected_dur:.3f}s"
                                )
    missing_from_timeline = sorted(set(shot_map.keys()) - referenced_shots)
    if missing_from_timeline:
        errors.append(f"timeline.json: shots missing from timeline: {missing_from_timeline}")
    return errors


def validate_episode_dir(episode_dir: Path) -> Tuple[bool, List[str], Dict[str, Any]]:
    errors: List[str] = []
    loaded: Dict[str, Any] = {}
    for name in ("story.json", "shots.json", "timeline.json"):
        fp = episode_dir / name
        if not fp.is_file():
            errors.append(f"Missing required manifest: {fp}")
            continue
        try:
            loaded[name] = json.loads(fp.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{name}: invalid JSON ({exc})")

    if errors:
        return False, errors, {}

    story = loaded["story.json"]
    shots = loaded["shots.json"]
    timeline = loaded["timeline.json"]

    errors.extend(validate_story(story))
    valid_acts = {a["act_id"] for a in story.get("acts", []) if isinstance(a, dict) and isinstance(a.get("act_id"), str)}
    shot_errors, shot_map = validate_shots(shots, valid_acts)
    errors.extend(shot_errors)
    errors.extend(validate_timeline(timeline, shot_map))

    # Cross-manifest episode_id consistency
    ep_ids = {story.get("episode_id"), shots.get("episode_id"), timeline.get("episode_id")}
    if len(ep_ids) != 1:
        errors.append(f"Cross-manifest episode_id mismatch: {sorted(str(x) for x in ep_ids)}")

    summary = {
        "episode_id": story.get("episode_id"),
        "acts": len(story.get("acts", [])),
        "shots": len(shot_map),
        "tracks": len(timeline.get("tracks", [])),
        "total_duration_sec": sum(float(s["duration_sec"]) for s in shot_map.values()),
    }
    return len(errors) == 0, errors, summary
