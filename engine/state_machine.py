"""Deterministic Episode State Machine for CINEMA-FABRIC (stdlib-only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

VALID_STATES: Tuple[str, ...] = (
    "DRAFT",
    "SCRIPT_LOCKED",
    "SHOTS_PLANNED",
    "ASSETS_STAGED",
    "RENDERED",
    "VERIFIED",
)

ALLOWED_TRANSITIONS: Dict[str, Tuple[str, ...]] = {
    "DRAFT": ("SCRIPT_LOCKED",),
    "SCRIPT_LOCKED": ("SHOTS_PLANNED", "DRAFT"),
    "SHOTS_PLANNED": ("ASSETS_STAGED", "SCRIPT_LOCKED"),
    "ASSETS_STAGED": ("RENDERED", "SHOTS_PLANNED"),
    "RENDERED": ("VERIFIED", "ASSETS_STAGED"),
    "VERIFIED": ("DRAFT",),
}


@dataclass
class EpisodeStateMachine:
    episode_id: str
    state: str = "DRAFT"
    history: List[Tuple[str, str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.state not in VALID_STATES:
            raise ValueError(f"Invalid initial state {self.state!r}; expected one of {VALID_STATES}.")

    def can_transition(self, target: str) -> bool:
        return target in ALLOWED_TRANSITIONS.get(self.state, ())

    def transition(self, target: str, reason: str = "") -> str:
        if target not in VALID_STATES:
            raise ValueError(f"Unknown target state {target!r}.")
        if not self.can_transition(target):
            raise RuntimeError(
                f"Illegal transition for {self.episode_id}: {self.state} -> {target}. "
                f"Allowed: {ALLOWED_TRANSITIONS[self.state]}"
            )
        prev = self.state
        self.state = target
        self.history.append((prev, target, reason))
        return self.state
