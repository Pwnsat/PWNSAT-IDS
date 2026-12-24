"""What the IDS emits when a rule trips.

Two fields are deliberate:

1. `Reference.kind` separates a framework id the matrix itself gives us
   (`mapped`) from one we assigned by our own analysis (`correlated`).

2. `Alert.evidence` carries the bytes or counters the verdict rests on, so a
   reader can check the call.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Framework(str, Enum):
    SPARTA = "sparta"
    ATTACK_ICS = "attack-ics"
    ATTACK_ENTERPRISE = "attack-enterprise"
    SPACE_SHIELD = "space-shield"


@dataclass(frozen=True)
class Reference:
    framework: Framework
    identifier: str
    kind: str = "mapped"  # "mapped" (from the matrix) or "correlated" (ours)

    def __post_init__(self) -> None:
        if self.kind not in ("mapped", "correlated"):
            raise ValueError(f"unknown reference kind: {self.kind}")


@dataclass
class Alert:
    detection_id: str  # e.g. PWN-IDS-0002
    title: str
    severity: Severity
    satellite: str
    summary: str
    references: list[Reference] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    attack: str | None = None  # the numbered attack this detects, "02".."23"
    blocked: bool = False
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "detection_id": self.detection_id,
            "title": self.title,
            "severity": self.severity.value,
            "satellite": self.satellite,
            "summary": self.summary,
            "attack": self.attack,
            "blocked": self.blocked,
            "timestamp": self.timestamp,
            "references": [
                {
                    "framework": r.framework.value,
                    "id": r.identifier,
                    "kind": r.kind,
                }
                for r in self.references
            ],
            "evidence": self.evidence,
        }
