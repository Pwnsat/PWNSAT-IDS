"""The rule engine.

A rule is a small object with an `inspect` method. It sees one observation
and returns zero or more alerts. Rules hold their own state when they need
to correlate across frames (the ISL rules do), which is why they are objects
rather than functions.

The engine is deliberately ignorant of where observations come from: serial
now, RF and HTTP later. That is what lets the whole rule set be tested
against recorded captures with no hardware attached.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .alerts import Alert, Reference, Severity
from .spp import SppPacket


class Direction(str, Enum):
    """Which way the traffic was going when we saw it."""

    UPLINK = "uplink"  # ground -> spacecraft (a telecommand)
    DOWNLINK = "downlink"  # spacecraft -> ground (telemetry)


class Mode(str, Enum):
    DETECT = "detect"
    BLOCK = "block"


@dataclass
class Observation:
    """One thing the IDS saw, with the context a rule needs to judge it."""

    satellite: str  # "FLATSAT", "SAT-A", "SAT-B"
    direction: Direction
    raw: bytes
    packet: SppPacket | None = None
    source: str = "serial"  # serial | radio | http
    timestamp: float = 0.0
    meta: dict = field(default_factory=dict)


class Rule:
    """Base class. Subclasses set the class attributes and implement inspect."""

    detection_id: str = ""
    title: str = ""
    attack: str | None = None
    # Framework references the rule maps to, declared once so they can be read
    # (for the threat matrix) without firing the rule. inspect() copies these
    # onto the alerts it builds.
    REFERENCES: list[Reference] = []

    def references(self) -> list[Reference]:
        return list(self.REFERENCES)

    def inspect(self, observation: Observation) -> list[Alert]:
        raise NotImplementedError

    def reset(self) -> None:
        """Drop correlation state. Called between replayed captures so one
        capture cannot leak findings into the next."""


class Engine:
    def __init__(self, rules: list[Rule], mode: Mode = Mode.DETECT) -> None:
        self.rules = rules
        self.mode = mode
        self.alerts: list[Alert] = []

    def reset(self) -> None:
        self.alerts.clear()
        for rule in self.rules:
            rule.reset()

    def inspect(self, observation: Observation) -> list[Alert]:
        """Run every rule. A rule that raises is a bug in the rule, not a
        reason to stop inspecting -- the remaining rules still run and the
        failure is recorded as its own finding."""
        found: list[Alert] = []
        for rule in self.rules:
            try:
                found.extend(rule.inspect(observation))
            except Exception as exc:  # noqa: BLE001 - a rule must not take the IDS down
                found.append(
                    Alert(
                        detection_id="PWN-IDS-9999",
                        title="rule raised an exception",
                        severity=Severity.INFO,
                        satellite=observation.satellite,
                        summary=f"{type(rule).__name__}: {exc}",
                    )
                )
        if self.mode is Mode.BLOCK:
            for alert in found:
                alert.blocked = True
        self.alerts.extend(found)
        return found

    @property
    def should_forward(self) -> bool:
        return self.mode is Mode.DETECT
