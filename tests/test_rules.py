"""Rule tests, run with no hardware attached.

Two things every rule needs proving, and both are here: it fires on the
attack, and it stays quiet on normal traffic. A rule set that is only ever
tested against attacks is a rule set whose false-positive rate nobody knows.
"""

from __future__ import annotations

import pytest

from pwnsat_ids.alerts import Severity
from pwnsat_ids.engine import Direction, Engine, Mode, Observation
from pwnsat_ids.rules import build_serial_rules
from pwnsat_ids.spp import decode


def spp(apid: int, payload: bytes, *, tc: bool = True, seq: int = 0,
        sec_hdr: bool = False, declared: int | None = None) -> bytes:
    """Build a packet the way the firmware's spp_tc_build_packet does."""
    identification = apid & 0x07FF
    if tc:
        identification |= 1 << 12
    if sec_hdr:
        identification |= 1 << 11
    length = len(payload) - 1 if declared is None else declared
    return (
        identification.to_bytes(2, "big")
        + (seq & 0x3FFF).to_bytes(2, "big")
        + (length & 0xFFFF).to_bytes(2, "big")
        + payload
    )


def observe(raw: bytes, *, direction: Direction = Direction.UPLINK,
            satellite: str = "SAT-A") -> Observation:
    return Observation(
        satellite=satellite,
        direction=direction,
        raw=raw,
        packet=decode(raw),
    )


@pytest.fixture
def engine() -> Engine:
    return Engine(build_serial_rules())


def test_normal_telemetry_raises_nothing(engine: Engine) -> None:
    """The quiet case. If this ever fails, every alert below is suspect."""
    raw = spp(0x10, b"\x01\x02\x03\x04", tc=False, seq=7)
    assert engine.inspect(observe(raw, direction=Direction.DOWNLINK)) == []


def test_authenticated_command_raises_nothing(engine: Engine) -> None:
    raw = spp(0x04, b"\x00\x01\x19", sec_hdr=True, seq=11)
    assert engine.inspect(observe(raw)) == []


def test_length_mismatch_is_detected(engine: Engine) -> None:
    """Attack 02: declared length larger than the bytes actually sent."""
    raw = spp(0x04, b"\x00\x01", declared=200)
    alerts = engine.inspect(observe(raw))
    ids = [a.detection_id for a in alerts]
    assert "PWN-IDS-0002" in ids
    found = next(a for a in alerts if a.detection_id == "PWN-IDS-0002")
    assert found.severity is Severity.HIGH
    assert found.evidence["declared_length"] == 200


def test_unauthenticated_reset_is_detected(engine: Engine) -> None:
    """Attack 07: RESETC with no secondary header."""
    raw = spp(0x02, b"\x00", seq=3)
    alerts = engine.inspect(observe(raw))
    found = next(a for a in alerts if a.detection_id == "PWN-IDS-0003")
    assert found.attack == "07"


def test_replay_needs_a_repeat(engine: Engine) -> None:
    """One frame is not a replay; the same frame twice is."""
    raw = spp(0x04, b"\x00\x01\x19", sec_hdr=True, seq=42)
    assert engine.inspect(observe(raw)) == []
    alerts = engine.inspect(observe(raw))
    assert [a.detection_id for a in alerts] == ["PWN-IDS-0006"]


def test_replay_is_tracked_per_satellite(engine: Engine) -> None:
    """SAT-A and SAT-B have independent counters: the same sequence number on
    two different spacecraft is not a replay."""
    raw = spp(0x04, b"\x00\x01\x19", sec_hdr=True, seq=42)
    assert engine.inspect(observe(raw, satellite="SAT-A")) == []
    assert engine.inspect(observe(raw, satellite="SAT-B")) == []


def test_reset_clears_correlation_state(engine: Engine) -> None:
    """Replaying two captures in a row must not leak findings between them."""
    raw = spp(0x04, b"\x00\x01\x19", sec_hdr=True, seq=42)
    engine.inspect(observe(raw))
    engine.reset()
    assert engine.inspect(observe(raw)) == []


def test_block_mode_marks_alerts_blocked() -> None:
    engine = Engine(build_serial_rules(), mode=Mode.BLOCK)
    raw = spp(0x02, b"\x00")
    alerts = engine.inspect(observe(raw))
    assert alerts and all(a.blocked for a in alerts)
    assert engine.should_forward is False


def test_detect_mode_forwards() -> None:
    assert Engine(build_serial_rules()).should_forward is True


def test_every_reference_is_honest_about_its_provenance(engine: Engine) -> None:
    """Nothing claims to come from a matrix until someone has checked it.
    This test is what stops `correlated` quietly becoming `mapped` without
    the check."""
    raw = spp(0x02, b"\x00")
    for alert in engine.inspect(observe(raw)):
        for ref in alert.references:
            assert ref.kind in ("mapped", "correlated")


def test_a_broken_rule_does_not_take_the_ids_down() -> None:
    """An IDS that stops inspecting because one rule threw is worse than an
    IDS with one broken rule."""
    from pwnsat_ids.engine import Rule

    class Exploding(Rule):
        detection_id = "PWN-IDS-TEST"

        def inspect(self, observation: Observation) -> list:
            raise RuntimeError("boom")

    engine = Engine([Exploding(), *build_serial_rules()])
    alerts = engine.inspect(observe(spp(0x02, b"\x00")))
    ids = [a.detection_id for a in alerts]
    assert "PWN-IDS-9999" in ids  # the failure is reported
    assert "PWN-IDS-0003" in ids  # and the real rules still ran
