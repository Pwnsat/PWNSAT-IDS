"""Rules for traffic on the serial/USB path.

Each rule names the attack it detects, carries its framework references, and
says in its docstring what evidence it rests on.

The SPARTA and ATT&CK identifiers below are marked `correlated` (our own
analysis) rather than `mapped` (confirmed against the published matrix).
`correlated` is the honest default; flipping one to `mapped` is a deliberate
act that happens only after the check.
"""

from __future__ import annotations

from ..alerts import Alert, Framework, Reference, Severity
from ..engine import Direction, Observation, Rule

# Telecommand APIDs the flight software accepts, from the firmware's spp.h.
APID_TC_PING = 0x01
APID_TC_RESETC = 0x02
APID_TC_SET_THRUSTER = 0x04
APID_TC_SEND_FW = 0x03
APID_TC_BROADCAST_MSG = 0x06

# The ISM band BROADCAST_MSG was constrained to in firmware v1.0.5.
ISM_LOW_HZ = 902_000_000
ISM_HIGH_HZ = 928_000_000


class MalformedPacketRule(Rule):
    """A packet whose declared length disagrees with the bytes present.

    Fires on: SppPacket.error in {length_mismatch, bad_version, short_header}.
    This is the lever attack 02 pulls -- the flight software trusts the
    declared length and reads past the buffer.
    """

    detection_id = "PWN-IDS-0002"
    title = "malformed space packet"
    attack = "02"
    REFERENCES = [
        Reference(Framework.SPARTA, "EX-0012", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0855", "correlated"),
        # SS-?? is provisional until matched against spaceshield.esa.int.
        Reference(Framework.SPACE_SHIELD, "SS-??-malformed-packet", "correlated"),
    ]

    def inspect(self, observation: Observation) -> list[Alert]:
        packet = observation.packet
        if packet is None or packet.valid:
            return []
        return [
            Alert(
                detection_id=self.detection_id,
                title=self.title,
                severity=Severity.HIGH,
                satellite=observation.satellite,
                attack=self.attack,
                summary=(
                    f"packet declares {packet.declared_length + 1} payload bytes "
                    f"but carries {len(packet.payload)} ({packet.error})"
                ),
                references=self.references(),
                evidence={
                    "error": packet.error,
                    "apid": packet.apid,
                    "declared_length": packet.declared_length,
                    "actual_payload_len": len(packet.payload),
                    "raw": packet.raw.hex(),
                },
            )
        ]


class UnauthenticatedCommandRule(Rule):
    """A telecommand that changes spacecraft state and carries no secondary
    header, i.e. no authentication counter.

    Fires on: uplink TC with APID in the actuating set and secondary_header
    unset. Attacks 03 and 07 both look like this on the wire.
    """

    detection_id = "PWN-IDS-0003"
    title = "unauthenticated actuating telecommand"
    attack = "03"
    REFERENCES = [
        Reference(Framework.SPARTA, "IA-0004", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0855", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-unauth-command", "correlated"),
    ]

    ACTUATING = {APID_TC_RESETC, APID_TC_SET_THRUSTER, APID_TC_SEND_FW}

    def inspect(self, observation: Observation) -> list[Alert]:
        packet = observation.packet
        if packet is None or observation.direction is not Direction.UPLINK:
            return []
        if packet.apid not in self.ACTUATING or packet.secondary_header:
            return []
        return [
            Alert(
                detection_id=self.detection_id,
                title=self.title,
                severity=Severity.HIGH,
                satellite=observation.satellite,
                attack="07" if packet.apid == APID_TC_RESETC else self.attack,
                summary=(
                    f"APID 0x{packet.apid:02X} accepted with no secondary header: "
                    "the spacecraft cannot tell who sent this"
                ),
                references=self.references(),
                evidence={
                    "apid": packet.apid,
                    "sequence_count": packet.sequence_count,
                    "raw": packet.raw.hex(),
                },
            )
        ]


class ReplayedSequenceRule(Rule):
    """The same APID arriving twice with the same sequence count.

    Fires on: a repeat of (apid, sequence_count) on the uplink. A legitimate
    ground station increments; a recorded-and-retransmitted frame does not.
    This is attack 06; the ISL counterpart is attack 19 (see isl_path.py).
    """

    detection_id = "PWN-IDS-0006"
    title = "replayed telecommand"
    attack = "06"
    REFERENCES = [
        Reference(Framework.SPARTA, "EX-0001", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-replay", "correlated"),
    ]

    def __init__(self) -> None:
        self._seen: set[tuple[str, int, int]] = set()

    def reset(self) -> None:
        self._seen.clear()

    def inspect(self, observation: Observation) -> list[Alert]:
        packet = observation.packet
        if packet is None or observation.direction is not Direction.UPLINK:
            return []
        if not packet.valid:
            return []  # the malformed rule owns that finding
        key = (observation.satellite, packet.apid, packet.sequence_count)
        if key not in self._seen:
            self._seen.add(key)
            return []
        return [
            Alert(
                detection_id=self.detection_id,
                title=self.title,
                severity=Severity.MEDIUM,
                satellite=observation.satellite,
                attack=self.attack,
                summary=(
                    f"APID 0x{packet.apid:02X} seen again at sequence "
                    f"{packet.sequence_count}: the counter did not advance"
                ),
                references=self.references(),
                evidence={
                    "apid": packet.apid,
                    "sequence_count": packet.sequence_count,
                },
            )
        ]


def build_serial_rules() -> list[Rule]:
    """The serial-path rule set. ISL correlation rules (18-23) attach here
    once the firmware's ISL event channel is in a release build."""
    return [
        MalformedPacketRule(),
        UnauthenticatedCommandRule(),
        ReplayedSequenceRule(),
    ]
