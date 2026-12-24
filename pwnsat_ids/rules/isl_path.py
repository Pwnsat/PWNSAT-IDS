"""Rules for the inter-satellite link (attacks 18-21, 23).

They read the firmware's own event channels -- the IDS event (APID 0x20, one
per command frame, with origin radio/USB/ISL) and ISL_EVENT (APID 0x15, one
per non-beacon ISL frame, carrying the frame flags since v2.0.1) -- never the
raw ISL frame, which the IDS does not sit on.

Detection honesty, checked against firmware-isl/Firmware-ISL/isl.cpp:
 - 20 and 19 are precise: the 0x20 event states origin and whether the command
   ran, and the sequence that repeats on a replay.
 - 21 is a rate/shape signal on the 0x15 RELAY stream.
 - 18 is correlation with a declared confidence, not certainty: the link does
   not authenticate `src`, so the only handle is an RSSI that does not match a
   node's baseline. An attacker who matches the power defeats it.
 - 23 became detectable once the 0x15 event grew a flags byte (v2.0.1): a
   reply-flagged frame from a node we never commanded is unsolicited. Still
   correlation -- a spoofed src on a solicited reply would pass.

NOT here, and why (a telemetry gap, not an oversight):
 - 22 (beacon recon) is passive. The firmware emits NO event for a beacon
   (isl.cpp returns before the RX event), so the IDS never sees one; and a
   listener transmits nothing. There is no traffic to detect. 22 is a static
   posture finding (beacons go out in the clear), documented in its README,
   not a Rule.

References are `correlated` until checked against the published matrices.
Space Shield ids are provisional (SS-??-...).
"""
from __future__ import annotations

from ..alerts import Alert, Framework, Reference, Severity
from ..engine import Observation, Rule
from ..ids_event import (
    APID_IDS_EVENT,
    APID_ISL_EVENT,
    IDS_ORIGIN_ISL,
    ISL_FLAG_REPLY,
    decode_ids_event,
    decode_isl_event,
)

# ISL event types, from the firmware's mission.h.
ISL_EVENT_RX = 0x00
ISL_EVENT_TX = 0x01
ISL_EVENT_RELAY = 0x02
ISL_EVENT_DROP = 0x03

# Command APIDs whose execution over the ISL is the point of attack 20.
SENSITIVE_TC_APIDS = {0x02, 0x03, 0x04, 0x05, 0x06}  # reset, fw, thruster, beacon, bcast

# Attack 21: how many RELAY events for one counter is a loop, not routing.
ISL_RELAY_STORM_THRESHOLD = 4
# Attack 18: how far an RSSI must sit from a node's baseline to look spoofed.
ISL_RSSI_SPOOF_MARGIN_DB = 20.0
ISL_RSSI_BASELINE_MIN_SAMPLES = 3


class IslCommandBypassRule(Rule):
    """A command that reached its handler over the ISL and ran -- the
    ground-station gate that guards the uplink never applied (attack 20).

    Fires on: IDS event (0x20) with origin == ISL and flags & EXECUTED on a
    sensitive command APID. This is the clean case: the event states the fact.
    """

    detection_id = "PWN-IDS-0020"
    title = "command executed over ISL without ground gate"
    attack = "20"
    REFERENCES = [
        Reference(Framework.SPARTA, "EX-0012", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0855", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-isl-command-bypass", "correlated"),
    ]

    def inspect(self, observation: Observation) -> list[Alert]:
        pkt = observation.packet
        if pkt is None or not pkt.valid or pkt.apid != APID_IDS_EVENT:
            return []
        ev = decode_ids_event(pkt.payload)
        if ev is None or ev.origin != IDS_ORIGIN_ISL or not ev.executed:
            return []
        if ev.apid not in SENSITIVE_TC_APIDS:
            return []
        return [Alert(
            detection_id=self.detection_id,
            title=self.title,
            severity=Severity.HIGH,
            satellite=observation.satellite,
            attack=self.attack,
            summary=(f"APID 0x{ev.apid:02X} executed from the ISL "
                     f"(origin 0x02) with no ground-station gate"),
            references=self.references(),
            evidence={"origin": ev.origin, "apid": ev.apid,
                      "executed": ev.executed, "sequence": ev.sequence},
        )]


class IslReplayRule(Rule):
    """The same ISL-origin command seen twice with the same sequence (attack
    19). The firmware records the counter for telemetry and never compares it,
    so a captured frame works again unchanged.

    Fires on: a repeat of (apid, sequence) on 0x20 events whose origin is ISL.
    """

    detection_id = "PWN-IDS-0019"
    title = "replayed ISL command"
    attack = "19"
    REFERENCES = [
        Reference(Framework.SPARTA, "EX-0001", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0831", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-isl-replay", "correlated"),
    ]

    def __init__(self) -> None:
        self._seen: set[tuple[str, int, int]] = set()

    def reset(self) -> None:
        self._seen.clear()

    def inspect(self, observation: Observation) -> list[Alert]:
        pkt = observation.packet
        if pkt is None or not pkt.valid or pkt.apid != APID_IDS_EVENT:
            return []
        ev = decode_ids_event(pkt.payload)
        if ev is None or ev.origin != IDS_ORIGIN_ISL:
            return []
        key = (observation.satellite, ev.apid, ev.sequence)
        if key not in self._seen:
            self._seen.add(key)
            return []
        return [Alert(
            detection_id=self.detection_id,
            title=self.title,
            severity=Severity.HIGH,
            satellite=observation.satellite,
            attack=self.attack,
            summary=(f"ISL command APID 0x{ev.apid:02X} seen again at sequence "
                     f"{ev.sequence}: the counter did not advance"),
            references=self.references(),
            evidence={"apid": ev.apid, "sequence": ev.sequence,
                      "origin": ev.origin},
        )]


class IslRelayStormRule(Rule):
    """A frame bouncing between nodes because the TTL is never decremented or
    checked (attack 21). One counter that keeps producing RELAY events is a
    loop, not routing.

    Fires on: more than ISL_RELAY_STORM_THRESHOLD RELAY events (0x15) for the
    same counter.
    """

    detection_id = "PWN-IDS-0021"
    title = "ISL relay storm (TTL not enforced)"
    attack = "21"
    REFERENCES = [
        Reference(Framework.SPARTA, "EX-0014", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0814", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-relay-loop", "correlated"),
    ]

    def __init__(self) -> None:
        self._relays: dict[int, int] = {}

    def reset(self) -> None:
        self._relays.clear()

    def inspect(self, observation: Observation) -> list[Alert]:
        pkt = observation.packet
        if pkt is None or not pkt.valid or pkt.apid != APID_ISL_EVENT:
            return []
        ev = decode_isl_event(pkt.payload)
        if ev is None or ev.event != ISL_EVENT_RELAY:
            return []
        count = self._relays.get(ev.counter, 0) + 1
        self._relays[ev.counter] = count
        if count <= ISL_RELAY_STORM_THRESHOLD:
            return []
        return [Alert(
            detection_id=self.detection_id,
            title=self.title,
            severity=Severity.MEDIUM,
            satellite=observation.satellite,
            attack=self.attack,
            summary=(f"counter {ev.counter} relayed {count} times: the TTL is "
                     f"not being decremented"),
            references=self.references(),
            evidence={"counter": ev.counter, "relay_count": count,
                      "hop_count": ev.hop_count, "ttl": ev.ttl},
        )]


class IslSourceSpoofRule(Rule):
    """A frame claiming a known node id but arriving at an RSSI that does not
    match that node's baseline (attack 18). The link does not authenticate
    `src`, so this is the only handle -- correlation, declared as medium
    confidence, not certainty. An attacker who matches the power defeats it.

    Fires on: an ISL_EVENT (0x15) whose src has a baseline (>= MIN_SAMPLES) and
    whose RSSI is more than MARGIN_DB from it.
    """

    detection_id = "PWN-IDS-0018"
    title = "possible ISL source spoofing (RSSI anomaly)"
    attack = "18"
    REFERENCES = [
        Reference(Framework.SPARTA, "IA-0004", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0856", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-src-spoof", "correlated"),
    ]

    def __init__(self) -> None:
        # src -> (sample count, running mean rssi)
        self._baseline: dict[int, tuple[int, float]] = {}

    def reset(self) -> None:
        self._baseline.clear()

    def inspect(self, observation: Observation) -> list[Alert]:
        pkt = observation.packet
        if pkt is None or not pkt.valid or pkt.apid != APID_ISL_EVENT:
            return []
        ev = decode_isl_event(pkt.payload)
        if ev is None:
            return []
        count, mean = self._baseline.get(ev.src, (0, 0.0))
        alert: list[Alert] = []
        if count >= ISL_RSSI_BASELINE_MIN_SAMPLES and \
                abs(ev.rssi - mean) > ISL_RSSI_SPOOF_MARGIN_DB:
            alert = [Alert(
                detection_id=self.detection_id,
                title=self.title,
                severity=Severity.MEDIUM,
                satellite=observation.satellite,
                attack=self.attack,
                summary=(f"src 0x{ev.src:02X} at {ev.rssi:.0f} dBm, baseline "
                         f"{mean:.0f} dBm: the link does not authenticate src"),
                references=self.references(),
                evidence={"src": ev.src, "rssi": ev.rssi,
                          "baseline_dbm": round(mean, 1),
                          "margin_db": ISL_RSSI_SPOOF_MARGIN_DB,
                          "confidence": "medium"},
            )]
        else:
            # Only a frame we believe folds into the baseline.
            new_mean = (mean * count + ev.rssi) / (count + 1)
            self._baseline[ev.src] = (count + 1, new_mean)
        return alert


class IslReplyInjectionRule(Rule):
    """A reply-flagged frame from a node this board never sent a command to
    (attack 23). The firmware copies anything wearing the reply flag into the
    ground downlink without checking it answers a request, so a stranger can
    write the ground station's telemetry with this satellite's authority.

    This needs the v2.0.1 flags byte on the 0x15 event: before it, a reply
    frame was identical to normal inbound traffic on this channel. Fires on: an
    ISL_EVENT (0x15) bearing ISL_FLAG_REPLY whose src is not a node we have an
    outstanding TX/RELAY to. Correlation, not proof -- there is no window or
    authentication modelled; a reply we solicited then a stranger spoofing that
    src would still pass.
    """

    detection_id = "PWN-IDS-0023"
    title = "injected ISL reply (unsolicited telemetry to ground)"
    attack = "23"
    REFERENCES = [
        Reference(Framework.SPARTA, "EX-0013", "correlated"),
        Reference(Framework.ATTACK_ICS, "T0832", "correlated"),
        Reference(Framework.SPACE_SHIELD, "SS-??-reply-injection", "correlated"),
    ]

    def __init__(self) -> None:
        # nodes we have sent or relayed a command to, so a reply is expected
        self._awaiting: set[int] = set()

    def reset(self) -> None:
        self._awaiting.clear()

    def inspect(self, observation: Observation) -> list[Alert]:
        pkt = observation.packet
        if pkt is None or not pkt.valid or pkt.apid != APID_ISL_EVENT:
            return []
        ev = decode_isl_event(pkt.payload)
        if ev is None:
            return []
        # Record outgoing deliveries: a reply from their dst is then legitimate.
        if ev.event in (ISL_EVENT_TX, ISL_EVENT_RELAY):
            self._awaiting.add(ev.dst)
            return []
        if not (ev.flags & ISL_FLAG_REPLY):
            return []
        if ev.src in self._awaiting:
            return []  # answers a command we sent to that node
        return [Alert(
            detection_id=self.detection_id,
            title=self.title,
            severity=Severity.HIGH,
            satellite=observation.satellite,
            attack=self.attack,
            summary=(f"reply frame from src 0x{ev.src:02X}, which this board "
                     f"sent no command to: unsolicited telemetry to ground"),
            references=self.references(),
            evidence={"src": ev.src, "dst": ev.dst, "counter": ev.counter,
                      "flags": ev.flags, "confidence": "medium"},
        )]


def build_isl_rules() -> list[Rule]:
    """The ISL rule set buildable from firmware v2.0.1 telemetry.

    18-21 and 23. 22 (beacon recon) is a static posture finding, not a traffic
    rule -- the firmware emits no event for a beacon, so the IDS never sees
    one; it is documented in its attack README, not detected here.
    """
    return [
        IslSourceSpoofRule(),
        IslReplayRule(),
        IslCommandBypassRule(),
        IslRelayStormRule(),
        IslReplyInjectionRule(),
    ]
