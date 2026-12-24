import struct

from pwnsat_ids.engine import Observation, Direction
from pwnsat_ids.spp import decode
from pwnsat_ids.ids_event import (
    APID_IDS_EVENT,
    APID_ISL_EVENT,
    IDS_ORIGIN_ISL,
    IDS_ORIGIN_USB,
    IDS_RESULT_OK,
)
from pwnsat_ids.ids_event import ISL_FLAG_REPLY
from pwnsat_ids.rules.isl_path import (
    IslCommandBypassRule,
    IslReplayRule,
    IslRelayStormRule,
    IslSourceSpoofRule,
    IslReplyInjectionRule,
    build_isl_rules,
    ISL_EVENT_RELAY,
    ISL_EVENT_RX,
    ISL_EVENT_TX,
)


def _spp(apid: int, payload: bytes, seq: int = 1) -> bytes:
    ident = (0 << 11) | apid
    return struct.pack(">HHH", ident, (0b11 << 14) | seq, len(payload) - 1) + payload


def _ids_event_packet(origin, apid, flags, result=IDS_RESULT_OK, seq=1,
                      rssi=-420):
    payload = bytes([1, origin]) + struct.pack(">HHH", apid, 9, seq)
    payload += struct.pack(">hh", rssi, 90) + bytes([result, 1, flags])
    return decode(_spp(APID_IDS_EVENT, payload))


def _isl_event_packet(event, src, dst=0x0B, counter=0x10, ttl=3, hop=1,
                      rssi=-420, node=0x0A, flags=0):
    payload = bytes([event, node, src, dst]) + struct.pack(">H", counter)
    payload += bytes([ttl, hop]) + struct.pack(">h", rssi) + bytes([7, flags])
    return decode(_spp(APID_ISL_EVENT, payload))


def _obs(packet):
    return Observation(satellite="SAT-A", direction=Direction.DOWNLINK,
                       raw=packet.raw, packet=packet, source="serial")


# --- 20: command executed over ISL without ground gate (precise) ---

def test_isl_command_bypass_fires_on_executed_isl_command():
    pkt = _ids_event_packet(IDS_ORIGIN_ISL, 0x04, flags=0x01)  # SET_THRUSTER executed
    alerts = IslCommandBypassRule().inspect(_obs(pkt))
    assert len(alerts) == 1 and alerts[0].attack == "20"


def test_isl_command_bypass_ignores_usb_command():
    pkt = _ids_event_packet(IDS_ORIGIN_USB, 0x04, flags=0x01)  # legitimate
    assert IslCommandBypassRule().inspect(_obs(pkt)) == []


def test_isl_command_bypass_ignores_non_executed():
    pkt = _ids_event_packet(IDS_ORIGIN_ISL, 0x04, flags=0x00)  # rejected, not run
    assert IslCommandBypassRule().inspect(_obs(pkt)) == []


# --- 19: replay (counter never compared) ---

def test_isl_replay_fires_on_repeated_sequence():
    rule = IslReplayRule()
    first = _ids_event_packet(IDS_ORIGIN_ISL, 0x04, flags=0x01, seq=7)
    assert rule.inspect(_obs(first)) == []
    assert len(rule.inspect(_obs(first))) == 1
    assert rule.inspect(_obs(first))[0].attack == "19"


def test_isl_replay_ignores_new_sequence():
    rule = IslReplayRule()
    rule.inspect(_obs(_ids_event_packet(IDS_ORIGIN_ISL, 0x04, flags=0x01, seq=7)))
    assert rule.inspect(_obs(_ids_event_packet(IDS_ORIGIN_ISL, 0x04, flags=0x01, seq=8))) == []


def test_isl_replay_reset_clears_state():
    rule = IslReplayRule()
    pkt = _ids_event_packet(IDS_ORIGIN_ISL, 0x04, flags=0x01, seq=7)
    rule.inspect(_obs(pkt))
    rule.reset()
    assert rule.inspect(_obs(pkt)) == []   # first sight again after reset


# --- 21: TTL / relay storm ---

def test_isl_relay_storm_fires_over_threshold():
    rule = IslRelayStormRule()
    alerts = []
    for _ in range(5):
        alerts += rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RELAY, src=0x0A)))
    assert len(alerts) >= 1 and alerts[-1].attack == "21"


def test_isl_relay_storm_quiet_under_threshold():
    rule = IslRelayStormRule()
    out = []
    for _ in range(2):
        out += rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RELAY, src=0x0A)))
    assert out == []


def test_isl_relay_storm_reset_clears_state():
    rule = IslRelayStormRule()
    for _ in range(5):
        rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RELAY, src=0x0A)))
    rule.reset()
    out = []
    for _ in range(2):
        out += rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RELAY, src=0x0A)))
    assert out == []


# --- 18: source spoofing (RSSI anomaly, medium confidence) ---

def test_isl_source_spoof_fires_on_rssi_jump():
    rule = IslSourceSpoofRule()
    for _ in range(4):  # establish a baseline near -42 dBm
        rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RX, src=0x0A, rssi=-420)))
    alerts = rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RX, src=0x0A, rssi=-800)))
    assert len(alerts) == 1 and alerts[0].attack == "18"
    assert alerts[0].evidence.get("confidence") == "medium"


def test_isl_source_spoof_tolerates_small_variation():
    rule = IslSourceSpoofRule()
    for _ in range(4):
        rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RX, src=0x0A, rssi=-420)))
    assert rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RX, src=0x0A, rssi=-460))) == []


def test_isl_source_spoof_needs_baseline_first():
    rule = IslSourceSpoofRule()
    # a single first sighting cannot be an anomaly: no baseline yet
    assert rule.inspect(_obs(_isl_event_packet(ISL_EVENT_RX, src=0x0A, rssi=-800))) == []


# --- 23: reply injection (needs the v2.0.1 flags byte) ---

def test_isl_reply_injection_fires_on_unsolicited_reply():
    rule = IslReplyInjectionRule()
    # a reply-flagged frame from a node we never sent a command to
    pkt = _isl_event_packet(ISL_EVENT_RX, src=0x0C, dst=0x0A,
                            flags=ISL_FLAG_REPLY)
    alerts = rule.inspect(_obs(pkt))
    assert len(alerts) == 1 and alerts[0].attack == "23"


def test_isl_reply_injection_quiet_for_solicited_reply():
    rule = IslReplyInjectionRule()
    # we relayed/sent a command to 0x0B first; a reply from 0x0B is expected
    rule.inspect(_obs(_isl_event_packet(ISL_EVENT_TX, src=0x0A, dst=0x0B)))
    pkt = _isl_event_packet(ISL_EVENT_RX, src=0x0B, dst=0x0A,
                            flags=ISL_FLAG_REPLY)
    assert rule.inspect(_obs(pkt)) == []


def test_isl_reply_injection_ignores_non_reply_frames():
    rule = IslReplyInjectionRule()
    pkt = _isl_event_packet(ISL_EVENT_RX, src=0x0C, dst=0x0A, flags=0)
    assert rule.inspect(_obs(pkt)) == []


def test_isl_reply_injection_reset_clears_state():
    rule = IslReplyInjectionRule()
    rule.inspect(_obs(_isl_event_packet(ISL_EVENT_TX, src=0x0A, dst=0x0B)))
    rule.reset()
    pkt = _isl_event_packet(ISL_EVENT_RX, src=0x0B, dst=0x0A,
                            flags=ISL_FLAG_REPLY)
    assert len(rule.inspect(_obs(pkt))) == 1  # no longer expected after reset


# --- registration (the five buildable from v2.0.1 telemetry) ---

def test_build_isl_rules_has_five_unique_ids():
    ids = [r.detection_id for r in build_isl_rules()]
    assert set(ids) == {"PWN-IDS-0018", "PWN-IDS-0019", "PWN-IDS-0020",
                        "PWN-IDS-0021", "PWN-IDS-0023"}
    assert len(ids) == len(set(ids))


def test_build_all_rules_includes_serial_and_isl():
    from pwnsat_ids.rules import build_all_rules
    ids = [r.detection_id for r in build_all_rules()]
    # serial path (00-07 subset) plus the four ISL rules, all unique
    assert "PWN-IDS-0018" in ids and "PWN-IDS-0021" in ids
    assert "PWN-IDS-0002" in ids  # a serial-path rule still present
    assert len(ids) == len(set(ids))
