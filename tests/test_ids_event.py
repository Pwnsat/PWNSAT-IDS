import struct

from pwnsat_ids.ids_event import (
    decode_ids_event,
    decode_isl_event,
    IDS_ORIGIN_ISL,
    IDS_RESULT_OK,
)


def test_decode_ids_event_isl_executed():
    # version 1, origin ISL, apid 0x04, len 9, seq 0x12, rssi -42.0, snr 9.0,
    # result OK, mode 1, flags EXECUTED(0x01).
    payload = bytes([1, IDS_ORIGIN_ISL]) + struct.pack(">HHH", 0x04, 9, 0x12)
    payload += struct.pack(">hh", -420, 90) + bytes([IDS_RESULT_OK, 1, 0x01])
    ev = decode_ids_event(payload)
    assert ev.origin == IDS_ORIGIN_ISL
    assert ev.apid == 0x04 and ev.sequence == 0x12
    assert ev.executed is True
    assert abs(ev.rssi + 42.0) < 0.05


def test_decode_ids_event_rejects_unknown_version():
    payload = bytes([9]) + bytes(14)
    assert decode_ids_event(payload) is None


def test_decode_ids_event_rejects_short_payload():
    assert decode_ids_event(bytes([1, 2, 3])) is None


def test_decode_isl_event_fields():
    # event RELAY(2), node A, src A, dst B, counter 0x0100, ttl 3, hop 2,
    # rssi -55.0, snr high byte 7.
    payload = bytes([2, 0x0A, 0x0A, 0x0B]) + struct.pack(">H", 0x0100)
    payload += bytes([3, 2]) + struct.pack(">h", -550) + bytes([7])
    ev = decode_isl_event(payload)
    assert ev.event == 2 and ev.node == 0x0A
    assert ev.src == 0x0A and ev.dst == 0x0B
    assert ev.counter == 0x0100 and ev.ttl == 3 and ev.hop_count == 2
    assert abs(ev.rssi + 55.0) < 0.05


def test_decode_isl_event_reads_flags_byte():
    from pwnsat_ids.ids_event import ISL_FLAG_REPLY
    payload = bytes([0x00, 0x0A, 0x0B, 0x0A]) + struct.pack(">H", 0x10)
    payload += bytes([3, 1]) + struct.pack(">h", -420) + bytes([7, ISL_FLAG_REPLY])
    ev = decode_isl_event(payload)
    assert ev.flags == ISL_FLAG_REPLY and ev.is_reply is True


def test_decode_isl_event_legacy_11byte_flags_zero():
    payload = bytes([0x00, 0x0A, 0x0B, 0x0A]) + struct.pack(">H", 0x10)
    payload += bytes([3, 1]) + struct.pack(">h", -420) + bytes([7])
    ev = decode_isl_event(payload)
    assert ev.flags == 0 and ev.is_reply is False
