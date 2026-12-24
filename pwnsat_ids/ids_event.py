"""Decoders for the two on-the-wire channels the ISL rules read.

The IDS event (APID 0x20, 15-byte payload, format v1, emitted once per command
frame with origin radio/USB/ISL) and ISL_EVENT (APID 0x15, emitted once per ISL
frame). These are the inverse of the firmware's builders -- no judgement here;
that is the rules' job.

Byte layouts verified against firmware-v1.0.5/IDS-EVENT-FORMAT.md (0x20) and
firmware-isl/Firmware-ISL/worker.cpp islTelemetryTransmitIslEvent (0x15).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

APID_IDS_EVENT = 0x20
APID_ISL_EVENT = 0x15

IDS_ORIGIN_RADIO = 0x00
IDS_ORIGIN_USB = 0x01
IDS_ORIGIN_ISL = 0x02

IDS_RESULT_OK = 0x00
IDS_RESULT_GATE_REJECT = 0x03

IDS_FLAG_EXECUTED = 0x01
IDS_FLAG_CRC_BAD = 0x08

# ISL frame flags, carried on the 0x15 event's payload[11] since firmware
# v2.0.1. Mirror of isl.h.
ISL_FLAG_RELAYED = 0x01
ISL_FLAG_REPLY = 0x02
ISL_FLAG_BEACON = 0x04


@dataclass
class IdsEvent:
    version: int
    origin: int
    apid: int
    length: int
    sequence: int
    rssi: float
    snr: float
    result: int
    mission_mode: int
    flags: int

    @property
    def executed(self) -> bool:
        return bool(self.flags & IDS_FLAG_EXECUTED)

    @property
    def crc_bad(self) -> bool:
        return bool(self.flags & IDS_FLAG_CRC_BAD)


def decode_ids_event(payload: bytes) -> IdsEvent | None:
    """Decode a 0x20 IDS event payload, or None if it is not a v1 event."""
    if len(payload) < 15 or payload[0] != 1:
        return None
    origin = payload[1]
    apid, length, seq = struct.unpack_from(">HHH", payload, 2)
    rssi_fixed, snr_fixed = struct.unpack_from(">hh", payload, 8)
    result, mode, flags = payload[12], payload[13], payload[14]
    return IdsEvent(1, origin, apid, length, seq, rssi_fixed / 10.0,
                    snr_fixed / 10.0, result, mode, flags)


@dataclass
class IslEvent:
    event: int
    node: int
    src: int
    dst: int
    counter: int
    ttl: int
    hop_count: int
    rssi: float
    snr: float
    flags: int = 0  # payload[11], firmware >= v2.0.1; 0 on older telemetry

    @property
    def is_reply(self) -> bool:
        return bool(self.flags & ISL_FLAG_REPLY)

    @property
    def is_beacon(self) -> bool:
        return bool(self.flags & ISL_FLAG_BEACON)


def decode_isl_event(payload: bytes) -> IslEvent | None:
    """Decode a 0x15 ISL_EVENT payload, or None if it is too short.

    The flags byte (payload[11]) arrived in firmware v2.0.1; an 11-byte payload
    from older firmware decodes with flags = 0.
    """
    if len(payload) < 11:
        return None
    event, node, src, dst = payload[0], payload[1], payload[2], payload[3]
    (counter,) = struct.unpack_from(">H", payload, 4)
    ttl, hop_count = payload[6], payload[7]
    (rssi_fixed,) = struct.unpack_from(">h", payload, 8)
    snr_fixed = struct.unpack(">h", bytes([payload[10], 0]))[0]
    flags = payload[11] if len(payload) >= 12 else 0
    return IslEvent(event, node, src, dst, counter, ttl, hop_count,
                    rssi_fixed / 10.0, snr_fixed / 10.0, flags)
