"""CCSDS Space Packet Protocol decoding, only as far as the IDS needs it.

The rules reason about packet *shape* -- APID, type, length, whether the
declared length agrees with the bytes actually present -- so this decoder is
deliberately tolerant: a malformed packet is not an exception, it is a
finding. `SppPacket.error` carries why, and rules match on it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

PRIMARY_HEADER_LEN = 6


class PacketType(str, Enum):
    TM = "tm"
    TC = "tc"


@dataclass(frozen=True)
class SppPacket:
    """One decoded packet. `raw` is kept so a rule can look at the bytes."""

    apid: int
    packet_type: PacketType
    sequence_count: int
    sequence_flags: int
    declared_length: int
    payload: bytes
    raw: bytes
    secondary_header: bool
    error: str | None = None

    @property
    def valid(self) -> bool:
        return self.error is None


def decode(raw: bytes) -> SppPacket:
    """Decode one packet. Never raises: a bad packet comes back with `error`."""
    if len(raw) < PRIMARY_HEADER_LEN:
        return SppPacket(
            apid=-1,
            packet_type=PacketType.TM,
            sequence_count=0,
            sequence_flags=0,
            declared_length=0,
            payload=b"",
            raw=raw,
            secondary_header=False,
            error="short_header",
        )

    identification = int.from_bytes(raw[0:2], "big")
    sequence = int.from_bytes(raw[2:4], "big")
    declared_length = int.from_bytes(raw[4:6], "big")

    version = (identification >> 13) & 0x07
    packet_type = PacketType.TC if (identification >> 12) & 0x01 else PacketType.TM
    secondary_header = bool((identification >> 11) & 0x01)
    apid = identification & 0x07FF

    payload = raw[PRIMARY_HEADER_LEN:]
    expected = declared_length + 1

    error: str | None = None
    if version != 0:
        # CCSDS 133.0-B only defines version 0. Anything else is either a
        # different protocol or a crafted header.
        error = "bad_version"
    elif len(payload) != expected:
        # The classic underflow lever: a declared length that does not match
        # the bytes on the wire. Attack 02 lives here.
        error = "length_mismatch"

    return SppPacket(
        apid=apid,
        packet_type=packet_type,
        sequence_count=sequence & 0x3FFF,
        sequence_flags=(sequence >> 14) & 0x03,
        declared_length=declared_length,
        payload=payload,
        raw=raw,
        secondary_header=secondary_header,
        error=error,
    )
