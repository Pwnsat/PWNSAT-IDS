"""Splitting packets off a byte stream.

The serial link is a stream. The CCSDS header's own length field is what
says where a packet ends -- which means a packet that lies about its length
can stall the framer. That is attack 02, and it would blind the detector to
itself: the framer waits for bytes that are never coming, and the rule that
detects the lie never sees the frame.

`flush` is the answer: when the stream has gone quiet (end of capture, or a
read timeout with bytes still buffered), hand up what is actually there and
let the rules judge it.
"""

from __future__ import annotations

from pwnsat_ids.serial_tap import take_frame, take_synced_frame

SYNC = b"\xaa"  # firmware's one-byte USB frame sync (usbCDC.cpp)


def spp(apid: int, payload: bytes, declared: int | None = None) -> bytes:
    ident = (apid & 0x7FF) | (1 << 12)
    length = len(payload) - 1 if declared is None else declared
    return ident.to_bytes(2, "big") + b"\x00\x00" + (length & 0xFFFF).to_bytes(2, "big") + payload


def test_one_whole_packet() -> None:
    raw = spp(0x04, b"\x00\x01\x19")
    frame, rest = take_frame(bytearray(raw))
    assert frame == raw
    assert rest == bytearray()


def test_two_packets_in_one_read() -> None:
    a, b = spp(0x01, b"\x01"), spp(0x02, b"\x02\x03")
    frame, rest = take_frame(bytearray(a + b))
    assert frame == a
    frame, rest = take_frame(rest)
    assert frame == b


def test_a_split_packet_waits_for_the_rest() -> None:
    raw = spp(0x04, b"\x00\x01\x19")
    frame, rest = take_frame(bytearray(raw[:5]))
    assert frame is None
    frame, _ = take_frame(bytearray(raw))
    assert frame == raw


def test_a_lying_length_stalls_until_flushed() -> None:
    """Attack 02's frame: declares 200 payload bytes, carries 2."""
    raw = spp(0x04, b"\x00\x01", declared=200)
    frame, rest = take_frame(bytearray(raw))
    assert frame is None, "cannot know yet whether more bytes are coming"

    # The stream went quiet. Hand up what is there so the rules can see it.
    frame, rest = take_frame(bytearray(raw), flush=True)
    assert frame == raw
    assert rest == bytearray()


def test_flush_on_an_empty_buffer_is_harmless() -> None:
    assert take_frame(bytearray(), flush=True) == (None, bytearray())
    assert take_frame(bytearray(b"\x01\x02"), flush=True)[0] is None


def test_an_impossible_length_resynchronises() -> None:
    """A declared length past any real packet must not wedge the stream."""
    junk = b"\xff\xff\xff\xff\xff\xff\xff"
    frame, rest = take_frame(bytearray(junk))
    assert frame is None
    assert len(rest) == len(junk) - 1  # dropped one byte and will try again


# --- take_synced_frame: the live serial path strips the firmware's 0xAA sync ---

def test_synced_strips_sync_and_frames_one_packet() -> None:
    raw = spp(0x15, b"\x00\x01\x19")
    frame, rest = take_synced_frame(bytearray(SYNC + raw))
    assert frame == raw
    assert rest == bytearray()


def test_synced_two_framed_packets() -> None:
    a, b = spp(0x15, b"\x01"), spp(0x14, b"\x02\x03")
    frame, rest = take_synced_frame(bytearray(SYNC + a + SYNC + b))
    assert frame == a
    frame, rest = take_synced_frame(rest)
    assert frame == b
    assert rest == bytearray()


def test_synced_resyncs_past_leading_noise() -> None:
    raw = spp(0x15, b"\x07\x08")
    frame, _ = take_synced_frame(bytearray(b"\x11\x22" + SYNC + raw))
    assert frame == raw


def test_synced_waits_for_the_rest_of_a_split_packet() -> None:
    raw = spp(0x15, b"\x00\x01\x19")
    stream = SYNC + raw
    frame, _ = take_synced_frame(bytearray(stream[:5]))
    assert frame is None
    frame, _ = take_synced_frame(bytearray(stream))
    assert frame == raw


def test_synced_lying_length_flushes_to_the_rules() -> None:
    """Attack 02 over the live link: the sync is stripped, the lie reaches the rules."""
    raw = spp(0x04, b"\x00\x01", declared=200)
    frame, _ = take_synced_frame(bytearray(SYNC + raw))
    assert frame is None, "cannot know yet whether more bytes are coming"
    frame, rest = take_synced_frame(bytearray(SYNC + raw), flush=True)
    assert frame == raw
    assert rest == bytearray()
