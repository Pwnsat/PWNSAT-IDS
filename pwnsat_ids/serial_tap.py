"""Owning a board's binary serial port and reading frames off it.

Two details matter:

* `O_NOCTTY` is mandatory. Without it, a spacecraft reboot hangs up the tty,
  the process gets SIGHUP and the IDS dies exactly when something interesting
  just happened.
* The IDS opens the port exclusively. C3 must not also hold it: that is the
  whole point of sitting in line.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

log = logging.getLogger("pwnsat_ids.serial_tap")

RECONNECT_DELAY_S = 2.0

# The firmware frames every packet on the binary USB CDC with a leading sync
# byte before the raw SPP (firmware usbCDC.cpp: obcUSBTransmitFrame writes
# USB_LINK_SYNC_WORD = 0xAA, then the frame). The live serial path must strip
# that sync and resynchronise on it; replay captures are raw SPP with no sync
# and keep going straight through take_frame.
SERIAL_SYNC = 0xAA


class SerialTap:
    """Reads one board's binary port and hands complete frames upward."""

    def __init__(self, port: str, satellite: str, on_frame: Callable[[str, bytes], None],
                 baud: int = 921600) -> None:
        self._port = port
        self._satellite = satellite
        self._on_frame = on_frame
        self._baud = baud
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.frames_seen = 0
        self.last_error: str | None = None

    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name=f"tap-{self._satellite}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _open(self):
        import serial

        return serial.Serial(
            self._port,
            self._baud,
            timeout=0.5,
            exclusive=True,  # C3 must not hold this port too
        )

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                with self._open() as link:
                    log.info("tapping %s on %s", self._satellite, self._port)
                    self.last_error = None
                    self._read_forever(link)
            except Exception as exc:  # noqa: BLE001 - a board can be unplugged at any time
                self.last_error = str(exc)
                log.warning("tap on %s failed (%s); retrying", self._port, exc)
                self._stop.wait(RECONNECT_DELAY_S)

    def _read_forever(self, link) -> None:
        buffer = bytearray()
        quiet_reads = 0
        while not self._stop.is_set():
            chunk = link.read(256)
            if not chunk:
                # The link went quiet with bytes still held: either a packet
                # is still arriving, or one lied about its length and is
                # never going to complete. After two quiet reads (~1s), flush
                # so attack 02 reaches the rules instead of sitting here.
                quiet_reads += 1
                if buffer and quiet_reads >= 2:
                    frame, buffer = take_synced_frame(buffer, flush=True)
                    if frame is not None:
                        self.frames_seen += 1
                        self._on_frame(self._satellite, frame)
                    quiet_reads = 0
                continue
            quiet_reads = 0
            buffer.extend(chunk)
            while True:
                frame, buffer = take_synced_frame(buffer)
                if frame is None:
                    break
                self.frames_seen += 1
                self._on_frame(self._satellite, frame)


def take_frame(buffer: bytearray, flush: bool = False) -> tuple[bytes | None, bytearray]:
    """Split one complete SPP packet off the front of a byte stream.

    The serial link is a stream, not a datagram: a packet can arrive split
    across reads, or two can arrive in one. The CCSDS primary header's own
    length field is what tells us where this one ends.

    `flush` handles the case attack 02 abuses: a packet that declares far more
    payload than it carries. Without it the framer would wait forever for bytes
    that never arrive, and the rule that detects the lie would never see the
    frame. So when the stream goes quiet -- end of a capture, or a read timeout
    with bytes still buffered -- the caller sets `flush` and we hand up what is
    buffered; the decoder marks it `length_mismatch` and the rule fires. Short
    of a complete six-byte header we still hold.

    Returns (frame, rest). `frame` is None when more bytes are needed.
    """
    if len(buffer) < 6:
        return None, buffer
    declared = int.from_bytes(buffer[4:6], "big")
    total = 6 + declared + 1
    # A declared length past any real packet would wedge the stream. Drop a
    # byte and resynchronise rather than wait on it.
    if total > 4096:
        return None, buffer[1:]
    if len(buffer) < total:
        if flush:
            return bytes(buffer), bytearray()
        return None, buffer
    return bytes(buffer[:total]), buffer[total:]


def take_synced_frame(buffer: bytearray, flush: bool = False) -> tuple[bytes | None, bytearray]:
    """Strip the firmware's one-byte 0xAA sync, then length-frame the SPP.

    The binary CDC carries `0xAA <SPP>` per frame (firmware
    `obcUSBTransmitFrame`). take_frame itself stays a pure SPP length-framer
    so the replay path (raw SPP, no sync) and its tests are untouched; this
    wrapper owns the serial-transport framing and resynchronises on the sync
    byte after any gap or corruption.

    Returns (frame, rest). `frame` is the SPP packet with the sync byte
    removed, or None when more bytes are needed.
    """
    while True:
        start = buffer.find(SERIAL_SYNC)
        if start == -1:
            # No sync byte in hand: it is noise between frames. Drop it on a
            # flush, otherwise keep waiting for a sync to arrive.
            return (None, bytearray()) if flush else (None, buffer)
        if start > 0:
            del buffer[:start]  # resync: discard bytes before the sync
        if len(buffer) < 1 + 6:
            return None, buffer  # need the sync + a full SPP primary header
        if (buffer[1] >> 5) & 0x07 != 0:
            # The byte after this 0xAA is not a valid SPP version 0 header, so
            # the 0xAA was payload data, not a real frame start. Skip it and
            # look for the next sync.
            del buffer[:1]
            continue
        frame, rest = take_frame(buffer[1:], flush=flush)
        if frame is None:
            # Not enough bytes for the declared SPP yet; keep the sync byte.
            return (None, bytearray()) if flush else (None, buffer)
        return frame, rest
