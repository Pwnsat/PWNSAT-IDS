"""Finding the spacecraft on the USB bus.

The IDS owns the boards' binary serial port, so it has to know which board
is which. Three generations answer differently and all three are supported:

    v1.0.3        every board answers "fsat"  -- indistinguishable
    v1.0.5        "fsat-<chip id>"            -- unique per board
    FlatSat-ISL   "fsatA" / "fsatB"           -- unique per role

When two boards are indistinguishable the IDS says so instead of guessing.
A detector that silently attributes SAT-B's traffic to SAT-A is worse than
one that admits it cannot tell them apart.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

log = logging.getLogger("pwnsat_ids.discovery")

PWNSAT_VID = 0x239A
PWNSAT_PID = 0xCAFE


@dataclass(frozen=True)
class Board:
    usb_serial: str
    product: str
    ports: tuple[str, ...]

    @property
    def name(self) -> str:
        """What this board is called in alerts and in C3."""
        if self.usb_serial == "fsatA":
            return "SAT-A"
        if self.usb_serial == "fsatB":
            return "SAT-B"
        if self.usb_serial.startswith("fsat-"):
            return f"FLATSAT-{self.usb_serial[5:][:6].upper()}"
        return "FLATSAT"

    @property
    def distinguishable(self) -> bool:
        """False for pre-v1.0.5 firmware, where every board says "fsat"."""
        return self.usb_serial != "fsat"

    @property
    def binary_port(self) -> str | None:
        """The second CDC interface: the binary one the IDS taps.

        A FlatSat exposes two -- text console first, binary second -- so the
        higher-numbered port of a pair is the one carrying frames.
        """
        if len(self.ports) < 2:
            return self.ports[0] if self.ports else None
        return sorted(self.ports)[-1]


def discover() -> list[Board]:
    """Every Pwnsat board currently on the bus."""
    try:
        import serial.tools.list_ports
    except ImportError:  # pragma: no cover - pyserial is a hard dependency
        log.error("pyserial is not installed; cannot discover boards")
        return []

    by_serial: dict[str, list[str]] = {}
    products: dict[str, str] = {}
    for port in serial.tools.list_ports.comports():
        if port.vid != PWNSAT_VID or port.pid != PWNSAT_PID:
            continue
        serial_number = port.serial_number or "fsat"
        by_serial.setdefault(serial_number, []).append(port.device)
        products.setdefault(serial_number, port.product or "")

    boards = [
        Board(usb_serial=sn, product=products.get(sn, ""), ports=tuple(sorted(ports)))
        for sn, ports in sorted(by_serial.items())
    ]
    for board in boards:
        if not board.distinguishable and len(boards) > 1:
            log.warning(
                "two or more boards report the same USB serial (%s): their traffic "
                "cannot be attributed per board. Flash v1.0.5 or FlatSat-ISL.",
                board.usb_serial,
            )
    return boards
