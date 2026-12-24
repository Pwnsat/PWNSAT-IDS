"""`pwnsat-ids` -- run the detector.

    pwnsat-ids                      watch every board it can find
    pwnsat-ids --mode block         drop frames that trip a rule
    pwnsat-ids --replay cap.bin     replay a capture, no hardware needed

The replay path is what makes rules developable without occupying the bench:
record once, then iterate against the recording.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time

from . import discovery
from .alerts import Alert
from .console import AlertFeed, build_app
from .engine import Direction, Engine, Mode, Observation
from .rules import build_all_rules
from .serial_tap import SerialTap, take_frame
from .spp import decode

log = logging.getLogger("pwnsat_ids")

DEFAULT_PORT = 8787


def _observe(engine: Engine, feed: AlertFeed, satellite: str, raw: bytes,
             source: str = "serial") -> list[Alert]:
    packet = decode(raw)
    # Direction from the packet's own type bit: a telecommand is going up,
    # telemetry is coming down. The tap sees both on the same wire.
    direction = Direction.UPLINK if packet.packet_type.value == "tc" else Direction.DOWNLINK
    observation = Observation(
        satellite=satellite, direction=direction, raw=raw, packet=packet,
        source=source, timestamp=time.time(),
    )
    alerts = engine.inspect(observation)
    for alert in alerts:
        feed.publish(alert)
        log.warning("[%s] %s -- %s", alert.detection_id, alert.title, alert.summary)
    return alerts


def run_replay(path: str, engine: Engine, satellite: str) -> int:
    """Replay a capture and report. Exit code is the number of alerts."""
    feed = AlertFeed()
    data = bytearray(open(path, "rb").read())
    frames = 0
    while data:
        frame, data = take_frame(data)
        if frame is None:
            # Nothing more is coming in a file: flush what is left so a
            # packet that lied about its length still reaches the rules.
            frame, data = take_frame(data, flush=True)
            if frame is None:
                break
        frames += 1
        _observe(engine, feed, satellite, frame)
    print(f"{frames} frames, {len(engine.alerts)} alerts")
    for alert in engine.alerts:
        print(f"  {alert.detection_id}  {alert.title}: {alert.summary}")
    return len(engine.alerts)


def _strip_usb_sync(msg: bytes) -> bytes:
    """A radio-downlink frame from the SDR bridge is a bare SPP packet, but
    tolerate a leading USB-style sync (0xAA, or 0xAA 0x55 <len16>) in case the
    bridge mirrors the firmware's USB framing -- so the decoder sees clean SPP
    either way.
    """
    if len(msg) >= 4 and msg[0] == 0xAA and msg[1] == 0x55:
        return msg[4:]
    if msg and msg[0] == 0xAA:
        return msg[1:]
    return msg


def run_zmq_source(addr: str, engine: Engine, feed: AlertFeed, satellite: str,
                   stop_event: threading.Event) -> None:
    """Tap the ground station's RF downlink instead of a board's USB port.

    The firmware sends every telemetry packet to BOTH the USB CDC and the radio
    (worker.cpp dispatchTelemetryPacket), so the 0x20 IDS events and 0x15 ISL
    telemetry the rules key on are all on the downlink. Reading them from the
    SDR bridge's ZMQ publisher (the same tcp://127.0.0.1:5005 C3's radio source
    uses) lets the IDS watch both boards at once without holding either board's
    serial port -- so it coexists with C3 and the ISL poller, which do.
    """
    try:
        import zmq
    except Exception as exc:  # noqa: BLE001
        log.error("--zmq needs pyzmq (%s); radio tap disabled", exc)
        return
    ctx = zmq.Context.instance()
    sub = ctx.socket(zmq.SUB)
    sub.connect(addr)
    sub.setsockopt(zmq.SUBSCRIBE, b"")
    sub.setsockopt(zmq.RCVTIMEO, 500)
    log.info("tapping RF downlink via ZMQ %s", addr)
    while not stop_event.is_set():
        try:
            msg = sub.recv()
        except zmq.Again:
            continue
        except Exception as exc:  # noqa: BLE001
            log.warning("zmq recv error (%s); retrying", exc)
            stop_event.wait(1.0)
            continue
        frame = _strip_usb_sync(bytes(msg))
        if len(frame) < 6:
            continue
        try:
            _observe(engine, feed, satellite, frame, source="radio")
        except Exception as exc:  # noqa: BLE001 - a garbled RF frame must not kill the tap
            log.debug("skipped undecodable RF frame (%s)", exc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pwnsat-ids")
    parser.add_argument("--mode", choices=[m.value for m in Mode], default=Mode.DETECT.value,
                        help="detect (default) forwards and alerts; block drops the frame")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="console port")
    parser.add_argument("--replay", help="replay a recorded capture instead of reading hardware")
    parser.add_argument(
        "--zmq", default=os.environ.get("PWNSAT_IDS_ZMQ"),
        help="tap the RF downlink from this ZMQ PUB (e.g. tcp://127.0.0.1:5005) "
             "instead of the boards' USB ports -- coexists with C3/pollers that "
             "hold the serial ports (env PWNSAT_IDS_ZMQ)",
    )
    parser.add_argument("--satellite", default="FLATSAT", help="name to use when replaying")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    engine = Engine(build_all_rules(), mode=Mode(args.mode))

    if args.replay:
        return 0 if run_replay(args.replay, engine, args.satellite) >= 0 else 1

    feed = AlertFeed()
    stop_event = threading.Event()

    # Radio tap: watch the RF downlink over ZMQ, hold no serial port. This is
    # how the IDS runs alongside C3 and the ISL poller on a 2-board bench, where
    # both binary ports are already taken (and macOS cu.* has no real exclusive
    # lock, so a second serial reader would just corrupt framing).
    if args.zmq:
        status = {"boards": [f"RF downlink ({args.zmq})"]}
        th = threading.Thread(
            target=run_zmq_source,
            args=(args.zmq, engine, feed, args.satellite, stop_event),
            daemon=True,
        )
        th.start()

        def shutdown_zmq(*_: object) -> None:
            stop_event.set()
            sys.exit(0)

        signal.signal(signal.SIGINT, shutdown_zmq)
        signal.signal(signal.SIGTERM, shutdown_zmq)

        import uvicorn

        log.info("IDS console on http://127.0.0.1:%d (mode: %s, RF downlink)",
                 args.port, args.mode)
        uvicorn.run(build_app(engine, feed, status), host="127.0.0.1", port=args.port,
                    log_level="warning")
        return 0

    boards = discovery.discover()
    if not boards:
        log.warning("no Pwnsat board found on the USB bus; the console will still start")
    for board in boards:
        log.info("found %s (%s) on %s", board.name, board.usb_serial, ", ".join(board.ports))

    # Ports another process already owns -- e.g. C3 driving one board over its
    # binary CDC to command it (ISL polls/relays). macOS does NOT enforce
    # pyserial's exclusive=True on /dev/cu.* devices, so two readers on the same
    # port just corrupt each other's framing. PWNSAT_IDS_SKIP_PORTS (comma- or
    # space-separated) tells the IDS to leave those ports to their owner.
    skip_ports = {
        p.strip()
        for p in os.environ.get("PWNSAT_IDS_SKIP_PORTS", "").replace(",", " ").split()
        if p.strip()
    }
    status = {"boards": [b.name for b in boards]}
    taps: list[SerialTap] = []
    for board in boards:
        port = board.binary_port
        if port is None:
            continue
        if port in skip_ports:
            log.info("skipping %s on %s (owned by another process)", board.name, port)
            continue
        tap = SerialTap(port, board.name, lambda sat, raw: _observe(engine, feed, sat, raw))
        tap.start()
        taps.append(tap)

    def shutdown(*_: object) -> None:
        for tap in taps:
            tap.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    import uvicorn

    log.info("IDS console on http://127.0.0.1:%d (mode: %s)", args.port, args.mode)
    uvicorn.run(build_app(engine, feed, status), host="127.0.0.1", port=args.port,
                log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
