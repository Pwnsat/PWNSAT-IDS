# PWNSAT-IDS

In-line intrusion detection for the PWNSAT spacecraft. It sits **between** the
FlatSat boards and PWNSAT-C3: it owns the serial link, inspects traffic in both
directions, forwards it, and raises alerts.

```
FlatSat (USB) --> [ capture -> decode -> rules ] --> PWNSAT-C3
                                  |
                                  +-------------> console + alert feed
```

## Install

Requires Python 3.10+.

```shell
pip install -e .
```

That installs the `pwnsat-ids` command and its three dependencies (pyserial,
fastapi, uvicorn). For the optional `--zmq` radio tap, also `pip install pyzmq`.

## Run

```shell
pwnsat-ids                      # watch every board it can find, console on :8787
pwnsat-ids --mode block         # drop frames that trip a rule
pwnsat-ids --replay cap.bin     # replay a capture: no hardware needed
```

`--replay` is the quickest way to see it work: it reads a recorded capture
instead of the USB bus, prints the alerts, and exits. A sample capture ships in
[`captures/demo.bin`](captures/demo.bin):

```shell
pwnsat-ids --replay captures/demo.bin
# 5 frames, 4 alerts
#   PWN-IDS-0003  unauthenticated actuating telecommand: APID 0x02 ...
#   PWN-IDS-0006  replayed telecommand: APID 0x04 seen again at sequence 2 ...
#   PWN-IDS-0002  malformed space packet: packet declares 201 ... but carries 2 ...
#   PWN-IDS-0003  unauthenticated actuating telecommand: APID 0x04 ...
```

## Configure

All options have a flag; the ones you will likely set per-host also read an
environment variable.

| Flag | Env | Default | What it does |
|---|---|---|---|
| `--mode {detect,block}` | — | `detect` | `detect` forwards and alerts; `block` drops the frame that trips a rule |
| `--port N` | — | `8787` | console port |
| `--replay FILE` | — | — | replay a capture instead of reading hardware |
| `--zmq ADDR` | `PWNSAT_IDS_ZMQ` | — | tap the RF downlink from a ZMQ PUB (e.g. `tcp://127.0.0.1:5005`) instead of the boards' USB ports; coexists with C3/pollers that hold the serial ports |
| `--satellite NAME` | — | `FLATSAT` | name to label traffic with when replaying |
| `-v` | — | off | debug logging |

Two more environment variables, read at startup:

| Env | Default | What it does |
|---|---|---|
| `PWNSAT_IDS_PASSPHRASE` | generated + logged | the console login passphrase. If unset, one is generated and printed to the log at startup. |
| `PWNSAT_IDS_SECRET` | generated | HMAC key that signs the session cookie. Set it to keep sessions valid across restarts. |
| `PWNSAT_IDS_SKIP_PORTS` | — | comma- or space-separated serial ports to leave alone (owned by another process, e.g. C3 driving a board). |

```shell
# pin the login passphrase and tap the shared RF downlink
PWNSAT_IDS_PASSPHRASE='choose-your-own' pwnsat-ids --zmq tcp://127.0.0.1:5005
```

## The console

The console is at <http://127.0.0.1:8787>, behind a single-passphrase login.
It shows which boards are being watched, which rules are loaded, the detection
mode, and a live alert feed over a websocket. `/matrix` is the cross-framework
threat-matrix view.

| | |
|---|---|
| ![login](docs/evidence/01-login.png) | the passphrase gate |
| ![alerts](docs/evidence/02-console-alerts.png) | alerts from the demo capture |
| ![matrix](docs/evidence/03-threat-matrix.png) | the threat matrix |

## Scope of this release

Covered: the **serial/USB path** (attacks 00-07) and the **inter-satellite
link** (attacks 18-23), the latter read through the firmware's own event
channels. One or two boards, discovered by USB and told apart by their serial
number.

Not covered yet, and deliberately absent rather than half-built:

* the **RF path** (attacks 04-05) — needs an SDR in the loop,
* the **HTTP reverse proxy** in front of C3 and the Ops Portal, and therefore
  the **web attacks 08-17**.

Which specific attacks fire a rule, and why the rest do not, is in
[`docs/coverage.md`](docs/coverage.md).

## Rules

Eight rules, loaded by default. Each names the attack it detects and carries
its framework references.

| ID | Detects | Attack | Path |
|---|---|---|---|
| `PWN-IDS-0002` | malformed space packet | 02 | serial |
| `PWN-IDS-0003` | unauthenticated actuating telecommand | 03, 07 | serial |
| `PWN-IDS-0006` | replayed telecommand | 06 | serial |
| `PWN-IDS-0018` | possible ISL source spoofing (RSSI anomaly) | 18 | ISL |
| `PWN-IDS-0019` | replayed ISL command | 19 | ISL |
| `PWN-IDS-0020` | command executed over ISL without ground gate | 20 | ISL |
| `PWN-IDS-0021` | ISL relay storm (TTL not enforced) | 21 | ISL |
| `PWN-IDS-0023` | injected ISL reply | 23 | ISL |

The ISL rules read the firmware's IDS event (APID `0x20`) and ISL event (APID
`0x15`) channels, not the raw ISL frame. Attack 22 (beacon recon) is passive
and emits no event, so it is a documented posture finding, not a rule — see
[`docs/coverage.md`](docs/coverage.md).

## Telling the boards apart

Three firmware generations answer differently, and all three work:

| Firmware | USB serial | Result |
|---|---|---|
| v1.0.3 | `fsat` | every board says the same thing: **indistinguishable** |
| v1.0.5 | `fsat-<chip id>` | unique per board |
| FlatSat-ISL | `fsatA` / `fsatB` | unique per role |

With two indistinguishable boards the IDS **says so** instead of guessing.

## Why the framer has a `flush`

The CCSDS header's own length field is what says where a packet ends, so a
packet that lies about its length stalls the framer — and that lie *is* attack
02. Without a flush, the attack blinds the detector to itself: the framer waits
for bytes that are never coming and the rule never sees the frame. When the
stream goes quiet, the framer hands up what is actually there and lets the
rules judge it.

## Detection modes

`detect` (default) forwards everything and alerts. `block` drops the frame that
trips a rule. The default is detect so the attacks can be seen working;
blocking is switched on deliberately, to show the mitigation.

## Framework references

Every alert carries its references with their **provenance**:

* `mapped` — the identifier comes from the published matrix.
* `correlated` — the mapping is our own analysis.

Everything currently ships as `correlated`, and a test stops one becoming
`mapped` without the check against the official matrices.

## Tests

```shell
pytest
```

53 tests, none of which need hardware: rule behaviour (including the quiet
cases, so the false-positive rate is known), framing, the flush, the console
auth, and the framework matrix.

## Attribution

Not derived from SpaceCOP-CE (The Aerospace Corporation). From the
`spacecop-arm-test` experiment only the lessons were reused: `O_NOCTTY` when
opening the boards' ttys, and the idea of a local web console.

## License

GPL-2.0-or-later. See [`LICENSE`](LICENSE).
