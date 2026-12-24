# Detection coverage

What PWNSAT-IDS detects, attack by attack, and — just as important — what it
does **not** detect and why. The attack numbers (`00`–`23`) are the FlatSat
attack scripts; see the [FlatSat repo](https://github.com/Pwnsat/FlatSat).

The IDS taps two things only:

- the **serial/USB link** between a board and PWNSAT-C3 (raw CCSDS space
  packets, both directions), and
- the firmware's own **event channels** on the downlink — the IDS event
  (APID `0x20`, one per command frame, stating origin radio/USB/ISL) and the
  ISL event (APID `0x15`, one per non-beacon ISL frame).

It never sits on the raw RF/ISL air interface, and it does not proxy HTTP.
That boundary is what decides which attacks are observable.

## Rules (8)

| ID | Attack | Path | Severity | Fires on |
|---|---|---|---|---|
| `PWN-IDS-0002` | 02 | serial | high | a packet whose declared CCSDS length disagrees with the bytes present |
| `PWN-IDS-0003` | 03, 07 | serial | high | an actuating telecommand (`RESETC`/`SET_THRUSTER`/`SEND_FW`) with no secondary header |
| `PWN-IDS-0006` | 06 | serial | medium | the same `(APID, sequence count)` seen twice on the uplink |
| `PWN-IDS-0018` | 18 | ISL | medium | an ISL frame whose `src` has a baseline but whose RSSI is >20 dB off it |
| `PWN-IDS-0019` | 19 | ISL | high | the same ISL-origin `(APID, sequence)` seen twice |
| `PWN-IDS-0020` | 20 | ISL | high | a sensitive command executed with origin ISL (`0x20` event, EXECUTED) |
| `PWN-IDS-0021` | 21 | ISL | medium | more than 4 RELAY events (`0x15`) for one counter — a TTL loop |
| `PWN-IDS-0023` | 23 | ISL | high | a reply-flagged ISL frame from a node this board never commanded |

`PWN-IDS-0003` covers two attacks: `RESETC` (attack 07) and the other
actuating APIDs (attack 03) look identical on the wire — no authentication
counter — so one rule fires for both and labels the alert with the matching
attack number.

## Attack-by-attack

| Attack | Detected? | By | Why / why not |
|---|---|---|---|
| 00 recon / APID enum | no | — | passive enumeration; the attacker transmits nothing a rule can distinguish from normal queries |
| 01 eavesdropping | no | — | passive; decrypting the downlink produces no traffic |
| 02 fuzzing / crash | **yes** | `PWN-IDS-0002` | the malformed packet is on the wire the IDS taps |
| 03 command injection | **yes** | `PWN-IDS-0003` | unauthenticated `SET_THRUSTER` on the uplink |
| 04 GPS spoofing | no | — | rides the RF/GPS path, not the serial link; the RF tap is not built this release |
| 05 GS auth spoofing | no | — | the forged handshake travels the RF uplink, not the serial link |
| 06 replay | **yes** | `PWN-IDS-0006` | the repeated sequence count is visible on the uplink |
| 07 resetc | **yes** | `PWN-IDS-0003` | unauthenticated `RESETC` on the uplink |
| 08–17 (web) | no | — | target the PWNSAT-C3 web portal; the IDS HTTP reverse proxy is designed but not built |
| 18 src spoofing | **yes** | `PWN-IDS-0018` | correlation on an RSSI anomaly — medium confidence, not proof |
| 19 ISL replay | **yes** | `PWN-IDS-0019` | the `0x20` event states origin and the repeated sequence |
| 20 ISL command bypass | **yes** | `PWN-IDS-0020` | the `0x20` event states the command ran with origin ISL |
| 21 ISL TTL loop | **yes** | `PWN-IDS-0021` | a rate/shape signal on the `0x15` RELAY stream |
| 22 beacon recon | no | — | passive **and** the firmware emits no event for a beacon (`isl.cpp` returns before the RX event), so the IDS never sees one |
| 23 reply injection | **yes** | `PWN-IDS-0023` | detectable since the `0x15` event grew a flags byte (firmware v2.0.1); a reply-flagged frame from an uncommanded node is unsolicited |

**Covered: 9 of the 24 attacks** (02, 03, 06, 07 on the serial path; 18, 19,
20, 21, 23 on the ISL path). The 15 that are not covered are passive (00, 01,
22), on the RF/GPS path (04, 05), or on the web path (08–17) — each absent by
design, not by oversight.

## Confidence

The ISL rules split into two kinds:

- **Precise** — `PWN-IDS-0019`, `PWN-IDS-0020`. The `0x20` event states the
  fact (origin, whether the command ran, the sequence). Little room to argue.
- **Correlation** — `PWN-IDS-0018`, `PWN-IDS-0021`, `PWN-IDS-0023`. The link
  does not authenticate `src`, so these rest on an RSSI baseline, a relay
  rate, or an unsolicited-reply heuristic. Each `Alert` carries its evidence
  and declares medium confidence; an attacker who matches the expected power
  or solicits a reply window can defeat them.

## Framework references

Every alert carries references to **SPARTA**, **MITRE ATT&CK for ICS**, and
**ESA Space Shield**, each tagged with its provenance:

- `mapped` — the identifier comes from the published matrix.
- `correlated` — the mapping is our own analysis.

Everything currently ships as `correlated`; a test enforces that nothing
silently becomes `mapped` before it has been checked against the official
matrices. The live cross-framework view is the console's **threat matrix**
(`/matrix`); see [`evidence/03-threat-matrix.png`](evidence/03-threat-matrix.png).

## Evidence

Captured from a `--replay captures/demo.bin` run (no hardware), console at
`127.0.0.1:8787`:

| | |
|---|---|
| [`evidence/01-login.png`](evidence/01-login.png) | the passphrase gate |
| [`evidence/02-console-alerts.png`](evidence/02-console-alerts.png) | four alerts from the demo capture (attacks 02, 03, 06, 07) |
| [`evidence/03-threat-matrix.png`](evidence/03-threat-matrix.png) | all 8 rules mapped across the three frameworks |
