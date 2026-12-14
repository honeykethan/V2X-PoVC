# V2X-SHIELD — Engineering handover for Codex

**Snapshot:** 12 December 2026 | **Owner:** Honey Kethan | **Purpose:** hackathon dashboard, controlled security demonstrations and continued engineering.

## 1. Mission and instructions to Codex

V2X-SHIELD: Proof of Vehicle Coherence and Federated Trust for Secure V2X Communication. Tagline: **Beyond Authentication. Towards Trust.** The prototype combines in-vehicle message authentication, selective confidentiality, cross-ECU plausibility checks and authenticated vehicle-to-vehicle (V2V) and vehicle-to-infrastructure (V2I) communication. Demonstrate an intersection where two vehicles exchange hazard warnings and a roadside unit (RSU) grants simulated traffic priority only to eligible trusted vehicles.

Build a compelling live dashboard over the existing working bench, not a replacement vehicle controller. Preserve firmware, network, security decisions and startup behavior. Start by inspecting the actual repository and deployed versions; this handover is not a substitute for source code. Use simulation only when explicitly labeled. Do not claim standards compliance, production safety, federated PKI or attacks actually detected unless evidence supports them. All attack demonstrations must be confined to the owned isolated bench or offline fixtures; no public networks or real traffic infrastructure. Do not expose keys, credentials or arbitrary packet/command execution through the dashboard.

## 2. Architecture and inventory

```mermaid
flowchart LR
  V1[Virtual VCU 1 / UNO R3] <-->|CAN 500 kbps| M1[UNO Q 1 STM32]
  M1 <-->|Arduino Bridge RPC| A1[ArduQ Linux / App Lab]
  V2[Virtual VCU 2 / UNO R3] <-->|CAN 500 kbps| M2[UNO Q 2 STM32]
  M2 <-->|Arduino Bridge RPC| A2[HoneyQ Linux / App Lab]
  A1 <-->|UDP host bridge| D1[Vehicle daemon 1]
  A2 <-->|UDP host bridge| D2[Vehicle daemon 2]
  D1 <-->|Signed UDP broadcast| R[Pi 3B RSU / open AP]
  D2 <-->|Signed UDP broadcast| R
  R --> T[Traffic light LEDs]
  A1 -. proposed local events .-> UI[Dashboard collector and browser]
  A2 -. proposed local events .-> UI
  R -. proposed local events .-> UI
```

| Node | Hardware / identity | Network |
|---|---|---|
| Vehicle 1 | Arduino UNO R3 + MCP2515, Arduino UNO Q `ArduQ`, sender `UNO-Q-01` | 192.168.99.21 |
| Vehicle 2 | Arduino UNO R3 + MCP2515, Arduino UNO Q `HoneyQ`, sender `UNO-Q-02` | 192.168.99.22 |
| RSU | Raspberry Pi 3B, hostname `raspberrypi`, sender `RSU-01` | 192.168.99.10 |
| Development laptop | Pop!_OS Linux; dashboard host proposed | choose unused static IP, e.g. .50, verify first |

UNO Q has Linux application processor and STM32 MCU. STM32 owns CAN and matrix hardware; Python application owns security and policy. UNO R3 simulates multiple ECUs, not actual independent physical ECUs. Each vehicle has its own CAN bus. RSU runs open Wi-Fi AP `V2X-ADHOC` on channel 6, subnet /24; broadcast 192.168.99.255. This is AP-based UDP, not IEEE 802.11p, C-V2X or IBSS. Earlier IBSS experiments were abandoned. Pi Ethernet management: 192.168.50.2, laptop .1. Q login user `arduino`; Pi `honeykethan`.

## 3. Hardware controls and wiring

| Control | Function | Normal |
|---|---|---|
| R3 D2 | Ground to suppress ECU IDs 200/300 (PoVC missing ECU demo) | open |
| R3 D3 | Ground to assert local hazard; ~40 ms debounce | open |
| R3 D4 | External warning LED; remote/local hazard blink, steady red indication otherwise | output |
| R3 D5 | Latest reported SecOC-disable switch; ground strips protection from outgoing frames | open |
| R3 D10 | MCP2515 SPI CS; hardware SPI D11–D13 | output |
| UNO Q D2 | Ground to disable outgoing wireless SHIELD protection; matrix indicates health | open |
| Pi BCM16/20/21 | Green/amber/red LEDs respectively | controller driven |

**Version caveat:** inspected older `Virtual_VCU(2).ino` uses D7 for tamper, not D5; latest D5 change was reported in conversation but exact deployed source is not in this handover. Verify live sketch before wiring. Likewise older generated UNO Q sketch used S2; actual deployed sketch reported D2. Do not blindly copy historical files. Use appropriate CAN transceivers, common reference and termination (120 ohm at each physical end), verify logic levels and wiring against board pinout. No actual vehicle actuators or road signals are controlled.

## 4. CAN and SecOC-inspired protocol

Standard 11-bit CAN, 500 kbps, DLC 8. MCP2515 configured for 8 MHz oscillator in historical sketch; verify actual module. IDs below are **decimal**, not hex. RPC format `ID,EXT,DLC,HEXDATA` (decimal ID, EXT=0, DLC=8, uppercase hex). Empty receive returns `NONE`.

| Decimal / hex | Direction relative to gateway | Period | Bytes 0–3 before encryption | Protection |
|---|---|---|---|---|
| 100 / 0x064 | RX | 100 ms | RPM uint16 BE, motor temperature x10 uint16 BE | AES + MAC |
| 200 / 0x0C8 | RX | 200 ms | SOC x100 uint16 BE, battery temperature x10 uint16 BE | MAC |
| 300 / 0x12C | RX | 100 ms | brake byte, reserved byte, speed km/h x100 uint16 BE | MAC |
| 400 / 0x190 | RX | 500 ms | brake fault, temp fault, sec_mode, reserved | MAC |
| 500 / 0x1F4 | RX | 100 ms | hazard boolean, 3 zero bytes | MAC |
| 600 / 0x258 | TX | 500 ms | remote hazard boolean, 3 zero bytes | MAC |
| 700 / 0x2BC | TX | 500 ms | red signal boolean, 3 zero bytes | MAC |

Byte 4 is an 8-bit freshness value (FV), bytes 5–7 are the first three bytes of HMAC-SHA256 over two-byte big-endian CAN ID + transmitted four-byte payload + FV. Per-ID counters modulo 256. ID100 uses AES-128 keystream XOR for four bytes, IV = ID BE + FV + 13 zero bytes; authenticate ciphertext before decrypting. Demo symmetric keys are embedded in firmware and Python; deliberately omitted here. Use existing keys only for owned bench; rotate before broader deployment. This is a custom SecOC-inspired format, not a compliant AUTOSAR SecOC implementation.

Receiver checks ID/format/DLC, detects stripped protection, checks modular freshness (historical Python window 1–50), compares MAC, validates hazard payload, updates authenticated state only on acceptance. First FV is accepted after receiver startup. R3 command receiver historically uses forward window 1–127. Inspect current code for exact ordering and conditions. Do not call a MAC a digital signature in dashboard labels. Common status strings: `NO_DATA`, `VERIFIED_PLAINTEXT`, `VERIFIED_AND_DECRYPTED`, `REPLAY_DETECTED (fv=...)`, `MAC_MISMATCH (SPOOFED)`; inspect source for stripped protection status. Rejection does not by itself prove malicious intent.

STM32 Bridge methods: `get_can_frame`, `send_can_frame`, `get_can_status`, `get_can_config`, `set_can_bitrate`, `matrix_frame`, `get_shield_enabled`. Historical queue size 16 (15 usable), tracks dropped frames; poll max 32 per Python loop. CAN RX/TX activity LEDs and 104-pixel matrix. Do not add a second consumer of `get_can_frame`: it drains the queue. Instrument existing consumer instead.

## 5. Proof of Vehicle Coherence (PoVC)

Required ECU IDs 100, 200, 300, 400 must each be authenticated and fresh within 1.2 s using monotonic time. Check `abs(rpm - speed_kmh * 81.5) <= 600`. ID500 is a separate hazard input and must be fresh within 0.5 s for hazard publication. The simulated relationship is not a general vehicle dynamics model. Report missing/unverified IDs and physics mismatch separately. PoVC is a local heuristic, not cryptographic proof of physical truth. A trusted compromised gateway can lie; remote signed `povc_valid` is an assertion.

Matrix animation indicates local SHIELD health; latest reported gate also requires CAN security eligibility. Normal public BSM includes speed, brake and PoVC; invalid PoVC prevents eligible hazard priority. Latest reported D5 behavior suppresses **all** outgoing wireless publication and turns off matrix until fresh authenticated frames from all five IDs restore eligibility. Missing ECU alone in an established session can still yield signed negative PoVC. This latest gate is not present in inspected older `main(20261212-130427).py`; verify live code and test before relying on it. Older code sends signed false status and encrypted diagnostics even when PoVC fails. D2 wireless bypass intentionally emits unsigned outgoing packets in demo mode, while receiver continues to require signatures. Distinguish suppression, unsigned transmission, rejection and timeout on UI.

## 6. Wireless security and messages

Host daemon binds wlan0, UDP air port 5005. App sends to host gateway 172.18.0.1:5006; daemon forwards inbound packets to container 172.18.0.2:5007 (verify Docker IP after recreation). Pi local bridge uses loopback 5006/5007. Daemon forwards raw datagrams; security decisions are made by application, not daemon. Own sender filtering may use station_id or sender_id. Pi daemon station ID historically `RSU-PI-01`, application `RSU-01`; do not conflate them.

Version 1 message fields: `version`, `sender_id`, `message_type`, `seq`, `timestamp` (Unix UTC seconds), `payload`. Verify exact envelope with deployed `message_protocol.py`; signature is Ed25519 over canonical compact sorted JSON, hex encoded 64-byte signature. Strict schema, duplicate JSON key rejection, finite numbers, bounded lengths and sequence range. Historical canonical message limit 3500 bytes, signed receiver 4096, transport 8192; verify exact current limits. Signed receiver checks trusted registry, signature, absolute timestamp age <=5 s and per-sender replay state (timestamp/sequence ordering). No persistent replay state across receiver restart. Public packets intentionally remain readable.

| Message | Sender | Payload / policy | Confidentiality |
|---|---|---|---|
| BSM | vehicle | speed_kmh, brake, povc_valid | signed plaintext |
| HAZARD | vehicle | active boolean, povc_valid; ~100 ms or change | signed plaintext |
| SECURITY_STATUS | vehicle | povc_valid, status; ~500 ms | signed plaintext in latest policy |
| TELEMETRY | vehicle | RPM, temperatures, SOC, speed/brake; ~500 ms when valid | XChaCha20-Poly1305 + signature |
| DIAGNOSTICS | vehicle | ECU status/freshness, faults, PoVC | XChaCha20-Poly1305 + signature |
| SPAT | RSU | signal RED/YELLOW/GREEN, hazard_override, phase_remaining_s, povc_valid='NA' | signed plaintext |

Private payload encryption uses PyNaCl Aead, random 24-byte nonce, authenticated header as AAD in newer protocol; exact algorithm fields and hex encoding must be read from deployed file. Sign encrypted envelope, verify before decrypting. Separate unique signing and encryption keys per vehicle. Private telemetry is not used for remote CAN commands; dashboard must not assume it can decrypt without explicit authorization/key provisioning. Prefer local decoded events from each node instead of exporting keys. Vehicle allowlist UNO-Q-01/02 and exact boolean PoVC true for safety messages; RSU role requires `NA`. Signed negative PoVC revokes peer eligibility. Unknown senders rejected. Public signature authenticates sender and content, not confidentiality or physical truth.

Trust is a static registry of sender ID to 32-byte Ed25519 public key (hex). Keys live in `python/keys` on Q and `~/V2X/keys` on Pi; private seed/encryption files raw 32 bytes, mode 600, directory 700. Never copy private keys into dashboard repo. Restart services after registry changes. Future work: certificate authority, role binding, enrollment, revocation, rotation, federated trust across authorities; not implemented. Do not market current allowlist as federated PKI.

## 7. Intersection logic and warnings

RSU nominal cycle red 6 s, amber 2 s, green 4 s, amber 2 s. Signed hazard from eligible vehicle triggers priority via amber transition, then green. Per-peer hazard expiry historically 8 s; explicit clear removes peer. Multiple hazards must keep priority until last eligible peer clears/expires. SPAT ~500 ms and on changes. Latest reported transition fixes avoid unnecessary red flash and preserve proper amber transition; verify deployed `infra_tl.py`. Vehicle peer and traffic TTL 1.5 s, CAN commands 600/700 ~500 ms. R3 warning LED blinks for hazard, otherwise steady for red. Expired SPAT must display UNKNOWN in dashboard, not green; current bench CAN boolean cannot encode unknown. RPC success means CAN send accepted by Bridge, not proof of receiver actuation. Bench flags `bench=True`, `local_test=False` in inspected main; local_test synthetic cycles must never be presented as live.

## 8. Deployment and operations

Both Qs: Debian 13.5, kernel 7.0.0-g122c2c22d838 aarch64; Arduino CLI 1.5.1, App CLI 0.14.1, App Lab 0.12.0, router 0.11.0, UNO Q config 0.2.1, Zephyr core **0.90.0**. Python base and models-downloader Docker tags **0.13.2**. Keep these versions for hackathon. Zephyr 1.1.0 was associated with Bridge timeout on HoneyQ; root cause not isolated. Pi observed kernel 6.18.50+rpt-rpi-v8.

Q app layout `~/ArduinoApps/v2x-shield/`:

- `app.yaml`, `sketch/sketch.ino`, `sketch/sketch.yaml` (default profile arduino:zephyr)
- `python/main.py`, `CANsec.py`, `config.py`, `message_protocol.py`, `signature.py`, `encryption.py`, `LEDmatrix.py`, `wifi_broadcast.py`, `requirements.txt`, `keys/`
- `.cache/sketch/` build objects and core.a; `.cache/app-compose.yaml`; do not delete casually.

Dependencies: `PyNaCl==1.6.2`, `sdbus-networkmanager`; App Lab installs requirements in its container environment. Pi host uses python3-nacl and gpiozero. Host `/opt/v2x/v2x_daemon.py`, `/etc/systemd/system/v2x.service`, NetworkManager `v2x-sta` profile, `/etc/systemd/timesyncd.conf.d/v2x.conf`. Q service environment: `V2X_STATION_ID` unique, `V2X_IFACE=wlan0`, `V2X_BRIDGE_RX_HOST=172.18.0.2`, `PYTHONUNBUFFERED=1`; sleep 3 then nmcli up v2x-sta; restart always 3 s. Pi `~/V2X/infra_tl.py`, `v2x-traffic.service`, `v2x-wifi-tune.service`, `v2x.service`, `v2x-ap` profile. App Lab Run on Startup enabled. Q container `v2x-shield-main-1`. No duplicate startup service.

Config defaults: device ID (override Q2), broadcast .255, UDP5005, bridge host 172.18.0.1, TX5006 RX5007, interval .5 s, max age5 s, max packet8192. Environment names: `V2X_DEVICE_ID`, `V2X_BROADCAST_ADDRESS`, `V2X_UDP_PORT`, `V2X_BRIDGE_HOST`, `V2X_BRIDGE_TX_PORT`, `V2X_BRIDGE_RX_PORT`, `V2X_TX_INTERVAL`, `V2X_MAX_MESSAGE_AGE`, `V2X_SIGNING_KEY`, `V2X_ENCRYPTION_KEY`, `V2X_TRUSTED_KEYS`, `V2X_SIMULATION_MODE`, `V2X_TEST_MODE`, `V2X_RECEIVE_TIMEOUT`, `V2X_MAX_PACKET_SIZE`.

Read-only diagnostics:

```bash
systemctl is-active arduino-app-cli.service v2x.service arduino-router.service
sudo docker ps
sudo docker logs --tail 50 v2x-shield-main-1
sudo docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}' v2x-shield-main-1
sudo journalctl -b -u arduino-app-cli.service -o short-monotonic --no-pager
sudo journalctl -u v2x.service -n 50 --no-pager
nmcli connection show --active
date -u
timedatectl timesync-status
```

Pi: `chronyc tracking`, `chronyc sources -v`, `sudo journalctl -u v2x-traffic.service -n 50 --no-pager`. Registry updates require app/traffic restart. Avoid rebooting Pi while debugging Q clock. Use Ethernet/local terminal before changing Wi-Fi. Do not expose management SSH to untrusted networks.

## 9. Time synchronization and startup incident (resolved for warm reboot)

Pi chrony serves `allow 192.168.99.0/24`, `local stratum 10`, external Debian pool when online. Q timesyncd override clears default NTP/fallback, sets `NTP=192.168.99.10`, poll min16 max64 s. Pi lacks RTC. Offline local stratum10 is not evidence of correct UTC. Previously Pi was 7h57m49s behind public time, Q2 had 7653 future-dated files after online update then offline clock rollback. Full firmware compilation ~111 s each boot, app startup ~135 s. Corrected Pi via hotspot/external NTP, returned to AP, restarted Q timesyncd. Future files fell to zero. First reboot rebuilt all 33 objects; second reused 32/33 (only tls-syms.S.o rebuilt), compilation 4.58 s, app started at kernel monotonic 28.04 s. Q1 ~29 s. Strong evidence clock/cache issue; exact internal invalidation trigger not traced. Debug override removed, original `ExecStart=/usr/bin/arduino-app-cli daemon --port 8800 --log-level error` restored (systemd directive, not shell command). Do not optimize further until functional validation.

Clock checks: `find ~/.arduino15 ~/ArduinoApps/v2x-shield ~/.cache/arduino -type f -newermt now 2>/dev/null | wc -l`. If future files recur, correct time source first; never recursively touch source files or delete caches as first response. Pi external source selection was observed but tracking still showed local stratum10; verify external tracking when online. Latest Q2 boot offset +16 s initially, so dashboard should show sync quality and age; do not confuse last measured offset with current error. DS3231 battery-backed RTC proposed, not installed/validated. Full cold power-cycle test pending. Time jumps can break timestamp replay and log ordering; use monotonic durations, UTC for cross-node display, flag unsynchronized clocks.

## 10. Current verification and outstanding issues

Observed Q2 Docker running base0.13.2, signed Q1 BSM/hazard and RSU SPAT received, CAN IDs100/200/300/500 verified, ID100 decrypted, CAN600/700 RPC true. ID400 initially replay-rejected around FV255/0; later 60 s logs showed valid FV179 through255 then1 through17, zero replay detections across all IDs. Normal rollover works; independent restart recovery not established. Do not widen freshness window or reset state blindly. Legacy unsigned heartbeat removed from Q2 worker registration; Q1/Pi likely still emit them, observed `Missing or invalid signature`. Next inspect `grep -n -A 15 -B 5 'specs =' /opt/v2x/v2x_daemon.py` on Q1/Pi; back up, remove only heartbeat registration, syntax check, restart, verify signed traffic. Exact worker signatures vary by version. Pi hazard priority previously restored by restarting traffic service after registry update (stale in-memory registry suspected). Current local Q2 PoVC and outgoing signed traffic need explicit verification, not inferred from RX logs.

Security limitations: 8-bit FV wraps quickly (25.6 s for 100 ms frames), 24-bit MAC is short, AES keystream repeats at wrap/reset, shared CAN keys, volatile replay state, no authenticated session resync, possible replay across cycles, no production-grade key storage, no independent ECU attestation, no persistent wireless replay state, open AP susceptible to availability attacks, no command timeout/unknown state in historical R3 receiver. Independent restarts can desynchronize both directions. No claim of resistance to all replay or compromised trusted nodes. Do not silently fix these in dashboard phase; document and plan protocol redesign separately.

## 11. Dashboard product brief (proposed, not implemented)

Build an offline-first browser dashboard hosted on laptop. Recommended stack: Python FastAPI collector, WebSocket or SSE read-only stream, React/TypeScript/Vite frontend, SQLite or bounded JSONL event store. Stack is a recommendation, not an existing dependency. No cloud or CDN at demo time. Use a responsive dark engineering console with a central animated intersection, two vehicle cards, RSU light state, CAN security inspector, wireless trust inspector and chronological security event timeline. Make it understandable to judges in 10 seconds; show technical details on expansion. No fabricated counters, latency, GPS, vehicle movement or attack detection. Animation represents simulated vehicle state, not measured position. Use actual speed for display only.

### Data acquisition

Phase 1: read-only collectors using existing Docker logs and Pi journal over preconfigured SSH, plus optional passive UDP observation on isolated AP. Do not open a second socket that steals packets from existing daemon or drain Bridge CAN queue. UDP observation alone cannot establish local CAN authentication, actual receiver verdict or actuation. Parse logs cautiously (Python repr via `ast.literal_eval`, never eval), handle partial lines and restarts, distinguish logs from raw frames. Historical logs are rate-limited and cannot provide exact frame counts. Dashboard may show observed log counts with explicit labels. Use a bounded queue, reconnect/backoff, stale indicators, no passwords embedded.

Phase 2: add a small nonblocking structured event emitter at existing decision points in `main.py`, `CANsec.py`, daemon and RSU. Prefer local JSONL/stdout and an agent forwarding to laptop over management channel; no changes to CAN or air protocol. Event sink failure must never block security loop. Redact secrets, private payloads by default, and cap event rates. Treat all telemetry as untrusted input; validate schemas and escape UI content. Bind collector to localhost by default; if remote node ingestion is required, use a dedicated authenticated management endpoint and restrict interfaces/firewall. Never expose dashboard on open AP without access control. Do not reuse vehicle signing keys for dashboard access.

Proposed event schema (example, not an observed packet):

```json
{
  "schema_version": 1,
  "event_id": "unique-event-id",
  "node_id": "UNO-Q-02",
  "boot_id": "per-process-session-id",
  "event_seq": 42,
  "timestamp_utc": 1797095925.115,
  "monotonic_s": 25.4,
  "source": "live",
  "layer": "can",
  "event_type": "frame_verdict",
  "direction": "rx",
  "verdict": "accepted",
  "reason": "VERIFIED_PLAINTEXT",
  "correlation_id": null,
  "data": {"can_id": 400, "fv": 17, "mac_valid": true, "fresh": true}
}
```

Use nullable unknowns, not false defaults. Event types: node_health, clock_status, can_frame_verdict, can_command_tx, povc_transition, shield_switch, wireless_tx, wireless_rx_verdict, peer_expired, traffic_phase, priority_decision, scenario_marker. For wireless correlation use sender/seq/timestamp or digest of signed packet; for CAN use node/id/FV plus local event sequence (FV alone not unique). Record collector receive time separately. Do not derive one-way latency unless clock uncertainty is measured; use local monotonic decision durations. Keep live/replay/simulation modes clearly separated; replay is dashboard playback, not network injection.

### UI layout

- Header: V2X-SHIELD branding, LIVE / SIMULATION / REPLAY, node connectivity, UTC sync health, demo timer, scenario selector.
- Vehicle cards: speed, RPM, SOC, motor/battery temperatures, brake, local hazard, remote hazard, red warning, SHIELD state, PoVC state, last update. Show per-ID authentication/freshness/decryption badges and physics residual vs 600 threshold. Unknown or stale data visibly distinct.
- Intersection: RSU red/amber/green, phase countdown if observed, active hazard sources, priority reason, signed V2V/V2I paths. Draw rejected messages stopping at receiver; only animate actual observed verdict or clearly labeled fixture.
- Security inspector: CAN raw ciphertext vs locally decoded values (authorized), FV, MAC result; wireless sender, message type, signature verdict, age, trust/role, encryption status, PoVC assertion. Never display keys or claim private payload decoded if not available.
- Timeline: filter by node/layer/reason/scenario, accepted/rejected/unknown, correlation across sender/receiver/RSU/command, export redacted JSONL. Metrics distinguish observed events from total packets; show missing data and event loss.
- Scenario panel: guided manual hardware steps and expected/observed outcomes. Default read-only; do not add arbitrary shell, CAN or UDP injection controls. Optional simulation fixture runner is isolated from live transport and clearly labeled. Require explicit confirmation before any later live bench-only control implementation.

## 12. Hackathon scenario matrix

| Scenario | Controlled trigger | Expected evidence / judge takeaway | Status |
|---|---|---|---|
| Normal | All switches open, both VCUs powered | 4 required ECUs fresh, ID100 decrypted, signed BSM, normal SPAT | Components observed; full baseline retest |
| V2V hazard | Ground R3 D3 on vehicle 1 then vehicle 2 | Signed hazard accepted by peer, CAN600 RPC, physical LED blink | Test both directions |
| V2I priority | Same hazard during red | RSU accepts eligible sender, amber then green, signed SPAT, CAN700 warning changes | Previously observed; retest |
| Missing ECU | Ground R3 D2 | IDs200/300 stale, PoVC false, matrix off, priority not granted or revoked | Verify current gate |
| SecOC disabled | Ground latest R3 D5 after verifying pin | MAC/stripped-protection rejection, local health false, outgoing wireless suppressed in latest gate | Reported implementation; verify |
| Wireless SHIELD disabled | Ground UNO Q D2 | Unsigned outgoing demo messages rejected by peer/RSU; no priority from invalid sender | Verify |
| Modified CAN payload | Offline fixture with deliberately invalid MAC and fresh FV | MAC rejection, no trusted state update; distinguish from replay rejection | Proposed fixture |
| CAN replay | Offline fixture repeats recently accepted frame | Freshness rejection; demonstrate limited window only, not all replay resistance | Proposed fixture |
| Physical inconsistency | Offline fixture with valid test authentication but incompatible RPM/speed | MAC passes, PoVC fails; demonstrates why authentication alone insufficient | Proposed fixture |
| Unknown wireless identity | Offline fixture signed by ephemeral unregistered test identity | Registry rejection | Proposed fixture |
| Wireless tamper | Offline fixture changes signed payload without re-signing | Signature rejection | Proposed fixture |
| Wireless replay / stale | Offline fixture duplicate or expired signed message | Replay or age rejection; test separately | Proposed fixture |
| Confidentiality | Compare public signed BSM with encrypted telemetry envelope | Public readable, private opaque without key; authorized local decode | Verify current envelope |
| Multi-vehicle hazard | Both D3 active, release one then other | Priority persists until last clears, proper amber transitions | Pending |
| Node loss / restart | Controlled power cycle on bench | Stale/unknown, no false green, recovery measured; expose limitations | Pending |

For fixtures use synthetic keys and isolated test instances of real verification code, never live credentials. No network transmission required. Do not call a fixture a live attack. For live scenarios use physical switches already provided. Capture actual receiver verdict, not just sender log. A successful test needs both security outcome and downstream effect (or absence of effect). A failed test should remain visible, not be hidden by dashboard.

## 13. Suggested implementation milestones and acceptance criteria

1. Inventory repository, compare deployed files via hashes, create git baseline excluding `keys/`, credentials, `.cache/`, logs and private exports. Record per-node version and pin mapping. Do not commit private material.
2. Implement typed event model, synthetic fixtures and offline dashboard. Unit-test parsing, stale state, malformed events, bounded queues and replay visualization. Build production frontend locally.
3. Add read-only live collectors; verify actual node IDs, timestamp offsets, Docker names and RSU logs. Show disconnected/unknown honestly. No security code changes in this milestone.
4. Add structured event hooks only where logs insufficient, one node at a time, with rollback and measured loop overhead. Avoid synchronous network calls in control loop. Preserve message bytes, rates, key handling and security policy. Test with collector down.
5. Run scenario matrix; save redacted evidence with timestamps, expected vs observed, pass/fail/not run. Verify normal startup remains ~30 s and no new Bridge failures. Measure actual readiness separately from App CLI start log.
6. Rehearse offline with all hardware; cold-start test, verify time source, independent restart behavior, multi-hazard and clear transitions. Keep a labeled offline recording as backup. Do not upgrade packages during rehearsal.

Definition of done: dashboard runs offline; all three nodes distinguishable; real data provenance shown; per-ID CAN and PoVC states visible; signature/role/age decisions and RSU priority correlated; stale data not presented as safe; demo fixtures reproducible and isolated; no keys exposed; existing hardware behavior unchanged; tests and rollback documented. Suggested repo structure: `dashboard/frontend`, `dashboard/backend`, `dashboard/collectors`, `dashboard/fixtures`, `dashboard/tests`, `docs`, `Handover.md`. Suggested first Codex instruction: “Read Handover.md and inspect the repository. Report discrepancies before editing. Implement the offline dashboard and read-only event collector first. Preserve all existing firmware and security logic. Use clearly labeled synthetic fixtures until live evidence is available.”

## 14. Source inventory and uncertainty

This handover combines conversation deployment logs and inspected historical attachments, including `main(20261212-130427).py`, `CANsec(5).py`, `config(4).py`, `message_protocol(20261212-113857).py`, `infra_tl(20261212-123315).py`, `Virtual_VCU(2).ino`, `v2x_daemon.py`, `app.yaml`, `requirements(7).txt` and the reported latest board logs. These are not guaranteed to be the current deployed files. In particular the inspected main predates the reported D5 transmit latch, older protocol snapshot predates some encryption changes, and older R3 pin mapping differs. The actual live repository was not accessed; no code was deployed or runtime-tested while preparing this handover. Obtain current files from both Qs and Pi before modifying anything. Do not copy historical files over working deployments. Public-key fingerprints can be read from live registries; private keys, hotspot passwords and hardcoded demo secrets intentionally omitted. Dashboard design, event schema and milestones are proposed engineering choices, not user-approved implementation decisions.
