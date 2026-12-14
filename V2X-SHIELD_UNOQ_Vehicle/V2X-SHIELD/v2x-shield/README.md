# 🚗 V2X-SHIELD

V2X-SHIELD is an Arduino UNO Q prototype for exploring vehicle telemetry
transport and security. The workspace contains an Arduino CAN sketch and a
Python UDP sender. The current Python sender encrypts sample telemetry with
XChaCha20-Poly1305, signs with Ed25519 and sends it to a configured device 
over UDP.

## Requirements

- Arduino UNO Q with its Arduino App/Router Bridge runtime for the firmware
  portion.
- A CAN transceiver appropriate for the UNO Q and the vehicle/test bus, with
  correct wiring, termination, and bus bitrate.
- Python 3 and PyNaCl for the Python sender.
- A device with wifi reachable from the UNO Q over the same Wi-Fi network for
  UDP reception.
