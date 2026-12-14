# V2X-SHIELD Dashboard

Three-node poster dashboard for the two-vehicle / one-RSU bench. Vehicle cards show live Wi-Fi signals and verification state. CA trust is controlled independently for each registered sender. Encryption keys and an optional attack signing key are held in server memory only; key bytes and decrypted values are excluded from disk logs.

## Run

For full live Wi-Fi observation and bench controls, connect the laptop to the isolated `192.168.99.0/24` bench network, then launch the dashboard and browser together:

```bash
./Dashboard/open_dashboard.sh
```

The user service starts the server at login with `V2X_DASH_WIFI_IFACE=wlx002e2d513d9e`, keeps it running independently of the terminal, and restarts it if the process exits. The page polls live state automatically. Open <http://127.0.0.1:8080> or run `./Dashboard/open_dashboard.sh`. If you use a different adapter, update `V2X_DASH_WIFI_IFACE` in the user service.

Opening `Dashboard/index.html` directly cannot start the Python server because browsers do not allow a page to launch local processes. Manage the background service with `systemctl --user status|restart|stop v2x-dashboard.service`. For manual operation, `V2X_DASH_WIFI_IFACE=wlx002e2d513d9e python3 Dashboard/server.py` also works, but it runs in the foreground. PyNaCl (or the installed `cryptography` Ed25519/XChaCha backend) is required to verify/decrypt messages. The server listens to UDP 5005, binds its web interface to localhost, and transmits only the fixed attack actions when the host has a route sourced from `192.168.99.0/24`. All live sends are fixed to `192.168.99.255:5005`; there are no arbitrary destinations, packet bodies, shell commands, or CAN controls.

The server defaults to the `wlx002e2d513d9e` adapter used on the demo laptop. To use a different adapter, set `V2X_DASH_WIFI_IFACE` to its device name. The UDP receive socket listens on `0.0.0.0:5005` but is kernel-bound to that adapter so subnet broadcasts are received without reading other interfaces. A watchdog automatically rebinds the socket if the interface or receive socket drops.

## Wi-Fi controls

- **Send traffic light RED** broadcasts nine SPAT messages signed with the loaded key, at 350 ms intervals, so both vehicles have time to receive the test signal together. A correct RSU-01 signing key is required for receiver acceptance. The live RSU continues its normal broadcasts, so its next SPAT can restore the current signal after the short test burst.
- **Send vehicle hazard · Vehicle A / B** sends one active HAZARD message claiming UNO-Q-01 / UNO-Q-02. Use the corresponding vehicle's registered private key. The message is accepted only when signed by that sender's registered private key and when the receiving nodes' PoVC and replay checks pass. The RSU and the other vehicle display the resulting accepted hazard according to their normal control logic.
- **Save log** downloads the most recent selected number of messages matching the device filter as a CSV file. The export contains sanitized payload fields, not raw datagrams, private keys, or ciphertext.
- **Decryption keys** are staged after file selection and loaded into memory only when you click **Use Key**. The dashboard retries retained encrypted messages with the selected key and reports whether they decrypt or the key does not match.
- **Attack signing key** accepts a raw 32-byte Ed25519 private seed or a 64-character hexadecimal key. Select the file, then click **Use Key** to load it in memory. The UI shows which registered sender identity the key matches. A missing key produces unsigned tests; a key registered to the wrong sender signs a sender mismatch. Receivers should reject both.
- Attack timestamps are projected from the latest observed message clock for the claimed sender when available. Vehicle and RSU receivers enforce a five-second clock-skew limit; keep the laptop, Raspberry Pi, and UNO-Q clocks synchronized. Only one attack operation can run at a time; RED SPAT packets are spaced 350 ms apart during the short burst.

Use only on the isolated bench. Private key values are never displayed or returned by an API.
