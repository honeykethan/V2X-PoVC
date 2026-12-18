# V2X road safety dashboard

Run `python3 Dashboard/server.py` and open http://127.0.0.1:8080.
The server requires Python 3 and the `cryptography` package. On Debian,
install `python3-cryptography` if it is missing.

The UDP collector defaults to Wi-Fi interface `wlx002e2d513d9e` and port
5005. Set `V2X_DASH_WIFI_IFACE` to the laptop's V2X interface name if it
differs. The collector needs permission to bind to that interface.

## Signature verification

The dashboard pins Ed25519 public keys in `Dashboard/keys/trusted_senders.json`.
Set `V2X_DASH_KEYS_FILE` to use another public-key registry. No private keys
are needed by the dashboard. The server checks the canonical signed message,
sender key, signature, timestamp (within 5 seconds), and increasing timestamps
per sender. Only verified RSU-01 ZONE_STATUS messages update the traffic light.
Rejected messages remain visible in the console with their reason. Device clocks
must be synchronized for the freshness check. Encrypted payloads remain hidden.

The repository's Pi `keys/signing.key` currently matches UNO-Q-01, while
`Dashboard/Private Keys/RSU/signing,key` matches the pinned RSU-01 public
key. Check the deployed Pi's key pairing before relying on RSU verification.
Do not copy private keys into the dashboard public-key registry.

Restart the user service after updating the collector:

```bash
systemctl --user restart v2x-dashboard.service
```

## Camera

On the Pi, start the existing detection and streaming service:

```bash
sudo systemctl enable --now v2x-pedestrian.service
sudo systemctl status v2x-pedestrian.service
```

On the laptop, install the camera tunnel once. The tunnel uses SSH key
authentication, so authorize your existing laptop public key on the Pi first.

```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub honeykethan@192.168.50.2
ssh -o BatchMode=yes honeykethan@192.168.50.2 true
bash Dashboard/install_camera_tunnel.sh
```

The dashboard service starts the tunnel at login and retries dropped connections.
Open `Dashboard/open_dashboard.sh` or http://127.0.0.1:8080. Opening
`index.html` also works once the services are running. Browser files cannot
start system services themselves.

To run a temporary tunnel manually instead, stop the tunnel service first:

```bash
systemctl --user stop v2x-camera-tunnel.service
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18082:127.0.0.1:8080 honeykethan@192.168.50.2
```

The camera panel uses port 18082 by default. The camera viewer must support
`/snapshot.jpg` and `/calibrate`.
