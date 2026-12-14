# V2X Open-AP Sidelink Setup & Operations Guide (Raspberry Pi RSU)

This document details the architecture, system configuration files, deployment steps, and operational commands for running a **Raspberry Pi (3B / 4 / 5)** as a connectionless **Road-Side Unit (RSU)** broadcasting and receiving **Vehicle-to-Everything (V2X)** Basic Safety Messages (BSMs) over **2.4 GHz Open AP Wi-Fi (`V2X-ADHOC`)** and **UDP Subnet Broadcast (`192.168.99.255`)**.

---

## 1. System Architecture Overview

Standard Wi-Fi connections rely on WPA2/WPA3 handshakes and DHCP leases, which introduce connection delays incompatible with V2X safety messaging. At the same time, certain embedded Wi-Fi chipsets (such as the Qualcomm WCN3990 on the Arduino UNO Q) experience firmware instability in legacy 802.11 IBSS (Ad-Hoc) mode.

To achieve **zero-handshake, zero-PIN, low-latency broadcast communication** across all vehicles in range:

1. **Zero-Handshake Open Access Point (`v2x-ap.nmconnection`):**
   * The Raspberry Pi RSU broadcasts an unencrypted (`key_mgmt=NONE`) 2.4 GHz Wi-Fi network named **`V2X-ADHOC`** on **Channel 6 (`2437` MHz)** with static IP **`192.168.99.10/24`**.
   * Vehicles (Arduino UNO Q boards or other Linux nodes) associate automatically at the MAC layer in milliseconds without passwords, PINs, or DHCP negotiation.
2. **Radio & Kernel Broadcast Tuning (`v2x-wifi-tune.service`):**
   * **Power Save Disabled (`powersave=2` & `iw set power_save off`):** Prevents the Wi-Fi radio from sleeping between DTIM beacon intervals and dropping incoming UDP broadcast frames.
   * **Reverse Path Filtering Disabled (`rp_filter=0`):** Ensures the Linux kernel accepts incoming subnet broadcast packets (`192.168.99.255`) on `wlan0` even when Ethernet (`eth0`) or USB networking is active.
3. **Connectionless UDP Broadcast Bus (`v2x.service` & `~/V2X/*.py`):**
   * Any node transmitting JSON BSM payloads to **`192.168.99.255:5005`** over `wlan0` (`SO_BROADCAST` + `SO_BINDTODEVICE`) reaches the RSU and **every other vehicle** on the `192.168.99.0/24` cell simultaneously.

---

## 2. Core System Files

### File 1: `/etc/NetworkManager/system-connections/v2x-ap.nmconnection`
Defines the persistent Open AP profile with highest autoconnect priority (`100`) so the Pi defaults to RSU mode on boot.

```ini
[connection]
id=v2x-ap
uuid=495a3e7f-131b-418f-88de-c7b96a28a8ea
type=wifi
autoconnect-priority=100
interface-name=wlan0

[wifi]
band=bg
channel=6
mode=ap
powersave=2
ssid=V2X-ADHOC

[ipv4]
address1=192.168.99.10/24
method=manual

[ipv6]
addr-gen-mode=default
method=auto

[proxy]
```

### File 2: `/etc/systemd/system/v2x-wifi-tune.service`
Brings up the `v2x-ap` interface at boot and applies low-level radio and kernel broadcast optimizations.

```ini
[Unit]
Description=V2X Raspberry Pi AP Radio & Broadcast Tuning
After=NetworkManager.service
Wants=NetworkManager.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/bin/sleep 2
ExecStart=/usr/bin/nmcli con up v2x-ap
ExecStart=/usr/sbin/iw dev wlan0 set power_save off
ExecStart=/usr/sbin/sysctl -w net.ipv4.conf.all.rp_filter=0
ExecStart=/usr/sbin/sysctl -w net.ipv4.conf.wlan0.rp_filter=0

[Install]
WantedBy=multi-user.target
```

### File 3: `/etc/systemd/system/v2x.service`
Runs the background V2X daemon (`/opt/v2x/v2x_daemon.py`) continuously on boot and restarts it automatically if interrupted.

```ini
[Unit]
Description=V2X Wireless Broadcast Bus & Daemon (RSU)
After=NetworkManager.service wpa_supplicant.service
Wants=NetworkManager.service

[Service]
Type=simple
Environment="V2X_STATION_ID=RSU-PI-01"
Environment="V2X_IFACE=wlan0"
ExecStartPre=-/usr/bin/nmcli con up v2x-ap
ExecStartPre=/usr/sbin/sysctl -w net.ipv4.conf.all.rp_filter=0
ExecStartPre=/usr/sbin/sysctl -w net.ipv4.conf.wlan0.rp_filter=0
ExecStartPre=-/usr/sbin/iw dev wlan0 set power_save off
ExecStart=/usr/bin/python3 /opt/v2x/v2x_daemon.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

---

## 3. Deploying onto a New Raspberry Pi

### Step 1: Create the Configuration Files
Copy the three files above into their respective paths on the new Raspberry Pi, then set the strict ownership and `600` permissions required by NetworkManager:

```bash
sudo chown root:root /etc/NetworkManager/system-connections/v2x-ap.nmconnection
sudo chmod 600 /etc/NetworkManager/system-connections/v2x-ap.nmconnection
sudo nmcli connection reload
```

*(Note: Alternatively, you can generate `v2x-ap.nmconnection` directly via CLI without manually creating the file:)*
```bash
sudo nmcli connection add type wifi ifname wlan0 con-name v2x-ap autoconnect yes ssid V2X-ADHOC \
  802-11-wireless.mode ap \
  802-11-wireless.band bg \
  802-11-wireless.channel 6 \
  802-11-wireless.powersave 2 \
  connection.autoconnect-priority 100 \
  ipv4.method manual \
  ipv4.addresses 192.168.99.10/24 \
  ipv6.method auto
```

### Step 2: Enable Services on Boot
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now v2x-wifi-tune.service
# Enable v2x.service only if /opt/v2x/v2x_daemon.py is installed:
sudo systemctl enable --now v2x.service
```

### Step 3: Verify Deployment
```bash
iw dev wlan0 info
ip -4 addr show wlan0
```
Expected output:
* `type AP`, `ssid V2X-ADHOC`, `channel 6 (2437 MHz)`
* `inet 192.168.99.10/24 brd 192.168.99.255 scope global wlan0`

---

## 4. Operational Commands (Daily Usage)

### A. Switching Between V2X RSU Mode and Normal Internet Wi-Fi
When you need internet access on the Raspberry Pi (for `apt update`, `git pull`, or package installs), temporarily stop the V2X services and connect to your hotspot/router:

```bash
# 1. Switch OFF V2X AP mode & connect to normal Wi-Fi
sudo systemctl stop v2x.service v2x-wifi-tune.service
sudo nmcli connection down v2x-ap
sudo nmcli connection up "Honeys Galaxy"
```

When finished, switch back to V2X RSU mode:

```bash
# 2. Switch ON V2X AP mode
sudo nmcli connection down "Honeys Galaxy"
sudo systemctl start v2x-wifi-tune.service v2x.service
```

### B. Controlling Boot Behavior (Without Deleting Files)
* **Disable V2X AP auto-start on boot** (Pi boots into normal Wi-Fi instead):
  ```bash
  sudo systemctl disable v2x.service v2x-wifi-tune.service
  sudo nmcli connection modify v2x-ap connection.autoconnect no
  ```
* **Re-enable V2X AP auto-start on boot**:
  ```bash
  sudo nmcli connection modify v2x-ap connection.autoconnect yes
  sudo systemctl enable v2x-wifi-tune.service v2x.service
  ```

### C. Running Manual CLI Tests (`~/V2X/beacon.py` & `~/V2X/listener.py`)
If `v2x.service` is running in the background and holding the UDP port, stop it before running your standalone scripts in `~/V2X`:

```bash
# Stop background daemon first
sudo systemctl stop v2x.service

# Run the live packet sniffer/listener
sudo python3 ~/V2X/listener.py

# Or run the BSM broadcaster
sudo python3 ~/V2X/beacon.py
```

---

## 5. Multi-Node IP Addressing & Scaling Guide

When expanding your testbed with multiple vehicles (Arduino UNO Qs) or multiple RSUs, assign each node a unique static IP in `192.168.99.0/24` while keeping the broadcast destination **`192.168.99.255`** identical across all nodes:

| Node Role | Hardware | Wi-Fi Mode | Static IP | Station ID |
| :--- | :--- | :--- | :--- | :--- |
| **RSU 1 (Primary)** | Raspberry Pi 3B | Open AP (`V2X-ADHOC`, CH 6) | `192.168.99.10/24` | `RSU-PI-01` |
| **RSU 2 (Optional)** | Raspberry Pi | Client (`STA`) to `V2X-ADHOC` | `192.168.99.11/24` | `RSU-PI-02` |
| **Vehicle 1** | Arduino UNO Q | Client (`STA`) to `V2X-ADHOC` | `192.168.99.20/24` | `VEH-01-UNOQ` |
| **Vehicle 2** | Arduino UNO Q | Client (`STA`) to `V2X-ADHOC` | `192.168.99.21/24` | `VEH-02-UNOQ` |
| **Vehicle $N$** | Any Linux / SBC | Client (`STA`) to `V2X-ADHOC` | `192.168.99.<20+N>/24` | `VEH-0N` |

### Connecting a Vehicle (Arduino UNO Q) to `V2X-ADHOC`
Run this once on any vehicle board to join the RSU's open AP automatically without a handshake or DHCP:

```bash
sudo nmcli connection add type wifi ifname wlan0 con-name V2X-CLIENT autoconnect yes ssid V2X-ADHOC \
  802-11-wireless.mode infrastructure \
  ipv4.method manual \
  ipv4.addresses 192.168.99.20/24 \
  ipv6.method disabled

sudo nmcli connection up V2X-CLIENT
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
sudo sysctl -w net.ipv4.conf.wlan0.rp_filter=0
```

---

## 6. Monitoring, Diagnostics & Troubleshooting

### Check Connected Vehicles on the RSU
View all vehicles currently associated with `V2X-ADHOC`, including signal strength (`dBm`) and packet counters:
```bash
iw dev wlan0 station dump
```

### Inspect Live Logs & Service Health
```bash
# Check service status
sudo systemctl status v2x-wifi-tune.service v2x.service --no-pager

# Stream real-time logs from the background V2X daemon
sudo journalctl -u v2x.service -f
```

### Packet-Level Sniffing (`tcpdump`)
Verify raw UDP broadcast frames leaving or arriving on `wlan0` (port `5005`) independent of Python scripts:
```bash
sudo tcpdump -i wlan0 -n udp port 5005 -A
```

### Common Issues & Fixes
* **`OSError: [Errno 98] Address already in use` when running `listener.py`:**
  * `v2x.service` is already bound to the UDP port. Run `sudo systemctl stop v2x.service` first, or set `sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)` and `SO_REUSEPORT` (`15`) in your Python scripts so multiple listeners can share the port simultaneously.
* **Packets sent by Vehicle 1 are not received by Vehicle 2:**
  * Verify `rp_filter` is `0` on **both** vehicles (`sysctl net.ipv4.conf.wlan0.rp_filter`), and confirm both Python scripts bind sockets with `SO_BINDTODEVICE` (`sock.setsockopt(socket.SOL_SOCKET, 25, b"wlan0")`) so broadcast traffic is not routed out of `eth0` or USB Ethernet.
* **Complete Removal / Factory Wi-Fi Reset:**
  ```bash
  sudo systemctl disable --now v2x.service v2x-wifi-tune.service
  sudo rm -f /etc/systemd/system/v2x.service /etc/systemd/system/v2x-wifi-tune.service
  sudo systemctl daemon-reload
  sudo nmcli connection delete v2x-ap
  ```