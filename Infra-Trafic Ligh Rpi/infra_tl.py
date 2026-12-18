#!/usr/bin/env python3
"""RSU zone status, pedestrian warning and signed vehicle hazard listener."""
import select
import socket
import threading
import time
import math
from pathlib import Path

from message_protocol import create_message, encode_signed, SignedReceiver, load_registry
from signature import load_signing_key

KEYS = Path(__file__).resolve().parent / "keys"
GREEN_GPIO, AMBER_GPIO, RED_GPIO = 16, 20, 21
BUZZER_GPIO = 26  # BCM numbering, physical header pin 37
ZONE_MAX_SPEED_KMH = 30
TRUSTED_HAZARD_SENDERS = {"UNO-Q-01", "UNO-Q-02"}
HAZARD_TTL = 1.5
SPEED_TTL = 1.5
CAMERA_TTL = 3.0
STATUS_INTERVAL = 0.5
TX_BRIDGE = ("127.0.0.1", 5006)
RX_BRIDGE = ("127.0.0.1", 5007)


class Controller:
    def __init__(self, buzzer_gpio=BUZZER_GPIO):
        if buzzer_gpio in {GREEN_GPIO, AMBER_GPIO, RED_GPIO}:
            raise ValueError("Buzzer GPIO conflicts with an LED")
        self.buzzer_gpio = buzzer_gpio
        self.key = load_signing_key(KEYS / "signing.key")
        self.receiver = SignedReceiver(load_registry(KEYS / "trusted_senders.json"))
        self.peers = {}
        self.speeds = {}
        self.lock = threading.Lock()
        self.pedestrian = None
        self.camera_seen = 0.0

    def update_pedestrian(self, active):
        with self.lock:
            self.pedestrian = active
            self.camera_seen = time.monotonic()

    def crossing_state(self, now):
        with self.lock:
            return self.pedestrian if now - self.camera_seen <= CAMERA_TTL else None

    def accept(self, packet, now):
        try:
            msg = self.receiver.decode(packet)
            sender, kind, payload = msg["sender_id"], msg["message_type"], msg["payload"]
            if sender not in TRUSTED_HAZARD_SENDERS:
                return
            if kind not in {"HAZARD", "BSM", "SECURITY_STATUS"}:
                return
            if payload.get("povc_valid") is not True:
                self.peers.pop(sender, None)
                self.speeds.pop(sender, None)
                return
            if kind == "BSM":
                speed = payload.get("speed_kmh")
                if type(speed) in (int, float) and math.isfinite(speed) and 0 <= speed <= 1000:
                    self.speeds[sender] = (speed, now)
                else:
                    self.speeds.pop(sender, None)
            if kind == "HAZARD" and type(payload.get("active")) is bool:
                if payload["active"]:
                    self.peers[sender] = now
                else:
                    self.peers.pop(sender, None)
        except (ValueError, TypeError, OverflowError, RecursionError):
            return

    def hazard_active(self, now):
        self.peers = {sender: seen for sender, seen in self.peers.items() if now - seen <= HAZARD_TTL}
        return bool(self.peers)

    def overspeed_active(self, now):
        self.speeds = {sender: entry for sender, entry in self.speeds.items()
                       if now - entry[1] <= SPEED_TTL}
        return any(speed > ZONE_MAX_SPEED_KMH for speed, _ in self.speeds.values())

    def packet(self, sequence, crossing, color, light_mode):
        message = create_message("RSU-01", "ZONE_STATUS", sequence, time.time(), {
            "zone_max_speed_kmh": ZONE_MAX_SPEED_KMH,
            "pedestrian_crossing": crossing,
            "traffic_light_status": color,
            "light_mode": light_mode,
        })
        return encode_signed(message, self.key)

    def run(self, stop):
        from gpiozero import LED, Buzzer
        devices = []
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx, \
                 socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
                rx.bind(RX_BRIDGE)
                rx.setblocking(False)
                green = LED(GREEN_GPIO); devices.append(green)
                amber = LED(AMBER_GPIO); devices.append(amber)
                red = LED(RED_GPIO); devices.append(red)
                buzzer = Buzzer(self.buzzer_gpio); devices.append(buzzer)
                red.off()
                sequence = 0
                last_sent = -float("inf")
                previous = None
                print("[RSU] Zone controller running", flush=True)
                while not stop.is_set():
                    now = time.monotonic()
                    crossing = self.crossing_state(now)
                    hazard = self.hazard_active(now)
                    overspeed = self.overspeed_active(now)
                    # Vehicle hazard retains the solid-green override.
                    mode = "HAZARD" if hazard else "UNKNOWN" if crossing is None else "PEDESTRIAN" if crossing else "NORMAL"
                    color = "GREEN" if hazard else "RED" if mode in {"PEDESTRIAN", "UNKNOWN"} else "YELLOW"
                    light_mode = "SOLID" if hazard else "BLINKING"
                    blink_on = now % 1.0 < 0.5
                    green.value = int(color == "GREEN")
                    amber.value = int(color == "YELLOW" and blink_on)
                    red.value = int(color == "RED" and blink_on)
                    warning = hazard or (crossing is True and overspeed)
                    buzzer.value = int(warning and now % 0.8 < 0.2)
                    state = (mode, crossing, overspeed)
                    if state != previous or now - last_sent >= STATUS_INTERVAL:
                        tx.sendto(self.packet(sequence, crossing, color, light_mode), TX_BRIDGE)
                        sequence += 1
                        last_sent = now
                        if state != previous:
                            print(f"[ZONE] light={color} {light_mode} pedestrian_crossing={crossing} "
                                  f"overspeed={overspeed} hazard={hazard}", flush=True)
                        previous = state
                    if select.select([rx], [], [], 0.05)[0]:
                        for _ in range(64):
                            try:
                                packet, _ = rx.recvfrom(4097)
                            except BlockingIOError:
                                break
                            self.accept(packet, time.monotonic())
        finally:
            for device in reversed(devices):
                device.off()
                device.close()


def main():
    # Standalone mode has no camera feed and reports crossing as unknown.
    stop = threading.Event()
    try:
        Controller().run(stop)
    except KeyboardInterrupt:
        stop.set()


if __name__ == "__main__":
    main()
