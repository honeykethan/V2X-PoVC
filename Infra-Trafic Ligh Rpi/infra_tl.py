#!/usr/bin/env python3
"""V2X traffic light: isolated LED bench demonstration only."""
import json
import math
import select
import socket
import time
from gpiozero import LED
from pathlib import Path
from signature import load_signing_key
from message_protocol import encode_signed, SignedReceiver, load_registry
KEYS = Path(__file__).resolve().parent / "keys"

GREEN_GPIO, AMBER_GPIO, RED_GPIO = 16, 20, 21
TX_BRIDGE = ('127.0.0.1', 5006)
RX_BRIDGE = ('127.0.0.1', 5007)
SENDER_ID = 'RSU-01'
TRUSTED_HAZARD_SENDERS = {'UNO-Q-01', 'UNO-Q-02'}
RED_SECONDS, GREEN_SECONDS, AMBER_SECONDS = 6.0, 4.0, 2.0
HAZARD_HOLD_SECONDS = 8.0
MAX_CLOCK_SKEW_SECONDS = 5.0
STATUS_REPEAT_SECONDS = 0.5
PROTOCOL_FIELDS = {'version', 'sender_id', 'message_type', 'sequence', 'timestamp', 'payload'}

class Controller:
    def __init__(self, now):
        self.cycle = [('red', RED_SECONDS), ('amber', AMBER_SECONDS),
                      ('green', GREEN_SECONDS), ('amber', AMBER_SECONDS)]
        self.index = 0
        self.color = 'red'
        self.deadline = now + RED_SECONDS
        self.stage = None
        self.peers = {}
        self.signing_key = load_signing_key(KEYS / "signing.key")
        self.secure_rx = SignedReceiver(load_registry(KEYS / "trusted_senders.json"), MAX_CLOCK_SKEW_SECONDS)

    def accept(self, packet, now, wall):
        try:
            m = self.secure_rx.decode(packet)
            if not isinstance(m, dict) or set(m) != PROTOCOL_FIELDS:
                return None
            sender = m['sender_id']
            if not isinstance(sender, str) or sender not in TRUSTED_HAZARD_SENDERS:
                return None
            if type(m['version']) is not int or m['version'] != 1:
                return None
            seq, stamp, p = m['sequence'], m['timestamp'], m['payload']
            if type(seq) is not int or not 0 <= seq < 2**63:
                return None
            if type(stamp) not in (int, float) or not math.isfinite(stamp) or abs(wall-stamp) > MAX_CLOCK_SKEW_SECONDS:
                return None
            if not isinstance(p, dict):
                return None
            if m['message_type'] not in {'HAZARD', 'SECURITY_STATUS', 'BSM'}:
                return None
            if p.get('povc_valid') is not True:
                if sender in self.peers:
                    print(f'[POVC REVOKED] {sender}', flush=True)
                self.peers.pop(sender, None)
                return None
            if m['message_type'] != 'HAZARD' or type(p.get('active')) is not bool:
                return None
            old = sender in self.peers
            if p['active']:
                self.peers[sender] = now + HAZARD_HOLD_SECONDS
            else:
                self.peers.pop(sender, None)
            if old != p['active']:
                print(f'[SIGNED HAZARD RX] {sender} active={p["active"]} seq={seq}', flush=True)
            return p['active']
        except (ValueError, TypeError, OverflowError, RecursionError):
            return None

    def tick(self, now):
        self.peers = {s:t for s,t in self.peers.items() if t > now}
        active = bool(self.peers)
        # Keep the normal phase index and deadline while priority is active.
        # Amber at index 1 leads to green; amber at index 3 leads to red.
        if active:
            if self.stage == 'green':
                return
            if self.color == 'green':
                self.stage = 'green'
                self.index = 2
                return
            if self.color == 'red':
                self.index = 1
                self.color = 'amber'
                self.deadline = now + AMBER_SECONDS
            self.stage = 'amber'
            if now >= self.deadline:
                # Bench-only priority: finish either amber phase, then green.
                self.index = 2
                self.color = 'green'
                self.deadline = now + GREEN_SECONDS
                self.stage = 'green'
            return
        # Cancel priority without resetting the normal phase or its timer.
        self.stage = None
        if now >= self.deadline:
            self.index = (self.index + 1) % len(self.cycle)
            self.color, duration = self.cycle[self.index]
            self.deadline = now + duration

    def packet(self, sequence, now):
        signal = {'red':'RED', 'green':'GREEN', 'amber':'YELLOW'}[self.color]
        m = {'version':1, 'sender_id':SENDER_ID, 'message_type':'SPAT',
             'sequence':sequence, 'timestamp':time.time(),
             'payload':{'povc_valid':'NA', 'signal':signal, 'hazard_override':self.stage is not None,
                        'phase_remaining_s':round(max(0.0,(max(self.peers.values()) if self.stage == 'green' and self.peers else self.deadline)-now),2)}}
        return encode_signed(m, self.signing_key)


def main():
    lights = {}
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        rx.bind(RX_BRIDGE)
        rx.setblocking(False)
        for name, pin in [('green', GREEN_GPIO), ('amber', AMBER_GPIO), ('red', RED_GPIO)]:
            lights[name] = LED(pin)
        c = Controller(time.monotonic())
        sequence = 0
        last_status = -float('inf')
        previous = None
        print('Traffic-light V2X loop running (LED bench only).', flush=True)
        while True:
            now = time.monotonic()
            c.tick(now)
            state = (c.color, c.stage)
            changed = state != previous
            if changed:
                if previous is None or c.color != previous[0]:
                    for lamp in lights.values():
                        lamp.off()
                    lights[c.color].on()
                print(f'[LIGHT] {c.color.upper()} override={c.stage}', flush=True)
                previous = state
            if changed or now-last_status >= STATUS_REPEAT_SECONDS:
                packet = c.packet(sequence, now)
                try:
                    tx.sendto(packet, TX_BRIDGE)
                    print('[SPAT TX -> bridge]', packet.decode(), flush=True)
                except OSError as exc:
                    print(f'[SPAT TX ERROR] {exc}', flush=True)
                sequence += 1
                last_status = now
            wait = 0.1 if c.stage == 'green' else min(0.1, max(0.0, c.deadline-time.monotonic()))
            if select.select([rx], [], [], wait)[0]:
                for _ in range(64):
                    try:
                        packet, _ = rx.recvfrom(4097)
                    except BlockingIOError:
                        break
                    if len(packet) <= 4096:
                        c.accept(packet, time.monotonic(), time.time())
    except KeyboardInterrupt:
        print('Stopping traffic-light loop.', flush=True)
    finally:
        for lamp in lights.values():
            lamp.off()
            lamp.close()
        tx.close()
        rx.close()
        print('All lights off.', flush=True)

if __name__ == '__main__':
    main()
