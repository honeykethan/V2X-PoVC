#!/usr/bin/env python3
"""V2X UDP bridge. Restart all sockets on worker failure via systemd."""
import json
import os
import signal
import socket
import threading
import time
from contextlib import ExitStack

STATION_ID = os.environ.get('V2X_STATION_ID', socket.gethostname())
INTERFACE = os.environ.get('V2X_IFACE', 'wlan0')
BROADCAST_IP = '192.168.99.255'
BRIDGE_HOST = os.environ.get('V2X_BRIDGE_RX_HOST', '127.0.0.1')
AIR_PORT, APPLAB_TX_IN_PORT, APPLAB_RX_OUT_PORT = 5005, 5006, 5007
HEARTBEAT_SEC = 1.0
SO_BINDTODEVICE = getattr(socket, 'SO_BINDTODEVICE', 25)
MAX_PACKET = 8192


def log(message):
    print(message, flush=True)


def create_air_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, (INTERFACE + '\0').encode())
        sock.bind(('0.0.0.0', AIR_PORT))
        sock.settimeout(1.0)
        return sock
    except BaseException:
        sock.close()
        raise


def air_rx_worker(air_sock, bridge_sock, stop):
    while not stop.is_set():
        try:
            data, (src_ip, _) = air_sock.recvfrom(MAX_PACKET + 1)
        except socket.timeout:
            continue
        if len(data) > MAX_PACKET:
            continue
        try:
            msg = json.loads(data.decode('utf-8'))
        except (UnicodeDecodeError, ValueError, RecursionError):
            continue
        if not isinstance(msg, dict):
            continue
        if (msg.get('station_id') or msg.get('sender_id')) == STATION_ID:
            continue
        bridge_sock.sendto(data, (BRIDGE_HOST, APPLAB_RX_OUT_PORT))
        log(f"[AIR RX <- {src_ip}] {data.decode('utf-8', errors='replace')}")


def applab_tx_worker(air_sock, in_sock, stop):
    while not stop.is_set():
        try:
            data, _ = in_sock.recvfrom(MAX_PACKET + 1)
        except socket.timeout:
            continue
        if len(data) > MAX_PACKET:
            continue
        # Never queue/retry an old safety packet after a disconnect.
        air_sock.sendto(data, (BROADCAST_IP, AIR_PORT))
        log(f"[APPLAB -> AIR TX] {data.decode('utf-8', errors='replace')}")


def heartbeat_worker(air_sock, stop):
    seq = 0
    while not stop.is_set():
        message = dict(msg_type='BSM', seq=seq, station_id=STATION_ID,
                       status='ACTIVE', timestamp=time.time())
        air_sock.sendto(json.dumps(message).encode(), (BROADCAST_IP, AIR_PORT))
        seq += 1
        stop.wait(HEARTBEAT_SEC)


def main():
    stop = threading.Event()
    failed = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    def supervised(target, args):
        try:
            target(*args)
            if not stop.is_set():
                raise RuntimeError('worker returned unexpectedly')
        except Exception as exc:
            if not stop.is_set():
                log(f'[FATAL] {threading.current_thread().name}: {exc!r}')
                failed.set()
                stop.set()

    with ExitStack() as stack:
        air = stack.enter_context(create_air_socket())
        bridge = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        bridge.settimeout(1.0)
        incoming = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        incoming.bind(('0.0.0.0', APPLAB_TX_IN_PORT))
        incoming.settimeout(1.0)
        specs = [('AIR RX', air_rx_worker, (air, bridge, stop)),
                 ('APPLAB TX', applab_tx_worker, (air, incoming, stop)),
                 ('HEARTBEAT', heartbeat_worker, (air, stop))]
        threads = [threading.Thread(name=name, target=supervised, args=(fn, args), daemon=True)
                   for name, fn, args in specs]
        log(f'[START] {STATION_ID} on {INTERFACE}:{AIR_PORT}; bridge={BRIDGE_HOST}:{APPLAB_RX_OUT_PORT}')
        for thread in threads:
            thread.start()
        while not stop.wait(0.5):
            if any(not thread.is_alive() for thread in threads):
                failed.set()
                stop.set()
        for thread in threads:
            thread.join(timeout=2)
    log('[STOP] restarting after failure' if failed.is_set() else '[STOP] normal shutdown')
    return 1 if failed.is_set() else 0


if __name__ == '__main__':
    raise SystemExit(main())

