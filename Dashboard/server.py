#!/usr/bin/env python3
"""V2X dashboard collector with pinned Ed25519 signature verification."""
import json
import os
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import threading
import time
from urllib.parse import urlparse
from verifier import Verifier, load_keys

ROOT = Path(__file__).resolve().parent
HTTP_HOST = os.environ.get("V2X_DASH_BIND", "127.0.0.1")
HTTP_PORT = int(os.environ.get("V2X_DASH_PORT", "8080"))
UDP_IFACE = os.environ.get("V2X_DASH_WIFI_IFACE", "wlx002e2d513d9e")
UDP_HOST = os.environ.get("V2X_DASH_UDP_BIND", "0.0.0.0")
UDP_PORT = int(os.environ.get("V2X_DASH_UDP_PORT", "5005"))
KEYS_FILE = Path(os.environ.get("V2X_DASH_KEYS_FILE", str(ROOT / "keys" / "trusted_senders.json")))
verifier = Verifier(load_keys(KEYS_FILE))
events = deque(maxlen=500)
zone_status = None
lock = threading.Lock()


def add_event(event):
    global zone_status
    event["received_at"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    with lock:
        events.appendleft(event)
        if (event.get("source") == "wifi" and event.get("verification") in ("VERIFIED", "STALE")
                and event.get("sender") == "RSU-01" and event.get("message_type") == "ZONE_STATUS"):
            zone_status = event


def observe():
    while True:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if UDP_IFACE:
                    sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTODEVICE", 25),
                                    (UDP_IFACE + "\0").encode())
                sock.bind((UDP_HOST, UDP_PORT))
                add_event({"source": "observer", "verdict": "listening"})
                while True:
                    packet, addr = sock.recvfrom(8193)
                    try:
                        if len(packet) > 8192:
                            raise ValueError("oversized")
                        msg, verification, reason, _ = verifier.inspect(packet)
                        payload = msg["payload"]
                        encrypted = payload.get("algorithm") == "XChaCha20-Poly1305"
                        add_event({"source": "wifi", "mode": "live", "sender": msg["sender_id"],
                                   "message_type": msg["message_type"], "timestamp": msg["timestamp"],
                                   "sequence": msg["sequence"], "remote": addr[0],
                                   "payload": {} if encrypted else payload,
                                   "encryption": "XChaCha20-Poly1305" if encrypted else "plaintext / unknown",
                                   "verification": verification, "reason": reason})
                    except (ValueError, UnicodeError, RecursionError, OverflowError):
                        add_event({"source": "wifi", "mode": "live", "verdict": "malformed packet",
                                   "reason": "Invalid or oversized envelope", "remote": addr[0]})
        except OSError as exc:
            add_event({"source": "observer", "verdict": "observer unavailable", "reason": str(exc)})
            time.sleep(2)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        route = urlparse(self.path).path
        if route == "/api/state":
            with lock:
                data = json.dumps({"events": list(events), "zone_status": zone_status}).encode()
            content_type = "application/json"
        elif route in ("/", "/app.js", "/style.css"):
            name = "index.html" if route == "/" else route[1:]
            data = (ROOT / name).read_bytes()
            content_type = {"index.html": "text/html", "app.js": "text/javascript",
                            "style.css": "text/css"}[name]
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if route == "/api/state" and self.headers.get("Origin") == "null":
            self.send_header("Access-Control-Allow-Origin", "null")
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    threading.Thread(target=observe, daemon=True).start()
    print(f"Dashboard at http://{HTTP_HOST}:{HTTP_PORT}; UDP {UDP_PORT}", flush=True)
    ThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler).serve_forever()
