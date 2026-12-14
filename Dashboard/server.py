#!/usr/bin/env python3
"""Local V2X dashboard, passive observer, sanitized logger, and bounded bench actions."""
from __future__ import annotations

import json
import ipaddress
import os
import socket
import struct
import threading
import time
import zipfile
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parent
DEFAULT_REGISTRY = ROOT.parent / "Infra-Trafic Ligh Rpi" / "keys" / "trusted_senders.json"
REGISTRY = Path(os.environ.get("V2X_DASH_TRUSTED_KEYS", DEFAULT_REGISTRY))
HTTP_HOST = os.environ.get("V2X_DASH_BIND", "127.0.0.1")
HTTP_PORT = int(os.environ.get("V2X_DASH_PORT", "8080"))
UDP_HOST = os.environ.get("V2X_DASH_UDP_BIND", "0.0.0.0")
UDP_IFACE = os.environ.get("V2X_DASH_WIFI_IFACE", "wlx002e2d513d9e")
UDP_PORT = int(os.environ.get("V2X_DASH_UDP_PORT", "5005"))
MAX_PACKET = 8192
MAX_EVENTS = 500
MAX_CAPTURES = 80
LOG_DIR = ROOT / "logs"
WIFI_LOG = LOG_DIR / "wifi_events.jsonl"
events: deque[dict] = deque(maxlen=MAX_EVENTS)
captures: deque[dict] = deque(maxlen=MAX_CAPTURES)
lock = threading.Lock()
last_sequence: dict[str, tuple[float, int]] = {}
started_at = time.time()
logging_enabled = False
capture_sequence = 0
bench_action_lock = threading.Lock()
TRUST_IDENTITIES = {"A": "UNO-Q-01", "B": "UNO-Q-02", "traffic": "RSU-01"}
trust_enabled = {sender: True for sender in TRUST_IDENTITIES.values()}
decryption_keys: dict[str, bytes] = {}
decryption_key_names: dict[str, str] = {}
decryption_summaries: dict[str, dict[str, int]] = {}
attack_signing_key: bytes | None = None
attack_signing_key_name = ""
observer_control_lock = threading.Lock()
observer_socket: socket.socket | None = None
observer_thread: threading.Thread | None = None
observer_watchdog_thread: threading.Thread | None = None

SAFE_PAYLOAD_FIELDS = {
    "speed_kmh", "brake", "povc_valid", "active", "signal", "hazard_override",
    "phase_remaining_s", "status", "reason", "rpm", "motor_temp_c", "soc_percent",
    "battery_temp_c", "soc_pct", "bat_temp_c", "ecu_status", "faults", "encrypted",
}


def _rotl32(value: int, count: int) -> int:
    return ((value << count) & 0xFFFFFFFF) | (value >> (32 - count))


def _hchacha20(key: bytes, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 16:
        raise ValueError("XChaCha20 requires a 32-byte key and 16-byte subnonce")
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce))

    def quarter(a: int, b: int, c: int, d: int) -> None:
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF; state[d] ^= state[a]; state[d] = _rotl32(state[d], 16)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF; state[b] ^= state[c]; state[b] = _rotl32(state[b], 12)
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF; state[d] ^= state[a]; state[d] = _rotl32(state[d], 8)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF; state[b] ^= state[c]; state[b] = _rotl32(state[b], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14)
    return struct.pack("<8I", state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15])


def decrypt_private_payload(message: dict, key: bytes) -> dict:
    """Decrypt one authenticated XChaCha20-Poly1305 payload without persisting its key."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    payload = message.get("payload", {})
    nonce = bytes.fromhex(payload.get("nonce", ""))
    ciphertext = bytes.fromhex(payload.get("ciphertext", ""))
    if len(nonce) != 24 or len(key) != 32 or len(ciphertext) < 16 or len(ciphertext) > 4096:
        raise ValueError("invalid key or encrypted payload length")
    subkey = _hchacha20(key, nonce[:16])
    chacha_nonce = b"\0\0\0\0" + nonce[16:]
    aad = json.dumps({k: v for k, v in message.items() if k != "payload"},
                     sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    try:
        plain = ChaCha20Poly1305(subkey).decrypt(chacha_nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Ciphertext authentication failed") from exc
    result = json.loads(plain.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("decrypted content is not an object")
    allowed = {"rpm", "motor_temp_c", "soc_pct", "bat_temp_c", "speed_kmh", "brake",
               "povc_valid", "status", "faults"}
    safe = {k: v for k, v in result.items() if k in allowed and type(v) in (str, int, float, bool, type(None))}
    faults = result.get("faults")
    if isinstance(faults, dict):
        safe_faults = {k: v for k, v in faults.items() if k in {"brake_fault", "temp_fault"}
                       and type(v) in (int, float, bool, type(None))}
        if safe_faults:
            safe["faults"] = safe_faults
    return safe


def decrypt_buffered_events(sender: str, key: bytes) -> dict[str, int]:
    """Apply a newly selected key to retained encrypted events for that sender."""
    with lock:
        candidates = [event for event in events
                      if event.get("source") == "wifi" and event.get("sender") == sender
                      and event.get("encryption") == "XChaCha20-Poly1305"
                      and isinstance(event.get("wire_message"), dict)]
    outcomes = []
    for event in candidates:
        message = dict(event["wire_message"])
        message.pop("signature", None)
        try:
            payload = decrypt_private_payload(message, key)
            outcomes.append((event, payload, "decrypted"))
        except (ValueError, TypeError, json.JSONDecodeError):
            outcomes.append((event, None, "key mismatch or invalid ciphertext"))
    decrypted = sum(status == "decrypted" for _, _, status in outcomes)
    with lock:
        for event, payload, status in outcomes:
            event["decrypted_payload"] = payload
            event["decryption_status"] = status
        result = {"checked": len(outcomes), "decrypted": decrypted, "failed": len(outcomes) - decrypted}
        decryption_summaries[sender] = result
    return result


def trust_snapshot() -> dict:
    try:
        registered = json.loads(REGISTRY.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        registered = {}
    with lock:
        return {label: {"sender": sender, "enabled": trust_enabled.get(sender, False),
                        "key_available": sender in registered}
                for label, sender in TRUST_IDENTITIES.items()}


def encryption_snapshot() -> dict:
    with lock:
        return {label: {"selected": sender in decryption_keys,
                        "name": decryption_key_names.get(sender, ""),
                        "summary": decryption_summaries.get(sender)}
                for label, sender in (("A", TRUST_IDENTITIES["A"]), ("B", TRUST_IDENTITIES["B"]))}


def attack_signing_snapshot() -> dict:
    with lock:
        key = attack_signing_key
        name = attack_signing_key_name
    if key is None:
        return {"selected": False, "name": "", "sender_id": None}
    try:
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            public = Ed25519PrivateKey.from_private_bytes(key).public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        except ImportError:
            from nacl.signing import SigningKey
            public = bytes(SigningKey(key).verify_key)
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        sender = next((identity for identity, encoded in registry.items()
                       if isinstance(encoded, str) and bytes.fromhex(encoded) == public), None)
    except (ImportError, OSError, ValueError, TypeError, json.JSONDecodeError):
        sender = None
    return {"selected": True, "name": name, "sender_id": sender}


def sign_attack_envelope(envelope: dict, key: bytes) -> tuple[bytes, str]:
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False).encode("utf-8")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        signature_bytes = Ed25519PrivateKey.from_private_bytes(key).sign(canonical)
    except ImportError:
        from nacl.signing import SigningKey
        signature_bytes = SigningKey(key).sign(canonical).signature
    signature = signature_bytes.hex()
    signed = dict(envelope, signature=signature)
    packet = json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                        allow_nan=False).encode("utf-8")
    return packet, signature


def verify_packet(packet: bytes) -> tuple[dict | None, str]:
    """Verify the observed Ed25519 envelope using public keys only."""
    try:
        try:
            from nacl.signing import VerifyKey
            from nacl.exceptions import BadSignatureError
            verifier = "nacl"
            signature_errors = (BadSignatureError, ValueError)
        except ImportError:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.exceptions import InvalidSignature
            verifier = "cryptography"
            signature_errors = (InvalidSignature, ValueError)

        def no_duplicates(pairs):
            out = {}
            for key, value in pairs:
                if key in out:
                    raise ValueError("duplicate JSON key")
                out[key] = value
            return out

        if len(packet) > 4096:
            return None, "oversized"
        obj = json.loads(packet.decode("utf-8"), object_pairs_hook=no_duplicates)
        if not isinstance(obj, dict):
            return None, "invalid envelope"
        signature = obj.pop("signature", None)
        required = {"version", "sender_id", "message_type", "sequence", "timestamp", "payload"}
        if set(obj) != required:
            return None, "invalid envelope fields"
        if (type(obj["version"]) is not int or obj["version"] != 1
                or not isinstance(obj["sender_id"], str) or not 1 <= len(obj["sender_id"]) <= 64
                or not isinstance(obj["message_type"], str) or not 1 <= len(obj["message_type"]) <= 32
                or type(obj["sequence"]) is not int or not 0 <= obj["sequence"] <= 2**63 - 1
                or type(obj["timestamp"]) not in (int, float) or obj["timestamp"] < 0
                or not isinstance(obj["payload"], dict)):
            return None, "invalid envelope values"
        canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                               allow_nan=False).encode("utf-8")
        if len(canonical) > 3500:
            return None, "oversized message"
        if not isinstance(signature, str) or len(signature) != 128:
            return {"message": obj, "signature": None}, "signature missing"
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        sender = obj["sender_id"]
        key_hex = registry.get(sender) if isinstance(registry, dict) else None
        if not isinstance(key_hex, str):
            return {"message": obj, "signature": signature}, "untrusted sender"
        try:
            public_key = bytes.fromhex(key_hex)
            signature_bytes = bytes.fromhex(signature)
            if len(public_key) != 32 or len(signature_bytes) != 64:
                raise ValueError("invalid Ed25519 key or signature length")
            if verifier == "nacl":
                VerifyKey(public_key).verify(canonical, signature_bytes)
            else:
                Ed25519PublicKey.from_public_bytes(public_key).verify(signature_bytes, canonical)
        except signature_errors:
            return {"message": obj, "signature": signature}, "signature invalid"
        with lock:
            is_trusted = trust_enabled.get(sender, False)
        if not is_trusted:
            return {"message": obj, "signature": signature, "signature_valid": True,
                    "trusted": False}, "untrusted sender"
        stamp, seq = obj["timestamp"], obj["sequence"]
        if type(stamp) not in (int, float) or not isinstance(seq, int) or isinstance(seq, bool):
            return {"message": obj, "signature": signature}, "invalid time or sequence"
        now = time.time()
        verified = {"message": obj, "signature": signature, "signature_valid": True, "trusted": True}
        if abs(now - stamp) > 5.0:
            return verified, "stale timestamp"
        previous = last_sequence.get(sender)
        if previous and stamp <= previous[0]:
            return verified, "replay / out of order"
        last_sequence[sender] = (stamp, seq)
        return verified, "signature valid"
    except ImportError:
        return None, "PyNaCl unavailable"
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError, json.JSONDecodeError):
        return None, "malformed packet"


def add_event(event: dict) -> None:
    event.setdefault("received_at", datetime.now(timezone.utc).isoformat(timespec="milliseconds"))
    with lock:
        events.appendleft(event)
        if logging_enabled and event.get("source") in {"wifi", "attack"}:
            write_sanitized_log(event)


def write_sanitized_log(event: dict) -> None:
    """Persist only the already-filtered event view; never raw datagrams or keys."""
    LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(LOG_DIR, 0o700)
    if WIFI_LOG.exists() and WIFI_LOG.stat().st_size > 5_000_000:
        rotated = LOG_DIR / f"wifi_events_{int(time.time())}.jsonl"
        while rotated.exists():
            rotated = LOG_DIR / f"wifi_events_{int(time.time())}_{time.time_ns() % 1000000}.jsonl"
        WIFI_LOG.replace(rotated)
    safe_record = {key: event.get(key) for key in (
        "received_at", "sender", "message_type", "sequence", "verdict", "reason",
        "payload", "encryption", "signature", "signature_valid", "timestamp_offset_s", "remote", "mode",
    ) if key in event}
    with WIFI_LOG.open("a", encoding="utf-8") as log:
        log.write(json.dumps(safe_record, separators=(",", ":"), ensure_ascii=True) + "\n")
    os.chmod(WIFI_LOG, 0o600)


def add_capture(packet: bytes, msg: dict, verdict: str) -> str | None:
    global capture_sequence
    if msg.get("message_type") not in {"HAZARD", "SPAT"}:
        return None
    if msg.get("sender_id") not in {"UNO-Q-01", "UNO-Q-02", "RSU-01"}:
        return None
    with lock:
        capture_sequence += 1
        capture_id = f"cap-{capture_sequence:06d}"
        captures.appendleft({"id": capture_id, "packet": packet, "sender": msg["sender_id"],
                             "message_type": msg["message_type"], "sequence": msg["sequence"],
                             "verdict": verdict,
                             "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds")})
    return capture_id


def observe_udp() -> None:
    global observer_socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        if UDP_IFACE:
            bind_option = getattr(socket, "SO_BINDTODEVICE", 25)
            sock.setsockopt(socket.SOL_SOCKET, bind_option, (UDP_IFACE + "\0").encode("utf-8"))
        sock.bind((UDP_HOST, UDP_PORT))
        sock.settimeout(0.5)
    except OSError as exc:
        sock.close()
        add_event({"source": "observer", "verdict": "observer unavailable", "reason": str(exc), "mode": "live"})
        return
    with observer_control_lock:
        observer_socket = sock
    interface_note = f" on {UDP_IFACE}" if UDP_IFACE else ""
    add_event({"source": "observer", "verdict": "listening", "reason": f"UDP {UDP_HOST}:{UDP_PORT}{interface_note}", "mode": "live"})
    while True:
        try:
            packet, address = sock.recvfrom(MAX_PACKET + 1)
        except socket.timeout:
            continue
        except OSError:
            sock.close()
            with observer_control_lock:
                if observer_socket is sock:
                    observer_socket = None
            add_event({"source": "observer", "verdict": "observer unavailable",
                       "reason": "UDP socket closed unexpectedly; automatic reconnect scheduled", "mode": "live"})
            return
        if len(packet) > MAX_PACKET:
            add_event({"source": "wifi", "verdict": "oversized packet", "reason": "over 8192 bytes", "mode": "live", "remote": address[0]})
            continue
        decoded, verdict = verify_packet(packet)
        msg = decoded["message"] if decoded else {}
        payload = msg.get("payload", {}) if isinstance(msg.get("payload"), dict) else {}
        encrypted = (payload.get("algorithm") == "XChaCha20-Poly1305"
                     and set(payload) == {"algorithm", "nonce", "ciphertext"})
        safe_payload = {k: v for k, v in payload.items() if k in SAFE_PAYLOAD_FIELDS and isinstance(v, (str, int, float, bool, type(None)))}
        # Keep only the two named VCU fault flags when diagnostics are sent
        # unencrypted. Protected diagnostics remain ciphertext and are not decoded.
        faults = payload.get("faults")
        if isinstance(faults, dict):
            safe_faults = {key: value for key, value in faults.items()
                           if key in {"brake_fault", "temp_fault"}
                           and type(value) in (int, float, bool, type(None))}
            if safe_faults:
                safe_payload["faults"] = safe_faults
        stamp = msg.get("timestamp")
        try:
            stamp_display = datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="milliseconds") if type(stamp) in (int, float) else None
        except (ValueError, OSError, OverflowError):
            stamp_display = None
        timestamp_offset = (time.time() - stamp) if type(stamp) in (int, float) else None
        decrypted_payload = None
        decryption_status = "not encrypted"
        if encrypted:
            with lock:
                selected_key = decryption_keys.get(msg.get("sender_id"))
            if selected_key is None:
                decryption_status = "key not selected"
            else:
                try:
                    decrypted_payload = decrypt_private_payload(msg, selected_key)
                    decryption_status = "decrypted"
                except (ValueError, TypeError, json.JSONDecodeError):
                    decryption_status = "key mismatch or invalid ciphertext"
        event = {
            "source": "wifi", "mode": "live", "verdict": verdict,
            "signature_valid": bool(decoded and decoded.get("signature_valid")),
            "trusted": bool(decoded and decoded.get("trusted")),
            "trust_enabled": trust_enabled.get(msg.get("sender_id"), False),
            "sender": msg.get("sender_id", "unknown"), "message_type": msg.get("message_type", "unknown"),
            "sequence": msg.get("sequence"), "timestamp": stamp_display, "remote": address[0],
            "timestamp_offset_s": round(timestamp_offset, 1) if timestamp_offset is not None else None,
            "signature": decoded.get("signature") if decoded else None,
            "payload": safe_payload, "encryption": "XChaCha20-Poly1305" if encrypted else "plaintext / unknown",
            "decrypted_payload": decrypted_payload, "decryption_status": decryption_status,
            "reason": verdict,
        }
        if decoded:
            wire_message = dict(msg)
            if isinstance(decoded.get("signature"), str):
                wire_message["signature"] = decoded["signature"]
            event["wire_message"] = wire_message
        if decoded:
            event["capture_id"] = add_capture(packet, msg, verdict)
        add_event(event)


def restart_observer() -> None:
    """Rebind the passive UDP observer to the configured interface and port."""
    global observer_thread, observer_socket
    with observer_control_lock:
        old_thread = observer_thread
        old_socket = observer_socket
        observer_socket = None
        if old_socket is not None:
            old_socket.close()
    if old_thread and old_thread.is_alive():
        old_thread.join(timeout=1.5)
    with observer_control_lock:
        observer_thread = threading.Thread(target=observe_udp, name="passive-udp-observer", daemon=True)
        observer_thread.start()


def observer_watchdog() -> None:
    """Restart the UDP observer after interface/socket errors without restarting the web app."""
    while True:
        time.sleep(2.0)
        with observer_control_lock:
            thread = observer_thread
            running = thread is not None and thread.is_alive()
        if not running:
            restart_observer()


def start_observer_watchdog() -> None:
    global observer_watchdog_thread
    if observer_watchdog_thread is None or not observer_watchdog_thread.is_alive():
        observer_watchdog_thread = threading.Thread(target=observer_watchdog, name="udp-observer-watchdog", daemon=True)
        observer_watchdog_thread.start()


def snapshot() -> dict:
    with lock:
        current = list(events)
        current_captures = [{k: value[k] for k in ("id", "sender", "message_type", "sequence", "verdict", "captured_at")}
                            for value in captures]
    senders = sorted({e.get("sender", "") for e in current if e.get("source") == "wifi" and e.get("sender")})
    return {"events": current, "sender_count": len(senders), "senders": senders,
            "uptime_s": round(time.time() - started_at, 1), "max_events": MAX_EVENTS,
            "captures": current_captures, "logging_enabled": logging_enabled,
            "files": file_inventory(), "trust": trust_snapshot(),
            "encryption_keys": encryption_snapshot(),
            "attack_signing_key": attack_signing_snapshot()}


def file_inventory() -> list[dict]:
    """Expose allowlisted names/status only; never open or return key contents."""
    pi_keys = REPO_ROOT / "Infra-Trafic Ligh Rpi" / "keys"
    zip_path = REPO_ROOT / "V2X-SHIELD_UNOQ_Vehicle" / "V2X-SHIELD.zip"
    archive_names: set[str] = set()
    try:
        with zipfile.ZipFile(zip_path) as archive:
            archive_names = set(archive.namelist())
    except (OSError, zipfile.BadZipFile):
        pass
    records = [
        ("trusted_senders.json", "PUBLIC REGISTRY", "public", pi_keys / "trusted_senders.json", None),
        ("signing.pub", "RSU PUBLIC KEY", "public", pi_keys / "signing.pub", None),
        ("RSU-01.pub", "TRUSTED PUBLIC KEY", "public", pi_keys / "RSU-01.pub", None),
        ("UNO-Q-01.pub", "VEHICLE PUBLIC KEY", "public", None, "v2x-shield/python/keys/UNO-Q-01.pub"),
        ("signing.key", "RSU PRIVATE SIGNING KEY", "private", pi_keys / "signing.key", None),
        ("signing.key", "VEHICLE PRIVATE SIGNING KEY", "private", None, "v2x-shield/python/keys/signing.key"),
        ("encryption.key", "VEHICLE ENCRYPTION KEY", "private", None, "v2x-shield/python/keys/encryption.key"),
    ]
    output = []
    for name, label, visibility, path, archive_name in records:
        present = path.is_file() if path else archive_name in archive_names
        location = "project" if path else "application archive"
        output.append({"name": name, "label": label, "visibility": visibility,
                       "location": location, "status": "PRESENT" if present else "NOT FOUND",
                       "note": "contents hidden" if visibility == "private" else "public material"})
    log_paths = sorted(LOG_DIR.glob("wifi_events*.jsonl")) if LOG_DIR.exists() else []
    known_logs = {path.name: path for path in log_paths}
    known_logs.setdefault("wifi_events.jsonl", LOG_DIR / "wifi_events.jsonl")
    for name, path in known_logs.items():
        output.append({"name": name, "label": "SANITIZED WIFI LOG", "visibility": "log",
                       "location": "Dashboard/logs", "status": f"{path.stat().st_size} bytes" if path.exists() else "NOT CREATED",
                       "note": "filtered metadata only"})
    return output


def bench_source_ip() -> str:
    """Require a local route to the fixed 192.168.99.0/24 bench before TX."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.168.99.10", 5005))
        local_ip = probe.getsockname()[0]
    except OSError as exc:
        raise ValueError("No route to the V2X bench subnet 192.168.99.0/24") from exc
    finally:
        probe.close()
    if ipaddress.ip_address(local_ip) not in ipaddress.ip_network("192.168.99.0/24"):
        raise ValueError("Dashboard host is not connected to the V2X bench subnet")
    return local_ip


def send_bench_packet(packet: bytes) -> int:
    if len(packet) > 4096:
        raise ValueError("Bench action packet exceeds 4096 bytes")
    local_ip = bench_source_ip()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((local_ip, 0))
        return sock.sendto(packet, ("192.168.99.255", 5005))
    finally:
        sock.close()


def _run_wifi_action(action: str) -> dict:
    specs = {
        "traffic_red": ("RSU-01", "SPAT", {"povc_valid": "NA", "signal": "RED", "hazard_override": False, "phase_remaining_s": 5.0}),
        "hazard_a": ("UNO-Q-01", "HAZARD", {"active": True, "povc_valid": True}),
        "hazard_b": ("UNO-Q-02", "HAZARD", {"active": True, "povc_valid": True}),
    }
    if action not in specs:
        raise ValueError("Unsupported attack action")
    sender, message_type, payload = specs[action]
    # Continue the sender's observed sequence when possible, so receivers' anti-replay checks accept the test packet.
    with lock:
        prior_event = next((e for e in events
                            if e.get("source") == "wifi" and e.get("sender") == sender
                            and isinstance(e.get("wire_message"), dict)), None)
        prior = prior_event.get("wire_message", {}) if prior_event else {}
        signing_key = attack_signing_key
        signing_key_name = attack_signing_key_name
    sequence = int(prior.get("sequence", 0)) + 1
    prior_time = prior.get("timestamp")
    timestamp = time.time()
    clock_basis = "laptop clock"
    if isinstance(prior_time, (int, float)) and prior_event:
        try:
            received_epoch = datetime.fromisoformat(prior_event["received_at"]).timestamp()
            elapsed = max(0.0, time.time() - received_epoch)
            timestamp = max(prior_time + elapsed, prior_time + 0.001)
            clock_basis = f"recent {sender} clock"
        except (KeyError, TypeError, ValueError, OverflowError):
            timestamp = max(time.time(), prior_time + 0.001)
    sent = 0
    signature = None
    envelope = {}
    burst_count = 9 if action == "traffic_red" else 1
    for index in range(burst_count):
        if index:
            time.sleep(0.35)
            timestamp = max(timestamp + 0.35, time.time() if clock_basis == "laptop clock" else timestamp + 0.35)
        envelope = {"version": 1, "sender_id": sender, "message_type": message_type,
                    "sequence": sequence + index, "timestamp": timestamp, "payload": payload}
        if signing_key is not None:
            packet, signature = sign_attack_envelope(envelope, signing_key)
        else:
            signature = None
            packet = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        sent += send_bench_packet(packet)
    signer_id = attack_signing_snapshot().get("sender_id") if signature else None
    matched_identity = signer_id == sender
    event = {"source": "attack", "mode": "live", "sender": sender, "message_type": message_type,
             "verdict": "signed attack transmitted · receiver outcome unknown" if signature else "unsigned spoof attempt transmitted · receiver outcome unknown",
             "reason": (f"{'short RED SPAT burst' if action == 'traffic_red' else 'single message'} signed with {signing_key_name}; claimed sender {'matches' if matched_identity else 'does not match'} selected key identity; timestamp based on {clock_basis}" if signature else f"{'short RED SPAT burst' if action == 'traffic_red' else 'single message'} sent unsigned to fixed bench broadcast; timestamp based on {clock_basis}"),
             "payload": payload, "wire_message": json.loads(packet.decode("utf-8"))}
    if signature:
        event.update({"signature": signature, "signature_valid": matched_identity, "signer_id": signer_id, "signing_key": signing_key_name})
    add_event(event)
    return {"ok": True, "message": f"{'Correctly identified signed' if signature and matched_identity else 'Mismatched signed' if signature else 'Unsigned'} {message_type} test sent ({burst_count} packet{'s' if burst_count != 1 else ''}, {sent} bytes); vehicle acceptance is visible in the live feed."}


def run_wifi_action(action: str) -> dict:
    if not bench_action_lock.acquire(blocking=False):
        raise ValueError("Another bench action is still being sent; wait for it to finish")
    try:
        return _run_wifi_action(action)
    finally:
        bench_action_lock.release()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def send_json(self, body, status=200, *, allow_file_read=False):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        # A directly opened file has the opaque Origin "null". Allow it to
        # read live state only; POST actions and logging stay same-origin only.
        request_path = urlparse(self.path).path
        file_control = request_path in {"/api/trust", "/api/action", "/api/logging"} or request_path in {
            "/api/encryption-key/A", "/api/encryption-key/B", "/api/attack-signing-key"}
        if (allow_file_read or file_control) and self.headers.get("Origin") == "null":
            self.send_header("Access-Control-Allow-Origin", "null")
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        route = urlparse(self.path).path
        if route == "/api/state":
            return self.send_json(snapshot(), allow_file_read=True)
        if route == "/api/files":
            return self.send_json({"files": file_inventory(), "logging_enabled": logging_enabled})
        if route == "/":
            data = (ROOT / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if route in ("/app.js", "/style.css"):
            data = (ROOT / route.lstrip("/")).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript; charset=utf-8" if route.endswith(".js") else "text/css; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        self.send_error(404)

    def do_OPTIONS(self):
        route = urlparse(self.path).path
        allowed = route in {"/api/trust", "/api/action", "/api/logging",
                            "/api/encryption-key/A", "/api/encryption-key/B", "/api/attack-signing-key"}
        if allowed and self.headers.get("Origin") == "null":
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "null")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Key-Name")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "300")
            self.send_header("Vary", "Origin")
            self.end_headers()
            return
        self.send_error(403)

    def do_POST(self):
        global logging_enabled, attack_signing_key, attack_signing_key_name
        route = urlparse(self.path).path
        key_slot = route.rsplit("/", 1)[-1] if route.startswith("/api/encryption-key/") else None
        signing_key_upload = route == "/api/attack-signing-key"
        if route not in {"/api/logging", "/api/action", "/api/trust"} and key_slot not in {"A", "B"} and not signing_key_upload:
            return self.send_error(404)
        origin = self.headers.get("Origin")
        file_control = origin == "null" and (route in {"/api/trust", "/api/action", "/api/logging"}
                                              or key_slot in {"A", "B"} or signing_key_upload)
        if origin is not None and origin != f"http://{HTTP_HOST}:{HTTP_PORT}" and not file_control:
            return self.send_json({"error": "Cross-origin writes are not allowed"}, 403)
        length = int(self.headers.get("Content-Length", "0"))
        if key_slot in {"A", "B"} or signing_key_upload:
            if length != 32:
                label = "Ed25519 signing" if signing_key_upload else "Encryption"
                return self.send_json({"error": f"{label} key files must contain exactly 32 bytes"}, 400)
            key_bytes = self.rfile.read(length)
            if len(key_bytes) != 32:
                return self.send_json({"error": "Incomplete encryption key upload"}, 400)
            if signing_key_upload:
                key_name = Path(self.headers.get("X-Key-Name", "signing.key")).name[:80]
                with lock:
                    attack_signing_key = key_bytes
                    attack_signing_key_name = key_name or "signing.key"
                return self.send_json({"ok": True, "attack_signing_key": attack_signing_snapshot()})
            sender = TRUST_IDENTITIES[key_slot]
            key_name = Path(self.headers.get("X-Key-Name", "encryption.key")).name[:80]
            with lock:
                decryption_keys[sender] = key_bytes
                decryption_key_names[sender] = key_name or "encryption.key"
            summary = decrypt_buffered_events(sender, key_bytes)
            return self.send_json({"ok": True, "encryption_keys": encryption_snapshot(),
                                   "decryption_summary": summary})
        if length > 1024:
            return self.send_error(413)
        try:
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                return self.send_json({"error": "invalid request"}, 400)
            if route == "/api/trust":
                identity, enabled = body.get("identity"), body.get("enabled")
                sender = TRUST_IDENTITIES.get(identity)
                if sender is None or type(enabled) is not bool:
                    return self.send_json({"error": "Select a valid identity and enabled state"}, 400)
                try:
                    registered = json.loads(REGISTRY.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    registered = {}
                if enabled and sender not in registered:
                    return self.send_json({"error": "No trusted public key is registered for this sender"}, 400)
                with lock:
                    trust_enabled[sender] = enabled
                return self.send_json({"ok": True, "trust": trust_snapshot()})
            if route == "/api/logging":
                enabled = body.get("enabled")
                if type(enabled) is not bool:
                    return self.send_json({"error": "enabled must be boolean"}, 400)
                logging_enabled = enabled
                if enabled:
                    LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
                    os.chmod(LOG_DIR, 0o700)
                return self.send_json({"ok": True, "logging_enabled": logging_enabled, "files": file_inventory()})
            result = run_wifi_action(body.get("action"))
            return self.send_json(result)
        except (ValueError, AttributeError, OSError) as exc:
            if route == "/api/action":
                add_event({"source": "attack", "mode": "live", "sender": "DASHBOARD",
                           "message_type": "ACTION BLOCKED", "verdict": "action blocked",
                           "reason": str(exc)})
            return self.send_json({"error": str(exc)}, 400)


if __name__ == "__main__":
    restart_observer()
    start_observer_watchdog()
    print(f"Dashboard at http://{HTTP_HOST}:{HTTP_PORT} (UDP observer {UDP_HOST}:{UDP_PORT} on {UDP_IFACE or 'all interfaces'})", flush=True)
    ThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler).serve_forever()
