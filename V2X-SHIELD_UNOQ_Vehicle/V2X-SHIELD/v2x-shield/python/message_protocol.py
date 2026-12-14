"""Versioned V2X message envelope and deterministic JSON encoding."""

from __future__ import annotations

import json
import math
from typing import Any


PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 3500
MAX_SENDER_ID_LENGTH = 64
MAX_MESSAGE_TYPE_LENGTH = 32


class ProtocolError(ValueError):
    pass


def _validate_json_value(value: Any) -> None:
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ProtocolError("JSON numbers must be finite")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item)
        return
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ProtocolError("JSON object keys must be strings")
        for item in value.values():
            _validate_json_value(item)
        return
    raise ProtocolError(f"Unsupported JSON value type: {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    try:
        _validate_json_value(value)
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ProtocolError(f"Value cannot be represented as canonical JSON: {exc}") from exc


def create_message(
    sender_id: str,
    message_type: str,
    sequence: int,
    timestamp: float,
    payload: dict[str, Any],
) -> dict[str, Any]:
    message = {
        "version": PROTOCOL_VERSION,
        "sender_id": sender_id,
        "message_type": message_type,
        "sequence": sequence,
        "timestamp": timestamp,
        "payload": payload,
    }
    validate_message(message)
    return message


def validate_message(message: Any) -> dict[str, Any]:
    if not isinstance(message, dict):
        raise ProtocolError("Message envelope must be a JSON object")
    required = {"version", "sender_id", "message_type", "sequence", "timestamp", "payload"}
    if set(message) != required:
        raise ProtocolError("Message envelope has missing or unexpected fields")
    if type(message["version"]) is not int or message["version"] != PROTOCOL_VERSION:
        raise ProtocolError("Unsupported protocol version")
    sender_id = message["sender_id"]
    if not isinstance(sender_id, str) or not 1 <= len(sender_id) <= MAX_SENDER_ID_LENGTH:
        raise ProtocolError("sender_id must contain 1 to 64 characters")
    message_type = message["message_type"]
    if (
        not isinstance(message_type, str)
        or not 1 <= len(message_type) <= MAX_MESSAGE_TYPE_LENGTH
    ):
        raise ProtocolError("message_type must contain 1 to 32 characters")
    sequence = message["sequence"]
    if type(sequence) is not int or not 0 <= sequence <= 2**63 - 1:
        raise ProtocolError("sequence must be a non-negative 63-bit integer")
    timestamp = message["timestamp"]
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
        raise ProtocolError("timestamp must be a finite Unix timestamp")
    try:
        timestamp_is_finite = math.isfinite(timestamp)
    except OverflowError:
        timestamp_is_finite = False
    if not timestamp_is_finite or timestamp < 0:
        raise ProtocolError("timestamp must be a finite non-negative Unix timestamp")
    if not isinstance(message["payload"], dict):
        raise ProtocolError("payload must be a JSON object")
    encoded = canonical_json(message)
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise ProtocolError(f"Message exceeds {MAX_MESSAGE_BYTES} bytes")
    return message


def serialize_message(message: dict[str, Any]) -> bytes:
    return canonical_json(validate_message(message))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def deserialize_message(encoded: bytes) -> dict[str, Any]:
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise ProtocolError(f"Message exceeds {MAX_MESSAGE_BYTES} bytes")
    try:
        value = json.loads(encoded.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ProtocolError(f"Invalid message JSON: {exc}") from exc
    validate_message(value)
    if serialize_message(value) != encoded:
        raise ProtocolError("Message JSON is not in canonical form")
    return value

# Signed wireless envelopes
import time
from signature import sign, verify

def encode_signed(message, key):
    raw = serialize_message(message)
    return canonical_json(dict(message, signature=sign(raw, key).hex()))


class SignedReceiver:
    def __init__(self, trusted, max_age=5.0):
        self.trusted = trusted
        self.max_age = max_age
        self.last = {}

    def decode(self, packet):
        if len(packet) > 4096:
            raise ValueError('Oversized packet')
        try:
            obj = json.loads(packet.decode('utf-8'), object_pairs_hook=_reject_duplicate_keys)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise ValueError('Invalid signed JSON') from exc
        if not isinstance(obj, dict):
            raise ValueError('Invalid envelope')
        sig = obj.pop('signature', None)
        if not isinstance(sig, str) or len(sig) != 128:
            raise ValueError('Missing or invalid signature')
        raw = serialize_message(obj)
        msg = deserialize_message(raw)
        sender = msg['sender_id']
        key = self.trusted.get(sender)
        if key is None or not verify(raw, bytes.fromhex(sig), key):
            raise ValueError('Untrusted sender or bad signature')
        stamp, seq = msg['timestamp'], msg['sequence']
        if abs(time.time() - stamp) > self.max_age:
            raise ValueError('Stale message')
        prev = self.last.get(sender)
        # Strictly increasing authenticated timestamps permit sequence reset on reboot.
        if prev is not None and stamp <= prev[0]:
            raise ValueError('Replay or out-of-order message')
        self.last[sender] = (stamp, seq)
        return msg


def load_registry(path):
    data = json.loads(path.read_text(), object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(data, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in data.items()):
        raise ValueError('Invalid trust registry')
    result = {k: bytes.fromhex(v) for k, v in data.items()}
    if any(len(v) != 32 for v in result.values()):
        raise ValueError('Invalid public key length')
    return result

PRIVATE_TYPES = frozenset({'TELEMETRY', 'DIAGNOSTICS', 'SECURITY_STATUS'})

def _private_aad(message):
    return canonical_json({k: v for k, v in message.items() if k != 'payload'})

def protect_private(message, key):
    from encryption import encrypt
    validate_message(message)
    nonce, ciphertext = encrypt(canonical_json(message['payload']), key, _private_aad(message))
    return dict(message, payload={'algorithm': 'XChaCha20-Poly1305',
                                 'nonce': nonce.hex(), 'ciphertext': ciphertext.hex()})

def open_private(message, key):
    from encryption import decrypt
    payload = message['payload']
    if set(payload) != {'algorithm', 'nonce', 'ciphertext'} or payload['algorithm'] != 'XChaCha20-Poly1305':
        raise ValueError('Private payload is not encrypted')
    plain = decrypt(bytes.fromhex(payload['nonce']), bytes.fromhex(payload['ciphertext']), key, _private_aad(message))
    result = json.loads(plain, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(result, dict):
        raise ValueError('Invalid private payload')
    return result