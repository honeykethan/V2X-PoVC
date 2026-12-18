"""Verify the current V2X signed envelope using pinned Ed25519 public keys."""
import json
import re
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from protocol import _reject_duplicate_keys, canonical_json, serialize_message


def load_keys(path: Path):
    registry = json.loads(path.read_text(), object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(registry, dict) or not registry:
        raise ValueError("Public key registry must be a nonempty object")
    keys = {}
    for sender, value in registry.items():
        if not isinstance(sender, str) or not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError("Invalid Ed25519 public key registry")
        keys[sender] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))
    return keys


class Verifier:
    def __init__(self, keys, max_age=5.0):
        self.keys = keys
        self.max_age = max_age
        self.last_timestamp = {}

    def inspect(self, packet):
        """Return the envelope and a verification result for the console."""
        if len(packet) > 4096:
            raise ValueError("Oversized packet")
        obj = json.loads(packet.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        if not isinstance(obj, dict):
            raise ValueError("Invalid envelope")
        signature = obj.pop("signature", None)
        raw = serialize_message(obj)
        # Require the same canonical wire encoding used by the devices.
        if signature is not None and canonical_json(dict(obj, signature=signature)) != packet:
            raise ValueError("Noncanonical envelope")
        if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-fA-F]{128}", signature):
            return obj, "UNSIGNED" if signature is None else "INVALID", "Missing or invalid signature", None
        sender = obj["sender_id"]
        key = self.keys.get(sender)
        if key is None:
            return obj, "UNKNOWN KEY", "No pinned public key for sender", signature
        try:
            key.verify(bytes.fromhex(signature), raw)
        except InvalidSignature:
            return obj, "INVALID", "Ed25519 signature failed", signature
        stamp = obj["timestamp"]
        if abs(time.time() - stamp) > self.max_age:
            reason = "" if sender == "RSU-01" else "Signature valid; timestamp outside freshness window"
            return obj, "STALE", reason, signature
        if stamp <= self.last_timestamp.get(sender, -1):
            return obj, "REPLAY", "Signature valid; duplicate or out-of-order timestamp", signature
        self.last_timestamp[sender] = stamp
        return obj, "VERIFIED", "Ed25519 signature verified", signature
